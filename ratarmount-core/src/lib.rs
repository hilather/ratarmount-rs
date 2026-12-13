#![forbid(unused_macros)]
#![cfg_attr(not(internal_read_inventory), allow(unfulfilled_lint_expectations))]

//! Core types and the `MountSource` trait (mirrors Python `ratarmountcore.mountsource`).

mod atomic_update;
mod attribute_mapping;
pub mod budget;
pub mod db_inodes;
pub mod held_lock;
#[cfg(target_os = "linux")]
pub mod owner_socket;
mod quiet_print;
mod redact;
pub use atomic_update::{try_update_u64, try_update_usize};
pub use attribute_mapping::AttributeMapping;
pub use redact::{
    redact_base_url, redact_urls_in_text, redacted_display, REDACTED_SCHEMES, UNREDACTED_SCHEMES,
};

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Read, Seek};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// When a torrent may contact peers, trackers and the DHT.
///
/// The default is [`Self::Never`]: no peer, tracker, DHT or LSD traffic unless
/// the user opts in with `auto`, `lan` or `always`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TorrentSwarmPolicy {
    /// Fall back to the public swarm (DHT and trackers) when the cache, metadata
    /// sources and web seeds cannot serve a request.
    Auto,
    /// Start the swarm at mount time.
    Always,
    /// Discover peers only on the LAN, before trying web seeds.
    Lan,
    /// Cache, `xs` metainfo and web seeds only; never open a peer socket.
    #[default]
    Never,
}

impl std::str::FromStr for TorrentSwarmPolicy {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "lan" => Ok(Self::Lan),
            "never" => Ok(Self::Never),
            _ => Err("expected auto, always, lan or never".into()),
        }
    }
}

/// Whole-sidecar blob cap (bytes).
///
/// Meta-v3 stores a sidecar only at or below this size. Object-store index
/// publish uses the same cap and does not PUT a larger blob. Not a second limit.
pub const META_SIDECAR_WHOLE_MAX: u64 = 64 * 1024 * 1024;

/// Per-backend decompression thread matrix (Python `-P` / `--parallelization`).
///
/// Accepts the same string forms as Python `parse_parallelization`:
/// * `"0"` / `"1"` / `"8"` — default threads for all backends (`0` → CPU count)
/// * `"bzip2:4,gzip:2"` — per-backend overrides; missing default → CPU count
/// * `":1,bzip2:0"` — explicit default (`:N`) plus overrides (`0` → CPU count)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelizationSpec {
    /// Default thread count when a backend is not listed in [`Self::by_backend`].
    pub default: u32,
    /// Backend name → thread count (already resolved; never 0).
    pub by_backend: HashMap<String, u32>,
}

impl Default for ParallelizationSpec {
    fn default() -> Self {
        Self {
            default: 1,
            by_backend: HashMap::new(),
        }
    }
}

impl From<u32> for ParallelizationSpec {
    fn from(n: u32) -> Self {
        Self {
            default: Self::resolve_zero(n),
            by_backend: HashMap::new(),
        }
    }
}

impl ParallelizationSpec {
    /// Build a matrix with only a default thread count (`0` → CPU count).
    pub fn new(default: u32) -> Self {
        Self {
            default: Self::resolve_zero(default),
            by_backend: HashMap::new(),
        }
    }

    /// Available parallelism (at least 1). Used when a value is `0`.
    pub fn cpu_count() -> u32 {
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
            .max(1)
    }

    /// Map Python/`0` “use all cores” to a concrete thread count.
    pub fn resolve_zero(n: u32) -> u32 {
        if n == 0 {
            Self::cpu_count()
        } else {
            n
        }
    }

    /// Parse a Python-style parallelization string.
    ///
    /// # Errors
    /// Returns a message when a token is not `digits` or `backend:digits`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(Self::default());
        }

        // Whole string is a non-negative integer → default only.
        if s.bytes().all(|b| b.is_ascii_digit()) {
            let n: u32 = s
                .parse()
                .map_err(|_| format!("invalid parallelization count: {s}"))?;
            return Ok(Self::new(n));
        }

        let mut by_backend = HashMap::new();
        let mut default: Option<u32> = None;

        for token in s.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let (backend, count_str) = if let Some((b, c)) = token.split_once(':') {
                (b.trim(), c.trim())
            } else {
                return Err(format!(
                    "parallelization entry must be 'N' or 'backend:N', got '{token}'"
                ));
            };
            if count_str.is_empty() || !count_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "Parallelization must be non-negative number but got {count_str} for {backend}"
                ));
            }
            let n: u32 = count_str.parse().map_err(|_| {
                format!("invalid parallelization count '{count_str}' for {backend}")
            })?;
            let resolved = Self::resolve_zero(n);
            if backend.is_empty() {
                default = Some(resolved);
            } else {
                by_backend.insert(backend.to_ascii_lowercase(), resolved);
            }
        }

        // Python: if '' not in result, default = CPU count.
        Ok(Self {
            default: default.unwrap_or_else(Self::cpu_count),
            by_backend,
        })
    }

    /// Thread count for `backend` (case-insensitive), falling back to [`Self::default`].
    pub fn threads_for(&self, backend: &str) -> u32 {
        let key = backend.to_ascii_lowercase();
        self.by_backend
            .get(&key)
            .copied()
            .unwrap_or(self.default)
            .max(1)
    }

    /// Alias for [`Self::default`] (default backend / empty key).
    pub fn default_threads(&self) -> u32 {
        self.default.max(1)
    }
}

/// Portable `S_IF*` bits for [`FileInfo::mode`] (`u32`).
///
/// libc `mode_t` is `u32` on Linux but `u16` on macOS; mixing raw `libc::S_IFMT`
/// with `u32` modes fails to compile on Darwin (`u32 & u16`). Always use these.
///
/// WHY: Windows libc has `S_IFMT`/`S_IFDIR`/`S_IFREG`/`S_IFCHR` but not
/// `S_IFLNK`/`S_IFIFO`/`S_IFBLK`/`S_IFSOCK`. Keep POSIX numbers so archive
/// mode bits stay identical across hosts (no WinFsp).
#[allow(clippy::unnecessary_cast)] // mode_t width differs by OS
pub const S_IFMT: u32 = libc::S_IFMT as u32;
#[allow(clippy::unnecessary_cast)]
pub const S_IFDIR: u32 = libc::S_IFDIR as u32;
#[allow(clippy::unnecessary_cast)]
pub const S_IFREG: u32 = libc::S_IFREG as u32;
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub const S_IFLNK: u32 = libc::S_IFLNK as u32;
#[cfg(not(unix))]
pub const S_IFLNK: u32 = 0o12_0000;
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub const S_IFIFO: u32 = libc::S_IFIFO as u32;
#[cfg(not(unix))]
pub const S_IFIFO: u32 = 0o1_0000;
#[allow(clippy::unnecessary_cast)]
pub const S_IFCHR: u32 = libc::S_IFCHR as u32;
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub const S_IFBLK: u32 = libc::S_IFBLK as u32;
#[cfg(not(unix))]
pub const S_IFBLK: u32 = 0o6_0000;
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub const S_IFSOCK: u32 = libc::S_IFSOCK as u32;
#[cfg(not(unix))]
pub const S_IFSOCK: u32 = 0o14_0000;

/// Effective uid for synthetic [`FileInfo`] (Windows: 0).
#[inline]
pub fn effective_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Effective gid for synthetic [`FileInfo`] (Windows: 0).
#[inline]
pub fn effective_gid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::getegid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Whole-second mtime. Unix: `MetadataExt::mtime` (Python `st_mtime`).
/// Windows: `SystemTime` since epoch (`0` if unavailable / before epoch).
pub fn metadata_mtime_secs(meta: &std::fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime()
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// Nanosecond component of mtime. Unix: `MetadataExt::mtime_nsec`.
pub fn metadata_mtime_nsec(meta: &std::fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime_nsec()
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::from(d.subsec_nanos()))
            .unwrap_or(0)
    }
}

/// Host uid. Windows: `0`.
pub fn metadata_uid(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.uid()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// Host gid. Windows: `0`.
pub fn metadata_gid(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.gid()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// POSIX mode bits. Unix: `MetadataExt::mode`. Windows: type bits + 0644/0755.
pub fn metadata_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mode()
    }
    #[cfg(not(unix))]
    {
        let ft = meta.file_type();
        if ft.is_symlink() {
            S_IFLNK | 0o777
        } else if ft.is_dir() {
            S_IFDIR | 0o755
        } else {
            S_IFREG | 0o644
        }
    }
}

/// Device and inode identity on Unix; unavailable on other platforms.
pub fn metadata_file_id(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Set exactly the Unix permission bits. Returns false off Unix.
pub fn set_file_mode(path: &std::path::Path, mode: u32) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(false)
    }
}

#[inline]
pub fn is_dir_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFDIR
}

#[inline]
pub fn is_lnk_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFLNK
}

/// Mirrors `MountSource.py::FileInfo`.
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub size: u64,
    pub mtime: f64,
    pub mode: u32,
    pub linkname: String,
    pub uid: u32,
    pub gid: u32,
    /// Stack: only the last element belongs to the current MountSource.
    pub userdata: Vec<UserData>,
}

/// Keep SQL field names for TAR userdata (`SQLiteIndexedTarUserData`).
#[derive(Clone, Debug)]
pub struct SQLiteIndexedTarUserData {
    pub offset: u64,
    pub offsetheader: Option<u64>,
    pub istar: bool,
    pub issparse: bool,
    pub isgenerated: bool,
    pub recursiondepth: u32,
}

#[derive(Clone, Debug)]
pub enum UserData {
    Tar(SQLiteIndexedTarUserData),
    /// Native symlink target bytes for integrity checks. Kept separately
    /// from FileInfo::linkname's historical lossy UTF-8 representation.
    SymlinkTarget(Vec<u8>),
    /// Opaque payload for other backends until typed.
    Other(String),
}

#[derive(Clone, Debug)]
pub enum ListResult {
    Names(Vec<String>),
    Infos(BTreeMap<String, FileInfo>),
}

#[derive(Clone, Debug)]
pub enum ListModeResult {
    Names(Vec<String>),
    Modes(BTreeMap<String, u32>),
}

/// Cheap readdir entry (name / mode / size) without a fat [`FileInfo`].
#[derive(Clone, Debug)]
pub struct CheapDirent {
    pub name: String,
    pub mode: u32,
    pub size: u64,
}

/// Compact getattr cache row. No heap `linkname` / `userdata`.
///
/// `flags` is unused — do not treat any bit as an open key or userdata substitute.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InodeAttrCookie {
    pub size: u64,
    /// Same clock as [`FileInfo::mtime`]; do not invent a second mtime unit.
    pub mtime: f64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Unused. Do not treat any bit as an open key or userdata substitute.
    pub flags: u8,
}

impl InodeAttrCookie {
    /// Copy getattr scalars. Does not retain `linkname` or `userdata`.
    pub fn from_file_info(fi: &FileInfo) -> Self {
        Self {
            size: fi.size,
            mtime: fi.mtime,
            mode: fi.mode,
            uid: fi.uid,
            gid: fi.gid,
            flags: 0,
        }
    }
}

/// What [`MountSource::list_with`] may materialize. Additive P0 leftover —
/// cheap locate uses [`MountSource::search_cheap`], not this flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListNeed {
    /// Must not *require* [`FileInfo`]. Default chain still derives from
    /// [`MountSource::list`] on backends that only implement `list()`.
    Cheap,
    /// Today's [`MountSource::list`].
    FileInfo,
}

/// One locate hit. Path strings are allocated only for emitted rows.
/// Never carries [`FileInfo`] — getattr/open stay the refine pass.
#[derive(Clone, Debug, PartialEq)]
pub struct CheapSearchHit {
    /// Full catalog path (`/name` or `/dir/name`).
    pub path: String,
    /// Basename.
    pub name: String,
    pub size: i64,
    pub mtime: f64,
    pub offsetheader: Option<i64>,
}

impl CheapSearchHit {
    /// TSV `path\tsize\tmtime` line including the trailing newline.
    pub fn to_tsv_line(&self) -> String {
        format!("{}\t{}\t{}\n", self.path, self.size, self.mtime)
    }
}

/// TSV `path\tsize\tmtime` for locate hits (control / socket / find without hashes).
pub fn format_cheap_hits_tsv(hits: &[CheapSearchHit]) -> String {
    let mut out = String::new();
    for h in hits {
        out.push_str(&h.to_tsv_line());
    }
    out
}

/// Subset of POSIX `statvfs` fields used by FUSE.
#[derive(Clone, Debug, Default)]
pub struct StatFs {
    pub bsize: u64,
    pub namemax: u64,
}

/// Progress and cooperative cancel for a cold index build.
///
/// Empty [`Default`] is a no-op.
#[derive(Clone, Default)]
pub struct IndexBuildHooks {
    pub on_progress: Option<Arc<dyn Fn(IndexBuildTick) + Send + Sync>>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl IndexBuildHooks {
    /// True when the cooperative cancel flag is set.
    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    /// Invoke [`Self::on_progress`] when present.
    pub fn emit(&self, tick: IndexBuildTick) {
        if let Some(cb) = &self.on_progress {
            cb(tick);
        }
    }
}

impl fmt::Debug for IndexBuildHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexBuildHooks")
            .field("on_progress", &self.on_progress.as_ref().map(|_| "<fn>"))
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// One index-build progress event. `phase`: 0 Scan, 1 Write, 2 Fts, 3 Finalize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexBuildTick {
    /// 0 = Scan, 1 = Write, 2 = Fts, 3 = Finalize.
    pub phase: u8,
    pub bytes_scanned: u64,
    pub bytes_total_hint: Option<u64>,
    pub entries: u64,
}

impl IndexBuildTick {
    pub const PHASE_SCAN: u8 = 0;
    pub const PHASE_WRITE: u8 = 1;
    pub const PHASE_FTS: u8 = 2;
    pub const PHASE_FINALIZE: u8 = 3;
}

/// Options for opening archives (subset of Python `open_mount_source` kwargs).
#[derive(Clone)]
pub struct OpenOptions {
    pub write_index: bool,
    pub clear_index_cache: bool,
    /// Explicit `--index-file` path, or `None` to resolve via `index_folders`.
    /// The special value `:memory:` is represented by `index_in_memory = true`.
    pub index_file_path: Option<PathBuf>,
    /// When true, keep the SQLite index purely in memory (`--index-file :memory:`).
    pub index_in_memory: bool,
    /// When true, nested-style mounts use a **compact-only** file table (string pool +
    /// SoA rows) with **no** SQLite `files` store. Top-level warm remount / on-disk
    /// indexes are unchanged when this is false.
    pub index_compact_only: bool,
    /// Folders to try for index storage (empty entry = next to archive).
    /// Empty vec means use Python-compatible defaults at resolve time.
    pub index_folders: Vec<PathBuf>,
    pub verify_modification_time: bool,
    /// When `> 0`, do not keep an on-disk SQLite index if the archive has strictly
    /// fewer than this many indexed members (`files` rows). `0` always allows
    /// creating indexes (harness default). Applies even with an explicit `--index-file`
    /// path (B-119 / upstream #119). In-memory (`:memory:`) is unchanged.
    pub index_minimum_file_count: u64,
    pub recursive: bool,
    pub recursion_depth: Option<i32>,
    pub ignore_zeros: bool,
    pub gnu_incremental: Option<bool>,
    /// Decompression parallelization matrix (Python `-P backend:n` / integer default).
    pub parallelization: ParallelizationSpec,
    /// Remote torrent piece readahead in bytes (zero disables HTTP prefetch).
    pub readahead_bytes: u64,
    pub torrent_swarm: TorrentSwarmPolicy,
    /// Maximum scratch bytes written by one torrent swarm session.
    pub torrent_scratch_bytes: u64,
    /// Local service discovery is used only while a swarm session is active.
    pub torrent_lsd: bool,
    /// Opt in to uploads of verified pieces until the source is dropped.
    pub torrent_seed: bool,
    pub torrent_seed_upload_limit: u32,
    pub torrent_listen_port: u16,
    /// Speculative decoded zstd bytes per reader; zero disables decode-ahead.
    pub zstd_readahead_bytes: u64,
    /// Drop consumed local archive pages where the backend supports advice.
    pub direct_io: bool,
    /// Character encoding for TAR (and similar) member names (`-e` / `--encoding`).
    pub encoding: String,
    pub gzip_seek_point_spacing: u64,
    /// Passwords for encrypted archives (7z AES, ZIP, …). Tried in order.
    pub passwords: Vec<String>,
    /// Preferred backends (Python `--use-backend`); last has highest priority.
    pub use_backends: Vec<String>,
    /// Require prepared immutable shared indexes (`--no-recreate-index`): no
    /// persistent rebuild or top-level memory fallback. Private nested indexing
    /// must first remove shared paths and disable persistent writes.
    pub read_only_index: bool,
    /// Force folder index usage (`--force-folder-index`); folders still bind-mount live.
    pub force_folder_index: bool,
    /// Select a committed Git tree instead of the live working directory.
    pub git: bool,
    pub git_ref: Option<String>,
    pub git_prefix: Option<String>,
    /// Expose a history-free `.git` backed by the synthetic repository cache.
    pub git_synthetic_head: bool,
    /// Content hash algorithms to compute and store as index xattrs (`--hashes`).
    /// Values match Python CLI names, e.g. `crc32`, `md5`, `sha1`, `sha256`.
    pub hashes: Vec<String>,
    /// Progress/cancel for a cold SQLite index build. Empty = no-op.
    pub index_build: IndexBuildHooks,
    /// Recover a pending commit journal of a local archive before opening it
    /// (default). A mount that already classified and recovered its members
    /// (`ratarmount`'s mount loop) turns this off so no journal is applied
    /// before every identity gate has decided.
    pub recover_journals: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            write_index: true,
            clear_index_cache: false,
            index_file_path: None,
            index_in_memory: false,
            index_compact_only: false,
            index_folders: Vec::new(),
            verify_modification_time: false,
            // Harness always forces 0 via CLI; default matches common interactive use later.
            index_minimum_file_count: 0,
            recursive: false,
            recursion_depth: None,
            ignore_zeros: false,
            gnu_incremental: None,
            parallelization: ParallelizationSpec::default(),
            readahead_bytes: 0,
            torrent_swarm: TorrentSwarmPolicy::default(),
            torrent_scratch_bytes: 2 * 1024 * 1024 * 1024,
            torrent_lsd: true,
            torrent_seed: false,
            torrent_seed_upload_limit: 1024 * 1024,
            torrent_listen_port: 0,
            zstd_readahead_bytes: 16 * 1024 * 1024,
            direct_io: false,
            encoding: "utf-8".into(),
            gzip_seek_point_spacing: 16 * 1024 * 1024,
            passwords: Vec::new(),
            use_backends: Vec::new(),
            read_only_index: false,
            force_folder_index: false,
            git: false,
            git_ref: None,
            git_prefix: None,
            git_synthetic_head: false,
            hashes: Vec::new(),
            index_build: IndexBuildHooks::default(),
            recover_journals: true,
        }
    }
}

impl OpenOptions {
    /// Thread count for a compression backend (`bzip2`, `gzip`, `zstd`, …).
    pub fn threads_for(&self, backend: &str) -> u32 {
        self.parallelization.threads_for(backend)
    }
}

impl fmt::Debug for OpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenOptions")
            .field("write_index", &self.write_index)
            .field("clear_index_cache", &self.clear_index_cache)
            .field("index_file_path", &self.index_file_path)
            .field("index_in_memory", &self.index_in_memory)
            .field("index_compact_only", &self.index_compact_only)
            .field("index_folders", &self.index_folders)
            .field("verify_modification_time", &self.verify_modification_time)
            .field("index_minimum_file_count", &self.index_minimum_file_count)
            .field("recursive", &self.recursive)
            .field("recursion_depth", &self.recursion_depth)
            .field("ignore_zeros", &self.ignore_zeros)
            .field("gnu_incremental", &self.gnu_incremental)
            .field("parallelization", &self.parallelization)
            .field("readahead_bytes", &self.readahead_bytes)
            .field("torrent_swarm", &self.torrent_swarm)
            .field("torrent_scratch_bytes", &self.torrent_scratch_bytes)
            .field("torrent_lsd", &self.torrent_lsd)
            .field("torrent_seed", &self.torrent_seed)
            .field("torrent_seed_upload_limit", &self.torrent_seed_upload_limit)
            .field("torrent_listen_port", &self.torrent_listen_port)
            .field("encoding", &self.encoding)
            .field("gzip_seek_point_spacing", &self.gzip_seek_point_spacing)
            .field(
                "passwords",
                &format_args!("[redacted {}]", self.passwords.len()),
            )
            .field("use_backends", &self.use_backends)
            .field("read_only_index", &self.read_only_index)
            .field("force_folder_index", &self.force_folder_index)
            .field("git", &self.git)
            .field("git_ref", &self.git_ref)
            .field("git_prefix", &self.git_prefix)
            .field("git_synthetic_head", &self.git_synthetic_head)
            .field("hashes", &self.hashes)
            .field("index_build", &self.index_build)
            .finish()
    }
}

/// Readable, seekable archive member handle.
pub trait ArchiveRead: Read + Seek + Send {}

impl<T: Read + Seek + Send> ArchiveRead for T {}

/// Contiguous, uncompressed bytes in an open host file.
///
/// The descriptor pins the file even if its pathname is replaced. A whole-file
/// extent (`offset == 0`, `len == file.metadata().len()`) can back kernel I/O
/// directly, including completed cache files. A subrange needs a separate file
/// starting at byte zero before it can be used for FUSE passthrough.
#[derive(Debug)]
pub struct BackingExtent {
    pub file: std::fs::File,
    pub offset: u64,
    pub len: u64,
}

/// Generic mount point API (sync, FUSE-friendly). Paths use a leading `/`.
pub trait MountSource: Send + Sync {
    fn list(&self, path: &str) -> Option<ListResult>;

    /// Additive list selector. [`ListNeed::Cheap`] uses [`Self::list_dirents`]
    /// as implemented (still fat on backends that only implement [`Self::list`]).
    /// This is **not** the locate API — see [`Self::search_cheap`].
    fn list_with(&self, path: &str, need: ListNeed) -> Option<ListResult> {
        match need {
            ListNeed::FileInfo => self.list(path),
            ListNeed::Cheap => {
                let dents = self.list_dirents(path)?;
                Some(ListResult::Names(
                    dents.into_iter().map(|d| d.name).collect(),
                ))
            }
        }
    }

    fn list_mode(&self, path: &str) -> Option<ListModeResult> {
        match self.list(path)? {
            ListResult::Names(names) => Some(ListModeResult::Names(names)),
            ListResult::Infos(map) => Some(ListModeResult::Modes(
                map.into_iter().map(|(k, v)| (k, v.mode)).collect(),
            )),
        }
    }

    /// Cheap readdir. Default derives from [`Self::list_mode`] with `size = 0`.
    fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        match self.list_mode(path)? {
            ListModeResult::Names(names) => Some(
                names
                    .into_iter()
                    .map(|name| CheapDirent {
                        name,
                        mode: 0,
                        size: 0,
                    })
                    .collect(),
            ),
            ListModeResult::Modes(map) => Some(
                map.into_iter()
                    .map(|(name, mode)| CheapDirent {
                        name,
                        mode,
                        size: 0,
                    })
                    .collect(),
            ),
        }
    }

    fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo>;

    /// Cheap catalog locate. `None` means “not implemented — caller may sidecar.”
    /// `Some(v)` is the **full** answer (do not also sidecar-merge).
    ///
    /// Hits are [`CheapSearchHit`] — never [`FileInfo`]. `fts:` patterns must
    /// return `None` (SQL `MATCH` only). Default is `None`.
    fn search_cheap(&self, _pattern: &str) -> Option<Vec<CheapSearchHit>> {
        None
    }

    fn open(&self, file_info: &FileInfo, buffering: i32) -> io::Result<Box<dyn ArchiveRead>>;

    /// Whether this source can supply backing extents for any regular files.
    /// This conservative hint avoids negotiating kernel stacking limits for
    /// sources which can never use passthrough. Wrappers forward the hint.
    fn supports_backing_extents(&self) -> bool {
        false
    }

    /// Optional backing for regular file bytes. Compressed, sparse, generated,
    /// or otherwise transformed content must return `None`. Errors discovering
    /// an extent also return `None`; callers retain the ordinary read path.
    fn backing_extent(&self, _fi: &FileInfo) -> Option<BackingExtent> {
        None
    }

    /// When false, the body from [`Self::open`] is a progressive/compressed
    /// stream: mid/tail seeks fully decompress the member. Default is cheap
    /// (store/stencil / already-materialized `Cursor`).
    fn member_seek_is_cheap(&self, _file_info: &FileInfo) -> bool {
        true
    }

    /// Monotonic content generation: bumped when previously issued
    /// [`FileInfo`] offsets may no longer match the served bytes (e.g. a
    /// write-overlay live commit swapped the base archive).
    ///
    /// Immutable sources keep `0`. Wrappers must forward to their inner
    /// source(s) so caches above them (NFS reader LRU / inode FileInfo) can
    /// drop stale entries after a commit.
    fn content_generation(&self) -> u64 {
        0
    }

    fn read(&self, file_info: &FileInfo, size: usize, offset: u64) -> io::Result<Vec<u8>> {
        let mut file = self.open(file_info, 0)?;
        file.seek(io::SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; size];
        let n = read_exact_or_short(&mut file, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn versions(&self, path: &str) -> u32 {
        if self.exists(path) {
            1
        } else {
            0
        }
    }

    fn statfs(&self) -> StatFs {
        StatFs {
            bsize: 512,
            namemax: 255,
        }
    }

    fn is_immutable(&self) -> bool;

    fn list_xattr(&self, _file_info: &FileInfo) -> Vec<String> {
        Vec::new()
    }

    fn get_xattr(&self, _file_info: &FileInfo, _key: &str) -> Option<Vec<u8>> {
        None
    }

    fn exists(&self, path: &str) -> bool {
        self.lookup(path, 0).is_some()
    }

    fn is_dir(&self, path: &str) -> bool {
        self.lookup(path, 0)
            .map(|fi| fi.mode & S_IFMT == S_IFDIR)
            .unwrap_or(false)
    }

    /// Close FDs / join pools. Prefer also implementing `Drop`.
    fn close(&mut self) {}
}

/// Fill `buf` from `r`. A short `Read::read` is not EOF.
pub fn read_exact_or_short(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Root directory `FileInfo` for `/`.
pub fn create_root_file_info() -> FileInfo {
    FileInfo {
        size: 0,
        mtime: 0.0,
        mode: S_IFDIR | 0o777,
        linkname: String::new(),
        uid: effective_uid(),
        gid: effective_gid(),
        userdata: vec![UserData::Tar(SQLiteIndexedTarUserData {
            offset: 0,
            offsetheader: Some(0),
            istar: false,
            issparse: false,
            isgenerated: true,
            recursiondepth: 0,
        })],
    }
}

/// Normalize archive path like Python `SQLiteIndex.normpath`, borrowing `path`
/// without allocating when it is already normalized.
pub fn normpath_cow(path: &str) -> std::borrow::Cow<'_, str> {
    if path == "/" {
        return std::borrow::Cow::Borrowed(path);
    }
    if let Some(rest) = path.strip_prefix('/') {
        if !rest.ends_with('/')
            && rest
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
        {
            return std::borrow::Cow::Borrowed(path);
        }
    }
    std::borrow::Cow::Owned(collapse_path(path))
}

/// Normalize archive path like Python `SQLiteIndex.normpath`.
pub fn normpath(path: &str) -> String {
    normpath_cow(path).into_owned()
}

/// Query path normalization (Python `_query_normpath`).
pub fn query_normpath(path: &str) -> String {
    let input = if path.starts_with("../") {
        path.to_string()
    } else {
        format!("/{}", path.trim_start_matches('/'))
    };
    let collapsed = collapse_path(&input);
    if collapsed.is_empty() {
        "/".into()
    } else if collapsed.starts_with('/') {
        collapsed
    } else {
        format!("/{collapsed}")
    }
}

fn collapse_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".into()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normpath_basics() {
        assert_eq!(normpath("foo"), "/foo");
        assert_eq!(normpath("/foo/"), "/foo");
        assert_eq!(normpath("/foo/./bar"), "/foo/bar");
        assert_eq!(normpath("/"), "/");
        assert_eq!(normpath(""), "/");
    }

    /// Regression: `normpath_cow` must borrow already-normalized paths with zero
    /// allocations while matching `normpath` on every unnormalized form.
    #[test]
    fn regression_normpath_cow_borrows_normalized_and_matches_normpath() {
        use std::borrow::Cow;
        for already in ["/", "/a", "/a/b/c", "/a/.hidden", "/a/..foo", "/foo.bar"] {
            let cow = normpath_cow(already);
            assert!(
                matches!(cow, Cow::Borrowed(_)),
                "expected Borrowed for {already:?}"
            );
            assert_eq!(cow.as_ref(), normpath(already));
        }
        for dirty in [
            "",
            "foo",
            "foo/bar",
            "//",
            "/foo/",
            "/foo//bar",
            "/foo/./bar",
            "/foo/../bar",
            "/.",
            "/..",
            "../a/b",
        ] {
            let cow = normpath_cow(dirty);
            assert!(matches!(cow, Cow::Owned(_)), "expected Owned for {dirty:?}");
            assert_eq!(cow.as_ref(), normpath(dirty));
        }
    }

    /// Regression: non-circular differential check verifying `normpath_cow`
    /// matches the original `format!("/{}", path.trim_start_matches('/'))` +
    /// stack-collapse oracle across edge cases, generated paths, and non-ASCII UTF-8.
    #[test]
    fn regression_normpath_cow_matches_legacy_oracle() {
        use std::borrow::Cow;

        fn legacy_oracle(path: &str) -> String {
            let trimmed = format!("/{}", path.trim_start_matches('/'));
            let mut parts: Vec<&str> = Vec::new();
            for part in trimmed.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    other => parts.push(other),
                }
            }
            if parts.is_empty() {
                "/".into()
            } else {
                format!("/{}", parts.join("/"))
            }
        }

        let check = |input: &str| {
            let expected = legacy_oracle(input);
            let actual = normpath_cow(input);
            assert_eq!(actual.as_ref(), expected, "mismatch for input {input:?}");
            if input == expected {
                assert!(
                    matches!(actual, Cow::Borrowed(_)),
                    "expected Cow::Borrowed for normalized input {input:?}"
                );
            } else {
                assert!(
                    matches!(actual, Cow::Owned(_)),
                    "expected Cow::Owned for unnormalized input {input:?}"
                );
            }
        };

        for case in [
            "",
            "/",
            "//",
            "///",
            ".",
            "..",
            "...",
            "/.",
            "/..",
            "/...",
            "/a/..",
            "/a/../..",
            "/a/b/../../..",
            "./a/./b/",
            "../a/../b",
            "/a//b",
            "/a///b///",
            "/a/b/",
            "/a/b/c/.",
            "/a/b/c/..",
            "/a/.hidden/..dots/file.txt",
            "a/b/c",
            "/café/../日本語//файл/",
            "/café/日本語/файл",
            "café/./日本語/..",
            "/日本語/./../café///файл/.",
        ] {
            check(case);
        }

        // Exhaustive generated combinations of prefixes, segments, and suffixes.
        let prefixes = ["", "/", "//", "///"];
        let segs = ["", ".", "..", "...", "a", "café", "日本語", "файл"];
        let suffixes = ["", "/", "//"];
        for p in prefixes {
            for s1 in segs {
                for suf in suffixes {
                    let candidate = format!("{p}{s1}{suf}");
                    check(&candidate);
                }
                for s2 in segs {
                    for suf in suffixes {
                        let candidate = format!("{p}{s1}/{s2}{suf}");
                        check(&candidate);
                    }
                    for s3 in ["", ".", "..", "b", "файл"] {
                        let candidate = format!("{p}{s1}/{s2}/{s3}");
                        check(&candidate);
                    }
                }
            }
        }
    }

    #[test]
    fn read_exact_or_short_assembles_one_byte_reads() {
        struct OneByte(std::io::Cursor<&'static [u8]>);
        impl Read for OneByte {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                self.0.read(&mut buf[..1])
            }
        }
        let mut r = OneByte(std::io::Cursor::new(b"abcd"));
        let mut buf = [0u8; 4];
        let n = read_exact_or_short(&mut r, &mut buf).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&buf, b"abcd");
    }

    /// Regression: packaged builds joined the public DHT/tracker swarm without
    /// the user asking because the default policy was `auto`.
    #[test]
    fn regression_torrent_swarm_default_never() {
        assert_eq!(TorrentSwarmPolicy::default(), TorrentSwarmPolicy::Never);
        assert_eq!(
            OpenOptions::default().torrent_swarm,
            TorrentSwarmPolicy::Never
        );
        for (text, policy) in [
            ("auto", TorrentSwarmPolicy::Auto),
            ("always", TorrentSwarmPolicy::Always),
            ("lan", TorrentSwarmPolicy::Lan),
            ("never", TorrentSwarmPolicy::Never),
        ] {
            assert_eq!(text.parse::<TorrentSwarmPolicy>(), Ok(policy));
        }
        assert!("public".parse::<TorrentSwarmPolicy>().is_err());
    }

    #[test]
    fn parallelization_plain_int() {
        let p = ParallelizationSpec::parse("8").unwrap();
        assert_eq!(p.default, 8);
        assert_eq!(p.threads_for("bzip2"), 8);
        assert_eq!(p.threads_for("gzip"), 8);

        let z = ParallelizationSpec::parse("0").unwrap();
        assert_eq!(z.default, ParallelizationSpec::cpu_count());
        assert!(z.default >= 1);

        let one = ParallelizationSpec::parse("1").unwrap();
        assert_eq!(one.default, 1);
    }

    #[test]
    fn parallelization_backend_matrix() {
        let p = ParallelizationSpec::parse("bzip2:4,gzip:2").unwrap();
        assert_eq!(p.threads_for("bzip2"), 4);
        assert_eq!(p.threads_for("GZIP"), 2); // case-insensitive
                                              // No explicit default → CPU count (Python semantics)
        assert_eq!(p.default, ParallelizationSpec::cpu_count());
        assert_eq!(p.threads_for("xz"), ParallelizationSpec::cpu_count());

        let p2 = ParallelizationSpec::parse(":1,bzip2:0,rapidgzip-gzip:2").unwrap();
        assert_eq!(p2.default, 1);
        assert_eq!(p2.threads_for("bzip2"), ParallelizationSpec::cpu_count());
        assert_eq!(p2.threads_for("rapidgzip-gzip"), 2);
        assert_eq!(p2.threads_for("unknown"), 1);
    }

    #[test]
    fn parallelization_from_u32() {
        let p: ParallelizationSpec = 4u32.into();
        assert_eq!(p.default_threads(), 4);
        let z: ParallelizationSpec = 0u32.into();
        assert_eq!(z.default_threads(), ParallelizationSpec::cpu_count());
    }

    #[test]
    fn parallelization_invalid() {
        assert!(ParallelizationSpec::parse("bzip2").is_err());
        assert!(ParallelizationSpec::parse("bzip2:x").is_err());
        assert!(ParallelizationSpec::parse("gzip:-1").is_err());
    }

    #[test]
    fn open_options_threads_for() {
        let opts = OpenOptions {
            parallelization: ParallelizationSpec::parse("bzip2:3,:2").unwrap(),
            ..OpenOptions::default()
        };
        assert_eq!(opts.threads_for("bzip2"), 3);
        assert_eq!(opts.threads_for("zstd"), 2);
    }

    #[test]
    fn open_options_debug_redacts_passwords() {
        let opts = OpenOptions {
            passwords: vec!["s3cret-bytes".into(), "also-secret".into()],
            ..OpenOptions::default()
        };
        let debug = format!("{opts:?}");
        assert!(
            !debug.contains("s3cret-bytes"),
            "password bytes leaked in Debug: {debug}"
        );
        assert!(
            !debug.contains("also-secret"),
            "password bytes leaked in Debug: {debug}"
        );
        assert!(
            debug.contains("passwords: [redacted 2]"),
            "expected redacted password count: {debug}"
        );
    }

    /// Regression: default list_dirents derives from list_mode with size=0;
    /// backends without an extent implementation must not opt into passthrough.
    #[test]
    fn regression_default_list_dirents_size_zero() {
        struct Dummy;
        impl MountSource for Dummy {
            fn list(&self, path: &str) -> Option<ListResult> {
                if path != "/" {
                    return None;
                }
                let mut m = BTreeMap::new();
                m.insert(
                    "a".into(),
                    FileInfo {
                        size: 99,
                        mtime: 0.0,
                        mode: 0o100644,
                        linkname: String::new(),
                        uid: 0,
                        gid: 0,
                        userdata: Vec::new(),
                    },
                );
                Some(ListResult::Infos(m))
            }
            fn lookup(&self, _path: &str, _file_version: i32) -> Option<FileInfo> {
                None
            }
            fn open(
                &self,
                _file_info: &FileInfo,
                _buffering: i32,
            ) -> io::Result<Box<dyn ArchiveRead>> {
                Err(io::Error::other("no"))
            }
            fn is_immutable(&self) -> bool {
                true
            }
        }
        assert!(Dummy.backing_extent(&create_root_file_info()).is_none());
        assert!(!Dummy.supports_backing_extents());
        let dents = Dummy.list_dirents("/").expect("dirents");
        assert_eq!(dents.len(), 1);
        assert_eq!(dents[0].name, "a");
        assert_eq!(dents[0].mode, 0o100644);
        assert_eq!(dents[0].size, 0, "default list_dirents size is 0");
    }

    #[test]
    fn inode_attr_cookie_from_file_info_copies_scalars() {
        let fi = FileInfo {
            size: 42,
            mtime: 1.5,
            mode: 0o100644,
            linkname: "ignored-link".into(),
            uid: 7,
            gid: 9,
            userdata: vec![UserData::Other("overlay:/x".into())],
        };
        let c = InodeAttrCookie::from_file_info(&fi);
        assert_eq!(c.size, 42);
        assert_eq!(c.mtime, 1.5);
        assert_eq!(c.mode, 0o100644);
        assert_eq!(c.uid, 7);
        assert_eq!(c.gid, 9);
        assert_eq!(c.flags, 0, "flags stay unused; not an overlay/open key");
    }

    #[test]
    fn effective_ids_and_root_file_info() {
        let fi = create_root_file_info();
        assert_eq!(fi.uid, effective_uid());
        assert_eq!(fi.gid, effective_gid());
        assert_eq!(fi.mode & S_IFMT, S_IFDIR);
        #[cfg(not(unix))]
        {
            assert_eq!(effective_uid(), 0);
            assert_eq!(effective_gid(), 0);
        }
        #[cfg(unix)]
        unsafe {
            assert_eq!(effective_uid(), libc::geteuid());
            assert_eq!(effective_gid(), libc::getegid());
        }
    }

    #[test]
    fn s_if_bits_are_posix() {
        assert_eq!(S_IFDIR, 0o4_0000);
        assert_eq!(S_IFREG, 0o10_0000);
        assert_eq!(S_IFLNK, 0o12_0000);
        assert_eq!(S_IFMT, 0o17_0000);
    }

    /// Regression: Windows hosts have no geteuid; metadata helpers must not
    /// use unix-only MetadataExt in portable code.
    #[test]
    fn metadata_helpers_from_temp_file() {
        let p = std::env::temp_dir().join(format!(
            "ratarmount-core-mtime-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&p, b"hi").unwrap();
        let meta = std::fs::metadata(&p).unwrap();
        let secs = metadata_mtime_secs(&meta);
        assert!(secs >= 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(secs, meta.mtime());
            assert_eq!(metadata_mtime_nsec(&meta), meta.mtime_nsec());
            assert_eq!(metadata_uid(&meta), meta.uid());
            assert_eq!(metadata_gid(&meta), meta.gid());
            assert_eq!(metadata_mode(&meta), meta.mode());
        }
        #[cfg(not(unix))]
        {
            assert_eq!(metadata_uid(&meta), 0);
            assert_eq!(metadata_gid(&meta), 0);
            assert_eq!(metadata_mode(&meta) & S_IFMT, S_IFREG);
        }
        let link = p.with_extension("alias");
        let other = p.with_extension("other");
        std::fs::hard_link(&p, &link).unwrap();
        std::fs::write(&other, b"other").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(metadata_file_id(&meta), Some((meta.dev(), meta.ino())));
            assert_eq!(
                metadata_file_id(&meta),
                metadata_file_id(&std::fs::metadata(&link).unwrap())
            );
            assert_ne!(
                metadata_file_id(&meta),
                metadata_file_id(&std::fs::metadata(&other).unwrap())
            );
            assert!(set_file_mode(&p, 0o440).unwrap());
            assert_eq!(
                metadata_mode(&std::fs::metadata(&p).unwrap()) & 0o777,
                0o440
            );
        }
        #[cfg(not(unix))]
        {
            assert_eq!(metadata_file_id(&meta), None);
            assert!(!set_file_mode(&p, 0o440).unwrap());
        }
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(other).unwrap();
        assert_eq!(meta.len(), 2);
        let _ = std::fs::remove_file(&p);
    }
}
