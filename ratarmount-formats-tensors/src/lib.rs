#![forbid(unused_macros)]
#![cfg_attr(not(internal_read_inventory), allow(unfulfilled_lint_expectations))]

//! Read-only safetensors and GGUF v2/v3 mounts with SQLite listings and stenciled
//! tensor ranges. Nested readers are retained in place, without a temporary body.

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ratarmount_compress::{SeekRead, StenciledFile};
use ratarmount_core::{
    BackingExtent, CheapDirent, CheapSearchHit, FileInfo, ListModeResult, ListResult, MountSource,
    OpenOptions, UserData,
};
use ratarmount_index::{FileRow, IndexError, NestedBodyFingerprint, SqliteIndex};
use serde_json::{json, Value};
use thiserror::Error;

mod gguf;
mod manifest;
mod safetensors;
pub use manifest::{
    build_manifest, compile_expert_pattern, write_jsonl, ExpertPattern, Manifest, ManifestOptions,
    ManifestRow, Role,
};
#[cfg(test)]
mod manifest_tests;
#[cfg(test)]
mod tests;

pub const BACKEND_NAME: &str = "TensorsMountSource";
/// Compile-time header budget for either format (100 MiB). Tensor payloads are
/// never included in this budget or read while building the file table.
pub const MAX_HEADER_SIZE: u64 = 100 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum TensorsError {
    #[error(transparent)]
    Index(#[from] IndexError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, TensorsError>;

fn invalid(message: impl Into<String>) -> TensorsError {
    TensorsError::Invalid(message.into())
}

fn checked_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| invalid("tensor offset overflow"))
}

fn elements(shape: &[u64]) -> Result<u64> {
    if shape.contains(&0) {
        return Ok(0);
    }
    shape.iter().try_fold(1u64, |n, &d| {
        n.checked_mul(d)
            .ok_or_else(|| invalid("tensor shape overflow"))
    })
}

pub(crate) enum Layout {
    Safetensors {
        dtype: String,
        shape: Vec<u64>,
        size_checked: bool,
    },
    Gguf {
        ty: u32,
        dims: Vec<u64>,
    },
}

struct Tensor {
    name: String,
    offset: u64,
    size: u64,
    sidecar: Value,
    layout: Layout,
}

struct Parsed {
    tensors: Vec<Tensor>,
    metadata: Value,
    raw_header: Option<(u64, u64)>,
}

fn parse<R: Read + Seek>(reader: &mut R, size: u64) -> Result<Parsed> {
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    reader.seek(SeekFrom::Start(0))?;
    if &magic == b"GGUF" || &magic == b"FUGG" {
        gguf::parse(reader, size)
    } else {
        safetensors::parse(reader, size)
    }
}

pub(crate) fn parse_layout<R: Read + Seek>(reader: &mut R, size: u64) -> Result<Parsed> {
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    reader.seek(SeekFrom::Start(0))?;
    if &magic == b"GGUF" || &magic == b"FUGG" {
        gguf::parse_layout(reader, size)
    } else {
        safetensors::parse_layout(reader, size)
    }
}

/// File reader with a private logical cursor and no shared seek state or lock.
struct PositionalFile {
    file: Arc<File>,
    position: u64,
}

impl PositionalFile {
    fn read_at(&self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_at(buf, self.position)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            // seek_read changes the OS cursor, but every reader supplies its
            // own offset and never relies on that shared cursor.
            self.file.seek_read(buf, self.position)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = buf;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "positional file reads are unavailable on this platform",
            ))
        }
    }
}

impl Read for PositionalFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.read_at(buf)?;
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for PositionalFile {
    fn seek(&mut self, seek: SeekFrom) -> io::Result<u64> {
        let (base, offset) = match seek {
            SeekFrom::Start(n) => (n, 0),
            SeekFrom::Current(n) => (self.position, n),
            SeekFrom::End(n) => (self.file.metadata()?.len(), n),
        };
        self.position = base
            .checked_add_signed(offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid tensor seek"))?;
        Ok(self.position)
    }
}

struct SharedReader(Mutex<Box<dyn SeekRead>>);

struct PositionedReader {
    shared: Arc<SharedReader>,
    position: u64,
}

impl Read for PositionedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut reader = self
            .shared
            .0
            .lock()
            .map_err(|_| io::Error::other("tensor reader poisoned"))?;
        reader.seek(SeekFrom::Start(self.position))?;
        let n = reader.read(buf)?;
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for PositionedReader {
    fn seek(&mut self, seek: SeekFrom) -> io::Result<u64> {
        let position = match seek {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::Current(n) => i128::from(self.position) + i128::from(n),
            SeekFrom::End(n) => {
                let mut reader = self
                    .shared
                    .0
                    .lock()
                    .map_err(|_| io::Error::other("tensor reader poisoned"))?;
                i128::from(reader.seek(SeekFrom::End(0))?) + i128::from(n)
            }
        };
        self.position = u64::try_from(position)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tensor seek"))?;
        Ok(self.position)
    }
}

enum Backend {
    Path(Arc<File>),
    Shared(Arc<SharedReader>),
}

pub struct TensorsMountSource {
    backend: Backend,
    index: SqliteIndex,
}

impl TensorsMountSource {
    pub fn open(
        archive_path: impl AsRef<Path>,
        index_path: Option<&Path>,
        options: &OpenOptions,
        product_version: &str,
        recreate: bool,
    ) -> Result<Self> {
        let path = archive_path.as_ref();
        let ip = (!options.index_in_memory && !options.index_compact_only).then(|| {
            index_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_index_path(path))
        });
        let existing_index = if !recreate && !options.clear_index_cache {
            if options.read_only_index {
                if let Some(ip) = &ip {
                    let index = Self::existing(ip, options)?;
                    index.check_tarstats_matches_archive(path)?;
                    Some(index)
                } else {
                    None
                }
            } else if let Some(ip) = &ip {
                Self::existing(ip, options)
                    .ok()
                    .filter(|index| index.check_tarstats_matches_archive(path).is_ok())
            } else {
                None
            }
        } else {
            None
        };
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0369-M01","item":"<ratarmount_formats_tensors::TensorsMountSource>::open","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let mut reader = File::open(path)?;
        let index = if let Some(index) = existing_index {
            index
        } else {
            let size = reader.metadata()?.len();
            let parsed = parse(&mut reader, size)?;
            let index = build_index(parsed, ip.as_deref(), options, product_version)?;
            index.store_tarstats_for_path(path)?;
            index.commit_write()?;
            index.into_read_only()?
        };
        Ok(Self {
            backend: Backend::Path(Arc::new(reader)),
            index,
        })
    }

    /// Same call shape as AR: `None` uses a memory/compact index; `Some` allows
    /// durable SQLite reuse, verified using the shared nested-body fingerprint.
    /// The label is virtual and is never opened as a host filesystem path.
    pub fn open_from_reader<R: Read + Seek + Send + 'static>(
        mut reader: R,
        _archive_label: impl AsRef<Path>,
        index_path: Option<&Path>,
        options: &OpenOptions,
        product_version: &str,
    ) -> Result<Self> {
        let size = reader.seek(SeekFrom::End(0))?;
        let ip = index_path.filter(|_| !options.index_in_memory && !options.index_compact_only);
        let fingerprint = if ip.is_some() {
            Some(serde_json::to_string(
                &NestedBodyFingerprint::from_seekable_body(&mut reader, size)?,
            )?)
        } else {
            None
        };
        let existing = if let Some(path) =
            ip.filter(|_| options.read_only_index && !options.clear_index_cache)
        {
            let index = Self::existing(path, options)?;
            if index.metadata()?.get("tensorReaderFingerprint") != fingerprint.as_ref() {
                return Err(invalid("prepared tensor reader index fingerprint mismatch; --no-recreate-index forbids rebuilding"));
            }
            Some(index)
        } else if !options.clear_index_cache {
            ip.and_then(|ip| Self::existing(ip, options).ok())
                .filter(|idx| {
                    idx.metadata()
                        .ok()
                        .and_then(|m| m.get("tensorReaderFingerprint").cloned())
                        == fingerprint
                })
        } else {
            None
        };
        let index = if let Some(index) = existing {
            index
        } else {
            let parsed = parse(&mut reader, size)?;
            let index = build_index(parsed, ip, options, product_version)?;
            index.store_metadata_key_value(
                "tarstats",
                &json!({"st_size":size,"st_mtime":0,"st_mtime_ns":0}).to_string(),
            )?;
            if let Some(fp) = fingerprint {
                index.store_metadata_key_value("tensorReaderFingerprint", &fp)?;
            }
            index.commit_write()?;
            index.into_read_only()?
        };
        Ok(Self {
            backend: Backend::Shared(Arc::new(SharedReader(Mutex::new(Box::new(reader))))),
            index,
        })
    }

    fn existing(path: &Path, options: &OpenOptions) -> Result<SqliteIndex> {
        let index = SqliteIndex::open_read_only_for_open(path, options)?;
        index.check_backend_name(BACKEND_NAME)?;
        if index.metadata()?.get("tensorSchema").map(String::as_str) != Some("1") {
            return Err(invalid("unsupported tensor index schema"));
        }
        Ok(index)
    }
}

/// Dots separate components. Percent encoding leaves only ASCII letters,
/// digits, `_` and `-` literal; empty components use the reserved `%EMPTY`.
/// Consequently generated `.json` and `.tensor` suffixes cannot be input names.
/// Reserve `__metadata__` and `__header__` components by escaping their first
/// underscore, so tensor sidecars cannot replace the generated root JSON files.
fn tensor_path(name: &str) -> String {
    name.split('.')
        .map(|part| {
            if part.is_empty() {
                return "%EMPTY".to_string();
            }
            if matches!(part, "__metadata__" | "__header__") {
                return format!("%5F{}", &part[1..]);
            }
            let mut encoded = String::new();
            for byte in part.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') {
                    encoded.push(char::from(byte));
                } else {
                    use std::fmt::Write;
                    write!(&mut encoded, "%{byte:02X}").expect("write to String");
                }
            }
            encoded
        })
        .collect::<Vec<_>>()
        .join("/")
}

const INDEX_BATCH_SIZE: usize = 4096;

fn build_index(
    mut parsed: Parsed,
    path: Option<&Path>,
    options: &OpenOptions,
    version: &str,
) -> Result<SqliteIndex> {
    parsed.tensors.sort_by(|a, b| a.name.cmp(&b.name));
    let tensor_paths: Vec<String> = parsed
        .tensors
        .iter()
        .map(|t| tensor_path(&t.name))
        .collect();
    {
        let mut unique = HashSet::with_capacity(tensor_paths.len());
        for p in &tensor_paths {
            if !unique.insert(p.as_str()) {
                return Err(invalid("duplicate tensor name"));
            }
        }
    }
    let mut directories = BTreeSet::new();
    for path in &tensor_paths {
        for (i, _) in path.match_indices('/') {
            directories.insert(&path[..i]);
        }
    }
    // Sweep ranges once; mark every participant without a quadratic overlap list.
    let mut order: Vec<_> = (0..parsed.tensors.len())
        .filter(|&i| parsed.tensors[i].size > 0)
        .collect();
    order.sort_by_key(|&i| parsed.tensors[i].offset);
    let mut furthest: Option<(u64, usize)> = None;
    let mut overlaps = vec![false; parsed.tensors.len()];
    for i in order {
        let t = &parsed.tensors[i];
        let end = checked_add(t.offset, t.size)?;
        if let Some((max_end, j)) = furthest {
            if t.offset < max_end {
                overlaps[i] = true;
                overlaps[j] = true;
            }
        }
        if furthest.is_none_or(|(max_end, _)| end > max_end) {
            furthest = Some((end, i));
        }
    }
    let index = SqliteIndex::create_writable_for_open(path, options)?;
    index.begin_write()?;
    let mut batch = Vec::with_capacity(
        (directories.len() + parsed.tensors.len() * 2 + 2).min(INDEX_BATCH_SIZE),
    );
    let push_row = |batch: &mut Vec<FileRow>, row: FileRow| -> Result<()> {
        batch.push(row);
        if batch.len() >= INDEX_BATCH_SIZE {
            index.insert_files_batch(batch)?;
            batch.clear();
        }
        Ok(())
    };
    // Every intermediate component needs its own directory row: readdir of the
    // parent and path-walking lookups (FUSE resolves `/layer/0/weight` one
    // component at a time) only see rows, never implied prefixes. Without these
    // a standalone mount listed just the root JSON files. BTreeSet order puts
    // parents before children.
    for &directory in &directories {
        push_row(&mut batch, directory_row(directory))?;
    }
    for (i, (tensor, raw_path)) in parsed
        .tensors
        .iter_mut()
        .zip(tensor_paths.iter())
        .enumerate()
    {
        let suffixed;
        let path: &str = if directories.contains(raw_path.as_str()) {
            suffixed = format!("{raw_path}.tensor");
            &suffixed
        } else {
            raw_path.as_str()
        };
        tensor.sidecar["name"] = json!(tensor.name);
        tensor.sidecar["path"] = json!(path);
        tensor.sidecar["overlapping"] = json!(overlaps[i]);
        push_row(
            &mut batch,
            file_row(path, tensor.offset, tensor.size, String::new())?,
        )?;
        let sidecar = serde_json::to_string_pretty(&tensor.sidecar)?;
        let sidecar_len = sidecar.len() as u64;
        push_row(
            &mut batch,
            file_row(&format!("{path}.json"), 0, sidecar_len, sidecar)?,
        )?;
    }
    let metadata = serde_json::to_string_pretty(&parsed.metadata)?;
    let metadata_len = metadata.len() as u64;
    push_row(
        &mut batch,
        file_row("__metadata__.json", 0, metadata_len, metadata)?,
    )?;
    if let Some((offset, size)) = parsed.raw_header {
        push_row(
            &mut batch,
            file_row("__header__.json", offset, size, String::new())?,
        )?;
    }
    if !batch.is_empty() {
        index.insert_files_batch(&batch)?;
    }
    index.store_versions(version)?;
    index.store_metadata_key_value("backendName", BACKEND_NAME)?;
    index.store_metadata_key_value("tensorSchema", "1")?;
    Ok(index)
}

/// Split `a/b/c` into the SQLite `path` column (`/a/b`, or empty at the root) and `name`.
fn split_parent(full: &str) -> (String, &str) {
    let (path, name) = full.rsplit_once('/').unwrap_or(("", full));
    let path = if path.is_empty() {
        String::new()
    } else {
        format!("/{path}")
    };
    (path, name)
}

/// A generated, read-only directory row for one tensor path prefix.
fn directory_row(full: &str) -> FileRow {
    let (path, name) = split_parent(full);
    FileRow::new(
        path,
        name,
        0,
        0,
        0,
        0.0,
        (ratarmount_core::S_IFDIR | 0o555) as i64,
        0,
        "",
        0,
        0,
        false,
        false,
        true,
        0,
    )
}

fn file_row(full: &str, offset: u64, size: u64, inline: String) -> Result<FileRow> {
    let (path, name) = split_parent(full);
    let offset =
        i64::try_from(offset).map_err(|_| invalid("tensor offset exceeds SQLite range"))?;
    let size = i64::try_from(size).map_err(|_| invalid("tensor size exceeds SQLite range"))?;
    let is_generated = !inline.is_empty();
    Ok(FileRow::new(
        path,
        name,
        offset,
        offset,
        size,
        0.0,
        (ratarmount_core::S_IFREG | 0o444) as i64,
        0,
        inline,
        0,
        0,
        false,
        false,
        is_generated,
        0,
    ))
}

impl MountSource for TensorsMountSource {
    fn list(&self, path: &str) -> Option<ListResult> {
        self.index.list(path).ok().flatten().map(ListResult::Infos)
    }
    fn list_mode(&self, path: &str) -> Option<ListModeResult> {
        self.index
            .list_mode(path)
            .ok()
            .flatten()
            .map(ListModeResult::Modes)
    }
    fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        self.index.list_dirents(path).ok().flatten().map(|rows| {
            rows.into_iter()
                .map(|d| CheapDirent {
                    name: d.name,
                    mode: d.mode,
                    size: d.size,
                })
                .collect()
        })
    }
    fn search_cheap(&self, pattern: &str) -> Option<Vec<CheapSearchHit>> {
        if pattern.starts_with("fts:") {
            None
        } else {
            self.index.search_cheap(pattern).ok()
        }
    }
    fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo> {
        self.index.lookup(path, file_version).ok().flatten()
    }
    fn open(
        &self,
        file_info: &FileInfo,
        _buffering: i32,
    ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        if ratarmount_core::is_dir_mode(file_info.mode) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot read tensor directory",
            ));
        }
        if !file_info.linkname.is_empty() {
            return Ok(Box::new(Cursor::new(
                file_info.linkname.clone().into_bytes(),
            )));
        }
        let offset = file_info
            .userdata
            .iter()
            .rev()
            .find_map(|ud| match ud {
                UserData::Tar(t) => Some(t.offset),
                _ => None,
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing tensor userdata")
            })?;
        let regions = vec![(offset, file_info.size)];
        match &self.backend {
            Backend::Path(file) => Ok(Box::new(StenciledFile::new(
                PositionalFile {
                    file: Arc::clone(file),
                    position: 0,
                },
                regions,
            ))),
            Backend::Shared(shared) => Ok(Box::new(StenciledFile::new(
                PositionedReader {
                    shared: Arc::clone(shared),
                    position: 0,
                },
                regions,
            ))),
        }
    }
    fn supports_backing_extents(&self) -> bool {
        matches!(self.backend, Backend::Path(_))
    }
    fn backing_extent(&self, fi: &FileInfo) -> Option<BackingExtent> {
        let Backend::Path(file) = &self.backend else {
            return None;
        };
        if fi.mode & ratarmount_core::S_IFMT != ratarmount_core::S_IFREG || !fi.linkname.is_empty()
        {
            return None;
        }
        let ud = fi.userdata.iter().rev().find_map(|ud| match ud {
            UserData::Tar(t) => Some(t),
            _ => None,
        })?;
        if ud.issparse || ud.isgenerated || ud.recursiondepth != 0 || ud.offsetheader.is_none() {
            return None;
        }
        let meta = file.metadata().ok()?;
        if !meta.is_file() || ud.offset.checked_add(fi.size)? > meta.len() {
            return None;
        }
        Some(BackingExtent {
            file: {
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-R6-TENSORS-EXTENT","item":"<ratarmount_formats_tensors::TensorsMountSource as ratarmount_core::MountSource<ratarmount_formats_tensors::TensorsMountSource>>::backing_extent","disposition":"residual","reason":"long-lived tensor backend and backing-extent owner","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"try_clone duplicates the already-held tensor archive descriptor; it opens no pathname."}}"###
                )]
                let __inventory_value_0 = file.as_ref().try_clone();
                __inventory_value_0
            }
            .ok()?,
            offset: ud.offset,
            len: fi.size,
        })
    }
    fn is_immutable(&self) -> bool {
        true
    }
}

pub fn default_index_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".index.sqlite");
    PathBuf::from(name)
}

/// Bounded structural sniff; opening always performs full validation.
pub fn looks_like_safetensors(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("safetensors"))
    {
        return true;
    }
    {
#[expect(clippy::disallowed_methods, reason = r###"internal-read:v1 {"id":"IR-B0371-M01","item":"ratarmount_formats_tensors::looks_like_safetensors","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###)]
let __inventory_value_0 = File::open(path);
__inventory_value_0
}
        .ok()
        .is_some_and(|mut reader| looks_like_safetensors_reader(&mut reader))
}

/// Reader sniff rewinds to zero, like factory magic dispatch.
pub fn looks_like_safetensors_reader<R: Read + Seek>(reader: &mut R) -> bool {
    let sniff = || -> io::Result<bool> {
        reader.seek(SeekFrom::Start(0))?;
        let mut length = [0; 8];
        reader.read_exact(&mut length)?;
        let n = u64::from_le_bytes(length);
        let mut first = [0];
        reader.read_exact(&mut first)?;
        let size = reader.seek(SeekFrom::End(0))?;
        Ok(n > 1 && n <= MAX_HEADER_SIZE && n <= size.saturating_sub(8) && first[0] == b'{')
    }();
    let rewound = reader.seek(SeekFrom::Start(0)).is_ok();
    sniff.unwrap_or(false) && rewound
}

pub fn looks_like_gguf(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("gguf"))
    {
        return true;
    }
    {
#[expect(clippy::disallowed_methods, reason = r###"internal-read:v1 {"id":"IR-B0372-M01","item":"ratarmount_formats_tensors::looks_like_gguf","disposition":"residual","reason":"archive/format backend or probe reader of a mounted base; broader backend migration is excluded and SQLAR's own probes do not protect earlier probes","family":"factory-and-format-readers","issue":"#196","category":"factory-and-format-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###)]
let __inventory_value_0 = File::open(path);
__inventory_value_0
}.ok().is_some_and(|mut reader| {
        let mut magic = [0; 4];
        reader.read_exact(&mut magic).is_ok() && matches!(&magic, b"GGUF" | b"FUGG")
    })
}
