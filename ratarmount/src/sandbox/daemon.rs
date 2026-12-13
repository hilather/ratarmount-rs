use super::lowers;
use super::process::{self, MountState, Mounter, ProcessMounter, SpawnSpec};
use super::protocol::*;
use super::requests::{self, RequestLog, Status};
use ratarmount_compositing::LowerLayerRecord;
use ratarmount_session::factory;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, ApiError>;

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new("invalid_request", message)
}

/// An `io` error that names its step and path: no sandbox error is a bare io
/// error (Keystone note (1)).
pub(super) fn io_error(step: &str, path: &Path, error: impl std::fmt::Display) -> ApiError {
    ApiError::new("io", format!("{step}: {}: {error}", path.display()))
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.len() > 128
        || !name
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err(invalid("names must start with an ASCII letter/digit, then letters, digits, dot, underscore or hyphen (max 128)"));
    }
    Ok(())
}

pub(super) fn private_dir(path: &Path) -> Result<()> {
    {
        let __inventory_condition_1232 = {
            #[expect(
                clippy::disallowed_types,
                reason = r###"internal-read:v1 {"id":"IR-E0133-T01","item":"ratarmount::sandbox::daemon::private_dir","disposition":"support","category":"builder-type-support","reason":"Builder type support: Construct the sandbox private-directory builder.","creation":{"policy":"none","basis":"This is a type/import reference; it acquires no file or directory."}}"###
            )]
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-E0133-M01","item":"ratarmount::sandbox::daemon::private_dir","disposition":"support","category":"creation-builder","reason":"Construct the sandbox private-directory builder.","creation":{"policy":"none","basis":"The builder constructor opens nothing; create and post-creation ownership/private-mode checks are separate."}}"###
            )]
            let mut __inventory_value_0 = fs::DirBuilder::new();
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-E0134-M01","item":"ratarmount::sandbox::daemon::private_dir","disposition":"output-owner","category":"sandbox-state-directory","reason":"Create an owned private sandbox directory or validate an existing one.","creation":{"policy":"private-directory","basis":"DirBuilder requests 0700; symlink_metadata then requires a real directory owned by euid with no group/other permissions."}}"###
            )]
            let __inventory_value_1 = __inventory_value_0.mode(0o700).create(path);
            __inventory_value_1
        };
        match __inventory_condition_1232 {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(ApiError::new(
            "unsafe_path",
            format!(
                "{} must be an owned, private directory (0700), not a symlink",
                path.display()
            ),
        ));
    }
    Ok(())
}

// Explicitly unlock on every exit, including failed socket/supervisor setup.
// Closing alone leaves a concurrently forked child's copy holding the lock.
pub fn lock(path: &Path) -> Result<ratarmount_core::held_lock::HeldLock> {
    let file = {
        #[expect(
            clippy::disallowed_types,
            reason = r###"internal-read:v1 {"id":"IR-B0106-T01","item":"ratarmount::sandbox::daemon::lock","disposition":"support","mode_policy":"unchanged-from-e6ca64e","category":"builder-type-support","reason":"Builder type support: Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"none","basis":"This is a type/import reference; it acquires no file or directory."}}"###
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0106-M01","item":"ratarmount::sandbox::daemon::lock","disposition":"support","mode_policy":"unchanged-from-e6ca64e","category":"builder-setup","reason":"Prepare the builder for this item's separately reviewed open/create leaf.","creation":{"policy":"none","basis":"Builder construction/setup only; the separate open/create leaf owns pathname acquisition and permissions."},"supports_disposition":"output-owner","baseline_reason":"Preserve this reviewed output acquisition and its existing permissions."}"###
        )]
        let mut __inventory_value_0 = fs::OpenOptions::new();
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-E0135-M01","item":"ratarmount::sandbox::daemon::lock","disposition":"output-owner","category":"runtime-lock","reason":"Permit creating the sandbox daemon lock while preserving an existing lock inode.","creation":{"policy":"create-or-open","basis":"The lock uses 0600, NOFOLLOW/CLOEXEC and truncate(false); owner/type/mode/nlink checks run on the acquired descriptor."}}"###
        )]
        let __inventory_value_1 = __inventory_value_0.read(true).write(true).create(true);
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0106-M02","item":"ratarmount::sandbox::daemon::lock","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
        )]
        let __inventory_value_2 = __inventory_value_1
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path);
        __inventory_value_2
    }?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err(ApiError::new(
            "unsafe_path",
            "lock must be a private, owned regular file",
        ));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(ApiError::new(
            "in_use",
            "socket or state directory already in use",
        ));
    }
    let held = ratarmount_core::held_lock::HeldLock::new(file, "sandbox state");
    #[cfg(test)]
    AFTER_STATE_LOCK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook(held.file());
        }
    });
    Ok(held)
}

#[cfg(test)]
type StateLockHook = std::cell::RefCell<Option<Box<dyn FnOnce(&File)>>>;

#[cfg(test)]
thread_local! {
    static AFTER_STATE_LOCK: StateLockHook = const { std::cell::RefCell::new(None) };
}

pub struct SocketGuard {
    pub listener: UnixListener,
    path: PathBuf,
    inode: u64,
    _lock: ratarmount_core::held_lock::HeldLock,
}

impl SocketGuard {
    pub fn bind(path: &Path) -> Result<Self> {
        super::inspection::validate_socket_path(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let meta = fs::metadata(parent)?;
        // A sticky directory (e.g. /tmp) also prevents another uid replacing our socket.
        // libc::S_ISVTX is u16 on macOS and u32 on Linux; the bit value is the same.
        const STICKY_BIT: u32 = 0o1000;
        if !meta.is_dir()
            || (meta.mode() & 0o022 != 0 && meta.mode() & STICKY_BIT == 0)
            || (meta.uid() != unsafe { libc::geteuid() }
                && !(meta.uid() == 0 && meta.mode() & STICKY_BIT != 0))
        {
            return Err(ApiError::new(
                "unsafe_path",
                "socket parent must not be writable by other users unless sticky",
            ));
        }
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let guard = lock(Path::new(&lock_name))?;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                check_socket_metadata(&meta, unsafe { libc::geteuid() })?;
                if socket_alive(path)? {
                    return Err(ApiError::new("in_use", "socket already has a listener"));
                }
                fs::remove_file(path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        // Bind under a restrictive umask; never expose a permissive socket before chmod.
        // This runs before the daemon creates any threads.
        let old = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        unsafe {
            libc::umask(old);
        }
        let listener = bound?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let inode = fs::symlink_metadata(path)?.ino();
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path: path.into(),
            inode,
            _lock: guard,
        })
    }
}

#[cfg(target_os = "linux")]
fn socket_alive(path: &Path) -> io::Result<bool> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in address.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0107-M01","item":"ratarmount::sandbox::daemon::socket_alive","disposition":"out-of-family","category":"runtime-resource-or-descriptor-handoff","reason":"socket descriptor probe","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            &address as *const _ as *const libc::sockaddr,
            length as libc::socklen_t,
        )
    } == 0
    {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ECONNREFUSED | libc::ENOENT) => Ok(false),
        // A full listen backlog is still a live socket, never grounds to unlink it.
        Some(libc::EAGAIN | libc::EINPROGRESS) => Ok(true),
        _ => Err(error),
    }
}

#[cfg(not(target_os = "linux"))]
fn socket_alive(path: &Path) -> io::Result<bool> {
    match UnixStream::connect(path) {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

pub fn check_socket_metadata(meta: &fs::Metadata, uid: u32) -> Result<()> {
    if !meta.file_type().is_socket() || meta.uid() != uid {
        return Err(ApiError::new(
            "unsafe_path",
            "existing socket path must be an owned socket, never a symlink or regular file",
        ));
    }
    Ok(())
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    bases: BTreeMap<String, Base>,
}

fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().expect("state path has parent");
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0108-M01","item":"ratarmount::sandbox::daemon::atomic_json","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
    )]
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut file, value).map_err(|e| invalid(e.to_string()))?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| ApiError::from(e.error))?;
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0109-M01","item":"ratarmount::sandbox::daemon::atomic_json","disposition":"out-of-family","category":"directory-handle-or-durability","reason":"directory handle opened only to fsync a directory entry","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Test-only deterministic attempt IDs: each drawn directory is renamed to the
/// next queued name, else to the next `attempt-NNNNNN`. The production draw and
/// its reviewed statement are unchanged.
#[cfg(test)]
#[derive(Default)]
pub struct TestIds {
    pub queue: std::collections::VecDeque<String>,
    pub next: u32,
}

/// Cached read-only `MountBundle` for a single-file archive base (no binds or
/// recursion), invalidated whenever the source file or any prepared artifact's
/// `(dev, ino, len, mtime, ctime)` metadata changes.
#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileStamp {
    fn of_regular_file(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
}

const MAX_CACHED_BASES: usize = 32;

struct CachedBase {
    source_path: PathBuf,
    source_stamp: FileStamp,
    artifacts: Vec<(PathBuf, FileStamp)>,
    bundle: factory::MountBundle,
    last_used: u64,
}

impl CachedBase {
    fn still_valid(&self) -> bool {
        FileStamp::of_regular_file(&self.source_path).as_ref() == Some(&self.source_stamp)
            && self
                .artifacts
                .iter()
                .all(|(path, stamp)| FileStamp::of_regular_file(path).as_ref() == Some(stamp))
    }
}

pub struct Supervisor<M: Mounter> {
    pub root: PathBuf,
    pub mounter: M,
    pub attempts: BTreeMap<String, Attempt>,
    bases: BTreeMap<String, Base>,
    cached_bases: BTreeMap<String, CachedBase>,
    cached_base_tick: u64,
    ram_root: Option<PathBuf>,
    max_attempts: usize,
    pub(super) timeout: Duration,
    pub stopping: bool,
    pub requests: RequestLog,
    /// Layered attempts: `None` from before the spawn until the re-check once
    /// mounted passes (an attempt a failed rollback kept stays `None`), then
    /// the layers its child composed. Plain attempts have no entry.
    pub taken_lowers: BTreeMap<String, Option<Vec<LowerLayerRecord>>>,
    /// Decoded bytes the bundle lowers of one `new` share
    /// (`lowers::MAX_BUNDLE_DECODED_BYTES`; tests lower it).
    pub lower_decode_budget: u64,
    /// What R1c-1 keeps per live attempt (§5.7): its instance and plan,
    /// written before its spawn, and its finalize state. `destroy` removes
    /// it with the attempt, so an ID drawn again starts clean.
    pub attempt_state: BTreeMap<String, AttemptState>,
    /// Keys of the attempt instances (OS-seeded) and a counter that only
    /// increases: an instance is never derived from an ID, a time or an
    /// inode number.
    instance_keys: std::collections::hash_map::RandomState,
    instance_counter: u64,
    /// Devices a failed fsync of step S poisoned (§5.6):
    /// every later finalize that would sync anything there answers `io`
    /// until a restart. Never persisted.
    pub poisoned: std::collections::BTreeSet<u64>,
    /// Served retained attempts, by ID.
    pub retained: BTreeMap<String, super::retained::RetainedEntry>,
    pub retained_log: super::retained::RetainedLog,
    /// Names found under `retained/` at start without a live record: kept,
    /// never entered or served.
    pub bare_retained: std::collections::BTreeSet<String>,
    /// `--max-retained` (set after `open`; `retained::MAX_RETAINED` by default).
    pub max_retained: usize,
    #[cfg(test)]
    pub test_ids: Option<TestIds>,
    #[cfg(test)]
    pub seams: super::finalize::Seams,
    _lock: ratarmount_core::held_lock::HeldLock,
}

/// What the supervisor keeps per live attempt ID (R1c-1 §5.7).
#[derive(Default)]
pub struct AttemptState {
    /// 32 lowercase hex digits drawn at `new`; with the ID it names one
    /// attempt (ruling 5).
    pub instance: String,
    /// Created with `retain`: a successful finalize commits it to `retained/`.
    pub retain: bool,
    /// Created with a journal (`attempts/ID/journal.jsonl`).
    pub journal: bool,
    /// The IDs whose `retained/<ID>/overlay` it took as lowers, in order.
    pub over: Vec<String>,
    pub finalize: FinalizeState,
}

/// A finalize's progress across its tries (§5.4).
#[derive(Default)]
pub struct FinalizeState {
    pub progress: super::finalize::FinalizeProgress,
    /// The first `bytes_written` measurement.
    pub bytes_written: Option<u64>,
    /// The last `erofs_denied` read while the child served.
    pub erofs_denied: Option<u64>,
    /// The stop answered `Detaching`: a retry checks the child once.
    pub detaching: bool,
    /// The journal-shutdown refusal of step 4b, answered to every retry.
    pub journal_failure: Option<String>,
    /// The report of a finalized attempt.
    pub report: Option<Value>,
}

/// Consecutive reserved attempt-ID draws before a `new` gives up (§5.6).
const RESERVED_DRAWS: usize = 16;

impl<M: Mounter> Supervisor<M> {
    pub fn open(root: &Path, max_attempts: usize, timeout: Duration, mounter: M) -> Result<Self> {
        private_dir(root)?;
        let root = fs::canonicalize(root)?;
        if root.to_str().is_none() {
            return Err(invalid("state path must be UTF-8"));
        }
        let guard = lock(&root.join("daemon.lock"))?;
        private_dir(&root.join("attempts"))?;
        private_dir(&root.join("indexes"))?;
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0110-M01","item":"<ratarmount::sandbox::daemon::Supervisor<T0>>::open","disposition":"out-of-family","category":"structured-control-record","reason":"sandbox supervisor/run state or attempt log","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let bases = match fs::read(root.join("bases.json")) {
            Ok(bytes) => {
                let state: State = serde_json::from_slice(&bytes)
                    .map_err(|e| invalid(format!("invalid persisted bases: {e}")))?;
                if state.version != VERSION {
                    return Err(ApiError::new(
                        "unsupported_version",
                        "unsupported state version",
                    ));
                }
                for (name, base) in &state.bases {
                    validate_name(name)?;
                    if name != &base.name {
                        return Err(invalid("base key/name mismatch"));
                    }
                    validate_base(base, &root.join("indexes").join(name))?;
                }
                state.bases
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0111-M01","item":"<ratarmount::sandbox::daemon::Supervisor<T0>>::open","disposition":"out-of-family","category":"structured-control-record","reason":"sandbox supervisor/run state or attempt log","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let ram_root: Option<PathBuf> = match fs::read(root.join("ram-root.json")) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if let Some(ram) = &ram_root {
            if ram.file_name() != Some(std::ffi::OsStr::new(&ram_name(&root))) {
                return Err(ApiError::new(
                    "unsafe_path",
                    "RAM state directory name does not match state identity",
                ));
            }
            if ram.exists() {
                private_dir(ram)?;
                verify_tmpfs(ram)?;
            }
        }
        // Refusals of the request log come before reconcile touches attempts.
        let requests = RequestLog::open(&root, requests::limits())?;
        // Then `retained/` and its log, also before reconcile, which never
        // enters `retained/`.
        let (retained_log, bare_retained) = Self::open_retained(&root)?;
        let mut supervisor = Self {
            root,
            mounter,
            attempts: BTreeMap::new(),
            bases,
            cached_bases: BTreeMap::new(),
            cached_base_tick: 0,
            ram_root,
            max_attempts,
            timeout,
            stopping: false,
            requests,
            taken_lowers: BTreeMap::new(),
            lower_decode_budget: lowers::MAX_BUNDLE_DECODED_BYTES,
            attempt_state: BTreeMap::new(),
            instance_keys: Default::default(),
            instance_counter: 0,
            poisoned: Default::default(),
            retained: BTreeMap::new(),
            retained_log,
            bare_retained,
            max_retained: super::retained::MAX_RETAINED,
            #[cfg(test)]
            test_ids: None,
            #[cfg(test)]
            seams: super::retained::TEST_STARTUP_SEAMS
                .with(|seams| seams.take().unwrap_or_default()),
            _lock: guard,
        };
        supervisor.restore_retained();
        supervisor.reconcile()?;
        // Every attempt is gone now; only a retained attempt's target still
        // exists: its finalize records stay pinned (approval note (a)). A live
        // record pins its ID and instance; a bare name every instance.
        supervisor.requests.set_pins(requests::Pins {
            targets: supervisor
                .retained_log
                .live_ids()
                .filter_map(|id| supervisor.retained_log.live(id))
                .map(|record| requests::Target {
                    id: record.id.clone(),
                    instance: record.instance.clone(),
                })
                .collect(),
            ids: supervisor.bare_retained.iter().cloned().collect(),
        });
        // Every attempt is gone now, so a request a restart cut off is resolved.
        supervisor.requests.resolve_interrupted()?;
        Ok(supervisor)
    }

    /// A fresh attempt instance (ruling 5): 32 lowercase hex digits from two
    /// hashes, under the supervisor's OS-seeded keys, of a counter that only
    /// increases.
    fn draw_instance(&mut self) -> String {
        use std::hash::BuildHasher;
        self.instance_counter += 1;
        let counter = self.instance_counter;
        format!(
            "{:016x}{:016x}",
            self.instance_keys.hash_one((counter, 0u8)),
            self.instance_keys.hash_one((counter, 1u8))
        )
    }

    /// The target of the live attempt `id`, if it is one.
    pub(super) fn attempt_target(&self, id: &str) -> Option<requests::Target> {
        self.attempts.get(id)?;
        self.attempt_state.get(id).map(|state| requests::Target {
            id: id.into(),
            instance: state.instance.clone(),
        })
    }

    /// Ruling 7: finalize and retain run on Linux only. `serve` refuses to
    /// start elsewhere already; this guards in-process callers.
    pub(super) fn platform_rule(&self) -> Result<()> {
        #[cfg(test)]
        let linux = cfg!(target_os = "linux") && !self.seams.not_linux;
        #[cfg(not(test))]
        let linux = cfg!(target_os = "linux");
        if linux {
            Ok(())
        } else {
            Err(invalid(
                "finalize and retain are supported on Linux only; the sandbox supervisor is Linux only",
            ))
        }
    }

    #[cfg(test)]
    fn test_attempt_dir(&mut self, dir: PathBuf) -> PathBuf {
        let Some(ids) = &mut self.test_ids else {
            return dir;
        };
        let name = ids.queue.pop_front().unwrap_or_else(|| {
            ids.next += 1;
            format!("attempt-{:06}", ids.next)
        });
        let renamed = dir.with_file_name(name);
        assert!(
            fs::symlink_metadata(&renamed).is_err(),
            "test attempt ID {} already exists",
            renamed.display()
        );
        fs::rename(&dir, &renamed).unwrap();
        renamed
    }

    pub(super) fn indexes(&self, base: &str) -> PathBuf {
        self.root.join("indexes").join(base)
    }

    fn save(&self) -> Result<()> {
        atomic_json(
            &self.root.join("bases.json"),
            &State {
                version: VERSION,
                bases: self.bases.clone(),
            },
        )
    }

    fn reconcile(&mut self) -> Result<()> {
        // No PID adoption: never signal a persisted pid that may now be reused.
        for entry in fs::read_dir(self.root.join("attempts"))? {
            let entry = entry?;
            let id = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid("non-UTF-8 attempt directory"))?;
            validate_name(&id)?;
            private_dir(&entry.path())?;
            let path = entry.path().join("mnt");
            if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_dir()) {
                return Err(invalid("unsafe stale mountpoint"));
            }
            self.mounter.cleanup(&path)?;
            // Through descriptors: a sealed attempt has no write bits.
            crate::overlay_pack::remove_tree(&entry.path())
                .map_err(|e| io_error("reconcile: removing a stale attempt", &entry.path(), e))?;
        }
        if let Some(ram) = &self.ram_root {
            if ram.exists() {
                // All FUSE mounts are gone before any RAM overlay is removed.
                for entry in fs::read_dir(ram)? {
                    let entry = entry?;
                    let id = entry
                        .file_name()
                        .into_string()
                        .map_err(|_| invalid("invalid RAM attempt name"))?;
                    validate_name(&id)?;
                    private_dir(&entry.path())?;
                    crate::overlay_pack::remove_tree(&entry.path()).map_err(|e| {
                        io_error("reconcile: removing a stale RAM overlay", &entry.path(), e)
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Polls `starting` and `ready` attempts only: a `crashed` one stays
    /// crashed, and `finalizing` and `finalized` ones belong to finalize.
    /// Uses `Mounter::poll_all` so `ProcessMounter` takes at most one mount-table
    /// snapshot per sweep instead of reading `/proc/self/mountinfo` per attempt.
    pub fn supervise(&mut self) {
        let states = {
            let active: Vec<&Attempt> = self
                .attempts
                .values()
                .filter(|attempt| matches!(attempt.status.as_str(), "starting" | "ready"))
                .collect();
            if active.is_empty() {
                return;
            }
            self.mounter.poll_all(&active)
        };
        for (attempt, state) in self
            .attempts
            .values_mut()
            .filter(|attempt| matches!(attempt.status.as_str(), "starting" | "ready"))
            .zip(states)
        {
            match state {
                Ok(MountState::Ready) => attempt.status = "ready".into(),
                Ok(MountState::Starting) if attempt.status == "starting" => {}
                _ => attempt.status = "crashed".into(),
            }
        }
    }

    /// Runs a v1 operation, or for a v2 one the same v1 operation; a v2 `new`
    /// with a `request_id` goes through the request-ID layer (§5.3), and every
    /// v2 `new` passes its `lowers`, `journal` and `retain` on: without them,
    /// and without a `request_id`, it is a v1 `new`.
    pub fn handle(&mut self, operation: impl Into<Op>) -> Result<Value> {
        self.supervise();
        let operation = match operation.into() {
            Op::V1(operation) => operation,
            Op::V2(OperationV2::Finalize {
                id,
                pack,
                request_id,
            }) => return self.finalize(id, pack, request_id),
            Op::V2(
                operation @ OperationV2::New {
                    request_id: Some(_),
                    ..
                },
            ) => return self.new_with_request_id(operation),
            Op::V2(OperationV2::New {
                base,
                count,
                overlay,
                quota,
                readonly_globs,
                request_id: None,
                lowers,
                journal,
                retain,
                overlay_durability,
            }) => {
                return self
                    .new_attempts(
                        &base,
                        count,
                        overlay,
                        quota,
                        readonly_globs,
                        &lowers,
                        journal.as_ref(),
                        retain,
                        overlay_durability,
                        None,
                    )
                    .map(|(_, result)| result)
                    .map_err(|failed| failed.error)
            }
            Op::V2(OperationV2::List { base, all: true }) => return self.list_all(base),
            Op::V2(operation) => operation.into_v1(),
        };
        match operation {
            Operation::CreateBase {
                name,
                source,
                options,
            } => {
                let mut base = Base {
                    name,
                    source,
                    options,
                };
                let indexes = self.indexes(&base.name);
                validate_base(&base, &indexes)?;
                base.source = absolute_source(&base.source)?;
                for bind in &mut base.options.binds {
                    let parsed: ratarmount_compositing::SourceBind =
                        bind.parse().map_err(invalid)?;
                    *bind = format!("{}={}", parsed.mount_path, absolute_source(&parsed.source)?);
                }
                if self.bases.contains_key(&base.name) {
                    return Err(ApiError::new(
                        "already_exists",
                        "base already exists; choose a new name",
                    ));
                }
                check_base_source_kind(&base)?;
                private_dir(&indexes)?;
                self.mounter.prepare(&base, &indexes, self.timeout)?;
                self.bases.insert(base.name.clone(), base.clone());
                if let Err(e) = self.save() {
                    self.bases.remove(&base.name);
                    return Err(e);
                }
                Ok(json!(base))
            }
            Operation::New {
                base,
                count,
                overlay,
                quota,
                readonly_globs,
            } => self
                .new_attempts(
                    &base,
                    count,
                    overlay,
                    quota,
                    readonly_globs,
                    &[],
                    None,
                    false,
                    OverlayDurability::Full,
                    None,
                )
                .map(|(_, result)| result)
                .map_err(|failed| failed.error),
            Operation::List { base } => {
                if let Some(name) = &base {
                    self.base(name)?;
                }
                Ok(json!(self
                    .attempts
                    .values()
                    .filter(|a| base.as_ref().is_none_or(|b| b == &a.base))
                    .collect::<Vec<_>>()))
            }
            Operation::Diff { id, git } => {
                let (attempt, lowers) = self.served(&id)?;
                // A layered attempt is rendered against base + lowers, never
                // against the bare base (§5.5).
                let layers = match lowers {
                    None => Vec::new(),
                    Some(None) => {
                        return Err(ApiError::new(
                            "diff_failed",
                            format!("lower stack of attempt {id} was never verified; destroy it"),
                        ))
                    }
                    Some(Some(records)) => lowers::recorded_layers(&records)
                        .map_err(|e| ApiError::new("diff_failed", e))?,
                };
                let deleted = self.mounter.deleted_paths(&attempt)?;
                if deleted.is_none() {
                    super::inspection::check_offline_durability(&attempt.overlay_dir)
                        .map_err(|e| ApiError::new("diff_failed", e.to_string()))?;
                }
                let base = self.base(&attempt.base)?.clone();
                let indexes = self.indexes(&base.name);
                // A finalized or retained attempt is read offline, after its
                // base was classified and gated (which writes nothing), as
                // the CLI `diff` gates (R1c-1 §5.7).
                let (_keep, source) = if matches!(attempt.status.as_str(), "finalized" | "retained")
                {
                    let classified = super::finalize::classify_supervised(&base, &indexes)
                        .map_err(|e| ApiError::new("base_open_failed", e))?;
                    let recorded =
                        ratarmount_compositing::OverlayMeta::read_no_recovery(&attempt.overlay_dir)
                            .map_err(|e| ApiError::new("diff_failed", e.to_string()))?;
                    crate::overlay_cmd::gate_base(
                        &attempt.overlay_dir,
                        recorded.as_ref(),
                        &classified,
                        &crate::overlay_cmd::BaseIdentityArgs::default(),
                    )
                    .map_err(|e| ApiError::new("diff_failed", e))?;
                    let source = classified.source();
                    (Some(classified), source)
                } else {
                    (None, self.open_base_cached(&base, &indexes)?)
                };
                let composed = crate::MountLowerStack::compose_layers(source, &layers)
                    .map_err(|e| ApiError::new("diff_failed", e.to_string()))?;
                let patch = crate::diff::render_source(
                    &crate::diff::DiffArgs {
                        directory: attempt.overlay_dir.clone(),
                        git,
                        ..Default::default()
                    },
                    composed,
                    deleted,
                )
                .map_err(|e| ApiError::new("diff_failed", e))?;
                let mut response = serde_json::Map::new();
                ratarmount_compositing::overlay_changes::json_bytes(&mut response, "patch", &patch);
                Ok(serde_json::Value::Object(response))
            }
            Operation::Stats { id } => {
                let (attempt, _) = self.served(&id)?;
                let deleted = self.mounter.deleted_paths(&attempt)?;
                if deleted.is_none() {
                    super::inspection::check_offline_durability(&attempt.overlay_dir)
                        .map_err(|e| ApiError::new("stats_failed", e.to_string()))?;
                }
                let stats = if let Some(deleted) = deleted {
                    // Named, never a bare io error (Keystone note (1)).
                    let usage = ratarmount_compositing::OverlayUsage::scan(&attempt.overlay_dir)
                        .map_err(|e| {
                            io_error(
                                &format!("stats of attempt {id}: scanning its overlay"),
                                &attempt.overlay_dir,
                                e,
                            )
                        })?;
                    crate::overlay_stats::render(
                        ratarmount_compositing::OverlayStats {
                            usage,
                            files_deleted: deleted.len() as u64,
                        },
                        true,
                    )
                } else {
                    crate::overlay_stats::run(&crate::overlay_stats::StatsArgs {
                        directory: attempt.overlay_dir,
                        json: true,
                    })
                    .map_err(|e| ApiError::new("stats_failed", e))?
                };
                serde_json::from_str(&stats).map_err(|e| invalid(e.to_string()))
            }
            Operation::Destroy { id, base } => {
                match (id, base) {
                    (Some(id), None) => {
                        self.destroy(&id)?;
                    }
                    (None, Some(name)) => {
                        self.base(&name)?;
                        let ids: Vec<_> = self
                            .attempts
                            .values()
                            .filter(|a| a.base == name)
                            .map(|a| a.id.clone())
                            .collect();
                        self.destroy_many(&ids, true)?;
                    }
                    _ => return Err(invalid("destroy requires exactly one of id or base")),
                }
                Ok(json!({"destroyed": true}))
            }
            Operation::Shutdown => {
                self.cached_bases.clear();
                self.destroy_all()?;
                self.stopping = true;
                Ok(json!({"shutdown": true}))
            }
        }
    }

    /// The request-ID layer of a v2 `new` (§5.3), serial under `daemon.lock`.
    /// An ID is bound to the body it first arrived with for as long as its
    /// record lives: another body is `idempotency_conflict` in every state,
    /// `done` and `failed` answer what they stored without doing anything, and
    /// a `retryable` record or a new ID runs, with `running` logged first.
    fn new_with_request_id(&mut self, operation: OperationV2) -> Result<Value> {
        let OperationV2::New {
            base,
            count,
            overlay,
            quota,
            readonly_globs,
            request_id: Some(id),
            lowers,
            journal,
            retain,
            overlay_durability,
        } = &operation
        else {
            unreachable!("only a v2 new with a request_id is routed here");
        };
        // Ruling 7, before anything is looked up or recorded: it needs only
        // the request body.
        if *retain {
            self.platform_rule()?;
        }
        // A malformed ID is refused before anything is recorded.
        validate_name(id).map_err(|_| {
            invalid("request_id must start with an ASCII letter or digit, then letters, digits, dot, underscore or hyphen (max 128)")
        })?;
        let hash = requests::op_hash(&operation);
        match self.requests.lookup(id) {
            Some((_, recorded)) if recorded != hash => {
                return Err(ApiError::new(
                    "idempotency_conflict",
                    "request_id was first used with another request body; use a new request_id",
                ))
            }
            Some((Status::Done | Status::Failed, _)) => return self.requests.stored(id),
            // A record stays running only while the log is Broken.
            Some((Status::Running, _)) => return Err(self.requests.unavailable()),
            Some((Status::Retryable, _)) | None => {}
        }
        self.requests.begin(id, &hash)?;
        let outcome = self.new_attempts(
            base,
            *count,
            *overlay,
            *quota,
            readonly_globs.clone(),
            lowers,
            journal.as_ref(),
            *retain,
            *overlay_durability,
            Some((id, &hash)),
        );
        self.requests.finish(id, &hash, outcome)
    }

    /// Refuses with `capacity`, before any attempt exists, a batch whose future
    /// `done` line would pass the per-record cap (§5.5 preflight). The line is
    /// measured by serializing it with the real state and RAM paths and
    /// placeholder IDs of the drawn IDs' fixed length, so escapes count.
    fn record_preflight(
        &self,
        (id, op_hash): (&str, &str),
        name: &str,
        count: usize,
        ram: Option<&Path>,
    ) -> Result<()> {
        const PLACEHOLDER: &str = "attempt-000000";
        let dir = self.root.join("attempts").join(PLACEHOLDER);
        let attempt = Attempt {
            id: PLACEHOLDER.into(),
            base: name.into(),
            path: dir.join("mnt"),
            overlay_dir: ram.map_or_else(|| dir.join("overlay"), |p| p.join(PLACEHOLDER)),
            status: "ready".into(),
        };
        let line = requests::done_line(
            id,
            op_hash,
            &vec![attempt.id.clone(); count],
            &json!(vec![attempt; count]),
        );
        let cap = self.requests.limits().record_bytes();
        if line.len() as u64 > cap {
            return Err(ApiError::new(
                "capacity",
                format!(
                    "the request record would take {} bytes, over its {cap}-byte cap; use a smaller count or shorter state and RAM paths",
                    line.len()
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn base(&self, name: &str) -> Result<&Base> {
        self.bases
            .get(name)
            .ok_or_else(|| ApiError::new("not_found", "unknown base"))
    }
    pub(super) fn attempt(&self, id: &str) -> Result<&Attempt> {
        self.attempts
            .get(id)
            .ok_or_else(|| ApiError::new("not_found", "unknown attempt"))
    }

    fn ram_root(&mut self) -> Result<PathBuf> {
        if let Some(root) = &self.ram_root {
            private_dir(root)?;
            verify_tmpfs(root)?;
            return Ok(root.clone());
        }
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        for parent in std::iter::once(PathBuf::from("/dev/shm")).chain(runtime) {
            if verify_tmpfs(&parent).is_err() {
                continue;
            }
            let root = fs::canonicalize(parent)?.join(ram_name(&self.root));
            match private_dir(&root) {
                Ok(()) => {}
                Err(error) if error.code == "io" => continue,
                Err(error) => return Err(error),
            }
            atomic_json(&self.root.join("ram-root.json"), &root)?;
            self.ram_root = Some(root.clone());
            return Ok(root);
        }
        Err(ApiError::new(
            "unsupported",
            "no writable tmpfs; choose disk overlays",
        ))
    }

    /// Starts a batch. With a `request` (its ID and `op_hash`) the future
    /// `done` line is measured first. Success returns the batch's attempt IDs
    /// with the result; an error returns the IDs its failed rollback kept, in
    /// structured form, besides naming them in the unchanged v1 message.
    /// `lowers` are validated before anything exists and re-checked once every
    /// child is ready (§5.2–§5.4); a `journal` goes to `attempts/ID/journal.jsonl`.
    #[allow(clippy::too_many_arguments)]
    fn new_attempts(
        &mut self,
        name: &str,
        count: usize,
        overlay: Overlay,
        quota: Option<u64>,
        readonly: Vec<String>,
        lowers: &[String],
        journal: Option<&JournalSpec>,
        retain: bool,
        durability: OverlayDurability,
        request: Option<(&str, &str)>,
    ) -> requests::Outcome {
        if retain {
            // Ruling 7: before anything is resolved (an ID-less `new`).
            self.platform_rule()?;
        }
        let base = self.base(name)?.clone();
        if count == 0 || count > self.max_attempts.saturating_sub(self.attempts.len()) {
            return Err(ApiError::new(
                "capacity",
                "count must be positive and fit --max-attempts (including crashed attempts)",
            )
            .into());
        }
        // Attempt policy can only tighten the base policy.
        let quota = match (base.options.quota, quota) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let readonly: Vec<_> = base
            .options
            .readonly_globs
            .iter()
            .cloned()
            .chain(readonly)
            .collect();
        ratarmount_compositing::ReadOnlyGlobs::with_allow(&readonly, &base.options.allow_globs)
            .map_err(|e| invalid(e.to_string()))?;
        let indexes = self.indexes(name);
        // R1c-1 §5.5: the scope, platform and durability rules of `retain`,
        // before any lower is read, the RAM root, any attempt directory or
        // child.
        if retain {
            self.retain_preflight(&base, overlay, count)?;
        }
        // Before the RAM root, any attempt directory or child (§5.2).
        let layered = if lowers.is_empty() {
            Vec::new()
        } else {
            lowers::validate(
                &base,
                lowers,
                &lowers::Roots {
                    state: &self.root,
                    ram: self.ram_root.as_deref(),
                    retained: &self.retained_lowers(),
                },
                self.lower_decode_budget,
            )?
        };
        // The retained attempts the stack names, by the paths requested
        // (ruling 3: never by digest).
        let over = self.over(&layered);
        let bundle_cache = if retain {
            self.retain_lower_preflight(&base, &layered, &over)?
        } else {
            None
        };
        let lower_paths: Vec<PathBuf> = layered.iter().map(|lower| lower.path.clone()).collect();
        // A relaxed attempt's flag goes through the parser too: before the
        // RAM root, any attempt directory or child.
        if !layered.is_empty() || journal.is_some() || !durability.is_full() {
            // The parser takes these, but no argv can carry them: spawning
            // the child would fail only once its attempt exists.
            let unspawnable = journal.and_then(|spec| {
                spec.exclude
                    .iter()
                    .find_map(|glob| process::unspawnable_exclude(glob).map(|why| (glob, why)))
            });
            if let Some((glob, why)) = unspawnable {
                return Err(invalid(format!(
                    "journal exclude glob {:?} {why}",
                    lowers::excerpt(glob, lowers::SHOWN_BYTES)
                ))
                .into());
            }
            let argv = journal.map_or(0, |spec| process::excludes_argv_bytes(&spec.exclude));
            if argv > process::MAX_EXCLUDE_ARGV_BYTES {
                return Err(invalid(format!(
                    "journal exclude globs take {argv} bytes of the child's arguments, more than {}",
                    process::MAX_EXCLUDE_ARGV_BYTES
                ))
                .into());
            }
            // The flags the child will get, through the mount CLI's parser.
            let probe = Path::new("/unused/journal.jsonl");
            check_spawn_args(
                &base,
                &indexes,
                &SpawnSpec {
                    quota,
                    readonly: &readonly,
                    lowers: &lower_paths,
                    bundle_cache: bundle_cache.as_deref(),
                    journal: journal.map(|spec| (probe, spec)),
                    durability,
                },
            )?;
        }
        let ram = match overlay {
            Overlay::Disk => None,
            Overlay::Tmpfs => Some(self.ram_root()?),
        };
        if let Some(request) = request {
            self.record_preflight(request, name, count, ram.as_deref())?;
        }
        let mut ids = Vec::new();
        let deadline = Instant::now() + self.timeout;
        let result = (|| {
            for _ in 0..count {
                if Instant::now() >= deadline {
                    return Err(ApiError::new("timeout", "attempt batch startup timed out"));
                }
                // tempfile avoids only names present in attempts/; an ID a
                // request record names is redrawn, so a replay never names
                // another request's attempt (§5.6).
                let mut reserved = 0;
                let dir = loop {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = r###"internal-read:v1 {"id":"IR-B0112-M01","item":"<ratarmount::sandbox::daemon::Supervisor<T0>>::new_attempts","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
                    )]
                    let dir = tempfile::Builder::new()
                        .prefix("attempt-")
                        .permissions(fs::Permissions::from_mode(0o700))
                        .tempdir_in(self.root.join("attempts"))?
                        .keep();
                    #[cfg(test)]
                    let dir = self.test_attempt_dir(dir);
                    let drawn = dir.file_name().and_then(|name| name.to_str());
                    // Also never an ID a retained record or name holds
                    // (R1c-1 §5.7).
                    if !drawn.is_some_and(|id| self.requests.is_reserved(id) || self.is_held(id)) {
                        break dir;
                    }
                    // Still empty, and never recorded as an attempt.
                    fs::remove_dir(&dir)?;
                    reserved += 1;
                    if reserved == RESERVED_DRAWS {
                        return Err(ApiError::new(
                            "io",
                            "could not allocate a unique attempt ID",
                        ));
                    }
                };
                let id = dir.file_name().unwrap().to_str().unwrap().to_owned();
                let attempt = Attempt {
                    id: id.clone(),
                    base: name.into(),
                    path: dir.join("mnt"),
                    overlay_dir: ram
                        .as_ref()
                        .map_or_else(|| dir.join("overlay"), |p| p.join(&id)),
                    status: "starting".into(),
                };
                // Record before spawning so partial batches and initialization errors clean up.
                ids.push(id.clone());
                if !layered.is_empty() {
                    self.taken_lowers.insert(id.clone(), None);
                }
                // The attempt's instance and plan, before its spawn; its
                // finalize records are never evicted while it exists.
                let instance = self.draw_instance();
                self.requests.pin(requests::Target {
                    id: id.clone(),
                    instance: instance.clone(),
                });
                self.attempt_state.insert(
                    id.clone(),
                    AttemptState {
                        instance,
                        retain,
                        journal: journal.is_some(),
                        over: over.clone(),
                        finalize: Default::default(),
                    },
                );
                self.attempts.insert(id, attempt.clone());
                private_dir(&attempt.path)?;
                private_dir(&attempt.overlay_dir)?;
                // Outside the mountpoint and the overlay, for disk and tmpfs tops.
                let journal_path = dir.join("journal.jsonl");
                self.mounter.spawn(
                    &base,
                    &indexes,
                    &attempt,
                    &SpawnSpec {
                        quota,
                        readonly: &readonly,
                        lowers: &lower_paths,
                        bundle_cache: bundle_cache.as_deref(),
                        journal: journal.map(|spec| (journal_path.as_path(), spec)),
                        durability,
                    },
                )?;
            }
            let mut poll_delay = Duration::from_millis(1);
            loop {
                self.supervise();
                if let Some(id) = ids.iter().find(|id| self.attempts[*id].status == "crashed") {
                    let log = self.attempts[id].path.parent().unwrap().join("mount.log");
                    let mut diagnostic = String::new();
                    if let Ok(file) = {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = r###"internal-read:v1 {"id":"IR-B0113-M01","item":"<ratarmount::sandbox::daemon::Supervisor<T0>>::new_attempts","disposition":"out-of-family","category":"structured-control-record","reason":"sandbox supervisor/run state or attempt log","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
                        )]
                        let __inventory_value_0 = File::open(log);
                        __inventory_value_0
                    } {
                        let _ = file.take(8192).read_to_string(&mut diagnostic);
                    }
                    return Err(ApiError::new(
                        "mount_failed",
                        format!("attempt {id} exited or lost its mount during setup: {diagnostic}"),
                    ));
                }
                if ids.iter().all(|id| self.attempts[id].status == "ready") {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(ApiError::new(
                        "timeout",
                        "attempt mount readiness timed out",
                    ));
                }
                let step = process::next_poll_delay(&mut poll_delay).min(deadline - now);
                thread::sleep(step);
            }
            if !layered.is_empty() {
                self.recheck_lowers(&ids, &layered, deadline)?;
            }
            Ok(json!(ids
                .iter()
                .map(|id| &self.attempts[id])
                .collect::<Vec<_>>()))
        })();
        if let Err(mut error) = result {
            let mut retained = Vec::new();
            for id in &ids {
                if self.destroy(id).is_err() {
                    retained.push(id.clone());
                }
            }
            if !retained.is_empty() {
                error.message.push_str(&format!(
                    "; cleanup failed, retained attempts: {}",
                    retained.join(", ")
                ));
            }
            return Err(requests::BatchError {
                error,
                kept: retained,
            });
        }
        Ok((ids, result?))
    }

    /// Re-check once mounted (Keystone #3): after every child of a layered
    /// batch is ready, each reports the layers it took and what it composed is
    /// read again; both must equal `layered`, within the batch deadline. A
    /// step that completes after the deadline is a `timeout` like one that
    /// does not complete. SQLite metadata reads for shared lower paths are
    /// deduplicated across the batch.
    fn recheck_lowers(
        &mut self,
        ids: &[String],
        layered: &[lowers::Lower],
        deadline: Instant,
    ) -> Result<()> {
        let timed_out = || ApiError::new("timeout", "lower re-check timed out");
        let in_time = || {
            if Instant::now() >= deadline {
                Err(timed_out())
            } else {
                Ok(())
            }
        };
        let mut meta_cache: HashMap<PathBuf, BTreeMap<String, String>> = HashMap::new();
        for id in ids {
            in_time()?;
            let left = deadline.saturating_duration_since(Instant::now());
            let attempt = self.attempts[id].clone();
            let records = self
                .mounter
                .lower_layers(&attempt, left.min(Duration::from_secs(5)))
                .map_err(|error| {
                    if Instant::now() >= deadline {
                        timed_out()
                    } else {
                        // A reply of the wrong type is quoted by serde.
                        let message = format!(
                            "attempt {id}: cannot read the lower layers it mounted: {}",
                            error.message
                        );
                        ApiError::new(
                            "mount_failed",
                            lowers::excerpt(&message, lowers::MESSAGE_BYTES),
                        )
                    }
                })?;
            in_time()?;
            lowers::recheck_with_cache(id, layered, &records, &mut meta_cache)?;
            in_time()?;
            self.taken_lowers.insert(id.clone(), Some(records));
        }
        Ok(())
    }

    /// Cached read-only `MountSource` for single-file archive bases (no binds
    /// or recursion), revalidated by `(dev, ino, len, mtime, ctime)` of both
    /// the archive and its prepared artifacts before reuse. Captures the source
    /// stamp before and after opening to avoid TOCTOU caching of a mutated file,
    /// and bounds the cache to `MAX_CACHED_BASES` entries (LRU eviction).
    fn open_base_cached(
        &mut self,
        base: &Base,
        indexes: &Path,
    ) -> Result<Arc<dyn ratarmount_core::MountSource>> {
        let cacheable = base.options.binds.is_empty() && !base.options.recursive;
        if cacheable {
            if let Some(cached) = self.cached_bases.get_mut(&base.name) {
                if cached.still_valid() {
                    self.cached_base_tick = self.cached_base_tick.wrapping_add(1);
                    cached.last_used = self.cached_base_tick;
                    return Ok(Arc::clone(&cached.bundle.source));
                }
            }
            self.cached_bases.remove(&base.name);
        }
        let source_path = PathBuf::from(&base.source);
        let before_stamp = if cacheable {
            FileStamp::of_regular_file(&source_path)
        } else {
            None
        };
        let bundle = open_base(base, indexes)?;
        let source = Arc::clone(&bundle.source);
        if let Some(before) = before_stamp {
            let after = FileStamp::of_regular_file(&source_path);
            if after.as_ref() == Some(&before) {
                let artifacts: Option<Vec<(PathBuf, FileStamp)>> = bundle
                    .prepared_artifacts
                    .iter()
                    .map(|p| FileStamp::of_regular_file(p).map(|s| (p.clone(), s)))
                    .collect();
                if let Some(artifacts) = artifacts {
                    if !self.cached_bases.contains_key(&base.name)
                        && self.cached_bases.len() >= MAX_CACHED_BASES
                    {
                        if let Some(evict_key) = self
                            .cached_bases
                            .iter()
                            .min_by_key(|(_, entry)| entry.last_used)
                            .map(|(k, _)| k.clone())
                        {
                            self.cached_bases.remove(&evict_key);
                        }
                    }
                    self.cached_base_tick = self.cached_base_tick.wrapping_add(1);
                    self.cached_bases.insert(
                        base.name.clone(),
                        CachedBase {
                            source_path,
                            source_stamp: before,
                            artifacts,
                            bundle,
                            last_used: self.cached_base_tick,
                        },
                    );
                }
            }
        }
        Ok(source)
    }

    pub fn destroy(&mut self, id: &str) -> Result<()> {
        // A retained attempt, or an ID a retained record holds, is never
        // destroyed (R1c-1 §5.6).
        self.refuse_retained_destroy(id)?;
        let attempt = self.attempt(id)?.clone();
        self.mounter.cleanup(&attempt.path)?;
        let root = attempt.path.parent().expect("attempt root");
        // A RAM overlay lives outside the attempt root. Removal goes through
        // descriptors: a finalized (sealed) tree has no write bits.
        if !attempt.overlay_dir.starts_with(root) {
            crate::overlay_pack::remove_tree(&attempt.overlay_dir).map_err(|e| {
                io_error(
                    &format!("destroy of attempt {id}: removing its overlay"),
                    &attempt.overlay_dir,
                    e,
                )
            })?;
        }
        // The attempt root holds its journal.jsonl too.
        crate::overlay_pack::remove_tree(root)
            .map_err(|e| io_error(&format!("destroy of attempt {id}: removing it"), root, e))?;
        self.attempts.remove(id);
        self.taken_lowers.remove(id);
        if let Some(state) = self.attempt_state.remove(id) {
            self.requests.unpin(&requests::Target {
                id: id.into(),
                instance: state.instance,
            });
        }
        Ok(())
    }

    fn destroy_many(&mut self, ids: &[String], first_error: bool) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        if ids.len() == 1 {
            return self.destroy(&ids[0]);
        }
        let mut attempts = Vec::with_capacity(ids.len());
        let mut error = None;
        for id in ids {
            match self
                .refuse_retained_destroy(id)
                .and_then(|()| self.attempt(id).cloned())
            {
                Ok(attempt) => attempts.push(attempt),
                Err(err) => {
                    if first_error {
                        return Err(err);
                    }
                    error = Some(err);
                }
            }
        }
        let paths: Vec<&Path> = attempts.iter().map(|a| a.path.as_path()).collect();
        let cleaned = self.mounter.cleanup_many(&paths);
        // Remove attempt trees concurrently for every attempt whose mount cleanup succeeded.
        let results: Vec<Mutex<Result<()>>> = cleaned.into_iter().map(Mutex::new).collect();
        let workers = attempts.len().min(16);
        let next = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= attempts.len() {
                        break;
                    }
                    if results[idx].lock().unwrap().is_err() {
                        continue;
                    }
                    let attempt = &attempts[idx];
                    let id = &attempt.id;
                    let root = attempt.path.parent().expect("attempt root");
                    let removed = (|| -> Result<()> {
                        if !attempt.overlay_dir.starts_with(root) {
                            crate::overlay_pack::remove_tree(&attempt.overlay_dir).map_err(
                                |e| {
                                    io_error(
                                        &format!("destroy of attempt {id}: removing its overlay"),
                                        &attempt.overlay_dir,
                                        e,
                                    )
                                },
                            )?;
                        }
                        crate::overlay_pack::remove_tree(root).map_err(|e| {
                            io_error(&format!("destroy of attempt {id}: removing it"), root, e)
                        })?;
                        Ok(())
                    })();
                    if let Err(err) = removed {
                        *results[idx].lock().unwrap() = Err(err);
                    }
                });
            }
        });
        for (attempt, slot) in attempts.into_iter().zip(results) {
            match slot.into_inner().unwrap() {
                Ok(()) => {
                    self.attempts.remove(&attempt.id);
                    self.taken_lowers.remove(&attempt.id);
                    if let Some(state) = self.attempt_state.remove(&attempt.id) {
                        self.requests.unpin(&requests::Target {
                            id: attempt.id,
                            instance: state.instance,
                        });
                    }
                }
                Err(err) => {
                    if !first_error || error.is_none() {
                        error = Some(err);
                    }
                }
            }
        }
        error.map_or(Ok(()), Err)
    }

    pub fn destroy_all(&mut self) -> Result<()> {
        let ids: Vec<_> = self.attempts.keys().cloned().collect();
        self.destroy_many(&ids, false)
    }
}

fn ram_name(root: &Path) -> String {
    format!(
        "ratarmount-sandbox-{:x}",
        Sha256::digest(root.as_os_str().as_encoded_bytes())
    )
}

#[cfg(target_os = "linux")]
fn verify_tmpfs(path: &Path) -> Result<()> {
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|e| invalid(e.to_string()))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(name.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if stat.f_type != libc::TMPFS_MAGIC {
        return Err(ApiError::new("unsupported", "RAM overlay requires tmpfs"));
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn verify_tmpfs(_path: &Path) -> Result<()> {
    Err(ApiError::new("unsupported", "tmpfs overlays require Linux"))
}

/// The filesystem type (`fstatfs` `f_type`) of a descriptor, which
/// finalize's durability rule judges (R1c-1 §5.5, §5.6).
#[cfg(target_os = "linux")]
pub(super) fn fs_type(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<i64> {
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: fstatfs fills the zeroed struct for a live descriptor.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(fs_magic(stat.f_type as i64))
}

/// A filesystem magic from `statfs`'s `f_type`: its low 32 bits. On 32-bit
/// glibc `f_type` is an `i32`, so a magic with the top bit set (btrfs's
/// `0x9123683E`) arrives sign-extended. Only the Linux `fs_type` reads it.
#[allow(dead_code)]
pub(super) fn fs_magic(raw: i64) -> i64 {
    i64::from(raw as u32)
}
/// Off Linux the type is unknown, which the allowlist refuses (finalize is
/// Linux only, and refused before this is reached).
#[cfg(not(target_os = "linux"))]
pub(super) fn fs_type(_fd: std::os::fd::BorrowedFd<'_>) -> io::Result<i64> {
    Ok(super::finalize::UNKNOWN_FS)
}

fn absolute_source(source: &str) -> Result<String> {
    if ratarmount_formats_git::parse_git_url(source)
        .map_err(|e| invalid(e.to_string()))?
        .is_some()
    {
        return Ok(source.into());
    }
    // Probe only an ASCII scheme prefix: the legacy URL detector also slices
    // its input at byte seven for restic, which need not be a UTF-8 boundary.
    let remote = source
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("restic:"))
        || source.split_once("://").is_some_and(|(scheme, _)| {
            scheme.is_ascii() && ratarmount_remote::is_remote_url(&format!("{scheme}://"))
        });
    if Path::new(source).is_absolute() || remote {
        return Ok(source.into());
    }
    std::env::current_dir()?
        .join(source)
        .into_os_string()
        .into_string()
        .map_err(|_| invalid("source path must be UTF-8"))
}

/// Refuse special local sources before prepare can open them (and block on a
/// FIFO). Decode file URLs only for inspection, keeping the registered source.
fn check_base_source_kind(base: &Base) -> Result<()> {
    let source = &base.source;
    if ratarmount_formats_git::parse_git_url(source)
        .ok()
        .flatten()
        .is_some()
    {
        return Ok(());
    }
    let path = if source
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("file"))
    {
        let Some(path) = url::Url::parse(source)
            .ok()
            .and_then(|url| url.to_file_path().ok())
        else {
            return Ok(());
        };
        path
    } else {
        // Match absolute_source's scheme-only predicate: a joined local path
        // containing rclone+ must not be treated as a remote URL.
        let remote = source
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("restic:"))
            || source.split_once("://").is_some_and(|(scheme, _)| {
                scheme.is_ascii() && ratarmount_remote::is_remote_url(&format!("{scheme}://"))
            });
        if remote {
            return Ok(());
        }
        PathBuf::from(source)
    };
    // Leave stat failures to prepare, including missing inline Git revisions.
    if let Ok(meta) = fs::metadata(&path) {
        if let Some(kind) = super::finalize::special_source_kind(&meta) {
            return Err(invalid(format!(
                "base {} source {source} is a {kind}, neither a regular file nor a directory; create-base supports regular files and directories",
                base.name
            )));
        }
    }
    Ok(())
}

fn validate_base(base: &Base, indexes: &Path) -> Result<()> {
    validate_name(&base.name)?;
    if base.source.is_empty() || base.source.contains('\0') {
        return Err(invalid("source must not be empty or contain NUL"));
    }
    check_spawn_args(
        base,
        indexes,
        &SpawnSpec {
            quota: base.options.quota,
            readonly: &base.options.readonly_globs,
            ..Default::default()
        },
    )
}

/// Parses a child's argv over probe paths with the mount CLI's own parser,
/// so policy, binds, lowers and journal flags it would refuse are refused
/// before anything exists.
fn check_spawn_args(base: &Base, indexes: &Path, spec: &SpawnSpec<'_>) -> Result<()> {
    let attempt = Attempt {
        id: "validate".into(),
        base: base.name.clone(),
        path: PathBuf::from("/unused/mnt"),
        overlay_dir: PathBuf::from("/unused/overlay"),
        status: "starting".into(),
    };
    crate::parse_args_from(
        std::iter::once(OsString::from("ratarmount"))
            .chain(process::mount_args(base, indexes, &attempt, spec)),
    )
    .map_err(|e| invalid(e.to_string()))?;
    Ok(())
}
use std::ffi::OsString;

/// The options the supervisor opens a base with, for `diff` and `stats` and
/// for finalize's classification: the read-only prepared index, no journal
/// recovery, no GNU incremental decoding.
pub(super) fn base_open_options(base: &Base, indexes: &Path) -> ratarmount_core::OpenOptions {
    ratarmount_core::OpenOptions {
        index_folders: vec![indexes.into()],
        write_index: false,
        read_only_index: true,
        recover_journals: false,
        git_synthetic_head: base.options.git_synthetic_head,
        recursive: base.options.recursive,
        recursion_depth: base.options.recursive.then_some(-1),
        gnu_incremental: Some(false),
        ..Default::default()
    }
}

fn open_base(base: &Base, indexes: &Path) -> Result<factory::MountBundle> {
    let mut options = base_open_options(base, indexes);
    let binds = base
        .options
        .binds
        .iter()
        .map(|s| s.parse())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(invalid)?;
    factory::build_mount_source_with_bindings(
        &[PathBuf::from(&base.source)],
        &mut options,
        false,
        factory::CompositingOptions {
            recursive: base.options.recursive,
            ..Default::default()
        },
        factory::SourceBindings {
            binds,
            ..Default::default()
        },
    )
    .map_err(|e| ApiError::new("base_open_failed", e))
}

struct Connection {
    stream: UnixStream,
    input: Vec<u8>,
    active: Instant,
    ready: bool,
}

/// Answers one request line (§5.2), for `serve` and the tests. A reply sent
/// before version 1 or 2 is known (a line over 1 MiB, invalid JSON, another
/// version) is version 1; every other reply carries the request's version.
pub fn respond<M: Mounter>(supervisor: &mut Supervisor<M>, line: &[u8]) -> Vec<u8> {
    let (version, result) = if line.len() > MAX_REQUEST {
        (VERSION, Err(invalid("request exceeds 1 MiB")))
    } else {
        match Request::parse(line) {
            Ok(request) => (request.version, supervisor.handle(request.operation)),
            Err(rejection) => (rejection.version, Err(rejection.error)),
        }
    };
    encode(&Response::from_result(version, result), MAX_RESPONSE)
}

/// One response line. A reply over `limit` becomes `response_too_large` with
/// the reply's own version.
pub fn encode(response: &Response, limit: usize) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(response).expect("responses serialize to JSON");
    if bytes.len() + 1 > limit {
        bytes = serde_json::to_vec(&Response::from_result(
            response.version,
            Err(ApiError::new(
                "response_too_large",
                "response exceeds 64 MiB; export the diff locally",
            )),
        ))
        .expect("responses serialize to JSON");
    }
    bytes.push(b'\n');
    bytes
}

fn send(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let result = stream.write_all(bytes);
    stream.set_nonblocking(true)?;
    result
}

const MAX_CONNECTIONS: usize = 256;
const MIN_CONNECTIONS: usize = 16;
const NOFILE_HEADROOM: u64 = 64;
const ACCEPT_FD_EXHAUSTED_BACKOFF: Duration = Duration::from_millis(20);

fn rlimit_nofile_soft() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid out-pointer for `getrlimit(RLIMIT_NOFILE)`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    if rc != 0 || limit.rlim_cur == libc::RLIM_INFINITY {
        return None;
    }
    #[allow(clippy::useless_conversion)]
    Some(u64::from(limit.rlim_cur))
}

/// Cap concurrent client connections against the process `RLIMIT_NOFILE` soft
/// limit, leaving headroom for the listener, mountinfo watch, lock, and attempt
/// fds. On standard Linux hosts (`RLIMIT_NOFILE >= 1024`), this retains the
/// full `MAX_CONNECTIONS` (256) with zero throughput loss.
fn effective_max_connections(nofile_soft: Option<u64>) -> usize {
    let Some(soft) = nofile_soft else {
        return MAX_CONNECTIONS;
    };
    let budgeted = soft.saturating_sub(NOFILE_HEADROOM) / 2;
    let capped = usize::try_from(budgeted).unwrap_or(usize::MAX);
    capped.clamp(MIN_CONNECTIONS, MAX_CONNECTIONS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptErrorAction {
    StopDrain,
    Retry,
    BackoffFdExhausted,
    Fatal,
}

fn classify_accept_error(err: &io::Error) -> AcceptErrorAction {
    if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        return AcceptErrorAction::BackoffFdExhausted;
    }
    match err.kind() {
        io::ErrorKind::WouldBlock => AcceptErrorAction::StopDrain,
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => AcceptErrorAction::Retry,
        _ => AcceptErrorAction::Fatal,
    }
}

fn serve_loop<M: Mounter>(
    listener: &UnixListener,
    supervisor: &mut Supervisor<M>,
    max_connections: usize,
) -> Result<()> {
    serve_loop_with_accept(listener, supervisor, max_connections, |l| {
        l.accept().map(|(stream, _)| stream)
    })
}

fn serve_loop_with_accept<M: Mounter, F>(
    listener: &UnixListener,
    supervisor: &mut Supervisor<M>,
    max_connections: usize,
    mut accept_next: F,
) -> Result<()>
where
    F: FnMut(&UnixListener) -> io::Result<UnixStream>,
{
    let mut connections: Vec<Connection> = Vec::new();
    let mut pollfds: Vec<libc::pollfd> = Vec::new();
    let mut bytes = [0u8; 8192];
    let mut fd_exhausted_until: Option<Instant> = None;
    while !supervisor.stopping && !crate::overlay_commit::term_requested() {
        supervisor.supervise();
        if fd_exhausted_until.is_some_and(|until| Instant::now() >= until) {
            fd_exhausted_until = None;
        }
        // Drain all pending connections up to max_connections. When at capacity
        // or backing off from EMFILE/ENFILE, stop calling accept() and omit the
        // listener from poll() so the kernel listen backlog applies backpressure
        // without silently dropping sockets or busy-spinning.
        while connections.len() < max_connections && fd_exhausted_until.is_none() {
            match accept_next(listener) {
                Ok(stream) => {
                    stream.set_nonblocking(true)?;
                    connections.push(Connection {
                        stream,
                        input: Vec::new(),
                        active: Instant::now(),
                        ready: true,
                    });
                }
                Err(e) => match classify_accept_error(&e) {
                    AcceptErrorAction::StopDrain => break,
                    AcceptErrorAction::Retry => continue,
                    AcceptErrorAction::BackoffFdExhausted => {
                        fd_exhausted_until = Some(Instant::now() + ACCEPT_FD_EXHAUSTED_BACKOFF);
                        break;
                    }
                    AcceptErrorAction::Fatal => return Err(e.into()),
                },
            }
        }
        let before_retain_len = connections.len();
        let was_at_cap = before_retain_len >= max_connections;
        connections.retain_mut(|connection| {
            if supervisor.stopping {
                return false;
            }
            if !connection.ready {
                return connection.active.elapsed() < Duration::from_secs(30);
            }
            connection.ready = false;
            let mut eof = false;
            while connection.input.len() <= MAX_REQUEST {
                match connection.stream.read(&mut bytes) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        connection.input.extend_from_slice(&bytes[..n]);
                        connection.active = Instant::now();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
            while let Some(end) = connection.input.iter().position(|c| *c == b'\n') {
                let response = respond(supervisor, &connection.input[..end]);
                connection.input.drain(..=end);
                connection.active = Instant::now();
                if send(&mut connection.stream, &response).is_err() || supervisor.stopping {
                    return false;
                }
            }
            if connection.input.len() > MAX_REQUEST {
                let _ = send(
                    &mut connection.stream,
                    &encode(
                        &Response::from_result(VERSION, Err(invalid("request exceeds 1 MiB"))),
                        MAX_RESPONSE,
                    ),
                );
                return false;
            }
            if eof {
                return false;
            }
            connection.active.elapsed() < Duration::from_secs(30)
        });
        if supervisor.stopping || crate::overlay_commit::term_requested() {
            break;
        }
        // If closing a connection freed an fd while backed off on EMFILE/ENFILE,
        // retry accepting immediately; likewise when freeing a slot from cap.
        let freed_slot = connections.len() < before_retain_len;
        if freed_slot && fd_exhausted_until.is_some() {
            fd_exhausted_until = None;
            continue;
        }
        if was_at_cap && connections.len() < max_connections {
            continue;
        }
        pollfds.clear();
        let listener_polled = connections.len() < max_connections && fd_exhausted_until.is_none();
        if listener_polled {
            pollfds.push(libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for connection in &connections {
            pollfds.push(libc::pollfd {
                fd: connection.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let has_starting = supervisor
            .attempts
            .values()
            .any(|attempt| attempt.status == "starting");
        let has_ready = !has_starting
            && supervisor
                .attempts
                .values()
                .any(|attempt| attempt.status == "ready");
        let mut timeout_ms: libc::c_int = if has_starting {
            10
        } else if has_ready || !connections.is_empty() {
            25
        } else {
            100
        };
        if let Some(until) = fd_exhausted_until {
            let remaining_ms = until
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, ACCEPT_FD_EXHAUSTED_BACKOFF.as_millis())
                as libc::c_int;
            timeout_ms = timeout_ms.min(remaining_ms);
        }
        let poll_ptr = if pollfds.is_empty() {
            std::ptr::null_mut()
        } else {
            pollfds.as_mut_ptr()
        };
        // SAFETY: pollfds contains only live descriptors borrowed for this call.
        let rc = unsafe { libc::poll(poll_ptr, pollfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err.into());
            }
        } else if rc > 0 {
            let offset = usize::from(listener_polled);
            for (i, connection) in connections.iter_mut().enumerate() {
                if pollfds[offset + i].revents != 0 {
                    connection.ready = true;
                }
            }
        }
    }
    supervisor.destroy_all()
}

pub fn serve(
    socket: &Path,
    root: &Path,
    limit: usize,
    timeout: Duration,
    max_retained: usize,
) -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Err(ApiError::new(
            "unsupported",
            "sandbox supervision currently requires Linux",
        ));
    }
    // Create only the private root before binding, so the socket can live inside
    // it. An occupied socket must not trigger any attempt reconciliation.
    private_dir(root)?;
    let socket = SocketGuard::bind(socket)?;
    let mut supervisor = Supervisor::open(
        root,
        limit,
        timeout,
        ProcessMounter::new(std::env::current_exe()?),
    )?;
    // `Supervisor::open`'s signature is R1a's; the cap is set after it.
    supervisor.max_retained = max_retained;
    crate::overlay_commit::install_term_signal_flag();
    serve_loop(
        &socket.listener,
        &mut supervisor,
        effective_max_connections(rlimit_nofile_soft()),
    )
}

/// Regression: create-base must preserve Git URL aliases for the shared factory parser.
#[test]
fn regression_create_base_preserves_git_url_alias() {
    for source in [
        "git:///srv/repo%20one.git#HEAD~1",
        "git:///srv/repo@home/.git",
    ] {
        assert_eq!(absolute_source(source).unwrap(), source);
    }
    assert!(absolute_source("git://host/repo")
        .unwrap_err()
        .message
        .contains("network git URLs are not supported; clone locally"));
    assert!(Path::new(&absolute_source("relative/repo@HEAD").unwrap()).is_absolute());
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    use crate::sandbox::tests::{private_tempdir, Fake};

    /// Regression: the supervisor's daemon.lock was missed by the explicit
    /// unlock audit, so an inherited descriptor kept a stopped daemon busy.
    #[test]
    fn regression_187_supervisor_lock_released_while_copy_is_held() {
        let dir = private_tempdir();
        let supervisor =
            Supervisor::open(dir.path(), 1, Duration::from_secs(1), Fake::default()).unwrap();
        let inherited = supervisor._lock.file().try_clone().unwrap();
        let probe = File::open(dir.path().join("daemon.lock")).unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(supervisor);
        probe.try_lock().unwrap();
        drop(inherited);
    }

    /// Regression: failures after acquiring either daemon state lock left a
    /// forked child's copy holding it even though setup had already returned.
    #[test]
    fn regression_187_daemon_setup_errors_release_locks() {
        for socket in [false, true] {
            let dir = private_tempdir();
            let inherited = std::rc::Rc::new(std::cell::RefCell::new(None));
            let captured = inherited.clone();
            AFTER_STATE_LOCK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |file| {
                    *captured.borrow_mut() = Some(file.try_clone().unwrap());
                }));
            });
            let lock_path = if socket {
                let path = dir.path().join("control.sock");
                fs::write(&path, b"not a socket").unwrap();
                assert!(matches!(SocketGuard::bind(&path), Err(e) if e.code == "unsafe_path"));
                dir.path().join("control.sock.lock")
            } else {
                fs::write(dir.path().join("bases.json"), b"invalid JSON").unwrap();
                assert!(matches!(
                    Supervisor::open(dir.path(), 1, Duration::from_secs(1), Fake::default()),
                    Err(e) if e.message.contains("invalid persisted bases")
                ));
                dir.path().join("daemon.lock")
            };
            assert!(inherited.borrow().is_some(), "lock hook ran");
            File::open(lock_path).unwrap().try_lock().unwrap();
        }
    }

    /// Regression: `serve()` silently dropped connections beyond 32 by calling
    /// `accept()` and immediately dropping the stream, and slept 10 ms per tick.
    /// The `poll()` loop must serve >32 simultaneous clients, apply kernel
    /// backlog backpressure at `max_connections` without silently closing
    /// sockets, and wake up promptly on requests.
    #[test]
    fn regression_serve_loop_handles_more_than_32_clients_and_backpressure() {
        use std::io::{BufRead, BufReader};

        for (max_conns, total_clients) in [(MAX_CONNECTIONS, 48usize), (4usize, 10usize)] {
            let dir = private_tempdir();
            let root = dir.path().to_path_buf();
            let sock = root.join("api.sock");
            let guard = SocketGuard::bind(&sock).unwrap();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let server = thread::spawn(move || {
                let mut supervisor =
                    Supervisor::open(&root, 8, Duration::from_secs(5), Fake::default()).unwrap();
                ready_tx.send(()).unwrap();
                serve_loop(&guard.listener, &mut supervisor, max_conns).unwrap();
            });
            ready_rx.recv().unwrap();

            // Open all client streams concurrently before sending requests so
            // >32 (and >max_conns in the backpressure case) are live at once.
            let mut streams = Vec::with_capacity(total_clients);
            for _ in 0..total_clients {
                let s = UnixStream::connect(&sock).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                streams.push(s);
            }

            // Send one request on each stream; in the backpressure case (4 cap,
            // 10 clients), dropping each completed stream frees slots so every
            // queued client is served cleanly with zero silent drops.
            for mut stream in streams {
                stream
                    .write_all(b"{\"version\":1,\"op\":\"list\",\"base\":null}\n")
                    .unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let reply: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(reply["ok"], true, "max_conns={max_conns}: {line}");
                // Second request on the same persistent connection succeeds too.
                stream
                    .write_all(b"{\"version\":1,\"op\":\"list\",\"base\":null}\n")
                    .unwrap();
                line.clear();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let reply: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(reply["ok"], true, "persistent reuse failed: {line}");
            }

            // Cleanly shut down the serve loop.
            let mut killer = UnixStream::connect(&sock).unwrap();
            killer
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            killer
                .write_all(b"{\"version\":1,\"op\":\"shutdown\"}\n")
                .unwrap();
            let mut line = String::new();
            BufReader::new(&killer).read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(reply["ok"], true, "{line}");
            server.join().unwrap();
        }
    }

    /// Regression: `is_held()` and `held_count()` avoid cloning the `BTreeSet`
    /// of up to 4,096 retained IDs while matching `held()` exactly.
    #[test]
    fn regression_retained_is_held_and_held_count_match_held_set() {
        let dir = private_tempdir();
        let mut sup =
            Supervisor::open(dir.path(), 8, Duration::from_secs(5), Fake::default()).unwrap();
        assert_eq!(sup.held_count(), 0);
        assert!(!sup.is_held("a1"));

        // Add bare retained IDs and live attempts (one with retain=true, one false).
        sup.bare_retained.insert("bare-1".into());
        sup.bare_retained.insert("bare-2".into());
        for (id, retain) in [("live-keep", true), ("live-plain", false), ("bare-1", true)] {
            sup.attempts.insert(
                id.into(),
                Attempt {
                    id: id.into(),
                    base: "b".into(),
                    path: dir.path().join(id).join("mnt"),
                    overlay_dir: dir.path().join(id).join("overlay"),
                    status: "ready".into(),
                },
            );
            sup.attempt_state.insert(
                id.into(),
                AttemptState {
                    instance: "0".repeat(32),
                    retain,
                    ..Default::default()
                },
            );
        }
        let expected = sup.held();
        assert_eq!(sup.held_count(), expected.len());
        for probe in ["bare-1", "bare-2", "live-keep", "live-plain", "unknown"] {
            assert_eq!(
                sup.is_held(probe),
                expected.contains(probe),
                "mismatch for {probe}"
            );
        }
    }

    /// Regression: `open_base_cached` must reuse the cached `MountSource` for an
    /// unchanged regular-file TAR base, invalidate immediately when the archive
    /// changes on disk, and enforce `MAX_CACHED_BASES`.
    #[test]
    fn regression_open_base_cached_hits_and_invalidates_on_change() {
        let dir = private_tempdir();
        let tar_path = dir.path().join("base.tar");
        let write_tar = |content: &[u8]| {
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o644);
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, "file.txt", content)
                .unwrap();
            fs::write(&tar_path, builder.into_inner().unwrap()).unwrap();
        };
        let prepare_index = |indexes: &Path| {
            let mut opts = ratarmount_core::OpenOptions {
                index_folders: vec![indexes.to_path_buf()],
                write_index: true,
                read_only_index: false,
                ..Default::default()
            };
            factory::build_mount_source_with_bindings(
                std::slice::from_ref(&tar_path),
                &mut opts,
                false,
                factory::CompositingOptions::default(),
                factory::SourceBindings::default(),
            )
            .unwrap();
        };
        write_tar(b"v1\n");

        let mut sup =
            Supervisor::open(dir.path(), 8, Duration::from_secs(5), Fake::default()).unwrap();
        let base = Base {
            name: "tarbase".into(),
            source: tar_path.to_str().unwrap().into(),
            options: BaseOptions::default(),
        };
        let indexes = sup.indexes(&base.name);
        private_dir(&indexes).unwrap();
        prepare_index(&indexes);

        let first = sup.open_base_cached(&base, &indexes).unwrap();
        assert_eq!(sup.cached_bases.len(), 1);
        let second = sup.open_base_cached(&base, &indexes).unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "unchanged archive base must hit the cache"
        );

        // Mutating the archive on disk invalidates the cache immediately
        // (and the stale prepared index fails closed instead of serving stale cache).
        write_tar(b"v2-longer-content\n");
        let err = sup.open_base_cached(&base, &indexes).err().unwrap();
        assert_eq!(err.code, "base_open_failed", "{}", err.message);
        assert!(sup.cached_bases.is_empty());

        // Re-preparing the index lets open_base_cached load and cache a fresh source.
        prepare_index(&indexes);
        let third = sup.open_base_cached(&base, &indexes).unwrap();
        assert!(
            !Arc::ptr_eq(&first, &third),
            "re-prepared archive base must return a fresh MountSource"
        );

        // Cache size never exceeds MAX_CACHED_BASES (LRU eviction).
        let index_file = fs::read_dir(&indexes)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "sqlite"))
            .unwrap();
        let index_bytes = fs::read(&index_file).unwrap();
        let index_name = index_file.file_name().unwrap().to_owned();
        for i in 0..(MAX_CACHED_BASES + 5) {
            let b = Base {
                name: format!("b{i}"),
                source: tar_path.to_str().unwrap().into(),
                options: BaseOptions::default(),
            };
            let idx = sup.indexes(&b.name);
            private_dir(&idx).unwrap();
            fs::write(idx.join(&index_name), &index_bytes).unwrap();
            sup.open_base_cached(&b, &idx).unwrap();
            assert!(sup.cached_bases.len() <= MAX_CACHED_BASES);
        }
        assert_eq!(sup.cached_bases.len(), MAX_CACHED_BASES);
    }

    /// Regression: in `destroy_all()`, a pre-check failure on one attempt ID
    /// must not abort cleanup of all remaining attempts (leaking mounts at shutdown).
    #[test]
    fn regression_destroy_all_cleans_remaining_attempts_after_precheck_error() {
        let dir = private_tempdir();
        let mut sup =
            Supervisor::open(dir.path(), 8, Duration::from_secs(5), Fake::default()).unwrap();
        // Create two normal attempts on disk and one whose ID is also in `retained`
        // (triggering `refuse_retained_destroy` during pre-check).
        let mut created = Vec::new();
        for id in ["attempt-a", "attempt-b", "attempt-c"] {
            let root = sup.root.join("attempts").join(id);
            let mnt = root.join("mnt");
            let overlay = root.join("overlay");
            private_dir(&root).unwrap();
            private_dir(&mnt).unwrap();
            private_dir(&overlay).unwrap();
            let attempt = Attempt {
                id: id.into(),
                base: "task".into(),
                path: mnt,
                overlay_dir: overlay,
                status: "ready".into(),
            };
            sup.attempts.insert(id.into(), attempt.clone());
            sup.attempt_state.insert(
                id.into(),
                AttemptState {
                    instance: "0".repeat(32),
                    ..Default::default()
                },
            );
            created.push(attempt);
        }
        // Mark "attempt-a" as retained so its pre-check fails with "retained".
        sup.retained.insert(
            "attempt-a".into(),
            super::super::retained::RetainedEntry {
                attempt: created[0].clone(),
                instance: "0".repeat(32),
                report: json!({}),
                records: None,
                acknowledged: true,
            },
        );
        let err = sup.destroy_all().unwrap_err();
        assert_eq!(err.code, "retained");
        // Despite attempt-a failing pre-check, attempt-b and attempt-c were cleaned up!
        assert!(sup.attempts.contains_key("attempt-a"));
        assert!(!sup.attempts.contains_key("attempt-b"));
        assert!(!sup.attempts.contains_key("attempt-c"));
        assert!(!sup.root.join("attempts/attempt-b").exists());
        assert!(!sup.root.join("attempts/attempt-c").exists());
    }

    /// Regression: `MAX_CONNECTIONS` (256) must clamp safely against low
    /// `RLIMIT_NOFILE` budgets while staying at full 256 on normal Linux limits
    /// (`>= 1024`) and unlimited/unknown limits.
    #[test]
    fn regression_daemon_max_connections_clamps_to_rlimit_nofile() {
        assert_eq!(effective_max_connections(Some(0)), MIN_CONNECTIONS);
        assert_eq!(effective_max_connections(Some(64)), MIN_CONNECTIONS);
        assert_eq!(effective_max_connections(Some(128)), 32);
        assert_eq!(effective_max_connections(Some(256)), 96);
        assert_eq!(effective_max_connections(Some(576)), MAX_CONNECTIONS);
        assert_eq!(effective_max_connections(Some(1024)), MAX_CONNECTIONS);
        assert_eq!(effective_max_connections(Some(1_048_576)), MAX_CONNECTIONS);
        assert_eq!(effective_max_connections(Some(u64::MAX)), MAX_CONNECTIONS);
        assert_eq!(effective_max_connections(None), MAX_CONNECTIONS);
        // Live process RLIMIT_NOFILE query must yield a valid bounded cap.
        let live = effective_max_connections(rlimit_nofile_soft());
        assert!((MIN_CONNECTIONS..=MAX_CONNECTIONS).contains(&live));
    }

    /// Regression: `EMFILE`/`ENFILE` from `accept()` must neither crash the
    /// daemon nor busy-spin; `serve_loop` must back off cleanly and recover
    /// once descriptors become available.
    #[test]
    fn regression_daemon_accept_emfile_backoff_does_not_spin_or_crash() {
        use std::io::{BufRead, BufReader};

        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(libc::EMFILE)),
            AcceptErrorAction::BackoffFdExhausted
        );
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(libc::ENFILE)),
            AcceptErrorAction::BackoffFdExhausted
        );
        assert_eq!(
            classify_accept_error(&io::Error::from(io::ErrorKind::WouldBlock)),
            AcceptErrorAction::StopDrain
        );
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
        ] {
            assert_eq!(
                classify_accept_error(&io::Error::from(kind)),
                AcceptErrorAction::Retry
            );
        }
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(libc::EINVAL)),
            AcceptErrorAction::Fatal
        );

        let dir = private_tempdir();
        let root = dir.path().to_path_buf();
        let sock = root.join("api.sock");
        let guard = SocketGuard::bind(&sock).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (timestamps_tx, timestamps_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let mut supervisor =
                Supervisor::open(&root, 8, Duration::from_secs(5), Fake::default()).unwrap();
            let mut injected_failures = 0usize;
            let mut emfile_times: Vec<Instant> = Vec::new();
            ready_tx.send(()).unwrap();
            let result =
                serve_loop_with_accept(&guard.listener, &mut supervisor, MAX_CONNECTIONS, |l| {
                    if injected_failures < 2 {
                        injected_failures += 1;
                        emfile_times.push(Instant::now());
                        return Err(io::Error::from_raw_os_error(if injected_failures == 1 {
                            libc::EMFILE
                        } else {
                            libc::ENFILE
                        }));
                    }
                    l.accept().map(|(stream, _)| stream)
                });
            timestamps_tx.send(emfile_times).unwrap();
            result.unwrap();
        });
        ready_rx.recv().unwrap();

        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(b"{\"version\":1,\"op\":\"list\",\"base\":null}\n")
            .unwrap();
        let mut line = String::new();
        BufReader::new(&client).read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            reply["ok"], true,
            "daemon must recover after EMFILE: {line}"
        );

        client
            .write_all(b"{\"version\":1,\"op\":\"shutdown\"}\n")
            .unwrap();
        line.clear();
        BufReader::new(&client).read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], true, "{line}");

        server.join().unwrap();
        let emfile_times = timestamps_rx.recv().unwrap();
        assert_eq!(emfile_times.len(), 2);
        let gap = emfile_times[1].saturating_duration_since(emfile_times[0]);
        assert!(
            gap >= Duration::from_millis(15),
            "EMFILE/ENFILE retry must back off instead of busy-spinning (gap={gap:?})"
        );
    }

    /// Regression: a client that writes a partial JSON request line without a
    /// trailing newline and immediately closes the socket (EOF) must NOT cause
    /// the daemon to execute the partial command, must leave state unchanged,
    /// and must not disrupt subsequent requests (proving pre-send broken-pipe
    /// reconnect in the Python client cannot duplicate mutations).
    #[test]
    fn regression_daemon_ignores_half_written_request_on_eof() {
        use std::io::{BufRead, BufReader};

        let dir = private_tempdir();
        let root = dir.path().to_path_buf();
        let base_dir = root.join("base-src");
        private_dir(&base_dir).unwrap();
        fs::write(base_dir.join("hello.txt"), b"hi\n").unwrap();
        let sock = root.join("api.sock");
        let guard = SocketGuard::bind(&sock).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let base_source = base_dir.to_str().unwrap().to_owned();
        let server = thread::spawn(move || {
            let mut supervisor =
                Supervisor::open(&root, 8, Duration::from_secs(5), Fake::default()).unwrap();
            supervisor
                .handle(Operation::CreateBase {
                    name: "task".into(),
                    source: base_source,
                    options: BaseOptions::default(),
                })
                .unwrap();
            ready_tx.send(()).unwrap();
            serve_loop(&guard.listener, &mut supervisor, MAX_CONNECTIONS).unwrap();
        });
        ready_rx.recv().unwrap();

        // 1. Truncated JSON without '\n', then immediate EOF.
        {
            let mut partial = UnixStream::connect(&sock).unwrap();
            partial
                .write_all(b"{\"version\":1,\"op\":\"new\",\"base\":\"task\",\"count\":1")
                .unwrap();
        }
        // 2. Complete JSON object still missing the '\n' line terminator, then immediate EOF.
        let full_new_body =
            b"{\"version\":1,\"op\":\"new\",\"base\":\"task\",\"count\":1,\"overlay\":\"disk\",\"quota\":null,\"readonly_globs\":[]}";
        {
            let mut unterminated = UnixStream::connect(&sock).unwrap();
            unterminated.write_all(full_new_body).unwrap();
        }

        // Subsequent client sees zero attempts created and can still run full requests cleanly.
        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());

        client
            .write_all(b"{\"version\":1,\"op\":\"list\",\"base\":null}\n")
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], true, "{line}");
        assert_eq!(
            reply["result"],
            json!([]),
            "unterminated requests must never execute: {line}"
        );

        // Sending the exact same payload WITH its trailing '\n' succeeds normally.
        client.write_all(full_new_body).unwrap();
        client.write_all(b"\n").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], true, "{line}");
        assert_eq!(reply["result"].as_array().unwrap().len(), 1);

        client
            .write_all(b"{\"version\":1,\"op\":\"shutdown\"}\n")
            .unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], true, "{line}");

        server.join().unwrap();
    }
}
