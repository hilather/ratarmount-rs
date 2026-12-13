//! Buffered filesystem operation journal. This is separate from the archive commit journal.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
#[expect(
    clippy::disallowed_types,
    reason = r###"internal-read:v1 {"id":"IR-E0049-T01","item":"ratarmount_fuse::oplog","disposition":"support","category":"builder-type-support","reason":"Builder type support: Import OpenOptions for append-only filesystem operation logging.","creation":{"policy":"none","basis":"This is a type/import reference; it acquires no file or directory."}}"###
)]
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine;
use ratarmount_compositing::{OverlayMutation, OverlayQuota, ReadOnlyGlobs};
use serde_json::{json, Value};

pub const STATUS_KEYS: &[&str] = &[
    "user.ratarmount.base_digest",
    "user.ratarmount.base_digest_state",
    "user.ratarmount.stack_digest",
    "user.ratarmount.sealed",
    "user.ratarmount.layers",
    "user.ratarmount.journal",
    "user.ratarmount.stats",
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Reads {
    #[default]
    All,
    First,
}

impl Reads {
    pub fn as_str(self) -> &'static str {
        match self {
            Reads::All => "all",
            Reads::First => "first",
        }
    }
}

/// What a journal never records, whatever its options (the header's
/// `observation.not_observed`): absence from these is always unknown.
pub const NOT_OBSERVED: &[&str] = &[
    "lookup",
    "getattr",
    "page_cache_reads",
    "mmap_reads",
    "other_protocols",
    "outside_mount",
];

#[derive(Clone, Debug)]
pub struct JournalOptions {
    pub path: PathBuf,
    pub exclude: Vec<String>,
    pub reads: Reads,
    pub sync: bool,
}

/// Passed into mount setup, before starting the writer thread (and after fork).
#[derive(Clone, Default)]
pub struct MountActivity {
    pub journal: Option<JournalOptions>,
    pub quota: Option<Arc<OverlayQuota>>,
    pub readonly: Option<Arc<ReadOnlyGlobs>>,
    /// Optional identity for a read-only composed mount. A writable overlay's
    /// held metadata connection takes precedence over these values.
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Caller {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Default, Debug)]
struct Ranges {
    spans: Vec<[u64; 2]>,
    bytes: u64,
    count: u64,
    first_ts: Option<u64>,
    truncated: bool,
}

impl Ranges {
    fn add(&mut self, offset: u64, len: u64, ts: u64, first: bool) {
        self.bytes = self.bytes.saturating_add(len);
        self.count += 1;
        self.first_ts.get_or_insert(ts);
        if len == 0 || (first && !self.spans.is_empty()) {
            return;
        }
        self.spans.push([offset, len]);
        self.spans.sort_unstable_by_key(|r| r[0]);
        let mut merged: Vec<[u64; 2]> = Vec::with_capacity(65);
        for [off, size] in self.spans.drain(..) {
            if let Some(last) = merged.last_mut() {
                let end = last[0].saturating_add(last[1]);
                if off <= end {
                    last[1] = end.max(off.saturating_add(size)) - last[0];
                    continue;
                }
            }
            merged.push([off, size]);
        }
        if merged.len() > 64 {
            self.truncated = true;
            merged.truncate(64);
        }
        self.spans = merged;
    }
}

struct Handle {
    path: String,
    caller: Caller,
    layer: String,
    read: Ranges,
    write: Ranges,
}

/// Cap distinct-path tracking when journaling is off so million-file scans
/// keep memory bounded while preserving `files_touched` for typical workloads.
const MAX_UNJOURNALED_TRACKED_PATHS: usize = 65_536;

fn path_hash(path: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default)]
struct OpCounters {
    open: AtomicU64,
    read: AtomicU64,
    write: AtomicU64,
    readdir: AtomicU64,
    mkdir: AtomicU64,
    create: AtomicU64,
    unlink: AtomicU64,
    rmdir: AtomicU64,
    symlink: AtomicU64,
    rename: AtomicU64,
    truncate: AtomicU64,
    chmod: AtomicU64,
    denied: AtomicU64,
    mark: AtomicU64,
    other: Mutex<BTreeMap<String, u64>>,
}

impl OpCounters {
    fn bump(&self, op: &str) {
        match op {
            "open" => {
                self.open.fetch_add(1, Ordering::Relaxed);
            }
            "read" => {
                self.read.fetch_add(1, Ordering::Relaxed);
            }
            "write" => {
                self.write.fetch_add(1, Ordering::Relaxed);
            }
            "readdir" => {
                self.readdir.fetch_add(1, Ordering::Relaxed);
            }
            "mkdir" => {
                self.mkdir.fetch_add(1, Ordering::Relaxed);
            }
            "create" => {
                self.create.fetch_add(1, Ordering::Relaxed);
            }
            "unlink" => {
                self.unlink.fetch_add(1, Ordering::Relaxed);
            }
            "rmdir" => {
                self.rmdir.fetch_add(1, Ordering::Relaxed);
            }
            "symlink" => {
                self.symlink.fetch_add(1, Ordering::Relaxed);
            }
            "rename" => {
                self.rename.fetch_add(1, Ordering::Relaxed);
            }
            "truncate" => {
                self.truncate.fetch_add(1, Ordering::Relaxed);
            }
            "chmod" => {
                self.chmod.fetch_add(1, Ordering::Relaxed);
            }
            "denied" => {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
            "mark" => {
                self.mark.fetch_add(1, Ordering::Relaxed);
            }
            other => {
                *self.other.lock().unwrap().entry(other.into()).or_default() += 1;
            }
        }
    }

    fn snapshot(&self) -> BTreeMap<String, u64> {
        let mut map = self.other.lock().unwrap().clone();
        for (name, counter) in [
            ("chmod", &self.chmod),
            ("create", &self.create),
            ("denied", &self.denied),
            ("mark", &self.mark),
            ("mkdir", &self.mkdir),
            ("open", &self.open),
            ("read", &self.read),
            ("readdir", &self.readdir),
            ("rename", &self.rename),
            ("rmdir", &self.rmdir),
            ("symlink", &self.symlink),
            ("truncate", &self.truncate),
            ("unlink", &self.unlink),
            ("write", &self.write),
        ] {
            let count = counter.load(Ordering::Relaxed);
            if count > 0 {
                map.insert(name.into(), count);
            }
        }
        map
    }
}

#[derive(Default)]
struct AtomicStats {
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
    erofs_denied: AtomicU64,
    ops: OpCounters,
    paths_count: AtomicUsize,
    paths: Mutex<HashSet<u64>>,
}

impl AtomicStats {
    fn touch_path(&self, path: &str, bounded: bool) {
        if bounded && self.paths_count.load(Ordering::Relaxed) >= MAX_UNJOURNALED_TRACKED_PATHS {
            return;
        }
        let h = path_hash(path);
        let mut paths = self.paths.lock().unwrap();
        if bounded && paths.len() >= MAX_UNJOURNALED_TRACKED_PATHS {
            return;
        }
        if paths.insert(h) {
            self.paths_count.store(paths.len(), Ordering::Relaxed);
        }
    }
}

struct Writer {
    tx: mpsc::SyncSender<Value>,
    join: JoinHandle<io::Result<()>>,
}

// Policy observers run under overlay locks. Capture the precise denied path;
// the request logs it after the operation returns, outside those locks.
thread_local! {
    static DENIAL: RefCell<Option<Option<String>>> = const { RefCell::new(None) };
}

pub struct OpLog {
    start: Instant,
    writer: Mutex<Option<Writer>>,
    failure: Arc<Mutex<Option<String>>>,
    exclude: ReadOnlyGlobs,
    /// Records suppressed by `--journal-exclude`, reported by the `end` record.
    excluded: Arc<AtomicU64>,
    reads: Reads,
    path: Option<PathBuf>,
    handles: Mutex<HashMap<u64, Handle>>,
    dirs: Mutex<HashMap<u64, bool>>,
    comms: Mutex<HashMap<u32, Option<String>>>,
    stats: AtomicStats,
}

impl Default for OpLog {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            writer: Mutex::new(None),
            failure: Arc::new(Mutex::new(None)),
            exclude: ReadOnlyGlobs::new(std::iter::empty::<&str>()).expect("empty globs"),
            excluded: Arc::new(AtomicU64::new(0)),
            reads: Reads::All,
            path: None,
            handles: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
            comms: Mutex::new(HashMap::new()),
            stats: AtomicStats::default(),
        }
    }
}

impl OpLog {
    pub fn open(
        options: &JournalOptions,
        mount: &Path,
        overlay: Option<&Path>,
        metadata: &BTreeMap<String, String>,
    ) -> io::Result<Arc<Self>> {
        let path = validate_path(&options.path, mount, overlay)?;
        let exclude = ReadOnlyGlobs::new(&options.exclude)?;
        let file = {
            #[expect(
                clippy::disallowed_types,
                reason = r###"internal-read:v1 {"id":"IR-B0409-T01","item":"<ratarmount_fuse::oplog::OpLog>::open","disposition":"support","mode_policy":"unchanged-from-e6ca64e","category":"builder-type-support","reason":"Builder type support: Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"none","basis":"This is a type/import reference; it acquires no file or directory."}}"###
            )]
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0409-M01","item":"<ratarmount_fuse::oplog::OpLog>::open","disposition":"support","mode_policy":"unchanged-from-e6ca64e","category":"builder-setup","reason":"Prepare the builder for this item's separately reviewed open/create leaf.","creation":{"policy":"none","basis":"Builder construction/setup only; the separate open/create leaf owns pathname acquisition and permissions."},"supports_disposition":"output-owner","baseline_reason":"Preserve this reviewed output acquisition and its existing permissions."}"###
            )]
            let mut __inventory_value_0 = OpenOptions::new();
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-E0050-M01","item":"<ratarmount_fuse::oplog::OpLog>::open","disposition":"output-owner","category":"operation-log","reason":"Permit creation of the append-only operation journal at the validated log path.","creation":{"policy":"append-or-create","basis":"The log uses append plus CLOEXEC/NONBLOCK/NOFOLLOW, verifies a regular file, and preserves existing permission behavior."}}"###
            )]
            let __inventory_value_1 = __inventory_value_0.append(true).create(true);
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0409-M02","item":"<ratarmount_fuse::oplog::OpLog>::open","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
            )]
            let __inventory_value_2 = __inventory_value_1
                .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(&path);
            __inventory_value_2
        }?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal must be a regular file",
            ));
        }
        // Segments are sequential. An overlapping writer's end/count could
        // otherwise certify this writer's unfinished segment in a mark window.
        file.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "operation journal is already in use",
            ),
            std::fs::TryLockError::Error(error) => error,
        })?;
        let mut output = BufWriter::new(LockedJournal(file));
        // Separate sessions in an append-only file, even after a killed writer.
        if output.get_ref().0.metadata()?.len() != 0 {
            output.write_all(b"\n")?;
        }
        let start = Instant::now();
        // Absolute, so a journal read later or elsewhere still names the mount.
        let mount = std::path::absolute(mount).unwrap_or_else(|_| mount.to_path_buf());
        let overlay = overlay.map(|o| std::path::absolute(o).unwrap_or_else(|_| o.to_path_buf()));
        write_line(
            &mut output,
            &json!({"journal": 1, "mount": mount,
            "base_digest": metadata.get("base_digest").map(String::as_str).unwrap_or(""),
            "stack_digest": metadata.get("stack_digest").map(String::as_str).unwrap_or(""),
            "overlay": overlay, "t0": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            "clock": "monotonic_ns", "observation": observation(options)}),
        )?;
        output.flush()?;
        let (tx, rx) = mpsc::sync_channel(1024);
        let failure = Arc::new(Mutex::new(None));
        let failed = failure.clone();
        let sync = options.sync;
        let excluded = Arc::new(AtomicU64::new(0));
        let ended = excluded.clone();
        let join = std::thread::Builder::new()
            .name("ratarmount-oplog".into())
            .spawn(move || {
                let result = writer_loop(output, rx, start, &ended, |file: &LockedJournal| {
                    if sync {
                        file.0.sync_all()?;
                    }
                    Ok(())
                });
                if let Err(error) = &result {
                    *failed.lock().unwrap() = Some(error.to_string());
                    log::error!("operation journal writer: {error}");
                }
                result
            })?;
        Ok(Arc::new(Self {
            start,
            writer: Mutex::new(Some(Writer { tx, join })),
            failure,
            exclude,
            excluded,
            reads: options.reads,
            path: Some(path),
            handles: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
            comms: Mutex::new(HashMap::new()),
            stats: AtomicStats::default(),
        }))
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn is_journaling(&self) -> bool {
        self.path.is_some()
    }

    /// True when recording another path could still update `files_touched` or
    /// emit a journal record. Callers may skip path resolution on unjournaled
    /// opens once the bounded unjournaled path set is saturated.
    pub fn tracks_more_paths(&self) -> bool {
        self.is_journaling()
            || self.stats.paths_count.load(Ordering::Relaxed) < MAX_UNJOURNALED_TRACKED_PATHS
    }

    fn ts(&self) -> u64 {
        self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    fn record_stats(&self, op: &str, normalized_path: &str, erofs: bool) {
        self.stats.ops.bump(op);
        if erofs {
            self.stats.erofs_denied.fetch_add(1, Ordering::Relaxed);
        }
        self.stats
            .touch_path(normalized_path, !self.is_journaling());
    }

    fn comm(&self, pid: u32) -> Option<String> {
        let mut cache = self.comms.lock().unwrap();
        if let Some(comm) = cache.get(&pid) {
            return comm.clone();
        }
        #[cfg(target_os = "linux")]
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0410-M01","item":"<ratarmount_fuse::oplog::OpLog>::comm","disposition":"out-of-family","category":"kernel-or-process-introspection","reason":"/proc or mount-table introspection","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim_end_matches('\n').to_owned());
        #[cfg(not(target_os = "linux"))]
        let comm = None;
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(pid, comm.clone());
        comm
    }

    fn event(&self, op: &str, path: &str, caller: Caller) -> Value {
        let mut event = json!({"op": op, "ts": self.ts(), "pid": caller.pid,
            "uid": caller.uid, "gid": caller.gid});
        path_field(&mut event, path.as_bytes());
        if self.path.is_some() {
            if let Some(comm) = self.comm(caller.pid) {
                event["comm"] = comm.into();
            }
        }
        event
    }

    fn send(&self, event: Value) -> io::Result<()> {
        if let Some(error) = self.failure.lock().unwrap().as_ref() {
            return Err(io::Error::other(error.clone()));
        }
        let tx = self.writer.lock().unwrap().as_ref().map(|w| w.tx.clone());
        if let Some(tx) = tx {
            tx.send(event)
                .map_err(|_| io::Error::other("operation journal writer stopped"))?;
        } else if self.path.is_some() {
            return Err(io::Error::other("operation journal writer stopped"));
        }
        Ok(())
    }

    fn emit(&self, event: Value) {
        let path = event["path"].as_str().unwrap_or("");
        let op = event["op"].as_str().unwrap_or("");
        self.record_stats(op, path, op == "denied" && event["errno"] == libc::EROFS);
        if self.path.is_none() {
            return;
        }
        if self.exclude.protects(path)
            || event["to"]
                .as_str()
                .is_some_and(|to| self.exclude.protects(to))
        {
            self.excluded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Err(error) = self.send(event) {
            log::error!("operation journal: {error}");
        }
    }

    pub fn record(&self, op: &str, path: &str, caller: Caller, to: Option<&str>) {
        if !self.is_journaling() {
            let norm = path.strip_prefix('/').unwrap_or(path);
            self.record_stats(op, norm, false);
            return;
        }
        let mut event = self.event(op, path, caller);
        if let Some(to) = to {
            event["to"] = to.trim_start_matches('/').into();
        }
        self.emit(event);
    }

    /// Run outside all FUSE handle-table locks. The policy observer only captures
    /// a path here; bounded-channel backpressure happens after the call returns.
    pub fn observe<T>(
        &self,
        caller: Caller,
        what: &str,
        path: &str,
        call: impl FnOnce() -> Result<T, i32>,
    ) -> Result<T, i32> {
        self.observe_with(caller, what, || path.to_owned(), call)
    }

    /// Like [`Self::observe`], computing the fallback path lazily only on denial.
    pub fn observe_with<T>(
        &self,
        caller: Caller,
        what: &str,
        path: impl FnOnce() -> String,
        call: impl FnOnce() -> Result<T, i32>,
    ) -> Result<T, i32> {
        DENIAL.with(|slot| *slot.borrow_mut() = Some(None));
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                DENIAL.with(|s| *s.borrow_mut() = None);
            }
        }
        let _reset = Reset;
        let result = call();
        let denied_path = DENIAL.with(|s| s.borrow_mut().take().flatten());
        if let Err(errno @ (libc::EROFS | libc::EDQUOT | libc::ENOSPC)) = &result {
            let fallback;
            let denied = match denied_path.as_deref() {
                Some(p) => p,
                None => {
                    fallback = path();
                    fallback.as_str()
                }
            };
            self.denied(denied, what, *errno, caller);
        }
        result
    }

    pub fn attach_rules(self: &Arc<Self>, rules: &ReadOnlyGlobs) {
        let weak = Arc::downgrade(self);
        rules.set_denial_observer(Arc::new(move |path, op| {
            let captured = DENIAL.with(|slot| {
                let mut slot = slot.borrow_mut();
                if let Some(denied) = slot.as_mut() {
                    *denied = Some(path.into());
                    true
                } else {
                    false
                }
            });
            if !captured {
                if let Some(log) = weak.upgrade() {
                    log.denied(path, mutation_name(op), libc::EROFS, Caller::default());
                }
            }
        }));
    }

    fn denied(&self, path: &str, what: &str, errno: i32, caller: Caller) {
        if !self.is_journaling() {
            let norm = path.strip_prefix('/').unwrap_or(path);
            self.record_stats("denied", norm, errno == libc::EROFS);
            return;
        }
        let mut event = self.event("denied", path, caller);
        event["what"] = what.into();
        event["errno"] = errno.into();
        self.emit(event);
    }

    pub fn opened(&self, fh: u64, path: &str, flags: i32, caller: Caller, layer: String) {
        if !self.is_journaling() {
            let norm = path.strip_prefix('/').unwrap_or(path);
            self.record_stats("open", norm, false);
            return;
        }
        self.handles.lock().unwrap().insert(
            fh,
            Handle {
                path: path.into(),
                caller,
                layer: layer.clone(),
                read: Ranges::default(),
                write: Ranges::default(),
            },
        );
        let mut event = self.event("open", path, caller);
        event["flags"] = match flags & libc::O_ACCMODE {
            libc::O_WRONLY => "w",
            libc::O_RDWR => "rw",
            _ => "r",
        }
        .into();
        event["layer"] = layer.into();
        self.emit(event);
    }

    pub fn io(&self, fh: u64, offset: u64, bytes: u64, write: bool) {
        if !self.is_journaling() {
            if write {
                self.stats.bytes_written.fetch_add(bytes, Ordering::Relaxed);
                self.stats.ops.bump("write");
            } else {
                self.stats.bytes_read.fetch_add(bytes, Ordering::Relaxed);
                self.stats.ops.bump("read");
            }
            return;
        }
        let mut handles = self.handles.lock().unwrap();
        if let Some(handle) = handles.get_mut(&fh) {
            let ranges = if write {
                &mut handle.write
            } else {
                &mut handle.read
            };
            ranges.add(
                offset,
                bytes,
                self.ts(),
                !write && self.reads == Reads::First,
            );
            if write {
                self.stats.bytes_written.fetch_add(bytes, Ordering::Relaxed);
            } else {
                self.stats.bytes_read.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn released(&self, fh: u64) {
        if !self.is_journaling() {
            return;
        }
        let handle = self.handles.lock().unwrap().remove(&fh);
        if let Some(handle) = handle {
            self.release_handle(handle);
        }
    }

    fn release_handle(&self, handle: Handle) {
        let mut events = [("read", handle.read), ("write", handle.write)];
        events.sort_by_key(|(_, ranges)| ranges.first_ts);
        for (op, ranges) in events {
            if ranges.count == 0 {
                continue;
            }
            let mut event = self.event(op, &handle.path, handle.caller);
            event["bytes"] = ranges.bytes.into();
            event["ranges"] = json!(ranges.spans);
            event["count"] = ranges.count.into();
            event["first_ts"] = json!(ranges.first_ts);
            event["layer"] = handle.layer.clone().into();
            if ranges.truncated {
                event["ranges_truncated"] = true.into();
            }
            self.emit(event);
        }
    }

    pub fn opendir(&self, fh: u64) {
        if !self.is_journaling() {
            return;
        }
        self.dirs.lock().unwrap().insert(fh, false);
    }

    pub fn releasedir(&self, fh: u64) {
        if !self.is_journaling() {
            return;
        }
        self.dirs.lock().unwrap().remove(&fh);
    }

    pub fn readdir(&self, fh: u64, path: &str, entries: usize) {
        if !self.is_journaling() {
            self.record_stats("readdir", path.trim_start_matches('/'), false);
            return;
        }
        let first = {
            let mut dirs = self.dirs.lock().unwrap();
            dirs.get_mut(&fh)
                .is_some_and(|seen| !std::mem::replace(seen, true))
        };
        if first {
            let mut event = json!({"op": "readdir", "ts": self.ts(), "entries": entries});
            path_field(&mut event, path.as_bytes());
            self.emit(event);
        }
    }

    /// Record a `readdir`/`readdirplus` chunk: deduplicates by `fh` when
    /// journaling, and counts only `offset == 0` without locks when unjournaled.
    pub fn readdir_at(&self, fh: u64, offset: u64, path: &str, entries: usize) {
        if !self.is_journaling() {
            if offset == 0 {
                let norm = path.strip_prefix('/').unwrap_or(path);
                self.record_stats("readdir", norm, false);
            }
            return;
        }
        self.readdir(fh, path, entries);
    }

    pub fn mark(&self, value: &[u8]) -> Result<(), i32> {
        if self.path.is_none() {
            return Err(libc::ENOTSUP);
        }
        if value.len() > 4096 {
            return Err(libc::EINVAL);
        }
        let label = std::str::from_utf8(value).map_err(|_| libc::EINVAL)?;
        self.send(json!({"op": "mark", "ts": self.ts(), "label": label}))
            .map_err(|_| libc::EIO)?;
        self.stats.ops.bump("mark");
        Ok(())
    }

    pub fn stats(&self, quota: Option<&OverlayQuota>) -> Value {
        let usage = quota.map(OverlayQuota::usage);
        let bytes_read = self.stats.bytes_read.load(Ordering::Relaxed);
        let bytes_written = self.stats.bytes_written.load(Ordering::Relaxed);
        let erofs_denied = self.stats.erofs_denied.load(Ordering::Relaxed);
        let files_touched = self.stats.paths_count.load(Ordering::Relaxed);
        let ops = self.stats.ops.snapshot();
        json!({"bytes_read": bytes_read, "bytes_written": bytes_written,
            "files_touched": files_touched, "overlay_bytes": usage.as_ref().map(|u| u.bytes),
            "ops": ops, "erofs_denied": usage.map_or(erofs_denied, |u| u.erofs_denied.max(erofs_denied)),
            "journal_error": *self.failure.lock().unwrap()})
    }

    /// Drain outstanding handles and join the writer before returning from unmount.
    pub fn finish(&self) -> io::Result<()> {
        if !self.is_journaling() {
            return Ok(());
        }
        let handles = std::mem::take(&mut *self.handles.lock().unwrap());
        for (_, handle) in handles {
            self.release_handle(handle);
        }
        let writer = self.writer.lock().unwrap().take();
        if let Some(Writer { tx, join }) = writer {
            drop(tx);
            join.join()
                .map_err(|_| io::Error::other("operation journal writer panicked"))??;
        }
        if let Some(error) = self.failure.lock().unwrap().as_ref() {
            return Err(io::Error::other(error.clone()));
        }
        Ok(())
    }
}

impl Drop for OpLog {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            log::error!("operation journal flush: {error}");
        }
    }
}

fn mutation_name(op: OverlayMutation) -> &'static str {
    match op {
        OverlayMutation::CopyOnWrite => "copy_up",
        OverlayMutation::Create => "create",
        OverlayMutation::OpenWrite => "open",
        OverlayMutation::Write => "write",
        OverlayMutation::Mkdir => "mkdir",
        OverlayMutation::Unlink => "unlink",
        OverlayMutation::Rmdir => "rmdir",
        OverlayMutation::Truncate => "truncate",
        OverlayMutation::Symlink => "symlink",
        OverlayMutation::Rename => "rename",
        OverlayMutation::Reset => "reset",
    }
}

pub fn path_field(record: &mut Value, path: &[u8]) {
    let path = path.strip_prefix(b"/").unwrap_or(path);
    match std::str::from_utf8(path) {
        Ok(path) => record["path"] = path.into(),
        Err(_) => {
            record["path_b64"] = base64::engine::general_purpose::STANDARD
                .encode(path)
                .into()
        }
    }
}

/// The journal file while this writer holds its lock. Dropping it unlocks
/// the file explicitly (#187): a child forked meanwhile holds a copy of the
/// descriptor until it execs, so the close alone may not release the lock.
struct LockedJournal(File);

impl Write for LockedJournal {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Drop for LockedJournal {
    fn drop(&mut self) {
        ratarmount_core::held_lock::unlock_or_log(&self.0, "operation journal");
    }
}

fn write_line(output: &mut impl Write, record: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *output, record)?;
    output.write_all(b"\n")
}

/// The header's `observation`: the settings that decide what this segment
/// can show, so a reader can tell "excluded" or "not observed" from "not
/// touched".
fn observation(options: &JournalOptions) -> Value {
    json!({"reads": options.reads.as_str(), "exclude": options.exclude,
        "sync": options.sync, "not_observed": NOT_OBSERVED})
}

/// Flush (and optionally sync) every queued record before publishing `end`.
/// No fallible finalization follows publication. The end has no trailing
/// newline: its closing brace must be the last byte written, so a partial
/// write cannot become a valid end when the next session appends a newline.
/// The marker itself is not fsynced; losing it leaves coverage unknown.
fn writer_loop<W: Write>(
    mut output: BufWriter<W>,
    rx: mpsc::Receiver<Value>,
    start: Instant,
    excluded: &AtomicU64,
    sync: impl FnOnce(&W) -> io::Result<()>,
) -> io::Result<()> {
    let mut last_flush = Instant::now();
    let mut records: u64 = 0;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(event) => {
                write_line(&mut output, &event)?;
                records += 1;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if last_flush.elapsed() >= Duration::from_millis(100) {
            output.flush()?;
            last_flush = Instant::now();
        }
    }
    output.flush()?;
    sync(output.get_ref())?;
    let ts = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    let end = serde_json::to_vec(&json!({"op": "end", "ts": ts, "records": records,
        "excluded": excluded.load(Ordering::Relaxed)}))?;
    // Bypass BufWriter so Drop cannot retry a failed marker publication.
    let (mut sink, _) = output.into_parts();
    sink.write_all(&end)
}

/// Resolve existing ancestors, including symlinks, before checking containment.
pub fn validate_path(path: &Path, mount: &Path, overlay: Option<&Path>) -> io::Result<PathBuf> {
    fn resolve(path: &Path, depth: usize) -> io::Result<PathBuf> {
        if depth > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal path has too many components or symlinks",
            ));
        }
        if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            let target = std::fs::read_link(path)?;
            return resolve(
                &path.parent().unwrap_or(Path::new(".")).join(target),
                depth + 1,
            );
        }
        match path.canonicalize() {
            Ok(path) => Ok(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let absolute = std::path::absolute(path)?;
                let parent = absolute.parent().ok_or(e)?;
                let resolved = resolve(parent, depth + 1)?;
                Ok(resolved.join(
                    absolute
                        .file_name()
                        .ok_or_else(|| io::Error::other("invalid journal path"))?,
                ))
            }
            Err(e) => Err(e),
        }
    }
    let path = resolve(path, 0)?;
    if path.starts_with(resolve(mount, 0)?)
        || overlay.is_some_and(|dir| resolve(dir, 0).is_ok_and(|dir| path.starts_with(dir)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal path must be outside the mountpoint and overlay directory",
        ));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: explicit journal unlock must follow the last buffered
    /// write, on normal completion and on an error before publishing `end`.
    #[test]
    fn regression_187_journal_unlock_follows_flush_and_sync() {
        for fail_sync in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("journal.jsonl");
            let file = File::create(&path).unwrap();
            file.try_lock().unwrap();
            let inherited = file.try_clone().unwrap();
            let probe = File::open(&path).unwrap();
            let output = BufWriter::new(LockedJournal(file));
            let (tx, rx) = mpsc::sync_channel(1);
            tx.send(json!({"op": "mkdir", "path": "kept"})).unwrap();
            drop(tx);
            let result = writer_loop(output, rx, Instant::now(), &AtomicU64::new(0), |_| {
                assert!(matches!(
                    probe.try_lock(),
                    Err(std::fs::TryLockError::WouldBlock)
                ));
                assert!(std::fs::read_to_string(&path).unwrap().contains("kept"));
                if fail_sync {
                    Err(io::Error::other("injected sync failure"))
                } else {
                    Ok(())
                }
            });
            assert_eq!(result.is_err(), fail_sync);
            probe
                .try_lock()
                .expect("journal released with an inherited copy alive");
            let records: Vec<Value> = std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records.len(), if fail_sync { 1 } else { 2 });
            if !fail_sync {
                assert_eq!(records[1]["op"], "end");
            }
            drop(inherited);
        }
    }

    fn options(path: PathBuf) -> JournalOptions {
        JournalOptions {
            path,
            exclude: vec![".git/**".into()],
            reads: Reads::All,
            sync: true,
        }
    }

    fn records(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|s| !s.is_empty())
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    }

    #[test]
    fn regression_oplog_ranges_merge_adjacent_overlapping_and_cap_at_64() {
        let mut ranges = Ranges::default();
        for (off, len) in [(10, 5), (0, 5), (5, 8), (3, 4)] {
            ranges.add(off, len, 1, false);
        }
        assert_eq!(ranges.spans, [[0, 15]]);
        assert_eq!(ranges.bytes, 22);
        assert!(!ranges.truncated);
        for i in 1..=70 {
            ranges.add(i * 20, 2, 1, false);
        }
        assert_eq!(ranges.spans.len(), 64);
        assert!(ranges.truncated);
        assert_eq!(ranges.bytes, 162);
        ranges.add(0, u64::MAX, 2, false);
        assert_eq!(ranges.spans, [[0, u64::MAX]]);
        assert_eq!(ranges.bytes, u64::MAX);
    }

    #[test]
    fn regression_oplog_reads_first_keeps_first_range_and_total_bytes() {
        let mut ranges = Ranges::default();
        ranges.add(50, 0, 0, true);
        ranges.add(50, 5, 1, true);
        ranges.add(0, 7, 2, true);
        assert_eq!(ranges.spans, [[50, 5]]);
        assert_eq!(ranges.first_ts, Some(0));
        assert_eq!(ranges.bytes, 12);
        assert_eq!(ranges.count, 3);
    }

    #[test]
    /// Regression: the header recorded the mount and overlay exactly as given
    /// on the command line ("mnt"), so a stored journal could not name them.
    fn regression_oplog_header_paths_are_absolute() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace");
        let log = OpLog::open(
            &options(path.clone()),
            Path::new("relative-mnt"),
            Some(Path::new("relative-overlay")),
            &BTreeMap::new(),
        )
        .unwrap();
        drop(log);
        let header = &records(&path)[0];
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(header["mount"], cwd.join("relative-mnt").to_str().unwrap());
        assert_eq!(
            header["overlay"],
            cwd.join("relative-overlay").to_str().unwrap()
        );
    }

    #[test]
    fn regression_oplog_header_records_excludes_and_flush_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace");
        let options = options(path.clone());
        let caller = Caller {
            pid: std::process::id(),
            uid: 7,
            gid: 8,
        };
        let log = OpLog::open(
            &options,
            &dir.path().join("mnt"),
            None,
            &BTreeMap::from([("base_digest".into(), "sha256:test".into())]),
        )
        .unwrap();
        for (fh, path) in [(1, "/src/a"), (2, "/.git/config")] {
            log.opened(fh, path, libc::O_RDWR, caller, "lower:1".into());
            log.io(fh, 0, 5, false);
            log.io(fh, 5, 7, false);
            log.io(fh, 2, 3, true);
            log.released(fh);
        }
        log.record("rename", "/src/a", caller, Some("/src/b"));
        log.opendir(3);
        log.readdir(3, "/", 2);
        log.readdir(3, "/", 2);
        log.releasedir(3);
        log.mark(b"turn 1").unwrap();
        drop(log);
        let events = records(&path);
        assert_eq!(events[0]["journal"], 1);
        assert_eq!(events[0]["clock"], "monotonic_ns");
        assert_eq!(events[0]["base_digest"], "sha256:test");
        chrono::DateTime::parse_from_rfc3339(events[0]["t0"].as_str().unwrap()).unwrap();
        assert_eq!(
            events
                .iter()
                .skip(1)
                .map(|e| e["op"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["open", "read", "write", "rename", "readdir", "mark", "end"]
        );
        // `.git/**` suppressed the second handle's open, read and write.
        assert_eq!(events[7]["records"], 6);
        assert_eq!(events[7]["excluded"], 3);
        assert_eq!(events[1]["flags"], "rw");
        assert_eq!(events[1]["uid"], 7);
        assert_eq!(events[1]["pid"], std::process::id());
        assert_eq!(events[2]["ranges"], json!([[0, 12]]));
        assert_eq!(events[2]["layer"], "lower:1");
        assert_eq!(events[4]["to"], "src/b");
        assert_eq!(events[5]["entries"], 2);
        assert!(events
            .iter()
            .skip(1)
            .all(|e| !e.to_string().contains(".git")));
    }

    #[test]
    fn regression_oplog_empty_file_read_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path().join("trace"));
        let log = OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
        log.opened(
            1,
            "/empty",
            libc::O_RDONLY,
            Caller::default(),
            "base".into(),
        );
        log.io(1, 0, 0, false);
        log.released(1);
        drop(log);
        let events = records(&options.path);
        assert_eq!(events[2]["op"], "read");
        assert_eq!(events[2]["bytes"], 0);
        assert_eq!(events[2]["ranges"], json!([]));
    }

    #[test]
    fn regression_oplog_pending_handle_drained_and_first_mode_wired() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options(dir.path().join("trace"));
        options.reads = Reads::First;
        let log = OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
        log.opened(1, "/a", libc::O_RDONLY, Caller::default(), "base".into());
        log.io(1, 3, 2, false);
        log.io(1, 1, 2, false);
        assert_eq!(log.stats(None)["bytes_read"], 4);
        drop(log);
        let events = records(&options.path);
        assert_eq!(events[2]["ranges"], json!([[3, 2]]));
        assert_eq!(events[2]["bytes"], 4);
    }

    #[test]
    fn regression_oplog_policy_observer_deduplicates_and_preserves_errno() {
        use ratarmount_compositing::OverlayPolicy;
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path().join("trace"));
        let log = OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
        let rules = ReadOnlyGlobs::new(["tests/**"]).unwrap();
        log.attach_rules(&rules);
        let caller = Caller {
            pid: 123,
            ..Default::default()
        };
        assert_eq!(
            log.observe(caller, "chmod", "/tests/a", || {
                rules
                    .check_mutation(OverlayMutation::Write, &["/tests/a"])
                    .map_err(|_| libc::EROFS)
            }),
            Err(libc::EROFS)
        );
        for errno in [libc::EDQUOT, libc::ENOSPC, libc::EACCES] {
            let _ = log.observe(caller, "write", "/a", || Err::<(), _>(errno));
        }
        // The same observer also works for policy calls outside FUSE callbacks.
        assert!(rules
            .check_mutation(OverlayMutation::Create, &["/tests/b"])
            .is_err());
        assert_eq!(log.stats(None)["erofs_denied"], 2);
        drop(log);
        let events = records(&options.path);
        assert_eq!(events.len(), 6);
        assert_eq!(events[5]["op"], "end");
        assert_eq!(events[1]["what"], "chmod");
        assert_eq!(events[1]["pid"], 123);
        assert_eq!(events[2]["errno"], libc::EDQUOT);
        assert_eq!(events[3]["errno"], libc::ENOSPC);
        assert_eq!(events[4]["what"], "create");
    }

    #[test]
    fn regression_oplog_marks_validate_and_non_utf8_paths_use_base64() {
        assert_eq!(OpLog::default().mark(b"turn"), Err(libc::ENOTSUP));
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path().join("trace"));
        let log = OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
        assert_eq!(log.mark(&[255]), Err(libc::EINVAL));
        assert_eq!(log.mark(&vec![b'a'; 4097]), Err(libc::EINVAL));
        log.mark(&vec![b'a'; 4096]).unwrap();
        let mut value = json!({});
        path_field(&mut value, b"/a\xff");
        assert_eq!(value, json!({"path_b64": "Yf8="}));
    }

    #[test]
    fn regression_oplog_refuses_mount_overlay_and_symlink_alias_paths() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("mnt");
        let overlay = dir.path().join("ov");
        std::fs::create_dir(&mount).unwrap();
        std::fs::create_dir(&overlay).unwrap();
        std::os::unix::fs::symlink(&mount, dir.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(mount.join("new-log"), dir.path().join("dangling")).unwrap();
        for path in [
            dir.path().join("dangling"),
            mount.join("log"),
            overlay.join("a/log"),
            dir.path().join("alias/log"),
        ] {
            assert!(validate_path(&path, &mount, Some(&overlay)).is_err());
        }
        assert!(validate_path(&dir.path().join("log"), &mount, Some(&overlay)).is_ok());
    }

    #[test]
    fn regression_oplog_bounded_queue_flushes_every_record() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path().join("trace"));
        let log = OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
        for _ in 0..4096 {
            log.record("mkdir", "/a", Caller::default(), None);
        }
        drop(log);
        let events = records(&options.path);
        assert_eq!(events.len(), 4098);
        assert_eq!(events[4097]["records"], 4096);
    }

    /// Regression (observation coverage): a clean finish ended the segment
    /// with nothing, so a clean unmount, a killed mount and a writer that
    /// failed part-way looked the same to a reader. `finish` writes `end`
    /// last, counting the records after the header and the records
    /// `--journal-exclude` suppressed; a second session gets its own count.
    #[test]
    fn regression_oplog_clean_finish_writes_end_with_counts() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path().join("trace"));
        for session in 0..2 {
            let log =
                OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
            log.record("mkdir", "/a", Caller::default(), None);
            log.record("mkdir", "/.git/x", Caller::default(), None);
            log.record("rename", "/a", Caller::default(), Some("/.git/y"));
            log.mark(b"turn").unwrap();
            if session == 1 {
                log.record("unlink", "/a", Caller::default(), None);
            }
            log.finish().unwrap();
            // Drop after finish must not write a second end.
            drop(log);
        }
        let events = records(&options.path);
        let ends: Vec<_> = events.iter().filter(|e| e["op"] == "end").collect();
        assert_eq!(ends.len(), 2);
        assert_eq!(ends[0]["records"], 2);
        assert_eq!(ends[0]["excluded"], 2);
        assert_eq!(ends[1]["records"], 3);
        assert_eq!(ends[1]["excluded"], 2);
        assert!(ends[1]["ts"].is_u64());
        // `end` is the last record of each segment.
        assert_eq!(events[3]["op"], "end");
        assert_eq!(events[4]["journal"], 1);
        assert_eq!(events.last().unwrap()["op"], "end");
    }

    /// Regression: two live writers could interleave headers and ends, letting
    /// one writer's end certify the other's incomplete mark window. Lock the
    /// acquired inode before any append, including when reached by an alias.
    #[test]
    fn regression_oplog_overlapping_sessions_refused_before_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace");
        let options = options(path.clone());
        let mount = dir.path().join("mnt");
        let first = OpLog::open(&options, &mount, None, &BTreeMap::new()).unwrap();
        let original = std::fs::read(&path).unwrap();
        let alias = path.with_extension("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        for path in [&path, &alias] {
            let mut options = options.clone();
            options.path = path.clone();
            let error = OpLog::open(&options, &mount, None, &BTreeMap::new())
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            assert_eq!(std::fs::read(path).unwrap(), original);
        }
        first.finish().unwrap();
        let second = OpLog::open(&options, &mount, None, &BTreeMap::new()).unwrap();
        second.finish().unwrap();
        let events = records(&path);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["journal"], 1);
        assert_eq!(events[1]["op"], "end");
        assert_eq!(events[2]["journal"], 1);
        assert_eq!(events[3]["op"], "end");
    }

    /// Regression: shutdown must drain unreleased handles before `end`, even
    /// with `reads=first` and excludes. A concurrent mark must either be in
    /// the end's count or fail; a closed writer used to acknowledge lost marks.
    #[test]
    fn regression_oplog_finish_drains_handles_and_concurrent_marks() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options(dir.path().join("trace"));
        options.reads = Reads::First;
        let log = OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap();
        for (fh, path) in [(1, "/file"), (2, "/.git/file")] {
            log.opened(fh, path, libc::O_RDWR, Caller::default(), "base".into());
            log.io(fh, 0, 3, false);
            log.io(fh, 10, 7, false);
            log.io(fh, 0, 5, true);
        }
        log.mark(b"before").unwrap();
        let accepted = std::thread::scope(|scope| {
            let barrier = Arc::new(std::sync::Barrier::new(9));
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    let barrier = barrier.clone();
                    let log = &log;
                    scope.spawn(move || {
                        barrier.wait();
                        (0..128).filter(|_| log.mark(b"racing").is_ok()).count()
                    })
                })
                .collect();
            barrier.wait();
            log.finish().unwrap();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum::<usize>()
                + 1
        });
        assert_eq!(log.mark(b"after"), Err(libc::EIO));
        log.finish().unwrap();
        let events = records(&options.path);
        assert_eq!(
            events.iter().filter(|e| e["op"] == "mark").count(),
            accepted
        );
        let end = events.last().unwrap();
        assert_eq!(end["op"], "end");
        assert_eq!(end["records"], accepted + 3); // open, read, write
        assert_eq!(end["excluded"], 3);
        let read = events.iter().find(|e| e["op"] == "read").unwrap();
        assert_eq!(read["bytes"], 10);
        assert_eq!(read["count"], 2);
        assert_eq!(read["ranges"], json!([[0, 3]]));
        assert_eq!(events.iter().filter(|e| e["op"] == "end").count(), 1);
    }

    /// Regression (observation coverage): the header did not record the
    /// observation settings, so a later reader could not tell "no reads under
    /// `t/`" from "reads under `t/` were excluded" or reduced to the first.
    #[test]
    fn regression_oplog_header_records_observation_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options(dir.path().join("trace"));
        options.reads = Reads::First;
        options.exclude.push("blib/**,t/**".into());
        options.sync = false;
        drop(OpLog::open(&options, &dir.path().join("mnt"), None, &BTreeMap::new()).unwrap());
        assert_eq!(
            records(&options.path)[0]["observation"],
            json!({"reads": "first", "exclude": [".git/**", "blib/**,t/**"], "sync": false,
                "not_observed": ["lookup", "getattr", "page_cache_reads", "mmap_reads",
                    "other_protocols", "outside_mount"]})
        );
    }

    /// A sink that accepts `limit` bytes, then fails every write.
    struct FailAfter {
        written: Arc<Mutex<Vec<u8>>>,
        limit: usize,
    }

    impl Write for FailAfter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut written = self.written.lock().unwrap();
            let room = self.limit.saturating_sub(written.len());
            if room == 0 {
                return Err(io::Error::other("injected journal write failure"));
            }
            let n = room.min(buf.len());
            written.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Regression (observation coverage): a writer that failed part-way must
    /// leave no `end`, so the segment reads as incomplete; and a failed sync
    /// is still an error.
    #[test]
    fn regression_oplog_writer_failure_writes_no_end() {
        for limit in [0, 40, 200, 3000] {
            let written = Arc::new(Mutex::new(Vec::new()));
            let output = BufWriter::with_capacity(
                16,
                FailAfter {
                    written: written.clone(),
                    limit,
                },
            );
            let (tx, rx) = mpsc::sync_channel(1024);
            for i in 0..100 {
                tx.send(json!({"op": "mkdir", "path": format!("d{i}"), "ts": i}))
                    .unwrap();
            }
            drop(tx);
            let error = writer_loop(output, rx, Instant::now(), &AtomicU64::new(0), |_| Ok(()))
                .unwrap_err();
            assert_eq!(error.to_string(), "injected journal write failure");
            let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
            assert!(!text.contains("\"op\":\"end\""), "{text}");
        }
        // Every write succeeds but the sync fails: an error, never success.
        let written = Arc::new(Mutex::new(Vec::new()));
        let output = BufWriter::new(FailAfter {
            written: written.clone(),
            limit: usize::MAX,
        });
        let (tx, rx) = mpsc::sync_channel(1);
        drop(tx);
        assert!(
            writer_loop(output, rx, Instant::now(), &AtomicU64::new(0), |_| Err(
                io::Error::other("injected sync failure")
            ))
            .is_err()
        );
        assert!(
            written.lock().unwrap().is_empty(),
            "sync failure published end"
        );
    }

    /// Regression: a final flush error or a partial end write could leave a
    /// parseable `end`, certifying a writer that actually failed. Appending
    /// another session must not repair a failed end into a valid certificate.
    #[test]
    fn regression_oplog_end_publication_failures() {
        struct FlushFailure(Vec<u8>);
        impl Write for FlushFailure {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("injected flush failure"))
            }
        }
        let mut sink = FlushFailure(Vec::new());
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(json!({"op": "mkdir", "path": "a"})).unwrap();
        drop(tx);
        assert!(writer_loop(
            BufWriter::new(&mut sink),
            rx,
            Instant::now(),
            &AtomicU64::new(0),
            |_| Ok(())
        )
        .is_err());
        assert!(!String::from_utf8(sink.0)
            .unwrap()
            .contains("\"op\":\"end\""));

        let mut succeeded = false;
        for limit in 0..256 {
            let written = Arc::new(Mutex::new(Vec::new()));
            let output = BufWriter::new(FailAfter {
                written: written.clone(),
                limit,
            });
            let (tx, rx) = mpsc::sync_channel(1);
            drop(tx);
            let result = writer_loop(output, rx, Instant::now(), &AtomicU64::new(0), |_| Ok(()));
            let mut bytes = written.lock().unwrap().clone();
            // This is how the next OpLog::open separates a killed writer's tail.
            bytes.extend_from_slice(b"\n{\"journal\":1}\n");
            let ends = bytes
                .split(|b| *b == b'\n')
                .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
                .filter(|record| record["op"] == "end")
                .count();
            if result.is_ok() {
                assert_eq!(ends, 1);
                succeeded = true;
                break;
            }
            assert_eq!(ends, 0, "failed at byte {limit}, but left a valid end");
        }
        assert!(succeeded);
    }

    /// Regression: when `--journal` is OFF, `OpLog` skips handle/range/dir maps
    /// and JSON record construction while preserving stats parity and bounding
    /// tracked paths.
    #[test]
    fn regression_oplog_unjournaled_fast_path_stats_parity_and_bounded_paths() {
        let dir = tempfile::tempdir().unwrap();
        let unjournaled = OpLog::default();
        assert!(!unjournaled.is_journaling());
        let journaled = OpLog::open(
            &options(dir.path().join("trace")),
            &dir.path().join("mnt"),
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(journaled.is_journaling());

        for log in [&unjournaled, journaled.as_ref()] {
            log.opened(
                1,
                "/a.txt",
                libc::O_RDONLY,
                Caller::default(),
                "base".into(),
            );
            log.io(1, 0, 20, false);
            log.released(1);
            log.opened(
                2,
                "/b.txt",
                libc::O_RDWR,
                Caller::default(),
                "overlay".into(),
            );
            log.io(2, 0, 5, true);
            log.released(2);
            log.opendir(10);
            log.readdir_at(10, 0, "/", 3);
            log.readdir_at(10, 3, "/", 0);
            log.releasedir(10);
            log.record("unlink", "/c.txt", Caller::default(), None);
            log.denied("/ro.txt", "open", libc::EROFS, Caller::default());
        }

        // Unjournaled mode never populates per-fh handle or dir maps.
        assert!(unjournaled.handles.lock().unwrap().is_empty());
        assert!(unjournaled.dirs.lock().unwrap().is_empty());

        let u = unjournaled.stats(None);
        let j = journaled.stats(None);
        assert_eq!(u["bytes_read"], 20);
        assert_eq!(u["bytes_written"], 5);
        assert_eq!(u["erofs_denied"], 1);
        assert_eq!(u["files_touched"], 5);
        assert_eq!(u["ops"]["open"], 2);
        assert_eq!(u["ops"]["read"], 1);
        assert_eq!(u["ops"]["write"], 1);
        assert_eq!(u["ops"]["readdir"], 1);
        assert_eq!(u["ops"]["unlink"], 1);
        assert_eq!(u["ops"]["denied"], 1);
        assert_eq!(u["bytes_read"], j["bytes_read"]);
        assert_eq!(u["bytes_written"], j["bytes_written"]);
        assert_eq!(u["erofs_denied"], j["erofs_denied"]);
        assert_eq!(u["files_touched"], j["files_touched"]);
        for op in ["open", "read", "write", "readdir", "unlink", "denied"] {
            assert_eq!(u["ops"][op], j["ops"][op], "op {op}");
        }

        // Bounded path tracking: inserting beyond MAX_UNJOURNALED_TRACKED_PATHS caps memory.
        let bounded = OpLog::default();
        for i in 0..(MAX_UNJOURNALED_TRACKED_PATHS + 128) {
            bounded.record("unlink", &format!("/p/{i}"), Caller::default(), None);
        }
        let b = bounded.stats(None);
        assert_eq!(b["files_touched"], MAX_UNJOURNALED_TRACKED_PATHS);
        assert_eq!(b["ops"]["unlink"], MAX_UNJOURNALED_TRACKED_PATHS + 128);
    }

    /// Regression (Keystone #3): when `--journal` is enabled, the serialized JSONL
    /// output preserves exact `main` schema, keys, key ordering, ranges, and end
    /// marker formatting (no trailing newline); when disabled, no journal file is
    /// written while stats counters stay consistent.
    #[test]
    fn regression_fuse_journal_output_byte_identical_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let trace = dir.path().join("trace.jsonl");
        let mnt = dir.path().join("mnt");
        let mut opts = options(trace.clone());
        opts.sync = false;
        let caller = Caller {
            pid: 0, // pid 0 avoids host-dependent `/proc/<pid>/comm` variation
            uid: 1000,
            gid: 1000,
        };
        let journaled = OpLog::open(&opts, &mnt, None, &BTreeMap::new()).unwrap();
        let unjournaled = OpLog::default();
        assert!(journaled.is_journaling());
        assert!(!unjournaled.is_journaling());
        assert!(unjournaled.path().is_none());

        for log in [journaled.as_ref(), &unjournaled] {
            log.opened(1, "/a.txt", libc::O_RDONLY, caller, "base".into());
            log.io(1, 0, 12, false);
            log.io(1, 12, 8, false);
            log.released(1);
            log.opened(2, "/b.txt", libc::O_RDWR, caller, "overlay".into());
            log.io(2, 0, 5, true);
            log.released(2);
            log.opendir(10);
            log.readdir_at(10, 0, "/", 3);
            log.readdir_at(10, 3, "/", 0);
            log.releasedir(10);
            log.record("unlink", "/c.txt", caller, None);
            log.record("rename", "/src.txt", caller, Some("/dst.txt"));
            log.denied("/ro.txt", "open", libc::EROFS, caller);
        }
        journaled.mark(b"checkpoint").unwrap();
        journaled.finish().unwrap();
        unjournaled.finish().unwrap();

        let raw = std::fs::read_to_string(&trace).unwrap();
        // `end` must not end with a newline (partial-write safety contract).
        assert!(
            !raw.ends_with('\n'),
            "end record must have no trailing newline"
        );
        let lines: Vec<&str> = raw.split('\n').collect();
        assert_eq!(lines.len(), 11, "header + 9 events + end: {lines:?}");

        // Normalize only dynamic clock fields (`ts`, `first_ts`, `t0`) and temp mount
        // path, asserting both that each raw line is already canonical compact JSON
        // (exact key order & no extra whitespace) and that it matches `main`'s schema
        // byte-for-byte.
        let mut normalized = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            let mut v: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                *line,
                serde_json::to_string(&v).unwrap(),
                "line {i} raw bytes must match canonical compact key-sorted JSON"
            );
            let obj = v.as_object_mut().unwrap();
            if obj.contains_key("ts") {
                obj.insert("ts".into(), json!(0));
            }
            if obj.contains_key("first_ts") {
                obj.insert("first_ts".into(), json!(0));
            }
            if obj.contains_key("mount") {
                obj.insert("mount".into(), json!("/MNT"));
            }
            if obj.contains_key("t0") {
                obj.insert("t0".into(), json!("T0"));
            }
            normalized.push(serde_json::to_string(&v).unwrap());
        }
        let denied_line = format!(
            r#"{{"errno":{},"gid":1000,"op":"denied","path":"ro.txt","pid":0,"ts":0,"uid":1000,"what":"open"}}"#,
            libc::EROFS
        );
        let expected: Vec<String> = vec![
            r#"{"base_digest":"","clock":"monotonic_ns","journal":1,"mount":"/MNT","observation":{"exclude":[".git/**"],"not_observed":["lookup","getattr","page_cache_reads","mmap_reads","other_protocols","outside_mount"],"reads":"all","sync":false},"overlay":null,"stack_digest":"","t0":"T0"}"#.into(),
            r#"{"flags":"r","gid":1000,"layer":"base","op":"open","path":"a.txt","pid":0,"ts":0,"uid":1000}"#.into(),
            r#"{"bytes":20,"count":2,"first_ts":0,"gid":1000,"layer":"base","op":"read","path":"a.txt","pid":0,"ranges":[[0,20]],"ts":0,"uid":1000}"#.into(),
            r#"{"flags":"rw","gid":1000,"layer":"overlay","op":"open","path":"b.txt","pid":0,"ts":0,"uid":1000}"#.into(),
            r#"{"bytes":5,"count":1,"first_ts":0,"gid":1000,"layer":"overlay","op":"write","path":"b.txt","pid":0,"ranges":[[0,5]],"ts":0,"uid":1000}"#.into(),
            r#"{"entries":3,"op":"readdir","path":"","ts":0}"#.into(),
            r#"{"gid":1000,"op":"unlink","path":"c.txt","pid":0,"ts":0,"uid":1000}"#.into(),
            r#"{"gid":1000,"op":"rename","path":"src.txt","pid":0,"to":"dst.txt","ts":0,"uid":1000}"#.into(),
            denied_line,
            r#"{"label":"checkpoint","op":"mark","ts":0}"#.into(),
            r#"{"excluded":0,"op":"end","records":9,"ts":0}"#.into(),
        ];
        assert_eq!(normalized, expected);

        // Unjournaled fast path writes nothing to disk and preserves core stats.
        let u = unjournaled.stats(None);
        let j = journaled.stats(None);
        assert_eq!(u["bytes_read"], j["bytes_read"]);
        assert_eq!(u["bytes_written"], j["bytes_written"]);
        assert_eq!(u["erofs_denied"], j["erofs_denied"]);
        assert_eq!(u["files_touched"], j["files_touched"]);
        for op in ["open", "write", "readdir", "unlink", "rename", "denied"] {
            assert_eq!(u["ops"][op], j["ops"][op], "op {op}");
        }
        assert!(u["ops"]["read"].as_u64().unwrap() >= 1);
    }
}
