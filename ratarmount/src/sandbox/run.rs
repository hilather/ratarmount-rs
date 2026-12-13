//! One-shot container runner. The mount child owns the only overlay writer.

use crate::control_socket_path;
use clap::Args;
use ratarmount_compositing::OverlayMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::ffi::OsString;
#[expect(
    clippy::disallowed_types,
    reason = r###"internal-read:v1 {"id":"IR-E0136-T01","item":"ratarmount::sandbox::run","disposition":"support","category":"builder-type-support","reason":"Builder type support: Import OpenOptions for sandbox run locking and state output.","creation":{"policy":"none","basis":"This is a type/import reference; it acquires no file or directory."}}"###
)]
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
static SIGNAL: AtomicI32 = AtomicI32::new(0);

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long)]
    base: PathBuf,
    #[arg(long)]
    lower: Vec<PathBuf>,
    #[arg(long)]
    top: PathBuf,
    /// Trust a known sha256:<hex> base digest (from `overlay digest-base` or `snapshot`), or `none`.
    #[arg(long, value_name = "sha256:HEX|none")]
    base_digest: Option<ratarmount_compositing::BaseDigestRequest>,
    /// Use a private RAM overlay; copy it to --top after unmount.
    #[arg(long)]
    tmpfs: bool,
    #[arg(long)]
    image: String,
    #[arg(long, default_value = "/repo")]
    bind: String,
    #[arg(long = "env")]
    env: Vec<String>,
    #[arg(long)]
    cpus: Option<String>,
    #[arg(long)]
    memory: Option<String>,
    #[arg(long, default_value = "none", value_parser = ["none", "bridge", "host"])]
    network: String,
    /// Maximum number of processes in the container (docker/podman `--pids-limit`).
    #[arg(long, default_value_t = 4096, allow_hyphen_values = true)]
    pids_limit: i64,
    /// Add a Linux capability back (all are dropped by default); repeatable.
    #[arg(long, value_name = "CAP", value_parser = parse_cap)]
    cap_add: Vec<String>,
    #[arg(long)]
    journal: bool,
    #[arg(long)]
    readonly: Vec<String>,
    #[arg(long)]
    allow: Vec<String>,
    #[arg(long, value_parser = ratarmount_compositing::parse_overlay_size)]
    quota: Option<u64>,
    /// Overlay database durability of the mount (`relaxed`: no fsyncs; an OS crash can
    /// corrupt --top, see the mount's `--overlay-durability`).
    #[arg(long, value_parser = ["full", "relaxed"], default_value = "full")]
    overlay_durability: String,
    #[arg(long)]
    timeout: Option<u64>,
    #[arg(long, value_parser = ["docker", "podman"])]
    runtime: Option<String>,
    #[arg(long)]
    seal: bool,
    #[arg(long)]
    pack: Option<PathBuf>,
    /// Suppress harness progress on stderr. Stdout is always one JSON object.
    #[arg(long)]
    json: bool,
    #[arg(last = true, required = true, num_args = 1..)]
    command: Vec<OsString>,
}

fn parse_cap(value: &str) -> Result<String, String> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Ok(value.to_string())
    } else {
        Err(format!(
            "invalid capability name {value:?} (use [A-Za-z0-9_]+)"
        ))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ProcessIdentity {
    pid: u32,
    start: Option<String>,
}

impl ProcessIdentity {
    fn new(pid: u32) -> Self {
        Self {
            pid,
            start: process_start(pid).ok().flatten(),
        }
    }

    fn alive(&self) -> bool {
        if self.pid == 0 || self.pid > i32::MAX as u32 {
            return false;
        }
        if let Some(start) = &self.start {
            // An unreadable stat is not proof of exit: report busy.
            return process_start(self.pid).map_or(true, |now| now.as_ref() == Some(start));
        }
        // On platforms without /proc, conservatively treat a live PID as busy.
        unsafe { libc::kill(self.pid as i32, 0) == 0 }
    }
}

fn is_runner(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let same_exe =
            fs::read_link(format!("/proc/{pid}/exe")).ok() == std::env::current_exe().ok();
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0117-M01","item":"ratarmount::sandbox::run::is_runner","disposition":"out-of-family","category":"kernel-or-process-introspection","reason":"/proc or mount-table introspection","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let argv = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let words: Vec<_> = argv.split(|b| *b == 0).collect();
        same_exe
            && words
                .windows(2)
                .any(|w| w == [b"sandbox".as_slice(), b"run".as_slice()])
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

/// The start time of a live, non-zombie `pid`. `Ok(None)` means the process
/// is gone (or a zombie); any other read failure (EMFILE, EIO, ...) is an
/// error, never evidence that the process exited.
fn process_start(pid: u32) -> io::Result<Option<String>> {
    #[cfg(all(test, target_os = "linux"))]
    cleanup_test_hooks::stat(pid)?;
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0118-M01","item":"ratarmount::sandbox::run::process_start","disposition":"out-of-family","category":"kernel-or-process-introspection","reason":"/proc or mount-table introspection","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ESRCH) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    // comm can contain spaces and ')'; starttime is field 22.
    let malformed = || io::Error::other(format!("malformed /proc/{pid}/stat"));
    let fields = stat.rsplit_once(") ").ok_or_else(malformed)?.1;
    if fields.starts_with("Z ") {
        return Ok(None);
    }
    Ok(Some(
        fields
            .split_whitespace()
            .nth(19)
            .ok_or_else(malformed)?
            .into(),
    ))
}

/// Send `signal` to the recorded process; returns whether it was sent. On Linux
/// with pidfds (5.3+), open the pidfd before comparing start times and signal
/// through it, so a reused PID cannot receive the signal. On ENOSYS (older
/// kernels), compare then kill(2), narrowing but not closing the reuse race.
/// Without a usable recorded or current start time (e.g. no /proc, macOS),
/// never signal the recorded PID.
fn signal_recorded(identity: &ProcessIdentity, signal: libc::c_int) -> io::Result<bool> {
    #[cfg(all(test, target_os = "linux"))]
    cleanup_test_hooks::signal(identity.pid, signal)?;
    let (Some(start), Ok(pid @ 1..)) = (identity.start.as_deref(), i32::try_from(identity.pid))
    else {
        return Ok(false);
    };
    #[cfg(target_os = "linux")]
    {
        use rustix::io::Errno;
        use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
        let named = Signal::from_named_raw(signal)
            .ok_or_else(|| io::Error::other(format!("unnamed signal {signal}")))?;
        let Some(pid) = Pid::from_raw(pid) else {
            return Ok(false);
        };
        match pidfd_open(pid, PidfdFlags::empty()) {
            // A stat read error (e.g. EMFILE while the pidfd is held) is
            // returned, so the caller keeps the record and retries.
            Ok(pidfd) if process_start(identity.pid)?.as_deref() == Some(start) => {
                return match pidfd_send_signal(&pidfd, named) {
                    Ok(()) => Ok(true),
                    Err(Errno::SRCH) => Ok(false),
                    Err(error) => Err(error.into()),
                };
            }
            // Another process has the PID now, or the recorded one exited. EINVAL
            // (before Linux 6.9) means the PID names a thread, never a recorded
            // process: records hold process IDs (`Child::id()`).
            Ok(_) | Err(Errno::SRCH | Errno::INVAL) => return Ok(false),
            // No pidfds before Linux 5.3: compare and signal by number below.
            Err(Errno::NOSYS) => {}
            Err(error) => return Err(error.into()),
        }
    }
    if process_start(identity.pid)?.as_deref() != Some(start) {
        return Ok(false);
    }
    if unsafe { libc::kill(pid, signal) } == 0 {
        return Ok(true);
    }
    match io::Error::last_os_error() {
        error if error.raw_os_error() == Some(libc::ESRCH) => Ok(false),
        error => Err(error),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod cleanup_test_hooks {
    use super::*;
    use std::cell::RefCell;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Event {
        StopEntry,
        Runtime(String),
        Signal {
            pid: u32,
            signal: i32,
            injected: bool,
        },
        Unmount {
            path: PathBuf,
            occurrence: usize,
            injected: bool,
        },
        Warning(String),
    }

    struct State {
        signal: (u32, i32),
        unmount_fault: Option<usize>,
        unmount_count: usize,
        events: Vec<Event>,
    }

    thread_local! {
        static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
        static STAT_FAULT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    }

    /// Fail `/proc/<pid>/stat` reads for `pid` with EMFILE on this thread.
    pub struct StatFault;
    impl StatFault {
        pub fn arm(pid: u32) -> Self {
            STAT_FAULT.set(Some(pid));
            Self
        }
    }
    impl Drop for StatFault {
        fn drop(&mut self) {
            STAT_FAULT.set(None);
        }
    }

    pub fn stat(pid: u32) -> io::Result<()> {
        if STAT_FAULT.get() == Some(pid) {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        Ok(())
    }

    pub struct Guard;
    impl Guard {
        pub fn arm(pid: u32, signal: i32, unmount_fault: Option<usize>) -> Self {
            STATE.with_borrow_mut(|state| {
                assert!(state.is_none(), "cleanup fault guards must not nest");
                *state = Some(State {
                    signal: (pid, signal),
                    unmount_fault,
                    unmount_count: 0,
                    events: Vec::new(),
                });
            });
            Self
        }

        pub fn events(&self) -> Vec<Event> {
            STATE.with_borrow(|state| state.as_ref().unwrap().events.clone())
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            STATE.with_borrow_mut(|state| *state = None);
        }
    }

    pub fn record(event: Event) {
        STATE.with_borrow_mut(|state| {
            if let Some(state) = state {
                if event == Event::StopEntry {
                    state.unmount_count = 0;
                }
                state.events.push(event);
            }
        });
    }

    pub fn signal(pid: u32, signal: i32) -> io::Result<()> {
        STATE.with_borrow_mut(|state| {
            if let Some(state) = state {
                let injected = state.signal == (pid, signal);
                state.events.push(Event::Signal {
                    pid,
                    signal,
                    injected,
                });
                if injected {
                    return Err(io::Error::other("injected-signal"));
                }
            }
            Ok(())
        })
    }

    pub fn unmount(path: &Path) -> io::Result<()> {
        STATE.with_borrow_mut(|state| {
            if let Some(state) = state {
                state.unmount_count += 1;
                let injected = state.unmount_fault == Some(state.unmount_count);
                state.events.push(Event::Unmount {
                    path: path.into(),
                    occurrence: state.unmount_count,
                    injected,
                });
                if injected {
                    return Err(io::Error::other("injected-unmount"));
                }
            }
            Ok(())
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PidRecord {
    #[serde(flatten)]
    owner: ProcessIdentity,
    mountpoint: PathBuf,
    container: String,
    runtime: PathBuf,
    mount_child: Option<ProcessIdentity>,
    #[serde(default)]
    runtime_child: Option<ProcessIdentity>,
    ram_top: Option<PathBuf>,
}

/// Kept separately from the replaceable PID record to serialize stale recovery
/// and publication, including when two callers open the same old PID inode.
struct RunLock(File);
impl RunLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        let file = {
            #[expect(
                clippy::disallowed_types,
                reason = r###"internal-read:v1 {"id":"IR-B0119-T01","item":"<ratarmount::sandbox::run::RunLock>::acquire","disposition":"support","mode_policy":"unchanged-from-e6ca64e","category":"builder-type-support","reason":"Builder type support: Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"none","basis":"This is a type/import reference; it acquires no file or directory."}}"###
            )]
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0119-M01","item":"<ratarmount::sandbox::run::RunLock>::acquire","disposition":"support","mode_policy":"unchanged-from-e6ca64e","category":"builder-setup","reason":"Prepare the builder for this item's separately reviewed open/create leaf.","creation":{"policy":"none","basis":"Builder construction/setup only; the separate open/create leaf owns pathname acquisition and permissions."},"supports_disposition":"output-owner","baseline_reason":"Preserve this reviewed output acquisition and its existing permissions."}"###
            )]
            let mut __inventory_value_0 = OpenOptions::new();
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-E0137-M01","item":"<ratarmount::sandbox::run::RunLock>::acquire","disposition":"output-owner","category":"runtime-lock","reason":"Permit creating the sandbox run coordination lock without truncating its inode.","creation":{"policy":"create-or-open","basis":"The lock uses mode 0600 and NOFOLLOW/CLOEXEC, truncate(false), and a nonblocking exclusive flock retained in RunLock."}}"###
            )]
            let __inventory_value_1 = __inventory_value_0.read(true).write(true).create(true);
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0119-M02","item":"<ratarmount::sandbox::run::RunLock>::acquire","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
            )]
            let __inventory_value_2 = __inventory_value_1
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path);
            __inventory_value_2
        }?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::other("another sandbox run owns this top"));
        }
        Ok(Self(file))
    }
}
impl Drop for RunLock {
    fn drop(&mut self) {
        // Explicit (#187): a forked child may hold a copy of the descriptor.
        if unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0 {
            log::warn!(
                "releasing the sandbox run lock: {}",
                io::Error::last_os_error()
            );
        }
    }
}

extern "C" fn on_signal(signal: libc::c_int) {
    SIGNAL.store(signal, Ordering::Relaxed);
}
struct Signals(Vec<(libc::c_int, libc::sigaction)>);
impl Signals {
    fn install() -> io::Result<Self> {
        SIGNAL.store(0, Ordering::Relaxed);
        let mut guard = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut previous = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_signal as *const () as usize;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            }
            if unsafe { libc::sigaction(signal, &action, &mut previous) } != 0 {
                return Err(io::Error::last_os_error());
            }
            guard.0.push((signal, previous));
        }
        Ok(guard)
    }
}
impl Drop for Signals {
    fn drop(&mut self) {
        for (signal, previous) in &self.0 {
            unsafe {
                libc::sigaction(*signal, previous, std::ptr::null_mut());
            }
        }
    }
}

fn sidecar(top: &Path, suffix: &str) -> PathBuf {
    let mut path = top.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
}
fn pid_path(top: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(top.file_name().expect("validated top"));
    name.push(".ratarmount-run.pid");
    top.with_file_name(name)
}
fn absolute_top(top: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(top)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("--top must name a directory, not /"))?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("--top needs a parent"))?;
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-E0138-M01","item":"ratarmount::sandbox::run::absolute_top","disposition":"output-owner","category":"sandbox-parent-directory","reason":"Create the parent of the requested absolute sandbox top before canonicalizing it.","creation":{"policy":"recursive-directory","basis":"The top name must identify a child rather than /; its parent is canonicalized and an existing top is checked against symlink/non-directory substitution."}}"###
    )]
    fs::create_dir_all(parent)?;
    let path = parent.canonicalize()?.join(name);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(io::Error::other("--top must be a directory, not a symlink"));
        }
    }
    Ok(path)
}

fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}
fn find_runtime(args: &RunArgs) -> io::Result<PathBuf> {
    if let Some(path) = std::env::var_os("RATARMOUNT_SANDBOX_RUNTIME") {
        let path = PathBuf::from(path);
        if !executable(&path) {
            return Err(io::Error::other(
                "RATARMOUNT_SANDBOX_RUNTIME must name an executable",
            ));
        }
        return path.canonicalize();
    }
    for name in args
        .runtime
        .as_deref()
        .map_or_else(|| vec!["docker", "podman"], |r| vec![r])
    {
        for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
            let path = dir.join(name);
            if executable(&path) {
                return path.canonicalize();
            }
        }
    }
    Err(io::Error::other(
        "no container runtime found; install docker or podman, or set RATARMOUNT_SANDBOX_RUNTIME",
    ))
}

fn runtime_argv(args: &RunArgs, mount: &Path, name: &str, uid: u32, gid: u32) -> Vec<OsString> {
    let mut volume = mount.as_os_str().to_os_string();
    volume.push(":");
    volume.push(&args.bind);
    let mut argv: Vec<OsString> = ["run", "--rm", "--name", name, "-v"]
        .into_iter()
        .map(Into::into)
        .collect();
    argv.push(volume);
    argv.extend(["-w", &args.bind, "--network", &args.network].map(Into::into));
    for (flag, value) in [("--cpus", &args.cpus), ("--memory", &args.memory)] {
        if let Some(value) = value {
            argv.extend([flag.into(), value.into()]);
        }
    }
    for env in &args.env {
        argv.extend(["-e".into(), env.into()]);
    }
    argv.extend([
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--pids-limit".into(),
        args.pids_limit.to_string().into(),
    ]);
    for cap in &args.cap_add {
        argv.extend(["--cap-add".into(), cap.into()]);
    }
    argv.extend([
        "--user".into(),
        format!("{uid}:{gid}").into(),
        args.image.clone().into(),
    ]);
    argv.extend(args.command.iter().cloned());
    argv
}

fn supervised(command: &mut Command) -> &mut Command {
    command.process_group(0);
    #[cfg(target_os = "linux")]
    {
        let parent = std::process::id() as libc::pid_t;
        // Only async-signal-safe syscalls between fork and exec. This closes
        // the SIGKILL window before spawn returns and the child PID is saved.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(125);
                }
                Ok(())
            });
        }
    }
    command
}

fn wait_bounded(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let now = Instant::now();
        if now >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child cleanup timed out",
            ));
        }
        let step = super::process::next_poll_delay(&mut delay).min(deadline - now);
        std::thread::sleep(step);
    }
}
fn runtime_control(record: &PidRecord, verb: &str) -> io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    cleanup_test_hooks::record(cleanup_test_hooks::Event::Runtime(verb.into()));
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0120-M01","item":"ratarmount::sandbox::run::runtime_control","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
    )]
    let mut diagnostic = tempfile::tempfile()?;
    let mut command = Command::new(&record.runtime);
    command.arg(verb);
    if verb == "rm" {
        command.arg("-f");
    }
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0121-M01","item":"ratarmount::sandbox::run::runtime_control","disposition":"out-of-family","category":"runtime-resource-or-descriptor-handoff","reason":"child stdio setup","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let mut child = command
        .arg(&record.container)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(diagnostic.try_clone()?)
        .spawn()?;
    let status = wait_bounded(&mut child, CLEANUP_TIMEOUT)?;
    if status.success() {
        return Ok(());
    }
    diagnostic.rewind()?;
    let mut message = String::new();
    diagnostic.take(64 * 1024).read_to_string(&mut message)?;
    let lower = message.to_ascii_lowercase();
    // --rm normally wins this race. Other errors must retain recovery state;
    // killing the local CLI alone does not stop a container in the daemon.
    if lower.contains("no such container")
        || lower.contains("no container with name")
        || (verb == "kill" && lower.contains("is not running"))
    {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "runtime {verb} failed ({status}): {message}"
    )))
}

fn mounted(path: &Path) -> io::Result<bool> {
    Ok(super::process::mountpoints()?.iter().any(|p| p == path))
}
/// Unmounts `path` if mounted. Returns `Ok(true)` if an active mount was
/// unmounted, or `Ok(false)` if `path` was not mounted.
fn unmount(path: &Path) -> io::Result<bool> {
    #[cfg(all(test, target_os = "linux"))]
    cleanup_test_hooks::unmount(path)?;
    if !mounted(path)? {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    let attempts = [
        ("fusermount3", vec!["-u"]),
        ("fusermount3", vec!["-u", "-z"]),
    ];
    #[cfg(not(target_os = "linux"))]
    let attempts = [("umount", vec![]), ("umount", vec!["-f"])];
    for (program, flags) in attempts {
        if let Ok(mut child) = Command::new(program)
            .args(flags)
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let _ = wait_bounded(&mut child, CLEANUP_TIMEOUT);
        }
        if !mounted(path)? {
            return Ok(true);
        }
    }
    Err(io::Error::other(format!(
        "cannot unmount {} (recovery record retained)",
        path.display()
    )))
}
fn wait_database(top: &Path) -> io::Result<()> {
    // Only a missing entry is "no database" (R7-E2).
    if ratarmount_compositing::overlay_db_absent(top) {
        return Ok(());
    }
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    let mut delay = Duration::from_millis(1);
    loop {
        match OverlayMeta::read(top) {
            Ok(_) => return Ok(()),
            Err(error) if error.is_locked() => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::other(error));
                }
                let step = super::process::next_poll_delay(&mut delay).min(deadline - now);
                std::thread::sleep(step);
            }
            Err(error) => return Err(io::Error::other(error)),
        }
    }
}

/// Longest control socket path the platforms accept (`sun_path`, macOS 104).
const MAX_SOCKET_PATH: usize = 100;

/// The private `ratarmount-run-XXXXXX` parent: a 0700 directory owned by the
/// caller that holds the mountpoint (`mnt`) and the mount child's control
/// socket, outside the container's bind. A user who is not the caller cannot
/// traverse it, so `allow_other` does not expose the mounted tree. Under `/tmp`
/// when the default temporary directory would make the socket path too long
/// for `sun_path`.
fn create_run_dir() -> io::Result<PathBuf> {
    create_run_dir_in(&std::env::temp_dir())
}

fn create_run_dir_in(default: &Path) -> io::Result<PathBuf> {
    // The directory is canonicalized after creation (`run` resolves it), so the
    // socket length must be judged on the resolved path: a short `TMPDIR`
    // symlink to a long directory would otherwise overflow `sun_path`.
    let resolved = default.canonicalize();
    let default = resolved.as_deref().unwrap_or(default);
    let probe = control_socket_path(Path::new(""), u32::MAX);
    let mut builder = tempfile::Builder::new();
    builder.prefix(RUN_DIR_PREFIX);
    let long = default.as_os_str().len()
        + format!("/{RUN_DIR_PREFIX}XXXXXX").len()
        + 1
        + probe.as_os_str().len()
        > MAX_SOCKET_PATH;
    let dir = if long {
        // `/tmp` is a symlink to `/private/tmp` on macOS; the directory is
        // judged (and later canonicalized) at its resolved, longer path.
        let tmp = Path::new("/tmp");
        {
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0122-M01","item":"ratarmount::sandbox::run::create_run_dir_in","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
            )]
            let __inventory_value_0 =
                builder.tempdir_in(tmp.canonicalize().as_deref().unwrap_or(tmp));
            __inventory_value_0
        }?
    } else {
        {
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0123-M01","item":"ratarmount::sandbox::run::create_run_dir_in","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
            )]
            let __inventory_value_0 = builder.tempdir_in(default);
            __inventory_value_0
        }?
    };
    // Created with the umask's mode: restrict it before anything is placed
    // inside (the mode is asserted, not assumed).
    fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    Ok(dir.keep())
}

/// Name prefix of the private parent (also the container name's prefix).
const RUN_DIR_PREFIX: &str = "ratarmount-run-";

/// The private parent of a recorded mountpoint, when the mountpoint is
/// `<parent>/mnt` and the parent is one this module made: named
/// `ratarmount-run-*`, not `/tmp`, owned by the caller, mode 0700. Records
/// written before the private parent existed (mountpoint directly in `/tmp`)
/// have none.
fn private_parent(mountpoint: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    if mountpoint.file_name()? != "mnt" {
        return None;
    }
    let parent = mountpoint.parent()?;
    if parent == Path::new("/tmp")
        || !parent
            .file_name()?
            .to_string_lossy()
            .starts_with(RUN_DIR_PREFIX)
    {
        return None;
    }
    let meta = fs::symlink_metadata(parent).ok()?;
    let (uid, _) = crate::caller_ids();
    (meta.is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700)
        .then(|| parent.to_path_buf())
}

struct Cleanup {
    control_dir: Option<PathBuf>,
    record: PidRecord,
    pid_file: PathBuf,
    top: PathBuf,
    mount_child: Option<Child>,
    runtime_child: Option<Child>,
    stopped: bool,
    runtime_stopped: bool,
}
impl Cleanup {
    fn save(&self) -> io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0124-M01","item":"<ratarmount::sandbox::run::Cleanup>::save","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
        )]
        let mut file = tempfile::NamedTempFile::new_in(self.pid_file.parent().unwrap())?;
        serde_json::to_writer(&mut file, &self.record)?;
        file.as_file().sync_all()?;
        file.persist(&self.pid_file).map_err(io::Error::other)?;
        Ok(())
    }

    /// Records that the owned `runtime_child` has exited and been reaped.
    /// When it exited cleanly (`status.success()`), `--rm` already cleaned up
    /// the container, so `stop_runtime_steps` can skip redundant `kill`/`rm`
    /// subprocess spawns. Non-zero or signal exits still run `kill`/`rm`.
    fn record_runtime_exit(&mut self, status: ExitStatus) -> i32 {
        use std::os::unix::process::ExitStatusExt;
        self.runtime_child = None;
        self.record.runtime_child = None;
        if status.success() {
            self.runtime_stopped = true;
        }
        status.code().unwrap_or(128 + status.signal().unwrap_or(0))
    }

    fn stop_runtime(&mut self) -> io::Result<()> {
        let mut signal_error = None;
        let result = self.stop_runtime_steps(&mut signal_error);
        signal_error.map_or(result, Err)
    }

    // Keep signal errors separate so stop() can prefer the first one even if
    // another cleanup step fails. A failed signal leaves runtime_stopped false.
    fn stop_runtime_steps(&mut self, signal_error: &mut Option<io::Error>) -> io::Result<()> {
        if self.runtime_stopped {
            return Ok(());
        }
        let kill_result = runtime_control(&self.record, "kill");
        let rm_result = runtime_control(&self.record, "rm");
        let had_client = self.runtime_child.is_some() || self.record.runtime_child.is_some();
        if let Some(mut child) = self.runtime_child.take() {
            let _ = wait_bounded(&mut child, CLEANUP_TIMEOUT);
        } else if let Some(child) = &self.record.runtime_child {
            *signal_error = signal_recorded(child, libc::SIGKILL).err();
        }
        if had_client {
            // A timeout can fire before `run` has created the container. Reap
            // the client before a second removal so it cannot create it later.
            let _ = runtime_control(&self.record, "kill");
            runtime_control(&self.record, "rm")?;
        } else {
            kill_result.and(rm_result)?;
        }
        if signal_error.is_none() {
            self.runtime_stopped = true;
        }
        Ok(())
    }

    fn stop(&mut self) -> io::Result<()> {
        #[cfg(all(test, target_os = "linux"))]
        cleanup_test_hooks::record(cleanup_test_hooks::Event::StopEntry);
        if self.stopped {
            return Ok(());
        }
        // Attempt all cleanup steps even if the runtime is broken.
        let mut signal_error = None;
        let runtime_result = self.stop_runtime_steps(&mut signal_error);
        let unmount_result = unmount(&self.record.mountpoint);
        let owned_mount_reaped = if let Some(mut child) = self.mount_child.take() {
            wait_bounded(&mut child, CLEANUP_TIMEOUT).is_ok()
        } else {
            if let Some(child) = &self.record.mount_child {
                // A stale foreground child may still be initializing.
                match signal_recorded(child, libc::SIGTERM) {
                    Ok(true) => {
                        let deadline = Instant::now() + CLEANUP_TIMEOUT;
                        let mut delay = Duration::from_millis(1);
                        while child.alive() {
                            let now = Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let step =
                                super::process::next_poll_delay(&mut delay).min(deadline - now);
                            std::thread::sleep(step);
                        }
                        if let Err(error) = signal_recorded(child, libc::SIGKILL) {
                            signal_error.get_or_insert(error);
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        signal_error.get_or_insert(error);
                    }
                }
            }
            false
        };
        // Catch a mount that completed while an initializing or stale child was
        // being stopped; skip when our own mount was already unmounted and reaped.
        let second_unmount_result = if matches!(unmount_result, Ok(true)) && owned_mount_reaped {
            Ok(false)
        } else {
            unmount(&self.record.mountpoint)
        };
        // Return the first signal failure after the remaining stop steps, and
        // before marking success, so Drop retries and retains the PID record.
        if let Some(error) = signal_error {
            return Err(error);
        }
        unmount_result?;
        second_unmount_result?;
        runtime_result?;
        let source = self.record.ram_top.as_deref().unwrap_or(&self.top);
        wait_database(source)?;
        if let Some(ram) = &self.record.ram_top {
            if ram.exists() {
                copy_tree(ram, &self.top)?;
                fs::remove_dir_all(ram)?;
            }
        }
        let _ = fs::remove_dir(&self.record.mountpoint);
        // The private parent also holds the control socket: removing it whole
        // leaves nothing behind however the mount child died. A recovered
        // record has no `control_dir`; derive it under the same ownership rule.
        let parent = self
            .control_dir
            .take()
            .or_else(|| private_parent(&self.record.mountpoint));
        if let Some(dir) = parent {
            let _ = fs::remove_dir_all(dir);
        }
        self.stopped = true;
        Ok(())
    }
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        match self.stop() {
            Ok(()) => {
                let _ = fs::remove_file(&self.pid_file);
            }
            Err(error) => {
                let warning = cleanup_warning(&error, &self.pid_file);
                #[cfg(all(test, target_os = "linux"))]
                cleanup_test_hooks::record(cleanup_test_hooks::Event::Warning(warning.clone()));
                eprintln!("{warning}");
            }
        }
    }
}

/// The stderr line for a failed cleanup. The error can carry a runtime's own
/// stderr, which may echo a credentialed image or base URL.
fn cleanup_warning(error: &io::Error, pid_file: &Path) -> String {
    format!(
        "sandbox run cleanup: {}; retained {}",
        ratarmount_core::redact_urls_in_text(&error.to_string()),
        pid_file.display()
    )
}

fn copy_tree(source: &Path, destination: &Path) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-E0139-M01","item":"ratarmount::sandbox::run::copy_tree","disposition":"output-owner","category":"sandbox-recovery-directory","reason":"Create the recovery-copy destination before recursively copying the sandbox tree.","creation":{"policy":"recursive-directory","basis":"The recovery copier checks and removes incompatible existing destinations without following their symlinks; directory defaults remain unchanged."}}"###
    )]
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        let meta = fs::symlink_metadata(entry.path())?;
        // This destination is empty on first use. A partial recovery copy may
        // exist; never follow one of its symlinks while resuming the copy.
        if let Ok(existing) = fs::symlink_metadata(&target) {
            if !existing.is_dir() || !meta.is_dir() {
                fs::remove_file(&target)?;
            }
        }
        if meta.file_type().is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path())?, target)?;
        } else if meta.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if meta.is_file() {
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0125-M01","item":"ratarmount::sandbox::run::copy_tree","disposition":"out-of-family","category":"patch-or-bundle-input","reason":"copy of the run's result tree for the report","mode_policy":"unchanged-from-e6ca64e","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
            )]
            fs::copy(entry.path(), &target)?;
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0126-M01","item":"ratarmount::sandbox::run::copy_tree","disposition":"out-of-family","category":"patch-or-bundle-input","reason":"copy of the run's result tree for the report","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
            )]
            File::open(&target)?
                .set_times(std::fs::FileTimes::new().set_modified(meta.modified()?))?;
        } else {
            return Err(io::Error::other(
                "RAM overlay contains an unsupported special file",
            ));
        }
    }
    fs::set_permissions(destination, fs::metadata(source)?.permissions())?;
    Ok(())
}

fn recover(pid_file: &Path, top: &Path) -> io::Result<()> {
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0127-M01","item":"ratarmount::sandbox::run::recover","disposition":"out-of-family","category":"structured-control-record","reason":"sandbox supervisor/run state or attempt log","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let bytes = match fs::read(pid_file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let record: PidRecord = serde_json::from_slice(&bytes)?;
    if record.owner.alive() && is_runner(record.owner.pid) {
        return Err(io::Error::other("recorded sandbox run is still alive"));
    }
    let mut cleanup = Cleanup {
        control_dir: None,
        record,
        pid_file: pid_file.into(),
        top: top.into(),
        mount_child: None,
        runtime_child: None,
        stopped: false,
        runtime_stopped: false,
    };
    cleanup.stop()
}

fn mount_argv(args: &RunArgs, top: &Path, mount: &Path, journal: &Path) -> Vec<OsString> {
    let mut argv: Vec<OsString> = [
        "-f",
        "--sandbox",
        "--control-interface",
        "--control-socket-only",
        "-w",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    argv.push(top.into());
    for lower in &args.lower {
        argv.extend(["--lower".into(), lower.into()]);
    }
    for rule in &args.readonly {
        argv.extend(["--overlay-readonly".into(), rule.into()]);
    }
    for rule in &args.allow {
        argv.extend(["--overlay-allow".into(), rule.into()]);
    }
    if let Some(quota) = args.quota {
        argv.extend(["--overlay-quota".into(), quota.to_string().into()]);
    }
    if args.journal {
        argv.extend(["--journal".into(), journal.into()]);
    }
    // Only when chosen: a `full` run keeps its historical argv (#328).
    if args.overlay_durability == "relaxed" {
        argv.push("--overlay-durability=relaxed".into());
    }
    // Before `--`: after it clap would read the flag as a positional input.
    match &args.base_digest {
        Some(ratarmount_compositing::BaseDigestRequest::Supplied(digest)) => {
            argv.extend(["--base-digest".into(), digest.into()]);
        }
        Some(ratarmount_compositing::BaseDigestRequest::None) => {
            argv.extend(["--base-digest".into(), "none".into()]);
        }
        _ => {}
    }
    argv.extend(["--".into(), args.base.as_os_str().into(), mount.into()]);
    argv
}

/// The mount keeps its overlay, journal and report files beside `--top`; a
/// `--top` inside a directory base would change that base's identity.
fn refuse_top_inside_base(args: &RunArgs) -> io::Result<()> {
    if !args.base.is_dir() {
        return Ok(());
    }
    let (_, inside) =
        ratarmount_compositing::resolve_base_excludes(&args.base, std::slice::from_ref(&args.top))
            .map_err(io::Error::other)?;
    if inside.paths().is_empty() {
        Ok(())
    } else {
        Err(io::Error::other("--top must be outside --base"))
    }
}

fn mount_ready(cleanup: &mut Cleanup, stderr: &mut File, base: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut delay = Duration::from_millis(1);
    loop {
        if mounted(&cleanup.record.mountpoint)? {
            return Ok(());
        }
        let exited = cleanup.mount_child.as_mut().unwrap().try_wait()?.is_some();
        let now = Instant::now();
        if exited || now >= deadline || SIGNAL.load(Ordering::Relaxed) != 0 {
            stderr.rewind()?;
            let mut diagnostic = String::new();
            stderr.take(64 * 1024).read_to_string(&mut diagnostic)?;
            // Defence in depth: the mount child already redacts, but a library
            // error may still echo the raw `--base` URL it was given.
            let raw = base.to_string_lossy();
            let shown = ratarmount_core::redact_base_url(&raw);
            if shown != raw {
                diagnostic = diagnostic.replace(raw.as_ref(), &shown);
            }
            // A library may also echo a rewritten form (`webdav://` as `http://`).
            let diagnostic = ratarmount_core::redact_urls_in_text(&diagnostic);
            return Err(io::Error::other(format!(
                "mount did not become ready: {diagnostic}"
            )));
        }
        let step = super::process::next_poll_delay(&mut delay).min(deadline - now);
        std::thread::sleep(step);
    }
}

/// Ask the mount's control socket for `status` (5 s timeouts).
fn control_status(socket: &Path) -> io::Result<String> {
    use std::io::{Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    stream.write_all(b"status\n")?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(reply)
}

fn counters(socket: &Path) -> io::Result<u64> {
    parse_erofs_denied(&control_status(socket)?)
}

fn parse_erofs_denied(status: &str) -> io::Result<u64> {
    // The mount only installs a quota/rule policy when one was requested.
    status
        .lines()
        .find_map(|line| line.strip_prefix("erofs_denied "))
        .map(|v| v.trim().parse().map_err(io::Error::other))
        .transpose()
        .map(|count| count.unwrap_or(0))
}

pub fn run(args: &RunArgs) -> io::Result<()> {
    let _signals = Signals::install()?;
    let result = pipeline(args);
    let interrupted = SIGNAL.load(Ordering::Relaxed) != 0;
    report_result(result, interrupted, &mut io::stdout().lock())
}

/// Write the JSON report and return the pipeline's result to `main`. The error
/// also goes to `main`, which prints it to stderr: it must not carry a signed
/// URL a library put in its text (finish() reopens the base).
fn report_result(
    result: io::Result<Value>,
    interrupted: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    let value = match &result {
        Ok(report) => report.clone(),
        Err(error) => {
            json!({"error":ratarmount_core::redact_urls_in_text(&error.to_string()), "interrupted":interrupted})
        }
    };
    serde_json::to_writer(&mut *out, &value)?;
    writeln!(out)?;
    result.map(|_| ()).map_err(redacted_error)
}

fn redacted_error(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        ratarmount_core::redact_urls_in_text(&error.to_string()),
    )
}

fn pipeline(args: &RunArgs) -> io::Result<Value> {
    let start = Instant::now();
    if !args.bind.starts_with('/') || args.bind.contains(':') || args.image.starts_with('-') {
        return Err(io::Error::other("--bind must be an absolute container path without ':'; --image must not start with '-'"));
    }
    if args
        .env
        .iter()
        .any(|e| !e.split_once('=').is_some_and(|(k, _)| !k.is_empty()))
    {
        return Err(io::Error::other("--env requires K=V"));
    }
    refuse_top_inside_base(args)?;
    let top = absolute_top(&args.top)?;
    let pid_file = pid_path(&top);
    let _lock = RunLock::acquire(&sidecar(&pid_file, ".lock"))?;
    recover(&pid_file, &top)?;
    let runtime = find_runtime(args)?;
    ratarmount_fuse::validate_allow_other("allow_other")?;
    wait_database(&top)?;
    let ram = if args.tmpfs {
        if top.exists() && fs::read_dir(&top)?.next().is_some() {
            return Err(io::Error::other(
                "--tmpfs requires an absent or empty --top",
            ));
        }
        Some(crate::create_tmpfs_overlay()?)
    } else {
        None
    };
    let control_dir = create_run_dir()?.canonicalize()?;
    let container = control_dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mountpoint = control_dir.join("mnt");
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-E0140-M01","item":"ratarmount::sandbox::run::pipeline","disposition":"output-owner","category":"sandbox-mountpoint","reason":"Create the pipeline mountpoint beneath its fresh canonical control directory.","creation":{"policy":"exclusive-directory","basis":"create_dir starts a new child and set_permissions immediately applies 0700 before mount/runtime publication."}}"###
    )]
    fs::create_dir(&mountpoint)?;
    fs::set_permissions(
        &mountpoint,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    let record = PidRecord {
        owner: ProcessIdentity::new(std::process::id()),
        mountpoint,
        container,
        runtime,
        mount_child: None,
        runtime_child: None,
        ram_top: ram.map(tempfile::TempDir::keep),
    };
    let mut cleanup = Cleanup {
        control_dir: Some(control_dir.clone()),
        record,
        pid_file,
        top: top.clone(),
        mount_child: None,
        runtime_child: None,
        stopped: false,
        runtime_stopped: false,
    };
    cleanup.save()?;
    let journal = sidecar(&top, ".journal.jsonl");
    let overlay = cleanup.record.ram_top.as_deref().unwrap_or(&top);
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0128-M01","item":"ratarmount::sandbox::run::pipeline","disposition":"output-owner","mode_policy":"unchanged-from-e6ca64e","category":"output-owner","reason":"Preserve this reviewed output acquisition and its existing permissions.","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
    )]
    let mut mount_stderr = tempfile::tempfile()?;
    if !args.json {
        eprintln!(
            "sandbox run: mounting {}",
            cleanup.record.mountpoint.display()
        );
    }
    let child = supervised(&mut Command::new(std::env::current_exe()?))
        .args(mount_argv(
            args,
            overlay,
            &cleanup.record.mountpoint,
            &journal,
        ))
        .env("TMPDIR", &control_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from({
#[expect(clippy::disallowed_methods, reason = r###"internal-read:v1 {"id":"IR-B0129-M01","item":"ratarmount::sandbox::run::pipeline","disposition":"out-of-family","category":"runtime-resource-or-descriptor-handoff","reason":"child stdio setup","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###)]
let __inventory_value_0 = mount_stderr.try_clone();
__inventory_value_0
}?))
        .stderr(Stdio::from({
#[expect(clippy::disallowed_methods, reason = r###"internal-read:v1 {"id":"IR-B0130-M01","item":"ratarmount::sandbox::run::pipeline","disposition":"out-of-family","category":"runtime-resource-or-descriptor-handoff","reason":"child stdio setup","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###)]
let __inventory_value_0 = mount_stderr.try_clone();
__inventory_value_0
}?))
        .spawn()?;
    let control_socket = control_socket_path(&control_dir, child.id());
    cleanup.record.mount_child = Some(ProcessIdentity::new(child.id()));
    cleanup.mount_child = Some(child);
    cleanup.save()?;
    mount_ready(&mut cleanup, &mut mount_stderr, &args.base)?;
    if !args.json {
        eprintln!("sandbox run: starting {}", args.image);
    }
    let (uid, gid) = crate::caller_ids();
    cleanup.runtime_child = Some(
        supervised(&mut Command::new(&cleanup.record.runtime))
            .args(runtime_argv(
                args,
                &cleanup.record.mountpoint,
                &cleanup.record.container,
                uid,
                gid,
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::from(io::stderr()))
            .stderr(Stdio::inherit())
            .spawn()?,
    );
    cleanup.record.runtime_child = Some(ProcessIdentity::new(
        cleanup.runtime_child.as_ref().unwrap().id(),
    ));
    cleanup.save()?;
    let command_start = Instant::now();
    let mut timed_out = false;
    let mut poll_delay = Duration::from_millis(1);
    let exit_code = loop {
        let signal = SIGNAL.load(Ordering::Relaxed);
        if signal != 0 {
            break 128 + signal;
        }
        if let Some(status) = cleanup.runtime_child.as_mut().unwrap().try_wait()? {
            break cleanup.record_runtime_exit(status);
        }
        if let Some(limit) = args.timeout {
            let limit = Duration::from_secs(limit);
            let elapsed = command_start.elapsed();
            if elapsed >= limit {
                timed_out = true;
                break 124;
            }
            let step = super::process::next_poll_delay(&mut poll_delay).min(limit - elapsed);
            std::thread::sleep(step);
        } else {
            let step = super::process::next_poll_delay(&mut poll_delay);
            std::thread::sleep(step);
        }
    };
    // Stop all writers before reading counters, then drop the mount's DB lock.
    cleanup.stop_runtime()?;
    let erofs_denied = counters(&control_socket)?;
    cleanup.stop()?;
    let bytes_written = ratarmount_compositing::OverlayQuota::new(&top, None, None)?
        .usage()
        .bytes;
    if !args.json {
        eprintln!("sandbox run: checking and hashing overlay");
    }
    finish(
        args,
        &top,
        &journal,
        Execution {
            exit_code,
            timed_out,
            erofs_denied,
            bytes_written,
            start,
        },
    )
}

struct Execution {
    exit_code: i32,
    timed_out: bool,
    erofs_denied: u64,
    bytes_written: u64,
    start: Instant,
}

fn finish(args: &RunArgs, top: &Path, journal: &Path, execution: Execution) -> io::Result<Value> {
    let Execution {
        exit_code,
        timed_out,
        erofs_denied,
        bytes_written,
        start,
    } = execution;
    // Factory and lazy source progress must never contaminate the JSON report.
    let _progress = crate::diff::ProgressToStderr::new()?;
    let mut classify = |recorded: Option<&OverlayMeta>| {
        crate::overlay_cmd::classify_base(
            Some(&args.base),
            recorded,
            None,
            &crate::base_identity::OverlayRunContext::default(),
        )
        .map_err(io::Error::other)
    };
    let mut compose = |source| {
        crate::MountLowerStack::compose(source, &args.lower, &crate::lower_stack_services())
    };
    let manifest = sidecar(top, ".manifest.jsonl");
    let summary = sidecar(top, ".journal.summary.json");
    let finalized = super::finalize::finalize_top(
        super::finalize::FinalizeTop {
            top,
            repair: super::finalize::Repair::Always,
            classify: &mut classify,
            compose: &mut compose,
            base_digest: match &args.base_digest {
                Some(ratarmount_compositing::BaseDigestRequest::Supplied(digest)) => {
                    Some(digest.clone())
                }
                _ => None,
            },
            seal: (args.seal || args.pack.is_some()).then_some(None),
            pack: args.pack.as_deref().map(|bundle| super::finalize::Pack {
                bundle,
                journal: args.journal.then_some(journal),
            }),
            manifest: &manifest,
            journal: args.journal.then_some((journal, summary.as_path())),
            #[cfg(test)]
            before_meta_read: None,
        },
        &mut super::finalize::FinalizeProgress::default(),
    )?;
    Ok(json!({
        "exit_code":exit_code, "timed_out":timed_out, "interrupted":SIGNAL.load(Ordering::Relaxed) != 0,
        "wall_time_s":start.elapsed().as_secs_f64(),
        "patch_hash":finalized.patch_hash(),
        "manifest_path":finalized.manifest, "journal_summary":finalized.journal_summary, "overlay":top, "bundle":finalized.bundle,
        "erofs_denied":erofs_denied, "bytes_written":bytes_written, "fsck_result":finalized.fsck_result
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use ratarmount_compositing::overlay_changes::{self, ChangeOptions, Normalize};
    use ratarmount_compositing::HIDDEN_DB;
    use std::sync::Arc;

    /// Regression (r17 skeptic #2, R7-E2 B13): `wait_database` read a dangling
    /// symlink at the database path as "no database" and returned at once;
    /// anything at that path that is not a readable regular file is an error.
    #[cfg(unix)]
    #[test]
    fn regression_wait_database_refuses_a_dangling_db_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nowhere.sqlite");
        std::os::unix::fs::symlink(&target, dir.path().join(HIDDEN_DB)).unwrap();
        assert!(wait_database(dir.path()).is_err());
        assert!(!target.exists());
    }

    /// Regression: an error from `finish()` (a library-rewritten signed URL in
    /// its text) went to `main` and stderr unredacted; only the JSON was clean.
    #[test]
    fn regression_run_error_returned_to_main_is_redacted() {
        let raw = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "http: HTTP 403 for http://u:s3cr3t@127.0.0.1:1/f.tar?token=deadbeef&X-Amz-Signature=abc",
        );
        let clean = redacted_error(raw);
        assert_eq!(clean.kind(), io::ErrorKind::PermissionDenied);
        let text = clean.to_string();
        for secret in ["s3cr3t", "deadbeef", "X-Amz-Signature=abc"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("403"), "{text}");
    }

    /// Regression: the error `run` returns to `main` (printed on stderr) must
    /// be redacted at the return boundary itself, not only in the JSON report.
    #[test]
    fn regression_run_return_boundary_redacts_error() {
        let raw = io::Error::other(
            "http: HTTP 403 for http://u:s3cr3t@127.0.0.1:1/f.tar?token=deadbeef&X-Amz-Signature=abc",
        );
        let mut report = Vec::new();
        let error = report_result(Err(raw), false, &mut report).unwrap_err();
        let (returned, printed) = (error.to_string(), String::from_utf8(report).unwrap());
        for secret in ["s3cr3t", "deadbeef", "X-Amz-Signature=abc"] {
            assert!(!returned.contains(secret), "returned: {returned}");
            assert!(!printed.contains(secret), "report: {printed}");
        }
        assert!(returned.contains("403"), "{returned}");
        let ok = report_result(Ok(json!({"a":1})), false, &mut Vec::new());
        assert!(ok.is_ok());
    }

    fn args(extra: &[&str]) -> RunArgs {
        let mut argv = vec![
            "ratarmount sandbox",
            "run",
            "--base",
            "/base",
            "--top",
            "/top",
            "--image",
            "busybox",
        ];
        argv.extend(extra);
        argv.extend(["--", "sh", "-c", "echo hello"]);
        let parsed = super::super::SandboxArgs::try_parse_from(argv).unwrap();
        match parsed.command {
            super::super::Command::Run(args) => *args,
            _ => unreachable!(),
        }
    }

    /// Regression: `sandbox run` had no `--base-digest`, so cpanmine could not
    /// pass its snapshot digest; the flag must precede `--` in the mount argv.
    #[test]
    fn regression_run_mount_argv_passes_base_digest() {
        let digest = format!("sha256:{}", "b".repeat(64));
        for (extra, want) in [
            (vec![], None),
            (
                vec!["--base-digest", digest.as_str()],
                Some(digest.as_str()),
            ),
            (vec!["--base-digest", "none"], Some("none")),
        ] {
            let args = args(&extra);
            let argv = mount_argv(&args, Path::new("/top"), Path::new("/mnt"), Path::new("/j"));
            let separator = argv.iter().position(|a| a == "--").unwrap();
            assert_eq!(&argv[separator + 1..], ["/base", "/mnt"]);
            match want {
                None => assert!(!argv.iter().any(|a| a == "--base-digest")),
                Some(want) => {
                    let at = argv.iter().position(|a| a == "--base-digest").unwrap();
                    assert!(at < separator);
                    assert_eq!(argv[at + 1], want);
                }
            }
        }
    }

    /// Regression (#328): `--overlay-durability relaxed` reaches the mount
    /// before `--`, and the default leaves the historical argv unchanged.
    #[test]
    fn regression_run_mount_argv_passes_overlay_durability() {
        let full = mount_argv(
            &args(&[]),
            Path::new("/top"),
            Path::new("/mnt"),
            Path::new("/j"),
        );
        assert!(!full
            .iter()
            .any(|a| a.to_string_lossy().contains("durability")));
        let explicit = mount_argv(
            &args(&["--overlay-durability", "full"]),
            Path::new("/top"),
            Path::new("/mnt"),
            Path::new("/j"),
        );
        assert_eq!(explicit, full);
        let relaxed = mount_argv(
            &args(&["--overlay-durability", "relaxed"]),
            Path::new("/top"),
            Path::new("/mnt"),
            Path::new("/j"),
        );
        let separator = relaxed.iter().position(|a| a == "--").unwrap();
        let at = relaxed
            .iter()
            .position(|a| a == "--overlay-durability=relaxed")
            .unwrap();
        assert!(at < separator);
        assert_eq!(&relaxed[separator + 1..], ["/base", "/mnt"]);
        assert_eq!(relaxed.len(), full.len() + 1);
    }

    /// Regression: a `--top` inside a directory `--base` would be hashed as base content.
    #[test]
    fn regression_run_refuses_top_inside_directory_base() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = args(&[]);
        run.base = dir.path().to_path_buf();
        run.top = dir.path().join("top");
        let error = refuse_top_inside_base(&run).unwrap_err().to_string();
        assert!(error.contains("--top must be outside --base"), "{error}");
        let outside = tempfile::tempdir().unwrap();
        run.top = outside.path().join("top");
        refuse_top_inside_base(&run).unwrap();
        // Not a directory base: nothing to protect.
        run.base = dir.path().join("a.tar");
        run.top = dir.path().join("top");
        refuse_top_inside_base(&run).unwrap();
    }

    /// Regression: docker/podman options must not absorb command flags or interpolate env values.
    #[test]
    fn regression_run_runtime_argv_preserves_arguments() {
        for runtime in ["docker", "podman"] {
            let args = args(&[
                "--runtime",
                runtime,
                "--env",
                "TOKEN=a b;$x",
                "--cpus",
                "2",
                "--memory",
                "1G",
                "--network",
                "bridge",
            ]);
            let argv = runtime_argv(
                &args,
                Path::new("/mount path"),
                "ratarmount-run-test",
                123,
                456,
            );
            assert_eq!(
                argv,
                [
                    "run",
                    "--rm",
                    "--name",
                    "ratarmount-run-test",
                    "-v",
                    "/mount path:/repo",
                    "-w",
                    "/repo",
                    "--network",
                    "bridge",
                    "--cpus",
                    "2",
                    "--memory",
                    "1G",
                    "-e",
                    "TOKEN=a b;$x",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges",
                    "--pids-limit",
                    "4096",
                    "--user",
                    "123:456",
                    "busybox",
                    "sh",
                    "-c",
                    "echo hello"
                ]
                .map(OsString::from)
            );
        }
    }

    /// Regression: the container ran with docker's default capabilities and no
    /// process cap; `--pids-limit` and `--cap-add` adjust the new defaults.
    #[test]
    fn regression_run_pids_limit_and_cap_add_override() {
        let args = args(&[
            "--pids-limit",
            "64",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--cap-add",
            "CHOWN",
        ]);
        let argv = runtime_argv(&args, Path::new("/m"), "n", 1, 2);
        let text: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let at = text.iter().position(|a| a == "--cap-drop").unwrap();
        assert_eq!(
            text[at..at + 10],
            [
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "64",
                "--cap-add",
                "NET_BIND_SERVICE",
                "--cap-add",
                "CHOWN"
            ]
        );
        assert_eq!(text[at + 10], "--user");
        let unlimited = super::super::SandboxArgs::try_parse_from([
            "s",
            "run",
            "--base",
            "/b",
            "--top",
            "/t",
            "--image",
            "i",
            "--pids-limit",
            "-1",
            "--",
            "true",
        ])
        .is_ok();
        assert!(unlimited, "-1 means unlimited");
        for bad in ["", "A B", "CAP;x", "--user"] {
            assert!(parse_cap(bad).is_err(), "{bad:?}");
        }
    }

    /// Regression: run dispatch must not require a daemon socket or steal command options.
    #[test]
    fn regression_run_cli_and_mount_flags() {
        let args = args(&[
            "--lower",
            "/lower",
            "--readonly",
            "t/**",
            "--allow",
            "t/agent/**",
            "--quota",
            "1M",
            "--journal",
            "--tmpfs",
        ]);
        let argv = mount_argv(
            &args,
            Path::new("/ram"),
            Path::new("/mnt"),
            Path::new("/top.journal.jsonl"),
        );
        assert_eq!(
            argv,
            [
                "-f",
                "--sandbox",
                "--control-interface",
                "--control-socket-only",
                "-w",
                "/ram",
                "--lower",
                "/lower",
                "--overlay-readonly",
                "t/**",
                "--overlay-allow",
                "t/agent/**",
                "--overlay-quota",
                "1048576",
                "--journal",
                "/top.journal.jsonl",
                "--",
                "/base",
                "/mnt"
            ]
            .map(OsString::from)
        );
        let parsed = super::super::SandboxArgs::try_parse_from([
            "sandbox", "run", "--base", "base", "--top", "top", "--image", "busybox", "--", "echo",
        ])
        .unwrap();
        assert_eq!(super::super::error_exit_code(&parsed), 2);
    }

    /// Regression: the "sandbox run cleanup" warning printed the runtime's
    /// stderr unredacted, so a credentialed URL it echoed reached the terminal.
    #[test]
    fn regression_run_cleanup_warning_is_redacted() {
        // Exclude children while writing the executable fixture as well as
        // through Cleanup::drop; a child can inherit the writable fd (#242).
        let _processes = ratarmount_index::test_process::exclusive();
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime.sh");
        fs::write(
            &runtime,
            "#!/bin/sh\necho \"denied: https://admin:hunter2@registry.example/v2/img?token=SECRETTOK\" >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        let pid_file = dir.path().join("pid");
        let mut cleanup = Cleanup {
            control_dir: None,
            record: PidRecord {
                owner: ProcessIdentity::new(std::process::id()),
                mountpoint: dir.path().join("not-mounted"),
                container: "ratarmount-run-test".into(),
                runtime,
                mount_child: None,
                runtime_child: None,
                ram_top: None,
            },
            pid_file: pid_file.clone(),
            top: dir.path().join("top"),
            mount_child: None,
            runtime_child: None,
            stopped: false,
            runtime_stopped: false,
        };
        let error = cleanup.stop().unwrap_err();
        assert!(
            error.to_string().contains("hunter2"),
            "stub did not echo: {error}"
        );
        let warning = cleanup_warning(&error, &pid_file);
        for secret in ["hunter2", "SECRETTOK", "admin"] {
            assert!(!warning.contains(secret), "{warning}");
        }
        assert!(
            warning.contains("https://registry.example/v2/img"),
            "{warning}"
        );
        assert!(
            warning.contains(&pid_file.display().to_string()),
            "{warning}"
        );
        cleanup.stopped = true;
    }

    /// Regression: stale/reused PIDs must not identify an unrelated live process as this run.
    #[test]
    fn regression_run_pid_parse_staleness_and_lock() {
        let record = PidRecord {
            owner: ProcessIdentity::new(std::process::id()),
            mountpoint: "/tmp/mount".into(),
            container: "ratarmount-run-test".into(),
            runtime: "/bin/true".into(),
            mount_child: None,
            runtime_child: None,
            ram_top: None,
        };
        let parsed: PidRecord =
            serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(parsed.owner.alive());
        assert!(!ProcessIdentity {
            pid: 0,
            start: None
        }
        .alive());
        assert!(!ProcessIdentity {
            pid: std::process::id(),
            start: Some("wrong-start".into())
        }
        .alive());
        assert!(serde_json::from_str::<PidRecord>("{\"pid\":123}").is_err());
        #[cfg(target_os = "linux")]
        assert!(!is_runner(std::process::id()));
        let temp = tempfile::tempdir().unwrap();
        let lock_path = temp.path().join("lock");
        let lock = RunLock::acquire(&lock_path).unwrap();
        assert!(RunLock::acquire(&lock_path).is_err());
        drop(lock);
        assert!(RunLock::acquire(&lock_path).is_ok());
        assert_eq!(
            pid_path(Path::new("/a/top")),
            Path::new("/a/.top.ratarmount-run.pid")
        );
    }

    /// Regression: stale recovery must stop the old runtime, copy RAM data, and retire its PID record.
    #[test]
    fn regression_run_stale_recovery_copies_ram_and_retires_record() {
        let _processes = ratarmount_index::test_process::exclusive();
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::write(
            &runtime,
            b"#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$0.log\"\n",
        )
        .unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let top = temp.path().join("top");
        let mountpoint = temp.path().join("mount");
        let ram = temp.path().join("ram");
        fs::create_dir(&mountpoint).unwrap();
        fs::create_dir(&ram).unwrap();
        fs::write(ram.join("payload"), b"survived").unwrap();
        let record = PidRecord {
            owner: ProcessIdentity {
                pid: 0,
                start: None,
            },
            mountpoint: mountpoint.clone(),
            container: "ratarmount-run-stale".into(),
            runtime: runtime.clone(),
            mount_child: None,
            runtime_child: None,
            ram_top: Some(ram.clone()),
        };
        let pid = pid_path(&top);
        fs::write(&pid, serde_json::to_vec(&record).unwrap()).unwrap();
        recover(&pid, &top).unwrap();
        assert_eq!(fs::read(top.join("payload")).unwrap(), b"survived");
        assert!(!ram.exists());
        assert!(!mountpoint.exists());
        assert!(!pid.exists());
        assert_eq!(
            fs::read_to_string(sidecar(&runtime, ".log")).unwrap(),
            "kill\nrm\n"
        );
    }

    /// Regression: a failed runtime removal must not be mistaken for an already removed container.
    #[test]
    fn regression_run_cleanup_failure_keeps_recovery_record() {
        let _processes = ratarmount_index::test_process::exclusive();
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::write(
            &runtime,
            b"#!/bin/sh\necho 'daemon unavailable' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let top = temp.path().join("top");
        let pid = pid_path(&top);
        let record = PidRecord {
            owner: ProcessIdentity {
                pid: 0,
                start: None,
            },
            mountpoint: temp.path().join("mount"),
            container: "ratarmount-run-stale".into(),
            runtime,
            mount_child: None,
            runtime_child: None,
            ram_top: None,
        };
        fs::write(&pid, serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(recover(&pid, &top)
            .unwrap_err()
            .to_string()
            .contains("daemon unavailable"));
        assert!(pid.exists());
    }

    /// Regression: timeout during container creation must remove a container published after the first rm.
    #[test]
    fn regression_run_timeout_during_runtime_start_removes_late_container() {
        let _processes = ratarmount_index::test_process::exclusive();
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::write(&runtime, b"#!/bin/sh\ncase $1 in\nrun) sleep 0.1; touch \"$0.container\" ;;\nrm) rm -f \"$0.container\" ;;\nesac\n").unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let child = Command::new(&runtime).arg("run").spawn().unwrap();
        let record = PidRecord {
            owner: ProcessIdentity::new(std::process::id()),
            mountpoint: temp.path().join("mount"),
            container: "ratarmount-run-starting".into(),
            runtime: runtime.clone(),
            mount_child: None,
            runtime_child: Some(ProcessIdentity::new(child.id())),
            ram_top: None,
        };
        let top = temp.path().join("top");
        let mut cleanup = Cleanup {
            control_dir: None,
            record,
            pid_file: pid_path(&top),
            top,
            mount_child: None,
            runtime_child: Some(child),
            stopped: false,
            runtime_stopped: false,
        };
        cleanup.stop_runtime().unwrap();
        assert!(cleanup.runtime_child.is_none());
        assert!(!sidecar(&runtime, ".container").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "subprocess helper for regression_run_child_dies_with_supervisor"]
    fn run_child_death_probe() {
        if !crate::child_helpers::spawned_by_parent(
            crate::child_helpers::RUN_DEATH_PROBE_CHILD,
            "run_child_death_probe",
            "regression_run_child_dies_with_supervisor",
        ) {
            return;
        }
        let _processes = ratarmount_index::test_process::spawning();
        let Some(marker) = std::env::var_os("RATARMOUNT_RUN_DEATH_PROBE") else {
            return;
        };
        let mut child = supervised(Command::new("/bin/sleep").arg("60"))
            .spawn()
            .unwrap();
        fs::write(
            marker,
            serde_json::to_vec(&ProcessIdentity::new(child.id())).unwrap(),
        )
        .unwrap();
        child.wait().unwrap();
    }

    /// Regression: SIGKILL before a child PID is recorded must not leave a late-starting mount process.
    #[cfg(target_os = "linux")]
    #[test]
    fn regression_run_child_dies_with_supervisor() {
        let _processes = ratarmount_index::test_process::spawning();
        if !Path::new("/bin/sleep").exists() {
            eprintln!("skip: /bin/sleep unavailable");
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("child.json");
        let mut supervisor = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sandbox::run::tests::run_child_death_probe",
                "--ignored",
            ])
            .env("RATARMOUNT_RUN_DEATH_PROBE", &marker)
            .env(crate::child_helpers::RUN_DEATH_PROBE_CHILD, "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let child: ProcessIdentity = loop {
            if let Ok(bytes) = fs::read(&marker) {
                if let Ok(child) = serde_json::from_slice(&bytes) {
                    break child;
                }
            }
            if start.elapsed() > Duration::from_secs(5) {
                let _ = supervisor.kill();
                let _ = supervisor.wait();
                panic!("child probe did not start");
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert!(child.alive());
        supervisor.kill().unwrap();
        supervisor.wait().unwrap();
        let start = Instant::now();
        while child.alive() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(!child.alive(), "child outlived its killed supervisor");
    }

    /// Regression: stale-run recovery signals only the process a record names:
    /// never a live process at the recorded PID with another start time (a
    /// reused PID), a record without a start time, PID 0 (this process group),
    /// a PID outside `pid_t`, or a reaped child. `signal_recorded` also opens
    /// its pidfd before comparing start times, which closes the window between
    /// the comparison and the signal; no test can force that window.
    #[cfg(target_os = "linux")]
    #[test]
    fn regression_run_signal_recorded_requires_the_recorded_identity() {
        use std::os::unix::process::ExitStatusExt;
        let _processes = ratarmount_index::test_process::spawning();
        if !Path::new("/bin/sleep").exists() {
            eprintln!("skip: /bin/sleep unavailable");
            return;
        }
        let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let recorded = ProcessIdentity::new(child.id());
        assert!(recorded.start.is_some());
        for other in [
            ProcessIdentity {
                pid: child.id(),
                start: Some("0".into()),
            },
            ProcessIdentity {
                pid: child.id(),
                start: None,
            },
            ProcessIdentity {
                pid: 0,
                start: recorded.start.clone(),
            },
            ProcessIdentity {
                pid: u32::MAX,
                start: recorded.start.clone(),
            },
        ] {
            assert!(
                !signal_recorded(&other, libc::SIGKILL).unwrap(),
                "{other:?}"
            );
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "a record that does not name the child signalled it"
        );
        {
            // A stat read failure after the pidfd is open is an error, not a
            // missing process, and nothing is signalled.
            let _fault = cleanup_test_hooks::StatFault::arm(child.id());
            let error = signal_recorded(&recorded, libc::SIGKILL).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
            assert!(recorded.alive(), "an unreadable stat must count as busy");
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "a stat read failure signalled the child"
        );
        assert!(signal_recorded(&recorded, libc::SIGTERM).unwrap());
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
        assert!(!signal_recorded(&recorded, libc::SIGKILL).unwrap());
    }

    /// Regression: stale-run recovery stops the recorded mount child (SIGTERM)
    /// and runtime client (SIGKILL), and leaves alone live processes that hold
    /// a recorded PID with another start time (the PID was reused).
    #[cfg(target_os = "linux")]
    #[test]
    fn regression_run_stale_recovery_never_signals_a_reused_pid() {
        use std::os::unix::process::ExitStatusExt;
        let _processes = ratarmount_index::test_process::exclusive();
        if !Path::new("/bin/sleep").exists() {
            eprintln!("skip: /bin/sleep unavailable");
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::write(&runtime, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        for reused in [true, false] {
            let mut mount = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let mut client = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let identity = |child: &Child| ProcessIdentity {
                pid: child.id(),
                start: if reused {
                    Some("0".into())
                } else {
                    process_start(child.id()).unwrap()
                },
            };
            let top = temp.path().join(format!("top-{reused}"));
            let pid = pid_path(&top);
            let record = PidRecord {
                owner: ProcessIdentity {
                    pid: 0,
                    start: None,
                },
                mountpoint: temp.path().join(format!("mount-{reused}")),
                container: "ratarmount-run-stale".into(),
                runtime: runtime.clone(),
                mount_child: Some(identity(&mount)),
                runtime_child: Some(identity(&client)),
                ram_top: None,
            };
            fs::write(&pid, serde_json::to_vec(&record).unwrap()).unwrap();
            recover(&pid, &top).unwrap();
            assert!(!pid.exists());
            if reused {
                assert!(
                    mount.try_wait().unwrap().is_none(),
                    "reused mount PID signalled"
                );
                assert!(
                    client.try_wait().unwrap().is_none(),
                    "reused client PID signalled"
                );
                for mut child in [mount, client] {
                    child.kill().unwrap();
                    child.wait().unwrap();
                }
            } else {
                assert_eq!(mount.wait().unwrap().signal(), Some(libc::SIGTERM));
                assert_eq!(client.wait().unwrap().signal(), Some(libc::SIGKILL));
            }
        }
    }

    /// Regression: stopping the runtime alone discarded a stale client's signal
    /// failure and set runtime_stopped, preventing the later cleanup retry.
    #[cfg(target_os = "linux")]
    #[test]
    fn regression_run_stop_runtime_retains_record_when_signal_fails() {
        use std::os::unix::process::ExitStatusExt;

        struct LiveChild(Child);
        impl Drop for LiveChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let _processes = ratarmount_index::test_process::exclusive();
        let temp = tempfile::tempdir().unwrap();
        let mut child = LiveChild(Command::new("sleep").arg("60").spawn().unwrap());
        let top = temp.path().join("top");
        let pid = pid_path(&top);
        let mut cleanup = Cleanup {
            control_dir: None,
            record: PidRecord {
                owner: ProcessIdentity {
                    pid: 0,
                    start: None,
                },
                mountpoint: temp.path().join("not-mounted"),
                container: "ratarmount-run-runtime-fault".into(),
                runtime: "/bin/true".into(),
                mount_child: None,
                runtime_child: Some(ProcessIdentity::new(child.0.id())),
                ram_top: None,
            },
            pid_file: pid.clone(),
            top: top.clone(),
            mount_child: None,
            runtime_child: None,
            stopped: false,
            runtime_stopped: false,
        };
        cleanup.save().unwrap();
        let fault = cleanup_test_hooks::Guard::arm(child.0.id(), libc::SIGKILL, None);
        let result = cleanup.stop_runtime();
        let runtime_stopped = cleanup.runtime_stopped;
        drop(cleanup); // Fault stays armed through the full cleanup retry.
        let retained = pid.exists();
        drop(fault);
        // Observe recovery's exit before the guard's emergency cleanup can
        // signal anything, so a failed recovery cannot pass this assertion.
        let retry = recover(&pid, &top);
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "recovery left the runtime client running"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(result.unwrap_err().to_string(), "injected-signal");
        assert!(!runtime_stopped);
        assert!(retained);
        retry.unwrap();
        assert!(!pid.exists());
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    /// Regression: a failed stale-child signal was discarded, retiring the PID
    /// record. Keep it across Drop's retry, finish the runtime/unmount steps,
    /// and prefer the signal error over a later rm or second-unmount failure.
    #[cfg(target_os = "linux")]
    #[test]
    fn regression_run_stale_recovery_retains_record_when_signal_fails() {
        use cleanup_test_hooks::{Event, Guard};
        use std::os::unix::process::ExitStatusExt;

        struct LiveChild(Child);
        impl Drop for LiveChild {
            fn drop(&mut self) {
                if self.0.try_wait().unwrap().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }

        // Exclude other spawns before writing the executable fixture and keep
        // the guard through both recoveries, including Cleanup's Drop retries.
        let _processes = ratarmount_index::test_process::exclusive();
        for (case, runtime_child, ignore_term, fail_rm, fail_unmount) in [
            ("a", true, false, false, false),
            ("b", false, false, false, false),
            ("c", false, true, false, false),
            ("d", true, false, true, false),
            ("e", false, false, false, true),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let runtime = temp.path().join("runtime");
            let mut script = String::from("#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$0.log\"\n");
            if fail_rm {
                script.push_str(
                    "if [ \"$1\" = rm ]; then\n n=0\n if [ -f \"$0.rm-count\" ]; then read -r n < \"$0.rm-count\"; fi\n n=$((n + 1))\n printf '%s\\n' \"$n\" > \"$0.rm-count\"\n if [ \"$n\" = 2 ]; then : > \"$0.rm-failed\"; exit 1; fi\nfi\n",
                );
            }
            script.push_str("exit 0\n");
            fs::write(&runtime, script).unwrap();
            fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
            let readyfile = temp.path().join("ready");
            let mut child = LiveChild(if ignore_term {
                Command::new("sh")
                    .arg("-c")
                    .arg(r#"trap "" TERM; : > "$1"; exec sleep 60"#)
                    .arg("sh")
                    .arg(&readyfile)
                    .spawn()
                    .unwrap()
            } else {
                Command::new("sleep").arg("60").spawn().unwrap()
            });
            if ignore_term {
                let start = Instant::now();
                while !readyfile.exists() {
                    assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "case {case}: child readiness timed out"
                    );
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
            let identity = ProcessIdentity::new(child.0.id());
            assert!(
                identity.start.is_some(),
                "case {case}: missing child start time"
            );
            let signal = if runtime_child || ignore_term {
                libc::SIGKILL
            } else {
                libc::SIGTERM
            };
            let child_pid = child.0.id();
            let signal_event = |signal, injected| Event::Signal {
                pid: child_pid,
                signal,
                injected,
            };
            let top = temp.path().join("top");
            let pid = pid_path(&top);
            let mountpoint = temp.path().join("not-mounted");
            fs::create_dir(&mountpoint).unwrap();
            let mut record = PidRecord {
                owner: ProcessIdentity {
                    pid: 0,
                    start: None,
                },
                mountpoint: mountpoint.clone(),
                container: "ratarmount-run-fault".into(),
                runtime,
                mount_child: None,
                runtime_child: None,
                ram_top: None,
            };
            if runtime_child {
                record.runtime_child = Some(identity);
            } else {
                record.mount_child = Some(identity);
            }
            fs::write(&pid, serde_json::to_vec(&record).unwrap()).unwrap();
            let fault = Guard::arm(child.0.id(), signal, fail_unmount.then_some(2));
            let error = recover(&pid, &top).unwrap_err();
            assert_eq!(error.to_string(), "injected-signal", "case {case}");
            assert!(
                pid.exists(),
                "case {case}: failed signal retired the record"
            );
            assert!(
                mountpoint.exists(),
                "case {case}: failed signal removed recovery paths"
            );
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "case {case}: child was signalled despite the fault"
            );

            let events = fault.events();
            let attempts: Vec<_> = events
                .iter()
                .enumerate()
                .filter_map(|(i, event)| (*event == Event::StopEntry).then_some(i))
                .collect();
            assert_eq!(
                attempts.len(),
                2,
                "case {case}: Drop did not retry: {events:?}"
            );
            let mut expected = vec![Event::Runtime("kill".into()), Event::Runtime("rm".into())];
            if runtime_child {
                expected.extend([
                    signal_event(libc::SIGKILL, true),
                    Event::Runtime("kill".into()),
                    Event::Runtime("rm".into()),
                ]);
            }
            expected.push(Event::Unmount {
                path: mountpoint.clone(),
                occurrence: 1,
                injected: false,
            });
            if !runtime_child {
                expected.push(signal_event(libc::SIGTERM, !ignore_term));
                if ignore_term {
                    expected.push(signal_event(libc::SIGKILL, true));
                }
            }
            expected.push(Event::Unmount {
                path: mountpoint.clone(),
                occurrence: 2,
                injected: fail_unmount,
            });
            assert_eq!(
                &events[attempts[0] + 1..attempts[1]],
                expected,
                "case {case}: first attempt stopped early"
            );
            assert_eq!(
                &events[attempts[1] + 1..events.len() - 1],
                if runtime_child {
                    &expected[..]
                } else {
                    &expected[2..]
                },
                "case {case}: Drop stopped early"
            );
            assert_eq!(
                events.last(),
                Some(&Event::Warning(cleanup_warning(
                    &io::Error::other("injected-signal"),
                    &pid
                ))),
                "case {case}: Drop lost the signal error"
            );
            let verbs = fs::read_to_string(record.runtime.with_extension("log")).unwrap();
            assert_eq!(
                record.runtime.with_extension("rm-failed").exists(),
                fail_rm,
                "case {case}: the fixture must fail exactly the second rm"
            );
            let attempt_verbs = if runtime_child {
                "kill\nrm\nkill\nrm\n"
            } else {
                "kill\nrm\n"
            };
            assert_eq!(
                verbs,
                attempt_verbs.repeat(if runtime_child { 2 } else { 1 }),
                "case {case}: runtime steps did not execute"
            );

            // Keep faults armed through recover() and Cleanup::drop, then
            // remove both and prove a fresh recovery can retire the record.
            drop(fault);
            recover(&pid, &top).unwrap();
            assert!(
                !pid.exists(),
                "case {case}: successful recovery kept the record"
            );
            assert!(!mountpoint.exists());
            assert_eq!(
                child.0.wait().unwrap().signal(),
                Some(signal),
                "case {case}"
            );
        }
    }

    /// Regression: persisted RAM overlays must preserve DB bytes, modes and symlinks without following them.
    #[test]
    fn regression_run_ram_copy_preserves_modes_symlinks_and_database() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("ram");
        let target = temp.path().join("top");
        fs::create_dir(&source).unwrap();
        fs::write(source.join(HIDDEN_DB), b"db bytes").unwrap();
        fs::write(source.join("exec"), b"executable").unwrap();
        fs::set_permissions(source.join("exec"), fs::Permissions::from_mode(0o751)).unwrap();
        std::os::unix::fs::symlink("/outside/never/read", source.join("link")).unwrap();
        copy_tree(&source, &target).unwrap();
        copy_tree(&source, &target).unwrap(); // interrupted copy retry
        assert_eq!(fs::read(target.join(HIDDEN_DB)).unwrap(), b"db bytes");
        assert_eq!(
            fs::metadata(target.join("exec"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o751
        );
        assert_eq!(
            fs::read_link(target.join("link")).unwrap(),
            Path::new("/outside/never/read")
        );
    }

    /// Regression: offline run finalization must fsck, seal, pack, and emit the diff hash object.
    #[test]
    fn regression_run_report_hash_manifest_seal_pack() {
        use ratarmount_compositing::{BaseDigestRequest, FolderMountSource};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let top = temp.path().join("top");
        fs::create_dir(&base).unwrap();
        let source = Arc::new(FolderMountSource::new(&base).unwrap());
        let overlay = crate::base_identity::fixtures::overlay_over_with(
            source,
            &top,
            &base.to_string_lossy(),
            Vec::new(),
            BaseDigestRequest::None,
        )
        .unwrap();
        overlay.create_symlink("/link", "/target").unwrap();
        drop(overlay);
        let mut args = args(&[]);
        args.base = base;
        args.top = top.clone();
        args.pack = Some(temp.path().join("bundle.tar.zst"));
        let report = finish(
            &args,
            &top,
            &sidecar(&top, ".journal.jsonl"),
            Execution {
                exit_code: 7,
                timed_out: false,
                erofs_denied: 2,
                bytes_written: 0,
                start: Instant::now(),
            },
        )
        .unwrap();
        assert_eq!(report["exit_code"], 7);
        assert_eq!(report["timed_out"], false);
        assert_eq!(report["patch_hash"]["files"], 1);
        assert_eq!(report["patch_hash"]["normalize"], "strict");
        assert_eq!(report["patch_hash"]["algo"], "sha256");
        assert_eq!(report["patch_hash"]["sealed"], true);
        // `--base-digest none` is the `none` state; base_pending stays for compatibility.
        assert_eq!(report["patch_hash"]["base_digest_state"], "none");
        assert_eq!(report["patch_hash"]["base_pending"], false);
        assert_eq!(report["erofs_denied"], 2);
        assert_eq!(report["fsck_result"], "ok");
        assert!(report["journal_summary"].is_null());
        assert!(report["wall_time_s"].is_number());
        assert!(args.pack.unwrap().is_file());
        assert_eq!(
            fs::read_to_string(sidecar(&top, ".manifest.jsonl"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        let options = ChangeOptions {
            normalize: Normalize::Strict,
            ..Default::default()
        };
        let lower = Arc::new(FolderMountSource::new(&args.base).unwrap());
        let changes = overlay_changes::change_set(&top, lower, &options).unwrap();
        assert_eq!(
            report["patch_hash"]["patch"],
            overlay_changes::canonical_hash(&changes, &options).unwrap()
        );
    }

    /// Regression: `sandbox run` finish compared nothing against what the
    /// overlay recorded, so a base edited during the run was sealed (and
    /// packed) as if unchanged. The finish now classifies the base and gates
    /// it before sealing: it fails closed, seals nothing and names the flag.
    #[test]
    fn regression_sandbox_run_finish_gates_base() {
        use ratarmount_compositing::FolderMountSource;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let top = temp.path().join("top");
        fs::create_dir(&base).unwrap();
        fs::write(base.join("f"), b"original").unwrap();
        let source = Arc::new(FolderMountSource::new(&base).unwrap());
        let overlay = crate::base_identity::fixtures::overlay_over(
            source,
            &top,
            &base.to_string_lossy(),
            Vec::new(),
        )
        .unwrap();
        overlay.create_symlink("/link", "/target").unwrap();
        drop(overlay);
        // The base is edited while the container ran.
        fs::write(base.join("f"), b"edited during the run, longer").unwrap();
        let mut args = args(&[]);
        args.base = base;
        args.top = top.clone();
        args.seal = true;
        let error = finish(
            &args,
            &top,
            &sidecar(&top, ".journal.jsonl"),
            Execution {
                exit_code: 0,
                timed_out: false,
                erofs_denied: 0,
                bytes_written: 0,
                start: Instant::now(),
            },
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("--force-base-mismatch"), "{error}");
        assert!(
            !OverlayMeta::read(&top).unwrap().unwrap().layer_sealed(),
            "nothing may be sealed over a changed base"
        );
    }

    const FINISH_GOLDEN: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/sandbox/testdata/sandbox-run-finish-golden.jsonl"
    );

    /// The T1 cases (R1c-1 §7): `finish` over a directory base, each report
    /// or error with `wall_time_s` masked, the temporary directory as `$TMP`
    /// and `weak:` digests (which hash the temporary path's mtimes) masked.
    const FINISH_CASES: [&str; 6] = [
        "plain",
        "seal",
        "pack_journal",
        "repair",
        "gate_refusal",
        "bundle_lower_gate_refusal",
    ];

    /// `text` with every `weak:` digest's value replaced by `<weak>`.
    fn mask_weak_digests(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find("weak:") {
            out.push_str(&rest[..at + "weak:".len()]);
            rest = &rest[at + "weak:".len()..];
            let digest = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == ':'))
                .unwrap_or(rest.len());
            if digest > 0 {
                out.push_str("<weak>");
            }
            rest = &rest[digest..];
        }
        out.push_str(rest);
        out
    }

    /// Runs one T1 case on a fresh temporary directory: its normalized
    /// report (`{"report":…}`) or error (`{"error":…}`).
    fn finish_case(case: &str) -> Value {
        use ratarmount_compositing::{BaseDigestRequest, FolderMountSource};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let top = temp.path().join("top");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        for (name, content) in [("f", "original\n"), ("g", "gone\n")] {
            fs::write(base.join(name), content).unwrap();
            fs::set_permissions(base.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let digest = format!("sha256:{}", "ab".repeat(32));
        let view = || -> Arc<dyn ratarmount_core::MountSource> {
            Arc::new(FolderMountSource::new(&base).unwrap())
        };
        let gated = matches!(case, "gate_refusal" | "bundle_lower_gate_refusal");
        let mut args = args(&[]);
        args.base = base.clone();
        args.top = top.clone();
        if !gated {
            args.base_digest = Some(BaseDigestRequest::Supplied(digest.clone()));
        }
        if case == "bundle_lower_gate_refusal" {
            // A layer deleting `g`, sealed over the original base and packed.
            let layer = temp.path().join("layer");
            let overlay = crate::base_identity::fixtures::overlay_over(
                view(),
                &layer,
                &base.to_string_lossy(),
                Vec::new(),
            )
            .unwrap();
            overlay.unlink("/g").unwrap();
            drop(overlay);
            crate::base_identity::fixtures::seal(&layer, view()).unwrap();
            let bundle = temp.path().join("layer.tar.zst");
            crate::overlay_pack::pack(
                &layer,
                &bundle,
                view(),
                &crate::overlay_pack::PackOptions::default(),
            )
            .unwrap();
            args.lower = vec![bundle];
        }
        let overlay = crate::base_identity::fixtures::overlay_over_with(
            view(),
            &top,
            &base.to_string_lossy(),
            Vec::new(),
            if gated {
                BaseDigestRequest::Compute
            } else {
                BaseDigestRequest::Supplied(digest)
            },
        )
        .unwrap();
        overlay.create_symlink("/link", "/target").unwrap();
        overlay.unlink("/f").unwrap();
        drop(overlay);
        match case {
            "seal" | "gate_refusal" | "bundle_lower_gate_refusal" => args.seal = true,
            "pack_journal" => {
                args.pack = Some(temp.path().join("bundle.tar.zst"));
                args.journal = true;
                fs::write(
                    sidecar(&top, ".journal.jsonl"),
                    concat!(
                        "{\"journal\":1}\n",
                        "{\"op\":\"open\",\"path\":\"/f\",\"layer\":\"base\",\"comm\":\"sh\"}\n",
                        "{\"op\":\"read\",\"path\":\"/f\",\"ts\":1,\"bytes\":9}\n",
                        "{\"op\":\"write\",\"path\":\"/new\",\"ts\":2,\"bytes\":5}\n",
                    ),
                )
                .unwrap();
            }
            // Content under the tombstoned name: fsck removes it.
            "repair" => fs::write(top.join("f"), b"stale").unwrap(),
            _ => {}
        }
        match case {
            // The base is edited while the container ran: `f` changes, and
            // `g`, which the bundle layer deletes, disappears, so verifying
            // that bundle on the edited base would fail with its own error.
            "gate_refusal" | "bundle_lower_gate_refusal" => {
                fs::write(base.join("f"), b"edited during the run, longer").unwrap();
                fs::remove_file(base.join("g")).unwrap();
            }
            _ => {}
        }
        let result = finish(
            &args,
            &top,
            &sidecar(&top, ".journal.jsonl"),
            Execution {
                exit_code: 3,
                timed_out: false,
                erofs_denied: 2,
                bytes_written: 6,
                start: Instant::now(),
            },
        );
        let placeholders = |text: &str| {
            let mut text = text.to_owned();
            for root in [temp.path().canonicalize().unwrap(), temp.path().into()] {
                text = text.replace(root.to_str().unwrap(), "$TMP");
            }
            mask_weak_digests(&text)
        };
        match result {
            Ok(mut report) => {
                assert!(report["wall_time_s"].is_number(), "{report}");
                report["wall_time_s"] = json!("<masked>");
                let text = placeholders(&serde_json::to_string(&report).unwrap());
                json!({"case": case, "report": text})
            }
            Err(error) => json!({"case": case, "error": placeholders(&error.to_string())}),
        }
    }

    /// Writes `testdata/sandbox-run-finish-golden.jsonl` from `finish`. The
    /// committed fixture was recorded from the `finish` that predates
    /// `finalize_top` (R1c-1 step 2a), then deliberately extended with journal
    /// coverage fields; regenerate only on purpose.
    #[test]
    #[ignore = "fixture generator: cargo test -p ratarmount --bin ratarmount generate_sandbox_run_finish_golden -- --ignored"]
    fn generate_sandbox_run_finish_golden() {
        let mut output = String::new();
        for case in FINISH_CASES {
            output.push_str(&serde_json::to_string(&finish_case(case)).unwrap());
            output.push('\n');
        }
        fs::write(FINISH_GOLDEN, output).unwrap();
    }

    /// Regression (R1c-1 T1, source test 10): `finalize_top` must leave every
    /// `sandbox run` report byte for byte as the recorded `finish` baseline
    /// (with the deliberate journal coverage additions),
    /// and keep its error order (classify, gate, compose): a bundle lower over
    /// an edited base is refused with the gate's text, never with a bundle
    /// verification error.
    #[test]
    fn regression_sandbox_run_report_identical_after_finalize_top() {
        let golden = fs::read_to_string(FINISH_GOLDEN).unwrap();
        let expected: Vec<Value> = golden
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(expected.len(), FINISH_CASES.len());
        for (case, expected) in FINISH_CASES.into_iter().zip(expected) {
            assert_eq!(finish_case(case), expected, "case {case}");
        }
        let error = |case: &str| {
            let line = golden
                .lines()
                .find(|line| line.contains(&format!("\"case\":\"{case}\"")))
                .unwrap();
            serde_json::from_str::<Value>(line).unwrap()["error"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        for case in ["gate_refusal", "bundle_lower_gate_refusal"] {
            let error = error(case);
            assert!(error.contains("--force-base-mismatch"), "{case}: {error}");
            assert!(!error.contains("lower bundle"), "{case}: {error}");
        }
    }

    /// Regression (J): the private parent is 0700 and only a directory this
    /// module made (`ratarmount-run-*/mnt`, caller-owned, 0700, not `/tmp`) is
    /// removed with a recovered record.
    #[test]
    fn regression_run_private_parent_rules() {
        use std::os::unix::fs::PermissionsExt;
        let dir = create_run_dir().unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);
        assert!(dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("ratarmount-run-"));
        let mnt = dir.join("mnt");
        assert_eq!(private_parent(&mnt), Some(dir.clone()));
        // Old records: the mountpoint itself sits in the shared directory.
        assert_eq!(private_parent(&dir), None);
        assert_eq!(private_parent(Path::new("/tmp/mnt")), None);
        // Not named like ours, or wider than 0700: refused.
        let other = tempfile::tempdir().unwrap();
        assert_eq!(private_parent(&other.path().join("mnt")), None);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(private_parent(&mnt), None);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Regression: the socket-length check measured `TMPDIR` as written, but
    /// the run directory is canonicalized afterwards, so a short symlink to a
    /// long directory passed the check and the socket path overflowed
    /// `sun_path`. The check must use the resolved directory.
    #[test]
    fn regression_run_dir_checks_socket_length_after_canonicalizing_tmpdir() {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let mut long = root.path().canonicalize().unwrap();
        while long.as_os_str().len() < 120 {
            long.push("a_long_directory_component");
        }
        fs::create_dir_all(&long).unwrap();
        let short = root.path().join("s");
        std::os::unix::fs::symlink(&long, &short).unwrap();
        assert!(short.as_os_str().len() < 40);
        let dir = create_run_dir_in(&short).unwrap().canonicalize().unwrap();
        let socket = control_socket_path(&dir, u32::MAX);
        assert!(socket.as_os_str().len() <= MAX_SOCKET_PATH, "{socket:?}");
        assert!(!dir.starts_with(&long), "{dir:?} is under the long dir");
        fs::remove_dir_all(&dir).unwrap();
        // A short real directory is still used as is.
        let direct = tempfile::tempdir_in("/tmp").unwrap();
        // (`/tmp` is a symlink to `/private/tmp` on macOS: compare resolved paths.)
        let dir = create_run_dir_in(direct.path())
            .unwrap()
            .canonicalize()
            .unwrap();
        assert!(
            dir.starts_with(direct.path().canonicalize().unwrap()),
            "{dir:?}"
        );
        // The fallback under `/tmp` also yields a short enough socket path.
        let socket = control_socket_path(&dir, u32::MAX);
        assert!(socket.as_os_str().len() <= MAX_SOCKET_PATH, "{socket:?}");
    }

    /// Regression: `sandbox run` reads `erofs_denied` from the mount's control
    /// socket (the in-FS control folder is not mounted) and the socket path is
    /// `<dir>/ratarmount-control-<pid>.sock`.
    #[test]
    fn regression_control_socket_counters_and_path() {
        use std::io::{Read, Write};
        let dir = create_run_dir().unwrap();
        let mode =
            std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&dir).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o700);
        let socket = control_socket_path(&dir, 4242);
        assert_eq!(socket, dir.join("ratarmount-control-4242.sock"));
        assert!(socket.as_os_str().len() <= MAX_SOCKET_PATH, "{socket:?}");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            for reply in ["mounted /m\nerofs_denied 7\n", "mounted /m\n"] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 7];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"status\n");
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        assert_eq!(counters(&socket).unwrap(), 7);
        // No quota/rule policy: the line is absent and the count is zero.
        assert_eq!(counters(&socket).unwrap(), 0);
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    /// Regression: `sandbox run` spawned 4 redundant `kill`/`rm` runtime CLI
    /// commands even after `runtime_child` exited cleanly with status 0. Clean
    /// exits must skip redundant `kill`/`rm`, while non-clean exits and
    /// timeouts/interrupts must still run `kill`/`rm`.
    #[test]
    fn regression_run_clean_exit_skips_redundant_kill_rm() {
        let _processes = ratarmount_index::test_process::exclusive();
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::write(
            &runtime,
            b"#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$0.log\"\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let log_path = sidecar(&runtime, ".log");

        // Case 1: Clean exit (status 0) skips all redundant kill/rm spawns.
        let mut child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let status = child.wait().unwrap();
        let top = temp.path().join("top-clean");
        let mut cleanup = Cleanup {
            control_dir: None,
            record: PidRecord {
                owner: ProcessIdentity::new(std::process::id()),
                mountpoint: temp.path().join("mnt-clean"),
                container: "ratarmount-run-clean".into(),
                runtime: runtime.clone(),
                mount_child: None,
                runtime_child: Some(ProcessIdentity::new(child.id())),
                ram_top: None,
            },
            pid_file: pid_path(&top),
            top,
            mount_child: None,
            runtime_child: Some(child),
            stopped: false,
            runtime_stopped: false,
        };
        assert_eq!(cleanup.record_runtime_exit(status), 0);
        assert!(cleanup.runtime_child.is_none());
        assert!(cleanup.record.runtime_child.is_none());
        assert!(cleanup.runtime_stopped);
        cleanup.stop_runtime().unwrap();
        cleanup.stopped = true;
        assert!(
            !log_path.exists(),
            "clean exit must not spawn kill/rm: {:?}",
            fs::read_to_string(&log_path)
        );

        // Case 2: Non-zero exit still runs kill and rm.
        let mut child = Command::new("sh").args(["-c", "exit 7"]).spawn().unwrap();
        let status = child.wait().unwrap();
        let top = temp.path().join("top-nonzero");
        let mut cleanup = Cleanup {
            control_dir: None,
            record: PidRecord {
                owner: ProcessIdentity::new(std::process::id()),
                mountpoint: temp.path().join("mnt-nonzero"),
                container: "ratarmount-run-nonzero".into(),
                runtime: runtime.clone(),
                mount_child: None,
                runtime_child: Some(ProcessIdentity::new(child.id())),
                ram_top: None,
            },
            pid_file: pid_path(&top),
            top,
            mount_child: None,
            runtime_child: Some(child),
            stopped: false,
            runtime_stopped: false,
        };
        assert_eq!(cleanup.record_runtime_exit(status), 7);
        assert!(cleanup.runtime_child.is_none());
        assert!(!cleanup.runtime_stopped);
        cleanup.stop_runtime().unwrap();
        cleanup.stopped = true;
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "kill\nrm\n");

        // Case 3: Timeout/interrupt (still running child) runs full double kill/rm.
        fs::remove_file(&log_path).unwrap();
        let child = Command::new("sh")
            .args(["-c", "sleep 0.05"])
            .spawn()
            .unwrap();
        let top = temp.path().join("top-timeout");
        let mut cleanup = Cleanup {
            control_dir: None,
            record: PidRecord {
                owner: ProcessIdentity::new(std::process::id()),
                mountpoint: temp.path().join("mnt-timeout"),
                container: "ratarmount-run-timeout".into(),
                runtime,
                mount_child: None,
                runtime_child: Some(ProcessIdentity::new(child.id())),
                ram_top: None,
            },
            pid_file: pid_path(&top),
            top,
            mount_child: None,
            runtime_child: Some(child),
            stopped: false,
            runtime_stopped: false,
        };
        cleanup.stop_runtime().unwrap();
        cleanup.stopped = true;
        assert_eq!(
            fs::read_to_string(&log_path).unwrap(),
            "kill\nrm\nkill\nrm\n"
        );
    }

    /// Regression: `Cleanup::record_runtime_exit` skips post-exit `kill`/`rm`
    /// when the container exits with status 0, which relies on `--rm` being
    /// present in every container runtime argv construction path. Assert `--rm`
    /// precedes the image name for every runtime and option combination so a
    /// future argv edit cannot silently leak containers.
    #[test]
    fn regression_sandbox_run_every_clean_exit_argv_includes_rm() {
        let cases: &[&[&str]] = &[
            &[],
            &["--runtime", "docker"],
            &["--runtime", "podman"],
            &["--runtime", "docker", "--network", "bridge", "--cpus", "2"],
            &[
                "--runtime",
                "podman",
                "--network",
                "host",
                "--memory",
                "512m",
                "--env",
                "FOO=bar",
                "--cap-add",
                "SYS_PTRACE",
                "--pids-limit",
                "128",
                "--tmpfs",
                "--seal",
                "--json",
                "--timeout",
                "30",
            ],
        ];
        for extra in cases {
            let parsed = args(extra);
            let argv = runtime_argv(
                &parsed,
                Path::new("/mnt"),
                "ratarmount-run-test",
                1000,
                1000,
            );
            assert_eq!(argv[0], "run", "extra={extra:?}: {argv:?}");
            let image_pos = argv
                .iter()
                .position(|a| a == "busybox")
                .expect("image name must appear in runtime argv");
            let rm_pos = argv
                .iter()
                .position(|a| a == "--rm")
                .expect("every clean-exit runtime argv must include --rm");
            assert!(
                rm_pos > 0 && rm_pos < image_pos,
                "--rm must be a runtime run flag before the image name (extra={extra:?}): {argv:?}"
            );
        }
    }
}
