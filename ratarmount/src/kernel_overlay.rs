//! Unprivileged Linux kernel overlayfs runner (`ratarmount overlay-run`).
//!
//! Runs a command over one or more read-only lower directories (such as a shared
//! read-only `ratarmount` FUSE mount) with an isolated writable upper layer
//! backed by a private `tmpfs` (default) or a host `--upper` directory.
//!
//! On Linux 5.11+, unprivileged user + mount namespaces (`CLONE_NEWUSER | CLONE_NEWNS`)
//! with identity UID/GID mapping and `overlayfs` `userxattr` (plus `volatile` by
//! default for ephemeral `--tmpfs`) give each task native kernel write performance,
//! sub-millisecond setup, and automatic teardown when the process exits (even on
//! `SIGKILL`).

use std::ffi::OsString;
use std::path::{Component, PathBuf};

use clap::{ArgAction, Parser};

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const DEFAULT_TMPFS_SIZE: &str = "512m";
const DEFAULT_ENV_VAR: &str = "RATARMOUNT_OVERLAY_DIR";

#[derive(Clone, Debug, Parser)]
#[command(
    name = "ratarmount overlay-run",
    about = "Run a command over read-only lower directories using a private Linux kernel overlayfs"
)]
pub(super) struct OverlayRunArgs {
    /// Read-only lower directory (repeatable; first has highest priority, matching overlayfs lowerdir=L1:L2).
    #[arg(long = "lower", value_name = "DIR", required = true, action = ArgAction::Append)]
    pub lower: Vec<PathBuf>,

    /// Writable host directory to use as the overlay upper layer (mutually exclusive with --tmpfs).
    #[arg(long = "upper", value_name = "DIR", conflicts_with = "tmpfs")]
    pub upper: Option<PathBuf>,

    /// Back the writable upper layer with a private tmpfs of optional SIZE (default 512m when neither --upper nor --tmpfs is given).
    #[arg(
        long = "tmpfs",
        value_name = "SIZE",
        num_args = 0..=1,
        default_missing_value = DEFAULT_TMPFS_SIZE,
        conflicts_with = "upper"
    )]
    pub tmpfs: Option<String>,

    /// Mount a read-only multi-lower overlayfs (`MS_RDONLY`) with no tmpfs, upperdir, or workdir.
    /// Useful for running a worker pool over a shared warm read-only FUSE lower with zero write/ioctl overhead.
    #[arg(
        long = "read-only",
        action = ArgAction::SetTrue,
        conflicts_with_all = ["upper", "tmpfs", "volatile", "no_volatile"]
    )]
    pub read_only: bool,

    /// Directory to mount the merged overlay on (defaults to a private temporary directory removed on exit).
    #[arg(long = "mount-point", value_name = "DIR")]
    pub mount_point: Option<PathBuf>,

    /// Relative path inside the merged overlay to chdir into before executing CMD (defaults to overlay root).
    #[arg(long = "chdir", value_name = "REL", conflicts_with = "keep_cwd")]
    pub chdir: Option<PathBuf>,

    /// Keep the caller's working directory instead of chdiring into the merged overlay root.
    #[arg(long = "keep-cwd", action = ArgAction::SetTrue, conflicts_with = "chdir")]
    pub keep_cwd: bool,

    /// Enable the overlayfs `volatile` mount option even with persistent `--upper`
    /// (default: enabled for ephemeral `--tmpfs`, disabled for persistent `--upper`).
    #[arg(
        long = "volatile",
        action = ArgAction::SetTrue,
        conflicts_with = "no_volatile"
    )]
    pub volatile: bool,

    /// Disable the overlayfs `volatile` mount option (default for persistent `--upper`).
    #[arg(
        long = "no-volatile",
        action = ArgAction::SetTrue,
        conflicts_with = "volatile"
    )]
    pub no_volatile: bool,

    /// Environment variable set to the merged overlay path in the child process.
    #[arg(long = "env-var", value_name = "NAME", default_value = DEFAULT_ENV_VAR)]
    pub env_var: String,

    /// Command and arguments to execute inside the overlay mount namespace.
    #[arg(required = true, last = true, value_name = "CMD")]
    pub command: Vec<OsString>,
}

#[cfg(any(target_os = "linux", test))]
impl OverlayRunArgs {
    /// Default `volatile` only for ephemeral `--tmpfs` mounts, never for persistent `--upper`
    /// or `--read-only`, unless the caller explicitly opts in with `--volatile`.
    pub(crate) fn use_volatile(&self) -> bool {
        if self.read_only || self.no_volatile {
            false
        } else if self.volatile {
            true
        } else {
            self.upper.is_none()
        }
    }
}

/// Escape a single path component for Linux overlayfs `lowerdir=` (escapes `\`, `,`, `:`).
/// Rejects embedded NUL bytes.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn escape_lowerdir_component(bytes: &[u8]) -> Result<Vec<u8>> {
    escape_mount_bytes(bytes, true)
}

/// Escape a single path value for Linux overlayfs `upperdir=` / `workdir=` (escapes `\`, `,`).
/// Rejects embedded NUL bytes.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn escape_mount_opt_value(bytes: &[u8]) -> Result<Vec<u8>> {
    escape_mount_bytes(bytes, false)
}

#[cfg(any(target_os = "linux", test))]
fn escape_mount_bytes(bytes: &[u8], escape_colon: bool) -> Result<Vec<u8>> {
    if bytes.is_empty() {
        return Err("overlayfs path cannot be empty".into());
    }
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b == 0 {
            return Err("overlayfs path contains embedded NUL byte".into());
        }
        if b == b'\\' || b == b',' || (escape_colon && b == b':') {
            out.push(b'\\');
        }
        out.push(b);
    }
    Ok(out)
}

/// Build the raw NUL-free Linux kernel `overlayfs` mount option byte string.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_overlay_mount_options(
    lowers: &[&[u8]],
    upper: &[u8],
    work: &[u8],
    userxattr: bool,
    volatile: bool,
) -> Result<Vec<u8>> {
    if lowers.is_empty() {
        return Err("overlayfs requires at least one --lower directory".into());
    }
    let mut opts = Vec::new();
    opts.extend_from_slice(b"lowerdir=");
    for (idx, lower) in lowers.iter().enumerate() {
        if idx > 0 {
            opts.push(b':');
        }
        opts.extend_from_slice(&escape_lowerdir_component(lower)?);
    }
    opts.extend_from_slice(b",upperdir=");
    opts.extend_from_slice(&escape_mount_opt_value(upper)?);
    opts.extend_from_slice(b",workdir=");
    opts.extend_from_slice(&escape_mount_opt_value(work)?);
    if userxattr {
        opts.extend_from_slice(b",userxattr");
    }
    if volatile {
        opts.extend_from_slice(b",volatile");
    }
    Ok(opts)
}

/// Build the raw NUL-free Linux kernel read-only `overlayfs` mount option byte string
/// (`lowerdir=<l1>:<l2>[:...][,userxattr]`, with no `upperdir`, `workdir`, or `volatile`).
/// Linux requires at least two lower layers for a read-only overlayfs without an upperdir.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_ro_overlay_mount_options(lowers: &[&[u8]], userxattr: bool) -> Result<Vec<u8>> {
    if lowers.len() < 2 {
        return Err(
            "read-only overlayfs requires at least two lower layers (caller must pad a single --lower)"
                .into(),
        );
    }
    let mut opts = Vec::new();
    opts.extend_from_slice(b"lowerdir=");
    for (idx, lower) in lowers.iter().enumerate() {
        if idx > 0 {
            opts.push(b':');
        }
        opts.extend_from_slice(&escape_lowerdir_component(lower)?);
    }
    if userxattr {
        opts.extend_from_slice(b",userxattr");
    }
    Ok(opts)
}

/// Linux `mount(2)` copies at most one page (`PAGE_SIZE`) of monolithic mount data,
/// including the trailing NUL terminator, so options must be strictly shorter than `page_size`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn validate_mount_options_len(opts: &[u8], page_size: usize) -> Result<()> {
    let max_len = page_size.saturating_sub(1);
    if opts.len() > max_len {
        return Err(format!(
            "overlayfs mount options ({} bytes) exceed Linux mount(2) page-size limit ({max_len} bytes); \
             shorten --lower/--upper/--mount-point paths or reduce the number of --lower layers",
            opts.len()
        )
        .into());
    }
    Ok(())
}

fn validate_common_args(args: &OverlayRunArgs) -> Result<Option<u64>> {
    if args.lower.is_empty() {
        return Err("at least one --lower directory is required".into());
    }
    if args.command.is_empty() {
        return Err("missing command after --".into());
    }
    if args.env_var.is_empty() || args.env_var.contains('=') || args.env_var.contains('\0') {
        return Err(format!(
            "invalid --env-var {:?}: must be non-empty and contain no '=' or NUL",
            args.env_var
        )
        .into());
    }
    if let Some(chdir) = &args.chdir {
        for comp in chdir.components() {
            match comp {
                Component::Normal(_) | Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "--chdir must stay within the overlay root (no absolute paths or '..'), got {}",
                        chdir.display()
                    )
                    .into());
                }
            }
        }
    }
    let tmpfs_bytes = if !args.read_only && args.upper.is_none() {
        let spec = args.tmpfs.as_deref().unwrap_or(DEFAULT_TMPFS_SIZE);
        let bytes = ratarmount_fuse::parse_byte_size(spec)
            .map_err(|e| format!("invalid --tmpfs size {spec:?}: {e}"))?;
        if bytes == 0 {
            return Err("invalid --tmpfs size: must be positive".into());
        }
        Some(bytes)
    } else {
        None
    };
    Ok(tmpfs_bytes)
}

pub(super) fn run(args: &OverlayRunArgs) -> Result<i32> {
    let tmpfs_bytes = validate_common_args(args)?;
    run_platform(args, tmpfs_bytes)
}

#[cfg(not(target_os = "linux"))]
fn run_platform(_args: &OverlayRunArgs, _tmpfs_bytes: Option<u64>) -> Result<i32> {
    Err(
        "overlay-run requires Linux (unprivileged user namespaces and kernel overlayfs are Linux-only)"
            .into(),
    )
}

#[cfg(target_os = "linux")]
fn run_platform(args: &OverlayRunArgs, tmpfs_bytes: Option<u64>) -> Result<i32> {
    linux::run_linux(args, tmpfs_bytes)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CString, OsStr, OsString};
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::atomic::{AtomicI32, Ordering};

    use super::{
        build_overlay_mount_options, build_ro_overlay_mount_options, validate_mount_options_len,
        OverlayRunArgs, Result,
    };

    fn resolve_chdir_target(merged: &Path, chdir: Option<&Path>) -> PathBuf {
        match chdir {
            Some(rel) if !rel.as_os_str().is_empty() => merged.join(rel),
            _ => merged.to_path_buf(),
        }
    }

    static ACTIVE_CHILD_PID: AtomicI32 = AtomicI32::new(0);

    const FORWARDED_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

    extern "C" fn forward_signal(sig: libc::c_int) {
        let pid = ACTIVE_CHILD_PID.load(Ordering::Acquire);
        if pid > 0 {
            // SAFETY: libc::kill is async-signal-safe.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }

    struct FdGuard(libc::c_int);

    impl FdGuard {
        fn fd(&self) -> libc::c_int {
            self.0
        }

        fn close_now(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
                self.0 = -1;
            }
        }
    }

    impl Drop for FdGuard {
        fn drop(&mut self) {
            self.close_now();
        }
    }

    /// Installs signal forwarding handlers and blocks `FORWARDED_SIGNALS` BEFORE `fork()`,
    /// closing any signal race window around `fork()`. In the parent, call `activate_child(pid)`
    /// to publish the child PID and restore the original signal mask. In the child, call
    /// `restore_for_child()` before `execve` to restore original signal dispositions and mask.
    struct SignalGuard {
        prev: [(libc::c_int, libc::sigaction); 3],
        installed: usize,
        old_mask: libc::sigset_t,
        mask_blocked: bool,
    }

    impl SignalGuard {
        fn install_before_fork() -> io::Result<Self> {
            ACTIVE_CHILD_PID.store(0, Ordering::Release);
            // SAFETY: zero-initialized structs overwritten before use.
            let mut prev: [(libc::c_int, libc::sigaction); 3] = unsafe { std::mem::zeroed() };
            let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
            let mut guard = Self {
                prev,
                installed: 0,
                old_mask,
                mask_blocked: false,
            };

            let mut block_set: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigemptyset(&mut block_set);
                for &sig in &FORWARDED_SIGNALS {
                    libc::sigaddset(&mut block_set, sig);
                }
                if libc::sigprocmask(libc::SIG_BLOCK, &block_set, &mut old_mask) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            guard.old_mask = old_mask;
            guard.mask_blocked = true;

            for (idx, &sig) in FORWARDED_SIGNALS.iter().enumerate() {
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = forward_signal as *const () as usize;
                // No SA_RESTART so waitpid returns EINTR cleanly; we loop on EINTR.
                action.sa_flags = 0;
                unsafe {
                    libc::sigemptyset(&mut action.sa_mask);
                    if libc::sigaction(sig, &action, &mut prev[idx].1) != 0 {
                        let err = io::Error::last_os_error();
                        // Guard's Drop will restore the 0..idx handlers and signal mask.
                        return Err(err);
                    }
                }
                prev[idx].0 = sig;
                guard.prev[idx] = prev[idx];
                guard.installed = idx + 1;
            }
            Ok(guard)
        }

        fn activate_child(&mut self, child_pid: libc::pid_t) {
            ACTIVE_CHILD_PID.store(child_pid, Ordering::Release);
            if self.mask_blocked {
                // SAFETY: restoring the exact sigset_t captured before fork().
                unsafe {
                    libc::sigprocmask(libc::SIG_SETMASK, &self.old_mask, ptr::null_mut());
                }
                self.mask_blocked = false;
            }
        }

        /// Async-signal-safe cleanup in the forked child before `execve`.
        unsafe fn restore_for_child(&self) {
            for &(sig, ref old) in &self.prev[..self.installed] {
                if sig != 0 {
                    libc::sigaction(sig, old, ptr::null_mut());
                }
            }
            if self.mask_blocked {
                libc::sigprocmask(libc::SIG_SETMASK, &self.old_mask, ptr::null_mut());
            }
        }
    }

    impl Drop for SignalGuard {
        fn drop(&mut self) {
            ACTIVE_CHILD_PID.store(0, Ordering::Release);
            for &(sig, ref old) in &self.prev[..self.installed] {
                if sig != 0 {
                    // SAFETY: restoring previously saved sigaction.
                    unsafe {
                        libc::sigaction(sig, old, ptr::null_mut());
                    }
                }
            }
            if self.mask_blocked {
                unsafe {
                    libc::sigprocmask(libc::SIG_SETMASK, &self.old_mask, ptr::null_mut());
                }
                self.mask_blocked = false;
            }
        }
    }

    fn ensure_directory(path: &Path, label: &str) -> Result<PathBuf> {
        if !path.exists() {
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-KOVERLAY-M01","item":"ratarmount::kernel_overlay::linux::ensure_directory","disposition":"output-owner","category":"kernel-overlay-directory","reason":"Create caller-selected upper or mount-point directory for overlay-run when absent.","creation":{"policy":"recursive-directory","basis":"Caller explicitly passed --upper or --mount-point; default permissions match standard directory creation."}}"###
            )]
            fs::create_dir_all(path).map_err(|e| {
                format!("failed to create {label} directory {}: {e}", path.display())
            })?;
        }
        let meta = fs::metadata(path)
            .map_err(|e| format!("failed to stat {label} directory {}: {e}", path.display()))?;
        if !meta.is_dir() {
            return Err(format!("{label} path is not a directory: {}", path.display()).into());
        }
        fs::canonicalize(path)
            .map_err(|e| format!("failed to canonicalize {label} {}: {e}", path.display()).into())
    }

    fn create_temp_dir_in(parent: &Path, prefix: &str) -> io::Result<tempfile::TempDir> {
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-KOVERLAY-M02","item":"ratarmount::kernel_overlay::linux::create_temp_dir_in","disposition":"output-owner","category":"kernel-overlay-workdir","reason":"Create a private sibling overlayfs workdir on the same filesystem as --upper.","creation":{"policy":"private-tempdir","basis":"tempfile::Builder creates a 0700 directory in the caller's upper parent and removes it on drop."}}"###
        )]
        tempfile::Builder::new().prefix(prefix).tempdir_in(parent)
    }

    fn create_temp_dir(prefix: &str) -> io::Result<tempfile::TempDir> {
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-KOVERLAY-M03","item":"ratarmount::kernel_overlay::linux::create_temp_dir","disposition":"output-owner","category":"kernel-overlay-tempdir","reason":"Create a private temporary mountpoint or tmpfs staging directory for overlay-run.","creation":{"policy":"private-tempdir","basis":"tempfile::Builder creates a 0700 directory removed automatically when overlay-run exits."}}"###
        )]
        tempfile::Builder::new().prefix(prefix).tempdir()
    }

    fn write_proc_file(path: &CStrWithBytes, content: &[u8]) -> std::result::Result<(), i32> {
        // SAFETY: path is a valid NUL-terminated static /proc/self/* path;
        // single write(2) is required by the kernel for setgroups/uid_map/gid_map.
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-KOVERLAY-M04","item":"ratarmount::kernel_overlay::linux::write_proc_file","disposition":"out-of-family","category":"kernel-or-process-introspection","reason":"Write Linux /proc/self/setgroups, uid_map, and gid_map in a single syscall after unshare(CLONE_NEWUSER).","creation":{"policy":"none","basis":"Opens existing kernel procfs control files write-only without creating any pathname."}}"###
        )]
        let fd = unsafe { libc::open(path.ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(last_errno());
        }
        let written =
            unsafe { libc::write(fd, content.as_ptr().cast::<libc::c_void>(), content.len()) };
        let write_err = if written < 0 { last_errno() } else { 0 };
        unsafe {
            libc::close(fd);
        }
        if written < 0 {
            return Err(write_err);
        }
        if (written as usize) != content.len() {
            return Err(libc::EIO);
        }
        Ok(())
    }

    fn mkdir_in_private_tmpfs(path: &CString, mode: libc::mode_t) -> std::result::Result<(), i32> {
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-KOVERLAY-M05","item":"ratarmount::kernel_overlay::linux::mkdir_in_private_tmpfs","disposition":"output-owner","category":"kernel-overlay-tmpfs-subdir","reason":"Create upper and work directories inside the child's private mount-namespace tmpfs.","creation":{"policy":"private-tmpfs-subdir","basis":"Created inside an unshared per-task tmpfs mount; mode is explicitly enforced via chmod."}}"###
        )]
        let rc = unsafe { libc::mkdir(path.as_ptr(), mode) };
        if rc != 0 {
            return Err(last_errno());
        }
        // Enforce exact mode independent of process umask.
        if unsafe { libc::chmod(path.as_ptr(), mode) } != 0 {
            return Err(last_errno());
        }
        Ok(())
    }

    struct CStrWithBytes(&'static [u8]);
    impl CStrWithBytes {
        const fn ptr(&self) -> *const libc::c_char {
            self.0.as_ptr().cast::<libc::c_char>()
        }
    }

    const PROC_SETGROUPS: CStrWithBytes = CStrWithBytes(b"/proc/self/setgroups\0");
    const PROC_UID_MAP: CStrWithBytes = CStrWithBytes(b"/proc/self/uid_map\0");
    const PROC_GID_MAP: CStrWithBytes = CStrWithBytes(b"/proc/self/gid_map\0");
    const ROOT_SLASH: CStrWithBytes = CStrWithBytes(b"/\0");
    const FSTYPE_TMPFS: CStrWithBytes = CStrWithBytes(b"tmpfs\0");
    const FSTYPE_OVERLAY: CStrWithBytes = CStrWithBytes(b"overlay\0");

    fn last_errno() -> i32 {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    fn cstring_from_os(os: &OsStr, label: &str) -> Result<CString> {
        CString::new(os.as_bytes())
            .map_err(|_| format!("{label} contains an embedded NUL byte").into())
    }

    /// Pre-resolve `execve` candidate paths in the parent before `fork()` so the child
    /// performs strictly async-signal-safe `libc::execve` calls with zero heap allocation.
    fn build_exec_candidates(cmd: &OsStr) -> Result<Vec<CString>> {
        let bytes = cmd.as_bytes();
        if bytes.is_empty() {
            return Err("command name cannot be empty".into());
        }
        if bytes.contains(&b'/') {
            return Ok(vec![cstring_from_os(cmd, "command")?]);
        }
        let path_var = std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/bin:/usr/bin"));
        let mut candidates = Vec::new();
        for dir in std::env::split_paths(&path_var) {
            let full = if dir.as_os_str().is_empty() {
                Path::new(".").join(cmd)
            } else {
                dir.join(cmd)
            };
            if let Ok(c) = CString::new(full.as_os_str().as_bytes()) {
                candidates.push(c);
            }
        }
        Ok(candidates)
    }

    fn build_child_env(
        env_var: &str,
        merged: &Path,
        chdir_target: Option<&Path>,
    ) -> Result<Vec<CString>> {
        let mut entries: Vec<CString> = Vec::new();
        let target_key = env_var.as_bytes();
        let mut saw_target = false;
        let mut saw_pwd = false;
        for (k, v) in std::env::vars_os() {
            let kb = k.as_bytes();
            let mut item = Vec::with_capacity(kb.len() + 1 + v.as_bytes().len());
            if kb == target_key {
                item.extend_from_slice(target_key);
                item.push(b'=');
                item.extend_from_slice(merged.as_os_str().as_bytes());
                saw_target = true;
            } else if kb == b"PWD" {
                if let Some(target_pwd) = chdir_target {
                    item.extend_from_slice(b"PWD=");
                    item.extend_from_slice(target_pwd.as_os_str().as_bytes());
                    saw_pwd = true;
                } else {
                    item.extend_from_slice(kb);
                    item.push(b'=');
                    item.extend_from_slice(v.as_bytes());
                }
            } else {
                item.extend_from_slice(kb);
                item.push(b'=');
                item.extend_from_slice(v.as_bytes());
            }
            if let Ok(c) = CString::new(item) {
                entries.push(c);
            }
        }
        if !saw_target {
            let mut item = Vec::with_capacity(target_key.len() + 1 + merged.as_os_str().len());
            item.extend_from_slice(target_key);
            item.push(b'=');
            item.extend_from_slice(merged.as_os_str().as_bytes());
            entries.push(
                CString::new(item)
                    .map_err(|_| "environment variable value contains embedded NUL")?,
            );
        }
        if let Some(target_pwd) = chdir_target {
            if !saw_pwd {
                let mut item = Vec::with_capacity(4 + target_pwd.as_os_str().len());
                item.extend_from_slice(b"PWD=");
                item.extend_from_slice(target_pwd.as_os_str().as_bytes());
                entries.push(CString::new(item).map_err(|_| "PWD value contains embedded NUL")?);
            }
        }
        Ok(entries)
    }

    fn format_child_failure(code: u8, errno: i32, cmd: &OsString) -> String {
        let os_err = io::Error::from_raw_os_error(errno);
        match code {
            1 => format!(
                "unshare(CLONE_NEWUSER | CLONE_NEWNS) failed ({os_err}): \
                 unprivileged user namespaces are unavailable or restricted on this host \
                 (check kernel.unprivileged_userns_clone, AppArmor userns restrictions, or seccomp)"
            ),
            2 => format!("failed writing /proc/self/setgroups ({os_err})"),
            3 => format!("failed writing /proc/self/uid_map ({os_err})"),
            4 => format!("failed writing /proc/self/gid_map ({os_err})"),
            5 => format!("failed setting private mount propagation ({os_err})"),
            6 => format!("failed mounting private tmpfs for overlay upperdir ({os_err})"),
            7 => format!("failed creating upper/work directories in private tmpfs ({os_err})"),
            8 => {
                let hint = if errno == libc::ENODEV {
                    "; kernel overlayfs filesystem support is not available"
                } else if errno == libc::EPERM || errno == libc::EACCES {
                    "; unprivileged userns overlayfs requires Linux 5.11+ with userxattr support"
                } else if errno == libc::EINVAL {
                    "; verify lower/upper directories do not overlap and support user xattrs"
                } else {
                    ""
                };
                format!("overlayfs mount failed ({os_err}){hint}")
            }
            9 => format!("failed to chdir into overlay directory ({os_err})"),
            10 => format!("failed to exec {:?} ({os_err})", cmd),
            11 => format!("failed setting PR_SET_NO_NEW_PRIVS ({os_err})"),
            _ => format!("overlay-run child setup failed (stage {code}, {os_err})"),
        }
    }

    fn report_child_err(pipe_write_fd: libc::c_int, stage: u8, errno: i32) -> ! {
        let mut buf = [0u8; 5];
        buf[0] = stage;
        buf[1..5].copy_from_slice(&errno.to_ne_bytes());
        unsafe {
            let mut offset = 0usize;
            while offset < buf.len() {
                let n = libc::write(
                    pipe_write_fd,
                    buf[offset..].as_ptr().cast::<libc::c_void>(),
                    buf.len() - offset,
                );
                if n <= 0 {
                    if n < 0 && last_errno() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                offset += n as usize;
            }
            libc::close(pipe_write_fd);
            libc::_exit(if stage == 10 && errno == libc::ENOENT {
                127
            } else {
                126
            });
        }
    }

    /// Linux overlayfs creates `work/` (and optionally `index/`) inside `workdir` with
    /// mode `0000`, which causes non-root `TempDir::drop` (`remove_dir_all`) to fail with
    /// `EACCES`. Restore `0700` on directories inside the workdir before dropping `TempDir`.
    struct WorkDirGuard(Option<tempfile::TempDir>);

    impl WorkDirGuard {
        fn path(&self) -> &Path {
            self.0.as_ref().expect("workdir active").path()
        }
    }

    fn chmod_dirs_writable(dir: &Path) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                    chmod_dirs_writable(&p);
                }
            }
        }
    }

    impl Drop for WorkDirGuard {
        fn drop(&mut self) {
            if let Some(td) = self.0.take() {
                chmod_dirs_writable(td.path());
                let _ = td.close();
            }
        }
    }

    struct PreparedBacking {
        tmpfs_dir: Option<CString>,
        tmpfs_opts: Option<CString>,
        tmpfs_upper_c: Option<CString>,
        tmpfs_work_c: Option<CString>,
        upper_path: PathBuf,
        work_path: PathBuf,
        // Drop guards kept alive in parent until child exits.
        _tmpfs_holder: Option<tempfile::TempDir>,
        _work_holder: Option<WorkDirGuard>,
    }

    fn prepare_backing(args: &OverlayRunArgs, tmpfs_bytes: Option<u64>) -> Result<PreparedBacking> {
        if let Some(upper_arg) = &args.upper {
            let upper = ensure_directory(upper_arg, "--upper")?;
            let parent = upper.parent().ok_or_else(|| {
                format!(
                    "--upper directory {} has no parent for workdir",
                    upper.display()
                )
            })?;
            let upper_dev = fs::metadata(&upper)?.dev();
            let parent_dev = fs::metadata(parent)?.dev();
            if upper_dev != parent_dev {
                return Err(format!(
                    "--upper directory {} is on a different filesystem than its parent {}; \
                     Linux overlayfs requires upperdir and workdir on the same filesystem",
                    upper.display(),
                    parent.display()
                )
                .into());
            }
            let work_holder = WorkDirGuard(Some(
                create_temp_dir_in(parent, ".ratarmount-ovl-work-").map_err(|e| {
                    format!(
                        "failed to create overlay workdir in {}: {e}",
                        parent.display()
                    )
                })?,
            ));
            let work_path = work_holder.path().to_path_buf();
            Ok(PreparedBacking {
                tmpfs_dir: None,
                tmpfs_opts: None,
                tmpfs_upper_c: None,
                tmpfs_work_c: None,
                upper_path: upper,
                work_path,
                _tmpfs_holder: None,
                _work_holder: Some(work_holder),
            })
        } else {
            let bytes = tmpfs_bytes.expect("validated tmpfs size");
            let tmpfs_holder = create_temp_dir("ratarmount-ovl-tmpfs-")
                .map_err(|e| format!("failed to create temporary tmpfs mountpoint: {e}"))?;
            let tmpfs_root = tmpfs_holder.path().to_path_buf();
            let upper_path = tmpfs_root.join("upper");
            let work_path = tmpfs_root.join("work");
            let tmpfs_dir = cstring_from_os(tmpfs_root.as_os_str(), "tmpfs dir")?;
            let tmpfs_opts = CString::new(format!("size={bytes},mode=0755"))
                .map_err(|_| "tmpfs options contain NUL")?;
            let tmpfs_upper_c = cstring_from_os(upper_path.as_os_str(), "tmpfs upperdir")?;
            let tmpfs_work_c = cstring_from_os(work_path.as_os_str(), "tmpfs workdir")?;
            Ok(PreparedBacking {
                tmpfs_dir: Some(tmpfs_dir),
                tmpfs_opts: Some(tmpfs_opts),
                tmpfs_upper_c: Some(tmpfs_upper_c),
                tmpfs_work_c: Some(tmpfs_work_c),
                upper_path,
                work_path,
                _tmpfs_holder: Some(tmpfs_holder),
                _work_holder: None,
            })
        }
    }

    fn build_checked_opts(
        lowers: &[&[u8]],
        upper: &[u8],
        work: &[u8],
        userxattr: bool,
        volatile: bool,
        page_size: usize,
    ) -> Result<CString> {
        let bytes = build_overlay_mount_options(lowers, upper, work, userxattr, volatile)?;
        validate_mount_options_len(&bytes, page_size)?;
        CString::new(bytes).map_err(|_| "overlayfs options contain NUL".into())
    }

    fn build_checked_ro_opts(
        lowers: &[&[u8]],
        userxattr: bool,
        page_size: usize,
    ) -> Result<CString> {
        let bytes = build_ro_overlay_mount_options(lowers, userxattr)?;
        validate_mount_options_len(&bytes, page_size)?;
        CString::new(bytes).map_err(|_| "overlayfs options contain NUL".into())
    }

    fn wait_reap(pid: libc::pid_t) -> io::Result<libc::c_int> {
        let mut status: libc::c_int = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(err));
            }
            return Ok(status);
        }
    }

    pub(super) fn run_linux(args: &OverlayRunArgs, tmpfs_bytes: Option<u64>) -> Result<i32> {
        let mut lowers: Vec<PathBuf> = Vec::with_capacity(args.lower.len());
        for raw_lower in &args.lower {
            let meta = fs::metadata(raw_lower)
                .map_err(|e| format!("failed to access --lower {}: {e}", raw_lower.display()))?;
            if !meta.is_dir() {
                return Err(
                    format!("--lower path is not a directory: {}", raw_lower.display()).into(),
                );
            }
            let canon = fs::canonicalize(raw_lower).map_err(|e| {
                format!(
                    "failed to canonicalize --lower {}: {e}",
                    raw_lower.display()
                )
            })?;
            lowers.push(canon);
        }

        // For --read-only with a single --lower, pad with a private empty lower directory
        // because Linux kernel overlayfs requires at least two lowerdir entries without upperdir.
        let _ro_pad_holder = if args.read_only && lowers.len() == 1 {
            let holder = create_temp_dir("ratarmount-ovl-ro-pad-")
                .map_err(|e| format!("failed to create temporary read-only lower pad dir: {e}"))?;
            lowers.push(holder.path().to_path_buf());
            Some(holder)
        } else {
            None
        };

        let backing = if args.read_only {
            None
        } else {
            Some(prepare_backing(args, tmpfs_bytes)?)
        };

        let (_merged_holder, merged_path) = if let Some(mp) = &args.mount_point {
            (None, ensure_directory(mp, "--mount-point")?)
        } else {
            let holder = create_temp_dir("ratarmount-ovl-mnt-")
                .map_err(|e| format!("failed to create temporary overlay mountpoint: {e}"))?;
            let path = holder.path().to_path_buf();
            (Some(holder), path)
        };

        let merged_c = cstring_from_os(merged_path.as_os_str(), "mountpoint")?;
        let chdir_target = if args.keep_cwd {
            None
        } else {
            Some(resolve_chdir_target(&merged_path, args.chdir.as_deref()))
        };
        let chdir_c = match &chdir_target {
            Some(target) => Some(cstring_from_os(target.as_os_str(), "--chdir target")?),
            None => None,
        };

        let lower_slices: Vec<&[u8]> = lowers.iter().map(|p| p.as_os_str().as_bytes()).collect();

        let page_size = match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
            n if n > 0 => n as usize,
            _ => 4096,
        };

        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let uid_map = format!("{uid} {uid} 1\n");
        let gid_map = format!("{gid} {gid} 1\n");

        let mount_flags: libc::c_ulong = if args.read_only { libc::MS_RDONLY } else { 0 };
        let (opts_primary, opts_fallback_no_volatile, opts_fallback_no_userxattr) =
            if args.read_only {
                let primary = build_checked_ro_opts(&lower_slices, true, page_size)?;
                let no_ux = build_checked_ro_opts(&lower_slices, false, page_size)?;
                (primary, None, vec![no_ux])
            } else {
                let backing_ref = backing.as_ref().expect("writable backing prepared");
                let upper_bytes = backing_ref.upper_path.as_os_str().as_bytes();
                let work_bytes = backing_ref.work_path.as_os_str().as_bytes();
                let want_volatile = args.use_volatile();
                let primary = build_checked_opts(
                    &lower_slices,
                    upper_bytes,
                    work_bytes,
                    true,
                    want_volatile,
                    page_size,
                )?;
                let no_vol = if want_volatile {
                    Some(build_checked_opts(
                        &lower_slices,
                        upper_bytes,
                        work_bytes,
                        true,
                        false,
                        page_size,
                    )?)
                } else {
                    None
                };
                // Only fall back without `userxattr` on writable overlays when running as real root (uid == 0).
                let mut root_fallbacks = Vec::new();
                if uid == 0 {
                    root_fallbacks.push(build_checked_opts(
                        &lower_slices,
                        upper_bytes,
                        work_bytes,
                        false,
                        want_volatile,
                        page_size,
                    )?);
                    if want_volatile {
                        root_fallbacks.push(build_checked_opts(
                            &lower_slices,
                            upper_bytes,
                            work_bytes,
                            false,
                            false,
                            page_size,
                        )?);
                    }
                }
                (primary, no_vol, root_fallbacks)
            };

        // Pre-build exec candidates, argv, and envp before fork() so the child performs
        // strictly async-signal-safe syscalls with zero heap allocations.
        let exec_candidates = build_exec_candidates(args.command[0].as_os_str())?;
        let mut argv_storage: Vec<CString> = Vec::with_capacity(args.command.len());
        for arg in &args.command {
            argv_storage.push(cstring_from_os(arg.as_os_str(), "command argument")?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> =
            argv_storage.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(ptr::null());

        let env_storage = build_child_env(&args.env_var, &merged_path, chdir_target.as_deref())?;
        let mut env_ptrs: Vec<*const libc::c_char> =
            env_storage.iter().map(|c| c.as_ptr()).collect();
        env_ptrs.push(ptr::null());

        // CLOEXEC pipe to report exact setup/exec failures from child back to parent.
        let mut pipe_fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(format!("pipe2 failed: {}", io::Error::last_os_error()).into());
        }
        let mut pipe_read = FdGuard(pipe_fds[0]);
        let mut pipe_write = FdGuard(pipe_fds[1]);

        // Install signal forwarding and block forwarded signals BEFORE fork() to eliminate
        // any race window where a signal could kill the parent and leak temp dirs.
        let mut sig_guard = SignalGuard::install_before_fork()?;

        // SAFETY: ratarmount overlay-run dispatches before spawning any threads,
        // and the child uses only async-signal-safe syscalls before execve/_exit.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = io::Error::last_os_error();
            return Err(format!("fork failed: {err}").into());
        }

        if pid == 0 {
            let write_fd = pipe_write.fd();
            unsafe {
                libc::close(pipe_read.fd());
                // Restore original signal handlers and mask before executing user command.
                sig_guard.restore_for_child();
            }

            // 1. Unshare user + mount namespaces.
            if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
                report_child_err(write_fd, 1, last_errno());
            }

            // 2. Deny setgroups and identity-map caller's exact UID/GID.
            if let Err(err) = write_proc_file(&PROC_SETGROUPS, b"deny\n") {
                if err != libc::ENOENT {
                    report_child_err(write_fd, 2, err);
                }
            }
            if let Err(err) = write_proc_file(&PROC_UID_MAP, uid_map.as_bytes()) {
                report_child_err(write_fd, 3, err);
            }
            if let Err(err) = write_proc_file(&PROC_GID_MAP, gid_map.as_bytes()) {
                report_child_err(write_fd, 4, err);
            }

            // 3. Make mount propagation private so mounts never leak to host.
            if unsafe {
                libc::mount(
                    ptr::null(),
                    ROOT_SLASH.ptr(),
                    ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    ptr::null(),
                )
            } != 0
            {
                report_child_err(write_fd, 5, last_errno());
            }

            // 4. Mount private tmpfs and create upper/ and work/ if using writable tmpfs mode.
            if let Some(backing_ref) = &backing {
                if let (Some(tmpfs_dir), Some(tmpfs_opts), Some(upper_c), Some(work_c)) = (
                    &backing_ref.tmpfs_dir,
                    &backing_ref.tmpfs_opts,
                    &backing_ref.tmpfs_upper_c,
                    &backing_ref.tmpfs_work_c,
                ) {
                    if unsafe {
                        libc::mount(
                            FSTYPE_TMPFS.ptr(),
                            tmpfs_dir.as_ptr(),
                            FSTYPE_TMPFS.ptr(),
                            0,
                            tmpfs_opts.as_ptr().cast::<libc::c_void>(),
                        )
                    } != 0
                    {
                        report_child_err(write_fd, 6, last_errno());
                    }
                    if let Err(err) = mkdir_in_private_tmpfs(upper_c, 0o755) {
                        report_child_err(write_fd, 7, err);
                    }
                    if let Err(err) = mkdir_in_private_tmpfs(work_c, 0o700) {
                        report_child_err(write_fd, 7, err);
                    }
                }
            }

            // 5. Mount kernel overlayfs with fallback chain (volatile -> non-volatile;
            // read-only or uid==0 -> no userxattr).
            let mut mounted = unsafe {
                libc::mount(
                    FSTYPE_OVERLAY.ptr(),
                    merged_c.as_ptr(),
                    FSTYPE_OVERLAY.ptr(),
                    mount_flags,
                    opts_primary.as_ptr().cast::<libc::c_void>(),
                )
            } == 0;
            let mut mount_err = if mounted { 0 } else { last_errno() };

            if !mounted && mount_err == libc::EINVAL {
                if let Some(opts) = &opts_fallback_no_volatile {
                    mounted = unsafe {
                        libc::mount(
                            FSTYPE_OVERLAY.ptr(),
                            merged_c.as_ptr(),
                            FSTYPE_OVERLAY.ptr(),
                            mount_flags,
                            opts.as_ptr().cast::<libc::c_void>(),
                        )
                    } == 0;
                    if !mounted {
                        mount_err = last_errno();
                    }
                }
            }
            if !mounted && (mount_err == libc::EINVAL || mount_err == libc::EOPNOTSUPP) {
                for opts in &opts_fallback_no_userxattr {
                    mounted = unsafe {
                        libc::mount(
                            FSTYPE_OVERLAY.ptr(),
                            merged_c.as_ptr(),
                            FSTYPE_OVERLAY.ptr(),
                            mount_flags,
                            opts.as_ptr().cast::<libc::c_void>(),
                        )
                    } == 0;
                    if mounted {
                        break;
                    }
                    mount_err = last_errno();
                }
            }
            if !mounted {
                report_child_err(write_fd, 8, mount_err);
            }

            // 6. Chdir into merged overlay (or relative --chdir subdir) unless --keep-cwd is set.
            if let Some(target_c) = &chdir_c {
                if unsafe { libc::chdir(target_c.as_ptr()) } != 0 {
                    report_child_err(write_fd, 9, last_errno());
                }
            }

            // 7. Harden before exec: prevent privilege escalation and clear ambient/bounding caps.
            // For non-root callers (uid != 0), execve automatically clears all userns capabilities.
            // When uid == 0 (real root or UID 0 inside an outer userns), dropping the capability
            // bounding set ensures the child does not retain userns CAP_SYS_ADMIN across execve.
            unsafe {
                let _ = libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                );
                if uid == 0 {
                    for cap in 0..=63 {
                        let _ = libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
                    }
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    report_child_err(write_fd, 11, last_errno());
                }
            }

            // 8. Execute command via strictly async-signal-safe execve across pre-resolved PATH candidates.
            let mut saved_err = libc::ENOENT;
            for cand in &exec_candidates {
                // SAFETY: cand, argv_ptrs, and env_ptrs are valid NUL-terminated arrays built pre-fork.
                unsafe {
                    libc::execve(cand.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                }
                let err = last_errno();
                if err == libc::ENOENT || err == libc::ENOTDIR {
                    continue;
                }
                if err == libc::EACCES {
                    if saved_err == libc::ENOENT {
                        saved_err = err;
                    }
                    continue;
                }
                saved_err = err;
                break;
            }
            report_child_err(write_fd, 10, saved_err);
        }

        // Parent path: close write end, publish child PID & unblock signals, read setup status, always reap.
        pipe_write.close_now();
        sig_guard.activate_child(pid);

        let mut err_buf = [0u8; 5];
        let mut err_len = 0usize;
        while err_len < err_buf.len() {
            let n = unsafe {
                libc::read(
                    pipe_read.fd(),
                    err_buf[err_len..].as_mut_ptr().cast::<libc::c_void>(),
                    err_buf.len() - err_len,
                )
            };
            if n < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            err_len += n as usize;
        }
        pipe_read.close_now();

        let status = wait_reap(pid).map_err(|e| format!("waitpid failed: {e}"))?;

        if err_len == 5 {
            let stage = err_buf[0];
            let errno = i32::from_ne_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]]);
            let msg = format_child_failure(stage, errno, &args.command[0]);
            if stage == 10 {
                // Preserve POSIX exec failure exit codes (127 for ENOENT, 126 otherwise).
                ratarmount_core::eprintln!("overlay-run: {msg}");
                return Ok(if errno == libc::ENOENT { 127 } else { 126 });
            }
            return Err(msg.into());
        } else if err_len > 0 {
            return Err(format!(
                "overlay-run child setup failed (truncated status: {err_len} bytes; wait status {status})"
            )
            .into());
        }

        if libc::WIFEXITED(status) {
            Ok(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Ok(128 + libc::WTERMSIG(status))
        } else {
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: overlayfs option escaping must escape backslashes, commas,
    /// and (for lowerdir) colons, reject NUL bytes/empty paths, and enforce the
    /// Linux mount(2) single-page limit.
    #[test]
    fn regression_kernel_overlay_option_escaping_and_nul_rejection() {
        assert_eq!(
            escape_lowerdir_component(b"/a:b,c\\d").unwrap(),
            b"/a\\:b\\,c\\\\d"
        );
        // Colons in upperdir/workdir are NOT split by overlayfs and stay unescaped.
        assert_eq!(
            escape_mount_opt_value(b"/upper:1,dir\\x").unwrap(),
            b"/upper:1\\,dir\\\\x"
        );
        assert!(escape_lowerdir_component(b"/bad\0path").is_err());
        assert!(escape_mount_opt_value(b"/bad\0path").is_err());
        assert!(escape_lowerdir_component(b"").is_err());
        assert!(escape_mount_opt_value(b"").is_err());

        let opts =
            build_overlay_mount_options(&[b"/ro:1", b"/ro,2"], b"/up,1", b"/wk\\1", true, true)
                .unwrap();
        assert_eq!(
            opts,
            b"lowerdir=/ro\\:1:/ro\\,2,upperdir=/up\\,1,workdir=/wk\\\\1,userxattr,volatile"
        );

        let opts_plain =
            build_overlay_mount_options(&[b"/ro"], b"/up", b"/wk", false, false).unwrap();
        assert_eq!(opts_plain, b"lowerdir=/ro,upperdir=/up,workdir=/wk");
        assert!(build_overlay_mount_options(&[], b"/up", b"/wk", true, true).is_err());

        // Linux mount(2) single-page limit check (4095 bytes max on 4 KiB pages).
        assert!(validate_mount_options_len(&vec![b'a'; 4095], 4096).is_ok());
        assert!(validate_mount_options_len(&vec![b'a'; 4096], 4096).is_err());

        // Read-only multi-lower mount options omit upperdir, workdir, and volatile.
        let ro_opts = build_ro_overlay_mount_options(&[b"/ro:1", b"/ro,2"], true).unwrap();
        assert_eq!(ro_opts, b"lowerdir=/ro\\:1:/ro\\,2,userxattr");
        let ro_plain = build_ro_overlay_mount_options(&[b"/ro1", b"/ro2"], false).unwrap();
        assert_eq!(ro_plain, b"lowerdir=/ro1:/ro2");
        assert!(build_ro_overlay_mount_options(&[b"/only-one"], true).is_err());
        assert!(build_ro_overlay_mount_options(&[], true).is_err());
    }

    /// Regression: overlay-run CLI parsing must accept multiple --lower flags,
    /// --tmpfs with or without size, --upper (exclusive with --tmpfs), --volatile/--no-volatile,
    /// --chdir traversal refusal, --env-var, and commands with hyphenated flags after --.
    #[test]
    fn regression_kernel_overlay_cli_parsing() {
        let parsed = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--lower",
            "/mnt/b",
            "--tmpfs",
            "2G",
            "--chdir",
            "sub/dir",
            "--no-volatile",
            "--env-var",
            "MY_OVL",
            "--",
            "python3",
            "-c",
            "print(1)",
        ])
        .unwrap();
        let ovl = parsed.overlay_run.expect("parsed overlay-run");
        assert_eq!(
            ovl.lower,
            vec![PathBuf::from("/mnt/a"), PathBuf::from("/mnt/b")]
        );
        assert_eq!(ovl.tmpfs.as_deref(), Some("2G"));
        assert!(ovl.upper.is_none());
        assert_eq!(ovl.chdir, Some(PathBuf::from("sub/dir")));
        assert!(ovl.no_volatile);
        assert!(!ovl.use_volatile());
        assert_eq!(ovl.env_var, "MY_OVL");
        assert_eq!(
            ovl.command,
            vec![
                OsString::from("python3"),
                OsString::from("-c"),
                OsString::from("print(1)")
            ]
        );
        assert_eq!(
            validate_common_args(&ovl).unwrap(),
            Some(2 * 1024 * 1024 * 1024)
        );

        // --tmpfs without explicit size defaults to 512m and volatile=true.
        let bare_tmpfs = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--tmpfs",
            "--",
            "true",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert_eq!(bare_tmpfs.tmpfs.as_deref(), Some(DEFAULT_TMPFS_SIZE));
        assert!(bare_tmpfs.use_volatile());
        assert_eq!(
            validate_common_args(&bare_tmpfs).unwrap(),
            Some(512 * 1024 * 1024)
        );

        // Neither --tmpfs nor --upper defaults to 512m tmpfs and volatile=true.
        let default_backing = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--",
            "true",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert!(default_backing.tmpfs.is_none());
        assert!(default_backing.upper.is_none());
        assert!(default_backing.use_volatile());
        assert_eq!(default_backing.env_var, DEFAULT_ENV_VAR);
        assert_eq!(
            validate_common_args(&default_backing).unwrap(),
            Some(512 * 1024 * 1024)
        );

        // Persistent --upper disables volatile by default for durability.
        let upper_mode = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--upper",
            "/tmp/up",
            "--mount-point",
            "/tmp/mp",
            "--",
            "sh",
            "-c",
            "exit 0",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert_eq!(upper_mode.upper, Some(PathBuf::from("/tmp/up")));
        assert_eq!(upper_mode.mount_point, Some(PathBuf::from("/tmp/mp")));
        assert!(!upper_mode.use_volatile());
        assert_eq!(validate_common_args(&upper_mode).unwrap(), None);

        // Explicit --volatile opts into volatile even with --upper.
        let upper_volatile = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--upper",
            "/tmp/up",
            "--volatile",
            "--",
            "true",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert!(upper_volatile.use_volatile());

        // --volatile and --no-volatile conflict.
        assert!(crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--volatile",
            "--no-volatile",
            "--",
            "true",
        ])
        .is_err());

        // --upper and --tmpfs conflict.
        assert!(crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--upper",
            "/tmp/up",
            "--tmpfs",
            "1G",
            "--",
            "true",
        ])
        .is_err());

        // Missing --lower or missing -- CMD must fail.
        assert!(crate::parse_args_from(["ratarmount", "overlay-run", "--", "true"]).is_err());
        assert!(
            crate::parse_args_from(["ratarmount", "overlay-run", "--lower", "/mnt/a"]).is_err()
        );

        // Absolute --chdir and parent traversal ('..') must be rejected.
        for bad in ["/etc", "..", "a/../../etc", "../escape"] {
            let parsed_bad = crate::parse_args_from([
                "ratarmount",
                "overlay-run",
                "--lower",
                "/mnt/a",
                "--chdir",
                bad,
                "--",
                "true",
            ])
            .unwrap()
            .overlay_run
            .unwrap();
            assert!(
                validate_common_args(&parsed_bad).is_err(),
                "--chdir {bad:?} should have been rejected"
            );
        }

        let bad_env = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--env-var",
            "BAD=NAME",
            "--",
            "true",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert!(validate_common_args(&bad_env).is_err());

        let bad_size = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--lower",
            "/mnt/a",
            "--tmpfs",
            "0",
            "--",
            "true",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert!(validate_common_args(&bad_size).is_err());

        // Non-verb positional `overlay-run` after flags still parses as a normal archive path.
        let non_verb = crate::parse_args_from(["ratarmount", "--no-mount", "overlay-run"]).unwrap();
        assert!(non_verb.overlay_run.is_none());
        assert_eq!(non_verb.paths, [PathBuf::from("overlay-run")]);

        // --read-only + --keep-cwd parse cleanly and do not allocate tmpfs or volatile.
        let ro_pool = crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--read-only",
            "--keep-cwd",
            "--lower",
            "/mnt/ro",
            "--",
            "python3",
            "harness.py",
        ])
        .unwrap()
        .overlay_run
        .unwrap();
        assert!(ro_pool.read_only);
        assert!(ro_pool.keep_cwd);
        assert!(!ro_pool.use_volatile());
        assert_eq!(validate_common_args(&ro_pool).unwrap(), None);

        // --read-only conflicts with --upper, --tmpfs, --volatile, and --no-volatile.
        for bad_flag in [
            vec!["--upper", "/tmp/up"],
            vec!["--tmpfs"],
            vec!["--tmpfs", "256m"],
            vec!["--volatile"],
            vec!["--no-volatile"],
        ] {
            let mut argv = vec![
                "ratarmount",
                "overlay-run",
                "--read-only",
                "--lower",
                "/mnt/ro",
            ];
            argv.extend(bad_flag);
            argv.extend(["--", "true"]);
            assert!(
                crate::parse_args_from(argv.clone()).is_err(),
                "expected conflict for {argv:?}"
            );
        }

        // --keep-cwd conflicts with --chdir.
        assert!(crate::parse_args_from([
            "ratarmount",
            "overlay-run",
            "--keep-cwd",
            "--chdir",
            "sub",
            "--lower",
            "/mnt/ro",
            "--",
            "true",
        ])
        .is_err());
    }
}
