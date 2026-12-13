//! Descriptor-relative cache access. Never follow a cache symlink.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path};
use std::time::{Duration, SystemTime};

pub(super) const STAGING_MAX_AGE: Duration = Duration::from_secs(30 * 60);

pub(super) struct Directory(pub File);

fn c_name(name: &OsStr) -> io::Result<CString> {
    if name.as_bytes().contains(&b'/') || name == ".." {
        return Err(io::Error::other(
            "cache access requires a single path component",
        ));
    }
    CString::new(name.as_bytes()).map_err(|_| io::Error::other("NUL in cache path"))
}

fn fd_result(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: a successful open returns a new owned descriptor.
        Ok(unsafe {
            {
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-B0316-M01","item":"ratarmount_formats_git::synthetic::secure_cache::fd_result","disposition":"residual","reason":"git object cache directory walk (secure_cache) feeding libgit2-backed reads","family":"foreign-library-or-caller-owned","issue":"#196","category":"foreign-library-or-caller-owned","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
                )]
                let __inventory_value_0 = File::from_raw_fd(fd);
                __inventory_value_0
            }
        })
    }
}

pub(super) fn check_private(meta: &Metadata) -> io::Result<()> {
    if meta.uid() != ratarmount_core::effective_uid() || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "unsafe synthetic Git cache: must be owned by the current euid and not group/world-writable",
        ));
    }
    Ok(())
}

impl Directory {
    pub fn root(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::other("synthetic Git requires an absolute platform cache root (set XDG_CACHE_HOME or HOME)"));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0317-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::root","disposition":"residual","reason":"git object cache directory walk (secure_cache) feeding libgit2-backed reads","family":"foreign-library-or-caller-owned","issue":"#196","category":"foreign-library-or-caller-owned","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let mut dir = Self(File::open("/")?);
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => match dir.child(name) {
                    Ok(child) => dir = child,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        dir.mkdir(name)?;
                        dir = dir.child(name)?;
                    }
                    Err(e) => return Err(e),
                },
                _ => return Err(io::Error::other("invalid synthetic Git cache path")),
            }
        }
        let meta = dir.0.metadata()?;
        check_private(&meta)?;
        if meta.mode() & 0o7777 != 0o700 {
            dir.0
                .set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(dir)
    }

    pub fn child(&self, name: &OsStr) -> io::Result<Self> {
        let name = c_name(name)?;
        // SAFETY: directory fd and NUL-terminated name are valid for this call.
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0318-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::child","disposition":"residual","reason":"git object cache directory walk (secure_cache) feeding libgit2-backed reads","family":"foreign-library-or-caller-owned","issue":"#196","category":"foreign-library-or-caller-owned","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        fd_result(fd).map(Self)
    }

    pub fn file(&self, name: &OsStr) -> io::Result<File> {
        let name = c_name(name)?;
        // O_NONBLOCK prevents a malicious FIFO from hanging validation.
        // SAFETY: directory fd and NUL-terminated name are valid for this call.
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0319-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::file","disposition":"residual","reason":"git object cache directory walk (secure_cache) feeding libgit2-backed reads","family":"foreign-library-or-caller-owned","issue":"#196","category":"foreign-library-or-caller-owned","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        let file = fd_result(fd)?;
        let meta = file.metadata()?;
        check_private(&meta)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(io::Error::other(
                "synthetic Git cache requires ordinary, unshared files",
            ));
        }
        Ok(file)
    }

    pub fn mkdir(&self, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: directory fd and NUL-terminated name are valid for this call.
        if unsafe {
            {
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-E0040-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::mkdir","disposition":"output-owner","category":"synthetic-git-cache","reason":"Create a 0700 child of an already-held no-follow Git cache directory descriptor.","creation":{"policy":"directory-relative","basis":"mkdirat uses a validated single-component name and mode 0700; existing names are subsequently accessed through checked directory handles."}}"###
                )]
                let __inventory_value_0 = libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700);
                __inventory_value_0
            }
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn create_file(&self, name: &OsStr) -> io::Result<File> {
        let name = c_name(name)?;
        // SAFETY: valid directory descriptor and terminated single-component name.
        fd_result(unsafe {
            {
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-B0320-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::create_file","disposition":"residual","reason":"git object cache directory walk (secure_cache) feeding libgit2-backed reads","family":"foreign-library-or-caller-owned","issue":"#196","mode_policy":"unchanged-from-e6ca64e","category":"foreign-library-or-caller-owned","creation":{"policy":"unchanged-from-e6ca64e","basis":"Retain the individually reviewed baseline creation and permission policy at this site."}}"###
                )]
                let __inventory_value_0 = libc::openat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                );
                __inventory_value_0
            }
        })
    }

    pub fn staging(&self) -> io::Result<(OsString, Self)> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        loop {
            let name = OsString::from(format!(
                ".building-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            let c = c_name(&name)?;
            // SAFETY: valid directory descriptor and terminated generated name.
            if unsafe {
                {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = r###"internal-read:v1 {"id":"IR-E0041-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::staging","disposition":"output-owner","category":"synthetic-git-staging","reason":"Create a uniquely generated 0700 Git repository staging directory beneath the held cache descriptor.","creation":{"policy":"exclusive-directory-relative","basis":"mkdirat retries name collisions and then obtains the new child through the checked cache directory wrapper."}}"###
                    )]
                    let __inventory_value_0 = libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o700);
                    __inventory_value_0
                }
            } == 0
            {
                let dir = self.child(&name)?;
                return Ok((name, dir));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }

    pub fn publish(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let from = c_name(from)?;
        let to = c_name(to)?;
        // SAFETY: both names and the pinned parent descriptor are valid.
        if unsafe {
            libc::renameat(
                self.0.as_raw_fd(),
                from.as_ptr(),
                self.0.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn discard(&self, name: &OsStr) -> io::Result<()> {
        self.child(name)?.remove_owned_contents()?;
        self.unlink(name, true)
    }

    pub fn names(&self) -> io::Result<Vec<OsString>> {
        // A separately opened descriptor has its own directory offset.
        let fd = self.child(OsStr::new("."))?.0;
        use std::os::fd::IntoRawFd;
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0321-M01","item":"<ratarmount_formats_git::synthetic::secure_cache::Directory>::names","disposition":"residual","reason":"git object cache directory walk (secure_cache) feeding libgit2-backed reads","family":"foreign-library-or-caller-owned","issue":"#196","category":"foreign-library-or-caller-owned","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let raw = fd.into_raw_fd();
        // SAFETY: fdopendir takes ownership on success; closed below on failure.
        let stream = unsafe { libc::fdopendir(raw) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            unsafe {
                libc::close(raw);
            }
            return Err(error);
        }
        let mut names = Vec::new();
        // SAFETY: stream remains open, and d_name is terminated by readdir.
        unsafe {
            loop {
                errno::set_errno(errno::Errno(0));
                let entry = libc::readdir(stream);
                if entry.is_null() {
                    let error = errno::errno().0;
                    if error != 0 {
                        libc::closedir(stream);
                        return Err(io::Error::from_raw_os_error(error));
                    }
                    break;
                }
                let bytes = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
                if bytes != b"." && bytes != b".." {
                    names.push(OsString::from_vec(bytes.to_vec()));
                }
            }
            libc::closedir(stream);
        }
        Ok(names)
    }

    fn unlink(&self, name: &OsStr, directory: bool) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: directory fd and NUL-terminated name are valid for this call.
        if unsafe {
            libc::unlinkat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                if directory { libc::AT_REMOVEDIR } else { 0 },
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn remove_owned_contents(&self) -> io::Result<()> {
        check_private(&self.0.metadata()?)?;
        for name in self.names()? {
            if let Ok(dir) = self.child(&name) {
                dir.remove_owned_contents()?;
                self.unlink(&name, true)?;
            } else {
                // Refuse links, special files, foreign owners and hardlinks.
                let _file = self.file(&name)?;
                self.unlink(&name, false)?;
            }
        }
        Ok(())
    }

    /// Called with the root directory lock held. New builders have no lock files.
    pub fn reclaim(&self, now: SystemTime) -> io::Result<()> {
        for name in self.names()? {
            let text = name.to_string_lossy();
            if text.starts_with(".building-") {
                if let Ok(dir) = self.child(&name) {
                    let meta = dir.0.metadata()?;
                    if check_private(&meta).is_ok()
                        && old_enough(&meta, now)
                        && dir.remove_owned_contents().is_ok()
                    {
                        self.unlink(&name, true)?;
                    }
                }
            } else if text.ends_with(".lock") {
                // Legacy per-entry locks: never remove a held lock or a recent one.
                if let Ok(file) = self.file(&name) {
                    if old_enough(&file.metadata()?, now) && file.try_lock().is_ok() {
                        let unlinked = self.unlink(&name, false);
                        // Explicit (#187): a forked child may hold a copy of `file`.
                        let unlocked = file.unlock();
                        unlinked?;
                        unlocked?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn old_enough(meta: &Metadata, now: SystemTime) -> bool {
    meta.modified()
        .ok()
        .and_then(|time| now.duration_since(time).ok())
        .is_some_and(|age| age > STAGING_MAX_AGE)
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Stamp(u64, u64, u64, i64, i64, i64, i64);

impl Stamp {
    pub fn of(meta: &Metadata) -> Self {
        Self(
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    /// Regression: crashes accumulated staging trees and lock files indefinitely.
    /// Regression (#184): the unheld-lock phase flaked when a spawned git child
    /// still shared the released lock's open file description.
    #[test]
    fn regression_synthetic_cache_reclaims_only_abandoned_owned_staging_and_unheld_locks() {
        // `Directory::root` refuses a group-writable cache root, which a default
        // temporary directory is under umask 0002.
        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = Directory::root(&temp.path().canonicalize().unwrap()).unwrap();
        root.0.lock().unwrap();
        let now = SystemTime::now();
        let old = now - STAGING_MAX_AGE - Duration::from_secs(60);
        for name in [".building-old", ".building-current", "completed-entry"] {
            let path = temp.path().join(name);
            // As `staging` and `create_file` make them (0700 and 0600): reclaim
            // skips a tree holding a group-writable entry, which a default
            // directory or file is under umask 0002.
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(path.join("payload"), b"data").unwrap();
            fs::set_permissions(path.join("payload"), fs::Permissions::from_mode(0o600)).unwrap();
            if name != ".building-current" {
                File::open(path).unwrap().set_modified(old).unwrap();
            }
        }
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep"), b"outside").unwrap();
        symlink(outside.path(), temp.path().join(".building-symlink")).unwrap();
        for name in ["stale.lock", "held.lock", "recent.lock"] {
            let file = File::create(temp.path().join(name)).unwrap();
            // Reclaim only removes private files; under umask 0002 a new file is 0664.
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .unwrap();
            if name != "recent.lock" {
                file.set_modified(old).unwrap();
            }
        }
        let held = File::open(temp.path().join("held.lock")).unwrap();
        held.lock().unwrap();
        root.reclaim(now).unwrap();
        assert!(!temp.path().join(".building-old").exists());
        assert!(!temp.path().join("stale.lock").exists());
        for name in [
            ".building-current",
            "completed-entry",
            ".building-symlink",
            "held.lock",
            "recent.lock",
        ] {
            assert!(temp.path().join(name).exists(), "{name}");
        }
        assert_eq!(fs::read(outside.path().join("keep")).unwrap(), b"outside");
        // flock belongs to the open file description, which a concurrently
        // spawned child (git in synthetic_tests) shares until exec, so a bare
        // drop may leave it locked (#184). The unlock is what releases it; the
        // duplicate stands in for that child's copy.
        let child_copy = held.try_clone().unwrap();
        held.unlock().unwrap();
        drop(held);
        root.reclaim(now).unwrap();
        assert!(!temp.path().join("held.lock").exists());
        drop(child_copy);
    }

    /// Regression: private success fixtures must not hide reclamation of
    /// group/world-writable staging directories, payloads or legacy locks.
    #[test]
    fn regression_synthetic_cache_reclaim_refuses_writable_entries() {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = temp.path().canonicalize().unwrap();
        for mode in [0o770, 0o707] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(Directory::root(&path).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let root = Directory::root(&path).unwrap();
        root.0.lock().unwrap();
        let now = SystemTime::now();
        let old = now - STAGING_MAX_AGE - Duration::from_secs(60);
        for writable in [0o020, 0o002] {
            for unsafe_directory in [true, false] {
                let stage = path.join(format!(".building-{writable}-{unsafe_directory}"));
                fs::create_dir(&stage).unwrap();
                fs::set_permissions(
                    &stage,
                    fs::Permissions::from_mode(0o700 | if unsafe_directory { writable } else { 0 }),
                )
                .unwrap();
                let payload = stage.join("payload");
                fs::write(&payload, b"keep").unwrap();
                fs::set_permissions(
                    &payload,
                    fs::Permissions::from_mode(0o600 | if unsafe_directory { 0 } else { writable }),
                )
                .unwrap();
                File::open(&stage).unwrap().set_modified(old).unwrap();
                root.reclaim(now).unwrap();
                assert_eq!(fs::read(&payload).unwrap(), b"keep");
            }
            let lock = path.join(format!("unsafe-{writable}.lock"));
            let file = File::create(&lock).unwrap();
            file.set_permissions(fs::Permissions::from_mode(0o600 | writable))
                .unwrap();
            file.set_modified(old).unwrap();
            drop(file);
            root.reclaim(now).unwrap();
            assert!(lock.exists());
        }
    }
}
