//! Private read-only child channel: SQLite intentionally permits only its owner.

use super::protocol::{Attempt, MAX_RESPONSE};
use ratarmount_compositing::relaxed_durability;
use ratarmount_compositing::{LowerLayerRecord, OverlayQuota, WriteOverlay};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(crate) struct Inspector {
    stop: Arc<AtomicBool>,
    wake_tx: Option<io::PipeWriter>,
    thread: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl Drop for Inspector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        drop(self.wake_tx.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub fn socket_path(attempt: &Attempt) -> PathBuf {
    attempt
        .path
        .parent()
        .expect("attempt root")
        .join("inspect.sock")
}

pub(super) fn validate_socket_path(path: &Path) -> io::Result<()> {
    // SAFETY: all-zero sockaddr_un is valid; only the path array length is used.
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let limit = address.sun_path.len();
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.len() >= limit || bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!(
            "Unix socket path must contain no NUL and be shorter than {limit} bytes (got {}): {}; choose a shorter --socket or --state-dir path",
            bytes.len(), path.display()
        )));
    }
    Ok(())
}

// macOS/BSD accept inherits O_NONBLOCK; handlers use blocking I/O.
fn configure_accepted_stream(stream: &UnixStream) -> io::Result<()> {
    stream.set_nonblocking(false)
}

/// The reply to `status`: one JSON line, which the client decodes as such.
#[derive(Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// Writes the mount's read-only rules refused (0 without a policy).
    pub erofs_denied: u64,
}

/// Keep the successful private-channel reply as an array. A refusal carries
/// its reason instead of returning tombstones from an unclean database.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(untagged)]
enum DeletedPaths {
    Paths(Vec<String>),
    Refused { error: String },
}

/// Detached attempts can be inspected directly, without recovering or
/// changing their database. Live attempts use the owner's connection below.
pub(super) fn check_offline_durability(dir: &Path) -> io::Result<()> {
    let meta = ratarmount_compositing::OverlayMeta::read_no_recovery(dir).map_err(|error| {
        let kind = if error.is_locked() {
            io::ErrorKind::WouldBlock
        } else {
            io::ErrorKind::Other
        };
        io::Error::new(kind, format!("overlay {}: {error}", dir.display()))
    })?;
    relaxed_durability::refuse_unclean(meta.as_ref()).map_err(io::Error::other)
}

/// Serves `deleted_paths`, `lower_layers` and `status` for the mount's
/// overlay. `quota` is the mount's quota and policy handle, when it has one.
pub(crate) fn start(
    path: &Path,
    overlay: &Arc<WriteOverlay>,
    quota: Option<Arc<OverlayQuota>>,
) -> io::Result<Inspector> {
    validate_socket_path(path)?;
    let parent = fs::symlink_metadata(
        path.parent()
            .ok_or_else(|| io::Error::other("socket needs a parent"))?,
    )?;
    if !parent.is_dir() || parent.uid() != unsafe { libc::geteuid() } || parent.mode() & 0o077 != 0
    {
        return Err(io::Error::other(
            "inspection socket requires a private owned parent",
        ));
    }
    // The private parent keeps the socket inaccessible until chmod, without a
    // process-global umask change after the mount factory has started threads.
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let (wake_rx, wake_tx) = io::pipe()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let overlay = Arc::downgrade(overlay);
    let thread = thread::spawn(move || {
        'serve: while !stopping.load(Ordering::Acquire) {
            loop {
                if stopping.load(Ordering::Acquire) {
                    break 'serve;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if let Err(error) = configure_accepted_stream(&stream) {
                            log::warn!("cannot configure inspection socket: {error}");
                            continue;
                        }
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut command = String::new();
                        if BufReader::new(&stream)
                            .take(64)
                            .read_line(&mut command)
                            .is_err()
                            || !matches!(
                                command.as_str(),
                                "deleted_paths\n" | "lower_layers\n" | "status\n"
                            )
                        {
                            continue;
                        }
                        let Some(overlay) = overlay.upgrade() else {
                            break 'serve;
                        };
                        let reply = if command == "deleted_paths\n" {
                            let checked = overlay
                                .meta_value(relaxed_durability::RELAXED_DURABILITY_KEY)
                                .and_then(|marker| {
                                    relaxed_durability::refuse_unclean_marker(marker.as_deref())
                                });
                            let reply = match checked {
                                Ok(()) => {
                                    let mut deleted: Vec<_> =
                                        overlay.load_tombstone_paths().into_iter().collect();
                                    deleted.sort();
                                    DeletedPaths::Paths(deleted)
                                }
                                Err(error) => DeletedPaths::Refused {
                                    error: error.to_string(),
                                },
                            };
                            serde_json::to_vec(&reply).ok()
                        } else if command == "status\n" {
                            let erofs_denied = quota.as_ref().map_or(0, |q| q.usage().erofs_denied);
                            serde_json::to_vec(&Status { erofs_denied }).ok()
                        } else {
                            // The layers this mount composed, through its own connection.
                            overlay
                                .meta_value("lower_layers")
                                .ok()
                                .map(|layers| layers.unwrap_or_else(|| "[]".into()).into_bytes())
                        };
                        drop(overlay);
                        if let Some(mut reply) = reply {
                            if reply.len() < MAX_RESPONSE {
                                reply.push(b'\n');
                                let _ = stream.write_all(&reply);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break 'serve,
                }
            }
            let mut pollfds = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_rx.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            loop {
                if stopping.load(Ordering::Acquire) {
                    break 'serve;
                }
                // SAFETY: pollfds holds two live descriptors owned by this thread.
                let rc =
                    unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
                if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break 'serve;
                }
                if pollfds[1].revents != 0 {
                    break 'serve;
                }
                if (pollfds[0].revents & libc::POLLIN) == 0
                    && (pollfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                {
                    break 'serve;
                }
                break;
            }
        }
    });
    Ok(Inspector {
        stop,
        wake_tx: Some(wake_tx),
        thread: Some(thread),
        path: path.into(),
    })
}

pub fn deleted_paths(attempt: &Attempt) -> io::Result<Vec<String>> {
    match request(attempt, b"deleted_paths\n", Duration::from_secs(5))? {
        DeletedPaths::Paths(paths) => Ok(paths),
        DeletedPaths::Refused { error } => Err(io::Error::other(error)),
    }
}

/// The child's recorded `lower_layers` (`[]` when it has none), within
/// `timeout` (§5.4).
pub fn lower_layers(attempt: &Attempt, timeout: Duration) -> io::Result<Vec<LowerLayerRecord>> {
    request(attempt, b"lower_layers\n", timeout)
}

/// The child's `erofs_denied` count (R1c-1 §5.4 step 4), within `timeout`.
/// A child whose overlay was dropped ends the connection without an answer,
/// which is an error.
pub fn status(attempt: &Attempt, timeout: Duration) -> io::Result<Status> {
    request(attempt, b"status\n", timeout)
}

/// Sends `command` and reads the one-line reply, all within `timeout` from
/// now, the connect included: each step gets only the time left, so a reply
/// trickled in small pieces cannot stretch the exchange past it.
fn request<T: serde::de::DeserializeOwned>(
    attempt: &Attempt,
    command: &[u8],
    timeout: Duration,
) -> io::Result<T> {
    let deadline = Instant::now() + timeout;
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "inspection timed out"))
    };
    let mut stream = connect(&socket_path(attempt), &left)?;
    let initial = left()?;
    // Set both timeouts before writing the command: on macOS (XNU), calling
    // setsockopt(SO_RCVTIMEO) after the server has already replied and closed
    // its end of the Unix socket returns EINVAL (os error 22).
    stream.set_read_timeout(Some(initial))?;
    stream.set_write_timeout(Some(initial))?;
    stream.write_all(command)?;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut first_read = true;
    let end = loop {
        let remaining = left()?;
        if !first_read {
            // Refresh the timeout for multi-chunk replies, but tolerate macOS
            // EINVAL if the peer already closed after sending the final bytes.
            match stream.set_read_timeout(Some(remaining)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                Err(e) => return Err(e),
            }
        }
        first_read = false;
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(io::Error::other("incomplete inspection response"));
        }
        let start = reply.len();
        reply.extend_from_slice(&chunk[..n]);
        if let Some(at) = reply[start..].iter().position(|&b| b == b'\n') {
            break start + at + 1;
        }
        if reply.len() >= MAX_RESPONSE {
            return Err(io::Error::other("oversized inspection response"));
        }
    };
    if end > MAX_RESPONSE {
        return Err(io::Error::other("oversized inspection response"));
    }
    serde_json::from_slice(&reply[..end]).map_err(io::Error::other)
}

/// Connects to the inspection socket at `path` within the time `left` gives.
/// On Linux a connect to a listener whose backlog is full (a child that
/// stopped accepting, with earlier connects still queued) waits until the
/// listener accepts or closes, for as long as the socket's send timeout
/// allows, so that timeout is set before connecting. The socket comes from
/// `process::stream_socket` for the CLOEXEC alternative's reviewed reasons.
/// Also used by Linux bench, with one deadline per supervisor exchange.
pub(super) fn connect(
    path: &Path,
    left: &dyn Fn() -> io::Result<Duration>,
) -> io::Result<UnixStream> {
    use rustix::net::{sockopt, SocketAddrUnix};
    let address = SocketAddrUnix::new(path)?;
    let socket = super::process::stream_socket()?;
    loop {
        sockopt::set_socket_timeout(&socket, sockopt::Timeout::Send, Some(left()?))?;
        match rustix::net::connect(&socket, &address) {
            Ok(()) => return Ok(UnixStream::from(socket)),
            Err(rustix::io::Errno::INTR) => continue,
            // The send timeout passed with the backlog still full.
            Err(rustix::io::Errno::AGAIN) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "inspection timed out: {} accepted no connection",
                        path.display()
                    ),
                ))
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod accepted_socket_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// Regression: inherited O_NONBLOCK must not abort a delayed request or reply.
    #[test]
    fn regression_accepted_socket_clears_inherited_nonblocking() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let _client = std::os::unix::net::UnixStream::connect(
            listener.local_addr().unwrap().as_pathname().unwrap(),
        )
        .unwrap();
        let (stream, _) = listener.accept().unwrap();
        // Linux does not inherit this flag; simulate the BSD accept result.
        stream.set_nonblocking(true).unwrap();
        configure_accepted_stream(&stream).unwrap();
        // SAFETY: F_GETFL only reads flags from the live stream's descriptor.
        let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags, -1);
        assert_eq!(flags & libc::O_NONBLOCK, 0);
    }

    /// Regression: Inspector previously polled `accept()` every 10 ms, causing
    /// continuous idle wakeups and up to 10 ms RPC / drop latency. With a
    /// wakeup pipe + `libc::poll`, requests and shutdown complete promptly.
    #[test]
    fn regression_inspector_wakeup_pipe_responds_and_drops_promptly() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let base = dir.path().join("base");
        let overlay_dir = dir.path().join("overlay");
        fs::create_dir(&base).unwrap();
        let source = Arc::new(ratarmount_compositing::FolderMountSource::new(&base).unwrap());
        let overlay = Arc::new(
            crate::base_identity::fixtures::overlay_over(
                source,
                &overlay_dir,
                &base.to_string_lossy(),
                Vec::new(),
            )
            .unwrap(),
        );
        let attempt = Attempt {
            id: "attempt-1".into(),
            base: "task".into(),
            path: dir.path().join("mnt"),
            overlay_dir,
            status: "ready".into(),
        };
        let sock = socket_path(&attempt);
        let inspector = start(&sock, &overlay, None).unwrap();
        // Send several sequential inspection RPCs; without the 10 ms sleep loop
        // each completes in sub-millisecond time.
        for _ in 0..5 {
            assert_eq!(
                status(&attempt, Duration::from_secs(2))
                    .unwrap()
                    .erofs_denied,
                0
            );
            assert!(deleted_paths(&attempt).unwrap().is_empty());
            assert!(lower_layers(&attempt, Duration::from_secs(2))
                .unwrap()
                .is_empty());
        }
        let drop_start = Instant::now();
        drop(inspector);
        assert!(
            drop_start.elapsed() < Duration::from_secs(1),
            "Inspector drop stalled: {:?}",
            drop_start.elapsed()
        );
        assert!(!sock.exists());
    }

    /// Regression: on macOS (XNU), calling `set_read_timeout` (`SO_RCVTIMEO`)
    /// after `write_all` races with a fast server that replies and closes its
    /// Unix socket before the client enters the read loop, returning `EINVAL`.
    /// Setting the initial read timeout before `write_all` and tolerating
    /// `InvalidInput` on subsequent multi-chunk refreshes keeps both fast
    /// single-chunk and multi-chunk peer-closed replies reliable.
    #[test]
    fn regression_inspection_fast_reply_close_does_not_fail_read_timeout() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let attempt = Attempt {
            id: "attempt-fast".into(),
            base: "task".into(),
            path: dir.path().join("mnt"),
            overlay_dir: dir.path().join("overlay"),
            status: "ready".into(),
        };
        let sock = socket_path(&attempt);
        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            // 20 fast single-chunk replies with immediate peer close.
            for _ in 0..20 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).unwrap();
                assert_eq!(&buf[..n], b"lower_layers\n");
                stream.write_all(b"[]\n").unwrap();
                drop(stream);
            }
            // 1 multi-chunk reply followed by immediate peer close.
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"lower_layers\n");
            stream.write_all(b"[").unwrap();
            thread::sleep(Duration::from_millis(5));
            stream.write_all(b"]\n").unwrap();
            drop(stream);
        });

        for _ in 0..21 {
            let layers = lower_layers(&attempt, Duration::from_secs(2)).unwrap();
            assert!(layers.is_empty());
        }
        server.join().unwrap();
    }
}
