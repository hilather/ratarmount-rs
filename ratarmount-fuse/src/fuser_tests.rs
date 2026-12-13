//! Regression coverage for the fuser 0.18 boundary, without a kernel mount.

use super::*;

/// Regression: mount_config preserves ACLs, RO defaults, and restricts Linux
/// multi-threaded dispatch to immutable, read-only, unjournaled mounts.
#[test]
fn fuser_mount_config_preserves_access_and_concurrency() {
    for (options, acl) in [
        ("", SessionACL::Owner),
        ("auto_unmount", SessionACL::Owner),
        ("allow_other", SessionACL::All),
        ("allow_root", SessionACL::RootAndOwner),
        ("allow_other,allow_root", SessionACL::RootAndOwner),
        ("allow_root,allow_other", SessionACL::RootAndOwner),
    ] {
        let config = mount_config(false, options, true);
        assert_eq!(config.acl, acl, "{options}");
        #[cfg(target_os = "linux")]
        {
            let threads = config.n_threads.expect("linux n_threads");
            assert!((2..=4).contains(&threads), "n_threads={threads}");
            assert!(config.clone_fd);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(config.n_threads, Some(1));
            assert!(!config.clone_fd);
        }
        assert!(config.mount_options.contains(&MountOption::RO));

        // Mutable or journaled RO mounts stay single-threaded with clone_fd = false.
        let serial = mount_config(false, options, false);
        assert_eq!(serial.acl, acl, "{options}");
        assert_eq!(serial.n_threads, Some(1));
        assert!(!serial.clone_fd);
    }
    let writable_cfg = mount_config(true, "", true);
    assert_eq!(writable_cfg.n_threads, Some(1));
    assert!(!writable_cfg.clone_fd);

    let config = mount_config(false, "auto_unmount", true);
    assert!(!config.mount_options.contains(&MountOption::AutoUnmount));
    for option in ["auto_unmount", "allow_other"] {
        assert!(config
            .mount_options
            .contains(&MountOption::CUSTOM(option.into())));
    }
    let config = mount_config(false, "auto_unmount,allow_root", true);
    assert_eq!(config.acl, SessionACL::RootAndOwner);
    assert!(config.mount_options.contains(&MountOption::AutoUnmount));
}

/// Regression: Session::new's new conflict check must not reject ordered libfuse flags.
#[test]
fn fuser_mount_config_preserves_option_precedence() {
    let config = mount_config(
        true,
        " ro,rw,dev,nodev,suid,nosuid,exec,noexec,atime,noatime,sync,async,fsname=custom,subtype=tar,max_read=65536, ",
        false,
    );
    assert_eq!(
        config.mount_options,
        vec![
            MountOption::RW,
            MountOption::NoDev,
            MountOption::NoSuid,
            MountOption::NoExec,
            MountOption::NoAtime,
            MountOption::Async,
            MountOption::FSName("custom".into()),
            MountOption::Subtype("tar".into()),
            MountOption::CUSTOM("max_read=65536".into()),
        ]
    );
    for (first, last) in [
        ("ro", "rw"),
        ("dev", "nodev"),
        ("suid", "nosuid"),
        ("exec", "noexec"),
        ("atime", "noatime"),
        ("sync", "async"),
    ] {
        for (first, last) in [(first, last), (last, first)] {
            let config = mount_config(true, &format!("{first},{last}"), false);
            assert!(!config.mount_options.contains(&mount_option_from_str(first)));
            assert!(config.mount_options.contains(&mount_option_from_str(last)));
        }
    }
    assert!(!mount_config(false, "rw", true)
        .mount_options
        .contains(&MountOption::RW));
    assert!(!mount_config(true, "", false)
        .mount_options
        .contains(&MountOption::RO));
}

// These packets use Linux's FUSE layout; macFUSE has additional attr fields.
#[cfg(target_os = "linux")]
mod protocol {
    use super::*;
    use fuser::{InitFlags, Session};
    use ratarmount_core::{ArchiveRead, ListResult, S_IFREG};
    use std::io::{self, Read, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;
    use std::thread::{self, JoinHandle};

    struct Source;

    impl MountSource for Source {
        fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
            (path == "/").then(|| {
                vec![CheapDirent {
                    name: "f".into(),
                    mode: S_IFREG | 0o644,
                    size: 7,
                }]
            })
        }

        fn list(&self, path: &str) -> Option<ListResult> {
            (path == "/")
                .then(|| ListResult::Infos([("f".into(), self.lookup("/f", 0).unwrap())].into()))
        }

        fn lookup(&self, path: &str, _version: i32) -> Option<FileInfo> {
            match path {
                "/" => Some(ratarmount_core::create_root_file_info()),
                "/f" => Some(FileInfo {
                    size: 7,
                    mtime: 123.0,
                    mode: S_IFREG | 0o644,
                    linkname: String::new(),
                    uid: 1000,
                    gid: 1000,
                    userdata: vec![],
                }),
                _ => None,
            }
        }

        fn open(&self, _info: &FileInfo, _buffering: i32) -> io::Result<Box<dyn ArchiveRead>> {
            Ok(Box::new(io::Cursor::new(b"payload")))
        }

        fn is_immutable(&self) -> bool {
            true
        }

        fn get_xattr(&self, _info: &FileInfo, name: &str) -> Option<Vec<u8>> {
            (name == "user.test").then(|| b"value".to_vec())
        }

        fn list_xattr(&self, _info: &FileInfo) -> Vec<String> {
            vec!["user.test".into()]
        }
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_ne_bytes()).collect()
    }

    fn request(opcode: u32, ino: u64, uid: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = words(&[(40 + body.len()) as u32, opcode]);
        bytes.extend(1u64.to_ne_bytes()); // unique
        bytes.extend(ino.to_ne_bytes());
        bytes.extend(words(&[uid, 0, 0, 0])); // uid, gid, pid, padding
        bytes.extend(body);
        bytes
    }

    fn receive(peer: &mut UnixStream) -> Vec<u8> {
        let mut bytes = vec![0; 8192];
        let n = peer.read(&mut bytes).unwrap();
        bytes.truncate(n);
        assert_eq!(u32_at(&bytes, 0) as usize, n);
        bytes
    }

    struct Harness {
        peer: UnixStream,
        worker: JoinHandle<io::Result<()>>,
        init: Vec<u8>,
        notifier: fuser::Notifier,
    }

    impl Harness {
        fn new(config: Config, readahead: u32) -> Self {
            let fs = RatarmountFs::with_readahead(Arc::new(Source), None, 1024).with_passthrough(
                PassthroughOptions {
                    mode: PassthroughMode::Off,
                    ..Default::default()
                },
            );
            Self::with_fs(config, readahead, fs)
        }

        fn with_fs(config: Config, readahead: u32, fs: RatarmountFs) -> Self {
            Self::with_capabilities(config, readahead, fs, InitFlags::all())
        }

        fn with_capabilities(
            mut config: Config,
            readahead: u32,
            fs: RatarmountFs,
            capabilities: InitFlags,
        ) -> Self {
            // Unix SOCK_SEQPACKET cannot accept FUSE_DEV_IOC_CLONE; drive
            // deterministic single-threaded wire tests on the socketpair.
            config.clone_fd = false;
            config.n_threads = Some(1);
            // SOCK_SEQPACKET preserves the one-request-per-read /dev/fuse contract.
            let mut fds = [-1; 2];
            assert_eq!(
                unsafe {
                    libc::socketpair(
                        libc::AF_UNIX,
                        libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                        0,
                        fds.as_mut_ptr(),
                    )
                },
                0
            );
            let fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let mut peer = unsafe { UnixStream::from_raw_fd(fds[1]) };
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let flags = capabilities.bits();
            let mut init = words(&[7, 40, readahead, flags as u32, (flags >> 32) as u32]);
            init.resize(64, 0);
            peer.write_all(&request(26, 0, unsafe { libc::geteuid() }, &init))
                .unwrap();
            let session = Session::from_fd(fs, fd, config.acl, config).unwrap();
            let notifier = session.notifier();
            let init = receive(&mut peer);
            assert_eq!(u32_at(&init, 4), 0);
            let worker = thread::spawn(move || fuse_session_result(session.run()));
            Self {
                peer,
                worker,
                init,
                notifier,
            }
        }

        fn call_as(&mut self, opcode: u32, ino: u64, uid: u32, body: &[u8]) -> Vec<u8> {
            self.peer
                .write_all(&request(opcode, ino, uid, body))
                .unwrap();
            receive(&mut self.peer)
        }

        fn call(&mut self, opcode: u32, ino: u64, body: &[u8]) -> Vec<u8> {
            let reply = self.call_as(opcode, ino, unsafe { libc::geteuid() }, body);
            assert_eq!(u32_at(&reply, 4), 0, "opcode {opcode}");
            reply[16..].to_vec()
        }

        fn finish(mut self) {
            assert!(self.call(38, 0, &[]).is_empty()); // DESTROY
            self.worker.join().unwrap().unwrap();
        }
    }

    /// Regression: every name-taking write callback rejects invalid UTF-8 before mutation.
    #[test]
    fn regression_non_utf8_name_write_callbacks_wire() {
        let dir = tempfile::tempdir().unwrap();
        let ov = Arc::new(crate::test_overlay::new_overlay(Arc::new(Source), dir.path()).unwrap());
        let fs = RatarmountFs::new(ov.clone(), Some(ov.clone()));
        let mut h = Harness::with_fs(mount_config(true, "", false), 1024, fs);
        let invalid = b"caf\xe9\0";
        let body = |mut prefix: Vec<u8>, suffix: &[u8]| {
            prefix.extend(suffix);
            prefix
        };
        // CREATE, MKNOD (regular and unsupported type), MKDIR, SYMLINK, LINK,
        // RENAME source/destination, and RENAME2 source/destination.
        let mut cases = vec![
            (35, body(words(&[0, S_IFREG | 0o644, 0, 0]), invalid)),
            (8, body(words(&[S_IFREG | 0o644, 0, 0, 0]), invalid)),
            (8, body(words(&[libc::S_IFIFO | 0o644, 0, 0, 0]), invalid)),
            (9, body(words(&[0o755, 0]), invalid)),
            (6, body(invalid.to_vec(), b"target\0")),
            (13, body(1u64.to_ne_bytes().to_vec(), invalid)),
        ];
        for opcode in [12, 45] {
            let mut prefix = 1u64.to_ne_bytes().to_vec();
            if opcode == 45 {
                prefix.extend(words(&[0, 0]));
            }
            cases.push((opcode, body(body(prefix.clone(), invalid), b"dest\0")));
            cases.push((opcode, body(body(prefix, b"f\0"), invalid)));
        }
        let uid = unsafe { libc::geteuid() };
        for (opcode, body) in cases {
            let reply = h.call_as(opcode, 1, uid, &body);
            assert_eq!(u32_at(&reply, 4) as i32, -libc::EILSEQ, "opcode {opcode}");
        }
        assert!(ov.lookup("/caf�", 0).is_none());
        assert!(ov.lookup("/dest", 0).is_none());
        assert!(ov.lookup("/f", 0).is_some());
        // Valid UTF-8 symlinks use the overlay; hard links remain unsupported.
        h.call(6, 1, "café\0target\0".as_bytes());
        assert_eq!(ov.lookup("/café", 0).unwrap().linkname, "target");
        let reply = h.call_as(
            13,
            1,
            uid,
            &body(1u64.to_ne_bytes().to_vec(), "café\0".as_bytes()),
        );
        assert_eq!(u32_at(&reply, 4) as i32, -libc::EPERM);
        // A legitimate replacement-character entry must remain unreachable by
        // invalid byte names, including lookup before a kernel getattr.
        ov.create_file("/caf�", 0o644)
            .map(|fd| ov.close_overlay_fd(fd))
            .unwrap();
        for opcode in [1, 10, 11] {
            let reply = h.call_as(opcode, 1, uid, invalid);
            assert_eq!(u32_at(&reply, 4) as i32, -libc::ENOENT, "opcode {opcode}");
        }
        assert!(ov.lookup("/caf�", 0).is_some());
        h.finish();
    }

    /// Regression: writable FUSE xattrs must preserve flags, probes, ERANGE, and removals.
    #[test]
    fn regression_provenance_fuser_xattr_wire() {
        let dir = tempfile::tempdir().unwrap();
        let ov = Arc::new(crate::test_overlay::new_overlay(Arc::new(Source), dir.path()).unwrap());
        let fs = RatarmountFs::new(ov.clone(), Some(ov));
        let mut h = Harness::with_capabilities(
            mount_config(true, "", false),
            1024,
            fs,
            InitFlags::all() & !InitFlags::FUSE_SETXATTR_EXT,
        );
        let lookup = h.call(1, 1, b"f\0");
        let ino = u64_at(&lookup, 0);
        let set = |name: &str, value: &[u8], flags| {
            let mut body = words(&[value.len() as u32, flags]);
            body.extend(name.as_bytes());
            body.push(0);
            body.extend(value);
            body
        };
        let get = |name: &str, size| {
            let mut body = words(&[size, 0]);
            body.extend(name.as_bytes());
            body.push(0);
            body
        };
        h.call(21, ino, &set("user.train_ok", b"false", 1));
        assert_eq!(u32_at(&h.call(22, ino, &get("user.train_ok", 0)), 0), 5);
        assert_eq!(h.call(22, ino, &get("user.train_ok", 5)), b"false");
        let uid = unsafe { libc::geteuid() };
        for (opcode, body, errno) in [
            (21, set("user.train_ok", b"x", 1), libc::EEXIST),
            (21, set("user.absent", b"x", 2), libc::ENODATA),
            (21, set("security.label", b"x", 0), libc::EPERM),
            (22, get("user.train_ok", 4), libc::ERANGE),
            (23, words(&[1, 0]), libc::ERANGE),
        ] {
            let reply = h.call_as(opcode, ino, uid, &body);
            assert_eq!(u32_at(&reply, 4) as i32, -errno);
        }
        let len = u32_at(&h.call(23, ino, &words(&[0, 0])), 0);
        let keys = h.call(23, ino, &words(&[len, 0]));
        assert_eq!(keys, b"user.test\0user.train_ok\0");
        h.call(24, ino, b"user.test\0");
        let reply = h.call_as(22, ino, uid, &get("user.test", 0));
        assert_eq!(u32_at(&reply, 4) as i32, -libc::ENODATA);
        h.finish();
    }

    /// Regression: actual FUSE packets reach the journal and root controls without /dev/fuse.
    #[test]
    fn regression_oplog_callbacks_record_pid_ranges_marks_and_root_status_wire() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace");
        let fs = RatarmountFs::new(Arc::new(Source), None)
            .with_activity(
                &dir.path().join("mnt"),
                oplog::MountActivity {
                    journal: Some(oplog::JournalOptions {
                        path: path.clone(),
                        exclude: vec![],
                        reads: oplog::Reads::All,
                        sync: true,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut h = Harness::with_capabilities(
            activity_mount_config(false, "", true, false),
            4096,
            fs,
            InitFlags::all() & !InitFlags::FUSE_SETXATTR_EXT,
        );
        let ino = u64_at(&h.call(1, 1, b"f\0"), 0);
        let mut packet = request(14, ino, unsafe { libc::geteuid() }, &words(&[0, 0]));
        packet[32..36].copy_from_slice(&4242u32.to_ne_bytes());
        h.peer.write_all(&packet).unwrap();
        let opened = receive(&mut h.peer);
        assert_eq!(u32_at(&opened, 4), 0);
        let fh = u64_at(&opened, 16);
        assert_eq!(h.call(15, ino, &read_args(fh, 0, 3)), b"pay");
        assert_eq!(h.call(15, ino, &read_args(fh, 3, 4)), b"load");
        let release = |fh: u64| [fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(18, ino, &release(fh));
        let mut mark = words(&[4, 0]);
        mark.extend(b"user.ratarmount.mark\0turn");
        h.call(21, 1, &mark);
        let denied = h.call_as(
            14,
            ino,
            unsafe { libc::geteuid() },
            &words(&[libc::O_WRONLY as u32, 0]),
        );
        assert_eq!(u32_at(&denied, 4) as i32, -libc::EROFS);
        let dir_fh = u64_at(&h.call(27, 1, &words(&[0, 0])), 0);
        h.call(28, 1, &read_args(dir_fh, 0, 4096));
        h.call(28, 1, &read_args(dir_fh, 0, 4096));
        h.call(29, 1, &release(dir_fh));
        let mut get = words(&[4096, 0]);
        get.extend(b"user.ratarmount.stats\0");
        let stats: serde_json::Value = serde_json::from_slice(&h.call(22, 1, &get)).unwrap();
        assert_eq!(stats["bytes_read"], 7);
        assert_eq!(stats["erofs_denied"], 1);
        assert_eq!(stats["ops"]["readdir"], 1);
        let keys = h.call(23, 1, &words(&[4096, 0]));
        assert!(keys
            .split(|b| *b == 0)
            .any(|key| key == b"user.ratarmount.stats"));
        h.finish();
        let records: Vec<serde_json::Value> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(
            records
                .iter()
                .skip(1)
                .map(|r| r["op"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["open", "read", "mark", "denied", "readdir", "end"]
        );
        // The session's DESTROY wrote `end` with the records after the header.
        assert_eq!(records[6]["records"], 5);
        assert_eq!(records[1]["pid"], 4242);
        assert_eq!(records[2]["pid"], 4242);
        assert_eq!(records[2]["ranges"], serde_json::json!([[0, 7]]));
        assert_eq!(records[2]["layer"], "base");
    }

    /// Regression: fuse_req LOOKUP/GETATTR/READDIRPLUS counters and lookup_enoent.
    #[test]
    fn regression_fuse_req_lookup_getattr_readdirplus_counters() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RatarmountFs::new(Arc::new(Source), None)
            .with_activity(
                &dir.path().join("mnt"),
                oplog::MountActivity {
                    journal: Some(oplog::JournalOptions {
                        path: dir.path().join("trace"),
                        exclude: vec![],
                        reads: oplog::Reads::All,
                        sync: true,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut h = Harness::with_capabilities(
            activity_mount_config(false, "", true, false),
            4096,
            fs,
            InitFlags::all() & !InitFlags::FUSE_SETXATTR_EXT,
        );
        let uid = unsafe { libc::geteuid() };
        let release = |fh: u64| [fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        // LOOKUP success
        let ino = u64_at(&h.call(1, 1, b"f\0"), 0);
        // LOOKUP miss returns a negative dentry (nodeid=0, positive entry_valid)
        // and still increments fuse_req.lookup_enoent.
        let miss = h.call_as(1, 1, uid, b"missing\0");
        assert_eq!(u32_at(&miss, 4) as i32, 0);
        let miss_body = &miss[16..];
        assert_eq!(u64_at(miss_body, 0), 0); // nodeid == 0 (negative dentry)
        assert_eq!(u64_at(miss_body, 16), 86_400); // IMMUTABLE_RO_TTL
        assert_eq!(u64_at(miss_body, 24), 0); // attr_valid == 0
                                              // GETATTR (getattr_in is 16 bytes)
        h.call(3, ino, &[0; 16]);
        // OPENDIR + READDIRPLUS once
        let dir_fh = u64_at(&h.call(27, 1, &words(&[0, 0])), 0);
        h.call(44, 1, &read_args(dir_fh, 0, 4096));
        h.call(29, 1, &release(dir_fh));
        let mut get = words(&[4096, 0]);
        get.extend(b"user.ratarmount.stats\0");
        let stats: serde_json::Value = serde_json::from_slice(&h.call(22, 1, &get)).unwrap();
        for key in [
            "bytes_read",
            "bytes_written",
            "files_touched",
            "overlay_bytes",
            "ops",
            "erofs_denied",
            "journal_error",
        ] {
            assert!(stats.get(key).is_some(), "missing legacy stats key {key}");
        }
        assert_eq!(stats["fuse_req"]["lookup"], 2);
        assert_eq!(stats["fuse_req"]["lookup_enoent"], 1);
        assert_eq!(stats["fuse_req"]["getattr"], 1);
        assert_eq!(stats["fuse_req"]["readdirplus"], 1);
        h.finish();
    }

    fn read_args(fh: u64, offset: u64, size: u32) -> Vec<u8> {
        let mut body = fh.to_ne_bytes().to_vec();
        body.extend(offset.to_ne_bytes());
        body.extend(words(&[size, 0, 0, 0, 0, 0]));
        body
    }

    /// Regression: forced passthrough on an unsupported kernel must fail INIT clearly.
    #[test]
    fn fuser_passthrough_on_unavailable_fails_mount() {
        let mut fds = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let mut peer = unsafe { UnixStream::from_raw_fd(fds[1]) };
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut init = words(&[7, 40, 4096, 0, 0]);
        init.resize(64, 0);
        peer.write_all(&request(26, 0, unsafe { libc::geteuid() }, &init))
            .unwrap();
        let fs = RatarmountFs::new(Arc::new(Source), None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::On,
            ..Default::default()
        });
        let config = mount_config(false, "", true);
        let error = Session::from_fd(fs, fd, config.acl, config)
            .err()
            .expect("INIT must fail");
        assert!(
            error.to_string().contains("--passthrough on requires"),
            "{error}"
        );
    }

    /// Regression: auto negotiates only offered passthrough; forced off never does.
    #[test]
    fn fuser_passthrough_negotiation_and_registration_failure_falls_back() {
        use ratarmount_compositing::FolderMountSource;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"payload").unwrap();
        for (mode, offered, privileged, eligible, expected) in [
            (PassthroughMode::Auto, true, true, true, true),
            (PassthroughMode::Auto, true, false, true, false),
            (PassthroughMode::Auto, true, true, false, false),
            (PassthroughMode::Auto, false, true, true, false),
            (PassthroughMode::Off, true, true, true, false),
            (PassthroughMode::On, true, false, true, true),
        ] {
            let source = Arc::new(FolderMountSource::new(dir.path()).unwrap());
            let mut fs = RatarmountFs::new(source, None).with_passthrough(PassthroughOptions {
                mode,
                ..Default::default()
            });
            fs.passthrough_auto_privilege = Some(privileged);
            fs.passthrough_readonly_mount = eligible;
            let caps = if offered {
                InitFlags::all()
            } else {
                InitFlags::all() & !InitFlags::FUSE_PASSTHROUGH
            };
            let mut harness =
                Harness::with_capabilities(mount_config(false, "", true), 4096, fs, caps);
            let init = &harness.init[16..];
            let flags = u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32);
            assert_eq!(
                InitFlags::from_bits_retain(flags).contains(InitFlags::FUSE_PASSTHROUGH),
                expected
            );
            assert_eq!(u32_at(init, 36), u32::from(expected));
            let lookup = harness.call(1, 1, b"file\0");
            let ino = u64_at(&lookup, 0);
            // A socket cannot register a backing fd (ENOTTY). The real open
            // handler must preserve KEEP_CACHE | NOFLUSH and serve identical daemon bytes.
            let opened = harness.call(14, ino, &words(&[0, 0]));
            let fh = u64_at(&opened, 0);
            assert_eq!(
                u32_at(&opened, 8),
                (FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_NOFLUSH).bits()
            );
            assert_eq!(harness.call(15, ino, &read_args(fh, 0, 7)), b"payload");
            let mut release = fh.to_ne_bytes().to_vec();
            release.extend(words(&[0, 0, 0, 0]));
            harness.call(18, ino, &release);
            harness.finish();
        }
    }

    /// Regression: a privileged compressed/virtual-only mount must not consume stacking depth.
    #[test]
    fn fuser_passthrough_auto_without_backing_sources_keeps_stack_depth_zero() {
        let mut fs = RatarmountFs::new(Arc::new(Source), None);
        fs.passthrough_auto_privilege = Some(true);
        let harness = Harness::with_fs(mount_config(false, "", true), 4096, fs);
        let init = &harness.init[16..];
        let flags = u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32);
        assert!(!InitFlags::from_bits_retain(flags).contains(InitFlags::FUSE_PASSTHROUGH));
        assert_eq!(u32_at(init, 36), 0);
        harness.finish();
    }

    /// Regression: large sequential I/O requires MAX_PAGES; old kernels keep
    /// 32 pages, and neither path changes passthrough or background queues.
    #[test]
    fn fuser_init_preserves_io_limits_without_passthrough() {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u32 };
        for supported in [false, true] {
            let pages = if supported { 256 } else { 32 };
            let max_io = page_size * pages;
            for readahead in [0, 4096, max_io, max_io * 2] {
                let caps = if supported {
                    InitFlags::all()
                } else {
                    InitFlags::all() & !InitFlags::FUSE_MAX_PAGES
                };
                let harness = Harness::with_capabilities(
                    mount_config(false, "", true),
                    readahead,
                    RatarmountFs::new(Arc::new(Source), None),
                    caps,
                );
                let init = &harness.init[16..];
                assert_eq!(u32_at(init, 0), 7);
                assert!(u32_at(init, 4) >= 40);
                assert_eq!(u32_at(init, 8), readahead.min(max_io));
                let flags = u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32);
                let mut expected = InitFlags::FUSE_ASYNC_READ
                    | InitFlags::FUSE_BIG_WRITES
                    | InitFlags::FUSE_INIT_EXT
                    | InitFlags::FUSE_PARALLEL_DIROPS
                    | InitFlags::FUSE_CACHE_SYMLINKS
                    | InitFlags::FUSE_ATOMIC_O_TRUNC
                    | InitFlags::FUSE_HANDLE_KILLPRIV_V2
                    | InitFlags::FUSE_EXPLICIT_INVAL_DATA
                    | InitFlags::FUSE_NO_OPEN_SUPPORT
                    | InitFlags::FUSE_NO_OPENDIR_SUPPORT;
                if supported {
                    expected |= InitFlags::FUSE_MAX_PAGES;
                }
                assert_eq!(InitFlags::from_bits_retain(flags), expected);
                assert_eq!(u32_at(init, 16), 64 | (48 << 16));
                assert_eq!(u32_at(init, 20), max_io);
                assert_eq!(u32_at(init, 28) & 0xffff, pages);
                assert_eq!(u32_at(init, 36), 0); // max_stack_depth
                harness.finish();
            }
        }
    }

    /// Regression: auto_unmount's kernel allow_other must not grant other UIDs userspace access.
    #[test]
    fn fuser_auto_unmount_keeps_owner_acl_on_requests() {
        let owner = unsafe { libc::geteuid() };
        let stranger = owner.wrapping_add(1).max(1);
        for (options, denied) in [
            ("auto_unmount", true),
            ("allow_root", true),
            ("allow_other", false),
        ] {
            let mut harness = Harness::new(mount_config(false, options, true), 4096);
            let reply = harness.call_as(1, 1, stranger, b"f\0");
            assert_eq!(u32_at(&reply, 4) as i32, if denied { -EACCES } else { 0 });
            assert!(!harness.call(1, 1, b"f\0").is_empty());
            harness.finish();
        }
    }

    /// Regression: typed inode/handle/offset/errno replies must retain bytes, KEEP_CACHE, and xattrs.
    #[test]
    fn fuser_read_and_xattr_replies_keep_bytes_and_errno() {
        let fs = RatarmountFs::with_readahead(Arc::new(Source), None, 1024).with_passthrough(
            PassthroughOptions {
                mode: PassthroughMode::Off,
                ..Default::default()
            },
        );
        // Simulate a kernel without FUSE_NO_OPEN_SUPPORT so the stateful OPEN/READ/RELEASE path runs.
        let mut harness = Harness::with_capabilities(
            mount_config(false, "", true),
            4096,
            fs,
            InitFlags::all() & !InitFlags::FUSE_NO_OPEN_SUPPORT,
        );
        let entry = harness.call(1, 1, b"f\0");
        let ino = u64_at(&entry, 0);
        assert!(ino > 1);
        assert_eq!(u64_at(&entry, 16), 86_400); // entry_valid (IMMUTABLE_RO_TTL)
        assert_eq!(u64_at(&entry, 48), 7); // attr.size
        let open = harness.call(14, ino, &words(&[0, 0]));
        let fh = u64_at(&open, 0);
        assert_ne!(fh, 0);
        assert_eq!(
            u32_at(&open, 8),
            (FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_NOFLUSH).bits()
        );
        assert_eq!(harness.call(15, ino, &read_args(fh, 2, 3)), b"ylo");
        assert_eq!(harness.call(15, ino, &read_args(fh, 5, 8)), b"ad");
        let xattr = |size, name: &[u8]| [words(&[size, 0]), name.to_vec()].concat();
        assert_eq!(
            u32_at(&harness.call(22, ino, &xattr(0, b"user.test\0")), 0),
            5
        );
        assert_eq!(harness.call(22, ino, &xattr(5, b"user.test\0")), b"value");
        assert_eq!(harness.call(23, ino, &words(&[10, 0])), b"user.test\0");
        for (size, name, errno) in [
            (1, b"user.test\0".as_slice(), libc::ERANGE),
            (5, b"missing\0", libc::ENODATA),
        ] {
            let reply = harness.call_as(22, ino, unsafe { libc::geteuid() }, &xattr(size, name));
            assert_eq!(u32_at(&reply, 4) as i32, -errno);
        }
        let mut release = fh.to_ne_bytes().to_vec();
        release.extend(words(&[0, 0, 0, 0]));
        assert!(harness.call(18, ino, &release).is_empty());
        harness.finish();
    }

    /// Regression: readdirplus resumes at its unsigned cookie with accurate sizes,
    /// never caching fabricated parent metadata (TTL 0 until real FileInfo is cached).
    #[test]
    fn fuser_readdirplus_preserves_cookies_and_attrs() {
        let mut harness = Harness::new(mount_config(false, "", true), 4096);
        let dir = harness.call(44, 1, &read_args(0, 2, 4096));
        let ino = u64_at(&dir, 0);
        assert!(ino > 1);
        assert_eq!(u64_at(&dir, 16), 0); // uncached child: never cache fabricated parent mtime/uid/gid
        assert_eq!(u64_at(&dir, 48), 7);
        assert_eq!(u64_at(&dir, 128), ino); // dirent.ino
        assert_eq!(u64_at(&dir, 136), 3); // dirent.off
        assert_eq!(dir[152], b'f');
        assert!(harness.call(44, 1, &read_args(0, 3, 4096)).is_empty());
        // Once LOOKUP caches the real child FileInfo, readdirplus serves real metadata with IMMUTABLE_RO_TTL.
        assert_eq!(u64_at(&harness.call(1, 1, b"f\0"), 0), ino);
        let dir_cached = harness.call(44, 1, &read_args(0, 2, 4096));
        assert_eq!(u64_at(&dir_cached, 0), ino);
        assert_eq!(u64_at(&dir_cached, 16), 86_400);
        assert_eq!(u64_at(&dir_cached, 48), 7);
        let dir = harness.call(28, 1, &read_args(0, 2, 4096));
        assert_eq!(u64_at(&dir, 0), ino);
        assert_eq!(u64_at(&dir, 8), 3);
        assert_eq!(dir[24], b'f');
        harness.finish();
    }

    /// Regression: typed notifier inode numbers must still invalidate the whole inode and name.
    #[test]
    fn fuser_notifier_preserves_invalidation_packets() {
        let mut harness = Harness::new(mount_config(false, "", true), 4096);
        InvalSink::inval_inode(&harness.notifier, 123).unwrap();
        let packet = receive(&mut harness.peer);
        assert_eq!(u32_at(&packet, 4), 2); // FUSE_NOTIFY_INVAL_INODE
        assert_eq!(u64_at(&packet, 16), 123);
        assert_eq!(u64_at(&packet, 24), 0);
        assert_eq!(u64_at(&packet, 32) as i64, -1);
        InvalSink::inval_entry(&harness.notifier, 456, OsStr::new("child")).unwrap();
        let packet = receive(&mut harness.peer);
        assert_eq!(u32_at(&packet, 4), 3); // FUSE_NOTIFY_INVAL_ENTRY
        assert_eq!(u64_at(&packet, 16), 456);
        assert_eq!(u32_at(&packet, 24), 5);
        assert_eq!(&packet[32..], b"child\0");
        harness.finish();
    }

    /// Regression: malformed protocol input must not be mistaken for a clean unmount.
    #[test]
    fn fuser_malformed_request_is_not_clean_unmount() {
        let mut harness = Harness::new(mount_config(false, "", true), 4096);
        harness.peer.write_all(&[0]).unwrap();
        let error = harness.worker.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    /// Regression: typed create/write/rename/unlink/FORGET must retain detached bytes and lifetimes.
    #[test]
    fn fuser_detached_inode_survives_until_final_forget() {
        let dir = tempfile::tempdir().unwrap();
        let ov = Arc::new(crate::test_overlay::new_overlay(Arc::new(Source), dir.path()).unwrap());
        let fs = RatarmountFs::new(ov.clone(), Some(ov));
        let mut harness = Harness::with_fs(mount_config(true, "", false), 4096, fs);
        let create = [
            words(&[libc::O_RDWR as u32, 0o644, 0, 0]),
            b"new\0".to_vec(),
        ]
        .concat();
        let entry = harness.call(35, 1, &create);
        let ino = u64_at(&entry, 0);
        let fh = u64_at(&entry, 128);
        assert_eq!(u64_at(&entry, 16), 0); // zero entry TTL on create (ReplyCreate carries one TTL)
        assert_eq!(u32_at(&entry, 136), FopenFlags::FOPEN_NOFLUSH.bits());
        assert_eq!(u64_at(&harness.call(1, 1, b"new\0"), 0), ino);
        let write = [read_args(fh, 0, 4), b"body".to_vec()].concat();
        assert_eq!(u32_at(&harness.call(16, ino, &write), 0), 4);
        let rename = [
            1u64.to_ne_bytes().to_vec(),
            words(&[0, 0]),
            b"new\0renamed\0".to_vec(),
        ]
        .concat();
        assert!(harness.call(45, 1, &rename).is_empty());
        assert!(harness.call(10, 1, b"renamed\0").is_empty());
        assert_eq!(harness.call(15, ino, &read_args(fh, 0, 4)), b"body");
        let attr = harness.call(3, ino, &[0; 16]);
        assert_eq!(u64_at(&attr, 0), 0); // zero attr TTL
        assert_eq!(u32_at(&attr, 80), 0); // nlink
                                          // One ordinary FORGET leaves the second reference from lookup alive.
        harness
            .peer
            .write_all(&request(2, ino, 0, &1u64.to_ne_bytes()))
            .unwrap();
        assert!(!harness.call(3, ino, &[0; 16]).is_empty());
        // BATCH_FORGET was unavailable with abi-7-12; its default dispatch
        // must reach the same forget helper, including for kernel UID 0.
        let batch = [
            words(&[1, 0]),
            ino.to_ne_bytes().to_vec(),
            1u64.to_ne_bytes().to_vec(),
        ]
        .concat();
        harness.peer.write_all(&request(42, 0, 0, &batch)).unwrap();
        let reply = harness.call_as(3, ino, unsafe { libc::geteuid() }, &[0; 16]);
        assert_eq!(u32_at(&reply, 4) as i32, -ENOENT);
        assert_eq!(harness.call(15, ino, &read_args(fh, 0, 4)), b"body");
        let release = [fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        assert!(harness.call(18, ino, &release).is_empty());
        harness.finish();
    }

    /// Regression: INIT capability negotiation must tolerate older kernels without
    /// modern flags and fall back from FUSE_HANDLE_KILLPRIV_V2 to FUSE_HANDLE_KILLPRIV.
    #[test]
    fn regression_init_capabilities_fallback_and_killpriv_v1() {
        // Older kernel offering only baseline flags must still mount cleanly.
        let legacy = InitFlags::FUSE_ASYNC_READ | InitFlags::FUSE_BIG_WRITES;
        let harness = Harness::with_capabilities(
            mount_config(false, "", true),
            4096,
            RatarmountFs::new(Arc::new(Source), None),
            legacy,
        );
        let init = &harness.init[16..];
        let flags = u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32);
        let negotiated = InitFlags::from_bits_retain(flags);
        assert!(negotiated.contains(InitFlags::FUSE_ASYNC_READ));
        assert!(!negotiated.contains(InitFlags::FUSE_PARALLEL_DIROPS));
        assert!(!negotiated.contains(InitFlags::FUSE_HANDLE_KILLPRIV_V2));
        assert!(!negotiated.contains(InitFlags::FUSE_HANDLE_KILLPRIV));
        assert_eq!(u32_at(init, 16), 64 | (48 << 16));
        harness.finish();

        // Kernel offering KILLPRIV v1 but not v2 negotiates v1 fallback.
        let v1_caps = InitFlags::all() & !InitFlags::FUSE_HANDLE_KILLPRIV_V2;
        let harness = Harness::with_capabilities(
            mount_config(false, "", true),
            4096,
            RatarmountFs::new(Arc::new(Source), None),
            v1_caps,
        );
        let init = &harness.init[16..];
        let flags = u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32);
        let negotiated = InitFlags::from_bits_retain(flags);
        assert!(!negotiated.contains(InitFlags::FUSE_HANDLE_KILLPRIV_V2));
        assert!(negotiated.contains(InitFlags::FUSE_HANDLE_KILLPRIV));
        harness.finish();
    }

    /// Regression: negative dentry caching, decoupled overlay entry/attr TTLs,
    /// FOPEN_CACHE_DIR on opendir, and FOPEN_KEEP_CACHE vs O_TRUNC on overlay opens.
    #[test]
    fn regression_negative_dentry_and_decoupled_overlay_entry_ttl_wire() {
        let dir = tempfile::tempdir().unwrap();
        let ov = Arc::new(crate::test_overlay::new_overlay(Arc::new(Source), dir.path()).unwrap());
        let fs = RatarmountFs::new(ov.clone(), Some(ov));
        let mut h = Harness::with_fs(mount_config(true, "", false), 4096, fs);
        let uid = unsafe { libc::geteuid() };

        // Overlay miss returns a negative dentry (nodeid=0, entry_valid=5s, attr_valid=0).
        let miss = h.call_as(1, 1, uid, b"absent\0");
        assert_eq!(u32_at(&miss, 4) as i32, 0);
        let miss_body = &miss[16..];
        assert_eq!(u64_at(miss_body, 0), 0);
        assert_eq!(u64_at(miss_body, 16), 5); // OVERLAY_ENTRY_TTL
        assert_eq!(u64_at(miss_body, 24), 0); // attr_valid

        // Invalid UTF-8 still returns plain ENOENT (never cached as negative dentry).
        let invalid = h.call_as(1, 1, uid, b"bad\xff\0");
        assert_eq!(u32_at(&invalid, 4) as i32, -libc::ENOENT);

        // Overlay mkdir and symlink reply with decoupled entry_valid=5s, attr_valid=0.
        let mk = h.call(9, 1, &[words(&[0o755, 0]), b"sub\0".to_vec()].concat());
        let sub_ino = u64_at(&mk, 0);
        assert!(sub_ino > 1);
        assert_eq!(u64_at(&mk, 16), 5); // entry_valid
        assert_eq!(u64_at(&mk, 24), 0); // attr_valid

        let sym = h.call(6, 1, b"lnk\0target\0");
        assert_eq!(u64_at(&sym, 16), 5); // entry_valid
        assert_eq!(u64_at(&sym, 24), 0); // attr_valid

        // Lookup of overlay directory also carries decoupled entry_valid=5s, attr_valid=0.
        let looked = h.call(1, 1, b"sub\0");
        assert_eq!(u64_at(&looked, 0), sub_ino);
        assert_eq!(u64_at(&looked, 16), 5);
        assert_eq!(u64_at(&looked, 24), 0);

        // OPENDIR returns FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE.
        let opened_dir = h.call(27, sub_ino, &words(&[0, 0]));
        let dir_fh = u64_at(&opened_dir, 0);
        assert_eq!(
            u32_at(&opened_dir, 8),
            (FopenFlags::FOPEN_CACHE_DIR | FopenFlags::FOPEN_KEEP_CACHE).bits()
        );
        let release = |fh: u64| [fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(29, sub_ino, &release(dir_fh));

        // Overlay open without O_TRUNC sets KEEP_CACHE | NOFLUSH; O_TRUNC omits KEEP_CACHE.
        let created = h.call(
            35,
            1,
            &[words(&[libc::O_RDWR as u32, 0o644, 0, 0]), b"ov\0".to_vec()].concat(),
        );
        let ov_ino = u64_at(&created, 0);
        let create_fh = u64_at(&created, 128);
        h.call(18, ov_ino, &release(create_fh));

        let ro_open = h.call(14, ov_ino, &words(&[libc::O_RDONLY as u32, 0]));
        assert_eq!(
            u32_at(&ro_open, 8),
            (FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_NOFLUSH).bits()
        );
        h.call(18, ov_ino, &release(u64_at(&ro_open, 0)));

        let trunc_open = h.call(
            14,
            ov_ino,
            &words(&[(libc::O_WRONLY | libc::O_TRUNC) as u32, 0]),
        );
        assert_eq!(u32_at(&trunc_open, 8), FopenFlags::FOPEN_NOFLUSH.bits());
        h.call(18, ov_ino, &release(u64_at(&trunc_open, 0)));

        h.finish();
    }

    /// Regression: immutable unjournaled RO mounts negotiate `FUSE_NO_OPEN_SUPPORT`
    /// and `FUSE_NO_OPENDIR_SUPPORT`, serve stateless `FUSE_READ(fh=0)`, and reply
    /// `-ENOTTY` to `FUSE_IOCTL` (e.g. `TCGETS`) without `warn!` overhead.
    /// Journaled, overlay, and `direct_io` mounts opt out where required.
    #[test]
    fn regression_no_open_support_and_ioctl_enotty_wire() {
        let uid = unsafe { libc::geteuid() };
        let init_flags = |h: &Harness| {
            let init = &h.init[16..];
            let bits = u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32);
            InitFlags::from_bits_retain(bits)
        };

        // 1. Immutable unjournaled RO mount: negotiates NO_OPEN + NO_OPENDIR,
        //    replies -ENOSYS to OPEN and OPENDIR (so Linux latches fc->no_open /
        //    fc->no_opendir), serves stateless read/readdir with fh == 0, and
        //    returns -ENOTTY on ioctl.
        let mut h = Harness::new(mount_config(false, "", true), 4096);
        let flags = init_flags(&h);
        assert!(flags.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(flags.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        let ino = u64_at(&h.call(1, 1, b"f\0"), 0);
        let open_reply = h.call_as(14, ino, uid, &words(&[0, 0]));
        assert_eq!(u32_at(&open_reply, 4) as i32, -libc::ENOSYS);
        let opendir_reply = h.call_as(27, 1, uid, &words(&[0, 0]));
        assert_eq!(u32_at(&opendir_reply, 4) as i32, -libc::ENOSYS);
        assert_eq!(h.call(15, ino, &read_args(0, 0, 4)), b"payl");
        assert_eq!(h.call(15, ino, &read_args(0, 4, 4)), b"oad");
        let dir = h.call(28, 1, &read_args(0, 2, 4096));
        assert_eq!(dir[24], b'f');
        // FUSE_IOCTL (opcode 39): fuse_ioctl_in is 32 bytes (fh, flags, cmd, arg, in_size, out_size)
        let mut ioctl_in = 0u64.to_ne_bytes().to_vec(); // fh = 0
        ioctl_in.extend(words(&[0, 0x5401])); // flags = 0, cmd = TCGETS
        ioctl_in.extend(0u64.to_ne_bytes()); // arg = 0
        ioctl_in.extend(words(&[0, 36])); // in_size = 0, out_size = 36
        let ioctl_reply = h.call_as(39, ino, uid, &ioctl_in);
        assert_eq!(u32_at(&ioctl_reply, 4) as i32, -libc::ENOTTY);
        h.finish();

        // 2. Direct-IO RO mount: omits FUSE_NO_OPEN_SUPPORT (needs FOPEN_DIRECT_IO),
        //    keeps FUSE_NO_OPENDIR_SUPPORT.
        let fs_dio = RatarmountFs::new(Arc::new(Source), None).with_direct_io(true);
        let h_dio = Harness::with_fs(mount_config(false, "", true), 4096, fs_dio);
        let flags_dio = init_flags(&h_dio);
        assert!(!flags_dio.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(flags_dio.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        h_dio.finish();

        // 3. Journaled RO mount: omits both NO_OPEN and NO_OPENDIR so every open/dir is logged.
        let dir = tempfile::tempdir().unwrap();
        let fs_j = RatarmountFs::new(Arc::new(Source), None)
            .with_activity(
                &dir.path().join("mnt"),
                oplog::MountActivity {
                    journal: Some(oplog::JournalOptions {
                        path: dir.path().join("trace"),
                        exclude: vec![],
                        reads: oplog::Reads::All,
                        sync: false,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let h_j = Harness::with_fs(activity_mount_config(false, "", true, false), 4096, fs_j);
        let flags_j = init_flags(&h_j);
        assert!(!flags_j.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags_j.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        h_j.finish();

        // 4. Write-overlay mount: omits NO_OPEN, NO_OPENDIR, and KILLPRIV.
        let ov_dir = tempfile::tempdir().unwrap();
        let ov =
            Arc::new(crate::test_overlay::new_overlay(Arc::new(Source), ov_dir.path()).unwrap());
        let fs_ov = RatarmountFs::new(ov.clone(), Some(ov));
        let mut h_ov = Harness::with_fs(mount_config(true, "", false), 4096, fs_ov);
        let flags_ov = init_flags(&h_ov);
        assert!(!flags_ov.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags_ov.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(!flags_ov.contains(InitFlags::FUSE_HANDLE_KILLPRIV_V2));
        assert!(!flags_ov.contains(InitFlags::FUSE_HANDLE_KILLPRIV));
        // When NO_OPEN is disabled, FUSE_READ with fh == 0 returns -ENOENT.
        let ov_ino = u64_at(&h_ov.call(1, 1, b"f\0"), 0);
        let bad_read = h_ov.call_as(15, ov_ino, uid, &read_args(0, 0, 4));
        assert_eq!(u32_at(&bad_read, 4) as i32, -libc::ENOENT);
        h_ov.finish();

        // 5. Immutable RO mount with passthrough negotiated: omits FUSE_NO_OPEN_SUPPORT
        //    so `open()` still registers backing fds.
        struct BackingImmutableSource;
        impl MountSource for BackingImmutableSource {
            fn list(&self, path: &str) -> Option<ListResult> {
                Source.list(path)
            }
            fn lookup(&self, path: &str, v: i32) -> Option<FileInfo> {
                Source.lookup(path, v)
            }
            fn open(&self, fi: &FileInfo, b: i32) -> io::Result<Box<dyn ArchiveRead>> {
                Source.open(fi, b)
            }
            fn is_immutable(&self) -> bool {
                true
            }
            fn supports_backing_extents(&self) -> bool {
                true
            }
        }
        let mut fs_pt = RatarmountFs::new(Arc::new(BackingImmutableSource), None).with_passthrough(
            PassthroughOptions {
                mode: PassthroughMode::On,
                ..Default::default()
            },
        );
        fs_pt.passthrough_readonly_mount = true;
        let h_pt = Harness::with_fs(mount_config(false, "", true), 4096, fs_pt);
        let flags_pt = init_flags(&h_pt);
        assert!(flags_pt.contains(InitFlags::FUSE_PASSTHROUGH));
        assert!(!flags_pt.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(flags_pt.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        h_pt.finish();
    }

    /// Regression (B4): mutable RO `FolderMountSource` must NOT negotiate
    /// `FUSE_EXPLICIT_INVAL_DATA`, `FUSE_NO_OPEN_SUPPORT`, or `FUSE_NO_OPENDIR_SUPPORT`,
    /// and `OPENDIR` must NOT return `FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE`.
    #[test]
    fn regression_mutable_ro_folder_skips_explicit_inval_and_cache_dir() {
        use ratarmount_compositing::FolderMountSource;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"v1").unwrap();
        let source = Arc::new(FolderMountSource::new(dir.path()).unwrap());
        assert!(!source.is_immutable());
        let fs = RatarmountFs::new(source, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h = Harness::with_fs(mount_config(false, "", false), 4096, fs);
        let init = &h.init[16..];
        let flags = InitFlags::from_bits_retain(
            u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32),
        );
        assert!(!flags.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));
        assert!(!flags.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(!flags.contains(InitFlags::FUSE_DO_READDIRPLUS));
        let opened_dir = h.call(27, 1, &words(&[0, 0]));
        assert_eq!(u32_at(&opened_dir, 8), 0); // no FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE
        let dir_fh = u64_at(&opened_dir, 0);
        let release = [dir_fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(29, 1, &release);
        h.finish();
    }

    /// Regression (Keystone #4): mutable RO sources (`is_immutable() == false`, e.g.
    /// `FolderMountSource`) must use the short `TTL` (60s, never 24h `IMMUTABLE_RO_TTL`),
    /// must NOT negotiate `FUSE_NO_OPEN_SUPPORT`, `FUSE_NO_OPENDIR_SUPPORT`, or
    /// `FUSE_EXPLICIT_INVAL_DATA`, and must keep stateful `OPEN`/`OPENDIR` working.
    #[test]
    fn regression_fuse_mutable_source_uses_short_ttl_and_no_no_open() {
        use ratarmount_compositing::FolderMountSource;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"hello").unwrap();
        let source = Arc::new(FolderMountSource::new(dir.path()).unwrap());
        assert!(!source.is_immutable());
        let fs = RatarmountFs::new(source, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h = Harness::with_fs(mount_config(false, "", false), 4096, fs);
        let init = &h.init[16..];
        let flags = InitFlags::from_bits_retain(
            u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32),
        );
        assert!(!flags.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(!flags.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));

        // Positive LOOKUP gets short TTL (60s), NOT IMMUTABLE_RO_TTL (86400s).
        let pos = h.call(1, 1, b"file\0");
        let ino = u64_at(&pos, 0);
        assert!(ino > 1);
        assert_eq!(u64_at(&pos, 16), TTL.as_secs());
        assert_eq!(u64_at(&pos, 24), TTL.as_secs());
        assert!(u64_at(&pos, 16) < IMMUTABLE_RO_TTL.as_secs());

        // Negative LOOKUP gets short negative entry TTL (60s), attr_valid == 0.
        let neg = h.call(1, 1, b"missing\0");
        assert_eq!(u64_at(&neg, 0), 0);
        assert_eq!(u64_at(&neg, 16), TTL.as_secs());
        assert_eq!(u64_at(&neg, 24), 0);

        // Stateful OPEN returns a non-zero handle (not -ENOSYS) and serves data.
        let opened = h.call(14, ino, &words(&[0, 0]));
        let fh = u64_at(&opened, 0);
        assert!(fh > 0);
        assert_eq!(h.call(15, ino, &read_args(fh, 0, 16)), b"hello");
        let rel = [fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(18, ino, &rel);

        // Stateful OPENDIR succeeds (not -ENOSYS) with no FOPEN_CACHE_DIR.
        let opened_dir = h.call(27, 1, &words(&[0, 0]));
        let dir_fh = u64_at(&opened_dir, 0);
        assert!(dir_fh > 0);
        assert_eq!(u32_at(&opened_dir, 8), 0);
        let rel_dir = [dir_fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(29, 1, &rel_dir);
        h.finish();
    }

    /// Regression (B5): `MKNOD` on an overlay returns decoupled `entry_valid=5s,
    /// attr_valid=0` and must NOT record the overlay entry in `entry_advertised`
    /// (preventing async `FUSE_NOTIFY_INVAL_ENTRY` AB-BA deadlocks on unlink/SIGKILL).
    #[test]
    fn regression_overlay_mknod_does_not_advertise_overlay_entry() {
        let dir = tempfile::tempdir().unwrap();
        let ov = Arc::new(crate::test_overlay::new_overlay(Arc::new(Source), dir.path()).unwrap());
        let fs = RatarmountFs::new(ov.clone(), Some(ov));
        let mut h = Harness::with_fs(mount_config(true, "", false), 4096, fs);
        let mknod_body = [words(&[S_IFREG | 0o644, 0, 0, 0]), b"nod\0".to_vec()].concat();
        let entry = h.call(8, 1, &mknod_body);
        assert!(u64_at(&entry, 0) > 1);
        assert_eq!(u64_at(&entry, 16), 5); // OVERLAY_ENTRY_TTL
        assert_eq!(u64_at(&entry, 24), 0); // OVERLAY_ATTR_TTL
                                           // Subsequent unlink must succeed cleanly without emitting INVAL_ENTRY.
        assert!(h.call(10, 1, b"nod\0").is_empty());
        h.finish();
    }

    /// Regression (Keystone follow-up): a `SqliteIndexedTar::open_from_reader`
    /// (remote/streaming `ContentBackend::Shared`) mounted in FUSE must receive
    /// the short 60s `TTL` (never 24h `IMMUTABLE_RO_TTL`) and must NOT negotiate
    /// `FUSE_NO_OPEN_SUPPORT`, `FUSE_NO_OPENDIR_SUPPORT`, or `FUSE_EXPLICIT_INVAL_DATA`;
    /// a local file-backed `SqliteIndexedTar` keeps the full immutable fast path.
    #[test]
    fn regression_fuse_tar_shared_reader_uses_short_ttl_and_no_no_open() {
        use ratarmount_core::OpenOptions;
        use ratarmount_formats_tar::SqliteIndexedTar;

        // Build a minimal valid ustar TAR containing `hello.txt` -> `b"remote-tar\n"`.
        let payload = b"remote-tar\n";
        let mut hdr = [0u8; 512];
        hdr[..9].copy_from_slice(b"hello.txt");
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000001\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
        hdr[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        let mut tar_bytes = Vec::with_capacity(2048);
        tar_bytes.extend_from_slice(&hdr);
        tar_bytes.extend_from_slice(payload);
        tar_bytes.resize(1024, 0);
        tar_bytes.extend_from_slice(&[0u8; 1024]);

        let opts = OpenOptions {
            index_in_memory: true,
            ..OpenOptions::default()
        };
        let shared_tar = Arc::new(
            SqliteIndexedTar::open_from_reader(
                std::io::Cursor::new(tar_bytes.clone()),
                std::path::Path::new("https://example.invalid/remote.tar"),
                None,
                &opts,
                "test",
            )
            .expect("open_from_reader"),
        );
        assert!(!shared_tar.is_immutable());

        let fs = RatarmountFs::new(shared_tar, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h = Harness::with_fs(mount_config(false, "", false), 4096, fs);
        let init = &h.init[16..];
        let flags = InitFlags::from_bits_retain(
            u32_at(init, 12) as u64 | ((u32_at(init, 32) as u64) << 32),
        );
        assert!(!flags.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(!flags.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));

        let pos = h.call(1, 1, b"hello.txt\0");
        let ino = u64_at(&pos, 0);
        assert!(ino > 1);
        assert_eq!(u64_at(&pos, 16), TTL.as_secs());
        assert_eq!(u64_at(&pos, 24), TTL.as_secs());
        assert!(u64_at(&pos, 16) < IMMUTABLE_RO_TTL.as_secs());

        let neg = h.call(1, 1, b"absent.txt\0");
        assert_eq!(u64_at(&neg, 0), 0);
        assert_eq!(u64_at(&neg, 16), TTL.as_secs());
        assert_eq!(u64_at(&neg, 24), 0);

        let opened = h.call(14, ino, &words(&[0, 0]));
        let fh = u64_at(&opened, 0);
        assert!(fh > 0);
        assert_eq!(h.call(15, ino, &read_args(fh, 0, 32)), payload);
        let rel = [fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(18, ino, &rel);

        let opened_dir = h.call(27, 1, &words(&[0, 0]));
        let dir_fh = u64_at(&opened_dir, 0);
        assert!(dir_fh > 0);
        assert_eq!(u32_at(&opened_dir, 8), 0);
        let rel_dir = [dir_fh.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h.call(29, 1, &rel_dir);
        h.finish();

        // Contrast: local file-backed SqliteIndexedTar keeps IMMUTABLE_RO_TTL + NO_OPEN.
        let dir = tempfile::tempdir().unwrap();
        let tar_path = dir.path().join("local.tar");
        std::fs::write(&tar_path, &tar_bytes).unwrap();
        let mut mat = None;
        let local_tar = Arc::new(
            SqliteIndexedTar::create_index(&tar_path, &tar_path, None, &opts, "test", &mut mat)
                .expect("create_index"),
        );
        assert!(local_tar.is_immutable());
        let fs_local = RatarmountFs::new(local_tar, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h_local = Harness::with_fs(mount_config(false, "", true), 4096, fs_local);
        let init_local = &h_local.init[16..];
        let flags_local = InitFlags::from_bits_retain(
            u32_at(init_local, 12) as u64 | ((u32_at(init_local, 32) as u64) << 32),
        );
        assert!(flags_local.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(flags_local.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(flags_local.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));
        let pos_local = h_local.call(1, 1, b"hello.txt\0");
        assert_eq!(u64_at(&pos_local, 16), IMMUTABLE_RO_TTL.as_secs());
        assert_eq!(u64_at(&pos_local, 24), IMMUTABLE_RO_TTL.as_secs());
        h_local.finish();
    }

    /// Regression (Keystone follow-up): remote `.tar.gz` (`SharedSeekableGzip`)
    /// and local path-reopening `.tar.xz` (`SeekableXz`, including on-disk
    /// replacement) must receive short 60s `TTL` and omit `FUSE_NO_OPEN_SUPPORT`,
    /// `FUSE_NO_OPENDIR_SUPPORT`, and `FUSE_EXPLICIT_INVAL_DATA`.
    #[test]
    fn regression_fuse_remote_targz_and_local_tarxz_use_short_ttl_and_no_no_open() {
        use ratarmount_core::OpenOptions;
        use ratarmount_formats_tar::SqliteIndexedTar;

        let make_tar = |payload: &[u8]| {
            let mut hdr = [0u8; 512];
            hdr[..9].copy_from_slice(b"hello.txt");
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", payload.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000001\0");
            hdr[148..156].fill(b' ');
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
            hdr[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
            let mut tar = Vec::with_capacity(2048);
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(payload);
            tar.resize(1024, 0);
            tar.extend_from_slice(&[0u8; 1024]);
            tar
        };
        let opts = OpenOptions {
            index_in_memory: true,
            ..OpenOptions::default()
        };

        // 1. Remote `.tar.gz` (SharedSeekableGzip over reader) -> short TTL, no NO_OPEN.
        let tar_v1 = make_tar(b"remote-v1\n");
        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz_enc.write_all(&tar_v1).unwrap();
        let gz_bytes = gz_enc.finish().unwrap();
        let remote_gzip = ratarmount_compress::SharedSeekableGzip::open_with_threads_from_reader(
            io::Cursor::new(gz_bytes),
            4096,
            1,
            "https://example.invalid/remote.tar.gz",
        )
        .unwrap();
        let remote_targz = Arc::new(
            SqliteIndexedTar::create_index_gzip(
                std::path::Path::new("https://example.invalid/remote.tar.gz"),
                remote_gzip,
                None,
                &opts,
                "test",
            )
            .expect("create_index_gzip"),
        );
        assert!(!remote_targz.is_immutable());
        let fs_gz = RatarmountFs::new(remote_targz, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h_gz = Harness::with_fs(mount_config(false, "", false), 4096, fs_gz);
        let init_gz = &h_gz.init[16..];
        let flags_gz = InitFlags::from_bits_retain(
            u32_at(init_gz, 12) as u64 | ((u32_at(init_gz, 32) as u64) << 32),
        );
        assert!(!flags_gz.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags_gz.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(!flags_gz.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));
        let pos_gz = h_gz.call(1, 1, b"hello.txt\0");
        let ino_gz = u64_at(&pos_gz, 0);
        assert_eq!(u64_at(&pos_gz, 16), TTL.as_secs());
        assert_eq!(u64_at(&pos_gz, 24), TTL.as_secs());
        let opened_gz = h_gz.call(14, ino_gz, &words(&[0, 0]));
        let fh_gz = u64_at(&opened_gz, 0);
        assert!(fh_gz > 0);
        assert_eq!(
            h_gz.call(15, ino_gz, &read_args(fh_gz, 0, 32)),
            b"remote-v1\n"
        );
        let rel_gz = [fh_gz.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h_gz.call(18, ino_gz, &rel_gz);
        h_gz.finish();

        // 2. Local `.tar.xz` (`SeekableXz` reopens by path) -> short TTL, no NO_OPEN,
        //    and fresh OPEN+READ after replacing the `.tar.xz` on disk observes new bytes.
        let encode_xz = |data: &[u8]| {
            let mut enc = xz2::write::XzEncoder::new(Vec::new(), 1);
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        let xz_path = dir.path().join("local.tar.xz");
        std::fs::write(&xz_path, encode_xz(&tar_v1)).unwrap();
        let xz_body = ratarmount_compress::open_seekable_xz(&xz_path).unwrap();
        let local_tarxz = Arc::new(
            SqliteIndexedTar::create_index_body(&xz_path, xz_body, None, &opts, "test")
                .expect("create_index_body xz"),
        );
        assert!(!local_tarxz.is_immutable());
        let fs_xz = RatarmountFs::new(local_tarxz, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h_xz = Harness::with_fs(mount_config(false, "", false), 4096, fs_xz);
        let init_xz = &h_xz.init[16..];
        let flags_xz = InitFlags::from_bits_retain(
            u32_at(init_xz, 12) as u64 | ((u32_at(init_xz, 32) as u64) << 32),
        );
        assert!(!flags_xz.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(!flags_xz.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(!flags_xz.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));
        let pos_xz = h_xz.call(1, 1, b"hello.txt\0");
        let ino_xz = u64_at(&pos_xz, 0);
        assert_eq!(u64_at(&pos_xz, 16), TTL.as_secs());
        assert_eq!(u64_at(&pos_xz, 24), TTL.as_secs());

        let opened1 = h_xz.call(14, ino_xz, &words(&[0, 0]));
        let fh1 = u64_at(&opened1, 0);
        assert_eq!(
            h_xz.call(15, ino_xz, &read_args(fh1, 0, 32)),
            b"remote-v1\n"
        );
        let rel1 = [fh1.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h_xz.call(18, ino_xz, &rel1);

        // Atomically replace `.tar.xz` on disk with updated same-layout archive.
        let tar_v2 = make_tar(b"remote-v2\n");
        let xz_next = dir.path().join("local.tar.xz.next");
        std::fs::write(&xz_next, encode_xz(&tar_v2)).unwrap();
        std::fs::rename(&xz_next, &xz_path).unwrap();

        let opened2 = h_xz.call(14, ino_xz, &words(&[0, 0]));
        let fh2 = u64_at(&opened2, 0);
        assert_eq!(
            h_xz.call(15, ino_xz, &read_args(fh2, 0, 32)),
            b"remote-v2\n"
        );
        let rel2 = [fh2.to_ne_bytes().to_vec(), words(&[0, 0, 0, 0])].concat();
        h_xz.call(18, ino_xz, &rel2);
        h_xz.finish();

        // 3. Local multi-frame `.tar.zst` (`ZstdBackend::File` from #381) IS fd-pinned:
        //    gets 24h IMMUTABLE_RO_TTL + NO_OPEN + NO_OPENDIR + EXPLICIT_INVAL_DATA,
        //    and survives on-disk `rename` replacement via its pinned `Arc<File>`.
        let encode_multiframe_zst = |data: &[u8]| {
            let mut out = Vec::new();
            for chunk in data.chunks(data.len() / 2) {
                out.extend_from_slice(&ratarmount_compress::encode_zstd_frame(chunk, 1).unwrap());
            }
            out
        };
        let zst_path = dir.path().join("local.tar.zst");
        std::fs::write(&zst_path, encode_multiframe_zst(&tar_v1)).unwrap();
        let zst_body = ratarmount_compress::open_seekable_zstd(&zst_path).unwrap();
        assert_eq!(zst_body.kind(), "zstd-frames");
        let local_tarzst = Arc::new(
            SqliteIndexedTar::create_index_body(&zst_path, zst_body, None, &opts, "test")
                .expect("create_index_body zst"),
        );
        assert!(local_tarzst.is_immutable());
        let fs_zst = RatarmountFs::new(local_tarzst, None).with_passthrough(PassthroughOptions {
            mode: PassthroughMode::Off,
            ..Default::default()
        });
        let mut h_zst = Harness::with_fs(mount_config(false, "", true), 4096, fs_zst);
        let init_zst = &h_zst.init[16..];
        let flags_zst = InitFlags::from_bits_retain(
            u32_at(init_zst, 12) as u64 | ((u32_at(init_zst, 32) as u64) << 32),
        );
        assert!(flags_zst.contains(InitFlags::FUSE_NO_OPEN_SUPPORT));
        assert!(flags_zst.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT));
        assert!(flags_zst.contains(InitFlags::FUSE_EXPLICIT_INVAL_DATA));
        let pos_zst = h_zst.call(1, 1, b"hello.txt\0");
        let ino_zst = u64_at(&pos_zst, 0);
        assert_eq!(u64_at(&pos_zst, 16), IMMUTABLE_RO_TTL.as_secs());
        assert_eq!(u64_at(&pos_zst, 24), IMMUTABLE_RO_TTL.as_secs());

        // Replace `.tar.zst` on disk via rename; stateless fh=0 read still serves v1.
        let zst_next = dir.path().join("local.tar.zst.next");
        std::fs::write(&zst_next, encode_multiframe_zst(&tar_v2)).unwrap();
        std::fs::rename(&zst_next, &zst_path).unwrap();
        assert_eq!(
            h_zst.call(15, ino_zst, &read_args(0, 0, 32)),
            b"remote-v1\n"
        );
        h_zst.finish();
    }
}
