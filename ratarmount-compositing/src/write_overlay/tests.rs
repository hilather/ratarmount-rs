#![allow(clippy::disallowed_methods)]

use super::*;

/// Offline commit without a classified base: the in-crate fixtures open
/// overlays with `new_for_tests`, which record no base to check.
fn commit_overlay(
    write_overlay: impl AsRef<Path>,
    archive_file: impl AsRef<Path>,
    opts: &CommitOverlayOptions,
) -> Result<bool> {
    let _seal_commit = SealCommitGuard::acquire(write_overlay.as_ref())?;
    commit_overlay_inner(
        write_overlay.as_ref(),
        archive_file.as_ref(),
        None,
        opts,
        None,
    )
}

use ratarmount_compress::{open_seekable_bzip2, open_seekable_xz};
use std::process::Command as StdCommand;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[cfg(unix)]
fn parent_mode_fixture(policy: bool) -> (tempfile::TempDir, Arc<WriteOverlay>) {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("base");
    fs::create_dir_all(base.join("d/b")).unwrap();
    fs::write(base.join("d/b/f"), b"base").unwrap();
    fs::set_permissions(base.join("d"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(base.join("d/b"), fs::Permissions::from_mode(0o1755)).unwrap();
    let base = Arc::new(crate::FolderMountSource::new(base).unwrap());
    let mut ov = WriteOverlay::new_for_tests(base, tmp.path().join("overlay")).unwrap();
    if policy {
        ov.set_policy(Some(Arc::new(CountingPolicy::new(u64::MAX))));
    }
    (tmp, Arc::new(ov))
}

/// Regression: a host mkdir between the absence check and parent creation
/// was mistaken for our own creation, overwriting its explicit mode.
#[cfg(unix)]
#[test]
fn regression_326_parent_mkdir_race_preserves_winner_mode() {
    use std::os::unix::fs::PermissionsExt;
    for policy in [false, true] {
        let (_tmp, ov) = parent_mode_fixture(policy);
        let d = ov.root.join("d");
        *ov.parent_before_create_hook.lock().unwrap() = Some(Box::new(move || {
            fs::create_dir(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o711)).unwrap();
        }));
        ov.ensure_modifiable("/d/b/f").unwrap();
        assert_eq!(
            metadata_mode(&fs::metadata(ov.root.join("d")).unwrap()) & 0o7777,
            0o711
        );
        assert_eq!(
            metadata_mode(&fs::metadata(ov.root.join("d/b")).unwrap()) & 0o7777,
            0o1755
        );
        assert_eq!(fs::read(ov.root.join("d/b/f")).unwrap(), b"base");
    }
}

/// Regression: a competing chmod could finish between the base-mode lookup
/// and initialization, leaving the host mode different from the recorded mode.
#[cfg(unix)]
#[test]
fn regression_326_parent_initialization_serializes_chmod_without_policy() {
    use std::sync::mpsc;
    for policy in [false, true] {
        let (_tmp, ov) = parent_mode_fixture(policy);
        let (start_tx, start_rx) = mpsc::channel();
        let (begun_tx, begun_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let other = ov.clone();
        let worker = std::thread::spawn(move || {
            start_rx.recv().unwrap();
            begun_tx.send(()).unwrap();
            other
                .set_metadata(
                    "/d",
                    &OverlayMetadata {
                        mode: Some(0o711),
                        ..Default::default()
                    },
                )
                .unwrap();
            let _ = done_tx.send(());
        });
        *ov.parent_before_mode_hook.lock().unwrap() = Some(Box::new(move || {
            start_tx.send(()).unwrap();
            begun_rx.recv().unwrap();
            assert!(
                matches!(
                    done_rx.recv_timeout(Duration::from_millis(100)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ),
                "chmod finished before parent initialization"
            );
        }));
        ov.ensure_modifiable("/d/b/f").unwrap();
        worker.join().unwrap();
        assert_eq!(
            metadata_mode(&fs::metadata(ov.root.join("d")).unwrap()) & 0o7777,
            0o711
        );
        assert_eq!(ov.lookup("/d", 0).unwrap().mode & 0o7777, 0o711);
    }
}

/// Regression: create_dir_all followed a symlink installed after validation
/// and created directories outside the overlay before chmod's check refused.
#[cfg(unix)]
#[test]
fn regression_326_parent_creation_race_refuses_symlink_before_descending() {
    use std::os::unix::fs::symlink;
    for policy in [false, true] {
        for entry in ["outside", "inside", "file"] {
            let (tmp, ov) = parent_mode_fixture(policy);
            let outside = tmp.path().join("outside");
            fs::create_dir(&outside).unwrap();
            let before = fs::metadata(&outside).unwrap().permissions();
            let target = if entry == "outside" {
                outside.clone()
            } else {
                ov.root.join("target")
            };
            if entry == "inside" {
                fs::create_dir(&target).unwrap();
            }
            let d = ov.root.join("d");
            let file = entry == "file";
            *ov.parent_before_create_hook.lock().unwrap() = Some(Box::new(move || {
                if file {
                    fs::write(d, b"winner").unwrap();
                } else {
                    symlink(target, d).unwrap();
                }
            }));
            assert!(
                ov.ensure_modifiable("/d/b/f").is_err(),
                "{entry}, policy={policy}"
            );
            assert!(!outside.join("b").exists());
            assert!(!ov.root.join("target/b").exists());
            assert_eq!(fs::metadata(&outside).unwrap().permissions(), before);
            if file {
                assert_eq!(fs::read(ov.root.join("d")).unwrap(), b"winner");
            }
        }
    }
}

/// Regression: walking parents component by component must still accept an
/// existing confined intermediate alias and leave its target mode unchanged.
#[cfg(unix)]
#[test]
fn regression_326_parent_modes_through_existing_confined_alias() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    for policy in [false, true] {
        let (_tmp, ov) = parent_mode_fixture(policy);
        fs::create_dir(ov.root.join("target")).unwrap();
        fs::set_permissions(ov.root.join("target"), fs::Permissions::from_mode(0o711)).unwrap();
        symlink("target", ov.root.join("d")).unwrap();
        ov.ensure_modifiable("/d/b/f").unwrap();
        assert_eq!(
            metadata_mode(&fs::metadata(ov.root.join("target")).unwrap()) & 0o7777,
            0o711
        );
        assert_eq!(
            metadata_mode(&fs::metadata(ov.root.join("target/b")).unwrap()) & 0o7777,
            0o1755
        );
        assert_eq!(fs::read(ov.root.join("target/b/f")).unwrap(), b"base");
    }
}

#[cfg(unix)]
fn regression_240_overlay_lock_held(root: &Path) -> bool {
    use std::os::fd::AsRawFd;

    let file = File::open(root).unwrap();
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) }, 0);
        false
    } else {
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        true
    }
}

/// Regression (#187): the seal/commit guard was released only by closing its
/// descriptor, so a child forked meanwhile (holding a copy) kept the overlay
/// locked after the commit ended.
#[cfg(unix)]
#[test]
fn regression_187_seal_commit_guard_unlocks_while_copy_is_held() {
    use std::os::fd::AsFd;
    let dir = tempfile::tempdir().unwrap();
    let guard = SealCommitGuard::acquire(dir.path()).unwrap();
    let copy = guard._fd.as_fd().try_clone_to_owned().unwrap();
    assert!(regression_240_overlay_lock_held(dir.path()));
    drop(guard);
    assert!(
        !regression_240_overlay_lock_held(dir.path()),
        "released while a copy is open"
    );
    drop(copy);
}

/// Regression: live and on-exit commits must take the overlay flock before
/// their archive guard and retain it through publication, reopen and cleanup.
#[cfg(unix)]
#[test]
fn regression_240_live_commit_holds_overlay_lock_through_publication() {
    let _process_guard = ratarmount_index::test_process::exclusive();
    use ratarmount_compress::commit_journal::fault;

    for live in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar.zst");
        write_single_frame_tar_zst(&archive, &[ustar_file("old", b"original")]);
        let before = fs::read(&archive).unwrap();
        let overlay = dir.path().join("overlay");
        let mut ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
        ov.set_commit_mode(CommitMode::Append);
        fs::write(overlay.join("new"), b"committed").unwrap();
        let reached_archive = Arc::new(AtomicBool::new(false));
        let reached = reached_archive.clone();
        let locked_overlay = overlay.clone();
        fault::install(move |step| {
            if matches!(step, "before replace" | "copy publish") {
                assert!(regression_240_overlay_lock_held(&locked_overlay));
                reached.store(true, Ordering::SeqCst);
            }
            Ok(())
        });
        let result = if live {
            ov.commit_live(&archive, |path| {
                assert!(regression_240_overlay_lock_held(&overlay));
                reopen_tar_zst(path, false)
            })
        } else {
            ov.commit_atomic(&archive)
        };
        fault::clear();
        assert!(result.unwrap(), "live={live}");
        assert!(reached_archive.load(Ordering::SeqCst), "live={live}");
        assert_ne!(fs::read(&archive).unwrap(), before, "live={live}");
        assert_eq!(overlay.join("new").exists(), !live);
        assert!(!regression_240_overlay_lock_held(&overlay));
    }
}

/// Regression: mounted commit/recovery entries must recheck sealing through
/// their own connection after taking the overlay flock, before archive writes.
#[cfg(unix)]
#[test]
fn regression_240_live_entries_recheck_seal_under_overlay_lock() {
    let _process_guard = ratarmount_index::test_process::exclusive();
    for entry in [
        "atomic",
        "live",
        "remote_interval",
        "recovery",
        "recovery_with_records",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(&archive, pack_tar(&[ustar_file("old", b"original")])).unwrap();
        let before = fs::read(&archive).unwrap();
        let overlay = dir.path().join("overlay");
        let ov = Arc::new(overlay_with_base(Arc::new(NullBase), &overlay));
        fs::write(overlay.join("new"), b"must not be committed").unwrap();
        drop(SealCommitGuard::acquire(&overlay).unwrap());
        // Keep the worker between acquiring the directory lock and inspecting its
        // connection. Unlike a timing-only assertion, the flock probe below
        // proves it reached that operation boundary before the seal is set.
        let db = ov.db.lock().unwrap();
        let committing = ov.clone();
        let target = archive.clone();
        let operation = std::thread::spawn(move || match entry {
            "atomic" => committing.commit_atomic(&target),
            "live" => committing.commit_live(&target, |_| panic!("sealed commit reopened base")),
            "remote_interval" => committing.commit_remote_interval(Duration::ZERO, |_| {
                panic!("sealed remote commit reopened base")
            }),
            "recovery_with_records" => committing
                .recover_member_journal_with_records(&target, &crate::MountRecords::default())
                .map(|_| false),
            _ => committing.recover_member_journal(&target).map(|_| false),
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut locked = false;
        while std::time::Instant::now() < deadline {
            if regression_240_overlay_lock_held(&overlay) {
                locked = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        crate::OverlayMeta::set(&db, "sealed_at", "test seal before commit check").unwrap();
        drop(db);
        let error = operation.join().unwrap().unwrap_err();
        assert!(
            locked,
            "{entry} did not acquire the overlay lock before checking its database"
        );
        assert!(error.to_string().contains("is sealed"), "{entry}: {error}");
        assert_eq!(fs::read(&archive).unwrap(), before, "{entry}");
        assert!(!ratarmount_compress::commit_journal::journal_path(&archive).exists());
        assert!(!regression_240_overlay_lock_held(&overlay));
    }
}

/// Regression: forced recovery with admitted records must refuse a sealed
/// overlay without changing a pending journal or archive, and unsealed replay
/// must retain the overlay lock through journal cleanup.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn regression_239_recovery_entries_guard_pending_journal() {
    let _process_guard = ratarmount_index::test_process::exclusive();
    use ratarmount_compress::commit_journal::{self, fault};

    for with_records in [false, true] {
        for complete in [false, true] {
            for sealed in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let archive = dir.path().join("base.tar");
                let original = pack_tar(&[ustar_file("old", b"original")]);
                let replacement = pack_tar(&[ustar_file("new", b"replacement")]);
                fs::write(&archive, &original).unwrap();
                let overlay = dir.path().join("overlay");
                let mut ov = overlay_with_base(Arc::new(NullBase), &overlay);
                ov.force_base_mismatch = true;
                let suffix_path = dir.path().join("suffix");
                fs::write(&suffix_path, &replacement).unwrap();
                let mut suffix = File::open(suffix_path).unwrap();
                let stop = if complete {
                    "locator complete"
                } else {
                    "archive truncate"
                };
                commit_journal::replace_suffix_with_hook(&archive, 0, &mut suffix, &mut |step| {
                    if step == stop {
                        Err(io::Error::other("simulated crash"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
                let before = fs::read(&archive).unwrap();
                let journal = commit_journal::journal_path(&archive);
                let journal_before = fs::read(&journal).unwrap();
                assert_eq!(
                    commit_journal::pending(&archive).unwrap().unwrap().complete,
                    complete
                );
                if sealed {
                    ov.set_meta("sealed_at", "test seal before recovery")
                        .unwrap();
                }
                let replayed = Arc::new(AtomicBool::new(false));
                let reached = replayed.clone();
                let locked_overlay = overlay.clone();
                fault::install(move |step| {
                    if matches!(step, "rollback truncate" | "rollback unlink") {
                        assert!(!sealed, "sealed recovery reached a write");
                        assert!(regression_240_overlay_lock_held(&locked_overlay));
                        reached.store(true, Ordering::SeqCst);
                    }
                    Ok(())
                });
                let result = if with_records {
                    ov.recover_member_journal_with_records(
                        &archive,
                        &crate::MountRecords::default(),
                    )
                } else {
                    ov.recover_member_journal(&archive)
                };
                fault::clear();
                if sealed {
                    let error = result.unwrap_err();
                    assert!(error.to_string().contains("is sealed"), "{error}");
                    assert_eq!(fs::read(&archive).unwrap(), before);
                    assert_eq!(fs::read(&journal).unwrap(), journal_before);
                    assert!(!replayed.load(Ordering::SeqCst));
                } else {
                    result.unwrap();
                    assert!(replayed.load(Ordering::SeqCst));
                    assert_eq!(
                        fs::read(&archive).unwrap(),
                        if complete { replacement } else { original }
                    );
                    assert!(!journal.exists());
                }
            }
        }
    }
}

/// Regression: a panicking policy must not poison every subsequent mutation.
#[test]
fn regression_policy_panic_does_not_poison_mutations() {
    struct PanicOnce(AtomicBool);
    impl OverlayPolicy for PanicOnce {
        fn check_mutation(&self, _: OverlayMutation, _: &[&str]) -> io::Result<()> {
            assert!(
                !self.0.swap(false, Ordering::SeqCst),
                "injected policy panic"
            );
            Ok(())
        }
        fn check_write(&self, _: &str, _: u64, _: u64, _: u64) -> io::Result<()> {
            Ok(())
        }
    }
    let td = tempfile::tempdir().unwrap();
    let mut ov = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), td.path()).unwrap();
    ov.set_policy(Some(Arc::new(PanicOnce(AtomicBool::new(true)))));
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ov.mkdir("/first", 0o755)))
            .is_err()
    );
    ov.mkdir("/second", 0o755).unwrap();
}

/// Regression: truncating a large archive member charges/copies only the final extent.
#[cfg(unix)]
#[test]
fn regression_truncate_large_member_under_small_quota() {
    let (td, ov, policy) = policy_overlay(
        Arc::new(MemBase::with(&[
            ("/zero", b"large member"),
            ("/prefix", b"large member"),
            ("/open", b"large member"),
        ])),
        3,
    );
    ov.truncate("/zero", 0).unwrap();
    ov.truncate("/prefix", 3).unwrap();
    let fd = ov
        .open_overlay_fd("/open", libc::O_WRONLY | libc::O_TRUNC)
        .unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(fs::read(td.path().join("prefix")).unwrap(), b"lar");
    assert_eq!(fs::metadata(td.path().join("zero")).unwrap().len(), 0);
    assert_eq!(fs::metadata(td.path().join("open")).unwrap().len(), 0);
    assert_eq!(policy.usage(), (3, 3));
}

/// Regression: Linux O_RDONLY|O_TRUNC must truncate under a policy too.
#[cfg(target_os = "linux")]
#[test]
fn regression_readonly_trunc_open_matches_kernel() {
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[])), 8);
    let file = policy_file(&ov, "/file");
    ov.write_at(&file, "/file", 0, b"data").unwrap();
    let fd = ov
        .open_overlay_fd("/file", libc::O_RDONLY | libc::O_TRUNC)
        .unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(file.metadata().unwrap().len(), 0);
    assert_eq!(policy.usage(), (0, 1));
    ov.finish_owned_write_fd(file);
}

/// Regression: repeated create/unlink/write cannot evade quota via open inodes.
#[cfg(unix)]
#[test]
fn regression_unlinked_writers_retain_growth_until_last_close() {
    use std::os::fd::AsRawFd;
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[])), 8);
    let first = policy_file(&ov, "/file");
    ov.unlink("/file").unwrap();
    ov.write_at(&first, "/file", 0, b"1234").unwrap();
    let alias = ov.clone_overlay_fd(first.as_raw_fd(), "/file").unwrap();
    let second = policy_file(&ov, "/file");
    ov.unlink("/file").unwrap();
    ov.truncate_file(&second, "/file", 4).unwrap();
    let third = policy_file(&ov, "/file");
    ov.unlink("/file").unwrap();
    assert_eq!(
        ov.write_at(&third, "/file", 0, b"x").unwrap_err().kind(),
        io::ErrorKind::QuotaExceeded
    );
    ov.finish_owned_write_fd(first);
    assert_eq!(policy.usage().0, 8, "duplicate still owns the charge");
    ov.finish_owned_write_fd(alias);
    assert_eq!(policy.usage().0, 4);
    ov.write_at(&third, "/file", 0, b"x").unwrap();
    ov.finish_owned_write_fd(second);
    ov.finish_owned_write_fd(third);
    assert_eq!(policy.usage(), (0, 0));
}

/// Regression: slow COW decompression must not hold the global policy lock.
#[cfg(unix)]
#[test]
fn regression_slow_cow_does_not_block_small_write() {
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[("/large", b"abcdef")])), 8);
    let small = policy_file(&ov, "/small");
    let ov = Arc::new(ov);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *ov.cow_before_read_hook.lock().unwrap() = Some(Box::new(move || {
        started_tx.send(()).unwrap();
        resume_rx.recv().unwrap();
    }));
    let copy_ov = ov.clone();
    let copy = std::thread::spawn(move || copy_ov.ensure_modifiable("/large"));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(policy.usage().0, 6, "COW extent reserved before reading");
    let write_ov = ov.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let write = std::thread::spawn(move || {
        let result = write_ov.write_at(&small, "/small", 0, b"xy");
        write_ov.finish_owned_write_fd(small);
        done_tx.send(result).unwrap();
    });
    let result = done_rx.recv_timeout(Duration::from_secs(5));
    resume_tx.send(()).unwrap();
    copy.join().unwrap().unwrap();
    write.join().unwrap();
    assert_eq!(result.unwrap().unwrap(), 2);
    assert_eq!(policy.usage(), (8, 2));
}

/// Regression: rename's SQL retry/backoff must not monopolize policy checks.
#[test]
fn regression_rename_retry_releases_policy_gate() {
    let (_td, ov, _) = policy_overlay(Arc::new(MemBase::with(&[("/source", b"x")])), 8);
    let ov = Arc::new(ov);
    let weak = Arc::downgrade(&ov);
    ov.set_rename_before_tx_hook(Some(Box::new(move || {
        assert!(weak.upgrade().unwrap().policy_gate.try_lock().is_ok());
        Err(OverlayError::Msg("injected retry".into()))
    })));
    ov.rename("/source", "/dest").unwrap();
}

/// Regression: post-persist read_dir failure disables further commits rather than duplicating members.
#[test]
fn regression_commit_cleanup_read_dir_failure_disables_interval() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", b"seed")]);
    let (_td, ov, _) = policy_overlay(open_tar_zst_base(&archive, false), 8);
    let fd = ov.create_file("/new", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    ov.account_reset_failure.store(true, Ordering::SeqCst);
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("persist succeeded; overlay cleanup failed"),
        "{err}"
    );
    assert!(ov.interval_disabled());
    let persisted = fs::read(&archive).unwrap();
    assert!(ov
        .commit_live(&archive, |_| panic!("disabled commit reopened"))
        .is_err());
    assert_eq!(fs::read(&archive).unwrap(), persisted);
    assert!(open_tar_zst_base(&archive, false)
        .lookup("/new", 0)
        .is_some());
}

/// Regression: append-mode descriptors must charge growth even with offset zero.
#[cfg(target_os = "linux")]
#[test]
fn regression_overlay_policy_append_cannot_bypass_quota() {
    use std::os::fd::FromRawFd;
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[])), 4);
    let file = unsafe {
        File::from_raw_fd(
            ov.open_overlay_fd("/append", libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND)
                .unwrap(),
        )
    };
    ov.write_at(&file, "/append", 0, b"ab").unwrap();
    ov.write_at(&file, "/append", 0, b"cd").unwrap();
    assert_eq!(policy.usage(), (4, 1));
    assert_eq!(
        ov.write_at(&file, "/append", 0, b"e").unwrap_err().kind(),
        io::ErrorKind::QuotaExceeded
    );
    assert_eq!(file.metadata().unwrap().len(), 4);
    ov.finish_owned_write_fd(file);
}

/// Regression: a failed COW must not publish the short prefix or keep its quota (#126).
#[test]
fn regression_overlay_policy_accounts_partial_cow_failure() {
    struct PartialReader(io::Cursor<Vec<u8>>);
    impl Read for PartialReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.position() >= 3 {
                return Err(io::Error::other("injected read failure"));
            }
            self.0.read(buf)
        }
    }
    impl Seek for PartialReader {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    struct PartialBase;
    impl MountSource for PartialBase {
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            (path == "/partial").then(|| mem_file_info(path, 6))
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Ok(Box::new(PartialReader(io::Cursor::new(b"abc".to_vec()))))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }
    let (td, ov, policy) = policy_overlay(Arc::new(PartialBase), 8);
    let host = td.path().join("partial");
    let err = ov.ensure_modifiable("/partial");
    let bytes = fs::read(&host).ok();
    assert!(
        err.is_err() && bytes.is_none() && policy.usage() == (0, 0),
        "failed COW must drop the partial and refund; err={err:?} bytes={bytes:?} usage={:?}",
        policy.usage()
    );
}

/// Regression: a 6-byte member whose read returns 3 bytes then EOF is not
/// published, and the quota charge is refunded to the pre-COW usage (#126).
#[test]
fn regression_overlay_policy_accounts_short_cow_eof_slack() {
    struct EofAfter3(io::Cursor<Vec<u8>>);
    impl Read for EofAfter3 {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.position() >= 3 {
                return Ok(0);
            }
            let room = (3 - self.0.position()) as usize;
            let n = room.min(buf.len());
            self.0.read(&mut buf[..n])
        }
    }
    impl Seek for EofAfter3 {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    struct ShortBase;
    impl MountSource for ShortBase {
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            (path == "/short").then(|| mem_file_info(path, 6))
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Ok(Box::new(EofAfter3(io::Cursor::new(b"abcdef".to_vec()))))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }
    let (td, ov, policy) = policy_overlay(Arc::new(ShortBase), 8);
    let before = policy.usage();
    let host = td.path().join("short");
    let err = ov.ensure_modifiable("/short");
    let bytes = fs::read(&host).ok();
    assert!(
        matches!(
            &err,
            Err(OverlayError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ) && bytes.is_none()
            && policy.usage() == before,
        "short EOF must not publish and must refund the quota charge; err={err:?} bytes={bytes:?} before={before:?} usage={:?}",
        policy.usage()
    );
}

/// Regression: without a quota policy, a 6-byte member whose read returns 3
/// bytes then EOF is not published and leaves no staging file (#126).
#[test]
fn regression_cow_short_eof_default_path_not_published() {
    struct EofAfter3(io::Cursor<Vec<u8>>);
    impl Read for EofAfter3 {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.position() >= 3 {
                return Ok(0);
            }
            let room = (3 - self.0.position()) as usize;
            let n = room.min(buf.len());
            self.0.read(&mut buf[..n])
        }
    }
    impl Seek for EofAfter3 {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    struct ShortBase;
    impl MountSource for ShortBase {
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            (path == "/short").then(|| mem_file_info(path, 6))
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Ok(Box::new(EofAfter3(io::Cursor::new(b"abcdef".to_vec()))))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }
    let td = tempfile::tempdir().unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::new(ShortBase), td.path()).unwrap();
    let host = td.path().join("short");
    let err = ov.ensure_modifiable("/short");
    let bytes = fs::read(&host).ok();
    let staged = fs::read_dir(td.path())
        .unwrap()
        .flatten()
        .any(|ent| name_has_cow_prefix(&ent.file_name().to_string_lossy()));
    assert!(
        matches!(
            &err,
            Err(OverlayError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ) && bytes.is_none()
            && !staged,
        "short EOF must not publish the final name or leave staging; err={err:?} bytes={bytes:?} staged={staged}"
    );
}

fn name_has_cow_prefix(name: &str) -> bool {
    has_ascii_prefix(name, COW_STAGING_PREFIX)
}

/// Regression: a reader that dies mid-copy must not leave the short bytes at
/// the final name, and a crashed `.ratarmount.overlay.cow-` temp must not be
/// committed (#126).
#[test]
fn regression_cow_crash_mid_copy_hides_partial_and_skips_commit() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let original = b"abcdef";
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let mount_tar = dir.path().join("mount.tar");
    let one_tar = dir.path().join("one.tar");
    {
        let mut f = File::create(&mount_tar).unwrap();
        ratarmount_formats_tar::write_ustar_members(
            &mut f,
            &[
                ustar_file("big.bin", original),
                ustar_file("keep.txt", b"keep"),
            ],
        )
        .unwrap();
        ratarmount_formats_tar::write_tar_eof(&mut f).unwrap();
    }
    {
        let mut f = File::create(&one_tar).unwrap();
        ratarmount_formats_tar::write_ustar_members(&mut f, &[ustar_file("big.bin", original)])
            .unwrap();
        ratarmount_formats_tar::write_tar_eof(&mut f).unwrap();
    }

    struct CrashReader {
        overlay: PathBuf,
        data: Vec<u8>,
        pos: usize,
    }
    impl Read for CrashReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= 3 {
                let host = self.overlay.join("big.bin");
                let staged = fs::read_dir(&self.overlay)
                    .map(|rd| {
                        rd.flatten()
                            .any(|ent| name_has_cow_prefix(&ent.file_name().to_string_lossy()))
                    })
                    .unwrap_or(false);
                let bytes = fs::read(&host).ok();
                assert!(
                    staged && !host.exists(),
                    "mid-copy must stage a .ratarmount.overlay.cow- file and leave big.bin absent; staged={staged} big.bin={bytes:?}"
                );
                return Err(io::Error::other("injected read failure"));
            }
            let n = (3 - self.pos)
                .min(buf.len())
                .min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    impl Seek for CrashReader {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let len = self.data.len() as i64;
            let cur = self.pos as i64;
            let next = match pos {
                SeekFrom::Start(n) => n as i64,
                SeekFrom::Current(n) => cur + n,
                SeekFrom::End(n) => len + n,
            };
            if next < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "seek before start",
                ));
            }
            self.pos = next as usize;
            Ok(self.pos as u64)
        }
    }
    struct CrashBase {
        overlay: PathBuf,
        big: Vec<u8>,
    }
    impl MountSource for CrashBase {
        fn list(&self, path: &str) -> Option<ListResult> {
            if path != "/" {
                return None;
            }
            let mut map = BTreeMap::new();
            map.insert(
                "big.bin".into(),
                mem_file_info("/big.bin", self.big.len() as u64),
            );
            map.insert("keep.txt".into(), mem_file_info("/keep.txt", 4));
            Some(ListResult::Infos(map))
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            match path {
                "/" => Some(create_root_file_info()),
                "/big.bin" => Some(mem_file_info(path, self.big.len() as u64)),
                "/keep.txt" => Some(mem_file_info(path, 4)),
                _ => None,
            }
        }
        fn open(
            &self,
            file_info: &FileInfo,
            _: i32,
        ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            let path = file_info.userdata.iter().rev().find_map(|u| match u {
                UserData::Other(s) => s.strip_prefix("mem:"),
                _ => None,
            });
            if path == Some("/big.bin") {
                return Ok(Box::new(CrashReader {
                    overlay: self.overlay.clone(),
                    data: self.big.clone(),
                    pos: 0,
                }));
            }
            Ok(Box::new(io::Cursor::new(b"keep".to_vec())))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }

    let ov = WriteOverlay::new_for_tests(
        Arc::new(CrashBase {
            overlay: overlay.clone(),
            big: original.to_vec(),
        }),
        &overlay,
    )
    .unwrap();
    ov.unlink("/keep.txt").unwrap();
    assert!(ov.lookup("/keep.txt", 0).is_none());
    let err = ov.ensure_modifiable("/big.bin");
    assert!(err.is_err(), "{err:?}");
    assert!(
        !overlay.join("big.bin").exists(),
        "host big.bin must be absent, got {:?}",
        fs::read(overlay.join("big.bin")).ok()
    );
    assert!(
        fs::read_dir(&overlay)
            .unwrap()
            .flatten()
            .all(|ent| { !name_has_cow_prefix(&ent.file_name().to_string_lossy()) }),
        "failed COW must drop its staging temp"
    );
    drop(ov);

    fs::create_dir_all(overlay.join("sub")).unwrap();
    fs::write(overlay.join(".ratarmount.overlay.cow-Ab12Cd"), b"short").unwrap();
    fs::write(
        overlay.join("sub").join(".ratarmount.overlay.cow-Ab12Cd"),
        b"short",
    )
    .unwrap();
    fs::write(
        overlay.join("sub").join(".RATARMOUNT.OVERLAY.COW-Xy"),
        b"short",
    )
    .unwrap();
    let plan = collect_overlay_commit_plan(&overlay).unwrap();
    assert!(
        plan.append_entries
            .iter()
            .all(|(p, _)| { p != "big.bin" && !p.split('/').any(name_has_cow_prefix) }),
        "commit plan must omit the partial and cow temps: {:?}",
        plan.append_entries
    );
    match commit_overlay(&overlay, &one_tar, &yes_commit_opts()) {
        Ok(_) => {
            let src = open_uncompressed_tar_base(&one_tar, false);
            assert_eq!(read_member(src.as_ref(), "/big.bin"), original);
        }
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: commit_overlay needs GNU tar: {e}");
        }
        Err(e) => panic!("{e}"),
    }

    let ov = WriteOverlay::new_for_tests(open_uncompressed_tar_base(&mount_tar, false), &overlay)
        .unwrap();
    assert!(!overlay.join(".ratarmount.overlay.cow-Ab12Cd").exists());
    assert!(!overlay
        .join("sub")
        .join(".ratarmount.overlay.cow-Ab12Cd")
        .exists());
    assert!(!overlay
        .join("sub")
        .join(".RATARMOUNT.OVERLAY.COW-Xy")
        .exists());
    assert!(overlay.join(HIDDEN_DB).is_file());
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    assert!(ov.is_deleted("/keep.txt"));
    assert!(ov.lookup("/keep.txt", 0).is_none());
    let fi = ov.lookup("/big.bin", 0).unwrap();
    assert_eq!(fi.size, original.len() as u64);
    assert_eq!(ov.read(&fi, original.len(), 0).unwrap(), original);
}

/// Regression: an unreadable overlay directory must not fail reopen (#126 v3).
///
/// Symptom: the copy-on-write staging sweep returned the directory error,
/// so `WriteOverlay::new` failed when a subdirectory was mode 000.
#[cfg(unix)]
#[test]
fn regression_cow_v3_unreadable_dir_reopen() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skip: euid 0 ignores mode 000");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    drop(WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &overlay).unwrap());
    let locked = overlay.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(
        locked.join(format!("{COW_STAGING_PREFIX}Ab12Cd")),
        b"leftover",
    )
    .unwrap();
    struct RestoreMode {
        path: PathBuf,
    }
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o755));
        }
    }
    let _restore = RestoreMode {
        path: locked.clone(),
    };
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let err = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &overlay).err();
    assert!(
        err.is_none(),
        "unreadable dir must not fail reopen: {err:?}"
    );
}

/// Regression: a second open must not sweep another holder's staging file (#126 v3).
///
/// Symptom: `PRAGMA LOCKING_MODE = EXCLUSIVE` keeps only a shared lock until
/// the first write. After schema creation, a reopen does not write, so a
/// second `WriteOverlay::new` succeeded and deleted the in-progress temp.
#[test]
fn regression_cow_v3_second_open_keeps_staging() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    drop(WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &overlay).unwrap());
    let first = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &overlay).unwrap();
    let staging = overlay.join(format!("{COW_STAGING_PREFIX}Ab12Cd"));
    fs::write(&staging, b"in-progress").unwrap();
    match WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &overlay) {
        Ok(_) => panic!("second open must be refused while the first holds the lock"),
        Err(e) => {
            let msg = e.to_string().to_lowercase();
            assert!(
                msg.contains("locked") || msg.contains("busy"),
                "second open must be refused with the database lock, got {e}"
            );
        }
    }
    assert_eq!(fs::read(&staging).unwrap(), b"in-progress");
    drop(first);
}

/// Regression: `persist_noclobber` AlreadyExists refunds the reservation (#126 v3).
///
/// Symptom: a final name created after the reservation and before publish
/// was counted or replaced. The existing bytes must stay, the reservation
/// must be refunded by Drop, and the staging temp must be removed.
#[test]
fn regression_cow_v3_already_exists_refunds() {
    let (td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[("/race", b"abcdef")])), 64);
    let host = td.path().join("race");
    let existing = b"keep-me";
    let ov = Arc::new(ov);
    let host_for_hook = host.clone();
    *ov.cow_before_read_hook.lock().unwrap() = Some(Box::new(move || {
        fs::write(&host_for_hook, existing).unwrap();
    }));
    let before = policy.usage();
    ov.ensure_modifiable("/race").unwrap();
    assert_eq!(
        policy.usage(),
        before,
        "AlreadyExists must skip file_created and let Drop refund the reservation"
    );
    assert_eq!(fs::read(&host).unwrap(), existing);
    assert!(
        fs::read_dir(td.path())
            .unwrap()
            .flatten()
            .all(|ent| { !name_has_cow_prefix(&ent.file_name().to_string_lossy()) }),
        "staging temp must be removed"
    );
}

/// Regression: a persist error other than `AlreadyExists` refunds the reservation (#126 v3).
///
/// Symptom: replacing the parent directory with a regular file makes
/// `persist_noclobber` return `ENOTDIR` (`NotADirectory`, not `ENOENT`:
/// the path component exists and is not a directory). That must not
/// publish `/d/race`, must not run `file_created`, and Drop must refund.
#[cfg(unix)]
#[test]
fn regression_cow_v3_persist_error_refunds() {
    let (td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[("/d/race", b"abcdef")])), 64);
    fs::create_dir(td.path().join("d")).unwrap();
    let overlay = td.path().to_path_buf();
    *ov.cow_before_persist_hook.lock().unwrap() = Some(Box::new(move || {
        let parent = overlay.join("d");
        fs::rename(&parent, overlay.join("d.held")).unwrap();
        fs::write(&parent, b"not-a-directory").unwrap();
    }));
    let before = policy.usage();
    let err = match ov.ensure_modifiable("/d/race").unwrap_err() {
        OverlayError::Io(err) => err,
        other => panic!("persist error must be io, got {other}"),
    };
    assert_eq!(
        err.kind(),
        io::ErrorKind::NotADirectory,
        "non-AlreadyExists persist error must surface, got {err}"
    );
    assert_eq!(
        policy.usage(),
        before,
        "persist error must skip file_created and let Drop refund the reservation"
    );
    assert!(
        !td.path().join("d").join("race").exists(),
        "final name must not be published"
    );
}

/// Regression: a directory fsync error after publish keeps the charge (#126 v3).
///
/// Symptom: ignoring the parent `sync_all` error would report success, and
/// refunding after `file_created` would drop a file that is already named.
#[cfg(unix)]
#[test]
fn regression_cow_v3_dir_fsync_error_keeps_charge() {
    let (td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[("/m", b"abcdef")])), 64);
    FAIL_COW_DIR_FSYNC.set(true);
    let err = match ov.ensure_modifiable("/m").unwrap_err() {
        OverlayError::Io(err) => err,
        other => panic!("directory fsync error must be io, got {other}"),
    };
    assert!(
        err.to_string().contains("injected directory fsync failure"),
        "{err}"
    );
    assert_eq!(fs::read(td.path().join("m")).unwrap(), b"abcdef");
    assert_eq!(
        policy.usage(),
        (6, 1),
        "published file must stay charged after a parent fsync error"
    );
}

/// Regression: read-only opens of an existing host file must not invoke a write policy.
#[cfg(unix)]
#[test]
fn regression_overlay_policy_read_open_still_allowed() {
    let td = tempfile::tempdir().unwrap();
    let mut ov = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), td.path()).unwrap();
    ov.mkdir("/locked", 0o755).unwrap();
    let file = policy_file(&ov, "/locked/file");
    ov.write_at(&file, "/locked/file", 0, b"base").unwrap();
    ov.finish_owned_write_fd(file);
    ov.set_policy(Some(Arc::new(CountingPolicy::new(0))));
    let fd = ov.open_overlay_fd("/locked/file", libc::O_RDONLY).unwrap();
    ov.close_overlay_fd(fd);
    assert!(
        matches!(ov.reset_overlay_contents(), Err(OverlayError::Io(ref e)) if e.kind() == io::ErrorKind::ReadOnlyFilesystem)
    );
    assert_eq!(fs::read(td.path().join("locked/file")).unwrap(), b"base");
}

struct CountingPolicy {
    limit: u64,
    usage: Mutex<(u64, u64)>,
}

impl CountingPolicy {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            usage: Mutex::new((0, 0)),
        }
    }
    fn usage(&self) -> (u64, u64) {
        *self.usage.lock().unwrap()
    }
}

impl OverlayPolicy for CountingPolicy {
    fn check_mutation(&self, _: OverlayMutation, paths: &[&str]) -> io::Result<()> {
        if paths
            .iter()
            .any(|p| *p == "/locked" || p.starts_with("/locked/"))
        {
            return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "locked"));
        }
        Ok(())
    }
    fn check_write(&self, _: &str, offset: u64, len: u64, current_size: u64) -> io::Result<()> {
        let growth = offset.saturating_add(len).saturating_sub(current_size);
        if self.usage().0.saturating_add(growth) > self.limit {
            return Err(io::Error::new(io::ErrorKind::QuotaExceeded, "quota"));
        }
        Ok(())
    }
    fn bytes_changed(&self, _: &str, added: u64, removed: u64) {
        let mut usage = self.usage.lock().unwrap();
        usage.0 = usage
            .0
            .checked_add(added)
            .unwrap()
            .checked_sub(removed)
            .unwrap();
    }
    fn file_created(&self, _: &str) {
        self.usage.lock().unwrap().1 += 1;
    }
    fn file_removed(&self, _: &str) {
        self.usage.lock().unwrap().1 -= 1;
    }
}

/// Regression: policy-path COW applies the member's mode and mtime on the
/// staging fd before publish (#126 v3, Keystone).
///
/// Symptom: dropping the fd `fchmod`/`futimens` step on the Unix policy
/// path publishes the copy with the umask mode and the current time.
#[cfg(unix)]
#[test]
fn regression_cow_policy_applies_member_mode_and_mtime() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut base = MemBase::with(&[("/m", b"abcdef")]);
    let info = base.files.get_mut("/m").unwrap();
    info.mode = ratarmount_core::S_IFREG | 0o751;
    info.mtime = 1_000_000_000.0;
    let (td, ov, _policy) = policy_overlay(Arc::new(base), 64);
    ov.ensure_modifiable("/m").unwrap();
    let md = fs::symlink_metadata(td.path().join("m")).unwrap();
    assert_eq!(
        md.permissions().mode() & 0o7777,
        0o751,
        "member mode must be applied"
    );
    assert_eq!(md.mtime(), 1_000_000_000, "member mtime must be applied");
    assert_eq!(fs::read(td.path().join("m")).unwrap(), b"abcdef");
}

fn policy_overlay(
    base: Arc<dyn MountSource>,
    limit: u64,
) -> (tempfile::TempDir, WriteOverlay, Arc<CountingPolicy>) {
    let td = tempfile::tempdir().unwrap();
    let mut ov = WriteOverlay::new_for_tests(base, td.path()).unwrap();
    let policy = Arc::new(CountingPolicy::new(limit));
    ov.set_policy(Some(policy.clone()));
    (td, ov, policy)
}

#[cfg(unix)]
fn policy_file(ov: &WriteOverlay, path: &str) -> File {
    use std::os::fd::FromRawFd;
    unsafe {
        File::from_raw_fd(
            ov.open_overlay_fd(path, libc::O_RDWR | libc::O_CREAT)
                .unwrap(),
        )
    }
}

/// Regression: readonly paths reject COW, both rename endpoints, and all mutations before side effects.
#[test]
fn regression_overlay_policy_denials_leave_names_unchanged() {
    let (td, ov, policy) = policy_overlay(
        Arc::new(MemBase::with(&[
            ("/locked/file", b"base"),
            ("/outside", b"source"),
        ])),
        64,
    );
    let results = [
        ov.ensure_modifiable("/locked/file"),
        ov.create_file("/locked/new", 0o644)
            .map(|fd| ov.close_overlay_fd(fd)),
        ov.mkdir("/locked/dir", 0o755),
        ov.unlink("/locked/file"),
        ov.unlink_parked("/locked/file").map(|_| ()),
        ov.rmdir("/locked/empty"),
        ov.truncate("/locked/file", 0),
        ov.create_symlink("/locked/link", "target"),
        ov.rename("/locked/file", "/moved"),
        ov.rename("/outside", "/locked/file"),
        ov.rename_parked("/outside", "/locked/file").map(|_| ()),
    ];
    for result in results {
        assert!(
            matches!(result, Err(OverlayError::Io(ref e)) if e.kind() == io::ErrorKind::ReadOnlyFilesystem)
        );
    }
    assert!(!td.path().join("locked").exists());
    assert!(!td.path().join("outside").exists());
    assert_eq!(policy.usage(), (0, 0));
    assert_eq!(ov.lookup("/locked/file", 0).unwrap().size, 4);
}

/// Regression: COW, sparse writes, overwrite, truncate, symlink and rename-over account actual host growth once.
#[cfg(unix)]
#[test]
fn regression_overlay_policy_accounts_cow_truncate_rename_and_reset() {
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[("/base", b"abcdef")])), 64);
    ov.ensure_modifiable("/base").unwrap();
    ov.ensure_modifiable("/base").unwrap();
    assert_eq!(policy.usage(), (6, 1));
    let file = policy_file(&ov, "/base");
    ov.write_at(&file, "/base", 8, b"xy").unwrap();
    assert_eq!(policy.usage(), (10, 1));
    ov.write_at(&file, "/base", 0, b"xy").unwrap();
    assert_eq!(policy.usage(), (10, 1));
    ov.truncate("/base", 3).unwrap();
    assert_eq!(policy.usage(), (3, 1));
    let fd = ov.create_file("/base", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(policy.usage(), (0, 1));
    ov.create_symlink("/link", "foo").unwrap();
    assert_eq!(policy.usage(), (3, 2));
    ov.unlink("/link").unwrap();
    assert_eq!(policy.usage(), (0, 1));
    ov.write_at(&file, "/base", 0, b"abc").unwrap();
    let dst = policy_file(&ov, "/dest");
    ov.write_at(&dst, "/dest", 0, b"1234").unwrap();
    assert_eq!(policy.usage(), (7, 2));
    ov.rename("/base", "/dest").unwrap();
    assert_eq!(policy.usage(), (3, 1));
    // Detached growth remains charged; shrinking releases only that growth.
    ov.write_at(&dst, "/dest", 8, b"orphan").unwrap();
    ov.truncate_file(&dst, "/dest", 1).unwrap();
    assert_eq!(policy.usage(), (3, 1));
    ov.finish_owned_write_fd(file);
    ov.finish_owned_write_fd(dst);
    ov.create_symlink("/dangling", "/missing/target").unwrap();
    ov.reset_overlay_contents().unwrap();
    assert_eq!(policy.usage(), (0, 0));
}

/// Regression: quota refusal cannot leave a full COW copy or enlarge a truncated file.
#[cfg(unix)]
#[test]
fn regression_overlay_policy_quota_cow_and_truncate() {
    let (td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[("/large", b"abcdef")])), 4);
    assert!(
        matches!(ov.ensure_modifiable("/large"), Err(OverlayError::Io(ref e)) if e.kind() == io::ErrorKind::QuotaExceeded)
    );
    assert!(!td.path().join("large").exists());
    let file = policy_file(&ov, "/small");
    ov.write_at(&file, "/small", 0, b"abcd").unwrap();
    assert_eq!(
        ov.write_at(&file, "/small", 4, b"x").unwrap_err().kind(),
        io::ErrorKind::QuotaExceeded
    );
    assert!(
        matches!(ov.truncate("/small", 5), Err(OverlayError::Io(ref e)) if e.kind() == io::ErrorKind::QuotaExceeded)
    );
    assert_eq!(file.metadata().unwrap().len(), 4);
    let refused = ov.open_overlay_fd(
        "/small",
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC,
    );
    assert!(
        matches!(refused, Err(OverlayError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists)
    );
    assert_eq!(file.metadata().unwrap().len(), 4);
    assert_eq!(policy.usage(), (4, 1));
    let fd = ov
        .open_overlay_fd("/small", libc::O_RDWR | libc::O_TRUNC)
        .unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(policy.usage(), (0, 1));
    ov.finish_owned_write_fd(file);
}

/// Regression: concurrent checks cannot both spend the same quota allowance.
#[cfg(unix)]
#[test]
fn regression_overlay_policy_concurrent_writes_do_not_overspend() {
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[])), 8);
    let ov = Arc::new(ov);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let threads: Vec<_> = ["/a", "/b"]
        .into_iter()
        .map(|path| {
            let ov = ov.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let file = policy_file(&ov, path);
                barrier.wait();
                let result = ov.write_at(&file, path, 0, b"12345678");
                ov.finish_owned_write_fd(file);
                result
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .find_map(|r| r.as_ref().err())
            .unwrap()
            .kind(),
        io::ErrorKind::QuotaExceeded
    );
    assert_eq!(policy.usage(), (8, 2));
}

/// Regression: commit cleanup must release quota for removed host files.
#[cfg(unix)]
#[test]
fn regression_overlay_policy_commit_cleanup_releases_usage() {
    let (_td, ov, policy) = policy_overlay(Arc::new(MemBase::with(&[])), 8);
    let file = policy_file(&ov, "/file");
    ov.write_at(&file, "/file", 0, b"abcd").unwrap();
    ov.finish_owned_write_fd(file);
    let plan = OverlayCommitPlan {
        known_hashes: BTreeMap::new(),
        written_hashes: BTreeMap::new(),
        metadata: BTreeMap::new(),
        xattrs: BTreeMap::new(),
        deletions_nul: Vec::new(),
        appends_nul: Vec::new(),
        deleted_paths: HashSet::new(),
        append_entries: vec![("file".into(), false)],
    };
    ov.forget_committed_overlay(&plan).unwrap();
    assert_eq!(policy.usage(), (0, 0));
}

fn write_zero_file(path: &Path, n: usize) {
    fs::write(path, vec![0u8; n]).unwrap();
}

/// Regression: POSIX empty TAR is recognized as uncompressed TAR.
#[test]
fn is_uncompressed_tar_posix_empty_1024_zeros() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.tar");
    {
        let mut f = File::create(&path).unwrap();
        ratarmount_formats_tar::write_tar_eof(&mut f).unwrap();
    }
    assert!(
        is_uncompressed_tar(&path).unwrap(),
        "1024-zero POSIX empty TAR"
    );
    assert!(
        !ratarmount_compress::looks_like_tar(&path).unwrap(),
        "looks_like_tar must stay false on 1024 zeros"
    );
}

#[test]
fn is_uncompressed_tar_gnu_empty_10240_zeros() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.tar");
    write_zero_file(&path, 10240);
    assert!(is_uncompressed_tar(&path).unwrap());
}

#[test]
fn is_uncompressed_tar_rejects_too_short_or_unaligned() {
    let dir = tempfile::tempdir().unwrap();
    for n in [0usize, 512, 1025] {
        let path = dir.path().join(format!("z{n}.tar"));
        write_zero_file(&path, n);
        assert!(
            !is_uncompressed_tar(&path).unwrap(),
            "{n}-byte zeros must not be an empty TAR"
        );
    }
}

#[test]
fn is_uncompressed_tar_rejects_over_10240_zero_head_tail_dirty_middle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dirty.tar");
    let mut buf = vec![0u8; 20 * 1024];
    buf[12 * 1024] = 1;
    fs::write(&path, &buf).unwrap();
    assert!(!is_uncompressed_tar(&path).unwrap());
}

#[test]
fn warn_large_zstd_window_1024_one_frame_does_not_warn() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.tar.zst");
    let mut eof = Vec::new();
    ratarmount_formats_tar::write_tar_eof(&mut eof).unwrap();
    let zst = ratarmount_compress::encode_zstd_frame(&eof, 3).unwrap();
    fs::write(&path, zst).unwrap();
    let map = scan_zstd_frames_path(&path).unwrap();
    assert_eq!(map.frames.len(), 1);
    assert_eq!(map.frames[0].uncompressed_size, 1024);
    assert!(!last_zstd_plain_needs_warn(map.frames[0].uncompressed_size));
}

#[test]
fn warn_large_zstd_window_last_frame_over_64mib_warns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.tar.zst");
    let plain = vec![0u8; (LAST_FRAME_WARN_BYTES as usize) + 1];
    let zst = ratarmount_compress::encode_zstd_frame(&plain, 3).unwrap();
    fs::write(&path, zst).unwrap();
    let map = scan_zstd_frames_path(&path).unwrap();
    assert_eq!(map.frames.len(), 1);
    assert!(map.frames[0].uncompressed_size > LAST_FRAME_WARN_BYTES);
    assert!(last_zstd_plain_needs_warn(map.frames[0].uncompressed_size));
}

fn write_sample_zip(path: &Path, members: &[(&str, &[u8], CompressionMethod)]) {
    let file = File::create(path).unwrap();
    let mut zw = ZipWriter::new(file);
    for (name, data, method) in members {
        let opts = SimpleFileOptions::default().compression_method(*method);
        zw.start_file(*name, opts).unwrap();
        zw.write_all(data).unwrap();
    }
    zw.finish().unwrap();
}

fn assert_committed_baseline(
    overlay: &Path,
    archive: &Path,
    info: &crate::overlay_meta::OverlayCreateInfo,
) {
    let meta = crate::OverlayMeta::read(overlay).unwrap().unwrap();
    let stamp = ratarmount_index::ArchiveDigestStamp::read(archive).unwrap();
    let digest = format!(
        "sha256:{}",
        ratarmount_index::sha256_hex(&fs::read(archive).unwrap())
    );
    assert_eq!(meta.base_digest(), Some(digest.as_str()));
    assert_eq!(meta.base_digest_kind(), Some("strong"));
    assert_eq!(meta.get("base_size"), Some(stamp.size.to_string().as_str()));
    assert_eq!(
        meta.get("base_mtime_ns"),
        Some(stamp.mtime_ns.to_string().as_str())
    );
    assert_eq!(
        meta.stack_digest(),
        Some(crate::overlay_meta::stack_digest(&digest, &[]).as_str())
    );
    assert!(meta.get("base_committed_at").is_some());
    assert!(meta.get("base_mismatch_forced_at").is_none());
    let conn = Connection::open(info.index_path.as_ref().unwrap()).unwrap();
    let cached: (String, String, String, String) = conn
        .query_row(
            "SELECT size, mtime_ns, inode, sha256 FROM overlay_base_digests",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        cached,
        (
            stamp.size.to_string(),
            stamp.mtime_ns.to_string(),
            stamp.inode.to_string(),
            digest[7..].to_owned()
        )
    );
    // Use the same default creation context as mount startup, with no override.
    drop(WriteOverlay::new_with_create_info_for_tests(Arc::new(NullBase), overlay, info).unwrap());
    fs::OpenOptions::new()
        .append(true)
        .open(archive)
        .unwrap()
        .write_all(b"external change")
        .unwrap();
    let error = WriteOverlay::new_with_create_info_for_tests(Arc::new(NullBase), overlay, info)
        .err()
        .expect("external archive change must be refused");
    assert!(error.to_string().contains("base mismatch"), "{error}");
}

fn commit_baseline_case(
    extension: &str,
    mode: CommitMode,
    live: bool,
    atomic: bool,
    manifest: bool,
) {
    if extension == "tar" && mode == CommitMode::Copy {
        if let Err(error) = ensure_gnu_tar() {
            eprintln!("skip: {error}");
            return;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join(format!("base.{extension}"));
    let members = [ustar_file("old", b"original")];
    match extension {
        "zip" => write_sample_zip(&archive, &[("old", b"original", CompressionMethod::Stored)]),
        "tar.zst" => fs::write(&archive, concat_zstd_frames(&[&pack_tar(&members)], true)).unwrap(),
        _ => fs::write(&archive, pack_tar(&members)).unwrap(),
    }
    let overlay = dir.path().join("overlay");
    let index = dir.path().join("custom-index.sqlite");
    Connection::open(&index)
        .unwrap()
        .execute_batch("CREATE TABLE files (name TEXT);")
        .unwrap();
    let info = crate::overlay_meta::OverlayCreateInfo {
        base_url: archive.to_str().unwrap().to_owned(),
        index_path: Some(index),
        ..Default::default()
    };
    let base = match extension {
        "tar" => open_uncompressed_tar_base(&archive, false),
        "tar.zst" => open_tar_zst_base(&archive, false),
        _ => Arc::new(NullBase) as Arc<dyn MountSource>,
    };
    let mut ov = WriteOverlay::new_with_create_info_for_tests(base, &overlay, &info).unwrap();
    ov.set_commit_mode(mode);
    fs::write(overlay.join("new"), b"new payload").unwrap();
    if live {
        assert!(ov
            .commit_live_idle(&archive, Duration::ZERO, |path| {
                Ok(if extension == "tar" {
                    open_uncompressed_tar_base(path, false)
                } else {
                    open_tar_zst_base(path, false)
                })
            })
            .unwrap());
        assert!(!overlay.join("new").exists());
    } else if atomic {
        assert!(ov.commit_atomic(&archive).unwrap());
    } else {
        drop(ov);
        let opts = CommitOverlayOptions {
            mode,
            manifest_hashes: manifest.then(|| "all".to_owned()),
            ..yes_commit_opts()
        };
        assert!(commit_overlay(&overlay, &archive, &opts).unwrap());
        assert_committed_baseline(&overlay, &archive, &info);
        return;
    }
    drop(ov);
    assert_committed_baseline(&overlay, &archive, &info);
}

/// Regression: offline TAR commits left the overlay bound to the old archive bytes.
#[test]
fn regression_commit_overlay_tar_refreshes_baseline() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        commit_baseline_case("tar", mode, false, false, false);
    }
    commit_baseline_case("tar", CommitMode::Copy, false, false, true);
}

/// Regression: zstd splice and append commits caused a mismatch on remount.
#[test]
fn regression_commit_overlay_tar_zst_refreshes_baseline() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        commit_baseline_case("tar.zst", mode, false, false, false);
    }
}

/// Regression: rebuilding ZIP left its recorded digest and size stale.
#[test]
fn regression_commit_overlay_zip_refreshes_baseline() {
    let _process_guard = ratarmount_index::test_process::spawning();
    commit_baseline_case("zip", CommitMode::Copy, false, false, false);
}

/// Regression: interval and on-exit commits required force-base-mismatch afterward.
#[test]
fn regression_live_commit_refreshes_baseline() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for extension in ["tar", "tar.zst"] {
        for mode in [CommitMode::Copy, CommitMode::Append] {
            commit_baseline_case(extension, mode, true, false, false);
            commit_baseline_case(extension, mode, false, true, false);
        }
    }
}

#[cfg(unix)]
mod archive_metadata_regressions {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::rc::Rc;

    struct FaultGuard;

    impl Drop for FaultGuard {
        fn drop(&mut self) {
            ratarmount_compress::commit_journal::fault::clear();
        }
    }

    fn assert_replaced(archive: &Path, before: &fs::Metadata) {
        let after = File::open(archive).unwrap().metadata().unwrap();
        assert_ne!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(after.mode() & 0o777, before.mode() & 0o777);
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
    }

    fn set_mode(archive: &Path, mode: u32) -> fs::Metadata {
        fs::set_permissions(archive, fs::Permissions::from_mode(mode)).unwrap();
        File::open(archive).unwrap().metadata().unwrap()
    }

    fn ordinary_copy(route: &str) {
        for extension in ["tar", "tar.zst"] {
            if extension == "tar" {
                if let Err(error) = ensure_gnu_tar() {
                    eprintln!("skip: {error}");
                    continue;
                }
            }
            for mode in [0o644, 0o640] {
                let dir = tempfile::tempdir().unwrap();
                let archive = dir.path().join(format!("base.{extension}"));
                let plain = pack_tar(&[ustar_file("old", b"original")]);
                fs::write(
                    &archive,
                    if extension == "tar" {
                        plain
                    } else {
                        concat_zstd_frames(&[&plain], true)
                    },
                )
                .unwrap();
                let before = set_mode(&archive, mode);
                let base = if extension == "tar" {
                    open_uncompressed_tar_base(&archive, false)
                } else {
                    open_tar_zst_base(&archive, false)
                };
                let overlay = dir.path().join("overlay");
                let mut ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
                ov.set_commit_mode(CommitMode::Copy);
                fs::write(overlay.join("new"), b"new payload").unwrap();
                match route {
                    "offline" => {
                        drop(ov);
                        assert!(commit_overlay(
                            &overlay,
                            &archive,
                            &CommitOverlayOptions {
                                mode: CommitMode::Copy,
                                ..yes_commit_opts()
                            },
                        )
                        .unwrap());
                    }
                    "idle" => assert!(ov
                        .commit_live_idle(&archive, Duration::ZERO, |path| {
                            Ok(if extension == "tar" {
                                open_uncompressed_tar_base(path, false)
                            } else {
                                open_tar_zst_base(path, false)
                            })
                        })
                        .unwrap()),
                    "atomic" => assert!(ov.commit_atomic(&archive).unwrap()),
                    _ => unreachable!(),
                }
                let reopened = if extension == "tar" {
                    open_uncompressed_tar_base(&archive, false)
                } else {
                    open_tar_zst_base(&archive, false)
                };
                assert_eq!(read_member(reopened.as_ref(), "/new"), b"new payload");
                assert_eq!(read_member(reopened.as_ref(), "/old"), b"original");
                assert_replaced(&archive, &before);
            }
        }
    }

    /// Regression: offline copy commits replaced 0644/0640 TAR and zstd archives with 0600 files.
    #[test]
    fn regression_235_archive_offline_copy_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        ordinary_copy("offline");
    }

    /// Regression: live idle copy publication discarded the TAR/zstd archive's mode.
    #[test]
    fn regression_235_archive_live_idle_copy_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        ordinary_copy("idle");
    }

    /// Regression: atomic copy publication discarded the TAR/zstd archive's mode.
    #[test]
    fn regression_235_archive_atomic_copy_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        ordinary_copy("atomic");
    }

    /// Regression: provenance direct TAR copy publication discarded the archive's mode.
    #[test]
    fn regression_235_archive_provenance_copy_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        for mode in [0o644, 0o640] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("base.tar");
            provenance_fixture(&archive, false);
            let before = set_mode(&archive, mode);
            let overlay = dir.path().join("overlay");
            let ov = WriteOverlay::new_for_tests(
                Arc::new(provenance_base(&archive, "utf-8").unwrap()),
                &overlay,
            )
            .unwrap();
            fs::write(overlay.join("new"), b"new payload").unwrap();
            drop(ov);
            assert!(commit_overlay(
                &overlay,
                &archive,
                &CommitOverlayOptions {
                    mode: CommitMode::Copy,
                    manifest_hashes: Some("new".into()),
                    ..yes_commit_opts()
                },
            )
            .unwrap());
            let reopened = provenance_base(&archive, "utf-8").unwrap();
            assert_eq!(read_member(&reopened, "/new"), b"new payload");
            assert_eq!(read_member(&reopened, "/trace"), b"training payload");
            assert_replaced(&archive, &before);
        }
    }

    /// Regression: provenance Auto's ENOSPC rollback/copy fallback published a 0600 TAR.
    #[test]
    fn regression_235_archive_provenance_auto_rollback_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        for mode in [0o644, 0o640] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("base.tar");
            fs::write(&archive, pack_tar(&[ustar_file("old", b"original")])).unwrap();
            let before = set_mode(&archive, mode);
            assert_eq!(before.nlink(), 1);
            let overlay = dir.path().join("overlay");
            let ov =
                WriteOverlay::new_for_tests(open_uncompressed_tar_base(&archive, false), &overlay)
                    .unwrap();
            fs::write(overlay.join("new"), b"new payload").unwrap();
            drop(ov);
            let injected = Rc::new(Cell::new(false));
            let rolled_back = Rc::new(Cell::new(false));
            let (fault_injected, fault_rolled_back) = (injected.clone(), rolled_back.clone());
            ratarmount_compress::commit_journal::fault::install(move |step| {
                if step == "archive write" && !fault_injected.replace(true) {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                if step == "rollback unlink" {
                    fault_rolled_back.set(true);
                }
                Ok(())
            });
            let _fault = FaultGuard;
            assert!(commit_overlay(
                &overlay,
                &archive,
                &CommitOverlayOptions {
                    mode: CommitMode::Auto,
                    manifest_hashes: Some("new".into()),
                    ..yes_commit_opts()
                },
            )
            .unwrap());
            assert!(
                injected.get(),
                "the adds-only Auto route must attempt append"
            );
            assert!(
                rolled_back.get(),
                "the failed append must roll back before copying"
            );
            let reopened = provenance_base(&archive, "utf-8").unwrap();
            assert_eq!(read_member(&reopened, "/new"), b"new payload");
            assert_eq!(read_member(&reopened, "/old"), b"original");
            assert_replaced(&archive, &before);
        }
    }

    /// Regression: ZIP rebuilding replaced the archive's 0644/0640 mode with 0600.
    #[test]
    fn regression_235_archive_zip_copy_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        for mode in [0o644, 0o640] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("base.zip");
            write_sample_zip(
                &archive,
                &[
                    ("old", b"original", CompressionMethod::Stored),
                    ("nested/keep", b"keep", CompressionMethod::Deflated),
                ],
            );
            let before = set_mode(&archive, mode);
            let overlay = dir.path().join("overlay");
            let ov = WriteOverlay::new_for_tests(Arc::new(NullBase), &overlay).unwrap();
            fs::write(overlay.join("new"), b"new payload").unwrap();
            drop(ov);
            assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).unwrap());
            let mut reopened = ZipArchive::new(File::open(&archive).unwrap()).unwrap();
            for (path, expected) in [
                ("new", &b"new payload"[..]),
                ("old", &b"original"[..]),
                ("nested/keep", &b"keep"[..]),
            ] {
                let mut bytes = Vec::new();
                reopened
                    .by_name(path)
                    .unwrap()
                    .read_to_end(&mut bytes)
                    .unwrap();
                assert_eq!(bytes, expected);
            }
            assert_replaced(&archive, &before);
        }
    }

    /// Regression: gzip/bzip2/xz recompression published private temporary permissions.
    #[test]
    fn regression_235_archive_recompress_modes() {
        for format in [
            CompressionFormat::Gzip,
            CompressionFormat::Bzip2,
            CompressionFormat::Xz,
        ] {
            for mode in [0o644, 0o640] {
                let dir = tempfile::tempdir().unwrap();
                let archive = dir.path().join("base.compressed");
                let plain = dir.path().join("new.tar");
                let expected = pack_tar(&[ustar_file("new", b"new payload")]);
                fs::write(&plain, &expected).unwrap();
                fs::write(&archive, b"old archive bytes").unwrap();
                let before = set_mode(&archive, mode);
                recompress_replace(
                    &plain,
                    &archive,
                    format,
                    &before,
                    &crate::journal_recovery::Rows::None,
                    &mut || Ok(()),
                )
                .unwrap();
                let file = File::open(&archive).unwrap();
                let mut decoder: Box<dyn Read> = match format {
                    CompressionFormat::Gzip => Box::new(flate2::read::MultiGzDecoder::new(file)),
                    CompressionFormat::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
                    CompressionFormat::Xz => Box::new(xz2::read::XzDecoder::new(file)),
                    _ => unreachable!(),
                };
                let mut decoded = Vec::new();
                decoder.read_to_end(&mut decoded).unwrap();
                assert_eq!(decoded, expected);
                assert_replaced(&archive, &before);
            }
        }
    }

    fn oversized_commit(fail_mode: bool) {
        for mode in [0o644, 0o640] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("base.tar.zst");
            let plain = pack_tar(&[ustar_file("old", b"original")]);
            fs::write(&archive, concat_zstd_frames(&[&plain], true)).unwrap();
            let before = set_mode(&archive, mode);
            assert_eq!(before.nlink(), 1);
            assert!(scan_zstd_frames_path(&archive)
                .unwrap()
                .seek_table
                .is_some());
            let old_bytes = fs::read(&archive).unwrap();
            let overlay = dir.path().join("overlay");
            let ov =
                WriteOverlay::new_for_tests(open_tar_zst_base(&archive, false), &overlay).unwrap();
            fs::write(overlay.join("new"), b"new payload").unwrap();
            drop(ov);
            let mode_attempted = Rc::new(Cell::new(false));
            let copy_opens = Rc::new(Cell::new(0));
            let (fault_mode_attempted, fault_copy_opens) =
                (mode_attempted.clone(), copy_opens.clone());
            ratarmount_compress::commit_journal::fault::install(move |step| {
                if step == "copy source open" {
                    fault_copy_opens.set(fault_copy_opens.get() + 1);
                }
                if step == "archive metadata mode"
                    && !fault_mode_attempted.replace(true)
                    && fail_mode
                {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(())
            });
            let _fault = FaultGuard;
            let _size_limit = ratarmount_compress::zstd_splice_seek_table_limit_for_test(0);
            let result = commit_overlay(
                &overlay,
                &archive,
                &CommitOverlayOptions {
                    mode: CommitMode::Auto,
                    ..yes_commit_opts()
                },
            );
            assert!(
                mode_attempted.get(),
                "the oversized publisher must restore mode"
            );
            assert_eq!(copy_opens.get(), 0, "Auto must not enter a copy fallback");
            if fail_mode {
                assert!(
                    result.is_err(),
                    "fchmod failure must abort commit: {result:?}"
                );
                let after = File::open(&archive).unwrap().metadata().unwrap();
                assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
                assert_eq!(after.mode() & 0o777, mode);
                assert_eq!(fs::read(&archive).unwrap(), old_bytes);
                assert!(overlay.join("new").exists());
            } else {
                assert!(result.unwrap());
                assert!(
                    scan_zstd_frames_path(&archive)
                        .unwrap()
                        .seek_table
                        .is_none(),
                    "forced overflow must drop the footer"
                );
                let reopened = open_tar_zst_base(&archive, false);
                assert_eq!(read_member(reopened.as_ref(), "/new"), b"new payload");
                assert_eq!(read_member(reopened.as_ref(), "/old"), b"original");
                assert_replaced(&archive, &before);
            }
        }
    }

    /// Regression: an oversized zstd append copy discarded the original archive's metadata.
    #[test]
    fn regression_235_archive_oversized_append_copy_modes() {
        let _process_guard = ratarmount_index::test_process::spawning();
        oversized_commit(false);
    }

    /// Regression: oversized zstd fchmod errors must abort rather than permit Auto copy fallback.
    #[test]
    fn regression_235_archive_oversized_append_mode_failure_no_fallback() {
        let _process_guard = ratarmount_index::test_process::spawning();
        oversized_commit(true);
    }
}

/// Re-run test `name` in a child whose cwd is `cwd` and whose `TMPDIR` does
/// not exist, so any scratch allocation in `$TMPDIR` fails (or, on a real
/// host, would land on another filesystem). `vars` carry absolute inputs.
#[cfg(unix)]
fn run_bare_name_child(name: &str, cwd: &Path, vars: &[(&str, &Path)]) {
    let mut cmd = StdCommand::new(std::env::current_exe().unwrap());
    cmd.env("RATARMOUNT_BARE_NAME_CHILD", "1")
        .env("TMPDIR", cwd.join("does-not-exist"))
        .current_dir(cwd)
        .args([name, "--exact", "--nocapture"]);
    for (k, v) in vars {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "child stdout: {}\nchild stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("running 1 test"),
        "child must have run the test"
    );
}

#[cfg(unix)]
fn in_bare_name_child() -> bool {
    std::env::var_os("RATARMOUNT_BARE_NAME_CHILD").is_some()
}

/// Regression: #134 `recompress_replace` on a bare relative `dest` staged
/// its temp file in `$TMPDIR`; `persist` then failed with EXDEV when
/// `$TMPDIR` was on another filesystem.
#[cfg(unix)]
#[test]
fn regression_134_recompress_replace_bare_name_stages_beside_dest() {
    let _process_guard = ratarmount_index::test_process::spawning();
    if in_bare_name_child() {
        let plain = PathBuf::from(std::env::var_os("RM134_PLAIN").unwrap());
        for (dest, fmt) in [
            ("t.tar.gz", CompressionFormat::Gzip),
            ("t.tar.bz2", CompressionFormat::Bzip2),
        ] {
            // The replace is gated on the stamp of an existing `dest`.
            fs::write(dest, b"old").unwrap();
            let source = fs::metadata(dest).unwrap();
            recompress_replace(
                &plain,
                Path::new(dest),
                fmt,
                &source,
                &crate::journal_recovery::Rows::None,
                &mut || Ok(()),
            )
            .unwrap_or_else(|e| panic!("{dest}: {e}"));
            assert!(fs::metadata(dest).unwrap().len() > 0);
        }
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.tar");
    fs::write(&plain, vec![0u8; 10240]).unwrap();
    run_bare_name_child(
        "write_overlay::tests::regression_134_recompress_replace_bare_name_stages_beside_dest",
        dir.path(),
        &[("RM134_PLAIN", &plain)],
    );
    assert!(dir.path().join("t.tar.gz").is_file());
    assert!(dir.path().join("t.tar.bz2").is_file());
}

/// Regression: #134 ZIP `--commit-overlay` of a bare relative `t.zip`
/// staged the rebuilt ZIP in `$TMPDIR` (EXDEV on `persist`).
#[cfg(unix)]
#[test]
fn regression_134_commit_overlay_zip_bare_name_stages_beside_dest() {
    let _process_guard = ratarmount_index::test_process::spawning();
    if in_bare_name_child() {
        let overlay = PathBuf::from(std::env::var_os("RM134_OVERLAY").unwrap());
        let opts = CommitOverlayOptions {
            yes: true,
            debug: 0,
            ..Default::default()
        };
        commit_overlay(&overlay, Path::new("t.zip"), &opts).expect("commit_overlay bare zip");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("t.zip");
    write_sample_zip(
        &zip_path,
        &[("old.txt", b"old zip\n", CompressionMethod::Stored)],
    );
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    {
        let base = Arc::new(NullBase) as Arc<dyn MountSource>;
        let _ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        fs::write(overlay.join("new.txt"), b"hello bare zip\n").unwrap();
    }
    run_bare_name_child(
        "write_overlay::tests::regression_134_commit_overlay_zip_bare_name_stages_beside_dest",
        dir.path(),
        &[("RM134_OVERLAY", &overlay)],
    );
    let mut archive = ZipArchive::new(File::open(&zip_path).unwrap()).unwrap();
    let mut body = String::new();
    archive
        .by_name("new.txt")
        .unwrap()
        .read_to_string(&mut body)
        .unwrap();
    assert_eq!(body, "hello bare zip\n");
}

/// Regression: ZIP --commit-overlay add file (full rebuild) → reopen list/read.
/// Symptom: commit-overlay rejected non-TAR archives (upstream #154).
#[test]
fn commit_overlay_zip_add_file() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("a.zip");
    write_sample_zip(
        &zip_path,
        &[
            ("old.txt", b"old zip\n", CompressionMethod::Stored),
            ("nested/keep.txt", b"keep me\n", CompressionMethod::Deflated),
        ],
    );

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let base = Arc::new(NullBase) as Arc<dyn MountSource>;
    {
        let _ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        fs::write(overlay.join("new.txt"), b"hello zip commit\n").unwrap();
    }

    let opts = CommitOverlayOptions {
        yes: true,
        debug: 0,
        ..Default::default()
    };
    commit_overlay(&overlay, &zip_path, &opts).expect("commit_overlay zip");

    // Still a ZIP after commit
    let magic = fs::read(&zip_path).unwrap();
    assert!(
        magic.len() >= 4 && &magic[..2] == b"PK",
        "archive should remain ZIP after commit"
    );

    let file = File::open(&zip_path).unwrap();
    let mut archive = ZipArchive::new(file).unwrap();
    let names: Vec<String> = (0..archive.len())
        .filter_map(|i| archive.name_for_index(i).map(|s| s.to_string()))
        .collect();
    assert!(
        names
            .iter()
            .any(|n| normalize_archive_rel_path(n) == "old.txt"),
        "zip listing: {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| normalize_archive_rel_path(n) == "nested/keep.txt"),
        "zip listing: {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| normalize_archive_rel_path(n) == "new.txt"),
        "zip listing: {names:?}"
    );

    // Read overlay-added content
    {
        let mut f = archive.by_name("new.txt").unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).unwrap();
        assert_eq!(body, "hello zip commit\n");
    }
    // Unchanged stored member still readable
    {
        let mut f = archive.by_name("old.txt").unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).unwrap();
        assert_eq!(body, "old zip\n");
    }
    // Unchanged deflated member still readable
    {
        let mut f = archive.by_name("nested/keep.txt").unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).unwrap();
        assert_eq!(body, "keep me\n");
    }
}

/// Regression: ZIP commit replaces existing member and honors DB delete.
#[test]
fn commit_overlay_zip_replace_and_delete() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("b.zip");
    write_sample_zip(
        &zip_path,
        &[
            ("keep.txt", b"keep\n", CompressionMethod::Stored),
            ("gone.txt", b"remove me\n", CompressionMethod::Stored),
            ("mut.txt", b"old mut\n", CompressionMethod::Deflated),
        ],
    );

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let base = Arc::new(NullBase) as Arc<dyn MountSource>;
    {
        let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        // Replace mut.txt via overlay file (also marks delete+append on commit walk)
        fs::write(overlay.join("mut.txt"), b"new mut\n").unwrap();
        // Delete gone.txt in overlay DB (base would have had it)
        // NullBase has no files; insert deleted row directly to simulate unlink of base path.
        {
            let db = ov.db.lock().expect("db");
            db.execute(
                r#"INSERT OR REPLACE INTO "files" (path,name,deleted) VALUES ('','gone.txt',1)"#,
                [],
            )
            .unwrap();
        }
        // Drop overlay so exclusive SQLite lock is released before commit.
        drop(ov);
    }

    let opts = CommitOverlayOptions {
        yes: true,
        debug: 0,
        ..Default::default()
    };
    commit_overlay(&overlay, &zip_path, &opts).expect("commit_overlay zip replace/delete");

    let file = File::open(&zip_path).unwrap();
    let mut archive = ZipArchive::new(file).unwrap();
    let names: Vec<String> = (0..archive.len())
        .filter_map(|i| archive.name_for_index(i).map(|s| s.to_string()))
        .collect();
    assert!(
        names
            .iter()
            .any(|n| normalize_archive_rel_path(n) == "keep.txt"),
        "{names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| normalize_archive_rel_path(n) == "gone.txt"),
        "gone.txt should be deleted: {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| normalize_archive_rel_path(n) == "mut.txt"),
        "{names:?}"
    );
    let mut f = archive.by_name("mut.txt").unwrap();
    let mut body = String::new();
    f.read_to_string(&mut body).unwrap();
    assert_eq!(body, "new mut\n");
}

#[test]
fn is_zip_archive_detects_pk_magic() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("c.zip");
    write_sample_zip(&zip_path, &[("x", b"y", CompressionMethod::Stored)]);
    assert!(is_zip_archive(&zip_path).unwrap());

    let tarish = dir.path().join("not-a-zip.bin");
    fs::write(&tarish, b"ustar is not here but also not PK").unwrap();
    assert!(!is_zip_archive(&tarish).unwrap());
}

#[test]
fn commit_overlay_add_file() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("data");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("old.txt"), b"old\n").unwrap();
    let tar = dir.path().join("a.tar");
    let st = StdCommand::new("tar")
        .args(["-cf"])
        .arg(&tar)
        .arg("-C")
        .arg(&src)
        .arg("old.txt")
        .status()
        .unwrap();
    assert!(st.success());

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    // Create hidden DB so schema exists (optional for append-only)
    let base = Arc::new(NullBase) as Arc<dyn MountSource>;
    {
        let _ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        fs::write(overlay.join("new.txt"), b"hello commit\n").unwrap();
        // Drop overlay so exclusive SQLite lock is released before commit.
    }

    let opts = CommitOverlayOptions {
        yes: true,
        debug: 0,
        ..Default::default()
    };
    match commit_overlay(&overlay, &tar, &opts) {
        Ok(_) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        Err(e) => panic!("commit_overlay: {e}"),
    }

    let list = StdCommand::new("tar")
        .args(["-tf"])
        .arg(&tar)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("new.txt"), "tar listing: {text}");
    assert!(text.contains("old.txt"), "tar listing: {text}");
}

#[test]
fn commit_overlay_add_file_tar_gz() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("data");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("old.txt"), b"old gz\n").unwrap();
    let tgz = dir.path().join("a.tar.gz");
    let st = StdCommand::new("tar")
        .args(["-czf"])
        .arg(&tgz)
        .arg("-C")
        .arg(&src)
        .arg("old.txt")
        .status()
        .unwrap();
    assert!(st.success());

    // Sanity: starts with gzip magic
    let magic = fs::read(&tgz).unwrap();
    assert!(magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b);

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let base = Arc::new(NullBase) as Arc<dyn MountSource>;
    {
        let _ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        fs::write(overlay.join("new.txt"), b"hello gzip commit\n").unwrap();
    }

    let opts = CommitOverlayOptions {
        yes: true,
        debug: 0,
        ..Default::default()
    };
    match commit_overlay(&overlay, &tgz, &opts) {
        Ok(_) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        Err(e) => panic!("commit_overlay tar.gz: {e}"),
    }

    // Still gzip-compressed after commit
    let magic = fs::read(&tgz).unwrap();
    assert!(
        magic.len() >= 2 && magic[0] == 0x1f && magic[1] == 0x8b,
        "archive should remain gzip after commit"
    );

    // List via tar -tzf (or gunzip | tar if needed)
    let list = StdCommand::new("tar")
        .args(["-tzf"])
        .arg(&tgz)
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "tar -tzf failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("new.txt"), "tar.gz listing: {text}");
    assert!(text.contains("old.txt"), "tar.gz listing: {text}");

    // Extract new.txt and verify content
    let extract = dir.path().join("out");
    fs::create_dir_all(&extract).unwrap();
    let st = StdCommand::new("tar")
        .args(["-xzf"])
        .arg(&tgz)
        .arg("-C")
        .arg(&extract)
        .arg("new.txt")
        .status()
        .unwrap();
    assert!(st.success());
    let body = fs::read_to_string(extract.join("new.txt")).unwrap();
    assert_eq!(body, "hello gzip commit\n");
}

/// Regression: offline append must not bless a stale prefix index with fresh tarstats.
#[test]
fn commit_overlay_append_invalidates_stale_sidecar() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for zstd in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(if zstd { "a.tar.zst" } else { "a.tar" });
        append_fixture(&archive, zstd);
        let sidecar = append_index(&archive, zstd);
        if zstd {
            write_split_tar_zst(
                &archive,
                &[ustar_file("prefix", b"changed")],
                &[ustar_file("last", b"last")],
                true,
            );
        } else {
            fs::write(
                &archive,
                pack_tar(&[
                    ustar_file("prefix", b"changed"),
                    ustar_file("last", b"last"),
                ]),
            )
            .unwrap();
        }
        let root = dir.path().join("ov");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("new"), b"new contents").unwrap();
        assert!(commit_overlay(
            &root,
            &archive,
            &CommitOverlayOptions {
                mode: CommitMode::Append,
                ..yes_commit_opts()
            }
        )
        .unwrap());
        assert!(
            !sidecar.exists(),
            "stale index must be invalidated before patching"
        );
        let base = if zstd {
            open_tar_zst_base(&archive, false)
        } else {
            open_uncompressed_tar_base(&archive, false)
        };
        assert_eq!(read_member(base.as_ref(), "/prefix"), b"changed");
        assert_eq!(read_member(base.as_ref(), "/last"), b"last");
        assert_eq!(read_member(base.as_ref(), "/new"), b"new contents");
    }
}

/// Regression: #261 GNU copy commits left a warm sidecar usable when archive
/// size, whole-second mtime and edge hashes survived a rename plus a small add.
#[test]
fn regression_261_gnu_copy_commit_removes_stale_sidecar_when_edges_match() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for compressed_sidecar in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        let large = vec![0x5a; 512 * 1024];
        let mut tar = pack_tar(&[
            ustar_file("prefix.txt", b"untouched prefix\n"),
            ustar_file("old.bin", &large),
        ]);
        // GNU tar writes 20-block records. Leave room in the last record for
        // the small addition so deleting and renaming the large member can
        // preserve the archive's size and both 512-byte edge samples.
        const RECORD_SIZE: usize = 20 * 512;
        tar.resize(tar.len().div_ceil(RECORD_SIZE) * RECORD_SIZE, 0);
        fs::write(&archive, tar).unwrap();
        let before_len = fs::metadata(&archive).unwrap().len();
        assert!(before_len > ratarmount_index::TARSTATS_FULL_HASH_MAX);
        let before_edges = ratarmount_index::archive_edge_hashes(&archive).unwrap();
        let sidecar = append_index(&archive, false);
        let saved_sidecar = dir.path().join("old.index.sqlite");
        fs::copy(&sidecar, &saved_sidecar).unwrap();

        let overlay = dir.path().join("ov");
        let ov = overlay_with_base(open_uncompressed_tar_base(&archive, false), &overlay);
        ov.rename("/old.bin", "/renamed.bin").unwrap();
        fs::write(overlay.join("added.txt"), b"small addition\n").unwrap();
        drop(ov);
        let plan = collect_overlay_commit_plan(&overlay).unwrap();
        assert!(plan.deleted_paths.contains("old.bin"));
        assert!(!plan.has_metadata_changes(), "must exercise GNU TAR copy");

        if compressed_sidecar {
            // A compressed sibling must be unlinked at its original path,
            // without resolving it into a decompressed temporary index.
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder
                .write_all(&fs::read(&saved_sidecar).unwrap())
                .unwrap();
            fs::write(&sidecar, encoder.finish().unwrap()).unwrap();
        }
        let companions: Vec<_> = ["-wal", "-shm", "-journal"]
            .into_iter()
            .map(|suffix| {
                let mut path = sidecar.clone().into_os_string();
                path.push(suffix);
                PathBuf::from(path)
            })
            .collect();
        for path in &companions {
            fs::write(path, b"stale SQLite companion").unwrap();
        }

        match commit_overlay(&overlay, &archive, &yes_commit_opts()) {
            Ok(true) => {}
            Err(e) if soft_skip_gnu_tar_commit(&e) => {
                eprintln!("skip: {e}");
                return;
            }
            other => {
                panic!("GNU TAR copy commit (compressed_sidecar={compressed_sidecar}): {other:?}")
            }
        }
        assert!(
            !ratarmount_index::default_index_path(&archive).exists(),
            "GNU TAR copy commit left a stale sibling index"
        );
        for path in &companions {
            assert!(!path.exists(), "stale companion {}", path.display());
        }

        let after_len = fs::metadata(&archive).unwrap().len();
        let after_edges = ratarmount_index::archive_edge_hashes(&archive).unwrap();
        if before_len == after_len && before_edges == after_edges {
            let stale = SqliteIndex::open_read_only(&saved_sidecar).unwrap();
            let stored = stale.tarstats().unwrap().unwrap();
            assert!(stored.full_sha256.is_none());
            let mtime = std::time::UNIX_EPOCH
                + Duration::new(
                    stored.st_mtime.try_into().unwrap(),
                    stored.st_mtime_ns.unwrap().try_into().unwrap(),
                );
            File::options()
                .write(true)
                .open(&archive)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(mtime))
                .unwrap();
            stale.check_tarstats_matches_archive(&archive).unwrap();
        } else {
            eprintln!(
                "skip: fingerprint collision pin: host GNU tar changed size or edges \
                 ({before_len} -> {after_len} bytes)"
            );
        }

        let base = open_uncompressed_tar_base(&archive, false);
        assert_eq!(
            read_member(base.as_ref(), "/prefix.txt"),
            b"untouched prefix\n"
        );
        assert!(base.lookup("/old.bin", 0).is_none());
        assert_eq!(read_member(base.as_ref(), "/renamed.bin"), large);
        assert_eq!(
            read_member(base.as_ref(), "/added.txt"),
            b"small addition\n"
        );
    }
}

fn run_263_xdg_child(test_name: &str) -> bool {
    if std::env::var_os("RATARMOUNT_TEST_263_XDG_CHILD").is_some() {
        return false;
    }
    let dir = tempfile::tempdir().unwrap();
    let xdg = dir.path().join("xdg");
    fs::create_dir_all(xdg.join("ratarmount")).unwrap();
    let out = StdCommand::new(std::env::current_exe().unwrap())
        .env("RATARMOUNT_TEST_263_XDG_CHILD", "1")
        .env("XDG_CACHE_HOME", &xdg)
        .args([test_name, "--exact", "--nocapture"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "child stdout: {}\nchild stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("running 1 test"));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    true
}

/// Regression: #263 a stale XDG index survived GNU copy publication and served
/// the pre-commit tree when only the archive's mtime nanoseconds changed.
#[test]
fn regression_263_gnu_copy_commit_stale_xdg_index_rejected_on_warm_open() {
    let _process_guard = ratarmount_index::test_process::spawning();
    if run_263_xdg_child(
        "write_overlay::tests::regression_263_gnu_copy_commit_stale_xdg_index_rejected_on_warm_open",
    ) {
        return;
    }
    if let Err(e) = ensure_gnu_tar() {
        eprintln!("skip: {e}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    let large = vec![0x5a; 512 * 1024];
    let mut tar = pack_tar(&[
        ustar_file("prefix.txt", b"untouched prefix\n"),
        ustar_file("old.bin", &large),
    ]);
    const RECORD_SIZE: usize = 20 * 512;
    tar.resize(tar.len().div_ceil(RECORD_SIZE) * RECORD_SIZE, 0);
    fs::write(&archive, tar).unwrap();
    let sidecar = append_index(&archive, false);
    let saved_index = fs::read(&sidecar).unwrap();
    let stored = SqliteIndex::open_read_only(&sidecar)
        .unwrap()
        .tarstats()
        .unwrap()
        .unwrap();
    assert!(stored.st_size > ratarmount_index::TARSTATS_FULL_HASH_MAX);
    assert!(stored.full_sha256.is_none());
    let xdg_folder = PathBuf::from(std::env::var_os("XDG_CACHE_HOME").unwrap()).join("ratarmount");
    let xdg_index = ratarmount_index::possible_index_paths(
        &archive,
        &ratarmount_index::default_index_folders(),
    )
    .into_iter()
    .find(|path| path.parent() == Some(xdg_folder.as_path()))
    .expect("existing XDG_CACHE_HOME must be a default lookup folder");
    fs::create_dir_all(&xdg_folder).unwrap();
    fs::write(&xdg_index, &saved_index).unwrap();
    assert!(append_warm_open(&archive, false, &xdg_index)
        .lookup("/old.bin", 0)
        .is_some());
    let companions: Vec<_> = ["-wal", "-shm", "-journal"]
        .into_iter()
        .map(|suffix| {
            let mut path = xdg_index.clone().into_os_string();
            path.push(suffix);
            let path = PathBuf::from(path);
            fs::write(&path, b"stale SQLite companion").unwrap();
            path
        })
        .collect();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&archive, false), &overlay);
    ov.rename("/old.bin", "/renamed.bin").unwrap();
    fs::write(overlay.join("added.txt"), b"small addition\n").unwrap();
    drop(ov);
    assert!(!collect_overlay_commit_plan(&overlay)
        .unwrap()
        .has_metadata_changes());
    assert!(commit_overlay(
        &overlay,
        &archive,
        &CommitOverlayOptions {
            mode: CommitMode::Copy,
            ..yes_commit_opts()
        }
    )
    .unwrap());
    assert!(
        !sidecar.exists(),
        "stale sibling index survived publication"
    );
    assert!(!xdg_index.exists(), "stale XDG index survived publication");
    for path in &companions {
        assert!(!path.exists(), "stale companion {}", path.display());
    }
    let (prefix, suffix) = ratarmount_index::archive_edge_hashes(&archive).unwrap();
    if fs::metadata(&archive).unwrap().len() != stored.st_size
        || Some(prefix) != stored.prefix512_sha256
        || Some(suffix) != stored.suffix512_sha256
    {
        eprintln!("skip: same-second collision pin: host GNU tar changed size or edges");
        return;
    }

    // Simulate a stale cache reappearing after publication.
    fs::write(&xdg_index, saved_index).unwrap();
    let other_ns = (stored.st_mtime_ns.unwrap() + 500_000_000) % 1_000_000_000;
    let mtime =
        std::time::UNIX_EPOCH + Duration::new(stored.st_mtime.try_into().unwrap(), other_ns as u32);
    File::options()
        .write(true)
        .open(&archive)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    let actual = ratarmount_index::tar_stats_from_metadata(&fs::metadata(&archive).unwrap());
    assert_eq!(actual.st_mtime, stored.st_mtime);
    assert_ne!(actual.st_mtime_ns, stored.st_mtime_ns);
    let stale = SqliteIndex::open_read_only(&xdg_index).unwrap();
    let err = stale.check_tarstats_matches_archive(&archive).unwrap_err();
    assert!(
        matches!(err, ratarmount_index::IndexError::Mismatch(ref msg) if msg.contains("mtime_ns")),
        "{err}"
    );
    drop(stale);
    match SqliteIndexedTar::open_with_existing_index(
        &archive,
        &archive,
        &xdg_index,
        OpenOptions::default(),
        &mut None,
    ) {
        Err(ratarmount_formats_tar::TarError::Index(ratarmount_index::IndexError::Mismatch(
            msg,
        ))) => {
            assert!(msg.contains("mtime_ns"), "{msg}");
        }
        Err(e) => panic!("unexpected warm-open error: {e}"),
        Ok(_) => panic!("warm open accepted the stale XDG index"),
    }
    SqliteIndexedTar::create_index(
        &archive,
        &archive,
        Some(&xdg_index),
        &OpenOptions {
            write_index: true,
            index_minimum_file_count: 0,
            ..OpenOptions::default()
        },
        "test",
        &mut None,
    )
    .unwrap();
    let base = append_warm_open(&archive, false, &xdg_index);
    assert!(base.lookup("/old.bin", 0).is_none());
    assert_eq!(
        read_member(base.as_ref(), "/prefix.txt"),
        b"untouched prefix\n"
    );
    assert_eq!(read_member(base.as_ref(), "/renamed.bin"), large);
    assert_eq!(
        read_member(base.as_ref(), "/added.txt"),
        b"small addition\n"
    );
}

/// Regression: #263 flattened cache names exceeding NAME_MAX cannot be usable
/// indexes and must not prevent an offline GNU copy commit from publishing.
#[cfg(unix)]
#[test]
fn regression_263_gnu_copy_commit_skips_overlong_lookup_names() {
    let _process_guard = ratarmount_index::test_process::spawning();
    if run_263_xdg_child(
        "write_overlay::tests::regression_263_gnu_copy_commit_skips_overlong_lookup_names",
    ) {
        return;
    }
    if let Err(e) = ensure_gnu_tar() {
        eprintln!("skip: {e}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut parent = dir.path().to_path_buf();
    for _ in 0..4 {
        parent.push("archive-parent-".repeat(5));
    }
    fs::create_dir_all(&parent).unwrap();
    let archive = parent.join("base.tar");
    fs::write(&archive, pack_tar(&[ustar_file("old", b"original")])).unwrap();
    let sidecar = append_index(&archive, false);
    let mut overlong_candidates = 0;
    for path in
        ratarmount_index::possible_index_paths(&archive, &ratarmount_index::default_index_folders())
    {
        if path != sidecar && path.parent().is_some_and(Path::is_dir) {
            assert_eq!(
                fs::metadata(&path).unwrap_err().raw_os_error(),
                Some(libc::ENAMETOOLONG),
                "{}",
                path.display()
            );
            overlong_candidates += 1;
        }
    }
    assert!(overlong_candidates > 0, "isolated XDG cache must exist");
    let overlay = dir.path().join("ov");
    fs::create_dir(&overlay).unwrap();
    fs::write(overlay.join("added"), b"new contents").unwrap();
    assert!(commit_overlay(
        &overlay,
        &archive,
        &CommitOverlayOptions {
            mode: CommitMode::Copy,
            ..yes_commit_opts()
        }
    )
    .unwrap());
    assert!(!sidecar.exists());
    let fresh = append_index(&archive, false);
    let base = append_warm_open(&archive, false, &fresh);
    assert_eq!(read_member(base.as_ref(), "/old"), b"original");
    assert_eq!(read_member(base.as_ref(), "/added"), b"new contents");
}

/// Regression: successful append followed by reopen failure must refuse stale reads.
#[test]
fn live_commit_append_reopen_failure_refuses_base_reads() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for zstd in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(if zstd { "a.tar.zst" } else { "a.tar" });
        append_fixture(&archive, zstd);
        let base = if zstd {
            open_tar_zst_base(&archive, false)
        } else {
            open_uncompressed_tar_base(&archive, false)
        };
        let old = base.lookup("/last", 0).unwrap();
        let mut ov = WriteOverlay::new_for_tests(base, dir.path().join("ov")).unwrap();
        ov.set_commit_mode(CommitMode::Append);
        fs::write(ov.root().join("new"), b"new").unwrap();
        assert!(ov
            .commit_live(&archive, |_| Err(OverlayError::Msg("reopen failed".into())))
            .is_err());
        assert!(ov.interval_disabled());
        assert!(ov.content_generation() > 0);
        assert!(ov.open(&old, 0).is_err());
        assert!(ov.root().join("new").exists());
    }
}

/// Regression (R7-B3): a `--commit-manifest` (provenance) append whose
/// baseline restamp fails after the splice returned `Committed` without the
/// ordinary append branches' handling: the interval stayed on and the
/// mounted source kept serving the pre-splice frame map over the new bytes.
#[cfg(unix)]
#[test]
fn regression_provenance_append_committed_refuses_stale_frame_map() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar.zst");
    append_fixture(&archive, true);
    let base = open_tar_zst_base(&archive, false);
    let old = base.lookup("/last", 0).unwrap();
    let mut ov = WriteOverlay::new_for_tests(base, dir.path().join("ov")).unwrap();
    ov.set_commit_mode(CommitMode::Append);
    ov.set_manifest_hashes(Some("new".into()));
    fs::write(ov.root().join("new"), b"new").unwrap();
    // An open transaction on the mount's connection makes the restamp's
    // BEGIN IMMEDIATE fail after the splice.
    ov.db.lock().unwrap().execute_batch("BEGIN").unwrap();
    let err = ov
        .commit_live(&archive, |_| panic!("a committed splice must not reopen"))
        .unwrap_err();
    assert!(matches!(err, OverlayError::Committed(_)), "{err}");
    assert!(ov.interval_disabled(), "interval commits stay enabled");
    assert!(
        ov.open(&old, 0).is_err(),
        "stale pre-splice frame map still served"
    );
}

/// Regression: recovery of a failed append keeps the old live index readable.
#[cfg(unix)]
#[test]
fn live_commit_append_failure_recovers_before_next_tick() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar");
    let (_, last) = append_fixture(&archive, false);
    let base = open_uncompressed_tar_base(&archive, false);
    let ov = WriteOverlay::new_for_tests(base, dir.path().join("ov")).unwrap();
    let offset = fs::metadata(&archive).unwrap().len() - 1024;
    let mut suffix = tempfile::tempfile().unwrap();
    suffix.write_all(b"partial new member").unwrap();
    assert!(
        ratarmount_compress::commit_journal::replace_suffix_with_hook(
            &archive,
            offset,
            &mut suffix,
            &mut |step| {
                if step == "archive write" {
                    Err(io::Error::from_raw_os_error(libc::ENOSPC))
                } else {
                    Ok(())
                }
            },
        )
        .is_err()
    );
    ov.recover_member_journal(&archive).unwrap();
    assert!(!ov.interval_disabled());
    assert_eq!(read_member(&ov, "/last"), last);
}

/// Regression: failed rollback must refuse base reads instead of serving torn bytes.
#[cfg(unix)]
#[test]
fn live_commit_append_recovery_failure_refuses_base_reads() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar");
    append_fixture(&archive, false);
    let base = open_uncompressed_tar_base(&archive, false);
    let old = base.lookup("/last", 0).unwrap();
    let ov = WriteOverlay::new_for_tests(base, dir.path().join("ov")).unwrap();
    let mut suffix = tempfile::tempfile().unwrap();
    suffix.write_all(b"new").unwrap();
    assert!(
        ratarmount_compress::commit_journal::replace_suffix_with_hook(
            &archive,
            512,
            &mut suffix,
            &mut |step| {
                if step == "archive truncate" {
                    Err(io::Error::other("crash"))
                } else {
                    Ok(())
                }
            },
        )
        .is_err()
    );
    File::options()
        .append(true)
        .open(&archive)
        .unwrap()
        .write_all(b"unrelated bytes")
        .unwrap();
    assert!(ov
        .commit_live(&archive, |_| panic!("must refuse recovery"))
        .is_err());
    assert!(ov.interval_disabled());
    assert!(ov.open(&old, 0).is_err());
}

/// Regression: a touch during suffix staging must refuse and retry, in
/// `append` and in `auto` alike. R7-D1: `auto` used to copy the touched
/// file, a file the commit gate never judged; the archive changed since
/// the gate, so no copy runs and the next commit appends in place.
#[cfg(unix)]
#[test]
fn live_commit_append_stale_preparation_retries_without_a_copy() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::fs::MetadataExt;
    for mode in [CommitMode::Append, CommitMode::Auto] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        append_fixture(&archive, false);
        let before = fs::metadata(&archive).unwrap().ino();
        let mut ov = WriteOverlay::new_for_tests(
            open_uncompressed_tar_base(&archive, false),
            dir.path().join("ov"),
        )
        .unwrap();
        ov.set_commit_mode(mode);
        fs::write(ov.root().join("new"), b"new").unwrap();
        APPEND_PREPARE_TOUCH.set(true);
        let result = ov.commit_live(&archive, |p| Ok(open_uncompressed_tar_base(p, false)));
        assert!(!ov.interval_disabled(), "{mode:?}");
        assert!(result.is_err(), "{mode:?}");
        assert_eq!(before, fs::metadata(&archive).unwrap().ino(), "{mode:?}");
        assert!(ov
            .commit_live(&archive, |p| Ok(open_uncompressed_tar_base(p, false)))
            .unwrap());
        assert_eq!(before, fs::metadata(&archive).unwrap().ino(), "{mode:?}");
        assert_eq!(read_member(&ov, "/new"), b"new");
    }
}

/// Regression: trailing garbage rejected during append preparation must not disable ticks.
#[test]
fn live_commit_append_checksum_error_keeps_interval_enabled() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar");
    append_fixture(&archive, false);
    let good = fs::read(&archive).unwrap();
    let mut ov = WriteOverlay::new_for_tests(
        open_uncompressed_tar_base(&archive, false),
        dir.path().join("ov"),
    )
    .unwrap();
    ov.set_commit_mode(CommitMode::Append);
    fs::write(ov.root().join("new"), b"new").unwrap();
    File::options()
        .append(true)
        .open(&archive)
        .unwrap()
        .write_all(&[0x37; 512])
        .unwrap();
    assert!(ov
        .commit_live(&archive, |_| panic!("invalid append must not reopen"))
        .is_err());
    assert!(!ov.interval_disabled());
    fs::write(&archive, good).unwrap();
    assert!(ov
        .commit_live(&archive, |p| Ok(open_uncompressed_tar_base(p, false)))
        .unwrap());
    assert_eq!(read_member(&ov, "/new"), b"new");
}

fn append_fixture(path: &Path, zstd: bool) -> (Vec<u8>, Vec<u8>) {
    let mut seed = 42u32;
    let prefix: Vec<_> = (0..2 * 1024 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    let last = vec![0; 8192];
    if zstd {
        write_split_tar_zst(
            path,
            &[ustar_file("prefix", &prefix)],
            &[ustar_file("last", &last)],
            true,
        );
    } else {
        fs::write(
            path,
            pack_tar(&[ustar_file("prefix", &prefix), ustar_file("last", &last)]),
        )
        .unwrap();
    }
    (prefix, last)
}

fn append_index(path: &Path, zstd: bool) -> PathBuf {
    let sidecar = ratarmount_index::default_index_path(path);
    let opts = OpenOptions {
        write_index: true,
        index_minimum_file_count: 0,
        ..OpenOptions::default()
    };
    if zstd {
        SqliteIndexedTar::create_index_body(
            path,
            open_seekable_zstd(path).unwrap(),
            Some(&sidecar),
            &opts,
            "test",
        )
        .unwrap();
    } else {
        SqliteIndexedTar::create_index(path, path, Some(&sidecar), &opts, "test", &mut None)
            .unwrap();
    }
    sidecar
}

fn append_warm_open(path: &Path, zstd: bool, sidecar: &Path) -> Arc<dyn MountSource> {
    SqliteIndex::open_read_only(sidecar)
        .unwrap()
        .check_tarstats_matches_archive(path)
        .unwrap();
    if zstd {
        Arc::new(
            SqliteIndexedTar::open_with_existing_index_body(
                path,
                open_seekable_zstd(path).unwrap(),
                sidecar,
                OpenOptions::default(),
            )
            .unwrap(),
        )
    } else {
        Arc::new(
            SqliteIndexedTar::open_with_existing_index(
                path,
                path,
                sidecar,
                OpenOptions::default(),
                &mut None,
            )
            .unwrap(),
        )
    }
}

/// Regression: adds-only interval commits copied the entire archive and inode.
#[test]
fn live_commit_append_inode_space_sidecar_and_copy_content() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::fs::MetadataExt;
    if let Err(e) = ensure_gnu_tar() {
        eprintln!("skip: {e}");
        return;
    }
    for zstd in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(if zstd { "a.tar.zst" } else { "a.tar" });
        let (prefix, last) = append_fixture(&archive, zstd);
        let copy = dir
            .path()
            .join(if zstd { "copy.tar.zst" } else { "copy.tar" });
        fs::copy(&archive, &copy).unwrap();
        let sidecar = append_index(&archive, zstd);
        let base = append_warm_open(&archive, zstd, &sidecar);
        let root = dir.path().join("overlay");
        let mut ov = overlay_with_base(base, &root);
        ov.set_commit_mode(CommitMode::Append);
        let added = vec![0x91; 150_000];
        fs::write(root.join("new"), &added).unwrap();
        set_mtime_age(&root.join("new"), Duration::from_secs(30));
        // The offline path needs its own folder: a mounted overlay holds
        // its deletion database exclusively.
        let copy_root = dir.path().join("copy-overlay");
        fs::create_dir(&copy_root).unwrap();
        fs::copy(root.join("new"), copy_root.join("new")).unwrap();
        assert!(commit_overlay(&copy_root, &copy, &yes_commit_opts()).unwrap());
        let before = fs::metadata(&archive).unwrap();
        assert!(ov
            .commit_live_idle(&archive, Duration::from_secs(1), |path| {
                patch_sidecar_if_present(
                    path,
                    &ov.last_patch_window().unwrap(),
                    &OpenOptions {
                        index_file_path: Some(sidecar.clone()),
                        ..OpenOptions::default()
                    },
                )?;
                Ok(append_warm_open(path, zstd, &sidecar))
            })
            .unwrap());
        let after = fs::metadata(&archive).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert!(
            after.blocks() * 512 <= before.blocks() * 512 + added.len() as u64 + 64 * 1024,
            "append allocated the prefix again"
        );
        let copied = if zstd {
            open_tar_zst_base(&copy, false)
        } else {
            open_uncompressed_tar_base(&copy, false)
        };
        let mut got_names: Vec<_> = ov
            .list_dirents("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        let mut copy_names: Vec<_> = copied
            .list_dirents("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        got_names.sort();
        copy_names.sort();
        assert_eq!(got_names, copy_names);
        for (name, expected) in [("/prefix", &prefix), ("/last", &last), ("/new", &added)] {
            assert_eq!(read_member(&ov, name), *expected);
            assert_eq!(read_member(copied.as_ref(), name), *expected);
        }
        assert!(!root.join("new").exists());
        assert!(!ratarmount_compress::commit_journal::journal_path(&archive).exists());
        fs::write(root.join("second"), b"second tick").unwrap();
        assert!(ov
            .commit_live(&archive, |path| {
                patch_sidecar_if_present(
                    path,
                    &ov.last_patch_window().unwrap(),
                    &OpenOptions {
                        index_file_path: Some(sidecar.clone()),
                        ..OpenOptions::default()
                    },
                )?;
                Ok(append_warm_open(path, zstd, &sidecar))
            })
            .unwrap());
        assert_eq!(read_member(&ov, "/second"), b"second tick");
        assert_eq!(read_member(&ov, "/new"), added);
    }
}

/// Regression: uncompressed append must work without GNU tar and keep zero-tail bytes.
#[test]
fn commit_overlay_append_uncompressed_zero_tail_without_tools() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar");
    let old = vec![0; 8192];
    fs::write(&archive, pack_tar(&[ustar_file("old", &old)])).unwrap();
    let sidecar = append_index(&archive, false);
    let before = fs::metadata(&archive).unwrap().ino();
    let root = dir.path().join("ov");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("new"), b"new bytes").unwrap();
    assert!(commit_overlay(
        &root,
        &archive,
        &CommitOverlayOptions {
            mode: CommitMode::Append,
            ..yes_commit_opts()
        }
    )
    .unwrap());
    assert_eq!(before, fs::metadata(&archive).unwrap().ino());
    let base = append_warm_open(&archive, false, &sidecar);
    assert_eq!(read_member(base.as_ref(), "/old"), old);
    assert_eq!(read_member(base.as_ref(), "/new"), b"new bytes");
}

/// Regression: #259 nested overlay adds must not become self-hardlinks or read
/// as 0 B on remount. This checks a cold index rebuild, not a warm sidecar reopen.
#[test]
fn regression_259_commit_overlay_nested_file_no_self_hardlink() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(
            &archive,
            pack_tar(&[ustar_file("a/b/g.txt", b"original\n")]),
        )
        .unwrap();
        let overlay = dir.path().join("ov");
        fs::create_dir_all(overlay.join("a/b")).unwrap();
        fs::write(overlay.join("a/b/new.txt"), b"hello\n").unwrap();

        match commit_overlay(
            &overlay,
            &archive,
            &CommitOverlayOptions {
                mode,
                ..yes_commit_opts()
            },
        ) {
            Ok(true) => {}
            Err(e) if soft_skip_gnu_tar_commit(&e) => {
                eprintln!("skip: {mode:?}: {e}");
                return;
            }
            other => panic!("commit_overlay ({mode:?}): {other:?}"),
        }

        let list = tar_env_command()
            .arg("-tvf")
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            list.status.success(),
            "tar listing ({mode:?}): {}",
            String::from_utf8_lossy(&list.stderr)
        );
        let text = String::from_utf8_lossy(&list.stdout);
        assert!(
            !text
                .lines()
                .any(|line| line.contains("a/b/new.txt") && line.contains("link to")),
            "nested add became a hardlink ({mode:?}): {text}"
        );
        let base = open_uncompressed_tar_base(&archive, false);
        assert_eq!(read_member(base.as_ref(), "/a/b/new.txt"), b"hello\n");
        assert_eq!(read_member(base.as_ref(), "/a/b/g.txt"), b"original\n");
    }
}

/// Regression: #259 non-recursive append needs intentional directory headers,
/// including recent parents of idle children, while materializing an archive
/// parent must not overwrite its metadata.
#[test]
fn regression_259_commit_plan_includes_populated_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::new(MemBase::with_dir("/a")), dir.path()).unwrap();
    ov.mkdir("/a/b", 0o700).unwrap();
    ov.mkdir("/a/empty", 0o700).unwrap();
    fs::create_dir(dir.path().join("a/changed")).unwrap();
    ov.db
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO overlay_metadata(path,mode) VALUES ('/a/changed',?1)",
            [0o700],
        )
        .unwrap();
    fs::write(dir.path().join("a/file"), b"parent").unwrap();
    fs::write(dir.path().join("a/b/child"), b"child").unwrap();
    drop(ov);

    let plan = collect_overlay_commit_plan(dir.path()).unwrap();
    let mut appends: Vec<_> = plan
        .appends_nul
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| std::str::from_utf8(path).unwrap())
        .collect();
    appends.sort_unstable();
    assert_eq!(
        appends,
        ["a/b", "a/b/child", "a/changed", "a/empty", "a/file"]
    );

    // Pure planner coverage for both mkdir rows and pending mode changes, even
    // when GNU tar is unavailable to the live regression below.
    fs::write(dir.path().join("a/b/hot"), b"hot").unwrap();
    fs::write(dir.path().join("a/changed/child"), b"changed child").unwrap();
    fs::write(dir.path().join("a/changed/hot"), b"hot").unwrap();
    for child in ["a/b/child", "a/changed/child"] {
        set_mtime_age(&dir.path().join(child), Duration::from_secs(7200));
    }
    let conn = Connection::open(dir.path().join(HIDDEN_DB)).unwrap();
    let plan = collect_overlay_commit_plan_from_conn(
        dir.path(),
        Some(&conn),
        Some(
            SystemTime::now()
                .checked_sub(Duration::from_secs(3600))
                .unwrap(),
        ),
        &HashSet::new(),
    )
    .unwrap();
    let mut appends = plan.append_entries;
    appends.sort_unstable();
    assert_eq!(
        appends,
        [
            ("a/b".to_string(), true),
            ("a/b/child".to_string(), false),
            ("a/changed".to_string(), true),
            ("a/changed/child".to_string(), false),
        ]
    );
    assert_eq!(plan.metadata["a/changed"].mode, Some(0o700));
}

/// Regression: #259 public raw-directory TAR commits must retain empty
/// directories without a database recording their ownership.
#[test]
fn regression_259_raw_dir_tar_preserves_empty_dir() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(&archive, pack_tar(&[ustar_file("keep.txt", b"original\n")])).unwrap();
        let overlay = dir.path().join("raw");
        fs::create_dir_all(overlay.join("empty")).unwrap();
        assert!(!overlay.join(HIDDEN_DB).exists());

        match commit_overlay_raw_dir(
            &overlay,
            &archive,
            &CommitOverlayOptions {
                mode,
                ..yes_commit_opts()
            },
        ) {
            Ok(result) => assert_eq!(
                result,
                RawDirCommit {
                    committed: true,
                    identity_checked: false,
                }
            ),
            Err(e) if soft_skip_gnu_tar_commit(&e) => {
                eprintln!("skip: {mode:?}: {e}");
                return;
            }
            other => panic!("commit_overlay_raw_dir ({mode:?}): {other:?}"),
        }

        let base = open_uncompressed_tar_base(&archive, false);
        assert!(ratarmount_core::is_dir_mode(
            base.lookup("/empty", 0)
                .expect("committed empty directory")
                .mode
        ));
        assert!(base.list_dirents("/empty").unwrap().is_empty());
        assert_eq!(read_member(base.as_ref(), "/keep.txt"), b"original\n");
    }
}

/// Regression: #259 the shared planner must retain empty raw-overlay
/// directories through the public ZIP rebuild path.
#[test]
fn regression_259_raw_dir_zip_preserves_empty_dir() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.zip");
    write_sample_zip(
        &archive,
        &[("keep.txt", b"original\n", CompressionMethod::Stored)],
    );
    let overlay = dir.path().join("raw");
    fs::create_dir_all(overlay.join("empty")).unwrap();
    assert!(!overlay.join(HIDDEN_DB).exists());

    assert_eq!(
        commit_overlay_raw_dir(&overlay, &archive, &yes_commit_opts()).unwrap(),
        RawDirCommit {
            committed: true,
            identity_checked: false,
        }
    );
    let mut zip = ZipArchive::new(File::open(&archive).unwrap()).unwrap();
    assert!(zip
        .by_name("empty/")
        .expect("committed empty directory")
        .is_dir());
    let mut payload = Vec::new();
    zip.by_name("keep.txt")
        .unwrap()
        .read_to_end(&mut payload)
        .unwrap();
    assert_eq!(payload, b"original\n");
}

/// Regression: #259 the shared planner must retain empty raw-overlay
/// directories through public zstd TAR Copy and Append commits.
#[test]
fn regression_259_raw_dir_zstd_preserves_empty_dir() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar.zst");
        write_single_frame_tar_zst(&archive, &[ustar_file("keep.txt", b"original\n")]);
        let overlay = dir.path().join("raw");
        fs::create_dir_all(overlay.join("empty")).unwrap();
        assert!(!overlay.join(HIDDEN_DB).exists());

        assert_eq!(
            commit_overlay_raw_dir(
                &overlay,
                &archive,
                &CommitOverlayOptions {
                    mode,
                    ..yes_commit_opts()
                },
            )
            .unwrap(),
            RawDirCommit {
                committed: true,
                identity_checked: false,
            }
        );
        let base = open_tar_zst_base(&archive, false);
        assert!(ratarmount_core::is_dir_mode(
            base.lookup("/empty", 0)
                .expect("committed empty directory")
                .mode
        ));
        assert!(base.list_dirents("/empty").unwrap().is_empty());
        assert_eq!(read_member(base.as_ref(), "/keep.txt"), b"original\n");
    }
}

/// Regression: #259 offline Copy/Append must not restamp an explicit private
/// archive parent when adding a child. Check metadata and payloads on cold reopen.
#[cfg(unix)]
#[test]
fn regression_259_commit_overlay_preserves_existing_dir() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(
            &archive,
            pack_tar(&[
                ustar_file("a/keep.txt", b"original\n"),
                UstarMember {
                    path: "a/",
                    payload: UstarPayload::Directory,
                    mode: 0o700,
                    uid: 123,
                    gid: 456,
                    mtime: 1_000_000_000,
                    xattrs: &[],
                },
            ]),
        )
        .unwrap();
        let overlay = dir.path().join("ov");
        let base = open_uncompressed_tar_base(&archive, false);
        assert_eq!(
            base.lookup("/a", 0).unwrap().mode,
            ratarmount_core::S_IFDIR | 0o700
        );
        let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        let fd = ov.create_file("/a/extra.txt", 0o644).unwrap();
        ov.close_overlay_fd(fd);
        fs::write(overlay.join("a/extra.txt"), b"extra child\n").unwrap();
        drop(ov);
        assert!(!collect_overlay_commit_plan(&overlay)
            .unwrap()
            .has_metadata_changes());

        match commit_overlay(
            &overlay,
            &archive,
            &CommitOverlayOptions {
                mode,
                ..yes_commit_opts()
            },
        ) {
            Ok(true) => {}
            Err(e) if soft_skip_gnu_tar_commit(&e) => {
                eprintln!("skip: {mode:?}: {e}");
                return;
            }
            other => panic!("commit_overlay ({mode:?}): {other:?}"),
        }

        let list = tar_env_command()
            .arg("-tvf")
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            list.status.success(),
            "tar listing ({mode:?}): {}",
            String::from_utf8_lossy(&list.stderr)
        );
        let text = String::from_utf8_lossy(&list.stdout);
        assert!(
            !text
                .lines()
                .any(|line| line.contains("a/extra.txt") && line.contains("link to")),
            "new child became a hardlink ({mode:?}): {text}"
        );
        let base = open_uncompressed_tar_base(&archive, false);
        let parent = base.lookup("/a", 0).expect("existing directory");
        assert_eq!(parent.mode, ratarmount_core::S_IFDIR | 0o700, "{mode:?}");
        assert_eq!((parent.uid, parent.gid), (123, 456), "{mode:?}");
        assert_eq!(parent.mtime, 1_000_000_000.0, "{mode:?}");
        assert_eq!(read_member(base.as_ref(), "/a/extra.txt"), b"extra child\n");
        assert_eq!(read_member(base.as_ref(), "/a/keep.txt"), b"original\n");
    }
}

/// Regression: #259 an unreadable nested overlay directory must fail offline
/// Copy/Append and live planning, leaving the archive and pending payload intact.
#[cfg(unix)]
#[test]
fn regression_259_commit_unreadable_subtree_fails() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skip: euid 0 ignores mode 000");
        return;
    }
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }
    let _process_guard = ratarmount_index::test_process::spawning();
    for (live, mode) in [
        (false, CommitMode::Copy),
        (false, CommitMode::Append),
        (true, CommitMode::Copy),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        let before = pack_tar(&[ustar_file("keep.txt", b"original\n")]);
        fs::write(&archive, &before).unwrap();
        let overlay = dir.path().join("ov");
        let ov = WriteOverlay::new_for_tests(open_uncompressed_tar_base(&archive, false), &overlay)
            .unwrap();
        ov.mkdir("/a", 0o700).unwrap();
        ov.mkdir("/a/locked", 0o700).unwrap();
        let locked = overlay.join("a/locked");
        fs::write(locked.join("file"), b"pending child\n").unwrap();
        let restore = RestoreMode(locked.clone());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let result = if live {
            ov.commit_uncompressed_tar_atomic(&archive)
        } else {
            drop(ov);
            commit_overlay(
                &overlay,
                &archive,
                &CommitOverlayOptions {
                    mode,
                    ..yes_commit_opts()
                },
            )
        };
        drop(restore);
        let err = result.expect_err("commit must not silently omit the unreadable child");
        assert!(
            matches!(&err, OverlayError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "live={live}, {mode:?}: {err}"
        );
        assert_eq!(fs::read(&archive).unwrap(), before, "live={live}, {mode:?}");
        assert_eq!(fs::read(locked.join("file")).unwrap(), b"pending child\n");
    }
}

/// Regression: #259 offline Copy/Append must preserve a new populated directory's
/// 0700 mode on cold reopen, without self-hardlinks or lost child payloads.
#[cfg(unix)]
#[test]
fn regression_259_commit_overlay_populated_dir_mode() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for mode in [CommitMode::Copy, CommitMode::Append] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(
            &archive,
            pack_tar(&[ustar_file("a/keep.txt", b"original\n")]),
        )
        .unwrap();
        let overlay = dir.path().join("ov");
        let ov = WriteOverlay::new_for_tests(open_uncompressed_tar_base(&archive, false), &overlay)
            .unwrap();
        ov.mkdir("/a/b", 0o700).unwrap();
        fs::write(overlay.join("a/b/new.txt"), b"private child\n").unwrap();
        drop(ov);
        // Keep the offline commit on the GNU path, without provenance overrides.
        assert!(!collect_overlay_commit_plan(&overlay)
            .unwrap()
            .has_metadata_changes());

        match commit_overlay(
            &overlay,
            &archive,
            &CommitOverlayOptions {
                mode,
                ..yes_commit_opts()
            },
        ) {
            Ok(true) => {}
            Err(e) if soft_skip_gnu_tar_commit(&e) => {
                eprintln!("skip: {mode:?}: {e}");
                return;
            }
            other => panic!("commit_overlay ({mode:?}): {other:?}"),
        }

        let list = tar_env_command()
            .arg("-tvf")
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            list.status.success(),
            "tar listing ({mode:?}): {}",
            String::from_utf8_lossy(&list.stderr)
        );
        let text = String::from_utf8_lossy(&list.stdout);
        assert!(
            !text
                .lines()
                .any(|line| line.contains("a/b/new.txt") && line.contains("link to")),
            "nested add became a hardlink ({mode:?}): {text}"
        );
        let base = open_uncompressed_tar_base(&archive, false);
        assert_eq!(
            base.lookup("/a/b", 0).expect("new directory").mode,
            ratarmount_core::S_IFDIR | 0o700,
            "populated directory permissions widened ({mode:?})"
        );
        assert_eq!(
            read_member(base.as_ref(), "/a/b/new.txt"),
            b"private child\n"
        );
        assert_eq!(read_member(base.as_ref(), "/a/keep.txt"), b"original\n");
    }
}

/// Regression: auto must not mutate another hard link, or append replacements.
#[test]
fn commit_overlay_append_auto_hardlink_and_replacement_fallback() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::fs::MetadataExt;
    for hardlink in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.zst");
        append_fixture(&archive, true);
        let old = fs::read(&archive).unwrap();
        let alias = dir.path().join("alias.tar.zst");
        if hardlink {
            fs::hard_link(&archive, &alias).unwrap();
        }
        let root = dir.path().join("ov");
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join(if hardlink { "new" } else { "last" }),
            b"new bytes",
        )
        .unwrap();
        let before = fs::metadata(&archive).unwrap().ino();
        assert!(commit_overlay(
            &root,
            &archive,
            &CommitOverlayOptions {
                mode: CommitMode::Auto,
                ..yes_commit_opts()
            }
        )
        .unwrap());
        assert_ne!(before, fs::metadata(&archive).unwrap().ino());
        if hardlink {
            assert_eq!(fs::read(alias).unwrap(), old);
        }
        let base = open_tar_zst_base(&archive, false);
        assert_eq!(
            read_member(base.as_ref(), if hardlink { "/new" } else { "/last" }),
            b"new bytes"
        );
    }
}

/// Regression: auto should append eligible seekable files, but never a table-less zstd.
#[test]
fn commit_overlay_append_auto_requires_seek_table() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::fs::MetadataExt;
    for seek_table in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.zst");
        write_split_tar_zst(
            &archive,
            &[ustar_file("prefix", b"prefix")],
            &[ustar_file("last", b"last")],
            seek_table,
        );
        let root = dir.path().join("ov");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("new"), b"new bytes").unwrap();
        let before = fs::metadata(&archive).unwrap().ino();
        assert!(commit_overlay(
            &root,
            &archive,
            &CommitOverlayOptions {
                mode: CommitMode::Auto,
                ..yes_commit_opts()
            }
        )
        .unwrap());
        assert_eq!(before == fs::metadata(&archive).unwrap().ino(), seek_table);
        assert_eq!(
            read_member(open_tar_zst_base(&archive, false).as_ref(), "/new"),
            b"new bytes"
        );
    }
}

/// Regression: the first append to an empty TAR truncates at offset 0; recovery
/// must still open that zero-length archive, restore its EOF blocks and clear
/// the journal before the pending overlay can be committed again.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn regression_240_empty_tar_offset_zero_crash_recovers() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use ratarmount_compress::commit_journal::{fault, journal_path, recover};

    for empty_len in [1024, 10240] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("empty.tar");
        let original = vec![0; empty_len];
        fs::write(&archive, &original).unwrap();
        let root = dir.path().join("ov");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("first"), b"first committed member").unwrap();
        let options = CommitOverlayOptions {
            mode: CommitMode::Append,
            ..yes_commit_opts()
        };
        let truncated = Arc::new(AtomicBool::new(false));
        let reached = truncated.clone();
        let target = archive.clone();
        fault::install(move |step| match step {
            "archive truncate" => {
                assert_eq!(
                    fs::metadata(&target).unwrap().len(),
                    0,
                    "the first empty-TAR commit must rewrite from offset 0"
                );
                reached.store(true, Ordering::SeqCst);
                Err(io::Error::other("crash after offset-0 truncation"))
            }
            // Preserve the on-disk crash state instead of rolling back in
            // the committing process, so recovery must reopen the empty file.
            "before cleanup" => Err(io::Error::other("process stopped before cleanup")),
            _ => Ok(()),
        });
        let crashed = commit_overlay(&root, &archive, &options);
        fault::clear();
        assert!(crashed.is_err(), "{crashed:?}");
        assert!(truncated.load(Ordering::SeqCst));
        assert_eq!(fs::metadata(&archive).unwrap().len(), 0);
        assert!(journal_path(&archive).is_file());

        assert!(recover(&archive).unwrap());
        assert_eq!(fs::read(&archive).unwrap(), original);
        assert!(!journal_path(&archive).exists());
        assert!(
            !recover(&archive).unwrap(),
            "recovery must clear the locator"
        );
        assert!(root.join("first").exists());
        assert!(commit_overlay(&root, &archive, &options).unwrap());
        assert_eq!(
            read_member(
                open_uncompressed_tar_base(&archive, false).as_ref(),
                "/first"
            ),
            b"first committed member"
        );
    }
}

/// Regression: crash during append must recover full contents and matching sidecar.
#[test]
fn commit_overlay_append_crash_listing_hashes_and_sidecar() {
    use ratarmount_compress::commit_journal::{recover, replace_suffix_with_hook};
    for zstd in [false, true] {
        for stop in 1..=19 {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join(if zstd { "a.tar.zst" } else { "a.tar" });
            let (prefix, last) = append_fixture(&archive, zstd);
            let old = fs::read(&archive).unwrap();
            let sidecar = append_index(&archive, zstd);
            let mut tail = tempfile::tempfile().unwrap();
            let added = vec![0x93; 150_000];
            let (offset, window) = if zstd {
                let map = scan_zstd_frames_path(&archive).unwrap();
                let from = find_last_n_tar_window(&archive, &map, "test").unwrap().0;
                ratarmount_compress::write_zstd_splice_suffix(
                    &mut File::open(&archive).unwrap(),
                    &map,
                    from,
                    |mut input, start, mut out| {
                        rewrite_tar_suffix(
                            &mut input,
                            start,
                            &RewriteTarSuffix {
                                deleted_paths: &HashSet::new(),
                                append: &[ustar_file("new", &added)],
                                encoding: "utf-8",
                            },
                            &mut out,
                        )
                        .map(|_| ())
                    },
                    &mut tail,
                )
                .unwrap();
                (
                    map.frames[from].compressed_offset,
                    IndexPatchWindow {
                        window_start: map.frames[from].uncompressed_offset,
                        from_frame: Some(from),
                        offsets_shifted: false,
                    },
                )
            } else {
                ratarmount_formats_tar::write_ustar_members(
                    &mut tail,
                    &[ustar_file("new", &added)],
                )
                .unwrap();
                ratarmount_formats_tar::write_tar_eof(&mut tail).unwrap();
                let offset = old.len() as u64 - 1024;
                (
                    offset,
                    IndexPatchWindow {
                        window_start: offset,
                        from_frame: None,
                        offsets_shifted: false,
                    },
                )
            };
            tail.rewind().unwrap();
            let mut expected = old[..offset as usize].to_vec();
            tail.read_to_end(&mut expected).unwrap();
            let mut step = 0;
            let _ = replace_suffix_with_hook(&archive, offset, &mut tail, &mut |_| {
                step += 1;
                if step == stop {
                    Err(io::Error::other("injected crash"))
                } else {
                    Ok(())
                }
            });
            recover(&archive).unwrap();
            let actual = fs::read(&archive).unwrap();
            assert!(
                actual == old || actual == expected,
                "third state: zstd={zstd} step={stop}"
            );
            let committed = actual == expected;
            if committed {
                patch_sidecar_if_present(
                    &archive,
                    &window,
                    &OpenOptions {
                        index_file_path: Some(sidecar.clone()),
                        ..OpenOptions::default()
                    },
                )
                .unwrap();
            }
            let warm = append_warm_open(&archive, zstd, &sidecar);
            let full = if zstd {
                open_tar_zst_base(&archive, false)
            } else {
                open_uncompressed_tar_base(&archive, false)
            };
            let names: HashSet<_> = full
                .list_dirents("/")
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(
                names,
                if committed {
                    HashSet::from(["prefix".into(), "last".into(), "new".into()])
                } else {
                    HashSet::from(["prefix".into(), "last".into()])
                }
            );
            assert_eq!(warm.lookup("/new", 0).is_some(), committed);
            for (name, bytes) in [("/prefix", &prefix), ("/last", &last), ("/new", &added)] {
                if name == "/new" && !committed {
                    continue;
                }
                let hash = |data: &[u8]| {
                    ratarmount_index::sha256_hex_stream(&mut std::io::Cursor::new(data)).unwrap()
                };
                assert_eq!(hash(&read_member(warm.as_ref(), name)), hash(bytes));
                assert_eq!(hash(&read_member(full.as_ref(), name)), hash(bytes));
            }
        }
    }
}

fn yes_commit_opts() -> CommitOverlayOptions {
    CommitOverlayOptions {
        yes: true,
        debug: 0,
        ..Default::default()
    }
}

/// Soft-skip GNU tar commit tests when the host tar is missing/wrong, or when
/// `--delete --ignore-zeros` hits the known Debian 1.35 lseek EOVERFLOW bug
/// (stderr/`Err` carry `lseek` / `Value too large for defined data type`).
fn soft_skip_gnu_tar_commit(err: &impl std::fmt::Display) -> bool {
    let s = err.to_string();
    s.contains("GNU tar")
        || s.contains("lseek")
        || s.contains("Value too large for defined data type")
}

/// Regression: #280 GNU tar 1.35 --delete -i fails even on ordinary TARs.
/// Isolate PATH in a child and emulate the failure on every host, intercepting
/// all names find_gnu_tar tries (including Homebrew's gtar).
#[cfg(unix)]
#[test]
fn regression_280_gnu_tar_delete_single_stream_wrapper() {
    use std::os::unix::fs::PermissionsExt;

    let _process_guard = ratarmount_index::test_process::spawning();
    const CHILD: &str = "RATARMOUNT_TEST_280_TAR_CHILD";
    const LOG: &str = "RATARMOUNT_TEST_280_TAR_LOG";
    if std::env::var_os(CHILD).is_none() {
        let Some(bin) = find_gnu_tar() else {
            eprintln!("skip: GNU tar is required for the #280 wrapper regression");
            return;
        };
        let original_path = std::env::var_os("PATH").unwrap_or_default();
        let real_tar = std::env::split_paths(&original_path)
            .map(|dir| dir.join(&bin))
            .find(|path| {
                path.is_file()
                    && path
                        .metadata()
                        .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            })
            .expect("resolve the GNU tar selected before changing PATH")
            .canonicalize()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("argv.log");
        let script = r#"#!/bin/sh
printf '%s\t' "$@" >> "$RATARMOUNT_TEST_280_TAR_LOG"
printf '\n' >> "$RATARMOUNT_TEST_280_TAR_LOG"
delete=no
ignore_zeros=no
for arg in "$@"; do
    case "$arg" in
        --delete) delete=yes ;;
        --ignore-zeros) ignore_zeros=yes ;;
    esac
done
if [ "$delete" = yes ] && [ "$ignore_zeros" = yes ]; then
    printf '%s\n' 'tar: lseek: work.tar: Value too large for defined data type' >&2
    exit 2
fi
exec "$RATARMOUNT_TEST_280_REAL_TAR" "$@"
"#;
        for name in ["gtar", "gnutar", "tar"] {
            let wrapper = dir.path().join(name);
            fs::write(&wrapper, script).unwrap();
            fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths(
            std::iter::once(dir.path().to_path_buf()).chain(std::env::split_paths(&original_path)),
        )
        .unwrap();
        let out = StdCommand::new(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .env(LOG, &log)
            .env("RATARMOUNT_TEST_280_REAL_TAR", &real_tar)
            .env("PATH", path)
            .args([
                "write_overlay::tests::regression_280_gnu_tar_delete_single_stream_wrapper",
                "--exact",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "child stdout: {}\nchild stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("running 1 test"));
        return;
    }

    let mut failures = Vec::new();
    for live in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("single.tar");
        fs::write(
            &archive,
            pack_tar(&[
                ustar_file("old.txt", b"old bytes"),
                ustar_file("gone.txt", b"delete me"),
                ustar_file("keep.txt", b"keep bytes"),
            ]),
        )
        .unwrap();
        let overlay = dir.path().join("ov");
        let mut ov = overlay_with_base(open_uncompressed_tar_base(&archive, false), &overlay);
        ov.set_commit_mode(CommitMode::Copy);
        ov.unlink("/gone.txt").unwrap();
        fs::write(overlay.join("old.txt"), b"replacement bytes").unwrap();
        let result = if live {
            ov.commit_live(&archive, |p| Ok(open_uncompressed_tar_base(p, false)))
        } else {
            drop(ov);
            commit_overlay(&overlay, &archive, &yes_commit_opts())
        };
        match result {
            Ok(true) => {
                let base = open_uncompressed_tar_base(&archive, false);
                assert!(base.lookup("/gone.txt", 0).is_none());
                assert_eq!(read_member(base.as_ref(), "/old.txt"), b"replacement bytes");
                assert_eq!(read_member(base.as_ref(), "/keep.txt"), b"keep bytes");
            }
            other => failures.push(format!("single stream live={live}: {other:?}")),
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("concatenated.tar");
    let mut before = pack_tar(&[ustar_file("first.txt", b"first bytes")]);
    before.extend(pack_tar(&[ustar_file("last.txt", b"last bytes")]));
    fs::write(&archive, &before).unwrap();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&archive, true), &overlay);
    ov.unlink("/first.txt").unwrap();
    drop(ov);
    let error = commit_overlay(&overlay, &archive, &yes_commit_opts()).unwrap_err();
    assert!(error.to_string().contains("lseek"), "{error}");
    assert!(
        error
            .to_string()
            .contains("Value too large for defined data type"),
        "{error}"
    );
    assert_eq!(
        fs::read(&archive).unwrap(),
        before,
        "failed commit changed the archive"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    let log = fs::read_to_string(std::env::var_os(LOG).unwrap()).unwrap();
    assert!(!log.is_empty(), "GNU tar wrapper was not invoked");
    let deletes: Vec<Vec<&str>> = log
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|args| args.contains(&"--delete"))
        .collect();
    assert_eq!(deletes.len(), 3, "{log}");
    for args in &deletes[..2] {
        assert!(!args.contains(&"--ignore-zeros"), "{log}");
    }
    assert!(deletes[2].contains(&"--ignore-zeros"), "{log}");
}

fn sibling_index_sqlite_paths(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".index.sqlite"))
        })
        .collect();
    out.sort();
    out
}

fn padded_ustar_span(payload_len: usize) -> usize {
    512 + payload_len.div_ceil(512) * 512
}

/// Regression: offline --commit-overlay appends into multi-frame .tar.zst
/// without rewriting prefix frames.
#[test]
fn commit_overlay_tar_zst_multi_frame_append() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-mf-prefix");
    let last = generated_payload("off-mf-last");
    let extra = generated_payload("off-mf-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    let rewrite_start = map.frames.last().unwrap().compressed_offset as usize;
    let prefix_bytes = before[..rewrite_start].to_vec();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("new.txt"), &extra).unwrap();

    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));
    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..rewrite_start],
        prefix_bytes.as_slice(),
        "prefix frames must stay byte-identical"
    );
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert_eq!(read_member(src.as_ref(), "/last.txt"), last);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

/// Regression: offline --commit-overlay last-window replace keeps one name.
#[test]
fn commit_overlay_tar_zst_last_window_replace() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-rw-prefix");
    let old = generated_payload("off-rw-old");
    let new = generated_payload("off-rw-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &old)],
        false,
    );
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("last.txt"), &new).unwrap();

    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert_eq!(read_member(src.as_ref(), "/last.txt"), new);
    let names = src.list("/").expect("list");
    let n = match names {
        ListResult::Infos(m) => m.keys().filter(|k| *k == "last.txt").count(),
        ListResult::Names(v) => v.iter().filter(|k| *k == "last.txt").count(),
    };
    assert_eq!(n, 1, "replaced name must appear once");
}

/// Regression: prefix-frame delete via offline --commit-overlay.
#[test]
fn commit_overlay_tar_zst_earlier_frame_delete() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let keep = generated_payload("off-ef-keep");
    let old = generated_payload("off-ef-old");
    let last = generated_payload("off-ef-last");
    let archive = dir.path().join("a.tar.zst");
    let f0 = pack_tar_no_eof(&[ustar_file("keep.txt", &keep)]);
    let f1 = pack_tar_no_eof(&[ustar_file("old.txt", &old)]);
    let mut f2 = pack_tar_no_eof(&[ustar_file("last.txt", &last)]);
    ratarmount_formats_tar::write_tar_eof(&mut f2).unwrap();
    fs::write(&archive, concat_zstd_frames(&[&f0, &f1, &f2], false)).unwrap();

    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert!(map.frames.len() >= 3);
    let prefix_end = map.frames[1].compressed_offset as usize;
    let prefix_bytes = before[..prefix_end].to_vec();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.unlink("/old.txt").expect("unlink prefix-frame member");
    drop(ov);

    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));
    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..prefix_end],
        prefix_bytes.as_slice(),
        "prefix before rewrite start must stay byte-identical"
    );
    let src = open_tar_zst_base(&archive, false);
    assert!(
        src.lookup("/old.txt", 0).is_none(),
        "deleted name must be gone"
    );
    assert_eq!(read_member(src.as_ref(), "/keep.txt"), keep);
    assert_eq!(read_member(src.as_ref(), "/last.txt"), last);
}

/// Regression: offsetheader in frame k but frame k starts mid-member.
/// Ceiling stays at k when the suffix still has a later header; opaque
/// prefix of `big.bin` is copied. Floor-skip coverage is
/// `commit_overlay_tar_zst_earlier_frame_delete`.
#[test]
fn commit_overlay_tar_zst_header_straddle_delete() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let keep = generated_payload("off-hs-keep");
    let big = generated_payload("off-hs-big").repeat(200);
    let gone = generated_payload("off-hs-gone");
    let last = generated_payload("off-hs-last");
    let tar = pack_tar(&[
        ustar_file("keep.txt", &keep),
        ustar_file("big.bin", &big),
        ustar_file("gone.txt", &gone),
        ustar_file("last.txt", &last),
    ]);
    let keep_end = padded_ustar_span(keep.len());
    let mid_big = keep_end + 512 + big.len() / 2;
    assert!(mid_big < keep_end + padded_ustar_span(big.len()));
    let archive = dir.path().join("a.tar.zst");
    fs::write(
        &archive,
        concat_zstd_frames(
            &[&tar[..keep_end], &tar[keep_end..mid_big], &tar[mid_big..]],
            false,
        ),
    )
    .unwrap();

    let map = scan_zstd_frames_path(&archive).unwrap();
    assert_eq!(map.frames.len(), 3);
    let base = open_tar_zst_base(&archive, false);
    let ohs = all_tar_offsetheaders(base.as_ref(), "gone.txt").expect("ohs");
    let min_oh = *ohs.iter().min().expect("oh");
    let k = frame_covering_uncomp(&map, min_oh).expect("frame k");
    assert_eq!(k, 2, "gone.txt header must live in frame 2");

    let before = fs::read(&archive).unwrap();
    let prefix_km1 = map.frames[k - 1].compressed_offset as usize;
    let prefix_bytes = before[..prefix_km1].to_vec();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(Arc::clone(&base), &overlay);
    ov.unlink("/gone.txt")
        .expect("unlink straddling-window name");
    drop(ov);

    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));
    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..prefix_km1],
        prefix_bytes.as_slice(),
        "prefix before k-1 must stay byte-identical"
    );
    let src = open_tar_zst_base(&archive, false);
    assert!(src.lookup("/gone.txt", 0).is_none());
    assert_eq!(read_member(src.as_ref(), "/keep.txt"), keep);
    assert_eq!(read_member(src.as_ref(), "/big.bin"), big);
    assert_eq!(read_member(src.as_ref(), "/last.txt"), last);
}

/// Regression: concatenated complete-TAR later-frame delete must apply
/// even when the caller omits `--ignore-zeros` (default offline CLI).
#[test]
fn commit_overlay_tar_zst_concatenated_delete_without_ignore_zeros() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-i0-prefix");
    let last = generated_payload("off-i0-last");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("prefix.txt", &prefix)]),
            pack_tar(&[ustar_file("last.txt", &last)]),
        ],
    );
    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert!(map.frames.len() >= 2);
    let prefix_end = map.frames[1].compressed_offset as usize;
    let prefix_bytes = before[..prefix_end].to_vec();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
    ov.unlink("/last.txt")
        .expect("unlink later complete-TAR frame");
    drop(ov);

    assert!(
        commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"),
        "offline commit without -i must still persist the later-frame delete"
    );
    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..prefix_end],
        prefix_bytes.as_slice(),
        "prefix complete-TAR frame must stay byte-identical"
    );
    let src = open_tar_zst_base(&archive, true);
    assert!(
        src.lookup("/last.txt", 0).is_none(),
        "later-frame name must be gone after offline commit without -i"
    );
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
}

/// Regression: concatenated complete-TAR later-frame delete needs --ignore-zeros
/// only for the mount that created the tombstone, not for offline classification.
#[test]
fn commit_overlay_tar_zst_concatenated_delete_ignore_zeros() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-i-prefix");
    let last = generated_payload("off-i-last");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("prefix.txt", &prefix)]),
            pack_tar(&[ustar_file("last.txt", &last)]),
        ],
    );
    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert!(map.frames.len() >= 2);
    let prefix_end = map.frames[1].compressed_offset as usize;
    let prefix_bytes = before[..prefix_end].to_vec();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
    ov.unlink("/last.txt")
        .expect("unlink later complete-TAR frame");
    drop(ov);

    let opts = CommitOverlayOptions {
        yes: true,
        debug: 0,
        ignore_zeros: true,
        ..Default::default()
    };
    assert!(commit_overlay(&overlay, &archive, &opts).expect("commit"));
    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..prefix_end],
        prefix_bytes.as_slice(),
        "prefix complete-TAR frame must stay byte-identical"
    );
    let src = open_tar_zst_base(&archive, true);
    assert!(
        src.lookup("/last.txt", 0).is_none(),
        "later-frame name must be gone when classified with ignore_zeros"
    );
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
}

/// Regression: live persist of a single-frame concatenated `.tar.zst`
/// must reinsert members after the first interior TAR EOF when patching
/// the sibling sidecar. `window_start` is 0 for a one-frame archive, so
/// `ignore_zeros: false` (default live CLI opts) used to wipe the suffix
/// and stop at the first EOF — the appended overlay file vanished on
/// warm remount.
#[test]
fn live_commit_tar_zst_single_frame_concatenated_patches_sidecar_after_interior_eof() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("live-1f-first");
    let second = generated_payload("live-1f-second");
    let extra = generated_payload("live-1f-new");
    let archive = dir.path().join("a.tar.zst");
    let mut combined = pack_tar(&[ustar_file("first.txt", &first)]);
    combined.extend(pack_tar(&[ustar_file("second.txt", &second)]));
    fs::write(&archive, concat_zstd_frames(&[&combined], false)).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert_eq!(map.frames.len(), 1, "fixture must be one zstd frame");

    let sidecar = ratarmount_index::default_index_path(&archive);
    {
        let body = open_seekable_zstd(&archive).expect("open zstd");
        let opts = OpenOptions {
            ignore_zeros: true,
            gnu_incremental: Some(false),
            ..OpenOptions::default()
        };
        let _ = ratarmount_formats_tar::SqliteIndexedTar::create_index_body(
            &archive,
            body,
            Some(&sidecar),
            &opts,
            "test",
        )
        .expect("create sidecar");
    }
    assert!(sidecar.is_file(), "pre-existing sidecar");

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, true))
        .expect("live commit append"));
    let window = ov.last_patch_window().expect("stashed window");
    assert_eq!(
        window.window_start, 0,
        "single-frame persist rewrites from uncompressed offset 0"
    );

    // Live CLI passes the mount OpenOptions (ignore_zeros: false).
    let mount_opts = OpenOptions {
        ignore_zeros: false,
        gnu_incremental: Some(false),
        ..OpenOptions::default()
    };
    patch_sidecar_if_present(&archive, &window, &mount_opts).expect("patch sidecar");

    let body = open_seekable_zstd(&archive).expect("fresh zstd");
    let src = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
        &archive,
        body,
        &sidecar,
        OpenOptions {
            ignore_zeros: true,
            ..OpenOptions::default()
        },
    )
    .expect("warm-open patched sidecar");
    assert_eq!(read_member(&src, "/first.txt"), first);
    assert_eq!(
        read_member(&src, "/second.txt"),
        second,
        "second complete TAR after the interior EOF must stay in the sidecar"
    );
    assert_eq!(
        read_member(&src, "/new.txt"),
        extra,
        "appended overlay file after the interior EOF must be reinserted \
         (ignore_zeros: false on the patch would stop after first.txt)"
    );
}

/// Regression: uncompressed concatenated TAR sidecar patch from
/// `window_start` 0 (unclassified delete / first-frame rewrite) must
/// reinsert members after the interior TAR EOF. Mount CLI opts default
/// to `ignore_zeros: false` and used to wipe the suffix.
#[test]
fn patch_sidecar_uncompressed_concatenated_keeps_later_members() {
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("patch-tar-first");
    let second = generated_payload("patch-tar-second");
    let archive = dir.path().join("a.tar");
    let mut combined = pack_tar(&[ustar_file("first.txt", &first)]);
    combined.extend(pack_tar(&[ustar_file("second.txt", &second)]));
    fs::write(&archive, &combined).unwrap();

    let sidecar = ratarmount_index::default_index_path(&archive);
    {
        let opts = OpenOptions {
            ignore_zeros: true,
            gnu_incremental: Some(false),
            ..OpenOptions::default()
        };
        let mut materialised = None;
        let _ = ratarmount_formats_tar::SqliteIndexedTar::create_index(
            &archive,
            &archive,
            Some(&sidecar),
            &opts,
            "test",
            &mut materialised,
        )
        .expect("create sidecar");
    }
    assert!(sidecar.is_file(), "pre-existing sidecar");

    let mount_opts = OpenOptions {
        ignore_zeros: false,
        gnu_incremental: Some(false),
        ..OpenOptions::default()
    };
    patch_sidecar_if_present(
        &archive,
        &IndexPatchWindow {
            window_start: 0,
            from_frame: None,
            offsets_shifted: true,
        },
        &mount_opts,
    )
    .expect("patch sidecar");

    let mut materialised = None;
    let src = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index(
        &archive,
        &archive,
        &sidecar,
        OpenOptions {
            ignore_zeros: true,
            ..OpenOptions::default()
        },
        &mut materialised,
    )
    .expect("warm-open patched sidecar");
    assert_eq!(read_member(&src, "/first.txt"), first);
    assert_eq!(
        read_member(&src, "/second.txt"),
        second,
        "second complete TAR after the interior EOF must stay in the sidecar"
    );
}

/// Regression: offline later-frame delete must reinsert later complete-TAR
/// frames when patching a sibling sidecar (not stop at the first TAR EOF).
#[test]
fn commit_overlay_tar_zst_concatenated_delete_patches_sidecar_later_frame() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-i0-sc-prefix");
    let mid = generated_payload("off-i0-sc-mid");
    let last = generated_payload("off-i0-sc-last");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("prefix.txt", &prefix)]),
            pack_tar(&[ustar_file("mid.txt", &mid)]),
            pack_tar(&[ustar_file("last.txt", &last)]),
        ],
    );
    let sidecar = ratarmount_index::default_index_path(&archive);
    {
        let body = open_seekable_zstd(&archive).expect("open zstd");
        let opts = OpenOptions {
            ignore_zeros: true,
            gnu_incremental: Some(false),
            ..OpenOptions::default()
        };
        let _ = ratarmount_formats_tar::SqliteIndexedTar::create_index_body(
            &archive,
            body,
            Some(&sidecar),
            &opts,
            "test",
        )
        .expect("create sidecar");
    }
    assert!(sidecar.is_file(), "pre-existing sidecar");

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
    ov.unlink("/prefix.txt")
        .expect("unlink first complete-TAR frame");
    drop(ov);

    assert!(
        commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"),
        "offline commit without -i must persist the first-frame delete"
    );

    let idx = ratarmount_index::SqliteIndex::open_read_only(&sidecar).expect("open patched");
    idx.check_tarstats_matches_archive(&archive)
        .expect("patched tarstats must match spliced archive");

    let body = open_seekable_zstd(&archive).expect("fresh zstd");
    let src = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
        &archive,
        body,
        &sidecar,
        OpenOptions {
            ignore_zeros: true,
            ..OpenOptions::default()
        },
    )
    .expect("warm-open patched sidecar");
    assert!(
        src.lookup("/prefix.txt", 0).is_none(),
        "first-frame name must be gone from the patched sidecar"
    );
    assert_eq!(
        read_member(&src, "/mid.txt"),
        mid,
        "next complete-TAR frame must be reinserted when patching with ignore_zeros"
    );
    assert_eq!(
        read_member(&src, "/last.txt"),
        last,
        "later complete-TAR frame after another kept EOF must be reinserted \
         (ignore_zeros: false on the patch would stop after mid.txt)"
    );
}

/// Regression: offline --commit-overlay must not create a sibling *.index.sqlite.
#[test]
fn commit_overlay_tar_zst_no_durable_index() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("off-idx-seed");
    let extra = generated_payload("off-idx-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let preexisting = dir.path().join("preexisting.index.sqlite");
    fs::write(&preexisting, b"leave-me").unwrap();
    let before_sidecars = sibling_index_sqlite_paths(dir.path());
    let before_pre = fs::read(&preexisting).unwrap();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));

    let after_sidecars = sibling_index_sqlite_paths(dir.path());
    assert_eq!(
        after_sidecars, before_sidecars,
        "commit must not create or rename index sidecars: {after_sidecars:?}"
    );
    assert_eq!(fs::read(&preexisting).unwrap(), before_pre);
    let archive_name = archive.file_name().unwrap().to_string_lossy();
    let next_to = archive.with_file_name(format!("{archive_name}.index.sqlite"));
    assert!(!next_to.exists(), "must not write {}", next_to.display());
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

/// Regression: offline --commit-overlay patches an existing sibling sidecar
/// (does not create one when missing).
#[test]
fn commit_overlay_tar_zst_patches_existing_sidecar() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-patch-prefix");
    let last = generated_payload("off-patch-last");
    let extra = generated_payload("off-patch-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    let prefix_end = map.frames.last().unwrap().compressed_offset as usize;
    let prefix_bytes = before[..prefix_end].to_vec();

    let sidecar = ratarmount_index::default_index_path(&archive);
    {
        let body = open_seekable_zstd(&archive).expect("open zstd");
        let _ = ratarmount_formats_tar::SqliteIndexedTar::create_index_body(
            &archive,
            body,
            Some(&sidecar),
            &OpenOptions::default(),
            "test",
        )
        .expect("create sidecar");
    }
    assert!(sidecar.is_file(), "pre-existing sidecar");
    let idx_before = fs::metadata(&sidecar).unwrap();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));

    assert!(
        sidecar.is_file(),
        "must patch existing sidecar, not delete it"
    );
    let idx_after = fs::metadata(&sidecar).unwrap();
    assert!(
        idx_after.len() > 0,
        "sidecar must remain a real SQLite file"
    );
    let _ = idx_before;

    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..prefix_end],
        prefix_bytes.as_slice(),
        "prefix frames must stay byte-identical"
    );

    let idx = ratarmount_index::SqliteIndex::open_read_only(&sidecar).expect("open patched");
    idx.check_tarstats_matches_archive(&archive)
        .expect("patched tarstats must match spliced archive");

    let body = open_seekable_zstd(&archive).expect("fresh zstd");
    let src = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
        &archive,
        body,
        &sidecar,
        OpenOptions::default(),
    )
    .expect("warm-open patched sidecar");
    assert_eq!(read_member(&src, "/prefix.txt"), prefix);
    assert_eq!(read_member(&src, "/last.txt"), last);
    assert_eq!(read_member(&src, "/new.txt"), extra);
}

#[test]
fn commit_overlay_tar_zst_single_frame_fallback() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("off-sf-seed");
    let extra = generated_payload("off-sf-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn commit_overlay_tar_zst_seek_table_rewrite() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("off-st-prefix");
    let last = generated_payload("off-st-last");
    let extra = generated_payload("off-st-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        true,
    );
    let before = fs::read(&archive).unwrap();
    assert!(seek_table_footer_present(&before));
    let map = scan_zstd_frames_path(&archive).unwrap();
    let rewrite_start = map.frames.last().unwrap().compressed_offset as usize;
    let prefix_bytes = before[..rewrite_start].to_vec();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));

    let after = fs::read(&archive).unwrap();
    assert_eq!(&after[..rewrite_start], prefix_bytes.as_slice());
    assert!(
        seek_table_footer_present(&after),
        "seek-table footer must be rewritten"
    );
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn commit_overlay_tar_zst_empty() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("off-empty");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let before = fs::read(&archive).unwrap();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let committed = commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit");
    assert!(!committed);
    assert_eq!(fs::read(&archive).unwrap(), before);
}

#[test]
fn commit_overlay_plain_zst_rejected() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("plain.zst");
    let zst = ratarmount_compress::encode_zstd_frame(b"not-a-tar-body", 3).unwrap();
    fs::write(&archive, zst).unwrap();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join("x.txt"), b"x").unwrap();
    let err = commit_overlay(&overlay, &archive, &yes_commit_opts())
        .unwrap_err()
        .to_string();
    assert!(err.contains("got Zstd"), "{err}");
    assert!(err.contains("not a TAR"), "{err}");
}

/// Minimal immutable empty base for WriteOverlay construction in tests.
struct NullBase;
impl MountSource for NullBase {
    fn list(&self, _path: &str) -> Option<ListResult> {
        Some(ListResult::Infos(Default::default()))
    }
    fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
        if path == "/" {
            Some(create_root_file_info())
        } else {
            None
        }
    }
    fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        Err(io::Error::new(io::ErrorKind::NotFound, "null base"))
    }
    fn is_immutable(&self) -> bool {
        true
    }
}

/// Regression: unlinking an archive member must hide it without a per-lookup
/// SQL probe, including after the overlay is reopened from the same folder.
#[test]
fn tombstone_cache_hides_unlinked_base_across_remount() {
    struct OneFile;
    impl MountSource for OneFile {
        fn list(&self, path: &str) -> Option<ListResult> {
            if path == "/" {
                let mut map = BTreeMap::new();
                map.insert("keep.txt".into(), keep_info());
                map.insert("other.txt".into(), other_info());
                Some(ListResult::Infos(map))
            } else {
                None
            }
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            match path {
                "/" => Some(create_root_file_info()),
                "/keep.txt" => Some(keep_info()),
                "/other.txt" => Some(other_info()),
                _ => None,
            }
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Err(io::Error::new(io::ErrorKind::NotFound, "one file"))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }
    fn keep_info() -> FileInfo {
        FileInfo {
            size: 4,
            mtime: 0.0,
            mode: ratarmount_core::S_IFREG | 0o644,
            linkname: String::new(),
            uid: 0,
            gid: 0,
            userdata: vec![UserData::Tar(ratarmount_core::SQLiteIndexedTarUserData {
                offset: 0,
                offsetheader: Some(0),
                istar: true,
                issparse: false,
                isgenerated: false,
                recursiondepth: 0,
            })],
        }
    }
    fn other_info() -> FileInfo {
        let mut fi = keep_info();
        fi.size = 5;
        fi
    }

    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(OneFile) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    assert!(!ov.is_deleted("/keep.txt"));
    assert!(ov.lookup("/keep.txt", 0).is_some());
    for _ in 0..64 {
        assert!(!ov.is_deleted("/other.txt"));
    }
    ov.unlink("/keep.txt").unwrap();
    assert!(ov.is_deleted("/keep.txt"));
    assert!(ov.lookup("/keep.txt", 0).is_none());
    assert!(ov.lookup("/other.txt", 0).is_some());
    assert!(
        ov.list_deleted("/").iter().any(|name| name == "keep.txt"),
        "root listing must still hide the tombstone"
    );
    drop(ov);

    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert!(
        ov.is_deleted("/keep.txt"),
        "reopen must load tombstones from the overlay database"
    );
    assert!(ov.lookup("/keep.txt", 0).is_none());
    assert!(!ov.is_deleted("/other.txt"));
    let fd = ov.create_file("/keep.txt", 0o644).unwrap();
    drop(unsafe {
        use std::os::unix::io::FromRawFd;
        std::fs::File::from_raw_fd(fd)
    });
    assert!(!ov.is_deleted("/keep.txt"));
    let restored = ov.lookup("/keep.txt", 0).expect("recreated overlay file");
    assert!(
        matches!(restored.userdata.last(), Some(UserData::Other(s)) if s.starts_with("overlay:")),
        "create after unlink must clear the tombstone and serve the overlay file"
    );
}

/// Archive base with one member, `/keep.txt` (lookup `Some`, so unlink
/// writes a `deleted = 1` tombstone row).
struct KeepBase;
impl MountSource for KeepBase {
    fn list(&self, path: &str) -> Option<ListResult> {
        if path == "/" {
            let mut map = BTreeMap::new();
            map.insert("keep.txt".into(), keep_base_info());
            Some(ListResult::Infos(map))
        } else {
            None
        }
    }
    fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
        match path {
            "/" => Some(create_root_file_info()),
            "/keep.txt" => Some(keep_base_info()),
            _ => None,
        }
    }
    fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        Err(io::Error::new(io::ErrorKind::NotFound, "keep base"))
    }
    fn is_immutable(&self) -> bool {
        true
    }
}
fn keep_base_info() -> FileInfo {
    FileInfo {
        size: 4,
        mtime: 0.0,
        mode: ratarmount_core::S_IFREG | 0o644,
        linkname: String::new(),
        uid: 0,
        gid: 0,
        userdata: vec![UserData::Tar(ratarmount_core::SQLiteIndexedTarUserData {
            offset: 0,
            offsetheader: Some(0),
            istar: true,
            issparse: false,
            isgenerated: false,
            recursiondepth: 0,
        })],
    }
}

/// Overlay folder whose database holds a `/keep.txt` tombstone.
fn overlay_with_keep_tombstone() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(KeepBase) as Arc<dyn MountSource>, &overlay).unwrap();
    ov.unlink("/keep.txt").unwrap();
    assert!(ov.lookup("/keep.txt", 0).is_none());
    drop(ov);
    (dir, overlay)
}

/// Regression: the mounted updater must require its initialized record even
/// when its original acquisition was fresh and optional (Sweep 4: corrupt
/// through the mount's own EXCLUSIVE connection, never another connection).
#[test]
fn regression_background_base_digest_required_record_lost_refuses() {
    for already_marked in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("base.tar");
        fs::write(&archive, b"uncached base digest bytes").unwrap();
        let overlay = tmp.path().join("overlay");
        let info = crate::overlay_meta::OverlayCreateInfo {
            base_url: archive.to_str().unwrap().into(),
            ..Default::default()
        };
        let open = || {
            WriteOverlay::new_with_create_info_for_tests(Arc::new(KeepBase), &overlay, &info)
                .unwrap()
        };
        if already_marked {
            drop(open());
        }
        assert_eq!(overlay.join(OVERLAY_MARKER).exists(), already_marked);
        let mounted = open();
        let pending = mounted
            .pending_base()
            .unwrap()
            .expect("pending archive digest");
        let digest = pending.hash(&|| Ok(())).unwrap();
        let rows = |db: &Connection| -> Vec<(String, String)> {
            db.prepare("SELECT key,value FROM meta ORDER BY key")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let before = {
            let db = mounted.db.lock().unwrap();
            let before = rows(&db);
            assert!(before
                .iter()
                .any(|(k, v)| k == "base_digest_kind" && v == "pending"));
            db.execute_batch("DROP TABLE files").unwrap();
            before
        };
        for marker in overlay_markers(&overlay).unwrap() {
            fs::remove_file(marker).unwrap();
        }
        let error = mounted.record_base_digest(&pending, &digest).unwrap_err();
        assert_eq!(
            error.to_string(),
            crate::overlay_meta::NO_FILES_TABLE,
            "already_marked={already_marked}"
        );
        assert_eq!(
            rows(&mounted.db.lock().unwrap()),
            before,
            "no digest/stack update"
        );
    }
}

fn reopen_keep_overlay(overlay: &Path) -> Result<WriteOverlay> {
    WriteOverlay::new_for_tests(Arc::new(KeepBase) as Arc<dyn MountSource>, overlay)
}

/// Remove the overlay database by exact name (plus SQLite sidecars), never
/// a `sqlite*` glob, which would also take the marker.
fn remove_overlay_db(overlay: &Path) {
    for suf in ["", "-journal", "-shm", "-wal"] {
        let _ = fs::remove_file(overlay.join(format!("{HIDDEN_DB}{suf}")));
    }
}

fn msg_of(r: Result<WriteOverlay>) -> String {
    match r {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected the overlay open to be refused"),
    }
}

fn has_files_table(db: &Path) -> bool {
    let c = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'files'",
        [],
        |_| Ok(()),
    )
    .optional()
    .unwrap()
    .is_some()
}

/// Regression: #96, a deleted overlay database was silently recreated, so
/// every tombstone was lost and unlinked archive members reappeared.
#[test]
fn overlay_open_refuses_missing_db_after_use() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    remove_overlay_db(&overlay);
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(
        msg.contains("database") && msg.contains("is missing"),
        "{msg}"
    );
    assert!(
        !overlay.join(HIDDEN_DB).exists(),
        "refusal must not create the DB"
    );
    let msg2 = msg_of(reopen_keep_overlay(&overlay));
    assert_eq!(msg, msg2);
}

/// Regression: #96, a dropped `files` table was recreated empty by SCHEMA.
#[test]
fn overlay_open_refuses_db_without_files_table() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    let db = overlay.join(HIDDEN_DB);
    Connection::open(&db)
        .unwrap()
        .execute_batch(r#"DROP TABLE "files";"#)
        .unwrap();
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(msg.contains("has no files table"), "{msg}");
    assert!(!has_files_table(&db), "refusal must not run SCHEMA");
    assert!(msg.contains("on purpose, remove"), "{msg}");
    assert!(msg.contains(" and "), "marker and DB both named: {msg}");
    assert_eq!(msg, msg_of(reopen_keep_overlay(&overlay)));
    // Without the marker (overlay from an older build) a non-empty DB
    // without the table is still refused.
    fs::remove_file(overlay.join(OVERLAY_MARKER)).unwrap();
    assert!(msg_of(reopen_keep_overlay(&overlay)).contains("has no files table"));
    assert!(!has_files_table(&db));
}

/// Regression: #96, a truncated (0-byte) database in a marked folder.
#[test]
fn overlay_open_refuses_zero_byte_db_in_used_folder() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    remove_overlay_db(&overlay);
    fs::write(overlay.join(HIDDEN_DB), b"").unwrap();
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(msg.contains("is missing or empty"), "{msg}");
    assert_eq!(
        fs::metadata(overlay.join(HIDDEN_DB)).unwrap().len(),
        0,
        "refusal must not initialize the file"
    );
}

/// Regression: #96, offline `--commit-overlay` on a used folder whose
/// database is gone committed without the tombstones.
#[test]
fn overlay_commit_plan_refuses_missing_db_after_use() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    assert!(collect_overlay_commit_plan(&overlay).is_ok());
    remove_overlay_db(&overlay);
    let msg = match collect_overlay_commit_plan(&overlay) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("commit plan must be refused"),
    };
    assert!(msg.contains("refusing to commit"), "{msg}");
    assert!(
        msg.contains(OVERLAY_MARKER) && msg.contains("on purpose"),
        "{msg}"
    );
}

/// Regression: #97 review, the old marker name started with the DB name,
/// so `rm ov/.ratarmount.overlay.sqlite*` deleted it too.
#[test]
fn overlay_open_refuses_after_db_glob_rm() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    for ent in fs::read_dir(&overlay).unwrap().flatten() {
        if ent.file_name().to_string_lossy().starts_with(HIDDEN_DB) {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(msg.contains("is missing"), "{msg}");
    let hint = format!(
        "to discard this overlay's deletions on purpose, remove {}",
        overlay
            .canonicalize()
            .unwrap()
            .join(OVERLAY_MARKER)
            .display()
    );
    assert!(msg.contains(&hint), "{msg}");
}

/// The pre-rename marker name still guards the folder; it is migrated to
/// the new name and then deleted, so a reset is one file.
#[test]
fn overlay_open_accepts_legacy_marker() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    fs::rename(
        overlay.join(OVERLAY_MARKER),
        overlay.join(LEGACY_OVERLAY_MARKER),
    )
    .unwrap();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    assert!(ov.lookup("/keep.txt", 0).is_none());
    drop(ov);
    assert!(
        overlay.join(OVERLAY_MARKER).is_file(),
        "legacy marker is migrated to the new name"
    );
    assert!(
        !overlay.join(LEGACY_OVERLAY_MARKER).exists(),
        "legacy removed"
    );
    // The old glob takes the DB; the new marker stays.
    for ent in fs::read_dir(&overlay).unwrap().flatten() {
        if ent.file_name().to_string_lossy().starts_with(HIDDEN_DB) {
            fs::remove_file(ent.path()).unwrap();
        }
    }
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(msg.contains(OVERLAY_MARKER), "{msg}");
}

/// Regression: folders an earlier build migrated kept both markers, so a
/// reset needed two removals. The next open drops the legacy one.
#[test]
fn overlay_open_removes_legacy_marker_when_both_present() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    fs::write(overlay.join(LEGACY_OVERLAY_MARKER), b"").unwrap();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    assert!(ov.lookup("/keep.txt", 0).is_none(), "tombstone kept");
    drop(ov);
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    assert!(!overlay.join(LEGACY_OVERLAY_MARKER).exists());
}

/// Every marker present is named in the reset hint (here: legacy could
/// not be cleaned because the DB was already gone).
#[test]
fn overlay_refusal_lists_every_marker() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    fs::write(overlay.join(LEGACY_OVERLAY_MARKER), b"").unwrap();
    remove_overlay_db(&overlay);
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(
        msg.contains(OVERLAY_MARKER) && msg.contains(LEGACY_OVERLAY_MARKER),
        "{msg}"
    );
    let msg = match collect_overlay_commit_plan(&overlay) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("commit must be refused"),
    };
    assert!(
        msg.contains(OVERLAY_MARKER) && msg.contains(LEGACY_OVERLAY_MARKER),
        "{msg}"
    );
}

/// Regression (Keystone, #97): the commit refusal said only "missing" and
/// printed the overlay path as given.
#[test]
fn overlay_commit_refusal_missing_or_empty_canonical() {
    let (dir, overlay) = overlay_with_keep_tombstone();
    remove_overlay_db(&overlay);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&overlay, &link).unwrap();
    let msg = match collect_overlay_commit_plan(&link) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("commit must be refused"),
    };
    let canon = overlay.canonicalize().unwrap();
    assert!(msg.contains("is missing or empty"), "{msg}");
    assert!(
        msg.contains(&canon.join(HIDDEN_DB).display().to_string()),
        "{msg}"
    );
    assert!(!msg.contains(&format!("{}/", link.display())), "{msg}");
}

/// Regression (Robo-Ilya, #97): the database and markers were visible to
/// lookup through the mount.
#[test]
fn overlay_internal_names_hidden_from_lookup() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    for p in [
        format!("/{HIDDEN_DB}"),
        format!("/{HIDDEN_DB}-journal"),
        format!("/{OVERLAY_MARKER}"),
        format!("/{LEGACY_OVERLAY_MARKER}"),
        format!("/sub/{OVERLAY_MARKER}"),
        format!("/{COW_STAGING_PREFIX}Ab12Cd"),
    ] {
        assert!(ov.lookup(&p, 0).is_none(), "{p}");
        assert!(!ov.has_file(&p), "{p}");
    }
    // Planted after open, so startup sweep cannot remove it. Lookup and
    // has_file still have to treat the staging prefix as bookkeeping.
    let planted_name = format!("{COW_STAGING_PREFIX}Ab12Cd");
    fs::write(overlay.join(&planted_name), b"short").unwrap();
    let planted = format!("/{planted_name}");
    assert!(ov.lookup(&planted, 0).is_none(), "{planted}");
    assert!(!ov.has_file(&planted), "{planted}");
    // A base-archive member with the database name is hidden too.
    struct DbNamedBase;
    impl MountSource for DbNamedBase {
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            (path == "/.ratarmount.overlay.sqlite").then(keep_base_info)
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let ov2 = WriteOverlay::new_for_tests(Arc::new(DbNamedBase), dir.path().join("o")).unwrap();
    // Remove the host DB so only the base member could answer.
    fs::remove_file(dir.path().join("o").join(HIDDEN_DB)).unwrap();
    assert!(ov2.lookup("/.ratarmount.overlay.sqlite", 0).is_none());
}

/// Regression (Robo-Ilya, #97): create/delete/rename/truncate of the
/// database or a marker through the mount could destroy the tombstones.
#[test]
fn overlay_internal_names_refuse_mutation() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    let db_len = fs::metadata(overlay.join(HIDDEN_DB)).unwrap().len();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    let denied = |r: Result<()>| match r {
        Err(OverlayError::Io(e)) => e.kind() == io::ErrorKind::PermissionDenied,
        _ => false,
    };
    for p in [
        format!("/{HIDDEN_DB}"),
        format!("/{HIDDEN_DB}-journal"),
        format!("/{OVERLAY_MARKER}"),
        format!("/{LEGACY_OVERLAY_MARKER}"),
        format!("/sub/{OVERLAY_MARKER}"),
    ] {
        assert!(denied(ov.create_file(&p, 0o644).map(|_| ())), "create {p}");
        assert!(
            denied(ov.open_overlay_fd(&p, libc::O_RDONLY).map(|_| ())),
            "open {p}"
        );
        assert!(
            denied(ov.open_overlay_fd(&p, libc::O_WRONLY).map(|_| ())),
            "open w {p}"
        );
        assert!(denied(ov.unlink(&p)), "unlink {p}");
        assert!(denied(ov.mkdir(&p, 0o755)), "mkdir {p}");
        assert!(denied(ov.rmdir(&p)), "rmdir {p}");
        assert!(denied(ov.truncate(&p, 0)), "truncate {p}");
        assert!(denied(ov.create_symlink(&p, "x")), "symlink {p}");
        assert!(denied(ov.rename(&p, "/x")), "rename from {p}");
        assert!(denied(ov.rename("/keep.txt", &p)), "rename to {p}");
        assert!(denied(ov.ensure_modifiable(&p)), "cow {p}");
    }
    drop(ov);
    assert_eq!(fs::metadata(overlay.join(HIDDEN_DB)).unwrap().len(), db_len);
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    let ov = reopen_keep_overlay(&overlay).unwrap();
    assert!(ov.lookup("/keep.txt", 0).is_none(), "tombstone kept");
}

/// Keystone (#99): on a case-insensitive overlay folder a case variant
/// of the database or marker name is the real file, so it is refused and
/// hidden like the exact name.
#[test]
fn overlay_internal_names_ignore_ascii_case() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    let db_len = fs::metadata(overlay.join(HIDDEN_DB)).unwrap().len();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    let denied = |r: Result<()>| match r {
        Err(OverlayError::Io(e)) => e.kind() == io::ErrorKind::PermissionDenied,
        _ => false,
    };
    for p in [
        "/.RATARMOUNT.OVERLAY.SQLITE",
        "/.Ratarmount-Overlay.Used",
        "/.Ratarmount.Overlay.Sqlite-journal",
        "/sub/.RATARMOUNT-OVERLAY.USED/foo",
    ] {
        assert!(denied(ov.create_file(p, 0o644).map(|_| ())), "create {p}");
        assert!(denied(ov.unlink(p)), "unlink {p}");
        assert!(denied(ov.mkdir(p, 0o755)), "mkdir {p}");
        assert!(denied(ov.truncate(p, 0)), "truncate {p}");
        assert!(denied(ov.rename("/keep.txt", p)), "rename to {p}");
        assert!(ov.lookup(p, 0).is_none(), "lookup {p}");
    }
    drop(ov);
    assert_eq!(fs::metadata(overlay.join(HIDDEN_DB)).unwrap().len(), db_len);
    if cfg!(target_os = "linux") {
        assert!(!overlay.join(".RATARMOUNT.OVERLAY.SQLITE").exists());
    }
}

/// Plan skeptic (round 2): SMB/SFTP pass full paths, so a path *beneath*
/// a bookkeeping name must be refused before `create_dir_all`, hidden from
/// lookup/listing, and skipped by the commit walk.
#[test]
fn overlay_internal_names_refused_beneath_any_component() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    let denied = |r: Result<()>| match r {
        Err(OverlayError::Io(e)) => e.kind() == io::ErrorKind::PermissionDenied,
        _ => false,
    };
    let p = format!("/sub/{OVERLAY_MARKER}/foo");
    assert!(denied(ov.create_file(&p, 0o644).map(|_| ())), "create {p}");
    assert!(denied(ov.mkdir(&p, 0o755)), "mkdir {p}");
    assert!(denied(ov.rename("/keep.txt", &p)), "rename to {p}");
    assert!(!overlay.join("sub").join(OVERLAY_MARKER).exists());
    assert!(ov.lookup(&format!("/{HIDDEN_DB}/."), 0).is_none());
    // A child planted on the host under that name is invisible and
    // never appended by commit.
    fs::create_dir_all(overlay.join("sub").join(OVERLAY_MARKER)).unwrap();
    fs::write(overlay.join("sub").join(OVERLAY_MARKER).join("foo"), b"x").unwrap();
    fs::write(overlay.join("sub/keep.txt"), b"visible").unwrap();
    assert!(ov.lookup(&p, 0).is_none());
    assert!(ov.list(&format!("/sub/{OVERLAY_MARKER}")).is_none());
    drop(ov);
    let plan =
        collect_overlay_commit_plan_from_conn(&overlay, None, None, &HashSet::new()).unwrap();
    assert!(
        !plan.append_entries.is_empty()
            && plan
                .append_entries
                .iter()
                .all(|(e, _)| !e.split('/').any(is_overlay_internal_name)),
        "{:?}",
        plan.append_entries
    );
}

/// Plan skeptic (round 2): a non-regular entry under either marker name
/// fails closed even when the other marker is a regular file.
#[test]
fn overlay_markers_fail_closed_on_non_regular_sibling() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(LEGACY_OVERLAY_MARKER), b"").unwrap();
    fs::create_dir(dir.path().join(OVERLAY_MARKER)).unwrap();
    let e = overlay_markers(dir.path()).unwrap_err().to_string();
    assert!(e.contains("not a regular file"), "{e}");
    assert!(e.contains(OVERLAY_MARKER), "{e}");
}

/// Regression: a first open that fails after the marker was created
/// (SCHEMA on a read-only 0-byte database) must not leave the marker.
#[test]
fn overlay_first_open_failure_removes_marker() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    fs::create_dir(&overlay).unwrap();
    let db = overlay.join(HIDDEN_DB);
    fs::write(&db, b"").unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o444)).unwrap();
    if fs::OpenOptions::new().write(true).open(&db).is_ok() {
        eprintln!("skip: read-only file is writable (running as root?)");
        return;
    }
    let r = reopen_keep_overlay(&overlay);
    assert!(r.is_err(), "SCHEMA on a read-only DB must fail");
    assert!(
        !overlay.join(OVERLAY_MARKER).exists(),
        "marker must be removed"
    );
    fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(fs::metadata(&db).unwrap().len(), 0);
    reopen_keep_overlay(&overlay).expect("folder still opens as new");
}

/// Robo-Ilya: a directory at the database path is named as such.
#[test]
fn overlay_open_db_path_directory_is_named() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    remove_overlay_db(&overlay);
    fs::create_dir(overlay.join(HIDDEN_DB)).unwrap();
    let msg = msg_of(reopen_keep_overlay(&overlay));
    assert!(msg.contains("is a directory, not a database file"), "{msg}");
    let msg = match collect_overlay_commit_plan(&overlay) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("commit must be refused"),
    };
    assert!(msg.contains("is a directory"), "{msg}");
}

#[test]
fn overlay_open_accepts_new_empty_and_zero_byte() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let zero = dir.path().join("zero");
    fs::create_dir(&zero).unwrap();
    fs::write(zero.join(HIDDEN_DB), b"").unwrap();
    for ov in [&missing, &empty, &zero] {
        let o = reopen_keep_overlay(ov).unwrap_or_else(|e| panic!("{}: {e}", ov.display()));
        drop(o);
        assert!(ov.join(OVERLAY_MARKER).is_file(), "{}", ov.display());
        assert!(has_files_table(&ov.join(HIDDEN_DB)));
    }
}

/// Regression: (#160): a failed first open of a folder holding a 0-byte
/// database "put it back" by truncating the file through a descriptor of
/// its own. Closing that descriptor released every fcntl lock this
/// process held on the file, so another connection's SHARED lock was gone
/// (another process could then take EXCLUSIVE under it). The holder keeps
/// its lock, the file stays 0 bytes (SQLite's rollback), and the holder
/// still reads and writes.
#[test]
fn regression_failed_open_cleanup_keeps_empty_db_holders_lock() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().canonicalize().unwrap().join("zero");
    fs::create_dir(&overlay).unwrap();
    let db = overlay.join(HIDDEN_DB);
    fs::write(&db, b"").unwrap();
    let holder = Connection::open(&db).unwrap();
    holder
        .execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")
        .unwrap();
    assert!(
        crate::overlay_db::other_process_sees_lock(&db),
        "the holder's SHARED lock"
    );
    // The schema commit needs EXCLUSIVE, which the holder's SHARED lock
    // refuses: the open fails and takes the cleanup path.
    let error = msg_of(reopen_keep_overlay(&overlay));
    assert!(
        error.contains("locked") || error.contains("busy"),
        "{error}"
    );
    assert_eq!(
        fs::metadata(&db).unwrap().len(),
        0,
        "rolled back to 0 bytes"
    );
    assert!(
        crate::overlay_db::other_process_sees_lock(&db),
        "the failed open's cleanup released the holder's lock"
    );
    holder
        .execute_batch("SELECT count(*) FROM sqlite_master; COMMIT; CREATE TABLE t (x);")
        .unwrap();
}

/// Regression: (#160 fix round, #196): the failed first open removed the
/// database name whenever a stat before SQLite's open found nothing, even
/// when the name held another file by the time of the cleanup. A new
/// database the open created is removed. A file put at the name after
/// SQLite's open is left alone. The check proves the name still holds the
/// inode SQLite opened, not that this open created the file.
#[test]
fn regression_failed_first_open_removes_its_new_database_and_keeps_a_swapped_in_file() {
    let dir = tempfile::tempdir().unwrap();
    let fresh = dir.path().canonicalize().unwrap().join("fresh");
    fs::create_dir(&fresh).unwrap();
    FAIL_SCHEMA_STEP.with(|seam| *seam.borrow_mut() = Some(Box::new(|| {})));
    let error = msg_of(reopen_keep_overlay(&fresh));
    assert!(error.contains("schema step failed"), "{error}");
    assert!(!fresh.join(HIDDEN_DB).exists(), "the new database stayed");

    let swapped = dir.path().canonicalize().unwrap().join("swapped");
    fs::create_dir(&swapped).unwrap();
    let db = swapped.join(HIDDEN_DB);
    let other = dir.path().join("other.sqlite");
    fs::write(&other, b"another file").unwrap();
    let (hook_db, hook_other) = (db.clone(), other.clone());
    FAIL_SCHEMA_STEP.with(|seam| {
        *seam.borrow_mut() = Some(Box::new(move || {
            fs::rename(&hook_other, &hook_db).unwrap();
        }))
    });
    let error = msg_of(reopen_keep_overlay(&swapped));
    assert!(error.contains("schema step failed"), "{error}");
    assert_eq!(
        fs::read(&db).unwrap(),
        b"another file",
        "the cleanup removed a file it never opened"
    );
}

/// Overlays created before the marker existed get it on their next open.
#[test]
fn overlay_open_backfills_marker() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    fs::remove_file(overlay.join(OVERLAY_MARKER)).unwrap();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    assert!(ov.lookup("/keep.txt", 0).is_none(), "tombstone kept");
    assert!(overlay.join(OVERLAY_MARKER).is_file());
}

/// Regression: #222 a writable mount followed a symlinked database and wrote
/// through it instead of refusing with a next step.
#[cfg(unix)]
#[test]
fn regression_mount_refuses_symlinked_db() {
    let (dir, overlay) = overlay_with_keep_tombstone();
    let real = dir.path().join("real.sqlite");
    fs::rename(overlay.join(HIDDEN_DB), &real).unwrap();
    std::os::unix::fs::symlink(&real, overlay.join(HIDDEN_DB)).unwrap();
    let before = fs::read(&real).unwrap();
    for _ in 0..2 {
        let error = msg_of(reopen_keep_overlay(&overlay));
        assert!(
            error.contains("is a symlink; it must be a regular file"),
            "{error}"
        );
        assert!(
            error.contains("move the database file into place of the link"),
            "{error}"
        );
        assert!(error.contains("retry the writable mount"), "{error}");
        assert_eq!(fs::read(&real).unwrap(), before, "target unchanged");
    }
    fs::remove_file(&real).unwrap();
    // Regression: #239 dangling database links have the same policy refusal.
    assert!(
        msg_of(reopen_keep_overlay(&overlay)).contains("is a symlink; it must be a regular file")
    );
}

/// Regression: #222 swapping the classified database for a symlink to the
/// same inode bypassed identity checks; SQLite must refuse before any write.
#[cfg(unix)]
#[test]
fn regression_mount_refuses_db_swapped_for_symlink_after_classify() {
    let (dir, overlay) = overlay_with_keep_tombstone();
    let db = overlay.canonicalize().unwrap().join(HIDDEN_DB);
    let real = dir.path().join("real.sqlite");
    let before = fs::read(&db).unwrap();
    let id = crate::overlay_db::file_id(&fs::metadata(&db).unwrap());
    let target = real.clone();
    crate::overlay_db::AFTER_CLASSIFY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path| {
            fs::rename(path, &target).unwrap();
            std::os::unix::fs::symlink(&target, path).unwrap();
        }));
    });
    let result = reopen_keep_overlay(&overlay);
    crate::overlay_db::AFTER_CLASSIFY.with(|hook| *hook.borrow_mut() = None);
    assert!(
        fs::symlink_metadata(&db).unwrap().file_type().is_symlink(),
        "seam ran"
    );
    assert_eq!(
        crate::overlay_db::file_id(&fs::metadata(&db).unwrap()),
        id,
        "same inode"
    );
    let error = msg_of(result);
    assert!(
        error.contains("is a symlink; it must be a regular file"),
        "{error}"
    );
    assert!(
        error.contains("move the database file into place of the link"),
        "{error}"
    );
    assert!(error.contains("retry the writable mount"), "{error}");
    assert_eq!(fs::read(&real).unwrap(), before, "target unchanged");
}

/// Regression: #239 a writable mount refuses every companion link, both
/// at admission and when planted immediately before SQLite acquisition.
#[cfg(unix)]
#[test]
fn regression_mount_refuses_symlinked_companions() {
    for suffix in ["-wal", "-journal", "-shm"] {
        for after_classify in [false, true] {
            let (dir, overlay) = overlay_with_keep_tombstone();
            let db = overlay.canonicalize().unwrap().join(HIDDEN_DB);
            let companion = PathBuf::from(format!("{}{suffix}", db.display()));
            let target = dir.path().join("target");
            fs::write(&target, b"").unwrap();
            let before = fs::read(&db).unwrap();
            let marker_before = fs::read(overlay.join(OVERLAY_MARKER)).unwrap();
            if after_classify {
                let companion = companion.clone();
                let target = target.clone();
                crate::overlay_db::AFTER_CLASSIFY.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move |_| {
                        std::os::unix::fs::symlink(&target, &companion).unwrap();
                    }));
                });
            } else {
                std::os::unix::fs::symlink(&target, &companion).unwrap();
            }
            let result = reopen_keep_overlay(&overlay);
            crate::overlay_db::AFTER_CLASSIFY.with(|hook| *hook.borrow_mut() = None);
            let error = msg_of(result);
            assert!(
                error.contains(&companion.display().to_string()),
                "{suffix} seam={after_classify}: {error}"
            );
            assert!(
                error.contains("is a symlink; it must be a regular file"),
                "{error}"
            );
            assert!(fs::symlink_metadata(&companion)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(fs::read(&db).unwrap(), before, "database unchanged");
            assert_eq!(fs::read(&target).unwrap(), b"", "target unchanged");
            assert_eq!(
                fs::read(overlay.join(OVERLAY_MARKER)).unwrap(),
                marker_before
            );
        }
    }
}

/// Regression (r17 skeptic #2, R7-E2): a dangling symlink at the
/// database path was read as "no database" by `fs::metadata`. B8: a first
/// open (no marker yet) created a fresh database THROUGH the symlink,
/// outside the overlay. B7: the offline commit plan was built without the
/// tombstones. Both refuse; nothing is created at the target.
#[cfg(unix)]
#[test]
fn regression_dangling_db_symlink_is_not_an_absent_database() {
    let dir = tempfile::tempdir().unwrap();
    let mut failed = Vec::new();
    for site in ["B8 WriteOverlay::open", "B7 collect_overlay_commit_plan"] {
        let overlay = dir.path().join(site.split(' ').next().unwrap());
        fs::create_dir(&overlay).unwrap();
        let target = dir.path().join(format!(
            "{}-nowhere.sqlite",
            site.split(' ').next().unwrap()
        ));
        std::os::unix::fs::symlink(&target, overlay.join(HIDDEN_DB)).unwrap();
        let refused = if site.starts_with("B8") {
            WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay)
                .is_err()
        } else {
            collect_overlay_commit_plan(&overlay).is_err()
        };
        if !refused || target.exists() {
            failed.push(format!(
                "{site}: refused={refused} created={}",
                target.exists()
            ));
        }
    }
    assert!(failed.is_empty(), "failed rows: {failed:?}");
}

/// Regression: the marker must not be created through a planted symlink.
#[test]
fn overlay_marker_symlink_is_refused_and_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, b"secret").unwrap();
    let dangling_target = dir.path().join("created-outside");
    for (name, target) in [("a", &outside), ("b", &dangling_target)] {
        let overlay = dir.path().join(name);
        fs::create_dir(&overlay).unwrap();
        std::os::unix::fs::symlink(target, overlay.join(OVERLAY_MARKER)).unwrap();
        let r = WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay);
        assert!(r.is_err(), "symlinked marker must be refused");
    }
    assert_eq!(fs::read(&outside).unwrap(), b"secret");
    assert!(!dangling_target.exists());
}

#[test]
fn overlay_marker_is_hidden_kept_on_reset_and_not_committed() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    let ov = reopen_keep_overlay(&overlay).unwrap();
    let names: Vec<String> = ov
        .list_dirents("/")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!names.iter().any(|n| n == OVERLAY_MARKER), "{names:?}");
    assert!(ov.list_deleted("/").iter().any(|n| n == OVERLAY_MARKER));
    reset_overlay_dir(&overlay).unwrap();
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    assert!(overlay.join(HIDDEN_DB).is_file());
    drop(ov);
    let plan =
        collect_overlay_commit_plan_from_conn(&overlay, None, None, &HashSet::new()).unwrap();
    assert!(
        plan.append_entries.iter().all(|(p, _)| p != OVERLAY_MARKER),
        "{:?}",
        plan.append_entries
    );
    assert!(!plan.deleted_paths.contains(OVERLAY_MARKER));
}

/// Regression: a failing tombstone SELECT at open became an empty set, so
/// every unlinked archive member reappeared. Opening must fail instead.
#[test]
fn overlay_open_fails_when_tombstone_query_errors() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    {
        let conn = Connection::open(overlay.join(HIDDEN_DB)).unwrap();
        conn.execute_batch(r#"ALTER TABLE "files" RENAME COLUMN "deleted" TO "deleted_x";"#)
            .unwrap();
    } // EXCLUSIVE locking: drop before reopening.
    match reopen_keep_overlay(&overlay) {
        Ok(ov) => panic!(
            "overlay opened with an unreadable tombstone table; /keep.txt visible: {}",
            ov.lookup("/keep.txt", 0).is_some()
        ),
        Err(e) => assert!(
            matches!(e, OverlayError::Sqlite(_)) && e.to_string().contains("no such column"),
            "want the tombstone SELECT error, got {e}"
        ),
    }
}

/// Regression: an unreadable tombstone row was dropped by
/// `filter_map(ok)`, opening with a partial set (that member reappears).
#[test]
fn overlay_open_fails_when_a_tombstone_row_is_unreadable() {
    let (_dir, overlay) = overlay_with_keep_tombstone();
    {
        let conn = Connection::open(overlay.join(HIDDEN_DB)).unwrap();
        conn.execute(
            r#"INSERT INTO "files" (path, name, deleted) VALUES ('', X'FF', 1)"#,
            [],
        )
        .unwrap();
        let kind: String = conn
            .query_row(
                r#"SELECT typeof(name) FROM "files" WHERE path = '' AND deleted = 1 AND typeof(name) = 'blob'"#,
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kind, "blob", "TEXT affinity keeps blobs as blobs");
    }
    match reopen_keep_overlay(&overlay) {
        Ok(_) => panic!("overlay opened with a partial tombstone set"),
        Err(e) => assert!(
            matches!(
                e,
                OverlayError::Sqlite(rusqlite::Error::InvalidColumnType(..))
            ),
            "want InvalidColumnType from the tombstone row, got {e}"
        ),
    }
}

/// Regression: prune EACCES after a committed delete left `is_deleted` true.
///
/// Symptom: `forget_committed_overlay` deleted the `gone` row, then
/// `prune_empty_overlay_ancestors` returned before `tombstone_forget_many`,
/// so the in-memory set still hid `gone`.
#[test]
fn forget_committed_overlay_forgets_tombstone_when_prune_fails() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skip: euid 0 ignores mode 0o555");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(NullBase) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();

    let sub = ov.root.join("sub");
    fs::create_dir_all(sub.join("nested")).unwrap();
    fs::write(sub.join("nested").join("f"), b"payload").unwrap();
    {
        let db = ov.db.lock().expect("overlay db");
        db.execute(
            r#"INSERT OR REPLACE INTO "files" (path,name,deleted) VALUES ('','gone',1)"#,
            [],
        )
        .unwrap();
    }
    ov.tombstone_remember("gone");
    assert!(
        ov.is_deleted("gone"),
        "fixture must seed the in-memory tombstone"
    );

    // `sub` at 0o555 blocks removing `nested`. Restore before TempDir drops.
    struct RestoreMode {
        path: PathBuf,
        mode: u32,
    }
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
        }
    }
    let original_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&sub).unwrap().permissions().mode()
    };
    let _restore = RestoreMode {
        path: sub.clone(),
        mode: original_mode,
    };
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let plan = OverlayCommitPlan {
        known_hashes: BTreeMap::new(),
        written_hashes: BTreeMap::new(),
        metadata: BTreeMap::new(),
        xattrs: BTreeMap::new(),
        deletions_nul: Vec::new(),
        appends_nul: Vec::new(),
        deleted_paths: ["gone".into()].into_iter().collect(),
        append_entries: vec![("sub/nested/f".into(), false)],
    };
    let err = ov
        .forget_committed_overlay(&plan)
        .expect_err("prune remove_dir(sub/nested) must fail");
    let OverlayError::Io(ioe) = &err else {
        panic!("expected io::PermissionDenied from prune, got {err}");
    };
    assert_eq!(
        ioe.kind(),
        io::ErrorKind::PermissionDenied,
        "expected EACCES from prune, got {err}"
    );
    {
        let db = ov.db.lock().expect("overlay db");
        let n: i64 = db
            .query_row(
                r#"SELECT COUNT(*) FROM "files" WHERE path = '' AND name = 'gone'"#,
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(n, 0, "gone row must be deleted before prune fails");
    }
    assert!(
        !ov.is_deleted("gone"),
        "committed tombstone must leave the cache when prune fails"
    );
}

/// Regression: overlay open/create must not follow host symlinks outside root.
///
/// Symptom: `realpath` is join+normpath only; `libc::open` / `File::create`
/// follow symlinks, so a pre-seeded symlink under the overlay folder can
/// redirect writes to arbitrary host paths.
#[test]
fn overlay_rejects_symlink_escape_outside_root() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join("secret.txt");
    fs::write(&outside_file, b"secret-data").unwrap();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    // Plant a file symlink and a directory symlink pointing outside the overlay.
    std::os::unix::fs::symlink(&outside_file, overlay.join("escape")).unwrap();
    std::os::unix::fs::symlink(&outside, overlay.join("outdir")).unwrap();

    let base = Arc::new(NullBase) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();

    // create_file through file symlink must fail and not clobber outside content.
    let err = ov.create_file("/escape", 0o644);
    assert!(
        err.is_err(),
        "create_file through escape symlink must fail, got Ok"
    );
    assert_eq!(
        fs::read(&outside_file).unwrap(),
        b"secret-data",
        "outside file must remain untouched after create_file"
    );

    // open_overlay_fd must not follow the escape symlink either.
    let err = ov.open_overlay_fd("/escape", libc::O_RDWR | libc::O_CREAT);
    assert!(
        err.is_err(),
        "open_overlay_fd through escape symlink must fail, got Ok"
    );
    assert_eq!(
        fs::read(&outside_file).unwrap(),
        b"secret-data",
        "outside file must remain untouched after open_overlay_fd"
    );

    // create under a directory symlink must not write outside the overlay.
    let err = ov.create_file("/outdir/pwned.txt", 0o644);
    assert!(
        err.is_err(),
        "create_file under dir symlink must fail, got Ok"
    );
    assert!(
        !outside.join("pwned.txt").exists(),
        "must not create files outside overlay via dir symlink"
    );

    // mkdir via escape dir symlink must fail.
    let err = ov.mkdir("/outdir/evil-dir", 0o755);
    assert!(err.is_err(), "mkdir under dir symlink must fail, got Ok");
    assert!(
        !outside.join("evil-dir").exists(),
        "must not mkdir outside overlay via dir symlink"
    );

    // Normal create inside overlay still works.
    let fd = ov.create_file("/safe.txt", 0o644).expect("safe create");
    assert!(fd >= 0);
    unsafe {
        libc::close(fd);
    }
    assert!(overlay.join("safe.txt").exists() || ov.root().join("safe.txt").exists());
}

/// Counts `list()` so we can prove WriteOverlay uses `base.list_dirents`.
struct ListCallCounter {
    inner: ratarmount_formats_zip::ZipMountSource,
    list_calls: std::sync::atomic::AtomicUsize,
}

impl MountSource for ListCallCounter {
    fn list(&self, path: &str) -> Option<ListResult> {
        self.list_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.list(path)
    }

    fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        self.inner.list_dirents(path)
    }

    fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo> {
        self.inner.lookup(path, file_version)
    }

    fn versions(&self, path: &str) -> u32 {
        self.inner.versions(path)
    }

    fn open(
        &self,
        file_info: &FileInfo,
        buffering: i32,
    ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        self.inner.open(file_info, buffering)
    }

    fn is_immutable(&self) -> bool {
        self.inner.is_immutable()
    }
}

fn zip_counted_base() -> (
    tempfile::TempDir,
    Arc<ListCallCounter>,
    &'static [u8],
    &'static [u8],
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-base.zip");
    let a: &'static [u8] = b"alpha-payload\n";
    let b: &'static [u8] = b"bravo-bytes-here\n";
    write_sample_zip(
        &path,
        &[
            ("a.txt", a, CompressionMethod::Stored),
            ("b.bin", b, CompressionMethod::Stored),
        ],
    );
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ..ratarmount_core::OpenOptions::default()
    };
    let zip = ratarmount_formats_zip::ZipMountSource::open(&path, None, &opts, "test", true)
        .expect("open zip");
    let counted = Arc::new(ListCallCounter {
        inner: zip,
        list_calls: std::sync::atomic::AtomicUsize::new(0),
    });
    (dir, counted, a, b)
}

/// Regression: `-w` readdir called `base.list()`.
#[test]
fn overlay_list_dirents_base_plus_overlay_minus_deletes_without_base_list() {
    let (dir, counted, _a, b) = zip_counted_base();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::clone(&counted) as Arc<dyn MountSource>, &overlay)
        .expect("overlay");

    ov.unlink("/a.txt").expect("delete base a.txt");
    let fd = ov.create_file("/c.txt", 0o644).expect("overlay create");
    unsafe {
        libc::close(fd);
    }
    fs::write(ov.root().join("c.txt"), b"overlay-only\n").unwrap();

    let dents = ov.list_dirents("/").expect("cheap overlay dirents");
    assert_eq!(
        counted.list_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "WriteOverlay::list_dirents must not call base.list() (fat FileInfo map)"
    );
    let by_name: BTreeMap<_, _> = dents.into_iter().map(|d| (d.name, d.size)).collect();
    assert!(
        !by_name.contains_key("a.txt"),
        "deleted base name must be gone: {by_name:?}"
    );
    assert_eq!(by_name.get("b.bin").copied(), Some(b.len() as u64));
    assert_eq!(
        by_name.get("c.txt").copied(),
        Some(b"overlay-only\n".len() as u64)
    );
    assert!(
        !by_name.keys().any(|n| n.starts_with(HIDDEN_DB)),
        "overlay DB must stay hidden: {by_name:?}"
    );
}

/// Regression: create-then-list reported leftover base size.
#[test]
fn overlay_list_dirents_create_empty_has_size_zero() {
    let (dir, counted, a, _b) = zip_counted_base();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::clone(&counted) as Arc<dyn MountSource>, &overlay)
        .expect("overlay");

    assert!(
        !a.is_empty(),
        "base member must have a leftover size to regress against"
    );
    let fd = ov
        .create_file("/a.txt", 0o644)
        .expect("create empty overlay");
    unsafe {
        libc::close(fd);
    }

    let dents = ov.list_dirents("/").expect("cheap overlay dirents");
    assert_eq!(
        counted.list_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "WriteOverlay::list_dirents must not call base.list()"
    );
    let a_dent = dents
        .iter()
        .find(|d| d.name == "a.txt")
        .expect("overlay-created a.txt");
    assert_eq!(
        a_dent.size,
        0,
        "create-then-list must not report leftover base size {}",
        a.len()
    );
}

fn catalog_member_path(m: &ratarmount_index::VisibleMember) -> String {
    if m.path.is_empty() || m.path == "/" {
        format!("/{}", m.name)
    } else {
        format!("{}/{}", m.path, m.name)
    }
}

fn overlay_write_bytes(ov: &WriteOverlay, path: &str, bytes: &[u8]) {
    let fd = ov.create_file(path, 0o644).expect("create");
    {
        use std::os::unix::io::FromRawFd;
        let mut f = unsafe { File::from_raw_fd(fd) };
        f.write_all(bytes).unwrap();
    }
    ov.release_write_fd(fd);
}

/// Documented extract order: catalog flatten, then overlay-only names.
fn concat_catalog_then_overlay(catalog: &[String], overlay: &[String]) -> Vec<String> {
    let mut out = catalog.to_vec();
    out.extend(overlay.iter().cloned());
    out
}

/// Forwards to `inner` except `/gen.txt`, a generated `S_IFREG` (not a flatten payload).
struct WithGeneratedReg {
    inner: Arc<dyn MountSource>,
}

impl MountSource for WithGeneratedReg {
    fn list(&self, path: &str) -> Option<ListResult> {
        self.inner.list(path)
    }
    fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo> {
        if normpath(path) == "/gen.txt" {
            return Some(FileInfo {
                size: 1,
                mtime: 0.0,
                mode: ratarmount_core::S_IFREG | 0o644,
                linkname: String::new(),
                uid: 0,
                gid: 0,
                userdata: vec![UserData::Tar(ratarmount_core::SQLiteIndexedTarUserData {
                    offset: 0,
                    offsetheader: Some(0),
                    istar: true,
                    issparse: false,
                    isgenerated: true,
                    recursiondepth: 0,
                })],
            });
        }
        self.inner.lookup(path, file_version)
    }
    fn open(
        &self,
        file_info: &FileInfo,
        buffering: i32,
    ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        self.inner.open(file_info, buffering)
    }
    fn is_immutable(&self) -> bool {
        self.inner.is_immutable()
    }
}

/// Regression: overlay create is visible after catalog flatten members.
/// Catalog flatten stays overlay-free; COW of a catalog path is not overlay-only.
#[test]
fn regression_overlay_only_names_listed_after_catalog_flatten() {
    let dir = tempfile::tempdir().unwrap();
    let z = b"z-payload\n";
    let a = b"a-payload\n";
    let bytes = pack_tar(&[
        ustar_file("z.txt", z),
        ustar_file("a.txt", a),
        ustar_symlink("link.txt", "a.txt"),
    ]);
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ..ratarmount_core::OpenOptions::default()
    };
    let tar = SqliteIndexedTar::create_index_from_reader(
        std::io::Cursor::new(bytes),
        Path::new("overlay-extract.tar"),
        None,
        &opts,
        "test",
    )
    .expect("index tar");
    let catalog = tar
        .index()
        .list_visible_files_by_offset()
        .expect("flatten stays overlay-free");
    let catalog_paths: Vec<String> = catalog.iter().map(catalog_member_path).collect();
    assert_eq!(
        catalog_paths,
        vec!["/z.txt".to_string(), "/a.txt".to_string()],
        "offset flatten is archive order, not name order; symlink is not a payload"
    );

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    // Default CLI stack is FileVersionLayer then WriteOverlay; last userdata
    // is `versionlayer:file`, not Tar.
    let stacked = crate::FileVersionLayer::new(Arc::new(WithGeneratedReg {
        inner: Arc::new(tar) as Arc<dyn MountSource>,
    }));
    let ov =
        WriteOverlay::new_for_tests(Arc::new(stacked) as Arc<dyn MountSource>, &overlay).unwrap();
    let z_fi = ov.current_base().lookup("/z.txt", 0).expect("z.txt");
    assert!(
        matches!(z_fi.userdata.last(), Some(UserData::Other(s)) if s == "versionlayer:file"),
        "FileVersionLayer must own last userdata: {:?}",
        z_fi.userdata.last()
    );
    overlay_write_bytes(&ov, "/new.txt", b"overlay-create\n");
    overlay_write_bytes(&ov, "/ov/nested.bin", b"nested-only\n");
    overlay_write_bytes(&ov, "/z.txt", b"cow-replace\n");
    overlay_write_bytes(&ov, "/link.txt", b"was-symlink\n");
    overlay_write_bytes(&ov, "/gen.txt", b"was-generated\n");

    let ov_names = overlay_only_names(&ov);
    assert_eq!(
        ov_names,
        vec![
            "/gen.txt".to_string(),
            "/link.txt".to_string(),
            "/new.txt".to_string(),
            "/ov/nested.bin".to_string()
        ],
        "creates + symlink replace + generated S_IFREG; COW of /z.txt excluded: {ov_names:?}"
    );
    assert!(
        !ov_names.iter().any(|p| p == "/z.txt" || p == "/a.txt"),
        "catalog flatten payloads must not appear in overlay_only_names: {ov_names:?}"
    );
    assert!(
        !catalog_paths
            .iter()
            .any(|p| { p == "/new.txt" || p == "/ov/nested.bin" || p == "/link.txt" }),
        "catalog flatten must stay overlay-free: {catalog_paths:?}"
    );

    assert_eq!(
        concat_catalog_then_overlay(&catalog_paths, &ov_names),
        vec![
            "/z.txt".to_string(),
            "/a.txt".to_string(),
            "/gen.txt".to_string(),
            "/link.txt".to_string(),
            "/new.txt".to_string(),
            "/ov/nested.bin".to_string(),
        ],
        "overlay-only host paths listed last"
    );
    assert!(ov.has_file("/new.txt"));
    assert!(ov.has_file("/ov/nested.bin"));
    assert!(ov.has_file("/link.txt"));
    assert!(ov.has_file("/gen.txt"));
}

/// Regression: restore loop must not SeekFrom::Start to cookie.offset on overlay names.
/// Dummy CompactOpenCookie (offsetheader = -1) would seek the base at garbage.
#[test]
fn regression_overlay_only_restore_does_not_seek_cookie_offset() {
    let dir = tempfile::tempdir().unwrap();
    let z = b"z-payload\n";
    let a = b"a-payload\n";
    let bytes = pack_tar(&[ustar_file("z.txt", z), ustar_file("a.txt", a)]);
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ..ratarmount_core::OpenOptions::default()
    };
    let tar = SqliteIndexedTar::create_index_from_reader(
        std::io::Cursor::new(bytes.clone()),
        Path::new("overlay-restore.tar"),
        None,
        &opts,
        "test",
    )
    .expect("index tar");
    let catalog = tar.index().list_visible_files_by_offset().expect("flatten");

    struct StartLog {
        inner: std::io::Cursor<Vec<u8>>,
        starts: Vec<u64>,
    }
    impl Read for StartLog {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }
    impl Seek for StartLog {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            if let SeekFrom::Start(n) = from {
                self.starts.push(n);
            }
            self.inner.seek(from)
        }
    }

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::new(tar) as Arc<dyn MountSource>, &overlay).unwrap();
    overlay_write_bytes(&ov, "/new.txt", b"overlay-create\n");
    let ov_names = overlay_only_names(&ov);
    assert_eq!(ov_names, vec!["/new.txt".to_string()]);

    let mut reader = StartLog {
        inner: std::io::Cursor::new(bytes),
        starts: Vec::new(),
    };
    for mem in &catalog {
        reader.seek(SeekFrom::Start(mem.cookie.offset)).unwrap();
        let mut buf = vec![0u8; mem.cookie.size as usize];
        reader.read_exact(&mut buf).unwrap();
    }
    let catalog_starts = reader.starts.len();
    assert!(
        catalog_starts >= 2,
        "catalog restore seeks: {:?}",
        reader.starts
    );

    for virt in ov_names {
        assert!(
            ov.has_file(&virt),
            "overlay-only {virt} must open via has_file / overlay fd"
        );
        let fi = ov.lookup(&virt, 0).expect("overlay lookup");
        match fi.userdata.last() {
            Some(UserData::Other(s)) if s.starts_with("overlay:") => {}
            other => {
                panic!("overlay-only must not carry a catalog CompactOpenCookie: {other:?}")
            }
        }
        let mut r = ov.open(&fi, 0).expect("overlay fd");
        let mut body = Vec::new();
        r.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"overlay-create\n");
    }
    assert_eq!(
        reader.starts.len(),
        catalog_starts,
        "overlay names must not SeekFrom::Start cookie.offset, starts={:?}",
        reader.starts
    );
}

fn make_tiny_tar(dir: &Path, members: &[(&str, &[u8])]) -> PathBuf {
    let tree = dir.join("tree");
    fs::create_dir_all(&tree).unwrap();
    for (name, body) in members {
        let p = tree.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    }
    let tar = dir.join("a.tar");
    let mut cmd = StdCommand::new("tar");
    cmd.arg("-cf").arg(&tar).arg("-C").arg(&tree);
    for (name, _) in members {
        cmd.arg(name);
    }
    assert!(cmd.status().unwrap().success());
    tar
}

#[test]
fn overlay_rename_and_symlink_persist() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    let fd = ov.create_file("/src.txt", 0o644).unwrap();
    unsafe {
        libc::close(fd);
    }
    fs::write(overlay.join("src.txt"), b"renamed-bytes\n").unwrap();
    ov.rename("/src.txt", "/dst.txt").expect("rename");
    assert!(ov.lookup("/src.txt", 0).is_none());
    let fi = ov.lookup("/dst.txt", 0).expect("dst");
    assert_eq!(fi.size, b"renamed-bytes\n".len() as u64);

    ov.create_symlink("/link", "dst.txt").expect("symlink");
    let link = ov.lookup("/link", 0).expect("link info");
    assert!(ratarmount_core::is_lnk_mode(link.mode));
    assert_eq!(link.linkname, "dst.txt");
    let dents = ov.list_dirents("/").unwrap();
    let names: Vec<_> = dents.iter().map(|d| d.name.as_str()).collect();
    assert!(names.contains(&"dst.txt"), "{names:?}");
    assert!(names.contains(&"link"), "{names:?}");
}

/// Regression: renaming (or COW-ing) a base symlink must materialize a
/// symlink in the overlay — copying its "content" yielded an empty
/// regular file, and a later commit dropped the link member entirely.
#[test]
fn rename_base_symlink_stays_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().join("base");
    fs::create_dir_all(&base_dir).unwrap();
    fs::write(base_dir.join("target.txt"), b"payload\n").unwrap();
    std::os::unix::fs::symlink("target.txt", base_dir.join("link")).unwrap();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let base = crate::folder::FolderMountSource::new(&base_dir).unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::new(base) as Arc<dyn MountSource>, &overlay).unwrap();

    ov.rename("/link", "/link2").expect("rename symlink");
    let meta = fs::symlink_metadata(overlay.join("link2")).expect("overlay link2");
    assert!(
        meta.file_type().is_symlink(),
        "rename must COW a symlink as a symlink, got {:?}",
        meta.file_type()
    );
    assert_eq!(
        fs::read_link(overlay.join("link2")).unwrap(),
        std::path::PathBuf::from("target.txt")
    );
    let fi = ov.lookup("/link2", 0).expect("lookup link2");
    assert!(ratarmount_core::is_lnk_mode(fi.mode));
    assert_eq!(fi.linkname, "target.txt");
    assert!(ov.lookup("/link", 0).is_none(), "old name must be gone");
}

/// Regression: rmdir must refuse non-empty union dirs (base children
/// included) and non-directories — committing a bare dir tombstone would
/// recursively delete or orphan the children depending on commit format.
#[test]
fn rmdir_refuses_nonempty_and_non_dir() {
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().join("base");
    fs::create_dir_all(base_dir.join("full")).unwrap();
    fs::write(base_dir.join("full").join("a.txt"), b"a\n").unwrap();
    fs::create_dir_all(base_dir.join("empty")).unwrap();
    fs::write(base_dir.join("file.txt"), b"f\n").unwrap();

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let base = crate::folder::FolderMountSource::new(&base_dir).unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::new(base) as Arc<dyn MountSource>, &overlay).unwrap();

    let err = ov.rmdir("/full").expect_err("non-empty base dir");
    assert!(
        err.to_string().contains("not empty"),
        "unexpected error: {err}"
    );
    let err = ov.rmdir("/file.txt").expect_err("file is not a dir");
    assert!(
        err.to_string().contains("not a directory"),
        "unexpected error: {err}"
    );
    let err = ov.rmdir("/missing").expect_err("missing path");
    assert!(
        err.to_string().contains("no such directory"),
        "unexpected error: {err}"
    );
    ov.rmdir("/empty").expect("empty dir rmdir");
    assert!(
        ov.lookup("/empty", 0).is_none(),
        "empty dir must be gone from the union view"
    );
    // Children of the refused dir are untouched.
    let fi = ov.lookup("/full/a.txt", 0).expect("child survives");
    assert_eq!(fi.size, 2);
}

/// Regression: rename must not modify the destination when the source
/// COW fails — copy the source first.
#[test]
fn rename_keeps_destination_when_source_cow_fails() {
    struct FailOpenBase;
    impl MountSource for FailOpenBase {
        fn list(&self, _path: &str) -> Option<ListResult> {
            Some(ListResult::Infos(Default::default()))
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            if path == "/" {
                return Some(create_root_file_info());
            }
            if path == "/src" {
                return Some(FileInfo {
                    size: 5,
                    mtime: 0.0,
                    mode: ratarmount_core::S_IFREG | 0o644,
                    linkname: String::new(),
                    uid: 0,
                    gid: 0,
                    userdata: vec![],
                });
            }
            None
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "boom"))
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let ov = WriteOverlay::new_for_tests(Arc::new(FailOpenBase) as Arc<dyn MountSource>, &overlay)
        .unwrap();
    let fd = ov.create_file("/dst", 0o644).unwrap();
    unsafe {
        libc::close(fd);
    }
    fs::write(overlay.join("dst"), b"precious\n").unwrap();

    let err = ov.rename("/src", "/dst").expect_err("source COW must fail");
    assert!(
        err.to_string().contains("boom"),
        "expected the COW error, got: {err}"
    );
    assert_eq!(
        fs::read(overlay.join("dst")).unwrap(),
        b"precious\n",
        "destination must survive a failed rename"
    );
    assert!(ov.lookup("/dst", 0).is_some(), "dst still listed");
}

/// Regression: #259 live nested overlay adds must not become self-hardlinks or
/// read as 0 B on remount. This checks a cold index rebuild, not a warm sidecar reopen.
#[test]
fn regression_259_live_commit_nested_file_no_self_hardlink() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    fs::write(
        &archive,
        pack_tar(&[ustar_file("a/b/g.txt", b"original\n")]),
    )
    .unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(open_uncompressed_tar_base(&archive, false), &overlay).unwrap();
    fs::create_dir_all(overlay.join("a/b")).unwrap();
    fs::write(overlay.join("a/b/new.txt"), b"hello\n").unwrap();

    match ov.commit_uncompressed_tar_atomic(&archive) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("commit_uncompressed_tar_atomic: {other:?}"),
    }

    let list = tar_env_command()
        .arg("-tvf")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "tar listing: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(
        !text
            .lines()
            .any(|line| line.contains("a/b/new.txt") && line.contains("link to")),
        "nested add became a hardlink: {text}"
    );
    let base = open_uncompressed_tar_base(&archive, false);
    assert_eq!(read_member(base.as_ref(), "/a/b/new.txt"), b"hello\n");
    assert_eq!(read_member(base.as_ref(), "/a/b/g.txt"), b"original\n");
}

/// Regression: #259 live append must not restamp an explicit private archive
/// parent when adding a child. Check metadata and payloads on cold reopen.
#[cfg(unix)]
#[test]
fn regression_259_live_commit_preserves_existing_dir() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    fs::write(
        &archive,
        pack_tar(&[
            ustar_file("a/keep.txt", b"original\n"),
            UstarMember {
                path: "a/",
                payload: UstarPayload::Directory,
                mode: 0o700,
                uid: 123,
                gid: 456,
                mtime: 1_000_000_000,
                xattrs: &[],
            },
        ]),
    )
    .unwrap();
    let overlay = dir.path().join("ov");
    let base = open_uncompressed_tar_base(&archive, false);
    assert_eq!(
        base.lookup("/a", 0).unwrap().mode,
        ratarmount_core::S_IFDIR | 0o700
    );
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    let fd = ov.create_file("/a/extra.txt", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    fs::write(overlay.join("a/extra.txt"), b"extra child\n").unwrap();
    assert!(!ov
        .plan_for_commit(None, &HashSet::new())
        .unwrap()
        .has_metadata_changes());

    match ov.commit_uncompressed_tar_atomic(&archive) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("commit_uncompressed_tar_atomic: {other:?}"),
    }

    let list = tar_env_command()
        .arg("-tvf")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "tar listing: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(
        !text
            .lines()
            .any(|line| line.contains("a/extra.txt") && line.contains("link to")),
        "new child became a hardlink: {text}"
    );
    let base = open_uncompressed_tar_base(&archive, false);
    let parent = base.lookup("/a", 0).expect("existing directory");
    assert_eq!(parent.mode, ratarmount_core::S_IFDIR | 0o700);
    assert_eq!((parent.uid, parent.gid), (123, 456));
    assert_eq!(parent.mtime, 1_000_000_000.0);
    assert_eq!(read_member(base.as_ref(), "/a/extra.txt"), b"extra child\n");
    assert_eq!(read_member(base.as_ref(), "/a/keep.txt"), b"original\n");
}

/// Regression: #259 live non-recursive append must preserve a populated directory's
/// 0700 mode on cold reopen, without self-hardlinks or lost child payloads.
#[cfg(unix)]
#[test]
fn regression_259_live_commit_populated_dir_mode() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    fs::write(
        &archive,
        pack_tar(&[ustar_file("a/keep.txt", b"original\n")]),
    )
    .unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(open_uncompressed_tar_base(&archive, false), &overlay).unwrap();
    ov.mkdir("/a/b", 0o700).unwrap();
    fs::write(overlay.join("a/b/new.txt"), b"private child\n").unwrap();

    match ov.commit_uncompressed_tar_atomic(&archive) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("commit_uncompressed_tar_atomic: {other:?}"),
    }

    let list = tar_env_command()
        .arg("-tvf")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "tar listing: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(
        !text
            .lines()
            .any(|line| line.contains("a/b/new.txt") && line.contains("link to")),
        "nested add became a hardlink: {text}"
    );
    let base = open_uncompressed_tar_base(&archive, false);
    assert_eq!(
        base.lookup("/a/b", 0).expect("new directory").mode,
        ratarmount_core::S_IFDIR | 0o700,
        "populated directory permissions widened"
    );
    assert_eq!(
        read_member(base.as_ref(), "/a/b/new.txt"),
        b"private child\n"
    );
    assert_eq!(read_member(base.as_ref(), "/a/keep.txt"), b"original\n");
}

/// Regression: #259 an idle child moved into recent private directories must
/// commit their modes before pruning can discard pending rows. Cold-index reopen
/// must retain payloads and avoid self-hardlinks, including with a hot sibling.
#[cfg(unix)]
#[test]
fn regression_259_live_commit_idle_preserves_recent_parent_mode() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for hot_sibling in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(
            &archive,
            pack_tar(&[ustar_file("a/keep.txt", b"original\n")]),
        )
        .unwrap();
        let overlay = dir.path().join("ov");
        let ov = WriteOverlay::new_for_tests(open_uncompressed_tar_base(&archive, false), &overlay)
            .unwrap();
        let fd = ov.create_file("/staged.txt", 0o644).unwrap();
        ov.close_overlay_fd(fd);
        fs::write(overlay.join("staged.txt"), b"private child\n").unwrap();
        set_mtime_age(&overlay.join("staged.txt"), Duration::from_secs(7200));
        ov.mkdir("/a/b", 0o700).unwrap();
        ov.mkdir("/a/b/private", 0o700).unwrap();
        ov.rename("/staged.txt", "/a/b/private/new.txt").unwrap();
        if hot_sibling {
            fs::write(overlay.join("a/b/private/hot.txt"), b"still hot\n").unwrap();
        }
        let idle_for = Duration::from_secs(3600);
        let cutoff = SystemTime::now().checked_sub(idle_for).unwrap();
        assert!(overlay_entry_is_idle(
            &overlay.join("a/b/private/new.txt"),
            cutoff,
            &HashSet::new()
        ));
        for parent in ["a/b", "a/b/private"] {
            assert!(!overlay_entry_is_idle(
                &overlay.join(parent),
                cutoff,
                &HashSet::new()
            ));
        }

        match ov.commit_live_idle(&archive, idle_for, |p| {
            Ok(open_uncompressed_tar_base(p, false))
        }) {
            Ok(true) => {}
            Err(e) if soft_skip_gnu_tar_commit(&e) => {
                eprintln!("skip: {e}");
                return;
            }
            other => panic!("commit_live_idle (hot sibling={hot_sibling}): {other:?}"),
        }

        let base = open_uncompressed_tar_base(&archive, false);
        for parent in ["/a/b", "/a/b/private"] {
            assert_eq!(
                base.lookup(parent, 0)
                    .expect("committed private directory")
                    .mode,
                ratarmount_core::S_IFDIR | 0o700,
                "parent mode lost for {parent} (hot sibling={hot_sibling})"
            );
        }
        assert_eq!(
            read_member(base.as_ref(), "/a/b/private/new.txt"),
            b"private child\n"
        );
        assert_eq!(read_member(base.as_ref(), "/a/keep.txt"), b"original\n");
        assert!(base.lookup("/a/b/private/hot.txt", 0).is_none());
        assert!(!overlay.join("a/b/private/new.txt").exists());
        assert_eq!(overlay.join("a/b").exists(), hot_sibling);
        if hot_sibling {
            assert_eq!(
                fs::read(overlay.join("a/b/private/hot.txt")).unwrap(),
                b"still hot\n"
            );
        }
        let list = tar_env_command()
            .arg("-tvf")
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            list.status.success(),
            "tar listing: {}",
            String::from_utf8_lossy(&list.stderr)
        );
        let text = String::from_utf8_lossy(&list.stdout);
        assert!(
            !text
                .lines()
                .any(|line| line.contains("a/b/private/new.txt") && line.contains("link to")),
            "idle child became a hardlink: {text}"
        );
        assert!(!ov
            .commit_live_idle(&archive, idle_for, |_| panic!("nothing else is idle"))
            .unwrap());
    }
}

#[test]
fn live_commit_uncompressed_tar_add_replace_delete_no_duplicate() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let old_payload = dir.path().join("old-expected.bin");
    fs::write(&old_payload, b"old-body\n").unwrap();
    let new_payload = dir.path().join("new-expected.bin");
    fs::write(&new_payload, b"new-body-unique\n").unwrap();
    let replaced_payload = dir.path().join("replaced-expected.bin");
    fs::write(&replaced_payload, b"replaced-body\n").unwrap();

    let tar = make_tiny_tar(
        dir.path(),
        &[
            ("old.txt", &fs::read(&old_payload).unwrap()),
            ("gone.txt", b"delete-me\n"),
            ("keep.txt", b"orig-keep\n"),
        ],
    );
    let _ = replaced_payload;

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ..ratarmount_core::OpenOptions::default()
    };
    let mut materialised = None;
    let base = ratarmount_formats_tar::SqliteIndexedTar::create_index(
        &tar,
        &tar,
        None,
        &opts,
        "test",
        &mut materialised,
    )
    .expect("index tar");
    let ov = WriteOverlay::new_for_tests(Arc::new(base) as Arc<dyn MountSource>, &overlay).unwrap();
    fs::write(overlay.join("new.txt"), fs::read(&new_payload).unwrap()).unwrap();
    fs::write(overlay.join("keep.txt"), b"replaced-body\n").unwrap();
    ov.unlink("/gone.txt").expect("mark gone deleted");

    match ov.commit_uncompressed_tar_atomic(&tar) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("commit_uncompressed_tar_atomic: {other:?}"),
    }

    let list = StdCommand::new("tar")
        .args(["-tf"])
        .arg(&tar)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("new.txt"), "{text}");
    assert!(text.contains("old.txt"), "{text}");
    assert!(text.contains("keep.txt"), "{text}");
    assert!(
        !text.contains("gone.txt"),
        "deleted member still listed: {text}"
    );
    let new_count = text
        .lines()
        .filter(|l| l.trim_end_matches('/') == "new.txt")
        .count();
    assert_eq!(new_count, 1, "first commit must not duplicate: {text}");

    let extracted = dir.path().join("ex");
    fs::create_dir_all(&extracted).unwrap();
    assert!(StdCommand::new("tar")
        .args(["-xf"])
        .arg(&tar)
        .arg("-C")
        .arg(&extracted)
        .status()
        .unwrap()
        .success());
    assert!(
        fs::read(extracted.join("new.txt")).unwrap() == fs::read(&new_payload).unwrap(),
        "new.txt must cmp to overlay source file"
    );
    assert_eq!(
        fs::read(extracted.join("keep.txt")).unwrap(),
        b"replaced-body\n"
    );

    ov.reset_overlay_contents().expect("reset");
    assert!(!overlay.join("new.txt").exists());
    match ov.commit_uncompressed_tar_atomic(&tar) {
        Ok(false) => {}
        Ok(true) => panic!("second commit with empty overlay must be a no-op"),
        Err(e) => panic!("second commit: {e}"),
    }
    let list2 = StdCommand::new("tar")
        .args(["-tf"])
        .arg(&tar)
        .output()
        .unwrap();
    let text2 = String::from_utf8_lossy(&list2.stdout);
    let new_count2 = text2
        .lines()
        .filter(|l| l.trim_end_matches('/') == "new.txt")
        .count();
    assert_eq!(new_count2, 1, "second tick must not duplicate: {text2}");
}

/// Regression: GNU tar `--delete` without `--ignore-zeros` stops at the
/// first TAR EOF and rewrites only the first complete archive, destroying
/// later concatenated members (symptom: `second.txt` gone after deleting
/// `first.txt` from `cat a.tar b.tar`).
#[test]
fn live_commit_uncompressed_tar_concatenated_delete_keeps_later_archive() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("live-tar-first");
    let second = generated_payload("live-tar-second");
    let archive = dir.path().join("a.tar");
    let mut combined = pack_tar(&[ustar_file("first.txt", &first)]);
    combined.extend(pack_tar(&[ustar_file("second.txt", &second)]));
    fs::write(&archive, &combined).unwrap();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&archive, true), &overlay);
    ov.unlink("/first.txt")
        .expect("unlink first complete-TAR member");
    match ov.commit_live(&archive, |p| Ok(open_uncompressed_tar_base(p, true))) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("live commit concatenated delete: {other:?}"),
    }

    let src = open_uncompressed_tar_base(&archive, true);
    assert!(
        src.lookup("/first.txt", 0).is_none(),
        "deleted first-frame name must be gone"
    );
    assert_eq!(
        read_member(src.as_ref(), "/second.txt"),
        second,
        "later complete TAR must survive GNU tar --delete"
    );
}

/// Regression: offline `--commit-overlay` used the same GNU tar `--delete`
/// without `--ignore-zeros`, so a first-frame delete dropped later
/// concatenated archives (and later-frame deletes were "Not found").
#[test]
fn commit_overlay_uncompressed_tar_concatenated_delete_keeps_later_archive() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("off-tar-first");
    let second = generated_payload("off-tar-second");
    let archive = dir.path().join("a.tar");
    let mut combined = pack_tar(&[ustar_file("first.txt", &first)]);
    combined.extend(pack_tar(&[ustar_file("second.txt", &second)]));
    fs::write(&archive, &combined).unwrap();
    let before = fs::read(&archive).unwrap();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&archive, true), &overlay);
    ov.unlink("/first.txt")
        .expect("unlink first complete-TAR member");
    drop(ov);

    match commit_overlay(&overlay, &archive, &yes_commit_opts()) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            // #73: offline uncompressed must not mutate the archive when GNU
            // tar `--delete` fails (Debian lseek EOVERFLOW). Soft-skip the
            // member asserts on broken hosts after checking fail-closed.
            assert_eq!(
                fs::read(&archive).unwrap(),
                before,
                "offline uncompressed commit must leave archive unchanged on GNU tar delete failure"
            );
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("offline concatenated delete: {other:?}"),
    }

    let src = open_uncompressed_tar_base(&archive, true);
    assert!(
        src.lookup("/first.txt", 0).is_none(),
        "deleted first-frame name must be gone"
    );
    assert_eq!(
        read_member(src.as_ref(), "/second.txt"),
        second,
        "later complete TAR must survive offline GNU tar --delete"
    );
}

/// Regression: later-frame delete on a concatenated uncompressed TAR must
/// apply (GNU tar without `--ignore-zeros` reported "Not found in archive",
/// which persist filtered as success, and the member stayed on disk).
#[test]
fn commit_overlay_uncompressed_tar_concatenated_later_frame_delete() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("off-tar-later-first");
    let second = generated_payload("off-tar-later-second");
    let archive = dir.path().join("a.tar");
    let mut combined = pack_tar(&[ustar_file("first.txt", &first)]);
    combined.extend(pack_tar(&[ustar_file("second.txt", &second)]));
    fs::write(&archive, &combined).unwrap();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&archive, true), &overlay);
    ov.unlink("/second.txt")
        .expect("unlink later complete-TAR member");
    drop(ov);

    match commit_overlay(&overlay, &archive, &yes_commit_opts()) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("offline later-frame delete: {other:?}"),
    }

    let src = open_uncompressed_tar_base(&archive, true);
    assert!(
        src.lookup("/second.txt", 0).is_none(),
        "later-frame name must be gone after offline commit"
    );
    assert_eq!(read_member(src.as_ref(), "/first.txt"), first);
}

/// Regression: `BzDecoder` (not multi) dropped later bzip2 streams
/// during `--commit-overlay` materialize. Symptom: `second.txt` gone
/// after deleting `first.txt` from `cat a.tar.bz2 b.tar.bz2`.
#[test]
fn commit_overlay_tar_bz2_concatenated_delete_keeps_later_archive() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("off-bz2-del-first");
    let second = generated_payload("off-bz2-del-second");
    let archive = dir.path().join("a.tar.bz2");
    write_concatenated_tar_bz2(
        &archive,
        &[ustar_file("first.txt", &first)],
        &[ustar_file("second.txt", &second)],
    );

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_bz2_base(&archive, true), &overlay);
    ov.unlink("/first.txt")
        .expect("unlink first complete-TAR member");
    drop(ov);

    match commit_overlay(&overlay, &archive, &yes_commit_opts()) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("offline concatenated tar.bz2 delete: {other:?}"),
    }

    let src = open_tar_bz2_base(&archive, true);
    assert!(
        src.lookup("/first.txt", 0).is_none(),
        "deleted first-stream name must be gone"
    );
    assert_eq!(
        read_member(src.as_ref(), "/second.txt"),
        second,
        "later bzip2 stream must survive offline GNU tar --delete"
    );
}

/// Regression: `XzDecoder::new` (not multi) dropped later xz streams
/// during `--commit-overlay` materialize. Symptom: `second.txt` gone
/// after deleting `first.txt` from `cat a.tar.xz b.tar.xz`.
#[test]
fn commit_overlay_tar_xz_concatenated_delete_keeps_later_archive() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let first = generated_payload("off-xz-del-first");
    let second = generated_payload("off-xz-del-second");
    let archive = dir.path().join("a.tar.xz");
    write_concatenated_tar_xz(
        &archive,
        &[ustar_file("first.txt", &first)],
        &[ustar_file("second.txt", &second)],
    );

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_xz_base(&archive, true), &overlay);
    ov.unlink("/first.txt")
        .expect("unlink first complete-TAR member");
    drop(ov);

    match commit_overlay(&overlay, &archive, &yes_commit_opts()) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("offline concatenated tar.xz delete: {other:?}"),
    }

    let src = open_tar_xz_base(&archive, true);
    assert!(
        src.lookup("/first.txt", 0).is_none(),
        "deleted first-stream name must be gone"
    );
    assert_eq!(
        read_member(src.as_ref(), "/second.txt"),
        second,
        "later xz stream must survive offline GNU tar --delete"
    );
}

/// Base that lists `gone.txt` but strips TAR userdata (AutoMount nested
/// archive, foreign sidecar, or any wrapper that hides `offsetheader`).
struct NoTarOffsetheaderBase;

impl MountSource for NoTarOffsetheaderBase {
    fn list(&self, _path: &str) -> Option<ListResult> {
        Some(ListResult::Infos(Default::default()))
    }
    fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
        if path == "/" {
            return Some(create_root_file_info());
        }
        if path == "/gone.txt" || path == "gone.txt" {
            return Some(FileInfo {
                size: 9,
                mtime: 0.0,
                mode: ratarmount_core::S_IFREG | 0o644,
                linkname: String::new(),
                uid: 0,
                gid: 0,
                userdata: vec![],
            });
        }
        None
    }
    fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        Err(io::Error::new(io::ErrorKind::NotFound, "no-tar-oh base"))
    }
    fn is_immutable(&self) -> bool {
        true
    }
}

struct TarOffsetheaderBase {
    gone_oh: u64,
}

impl MountSource for TarOffsetheaderBase {
    fn list(&self, _path: &str) -> Option<ListResult> {
        Some(ListResult::Infos(Default::default()))
    }
    fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
        if path == "/" {
            return Some(create_root_file_info());
        }
        if path == "/gone.txt" || path == "gone.txt" {
            return Some(tar_fi_at(self.gone_oh));
        }
        None
    }
    fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        Err(io::Error::new(io::ErrorKind::NotFound, "tar-oh base"))
    }
    fn is_immutable(&self) -> bool {
        true
    }
}

fn two_member_tar(dir: &Path) -> (PathBuf, u64, u64) {
    let keep = b"keep-body";
    let gone = b"gone-body";
    let bytes = pack_tar(&[ustar_file("keep.txt", keep), ustar_file("gone.txt", gone)]);
    let archive = dir.join("a.tar");
    fs::write(&archive, &bytes).unwrap();
    let eof = {
        let mut f = File::open(&archive).unwrap();
        find_last_tar_eof(&mut f, 0).unwrap().unwrap_or(0)
    };
    let gone_oh = 512 + pad512_for_test(keep.len() as u64);
    (archive, eof, gone_oh)
}

fn pad512_for_test(n: u64) -> u64 {
    n.div_ceil(512) * 512
}

/// Regression: unclassified delete + append must not patch from EOF only.
///
/// Symptom: AutoMount (or any wrapper that hides TAR userdata) made
/// `min_deleted_offsetheader` skip a real archive delete; the append
/// branch then set `window_start = EOF`. GNU tar `--delete` still
/// removed the member, so the sidecar kept a ghost row.
#[test]
fn regression_unclassified_delete_plus_append_does_not_patch_from_eof() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, eof, gone_oh) = two_member_tar(dir.path());
    assert!(gone_oh > 0 && gone_oh < eof, "gone_oh={gone_oh} eof={eof}");

    let plan = OverlayCommitPlan {
        known_hashes: BTreeMap::new(),
        written_hashes: BTreeMap::new(),
        metadata: BTreeMap::new(),
        xattrs: BTreeMap::new(),
        deletions_nul: Vec::new(),
        appends_nul: Vec::new(),
        deleted_paths: ["gone.txt".into()].into_iter().collect(),
        append_entries: vec![("new.txt".into(), false)],
    };
    let window =
        uncompressed_patch_window(&archive, &NoTarOffsetheaderBase, &plan).expect("window");
    assert!(
        window.offsets_shifted,
        "unclassified archive delete must force a suffix rewrite"
    );
    assert_eq!(
        window.window_start, 0,
        "must full-reparse, not EOF {eof} (gone lived at {gone_oh})"
    );
    assert_ne!(
        window.window_start, eof,
        "EOF-only patch would leave gone.txt in the sidecar"
    );
}

#[test]
fn classified_delete_plus_append_still_starts_at_min_offsetheader() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, eof, gone_oh) = two_member_tar(dir.path());
    let plan = OverlayCommitPlan {
        known_hashes: BTreeMap::new(),
        written_hashes: BTreeMap::new(),
        metadata: BTreeMap::new(),
        xattrs: BTreeMap::new(),
        deletions_nul: Vec::new(),
        appends_nul: Vec::new(),
        deleted_paths: ["gone.txt".into()].into_iter().collect(),
        append_entries: vec![("new.txt".into(), false)],
    };
    let window = uncompressed_patch_window(&archive, &TarOffsetheaderBase { gone_oh }, &plan)
        .expect("window");
    assert!(window.offsets_shifted);
    assert_eq!(window.window_start, gone_oh);
    assert_ne!(window.window_start, eof);
    assert_ne!(window.window_start, 0);
}

#[test]
fn overlay_only_replace_plus_append_still_starts_at_eof() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, eof, _) = two_member_tar(dir.path());
    let plan = OverlayCommitPlan {
        known_hashes: BTreeMap::new(),
        written_hashes: BTreeMap::new(),
        metadata: BTreeMap::new(),
        xattrs: BTreeMap::new(),
        deletions_nul: Vec::new(),
        appends_nul: Vec::new(),
        deleted_paths: ["brand-new.txt".into()].into_iter().collect(),
        append_entries: vec![("brand-new.txt".into(), false)],
    };
    let window =
        uncompressed_patch_window(&archive, &NoTarOffsetheaderBase, &plan).expect("window");
    assert!(!window.offsets_shifted);
    assert_eq!(
        window.window_start, eof,
        "overlay-only add must still patch from pre-append EOF"
    );
}

/// Regression: GNU `tar --append` patch window is `find_last_tar_eof`, not
/// `metadata().len()` (EOF padding would skip the new members).
#[test]
fn live_commit_gnu_append_window_is_eof_not_len() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let tar = make_tiny_tar(dir.path(), &[("old.txt", b"keep\n")]);
    let file_len = fs::metadata(&tar).unwrap().len();
    let eof = {
        let mut f = File::open(&tar).unwrap();
        find_last_tar_eof(&mut f, 0).unwrap().unwrap_or(0)
    };
    assert!(
        eof < file_len,
        "GNU tar pads past the two-zero EOF: eof={eof} len={file_len}"
    );

    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ..ratarmount_core::OpenOptions::default()
    };
    let mut materialised = None;
    let base = ratarmount_formats_tar::SqliteIndexedTar::create_index(
        &tar,
        &tar,
        None,
        &opts,
        "test",
        &mut materialised,
    )
    .expect("index tar");
    let ov = WriteOverlay::new_for_tests(Arc::new(base) as Arc<dyn MountSource>, &overlay).unwrap();
    fs::write(overlay.join("new.txt"), b"appended\n").unwrap();
    match ov.commit_atomic(&tar) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("commit_atomic: {other:?}"),
    }
    let window = ov.last_patch_window().expect("stashed window");
    assert_eq!(
        window.window_start, eof,
        "window_start must be last TAR EOF, not file len {file_len}"
    );
    assert!(!window.offsets_shifted);
    assert!(window.from_frame.is_none());
}

#[test]
fn live_commit_rejects_gzip_and_zip() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("t");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a"), b"x").unwrap();
    let tgz = dir.path().join("a.tar.gz");
    let st = StdCommand::new("tar")
        .args(["-czf"])
        .arg(&tgz)
        .arg("-C")
        .arg(&src)
        .arg("a")
        .status()
        .unwrap();
    assert!(st.success());
    let err = live_commit_is_supported(&tgz).unwrap_err().to_string();
    assert!(err.contains("uncompressed"), "{err}");
    assert!(err.contains("gzip"), "{err}");

    let zip = dir.path().join("a.zip");
    write_sample_zip(&zip, &[("a", b"x", CompressionMethod::Stored)]);
    let err = live_commit_is_supported(&zip).unwrap_err().to_string();
    assert!(
        err.contains("ZIP") || err.contains("uncompressed TAR"),
        "{err}"
    );
}

pub(crate) fn generated_payload(tag: &str) -> Vec<u8> {
    format!("p-{tag}-{}\n", std::process::id()).into_bytes()
}

/// Regression: add-only xattrs must use append and manifests must retain
/// pre-patch index hashes while hashing newly committed payloads.
#[test]
fn regression_provenance_append_manifest_reuses_index_hash() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for compressed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(if compressed {
            "base.tar.zst"
        } else {
            "base.tar"
        });
        let (prefix, _) = append_fixture(&archive, compressed);
        let sidecar = append_index(&archive, compressed);
        let expected = ratarmount_index::sha256_hex_stream(&mut &prefix[..]).unwrap();
        {
            let idx = SqliteIndex::open_writable(&sidecar).unwrap();
            let fi = idx.lookup("/prefix", 0).unwrap().unwrap();
            idx.insert_xattr(
                tar_offsetheaders_in(&fi).next().unwrap() as i64,
                "user.hash.sha256",
                expected.as_bytes(),
            )
            .unwrap();
        }
        let root = dir.path().join("ov");
        let ov = WriteOverlay::new_for_tests(
            Arc::new(provenance_base(&archive, "utf-8").unwrap()),
            &root,
        )
        .unwrap();
        let fd = ov.create_file("/new", 0o644).unwrap();
        ov.close_overlay_fd(fd);
        fs::write(root.join("new"), b"new payload").unwrap();
        ov.set_xattr("/new", "user.teacher", b"teacher", 0).unwrap();
        drop(ov);
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&archive).unwrap().ino()
        };
        let opts = CommitOverlayOptions {
            yes: true,
            debug: 0,
            mode: CommitMode::Append,
            manifest_hashes: Some("new".into()),
            ..Default::default()
        };
        assert!(commit_overlay(&root, &archive, &opts).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(&archive).unwrap().ino(), inode);
        }
        let manifest = fs::read_to_string(format!("{}.manifest.jsonl", archive.display())).unwrap();
        let rows: BTreeMap<String, serde_json::Value> = manifest
            .lines()
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                (row["path"].as_str().unwrap().into(), row)
            })
            .collect();
        assert_eq!(rows["prefix"]["sha256"], expected);
        assert_eq!(
            rows["new"]["sha256"],
            ratarmount_index::sha256_hex_stream(&mut &b"new payload"[..]).unwrap()
        );
        assert!(rows["last"]["sha256"].is_null());
        let base = append_warm_open(&archive, compressed, &sidecar);
        let fi = base.lookup("/new", 0).unwrap();
        assert_eq!(
            base.get_xattr(&fi, "user.teacher"),
            Some(b"teacher".to_vec())
        );
    }
}

/// Regression: offline manifest commits rejected overlays below symlinked parents (/var on macOS).
#[cfg(unix)]
#[test]
fn regression_provenance_manifest_symlinked_overlay_parent() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for compressed in [false, true] {
        for mode in [CommitMode::Copy, CommitMode::Append] {
            for xattrs in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let real = dir.path().join("real");
                fs::create_dir(&real).unwrap();
                let alias = dir.path().join("alias");
                std::os::unix::fs::symlink(&real, &alias).unwrap();
                let archive = dir.path().join(if compressed {
                    "base.tar.zst"
                } else {
                    "base.tar"
                });
                append_fixture(&archive, compressed);
                let root = alias.join("ov");
                let ov = WriteOverlay::new_for_tests(
                    Arc::new(provenance_base(&archive, "utf-8").unwrap()),
                    &root,
                )
                .unwrap();
                assert_eq!(ov.root, real.join("ov").canonicalize().unwrap());
                put_overlay_bytes(&ov, "/new", b"new payload");
                if xattrs {
                    ov.set_xattr("/new", "user.teacher", b"teacher", 0).unwrap();
                }
                drop(ov);
                assert!(commit_overlay(
                    &root,
                    &archive,
                    &CommitOverlayOptions {
                        yes: true,
                        mode,
                        manifest_hashes: Some("new".into()),
                        ..Default::default()
                    }
                )
                .unwrap());
                let base = provenance_base(&archive, "utf-8").unwrap();
                let fi = base.lookup("/new", 0).unwrap();
                assert_eq!(base.read(&fi, 100, 0).unwrap(), b"new payload");
                assert_eq!(
                    base.get_xattr(&fi, "user.teacher"),
                    xattrs.then(|| b"teacher".to_vec())
                );
                let manifest =
                    fs::read_to_string(format!("{}.manifest.jsonl", archive.display())).unwrap();
                assert!(manifest.contains(
                    &ratarmount_index::sha256_hex_stream(&mut &b"new payload"[..]).unwrap()
                ));
            }
        }
    }
}

/// Regression: queued renames must carry provenance through intermediate names
/// even while the host rename has completed and SQLite replay still fails.
#[test]
fn regression_provenance_queued_rename_keeps_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    provenance_fixture(&archive, false);
    let ov = WriteOverlay::new_for_tests(
        Arc::new(provenance_base(&archive, "utf-8").unwrap()),
        dir.path().join("ov"),
    )
    .unwrap();
    ov.set_xattr("/trace", "user.train_ok", b"false", 0)
        .unwrap();
    ov.set_rename_tx_failures(100);
    ov.rename("/trace", "/x").unwrap();
    assert_eq!(ov.xattrs_for_path("/x").unwrap()["user.train_ok"], b"false");
    ov.rename("/x", "/y").unwrap();
    assert_eq!(ov.xattrs_for_path("/y").unwrap()["user.teacher"], b"old");
    ov.set_rename_tx_failures(0);
    ov.replay_pending_rows().unwrap();
    assert_eq!(ov.xattrs_for_path("/y").unwrap()["user.train_ok"], b"false");
    assert!(ov.lookup("/x", 0).is_none());
}

/// Regression: manifest-only commits must hash payloads in the shared writer
/// even when there are no xattrs to trigger the provenance replacement path.
#[test]
fn regression_provenance_manifest_without_xattrs() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    fs::write(&archive, pack_tar(&[ustar_file("old", b"old")])).unwrap();
    let root = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    put_overlay_bytes(&ov, "/new", b"new payload");
    drop(ov);
    let mut plan = collect_overlay_commit_plan(&root).unwrap();
    assert!(!plan.has_metadata_changes());
    let mut hashes = BTreeMap::new();
    persist_provenance_plan(
        &archive,
        &root,
        &plan,
        "utf-8",
        CommitMode::Copy,
        Some(&mut hashes),
        &crate::journal_recovery::Rows::None,
        &fs::metadata(&archive).unwrap(),
        &mut || Ok(()),
    )
    .unwrap();
    let expected = ratarmount_index::sha256_hex_stream(&mut &b"new payload"[..]).unwrap();
    assert_eq!(hashes.get("/new"), Some(&expected));
    plan.written_hashes = hashes;
    write_commit_manifest(&archive, &plan, "utf-8", "new").unwrap();
    let manifest = fs::read_to_string(format!("{}.manifest.jsonl", archive.display())).unwrap();
    assert!(manifest.contains(&expected));
    let reopened =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    reopened.set_xattr("/new", "user.empty", b"", 1).unwrap();
    assert_eq!(reopened.xattrs_for_path("/new").unwrap()["user.empty"], b"");
}

fn provenance_fixture(path: &Path, compressed: bool) {
    let attrs = vec![
        ("user.teacher".into(), b"old".to_vec()),
        ("user.binary".into(), vec![0xff, 0, b'\n', b'=']),
    ];
    let mut member = ustar_file("trace", b"training payload");
    member.xattrs = &attrs;
    if compressed {
        write_single_frame_tar_zst(path, &[member]);
    } else {
        fs::write(path, pack_tar(&[member])).unwrap();
    }
}

/// Regression: chmod/utimens must not copy archive bytes, and mode/mtime
/// must survive reopen and TAR commit for both archive and overlay files.
#[test]
fn regression_overlay_chmod_metadata_only_reopen_commit() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for compressed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(if compressed {
            "base.tar.zst"
        } else {
            "base.tar"
        });
        provenance_fixture(&archive, compressed);
        let root = dir.path().join("overlay");
        let base = Arc::new(provenance_base(&archive, "utf-8").unwrap());
        let ov = WriteOverlay::new_for_tests(base.clone(), &root).unwrap();
        let fd = ov.create_file("/built", 0o600).unwrap();
        ov.close_overlay_fd(fd);
        let attrs = OverlayMetadata {
            mode: Some(0o751),
            atime: Some(1234.25),
            mtime: Some(5678.5),
            ..Default::default()
        };
        for path in ["/trace", "/built"] {
            ov.set_metadata(path, &attrs).unwrap();
            let fi = ov.lookup(path, 0).unwrap();
            assert_eq!(fi.mode & 0o7777, 0o751);
            assert_eq!(fi.mtime, 5678.5);
            assert_eq!(overlay_atime(&fi), 1234.25);
        }
        assert!(!root.join("trace").exists(), "chmod copied archive payload");
        assert_eq!(read_member(&ov, "/trace"), b"training payload");
        let modes: Vec<_> = ov
            .list_dirents("/")
            .unwrap()
            .into_iter()
            .map(|d| d.mode & 0o7777)
            .collect();
        assert_eq!(modes, [0o751, 0o751]);
        drop(ov);
        let ov = WriteOverlay::new_for_tests(base, &root).unwrap();
        assert_eq!(ov.lookup("/trace", 0).unwrap().mode & 0o7777, 0o751);
        assert_eq!(overlay_atime(&ov.lookup("/trace", 0).unwrap()), 1234.25);
        // Omitted timestamps are unchanged by a later chmod.
        ov.set_metadata(
            "/trace",
            &OverlayMetadata {
                mode: Some(0o755),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ov.lookup("/trace", 0).unwrap().mtime, 5678.5);
        assert!(ov
            .commit_live(&archive, |p| Ok(Arc::new(provenance_base(p, "utf-8")?)))
            .unwrap());
        assert!(ov.metadata_for_path("/trace").is_none());
        let committed = provenance_base(&archive, "utf-8").unwrap();
        assert_eq!(committed.lookup("/trace", 0).unwrap().mode & 0o7777, 0o755);
        assert_eq!(committed.lookup("/built", 0).unwrap().mode & 0o7777, 0o751);
        assert_eq!(committed.lookup("/trace", 0).unwrap().mtime, 5678.0);
        assert_eq!(read_member(&committed, "/trace"), b"training payload");
    }
}

/// Regression: a nested archive-only chmod must not require materialized
/// parent directories; creation modes must not be masked by the daemon.
#[test]
fn regression_overlay_chmod_nested_and_create_modes() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    fs::write(&archive, pack_tar(&[ustar_file("sub/script", b"payload")])).unwrap();
    let root = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    ov.set_metadata(
        "/sub/script",
        &OverlayMetadata {
            mode: Some(0o755),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!root.join("sub").exists());
    assert_eq!(read_member(&ov, "/sub/script"), b"payload");
    ov.set_metadata(
        "/",
        &OverlayMetadata {
            mode: Some(0o751),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ov.lookup("/", 0).unwrap().mode & 0o7777, 0o751);
    let fd = ov
        .open_overlay_fd_with_mode("/built", libc::O_CREAT | libc::O_EXCL | libc::O_RDWR, 0o777)
        .unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(ov.lookup("/built", 0).unwrap().mode & 0o7777, 0o777);
    assert!(ov
        .open_overlay_fd_with_mode("/built", libc::O_CREAT | libc::O_EXCL | libc::O_RDWR, 0o600)
        .is_err());
    ov.mkdir("/dir", 0o777).unwrap();
    let fd = ov.create_file("/dir/child", 0o751).unwrap();
    ov.close_overlay_fd(fd);
    ov.set_metadata(
        "/dir",
        &OverlayMetadata {
            mode: Some(0o750),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ov
        .commit_live(&archive, |p| Ok(Arc::new(provenance_base(p, "utf-8")?)))
        .unwrap());
    assert_eq!(ov.lookup("/sub/script", 0).unwrap().mode & 0o7777, 0o755);
    assert_eq!(ov.lookup("/dir", 0).unwrap().mode & 0o7777, 0o750);
}

/// Regression: a filtered same-owner SETATTR must check policy and existence
/// while leaving both payload and metadata storage untouched (#327).
#[test]
fn regression_327_filtered_setattr_validates_path_without_changes() {
    let base = tempfile::tempdir().unwrap();
    fs::write(base.path().join("member"), b"base").unwrap();
    let directory = tempfile::tempdir().unwrap();
    let source = Arc::new(crate::FolderMountSource::new(base.path()).unwrap());
    let mut ov = WriteOverlay::new_for_tests(source, directory.path()).unwrap();
    let attrs = OverlayMetadata::default();
    ov.set_attributes("/member", None, &attrs).unwrap();
    assert!(!ov.has_file("/member"));
    assert!(ov.metadata_for_path("/member").is_none());
    assert_eq!(ov.files_deleted_flag("/member").unwrap(), None);
    assert!(matches!(ov.set_attributes("/missing", None, &attrs),
        Err(OverlayError::Io(e)) if e.raw_os_error() == Some(libc::ENOENT)));
    let rules = Arc::new(crate::ReadOnlyGlobs::new(["member"]).unwrap());
    ov.set_policy(Some(rules.clone()));
    assert!(matches!(ov.set_attributes("/member", None, &attrs),
        Err(OverlayError::Io(e)) if e.kind() == io::ErrorKind::ReadOnlyFilesystem));
    assert_eq!(rules.erofs_denied(), 1);
}

/// Regression: a combined truncate/touch must keep the requested mtime;
/// failed chown must not truncate and chmod must never follow a host symlink.
#[test]
fn regression_overlay_chmod_setattr_order_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    fs::write(
        &archive,
        pack_tar(&[
            ustar_file("trace", b"training payload"),
            ustar_symlink("archive-link", "trace"),
        ]),
    )
    .unwrap();
    let root = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    ov.set_metadata(
        "/archive-link",
        &OverlayMetadata {
            mtime: Some(1234.5),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!root.join("archive-link").exists());
    ov.rename("/archive-link", "/moved-link").unwrap();
    assert_eq!(ov.lookup("/moved-link", 0).unwrap().mtime, 1234.5);
    assert!(ov
        .set_attributes(
            "/trace",
            Some(0),
            &OverlayMetadata {
                uid: Some(123),
                ..Default::default()
            }
        )
        .is_err());
    assert_eq!(ov.lookup("/trace", 0).unwrap().size, 16);
    ov.set_attributes(
        "/trace",
        Some(3),
        &OverlayMetadata {
            mode: Some(0o755),
            mtime: Some(42.5),
            ..Default::default()
        },
    )
    .unwrap();
    let fi = ov.lookup("/trace", 0).unwrap();
    assert_eq!(fi.size, 3);
    assert_eq!(fi.mtime, 42.5);
    assert_eq!(fi.mode & 0o7777, 0o755);
    ov.create_symlink("/link", "trace").unwrap();
    assert!(ov
        .set_metadata(
            "/link",
            &OverlayMetadata {
                mode: Some(0o600),
                ..Default::default()
            }
        )
        .is_err());
    assert_eq!(ov.lookup("/trace", 0).unwrap().mode & 0o7777, 0o755);
}

/// Regression: metadata-only chmod is included in offline commit plans.
#[test]
fn regression_overlay_chmod_offline_commit() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    provenance_fixture(&archive, false);
    let root = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    ov.set_metadata(
        "/trace",
        &OverlayMetadata {
            mode: Some(0o755),
            ..Default::default()
        },
    )
    .unwrap();
    drop(ov);
    assert!(commit_overlay(
        &root,
        &archive,
        &CommitOverlayOptions {
            yes: true,
            ..Default::default()
        }
    )
    .unwrap());
    assert_eq!(
        provenance_base(&archive, "utf-8")
            .unwrap()
            .lookup("/trace", 0)
            .unwrap()
            .mode
            & 0o7777,
        0o755
    );
}

/// Regression: COW, rename and recreation must preserve or discard the
/// correct inode's mode rather than resurrect metadata from an old name.
#[test]
fn regression_overlay_chmod_copy_up_rename_recreate() {
    for policy in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        provenance_fixture(&archive, false);
        let root = dir.path().join("ov");
        let mut ov = WriteOverlay::new_for_tests(
            Arc::new(provenance_base(&archive, "utf-8").unwrap()),
            &root,
        )
        .unwrap();
        if policy {
            ov.set_policy(Some(Arc::new(CountingPolicy::new(u64::MAX))));
        }
        ov.set_metadata(
            "/trace",
            &OverlayMetadata {
                mode: Some(0o751),
                mtime: Some(1234.0),
                ..Default::default()
            },
        )
        .unwrap();
        let fd = ov.open_overlay_fd("/trace", libc::O_RDWR).unwrap();
        ov.close_overlay_fd(fd);
        assert_eq!(ov.lookup("/trace", 0).unwrap().mode & 0o7777, 0o751);
        assert_eq!(ov.lookup("/trace", 0).unwrap().mtime, 1234.0);
        let fd = ov.create_file("/moved", 0o600).unwrap();
        ov.close_overlay_fd(fd);
        ov.rename("/trace", "/moved").unwrap();
        let mode: u32 = ov
            .db
            .lock()
            .unwrap()
            .query_row("SELECT mode FROM files WHERE name='moved'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(mode & 0o7777, 0o751);
        assert_eq!(ov.lookup("/moved", 0).unwrap().mode & 0o7777, 0o751);
        ov.unlink("/moved").unwrap();
        let fd = ov.create_file("/moved", 0o640).unwrap();
        ov.close_overlay_fd(fd);
        assert_eq!(ov.lookup("/moved", 0).unwrap().mode & 0o7777, 0o640);
        assert!(ov.metadata_for_path("/moved").is_none());
    }
}

/// Regression: chmod and utimens must obey read-only globs; chown and
/// invalid times fail explicitly instead of reporting a successful no-op.
#[test]
fn regression_overlay_chmod_readonly_and_chown() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    provenance_fixture(&archive, false);
    let mut ov = WriteOverlay::new_for_tests(
        Arc::new(provenance_base(&archive, "utf-8").unwrap()),
        dir.path().join("ov"),
    )
    .unwrap();
    let fd = ov.create_file("/host", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    let err = ov
        .set_metadata(
            "/host",
            &OverlayMetadata {
                uid: Some(123),
                mode: Some(0o777),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(err, OverlayError::Io(e) if e.raw_os_error() == Some(libc::EPERM)));
    assert_eq!(ov.lookup("/host", 0).unwrap().mode & 0o7777, 0o644);
    assert!(ov
        .set_metadata(
            "/host",
            &OverlayMetadata {
                mtime: Some(f64::NAN),
                ..Default::default()
            }
        )
        .is_err());
    ov.set_policy(Some(Arc::new(
        crate::overlay_policy::ReadOnlyGlobs::new(["trace", "host"]).unwrap(),
    )));
    for path in ["/trace", "/host"] {
        for attrs in [
            OverlayMetadata {
                mode: Some(0o755),
                ..Default::default()
            },
            OverlayMetadata {
                mtime: Some(10.0),
                ..Default::default()
            },
        ] {
            let err = ov.set_metadata(path, &attrs).unwrap_err();
            assert!(
                matches!(err, OverlayError::Io(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem)
            );
        }
    }
}

/// Regression: xattr-only edits must not copy archive payloads, lose binary
/// values, ignore create/replace flags, or bypass read-only policy.
#[test]
fn regression_provenance_metadata_only_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    provenance_fixture(&archive, false);
    let base = Arc::new(provenance_base(&archive, "utf-8").unwrap());
    let mut ov = WriteOverlay::new_for_tests(base, dir.path().join("ov")).unwrap();
    let error = |r: Result<()>| match r.unwrap_err() {
        OverlayError::Io(e) => e.raw_os_error().unwrap_or_else(|| {
            assert_eq!(e.kind(), io::ErrorKind::ReadOnlyFilesystem);
            libc::EROFS
        }),
        e => panic!("{e}"),
    };
    assert_eq!(
        error(ov.set_xattr("/trace", "user.teacher", b"x", 1)),
        libc::EEXIST
    );
    assert_eq!(
        error(ov.set_xattr("/trace", "user.absent", b"x", 2)),
        missing_xattr_errno()
    );
    assert_eq!(
        error(ov.set_xattr("/trace", "security.label", b"x", 0)),
        libc::EPERM
    );
    assert_eq!(
        error(ov.set_xattr("/trace", "user.x", b"x", 3)),
        libc::EINVAL
    );
    assert_eq!(
        error(ov.set_xattr("/trace", "user.x", &vec![0; 65537], 0)),
        libc::E2BIG
    );
    ov.set_xattr("/trace", "user.teacher", b"new", 2).unwrap();
    ov.set_xattr("/trace", "user.train_ok", b"false", 1)
        .unwrap();
    ov.remove_xattr("/trace", "user.binary").unwrap();
    assert_eq!(
        error(ov.remove_xattr("/trace", "user.binary")),
        missing_xattr_errno()
    );
    let fi = ov.lookup("/trace", 0).unwrap();
    assert_eq!(ov.get_xattr(&fi, "user.teacher"), Some(b"new".to_vec()));
    assert_eq!(ov.list_xattr(&fi), ["user.teacher", "user.train_ok"]);
    assert_eq!(read_member(&ov, "/trace"), b"training payload");
    assert!(!ov.has_file("/trace"));
    for name in ["a", "b", "c"] {
        ov.set_xattr("/trace", &format!("user.{name}"), &vec![0; 65536], 0)
            .unwrap();
    }
    assert_eq!(
        error(ov.set_xattr("/trace", "user.d", &vec![0; 65536], 0)),
        libc::E2BIG
    );
    ov.set_policy(Some(Arc::new(
        crate::ReadOnlyGlobs::new(["trace"]).unwrap(),
    )));
    assert_eq!(
        error(ov.set_xattr("/trace", "user.teacher", b"blocked", 0)),
        libc::EROFS
    );
    assert_eq!(
        error(ov.remove_xattr("/trace", "user.teacher")),
        libc::EROFS
    );
}

/// Regression: opening a legacy overlay adds xattrs without losing deletion rows.
#[test]
fn regression_provenance_migration_preserves_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar");
    provenance_fixture(&archive, false);
    let root = dir.path().join("ov");
    let base = Arc::new(provenance_base(&archive, "utf-8").unwrap());
    {
        let ov = WriteOverlay::new_for_tests(base.clone(), &root).unwrap();
        ov.unlink("/trace").unwrap();
    }
    {
        let db = Connection::open(root.join(HIDDEN_DB)).unwrap();
        db.execute("DROP TABLE xattrs", []).unwrap();
    }
    let ov = WriteOverlay::new_for_tests(base, &root).unwrap();
    assert!(ov.lookup("/trace", 0).is_none());
    assert!(root.join(OVERLAY_MARKER).exists());
    let fd = ov.create_file("/new", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    ov.set_xattr("/new", "user.test", b"yes", 0).unwrap();
    drop(ov);
    let ov =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    assert_eq!(ov.xattrs_for_path("/new").unwrap()["user.test"], b"yes");
    assert!(ov.is_deleted("/trace"));
}

/// Regression: metadata-only replacement must survive copy/append-fallback,
/// suffix reindex, remount, and binary PAX decoding for TAR and tar.zst.
#[test]
fn regression_provenance_commit_roundtrip_and_manifest() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for compressed in [false, true] {
        for mode in [CommitMode::Copy, CommitMode::Append] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join(if compressed {
                "base.tar.zst"
            } else {
                "base.tar"
            });
            provenance_fixture(&archive, compressed);
            let sidecar = append_index(&archive, compressed);
            let root = dir.path().join("ov");
            let ov = WriteOverlay::new_for_tests(
                Arc::new(provenance_base(&archive, "utf-8").unwrap()),
                &root,
            )
            .unwrap();
            ov.set_xattr("/trace", "user.train_ok", b"false", 0)
                .unwrap();
            ov.remove_xattr("/trace", "user.teacher").unwrap();
            assert!(!root.join("trace").exists());
            drop(ov);
            let opts = CommitOverlayOptions {
                mode,
                yes: true,
                debug: 0,
                manifest_hashes: Some("all".into()),
                ..Default::default()
            };
            assert!(commit_overlay(&root, &archive, &opts).unwrap());
            let base = append_warm_open(&archive, compressed, &sidecar);
            let fi = base.lookup("/trace", 0).unwrap();
            assert_eq!(
                base.get_xattr(&fi, "user.train_ok"),
                Some(b"false".to_vec())
            );
            assert_eq!(
                base.get_xattr(&fi, "user.binary"),
                Some(vec![0xff, 0, b'\n', b'='])
            );
            assert_eq!(base.get_xattr(&fi, "user.teacher"), None);
            assert_eq!(read_member(base.as_ref(), "/trace"), b"training payload");
            let manifest = PathBuf::from(format!("{}.manifest.jsonl", archive.display()));
            let rows: Vec<serde_json::Value> = fs::read_to_string(&manifest)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["path"], "trace");
            assert_eq!(rows[0]["size"], 16);
            assert_eq!(
                rows[0]["sha256"],
                ratarmount_index::sha256_hex_stream(&mut &b"training payload"[..]).unwrap()
            );
            assert_eq!(
                rows[0]["xattrs"]["user.binary"],
                serde_json::json!([255, 0, 10, 61])
            );
            let old = fs::read(&manifest).unwrap();
            let plan = collect_overlay_commit_plan(&root).unwrap();
            assert!(write_commit_manifest(&archive, &plan, "utf-8", "invalid").is_err());
            assert_eq!(fs::read(&manifest).unwrap(), old);
            FAIL_MANIFEST_PUBLISH.set(true);
            assert!(write_commit_manifest(&archive, &plan, "utf-8", "all").is_err());
            assert_eq!(fs::read(&manifest).unwrap(), old);
            write_commit_manifest(&archive, &plan, "utf-8", "none").unwrap();
            let next: serde_json::Value =
                serde_json::from_str(fs::read_to_string(&manifest).unwrap().trim()).unwrap();
            assert!(next["sha256"].is_null());
            assert!(next["commit_id"].as_u64() > rows[0]["commit_id"].as_u64());
        }
    }
}

/// Regression: live cleanup must forget only committed xattr rows and leave
/// the archive serving the new metadata and unchanged payload bytes.
#[test]
fn regression_provenance_live_cleanup_and_rename() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("base.tar.zst");
    provenance_fixture(&archive, true);
    let root = dir.path().join("ov");
    let mut ov =
        WriteOverlay::new_for_tests(Arc::new(provenance_base(&archive, "utf-8").unwrap()), &root)
            .unwrap();
    ov.set_manifest_hashes(Some("new".into()));
    ov.set_xattr("/trace", "user.train_ok", b"false", 0)
        .unwrap();
    assert!(ov
        .commit_live(&archive, |p| Ok(Arc::new(provenance_base(p, "utf-8")?)))
        .unwrap());
    assert!(collect_overlay_commit_plan_from_conn(
        &root,
        Some(&ov.db.lock().unwrap()),
        None,
        &HashSet::new()
    )
    .unwrap()
    .is_empty());
    assert_eq!(
        ov.xattrs_for_path("/trace").unwrap()["user.train_ok"],
        b"false"
    );
    ov.rename("/trace", "/moved").unwrap();
    assert_eq!(
        ov.xattrs_for_path("/moved").unwrap()["user.teacher"],
        b"old"
    );
    ov.unlink("/moved").unwrap();
    let fd = ov.create_file("/moved", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    assert!(ov.xattrs_for_path("/moved").unwrap().is_empty());
}

pub(crate) fn ustar_file<'a>(path: &'a str, bytes: &'a [u8]) -> UstarMember<'a> {
    UstarMember {
        xattrs: &[],
        path,
        payload: UstarPayload::File { bytes },
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
    }
}

fn ustar_symlink<'a>(path: &'a str, target: &'a str) -> UstarMember<'a> {
    UstarMember {
        xattrs: &[],
        path,
        payload: UstarPayload::Symlink { target },
        mode: 0o777,
        uid: 0,
        gid: 0,
        mtime: 0,
    }
}

fn pack_tar(members: &[UstarMember<'_>]) -> Vec<u8> {
    let mut buf = Vec::new();
    ratarmount_formats_tar::write_ustar_members(&mut buf, members).unwrap();
    ratarmount_formats_tar::write_tar_eof(&mut buf).unwrap();
    buf
}

fn pack_tar_no_eof(members: &[UstarMember<'_>]) -> Vec<u8> {
    let mut buf = Vec::new();
    ratarmount_formats_tar::write_ustar_members(&mut buf, members).unwrap();
    buf
}

pub(crate) fn concat_zstd_frames(plains: &[&[u8]], with_seek_table: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut entries = Vec::new();
    for p in plains {
        let f = ratarmount_compress::encode_zstd_frame(p, 3).unwrap();
        entries.push((f.len() as u32, p.len() as u32));
        out.extend_from_slice(&f);
    }
    if with_seek_table {
        out.extend_from_slice(&ratarmount_compress::build_seek_table_skippable(&entries));
    }
    out
}

/// One uncompressed TAR split across two zstd frames (EOF only in the last frame).
pub(crate) fn write_split_tar_zst(
    path: &Path,
    first: &[UstarMember<'_>],
    last: &[UstarMember<'_>],
    with_seek_table: bool,
) {
    let f0 = pack_tar_no_eof(first);
    let mut f1 = pack_tar_no_eof(last);
    ratarmount_formats_tar::write_tar_eof(&mut f1).unwrap();
    fs::write(path, concat_zstd_frames(&[&f0, &f1], with_seek_table)).unwrap();
}

fn write_single_frame_tar_zst(path: &Path, members: &[UstarMember<'_>]) {
    let tar = pack_tar(members);
    fs::write(path, concat_zstd_frames(&[&tar], false)).unwrap();
}

fn write_complete_tar_frames_zst(path: &Path, frames: &[Vec<u8>]) {
    let refs: Vec<&[u8]> = frames.iter().map(|v| v.as_slice()).collect();
    fs::write(path, concat_zstd_frames(&refs, false)).unwrap();
}

pub(crate) fn reopen_tar_zst(
    path: &Path,
    ignore_zeros: bool,
) -> std::result::Result<Arc<dyn MountSource>, OverlayError> {
    let body = open_seekable_zstd(path).map_err(|e| OverlayError::Msg(e.to_string()))?;
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ignore_zeros,
        ..ratarmount_core::OpenOptions::default()
    };
    ratarmount_formats_tar::SqliteIndexedTar::create_index_body(path, body, None, &opts, "test")
        .map(|t| Arc::new(t) as Arc<dyn MountSource>)
        .map_err(|e| OverlayError::Msg(e.to_string()))
}

fn open_tar_zst_base(path: &Path, ignore_zeros: bool) -> Arc<dyn MountSource> {
    reopen_tar_zst(path, ignore_zeros).expect("index tar.zst")
}

fn bz2_compress(plain: &[u8]) -> Vec<u8> {
    let mut enc = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    enc.write_all(plain).unwrap();
    enc.finish().unwrap()
}

fn xz_compress(plain: &[u8]) -> Vec<u8> {
    let mut enc = XzEncoder::new(Vec::new(), 0);
    enc.write_all(plain).unwrap();
    enc.finish().unwrap()
}

fn write_concatenated_tar_bz2(path: &Path, first: &[UstarMember<'_>], second: &[UstarMember<'_>]) {
    let mut out = bz2_compress(&pack_tar(first));
    out.extend(bz2_compress(&pack_tar(second)));
    fs::write(path, out).unwrap();
}

fn write_concatenated_tar_xz(path: &Path, first: &[UstarMember<'_>], second: &[UstarMember<'_>]) {
    let mut out = xz_compress(&pack_tar(first));
    out.extend(xz_compress(&pack_tar(second)));
    fs::write(path, out).unwrap();
}

fn open_compressed_tar_base(
    path: &Path,
    body: Arc<dyn ratarmount_compress::SeekableBody>,
    ignore_zeros: bool,
    label: &str,
) -> Arc<dyn MountSource> {
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ignore_zeros,
        ..ratarmount_core::OpenOptions::default()
    };
    ratarmount_formats_tar::SqliteIndexedTar::create_index_body(path, body, None, &opts, "test")
        .map(|t| Arc::new(t) as Arc<dyn MountSource>)
        .unwrap_or_else(|e| panic!("index {label}: {e}"))
}

fn open_tar_bz2_base(path: &Path, ignore_zeros: bool) -> Arc<dyn MountSource> {
    let body = open_seekable_bzip2(path).expect("open seekable bzip2");
    open_compressed_tar_base(path, body, ignore_zeros, "tar.bz2")
}

fn open_tar_xz_base(path: &Path, ignore_zeros: bool) -> Arc<dyn MountSource> {
    let body = open_seekable_xz(path).expect("open seekable xz");
    open_compressed_tar_base(path, body, ignore_zeros, "tar.xz")
}

fn open_uncompressed_tar_base(path: &Path, ignore_zeros: bool) -> Arc<dyn MountSource> {
    let opts = ratarmount_core::OpenOptions {
        index_in_memory: true,
        ignore_zeros,
        ..ratarmount_core::OpenOptions::default()
    };
    let mut materialised = None;
    Arc::new(
        ratarmount_formats_tar::SqliteIndexedTar::create_index(
            path,
            path,
            None,
            &opts,
            "test",
            &mut materialised,
        )
        .expect("index uncompressed tar"),
    )
}

fn read_member(src: &dyn MountSource, path: &str) -> Vec<u8> {
    let fi = src
        .lookup(path, 0)
        .unwrap_or_else(|| panic!("missing {path}"));
    src.read(&fi, fi.size as usize, 0).expect("read member")
}

fn overlay_with_base(base: Arc<dyn MountSource>, overlay: &Path) -> WriteOverlay {
    fs::create_dir_all(overlay).unwrap();
    WriteOverlay::new_for_tests(base, overlay).unwrap()
}

fn seek_table_footer_present(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let n = bytes.len();
    u32::from_le_bytes(bytes[n - 4..].try_into().unwrap()) == 0x8F92_EAB1
}

#[test]
fn live_commit_accepts_tar_zst() {
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("accept");
    let path = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&path, &[ustar_file("seed.txt", &seed)]);
    live_commit_is_supported(&path).expect(".tar.zst must be accepted");

    let tzst = dir.path().join("b.tzst");
    write_single_frame_tar_zst(&tzst, &[ustar_file("seed.txt", &seed)]);
    live_commit_is_supported(&tzst).expect(".tzst must be accepted");

    let zstd = dir.path().join("c.tar.zstd");
    write_single_frame_tar_zst(&zstd, &[ustar_file("seed.txt", &seed)]);
    live_commit_is_supported(&zstd).expect(".tar.zstd must be accepted");

    let plain = dir.path().join("plain.zst");
    let not_tar = ratarmount_compress::encode_zstd_frame(b"not-a-tar-body", 3).unwrap();
    fs::write(&plain, not_tar).unwrap();
    let err = live_commit_is_supported(&plain).unwrap_err().to_string();
    assert!(
        err.contains("plain .zst") && err.contains("not a TAR"),
        "{err}"
    );
}

#[test]
fn live_commit_tar_zst_multi_frame_append() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("mf-prefix");
    let last = generated_payload("mf-last");
    let extra = generated_payload("mf-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let map_before = scan_zstd_frames_path(&archive).unwrap();
    let expected_start = map_before.frames.last().unwrap().uncompressed_offset;
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();

    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert_eq!(read_member(src.as_ref(), "/last.txt"), last);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
    let window = ov.last_patch_window().expect("stashed zstd window");
    assert_eq!(window.from_frame, Some(map_before.frames.len() - 1));
    assert!(!window.offsets_shifted);
    assert_eq!(
        window.window_start, expected_start,
        "last-N window must start at the last frame's uncompressed offset"
    );
}

#[test]
fn live_commit_tar_zst_single_frame_fallback() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("sf-seed");
    let extra = generated_payload("sf-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();

    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn live_commit_tar_zst_seek_table_rewrite() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("st-prefix");
    let last = generated_payload("st-last");
    let extra = generated_payload("st-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        true,
    );
    let before = fs::read(&archive).unwrap();
    assert!(seek_table_footer_present(&before));
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert!(map.seek_table.is_some());
    let rewrite_start = map.frames.last().unwrap().compressed_offset as usize;
    let prefix_bytes = before[..rewrite_start].to_vec();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));

    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..rewrite_start],
        prefix_bytes.as_slice(),
        "prefix frames must stay byte-identical"
    );
    assert!(
        seek_table_footer_present(&after),
        "seek-table footer must be rewritten"
    );
    let out_map = scan_zstd_frames_path(&archive).unwrap();
    assert!(out_map.seek_table.is_some());
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn live_commit_tar_zst_last_frame_starts_mid_member() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let big = generated_payload("mid-big").repeat(200);
    let after = generated_payload("mid-after");
    let extra = generated_payload("mid-new");
    let tar = pack_tar(&[ustar_file("big.bin", &big), ustar_file("after.txt", &after)]);
    // First member: 512-byte header + payload. Split inside the payload.
    let mid = 512 + big.len() / 2;
    assert!(mid < 512 + big.len(), "split must be mid-payload");
    let archive = dir.path().join("a.tar.zst");
    fs::write(
        &archive,
        concat_zstd_frames(&[&tar[..mid], &tar[mid..]], false),
    )
    .unwrap();

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/big.bin"), big);
    assert_eq!(read_member(src.as_ref(), "/after.txt"), after);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn live_commit_tar_zst_last_window_replace_two_ticks() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("rw-seed");
    let tick1 = generated_payload("rw-t1");
    let tick2 = generated_payload("rw-t2");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("seed.txt", &seed)],
        &[ustar_file("keep.txt", b"keep\n")],
        false,
    );
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("tick.bin"), &tick1).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("tick 1"));
    assert!(!overlay.join("tick.bin").exists());

    fs::write(overlay.join("tick.bin"), &tick2).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("tick 2"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/tick.bin"), tick2);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
}

#[test]
fn live_commit_tar_zst_earlier_frame_delete_unchanged() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("ef-prefix");
    let last = generated_payload("ef-last");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("old.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.unlink("/old.txt").expect("unlink prefix member");
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("/old.txt"), "{err}");
    assert_eq!(
        fs::read(&archive).unwrap(),
        before,
        "archive must be unchanged"
    );
}

/// Regression: same name in frame 0 and last frame; unlink must fail the tick.
#[test]
fn live_commit_tar_zst_same_name_both_frames_unlink_rejected() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let v1 = generated_payload("dup-v1");
    let v2 = generated_payload("dup-v2");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("dup.txt", &v1)],
        &[ustar_file("dup.txt", &v2)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    // ignore_zeros so both versions are indexed (split-suffix still one stream).
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.unlink("/dup.txt").expect("unlink newest");
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("/dup.txt"), "{err}");
    assert_eq!(fs::read(&archive).unwrap(), before);
}

#[test]
fn live_commit_tar_zst_mixed_plan_skips_pending_appends() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("mix-old");
    let last = generated_payload("mix-last");
    let extra = generated_payload("mix-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("old.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    ov.unlink("/old.txt").expect("unlink earlier-frame name");
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("pending appends"), "{err}");
    assert_eq!(fs::read(&archive).unwrap(), before);
    let src = open_tar_zst_base(&archive, false);
    assert!(
        src.lookup("/new.txt", 0).is_none(),
        "new name must not be persisted when the tick fails"
    );
    assert!(overlay.join("new.txt").exists());
}

#[test]
fn live_commit_tar_zst_reopen_fail_keeps_overlay_and_disables() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("rf-seed");
    let extra = generated_payload("rf-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();

    let err = ov
        .commit_live(&archive, |_| {
            Err(OverlayError::Msg("stub reopen fail".into()))
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("remount required"), "{err}");
    assert!(
        overlay.join("new.txt").exists(),
        "overlay must be kept after reopen failure"
    );
    assert!(ov.interval_disabled());
    assert_eq!(read_member(&ov, "/seed.txt"), seed);

    let second = ov
        .commit_live(&archive, |_| {
            panic!("second tick must not persist after interval_disabled")
        })
        .unwrap_err()
        .to_string();
    assert!(
        second.contains("remount required"),
        "second tick skipped via interval_disabled, not Ok(false): {second}"
    );
    assert!(overlay.join("new.txt").exists());
    // Persist did run on the first tick — remount should see the new member.
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn live_commit_tar_zst_empty_second_tick() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("es-seed");
    let extra = generated_payload("es-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("first tick"));
    assert!(!overlay.join("new.txt").exists());
    match ov.commit_live(&archive, |p| reopen_tar_zst(p, false)) {
        Ok(false) => {}
        other => panic!("empty second tick must be Ok(false), got {other:?}"),
    }
}

fn set_mtime_age(path: &Path, age: Duration) {
    use std::os::unix::ffi::OsStrExt;
    let ts = SystemTime::now()
        .checked_sub(age)
        .expect("mtime age within epoch");
    let d = ts
        .duration_since(std::time::UNIX_EPOCH)
        .expect("mtime after epoch");
    let spec = libc::timespec {
        tv_sec: d.as_secs() as libc::time_t,
        tv_nsec: d.subsec_nanos() as libc::c_long,
    };
    let times = [spec, spec];
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(rc, 0, "utimensat {}", path.display());
}

/// Regression: interval settle time skips files still being written.
#[test]
fn live_commit_idle_skips_recent_keeps_overlay() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-seed");
    let settled = generated_payload("idle-settled");
    let hot = generated_payload("idle-hot");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("settled.txt"), &settled).unwrap();
    fs::write(overlay.join("hot.txt"), &hot).unwrap();
    set_mtime_age(&overlay.join("settled.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle tick"));
    assert!(
        !overlay.join("settled.txt").exists(),
        "settled file must leave the overlay"
    );
    assert!(
        overlay.join("hot.txt").exists(),
        "recently modified file must stay in the overlay"
    );
    assert_eq!(fs::read(overlay.join("hot.txt")).unwrap(), hot);

    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
    assert_eq!(read_member(src.as_ref(), "/settled.txt"), settled);
    assert!(
        src.lookup("/hot.txt", 0).is_none(),
        "hot file must not be in the archive yet"
    );
    assert_eq!(
        read_member(&ov as &dyn MountSource, "/hot.txt"),
        hot,
        "mount view still serves the overlay copy"
    );
}

/// Descriptors whose target is under `root`, including unlinked files
/// (`readlink` appends ` (deleted)`). Ignores the rest of the process so
/// the leak check stays valid when other tests hold fds.
#[cfg(unix)]
fn count_fds_under(root: &Path) -> Option<usize> {
    let prefix = root.to_string_lossy();
    let rd = std::fs::read_dir("/proc/self/fd").ok()?;
    Some(
        rd.flatten()
            .filter(|ent| {
                std::fs::read_link(ent.path())
                    .ok()
                    .is_some_and(|target| target.to_string_lossy().starts_with(prefix.as_ref()))
            })
            .count(),
    )
}

/// Regression: `open_overlay_fd` materialized a missing host file via
/// `create_file_inner` and discarded the raw fd (`into_raw_fd` is not
/// Drop-closed). Interval persist wipes the overlay copy, so the next
/// FUSE/NFS/9P rewrite leaked one descriptor each time — long-lived
/// `--commit-overlay-interval` mounts hit EMFILE.
#[cfg(unix)]
#[test]
fn open_overlay_fd_create_does_not_leak_materialize_fd() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay);
    let Some(before) = count_fds_under(&overlay) else {
        eprintln!("skip: /proc/self/fd not available");
        return;
    };
    const N: usize = 32;
    for i in 0..N {
        let path = format!("/rewrite-{i}.txt");
        let fd = ov
            .open_overlay_fd(&path, libc::O_RDWR | libc::O_CREAT)
            .expect("first O_CREAT open");
        ov.close_overlay_fd(fd);
        // Same as interval `forget_committed_overlay`: host file is gone.
        fs::remove_file(overlay.join(format!("rewrite-{i}.txt"))).expect("wipe overlay host");
        let fd = ov
            .open_overlay_fd(&path, libc::O_RDWR | libc::O_CREAT)
            .expect("post-wipe O_CREAT open");
        ov.close_overlay_fd(fd);
    }
    let after = count_fds_under(&overlay).expect("/proc/self/fd after loop");
    assert_eq!(
        after, before,
        "Regression: discarded create_file_inner fd leaked on missing-file \
         O_CREAT (overlay fds before={before} after={after}; 32×2 opens would leak 64)"
    );
}

/// Regression: interval settle must not persist a file that still has an
/// open write fd. FUSE keeps that fd across pauses; unlinking would send
/// later pwrite bytes to a detached inode (silent truncation).
#[test]
fn live_commit_idle_skips_open_write_fd() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-open-seed");
    let first = generated_payload("idle-open-first");
    let second = generated_payload("idle-open-second");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    let fd = ov.create_file("/open.txt", 0o644).expect("create");
    let n = unsafe { libc::write(fd, first.as_ptr() as *const _, first.len()) };
    assert_eq!(n as usize, first.len(), "first write");
    set_mtime_age(&overlay.join("open.txt"), Duration::from_secs(30));

    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(false) => {}
        other => panic!("open write fd must skip idle persist, got {other:?}"),
    }
    assert!(
        overlay.join("open.txt").exists(),
        "open write fd must keep the overlay file"
    );

    let n = unsafe {
        libc::pwrite(
            fd,
            second.as_ptr() as *const _,
            second.len(),
            first.len() as i64,
        )
    };
    assert_eq!(n as usize, second.len(), "second write after skipped tick");
    ov.close_overlay_fd(fd);
    set_mtime_age(&overlay.join("open.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle tick after close"));
    assert!(!overlay.join("open.txt").exists());

    let mut want = first.clone();
    want.extend_from_slice(&second);
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/open.txt"), want);
}

/// Regression: NFS WRITE used to `drop(File)` (close) and then
/// `release_write_fd`. The pin map is keyed by fd number; the kernel can
/// reuse that number for a still-open FUSE writer. Interval settle would
/// persist/unlink the still-open file (later pwrite → detached inode).
#[test]
fn live_commit_idle_skips_open_write_fd_after_fd_reuse() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::io::FromRawFd;

    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-reuse-seed");
    let keep = generated_payload("idle-reuse-keep");
    let nfs_bytes = generated_payload("idle-reuse-nfs");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);

    let nfs_fd = ov
        .open_overlay_fd("/nfs.txt", libc::O_RDWR | libc::O_CREAT)
        .expect("nfs open");
    let n = unsafe { libc::write(nfs_fd, nfs_bytes.as_ptr() as *const _, nfs_bytes.len()) };
    assert_eq!(n as usize, nfs_bytes.len(), "nfs write");
    let nfs_file = unsafe { std::fs::File::from_raw_fd(nfs_fd) };
    ov.finish_owned_write_fd(nfs_file);

    // Long-lived FUSE-style writer. If the OS reused `nfs_fd`, the pin
    // must now belong to this file — not a stale closed number.
    let keep_fd = ov.create_file("/keep.txt", 0o644).expect("keep create");
    let n = unsafe { libc::write(keep_fd, keep.as_ptr() as *const _, keep.len()) };
    assert_eq!(n as usize, keep.len(), "keep write");
    set_mtime_age(&overlay.join("keep.txt"), Duration::from_secs(30));
    set_mtime_age(&overlay.join("nfs.txt"), Duration::from_secs(30));

    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(_) => {}
        Err(e) => panic!("idle tick after fd reuse: {e}"),
    }
    assert!(
        overlay.join("keep.txt").exists(),
        "still-open writer must stay in the overlay after a finished NFS \
         WRITE reuses/closes another fd (keep_fd={keep_fd}, nfs_fd={nfs_fd})"
    );

    let extra = generated_payload("idle-reuse-extra");
    let n = unsafe {
        libc::pwrite(
            keep_fd,
            extra.as_ptr() as *const _,
            extra.len(),
            keep.len() as i64,
        )
    };
    assert_eq!(n as usize, extra.len(), "pwrite after skipped tick");
    ov.close_overlay_fd(keep_fd);
    set_mtime_age(&overlay.join("keep.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle tick after keep close"));
    assert!(!overlay.join("keep.txt").exists());

    let mut want = keep.clone();
    want.extend_from_slice(&extra);
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/keep.txt"), want);
    assert_eq!(read_member(src.as_ref(), "/nfs.txt"), nfs_bytes);
}

/// Regression: SMB/SFTP/9P/WebDAV WRITE used to `drop(File)` (close) and
/// then `release_write_fd`. Same pin-map / fd-reuse class as NFS.
#[test]
fn live_commit_idle_skips_open_write_fd_after_protocol_write_fd_reuse() {
    let _process_guard = ratarmount_index::test_process::spawning();
    use std::os::unix::io::FromRawFd;

    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-proto-seed");
    let keep = generated_payload("idle-proto-keep");
    let proto_bytes = generated_payload("idle-proto-write");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);

    // Fixed sequence: unpin while the fd is still open, then close.
    let proto_fd = ov
        .open_overlay_fd("/proto.txt", libc::O_RDWR | libc::O_CREAT)
        .expect("proto open");
    let n = unsafe {
        libc::write(
            proto_fd,
            proto_bytes.as_ptr() as *const _,
            proto_bytes.len(),
        )
    };
    assert_eq!(n as usize, proto_bytes.len(), "proto write");
    let proto_file = unsafe { std::fs::File::from_raw_fd(proto_fd) };
    ov.finish_owned_write_fd(proto_file);

    let keep_fd = ov.create_file("/keep.txt", 0o644).expect("keep create");
    let n = unsafe { libc::write(keep_fd, keep.as_ptr() as *const _, keep.len()) };
    assert_eq!(n as usize, keep.len(), "keep write");
    set_mtime_age(&overlay.join("keep.txt"), Duration::from_secs(30));
    set_mtime_age(&overlay.join("proto.txt"), Duration::from_secs(30));

    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(_) => {}
        Err(e) => panic!("idle tick after protocol fd reuse: {e}"),
    }
    assert!(
        overlay.join("keep.txt").exists(),
        "still-open writer must stay in the overlay after a finished protocol \
         WRITE reuses/closes another fd (keep_fd={keep_fd}, proto_fd={proto_fd})"
    );

    let extra = generated_payload("idle-proto-extra");
    let n = unsafe {
        libc::pwrite(
            keep_fd,
            extra.as_ptr() as *const _,
            extra.len(),
            keep.len() as i64,
        )
    };
    assert_eq!(n as usize, extra.len(), "pwrite after skipped tick");
    ov.close_overlay_fd(keep_fd);
    set_mtime_age(&overlay.join("keep.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle tick after keep close"));
    assert!(!overlay.join("keep.txt").exists());

    let mut want = keep.clone();
    want.extend_from_slice(&extra);
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/keep.txt"), want);
    assert_eq!(read_member(src.as_ref(), "/proto.txt"), proto_bytes);
}

/// Regression: interval settle keyed the write-open pin by overlay path.
/// After `rename`, the host file moved but the pin still named the old
/// path, so a tick persisted and unlinked the renamed inode. Later
/// `pwrite` bytes hit the detached inode and never reached the archive.
///
/// Overlay-only create plus an unpinned sibling: same tick persists the
/// sibling (`Ok(true)`) and leaves the renamed writer on disk.
#[test]
fn live_commit_idle_skips_open_write_fd_after_rename() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-rename-seed");
    let first = generated_payload("idle-rename-first");
    let second = generated_payload("idle-rename-second");
    let sibling = generated_payload("idle-rename-sibling");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    let fd = ov.create_file("/open.txt", 0o644).expect("create");
    let n = unsafe { libc::write(fd, first.as_ptr() as *const _, first.len()) };
    assert_eq!(n as usize, first.len(), "first write");
    ov.rename("/open.txt", "/renamed.txt")
        .expect("rename open write fd");
    fs::write(overlay.join("sibling.txt"), &sibling).unwrap();
    set_mtime_age(&overlay.join("renamed.txt"), Duration::from_secs(30));
    set_mtime_age(&overlay.join("sibling.txt"), Duration::from_secs(30));

    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(true) => {}
        other => panic!(
            "idle tick must persist the unpinned sibling and skip the renamed writer, got {other:?}"
        ),
    }
    assert!(
        overlay.join("renamed.txt").exists(),
        "renamed open write fd must keep the overlay file"
    );
    assert!(
        !overlay.join("sibling.txt").exists(),
        "unpinned idle sibling must leave the overlay (proves we did not fail-closed the whole tick)"
    );
    assert!(
        !overlay.join("open.txt").exists(),
        "rename must have left the old overlay name"
    );

    let n = unsafe {
        libc::pwrite(
            fd,
            second.as_ptr() as *const _,
            second.len(),
            first.len() as i64,
        )
    };
    assert_eq!(n as usize, second.len(), "second write after rename+tick");
    ov.close_overlay_fd(fd);
    set_mtime_age(&overlay.join("renamed.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle tick after close"));
    assert!(!overlay.join("renamed.txt").exists());

    let mut want = first.clone();
    want.extend_from_slice(&second);
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/renamed.txt"), want);
    assert_eq!(read_member(src.as_ref(), "/sibling.txt"), sibling);
    assert!(
        src.lookup("/open.txt", 0).is_none(),
        "old name must not remain in the archive"
    );
}

/// Regression: after the hot file settles, a later tick persists it once.
#[test]
fn live_commit_idle_second_tick_after_settle() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle2-seed");
    let settled = generated_payload("idle2-settled");
    let later = generated_payload("idle2-later");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("settled.txt"), &settled).unwrap();
    fs::write(overlay.join("later.txt"), &later).unwrap();
    set_mtime_age(&overlay.join("settled.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("first idle tick"));
    assert!(overlay.join("later.txt").exists());

    set_mtime_age(&overlay.join("later.txt"), Duration::from_secs(30));
    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("second idle tick"));
    assert!(!overlay.join("later.txt").exists());

    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/settled.txt"), settled);
    assert_eq!(read_member(src.as_ref(), "/later.txt"), later);
    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(false) => {}
        other => panic!("third tick must be empty, got {other:?}"),
    }
}

/// Regression: a hot replace must not delete the base member without appending.
#[test]
fn live_commit_idle_hot_replace_leaves_base_member() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let orig = generated_payload("idle-rep-orig");
    let newer = generated_payload("idle-rep-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("keep.txt", &orig)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("keep.txt"), &newer).unwrap();

    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(false) => {}
        other => panic!("hot replace must not persist, got {other:?}"),
    }
    assert!(overlay.join("keep.txt").exists());
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(
        read_member(src.as_ref(), "/keep.txt"),
        orig,
        "base member must survive a skipped hot replace"
    );
    assert_eq!(read_member(&ov as &dyn MountSource, "/keep.txt"), newer);
}

/// Regression: live interval must persist a later complete-TAR-frame
/// delete after remount without `-i`.
///
/// Tombstones survive in the overlay DB. `current_base()` after a default
/// remount does not see later-frame names, so classification used to skip
/// the delete, return success, and `forget_committed_overlay` dropped the
/// tombstone — the member reappeared on the next `-i` remount.
#[test]
fn live_commit_idle_tar_zst_concatenated_delete_without_ignore_zeros() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("live-i0-prefix");
    let last = generated_payload("live-i0-last");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("prefix.txt", &prefix)]),
            pack_tar(&[ustar_file("last.txt", &last)]),
        ],
    );
    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert!(map.frames.len() >= 2);
    let prefix_end = map.frames[1].compressed_offset as usize;
    let prefix_bytes = before[..prefix_end].to_vec();

    let overlay = dir.path().join("ov");
    {
        let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
        ov.unlink("/last.txt")
            .expect("unlink later complete-TAR frame");
    }

    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    assert!(
        ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
            reopen_tar_zst(p, false)
        })
        .expect("live idle commit without -i must persist later-frame delete"),
        "interval tick must persist the remounted tombstone"
    );
    let after = fs::read(&archive).unwrap();
    assert_eq!(
        &after[..prefix_end],
        prefix_bytes.as_slice(),
        "prefix complete-TAR frame must stay byte-identical"
    );
    let src = open_tar_zst_base(&archive, true);
    assert!(
        src.lookup("/last.txt", 0).is_none(),
        "later-frame name must be gone after live commit without -i"
    );
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert!(
        ov.lookup("/last.txt", 0).is_none(),
        "interval cleanup must not resurrect the forgotten tombstone"
    );
}

/// Regression: delete tombstones are already settled and commit on an idle tick.
#[test]
fn live_commit_idle_commits_delete_tombstone() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let keep = generated_payload("idle-del-keep");
    let gone = generated_payload("idle-del-gone");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(
        &archive,
        &[ustar_file("keep.txt", &keep), ustar_file("gone.txt", &gone)],
    );
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.unlink("/gone.txt").expect("tombstone");

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle delete tick"));
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/keep.txt"), keep);
    assert!(
        src.lookup("/gone.txt", 0).is_none(),
        "deleted member must leave the archive"
    );
    assert!(ov.lookup("/gone.txt", 0).is_none());
}

/// Regression: a hot nested sibling must keep its parent dir in the overlay.
#[test]
fn live_commit_idle_nested_hot_sibling_keeps_parent() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-nest-seed");
    let settled = generated_payload("idle-nest-settled");
    let hot = generated_payload("idle-nest-hot");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::create_dir_all(overlay.join("dir")).unwrap();
    fs::write(overlay.join("dir/settled.txt"), &settled).unwrap();
    fs::write(overlay.join("dir/hot.txt"), &hot).unwrap();
    set_mtime_age(&overlay.join("dir/settled.txt"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle nested tick"));
    assert!(!overlay.join("dir/settled.txt").exists());
    assert!(
        overlay.join("dir/hot.txt").exists(),
        "hot sibling must keep the parent dir"
    );
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/dir/settled.txt"), settled);
    assert!(src.lookup("/dir/hot.txt", 0).is_none());
    assert_eq!(read_member(&ov as &dyn MountSource, "/dir/hot.txt"), hot);
}

/// Regression: after the last file in a new dir settles, prune the empty
/// parent so a later tick does not persist a bare directory member.
#[test]
fn live_commit_idle_prunes_empty_parent_after_last_file() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("idle-prune-seed");
    let only = generated_payload("idle-prune-only");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::create_dir_all(overlay.join("dir")).unwrap();
    fs::write(overlay.join("dir/only.txt"), &only).unwrap();
    set_mtime_age(&overlay.join("dir/only.txt"), Duration::from_secs(30));
    // Dir mtime is refreshed by the file write; backdate so a leftover
    // empty dir would look idle on the next tick if it were not pruned.
    set_mtime_age(&overlay.join("dir"), Duration::from_secs(30));

    assert!(ov
        .commit_live_idle(&archive, Duration::from_secs(10), |p| reopen_tar_zst(
            p, false
        ))
        .expect("idle prune tick"));
    assert!(
        !overlay.join("dir").exists(),
        "empty parent must be pruned from the overlay"
    );
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/dir/only.txt"), only);

    match ov.commit_live_idle(&archive, Duration::from_secs(10), |p| {
        reopen_tar_zst(p, false)
    }) {
        Ok(false) => {}
        other => panic!("second tick must not persist leftover dir, got {other:?}"),
    }
}

fn wait_inflight(ov: &WriteOverlay, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if ov.persist_inflight_for_test() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("inflight flag never set within {timeout:?}");
}

fn zstd_magic_ok(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD]
}

/// Count ustar names after decoding every zstd frame (`tar -tf`).
fn tar_zst_member_count(archive: &Path, name: &str) -> usize {
    let map = scan_zstd_frames_path(archive).unwrap();
    let mut src = File::open(archive).unwrap();
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    ratarmount_compress::decode_zstd_frames_to(&mut src, &map, 0, tmp.as_file_mut()).unwrap();
    let out = StdCommand::new("tar")
        .args(["-tf"])
        .arg(tmp.path())
        .output()
        .expect("tar -tf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.trim_end_matches('/') == name)
        .count()
}

/// Regression: two interval fires during injected long persist → second Coalesced.
#[test]
fn overlay_commit_queue_second_interval_coalesced() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("q-coal-seed");
    let extra = generated_payload("q-coal-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = Arc::new(overlay_with_base(
        open_tar_zst_base(&archive, false),
        &overlay,
    ));
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    set_mtime_age(&overlay.join("new.txt"), Duration::from_secs(30));
    ov.set_persist_delay_for_test(Duration::from_millis(400));

    let archive_t = archive.clone();
    let ov_t = Arc::clone(&ov);
    let first = std::thread::spawn(move || {
        ov_t.enqueue_commit(
            &archive_t,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
    });
    wait_inflight(&ov, Duration::from_secs(2));
    // Inflight is set before persist delay; splice has not started yet.
    // Sibling-tmp + atomic replace is what keeps readers off a truncated file.
    let during = fs::read(&archive).unwrap();
    assert!(
        zstd_magic_ok(&during),
        "archive path must still be a zstd file while inflight"
    );

    let second = ov
        .enqueue_commit(
            &archive,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |_| panic!("second interval tick must not start persist"),
        )
        .expect("coalesce");
    assert_eq!(second, CommitOutcome::Coalesced);

    let first = first
        .join()
        .expect("first tick thread")
        .expect("first tick");
    assert_eq!(first, CommitOutcome::DidWork);
    assert!(!ov.persist_inflight_for_test());
    assert!(!overlay.join("new.txt").exists());
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
    let after = fs::read(&archive).unwrap();
    assert!(zstd_magic_ok(&after));
}

/// Regression: on-exit waits for inflight interval then one commit_atomic
/// of remaining files (same plan is not spliced twice).
#[test]
fn overlay_commit_queue_on_exit_waits_then_atomic() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("q-wait-seed");
    let extra = generated_payload("q-wait-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = Arc::new(overlay_with_base(
        open_tar_zst_base(&archive, false),
        &overlay,
    ));
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    set_mtime_age(&overlay.join("new.txt"), Duration::from_secs(30));
    ov.set_persist_delay_for_test(Duration::from_millis(300));

    let archive_t = archive.clone();
    let ov_t = Arc::clone(&ov);
    let interval = std::thread::spawn(move || {
        ov_t.enqueue_commit(
            &archive_t,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
    });
    wait_inflight(&ov, Duration::from_secs(2));

    let on_exit = ov
        .enqueue_commit(&archive, CommitKind::OnExit, |_| {
            panic!("on-exit must not reopen")
        })
        .expect("on-exit");
    assert_eq!(
        on_exit,
        CommitOutcome::Nothing,
        "interval already committed the idle plan; on-exit must not splice again"
    );
    let interval = interval.join().expect("interval thread").expect("interval");
    assert_eq!(interval, CommitOutcome::DidWork);

    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
    assert_eq!(tar_zst_member_count(&archive, "new.txt"), 1);
}

/// Regression: empty interval polls must not shrink the on-exit wait
/// (2× last DidWork persist).
#[test]
fn overlay_commit_queue_empty_tick_does_not_shrink_persist_duration() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("q-dur-seed");
    let extra = generated_payload("q-dur-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    set_mtime_age(&overlay.join("new.txt"), Duration::from_secs(30));

    assert_eq!(
        ov.enqueue_commit(
            &archive,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
        .expect("did work"),
        CommitOutcome::DidWork
    );
    let after_work = ov.last_persist_duration_for_test();
    assert!(
        after_work > Duration::ZERO,
        "DidWork must record a persist duration, got {after_work:?}"
    );

    assert_eq!(
        ov.enqueue_commit(
            &archive,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
        .expect("empty"),
        CommitOutcome::Nothing
    );
    assert_eq!(
        ov.last_persist_duration_for_test(),
        after_work,
        "empty poll must not overwrite last DidWork duration"
    );
}

/// Regression: on-exit waits then commit_atomic remaining (idle A by
/// interval, still-hot B by on-exit); each name once.
#[test]
fn overlay_commit_queue_on_exit_commits_remaining_hot() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("q-hot-seed");
    let idle = generated_payload("q-hot-idle");
    let hot = generated_payload("q-hot-hot");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = Arc::new(overlay_with_base(
        open_tar_zst_base(&archive, false),
        &overlay,
    ));
    fs::write(overlay.join("idle.txt"), &idle).unwrap();
    fs::write(overlay.join("hot.txt"), &hot).unwrap();
    set_mtime_age(&overlay.join("idle.txt"), Duration::from_secs(30));
    ov.set_persist_delay_for_test(Duration::from_millis(300));

    let archive_t = archive.clone();
    let ov_t = Arc::clone(&ov);
    let interval = std::thread::spawn(move || {
        ov_t.enqueue_commit(
            &archive_t,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
    });
    wait_inflight(&ov, Duration::from_secs(2));

    let on_exit = ov
        .enqueue_commit(&archive, CommitKind::OnExit, |_| {
            panic!("on-exit must not reopen")
        })
        .expect("on-exit");
    let interval = interval.join().expect("interval thread").expect("interval");
    assert_eq!(interval, CommitOutcome::DidWork);
    assert_eq!(on_exit, CommitOutcome::DidWork);
    assert!(!overlay.join("idle.txt").exists());
    // On-exit persist does not reset the overlay folder.
    assert!(overlay.join("hot.txt").exists());

    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/idle.txt"), idle);
    assert_eq!(read_member(src.as_ref(), "/hot.txt"), hot);
    assert_eq!(tar_zst_member_count(&archive, "idle.txt"), 1);
    assert_eq!(tar_zst_member_count(&archive, "hot.txt"), 1);
}

/// Regression: on-exit wait timeout during persist delay must not splice
/// until inflight clears (commit_atomic does not forget overlay files).
#[test]
fn overlay_commit_queue_on_exit_timeout_waits_inflight() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("q-to-seed");
    let idle = generated_payload("q-to-idle");
    let hot = generated_payload("q-to-hot");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = Arc::new(overlay_with_base(
        open_tar_zst_base(&archive, false),
        &overlay,
    ));
    fs::write(overlay.join("idle.txt"), &idle).unwrap();
    fs::write(overlay.join("hot.txt"), &hot).unwrap();
    set_mtime_age(&overlay.join("idle.txt"), Duration::from_secs(30));
    ov.set_persist_delay_for_test(Duration::from_millis(400));
    ov.set_on_exit_wait_min_for_test(Duration::from_millis(1));

    let archive_t = archive.clone();
    let ov_t = Arc::clone(&ov);
    let interval = std::thread::spawn(move || {
        ov_t.enqueue_commit(
            &archive_t,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
    });
    wait_inflight(&ov, Duration::from_secs(2));

    let on_exit = ov
        .enqueue_commit(&archive, CommitKind::OnExit, |_| {
            panic!("on-exit must not reopen")
        })
        .expect("on-exit");
    let interval = interval.join().expect("interval thread").expect("interval");
    assert_eq!(interval, CommitOutcome::DidWork);
    assert_eq!(on_exit, CommitOutcome::DidWork);
    assert_eq!(tar_zst_member_count(&archive, "idle.txt"), 1);
    assert_eq!(tar_zst_member_count(&archive, "hot.txt"), 1);
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/idle.txt"), idle);
    assert_eq!(read_member(src.as_ref(), "/hot.txt"), hot);
}

/// Regression: live prefix-frame delete still fail-closed via enqueue.
#[test]
fn overlay_commit_queue_prefix_frame_delete_fail_closed() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("q-ef-prefix");
    let last = generated_payload("q-ef-last");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("old.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.unlink("/old.txt").expect("unlink prefix member");
    let err = ov
        .enqueue_commit(
            &archive,
            CommitKind::IntervalIdle(Duration::from_secs(10)),
            |p| reopen_tar_zst(p, false),
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("/old.txt"), "{err}");
    assert!(err.contains("--commit-overlay"), "{err}");
    assert_eq!(
        fs::read(&archive).unwrap(),
        before,
        "archive must be unchanged"
    );
}

/// Regression: FileVersionLayer wrap (factory default); same name in both frames.
#[test]
fn live_commit_tar_zst_file_version_layer_same_name_unlink_rejected() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let v1 = generated_payload("fvl-v1");
    let v2 = generated_payload("fvl-v2");
    let archive = dir.path().join("a.tar.zst");
    // Two complete-TAR frames so both versions exist only with ignore_zeros.
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("dup.txt", &v1)]),
            pack_tar(&[ustar_file("dup.txt", &v2)]),
        ],
    );
    let before = fs::read(&archive).unwrap();
    let tar = open_tar_zst_base(&archive, true);
    let layered = crate::FileVersionLayer::new(tar);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(Arc::new(layered) as Arc<dyn MountSource>, &overlay);
    assert!(ov.current_base().versions("/dup.txt") > 1);
    ov.unlink("/dup.txt").expect("unlink newest");
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, true))
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("/dup.txt"), "{err}");
    assert_eq!(fs::read(&archive).unwrap(), before);
}

/// Regression: overlay symlink must persist as a symlink (`linkname` remounts).
#[test]
fn live_commit_tar_zst_overlay_symlink_persists_linkname() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("sy-seed");
    let target = format!("tgt-{}", std::process::id());
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.create_symlink("/link", &target)
        .expect("overlay symlink");
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit symlink"));
    let src = open_tar_zst_base(&archive, false);
    let fi = src.lookup("/link", 0).expect("symlink remounted");
    assert!(
        ratarmount_core::is_lnk_mode(fi.mode),
        "expected symlink mode, got {:o}",
        fi.mode
    );
    assert_eq!(fi.linkname, target);
    assert_eq!(read_member(src.as_ref(), "/seed.txt"), seed);
}

/// Regression: FileVersionLayer(AutoMount) reports versions()==1; unlink still rejects.
#[test]
fn live_commit_tar_zst_file_version_layer_automount_same_name_unlink_rejected() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let v1 = generated_payload("am-v1");
    let v2 = generated_payload("am-v2");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("dup.txt", &v1)]),
            pack_tar(&[ustar_file("dup.txt", &v2)]),
        ],
    );
    let before = fs::read(&archive).unwrap();
    let tar = open_tar_zst_base(&archive, true);
    let open_nested: crate::OpenNestedFn =
        Arc::new(|_p| Err(io::Error::other("no nested open in live-commit test")));
    let automount = crate::AutoMountLayer::new(tar, 1, open_nested);
    assert_eq!(
        automount.versions("/dup.txt"),
        1,
        "AutoMount default versions() is 1 if exists"
    );
    let layered = crate::FileVersionLayer::new(Arc::new(automount) as Arc<dyn MountSource>);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(Arc::new(layered) as Arc<dyn MountSource>, &overlay);
    ov.unlink("/dup.txt").expect("unlink newest");
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, true))
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("/dup.txt"), "{err}");
    assert_eq!(fs::read(&archive).unwrap(), before);
}

/// Regression: versions()==1 still walks .versions/{i} until miss.
#[test]
fn live_commit_tar_zst_versions_undercount_still_probes_version_paths() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let v1 = generated_payload("uc-v1");
    let v2 = generated_payload("uc-v2");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("dup.txt", &v1)],
        &[ustar_file("dup.txt", &v2)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let map = scan_zstd_frames_path(&archive).unwrap();
    let last_start = map.frames.last().unwrap().uncompressed_offset;
    let base = Arc::new(VersionsUndercount {
        oldest: tar_fi_at(0),
        newest: tar_fi_at(last_start),
    }) as Arc<dyn MountSource>;
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(base, &overlay);
    assert_eq!(ov.current_base().versions("/dup.txt"), 1);
    assert!(ov.current_base().lookup("/dup.txt.versions/1", 0).is_some());
    ov.unlink("/dup.txt").expect("unlink newest");
    let err = ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert!(err.contains("/dup.txt"), "{err}");
    assert_eq!(fs::read(&archive).unwrap(), before);
}

fn tar_fi_at(offsetheader: u64) -> FileInfo {
    FileInfo {
        size: 1,
        mtime: 0.0,
        mode: ratarmount_core::S_IFREG | 0o644,
        linkname: String::new(),
        uid: 0,
        gid: 0,
        userdata: vec![UserData::Tar(ratarmount_core::SQLiteIndexedTarUserData {
            offset: offsetheader.saturating_add(512),
            offsetheader: Some(offsetheader),
            istar: false,
            issparse: false,
            isgenerated: false,
            recursiondepth: 0,
        })],
    }
}

/// `versions()` lies (always 1) but `.versions/{i}` serves every copy.
struct VersionsUndercount {
    oldest: FileInfo,
    newest: FileInfo,
}

impl MountSource for VersionsUndercount {
    fn list(&self, _path: &str) -> Option<ListResult> {
        Some(ListResult::Infos(Default::default()))
    }
    fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo> {
        let path = normpath(path);
        if path == "/dup.txt.versions/1" {
            return Some(self.oldest.clone());
        }
        if path == "/dup.txt.versions/2" || path == "/dup.txt" {
            let _ = file_version;
            return Some(self.newest.clone());
        }
        if path == "/" {
            return Some(create_root_file_info());
        }
        None
    }
    fn versions(&self, path: &str) -> u32 {
        if normpath(path) == "/dup.txt" {
            1
        } else {
            0
        }
    }
    fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "versions-undercount stub",
        ))
    }
    fn is_immutable(&self) -> bool {
        true
    }
}

/// Regression: complete-TAR multi-frame remount with ignore_zeros sees prefix + new.
#[test]
fn live_commit_tar_zst_complete_frames_ignore_zeros() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("cf-prefix");
    let last = generated_payload("cf-last");
    let extra = generated_payload("cf-new");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("prefix.txt", &prefix)]),
            pack_tar(&[ustar_file("last.txt", &last)]),
        ],
    );
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, true))
        .expect("commit"));
    let src = open_tar_zst_base(&archive, true);
    assert_eq!(read_member(src.as_ref(), "/prefix.txt"), prefix);
    assert_eq!(read_member(src.as_ref(), "/last.txt"), last);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

#[test]
fn live_commit_tar_zst_complete_frames_without_ignore_zeros() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("cf0-prefix");
    let last = generated_payload("cf0-last");
    let extra = generated_payload("cf0-new");
    let archive = dir.path().join("a.tar.zst");
    write_complete_tar_frames_zst(
        &archive,
        &[
            pack_tar(&[ustar_file("prefix.txt", &prefix)]),
            pack_tar(&[ustar_file("last.txt", &last)]),
        ],
    );
    let overlay = dir.path().join("ov");
    // Base indexed with -i so last-frame names exist for classification; reopen without.
    let ov = overlay_with_base(open_tar_zst_base(&archive, true), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));

    // Default parse stops at the first 512-zero block (end of frame 0).
    let default = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(default.as_ref(), "/prefix.txt"), prefix);
    assert!(
        default.lookup("/last.txt", 0).is_none(),
        "without ignore_zeros, last-frame names stay invisible"
    );
    assert!(
        default.lookup("/new.txt", 0).is_none(),
        "new members live after the first frame EOF"
    );

    // The rewritten last complete TAR frame itself contains last + new, not prefix.
    let map = scan_zstd_frames_path(&archive).unwrap();
    let last_idx = map.frames.len() - 1;
    let mut src = File::open(&archive).unwrap();
    let mut last_plain = Vec::new();
    decode_zstd_frames_to(&mut src, &map, last_idx, &mut last_plain).unwrap();
    let last_tar = ratarmount_formats_tar::SqliteIndexedTar::open_from_reader(
        std::io::Cursor::new(last_plain),
        "last-frame.tar",
        None,
        &ratarmount_core::OpenOptions {
            index_in_memory: true,
            ..ratarmount_core::OpenOptions::default()
        },
        "test",
    )
    .expect("index last frame");
    assert!(last_tar.lookup("/prefix.txt", 0).is_none());
    assert_eq!(read_member(&last_tar, "/last.txt"), last);
    assert_eq!(read_member(&last_tar, "/new.txt"), extra);
}

/// Multi-frame live splice records the pre-splice cut, not the new length.
#[test]
fn prefix_compressed_bytes_matches_splice_stats() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("plan-prefix");
    let last = generated_payload("plan-last");
    let extra = generated_payload("plan-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("prefix.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let map = scan_zstd_frames_path(&archive).unwrap();
    assert!(map.frames.len() >= 2, "fixture must be multi-frame");
    let (from_idx, _) = find_last_n_tar_window(&archive, &map, "test").unwrap();
    let pre_cut = map.frames[from_idx].compressed_offset;
    assert!(pre_cut > 0, "prefix frames must occupy compressed bytes");

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    assert!(ov.last_publish_plan().is_none());
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));
    let plan = ov.last_publish_plan().expect("publish plan");
    assert_eq!(
        plan.prefix_compressed_bytes, pre_cut,
        "prefix must equal SpliceStats.prefix_compressed_bytes / pre-splice frames[from_idx].compressed_offset"
    );
    let post_len = fs::metadata(&archive).unwrap().len();
    assert_ne!(
        plan.prefix_compressed_bytes, post_len,
        "prefix cut is not the post-splice file length"
    );
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
    assert!(
        !fs::read_dir(&overlay).unwrap().flatten().any(|e| e
            .file_name()
            .to_string_lossy()
            .starts_with(".ratarmount-spool-")),
        "real spool must not be created inside the overlay"
    );
}

/// Regression: uncompressed TAR publish plan stores prefix 0.
#[test]
fn uncompressed_tar_publish_plan_has_zero_prefix() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let tar = make_tiny_tar(dir.path(), &[("old.txt", b"keep\n")]);
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    let ov =
        WriteOverlay::new_for_tests(open_uncompressed_tar_base(&tar, false), &overlay).unwrap();
    fs::write(overlay.join("new.txt"), b"appended\n").unwrap();
    match ov.commit_atomic(&tar) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("commit_atomic: {other:?}"),
    }
    let plan = ov.last_publish_plan().expect("publish plan");
    assert_eq!(plan.prefix_compressed_bytes, 0);
}

/// Schema and 64-hex id match `IndexPointer::for_blob` only after the patch.
#[test]
fn pointer_plan_matches_index_pointer_for_blob() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("ptr-seed");
    let extra = generated_payload("ptr-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let sidecar = ratarmount_index::default_index_path(&archive);
    {
        let body = open_seekable_zstd(&archive).expect("open zstd");
        let opts = OpenOptions {
            ignore_zeros: true,
            gnu_incremental: Some(false),
            ..OpenOptions::default()
        };
        let _ = ratarmount_formats_tar::SqliteIndexedTar::create_index_body(
            &archive,
            body,
            Some(&sidecar),
            &opts,
            "test",
        )
        .expect("create sidecar");
    }

    let unpatched =
        index_pointer_plan_after_patch(&sidecar, Some(&archive)).expect("unpatched plan");
    assert_eq!(
        unpatched.pointer.schema,
        ratarmount_index::INDEX_POINTER_SCHEMA
    );
    assert_eq!(
        unpatched.pointer.index_id.len(),
        ratarmount_index::INDEX_ID_HEX_LEN
    );
    assert!(unpatched
        .pointer
        .index_id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(unpatched.pointer.etag_sha256, unpatched.pointer.index_id);
    let parsed = ratarmount_index::parse_index_pointer_json(&unpatched.json).expect("json");
    assert_eq!(parsed.index_id, unpatched.pointer.index_id);
    assert_eq!(parsed.schema, unpatched.pointer.schema);

    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("commit"));
    let window = ov.last_patch_window().expect("window");
    // Helper does not patch. Hashing here would still be the pre-commit id.
    let still_unpatched =
        index_pointer_plan_after_patch(&sidecar, Some(&archive)).expect("pre-patch plan");
    assert_eq!(still_unpatched.pointer.index_id, unpatched.pointer.index_id);

    patch_sidecar_if_present(
        &archive,
        &window,
        &OpenOptions {
            ignore_zeros: true,
            gnu_incremental: Some(false),
            ..OpenOptions::default()
        },
    )
    .expect("patch sidecar");

    let patched = index_pointer_plan_after_patch(&sidecar, Some(&archive)).expect("patched");
    let direct = IndexPointer::for_blob(&sidecar, Some(&archive)).expect("for_blob");
    assert_eq!(patched.pointer.schema, direct.schema);
    assert_eq!(patched.pointer.index_id, direct.index_id);
    assert_eq!(patched.pointer.etag_sha256, direct.etag_sha256);
    assert_eq!(
        patched.pointer.index_id.len(),
        ratarmount_index::INDEX_ID_HEX_LEN
    );
    assert_ne!(
        patched.pointer.index_id, unpatched.pointer.index_id,
        "hash changes if the helper runs on the unpatched sidecar"
    );
    let parsed = ratarmount_index::parse_index_pointer_json(&patched.json).expect("json");
    assert_eq!(parsed.index_id, direct.index_id);
    assert_eq!(parsed.schema, ratarmount_index::INDEX_POINTER_SCHEMA);
    assert!(!ratarmount_index::index_pointer_path(&archive).exists());
}

#[test]
fn collect_overlay_commit_plan_from_conn_skips_planted_spool_name() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    fs::create_dir_all(&overlay).unwrap();
    fs::write(overlay.join(".ratarmount-spool-x"), b"planted").unwrap();
    fs::write(overlay.join("real.txt"), b"keep").unwrap();
    let names_before = overlay_entry_names(&overlay);
    let plan =
        collect_overlay_commit_plan_from_conn(&overlay, None, None, &HashSet::new()).unwrap();
    assert!(
        plan.append_entries
            .iter()
            .all(|(p, _)| !p.starts_with(".ratarmount-spool-")),
        "planted spool name must not be an append entry: {:?}",
        plan.append_entries
    );
    assert!(plan
        .append_entries
        .iter()
        .any(|(p, is_dir)| p == "real.txt" && !*is_dir));
    assert!(!plan
        .deleted_paths
        .iter()
        .any(|p| p.starts_with(".ratarmount-spool-")));
    assert_eq!(
        overlay_entry_names(&overlay),
        names_before,
        "real spool must not be created in the overlay"
    );
    assert!(overlay.join(".ratarmount-spool-x").is_file());
}

/// Offline `commit_overlay` must not take the live inflight flag.
#[test]
fn commit_overlay_is_not_enqueued() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("off-q-seed");
    let extra = generated_payload("off-q-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    // The live connection holds LOCKING_MODE=EXCLUSIVE. Drop that file
    // handle so offline commit can open the sqlite, without dropping `ov`.
    {
        let mut db = ov.db.lock().expect("overlay db");
        *db = Connection::open_in_memory().expect("release overlay db");
    }
    assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("commit"));
    assert!(
        !ov.persist_inflight_for_test(),
        "offline commit_overlay must not enqueue"
    );
    let src = open_tar_zst_base(&archive, false);
    assert_eq!(read_member(src.as_ref(), "/new.txt"), extra);
}

fn fresh_spool(src: &Path) -> RemoteDownload {
    use std::io::Write;
    let mut file = tempfile::Builder::new()
        .prefix(".ratarmount-spool-")
        .tempfile()
        .unwrap();
    std::io::copy(&mut fs::File::open(src).unwrap(), &mut file).unwrap();
    file.flush().unwrap();
    let len = file.as_file().metadata().unwrap().len();
    RemoteDownload { file, len }
}

/// Local `commit_live` does not call the publish hook, even if one is installed.
#[test]
fn remote_publish_not_called_for_local() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("loc-seed");
    let extra = generated_payload("loc-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let calls = Arc::new(AtomicU64::new(0));
    let calls_p = Arc::clone(&calls);
    let archive_dl = archive.clone();
    ov.install_remote_live_commit(
        Box::new(|| {
            Ok(RemoteObjectHead {
                etag: Some("\"e\"".into()),
                len: 1,
            })
        }),
        Box::new(move || Ok(fresh_spool(&archive_dl))),
        Box::new(move |_| {
            calls_p.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
        Duration::from_secs(120),
    );
    assert!(ov
        .commit_live(&archive, |p| reopen_tar_zst(p, false))
        .expect("local commit"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "direct commit_live must not publish"
    );
}

/// Regression: prefix-frame delete does not call the publish callback.
#[test]
fn earlier_frame_skips_publish() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("efp-prefix");
    let last = generated_payload("efp-last");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("old.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let before = fs::read(&archive).unwrap();
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    ov.unlink("/old.txt").expect("unlink prefix member");
    let calls = Arc::new(AtomicU64::new(0));
    let calls_p = Arc::clone(&calls);
    let archive_dl = archive.clone();
    let len = before.len() as u64;
    ov.install_remote_live_commit(
        Box::new(move || {
            Ok(RemoteObjectHead {
                etag: Some("\"ef\"".into()),
                len,
            })
        }),
        Box::new(move || Ok(fresh_spool(&archive_dl))),
        Box::new(move |_| {
            calls_p.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
        Duration::from_secs(120),
    );
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("publish/reopen must not run on earlier-frame error")
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "prefix-frame delete must not PUT"
    );
    assert!(!ov.interval_disabled());
    assert_eq!(ov.commit_generation(), 0);
    assert_eq!(fs::read(&archive).unwrap(), before);
    assert_eq!(ov.persist_count_for_test(), 1, "splice was attempted once");
}

/// Regression: retry forgets only overlay bytes that were uploaded.
#[test]
fn publish_500_does_not_disable_interval() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("p500-seed");
    let extra = generated_payload("p500-new");
    let during = generated_payload("p500-during");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let len = fs::metadata(&archive).unwrap().len();
    let fail_once = Arc::new(AtomicU64::new(1));
    let fail_pub = Arc::clone(&fail_once);
    let archive_dl = archive.clone();
    ov.install_remote_live_commit(
        Box::new(move || {
            Ok(RemoteObjectHead {
                etag: Some("\"e1\"".into()),
                len,
            })
        }),
        Box::new(move || Ok(fresh_spool(&archive_dl))),
        Box::new(move |_| {
            if fail_pub.swap(0, Ordering::SeqCst) == 1 {
                Err(RemotePublishError::Retryable("HTTP 500".into()))
            } else {
                Ok(())
            }
        }),
        Duration::from_secs(120),
    );
    let gen = ov.commit_generation();
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("500 must not reopen")
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("500"), "{err}");
    assert!(!ov.interval_disabled());
    assert_eq!(ov.commit_generation(), gen);
    assert!(
        overlay.join("new.txt").is_file(),
        "original overlay file stays"
    );
    assert_eq!(ov.persist_count_for_test(), 1);

    fs::write(overlay.join("during.txt"), &during).unwrap();
    assert_eq!(
        ov.enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |p| {
            reopen_tar_zst(p, false)
        })
        .expect("retry"),
        CommitOutcome::DidWork
    );
    assert_eq!(
        ov.persist_count_for_test(),
        1,
        "Spliced retry with a matching ETag must not persist again"
    );
    assert!(
        !overlay.join("new.txt").exists(),
        "stashed plan file is gone"
    );
    assert!(
        overlay.join("during.txt").is_file(),
        "file created during the failed PUT stays"
    );
    assert_eq!(ov.commit_generation(), gen + 1);
    assert!(!ov.interval_disabled());
}

/// Regression: a GCS publish failure is not logged as an S3 publish.
#[test]
fn gs_publish_failure_is_not_labeled_s3() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("gs-fail-seed");
    let extra = generated_payload("gs-fail-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let len = fs::metadata(&archive).unwrap().len();
    let archive_dl = archive.clone();
    ov.install_remote_live_commit_for(
        "gs://bkt/data/a.tar.zst",
        Box::new(move || {
            Ok(RemoteObjectHead {
                etag: Some("\"e1\"".into()),
                len,
            })
        }),
        Box::new(move || Ok(fresh_spool(&archive_dl))),
        Box::new(|_| Err(RemotePublishError::Retryable("HTTP 500".into()))),
        Duration::from_secs(120),
    );
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("500 must not reopen")
        })
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("gs publish failed:"),
        "GCS failure must name gs, not s3: {err}"
    );
    assert!(!err.contains("s3 publish"), "{err}");
    assert!(overlay.join("new.txt").is_file(), "overlay file stays");
}

/// 412 drops `Spliced` and the next tick downloads instead of resplicing.
#[test]
fn etag_mismatch_regets_instead_of_resplicing() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("etag-seed");
    let extra = generated_payload("etag-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let len = fs::metadata(&archive).unwrap().len();
    let downloads = Arc::new(AtomicU64::new(0));
    let downloads_d = Arc::clone(&downloads);
    let archive_dl = archive.clone();
    let fail_once = Arc::new(AtomicU64::new(1));
    let fail_pub = Arc::clone(&fail_once);
    let paths = Arc::new(std::sync::Mutex::new(Vec::<PathBuf>::new()));
    let paths_p = Arc::clone(&paths);
    ov.install_remote_live_commit(
        Box::new(move || {
            Ok(RemoteObjectHead {
                etag: Some("\"e1\"".into()),
                len,
            })
        }),
        Box::new(move || {
            downloads_d.fetch_add(1, Ordering::SeqCst);
            Ok(fresh_spool(&archive_dl))
        }),
        Box::new(move |req| {
            paths_p.lock().expect("paths").push(req.staged.clone());
            if fail_pub.swap(0, Ordering::SeqCst) == 1 {
                Err(RemotePublishError::EtagMismatch("HTTP 412".into()))
            } else {
                Ok(())
            }
        }),
        Duration::from_secs(120),
    );
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("412 must not reopen")
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("412"), "{err}");
    assert_eq!(downloads.load(Ordering::SeqCst), 1);
    assert_eq!(ov.persist_count_for_test(), 1);
    assert_eq!(ov.commit_generation(), 0);
    assert!(overlay.join("new.txt").is_file());
    let first = paths.lock().expect("paths")[0].clone();
    assert!(!first.exists(), "412 must drop the spliced spool");

    assert_eq!(
        ov.enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |p| {
            reopen_tar_zst(p, false)
        })
        .expect("redownload tick"),
        CommitOutcome::DidWork
    );
    assert_eq!(downloads.load(Ordering::SeqCst), 2, "next tick downloads");
    assert_eq!(ov.persist_count_for_test(), 2);
    let second = paths.lock().expect("paths")[1].clone();
    assert_ne!(first, second, "must not resplice the old spool");
    assert!(!overlay.join("new.txt").exists());
}

fn spool_from_bytes(bytes: &[u8]) -> RemoteDownload {
    use std::io::Write;
    let mut file = tempfile::Builder::new()
        .prefix(".ratarmount-spool-")
        .tempfile()
        .unwrap();
    file.write_all(bytes).unwrap();
    file.flush().unwrap();
    RemoteDownload {
        file,
        len: bytes.len() as u64,
    }
}

fn count_member(bytes: &[u8], dir: &Path, name: &str) -> u32 {
    let stored = dir.join(format!(
        "stored-{}.tar.zst",
        name.trim_start_matches('/').replace('/', "_")
    ));
    fs::write(&stored, bytes).unwrap();
    open_tar_zst_base(&stored, false).versions(name)
}

/// Regression: a PUT that lands and then times out must not splice again.
#[test]
fn remote_publish_timeout_after_landed_put_keeps_one_member() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("land-seed");
    let extra = generated_payload("land-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let remote = Arc::new(Mutex::new((
        "\"e1\"".to_string(),
        fs::read(&archive).unwrap(),
    )));
    let remote_h = Arc::clone(&remote);
    let remote_dl = Arc::clone(&remote);
    let remote_pub = Arc::clone(&remote);
    let puts = Arc::new(AtomicU64::new(0));
    let puts_p = Arc::clone(&puts);
    ov.install_remote_live_commit(
        Box::new(move || {
            let g = remote_h.lock().expect("remote");
            Ok(RemoteObjectHead {
                etag: Some(g.0.clone()),
                len: g.1.len() as u64,
            })
        }),
        Box::new(move || {
            let bytes = remote_dl.lock().expect("remote").1.clone();
            Ok(spool_from_bytes(&bytes))
        }),
        Box::new(move |req| {
            let n = puts_p.fetch_add(1, Ordering::SeqCst);
            if !req.skip_object_put {
                let bytes = fs::read(&req.staged).expect("staged");
                let mut g = remote_pub.lock().expect("remote");
                g.1 = bytes;
                g.0 = format!("\"put-{n}\"");
            }
            if n == 0 {
                Err(RemotePublishError::Retryable(
                    "timeout after the body was stored".into(),
                ))
            } else {
                Ok(())
            }
        }),
        Duration::from_millis(200),
    );
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("timeout must not reopen")
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("timeout"), "{err}");
    assert_eq!(ov.persist_count_for_test(), 1);
    assert!(!ov.interval_disabled());
    assert_eq!(ov.commit_generation(), 0);
    assert!(overlay.join("new.txt").is_file());

    assert_eq!(
        ov.enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |p| {
            reopen_tar_zst(p, false)
        })
        .expect("byte-match retry"),
        CommitOutcome::DidWork
    );
    assert_eq!(
        ov.persist_count_for_test(),
        1,
        "object that already contains the splice must not be persisted again"
    );
    assert!(
        !overlay.join("new.txt").exists(),
        "success path forgets only the stashed plan"
    );
    assert_eq!(ov.commit_generation(), 1);
    assert!(!ov.interval_disabled());
    let stored = remote.lock().expect("remote").1.clone();
    assert_eq!(
        count_member(&stored, dir.path(), "/new.txt"),
        1,
        "one copy of the member"
    );
    assert_eq!(count_member(&stored, dir.path(), "/seed.txt"), 1);
}

/// A moved ETag whose bytes differ is a concurrent writer: splice onto that object once.
#[test]
fn remote_publish_concurrent_object_is_spliced_once() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("conc-seed");
    let other_seed = generated_payload("conc-other");
    let extra = generated_payload("conc-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let other = dir.path().join("other.tar.zst");
    write_single_frame_tar_zst(&other, &[ustar_file("other.txt", &other_seed)]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let remote = Arc::new(Mutex::new((
        "\"e1\"".to_string(),
        fs::read(&archive).unwrap(),
    )));
    let remote_h = Arc::clone(&remote);
    let remote_dl = Arc::clone(&remote);
    let remote_pub = Arc::clone(&remote);
    let puts = Arc::new(AtomicU64::new(0));
    let puts_p = Arc::clone(&puts);
    ov.install_remote_live_commit(
        Box::new(move || {
            let g = remote_h.lock().expect("remote");
            Ok(RemoteObjectHead {
                etag: Some(g.0.clone()),
                len: g.1.len() as u64,
            })
        }),
        Box::new(move || {
            let bytes = remote_dl.lock().expect("remote").1.clone();
            Ok(spool_from_bytes(&bytes))
        }),
        Box::new(move |req| {
            let n = puts_p.fetch_add(1, Ordering::SeqCst);
            if !req.skip_object_put {
                let bytes = fs::read(&req.staged).expect("staged");
                let mut g = remote_pub.lock().expect("remote");
                g.1 = bytes;
                g.0 = format!("\"put-{n}\"");
            }
            if n == 0 {
                Err(RemotePublishError::Retryable(
                    "timeout after the body was stored".into(),
                ))
            } else {
                Ok(())
            }
        }),
        Duration::from_millis(200),
    );
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("timeout must not reopen")
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("timeout"), "{err}");
    {
        let mut g = remote.lock().expect("remote");
        g.0 = "\"concurrent\"".into();
        g.1 = fs::read(&other).unwrap();
    }
    assert_eq!(
        ov.enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |p| {
            reopen_tar_zst(p, false)
        })
        .expect("splice onto concurrent object"),
        CommitOutcome::DidWork
    );
    assert_eq!(ov.persist_count_for_test(), 2);
    let stored = remote.lock().expect("remote").1.clone();
    assert_eq!(count_member(&stored, dir.path(), "/new.txt"), 1);
    assert_eq!(count_member(&stored, dir.path(), "/other.txt"), 1);
    assert_eq!(count_member(&stored, dir.path(), "/seed.txt"), 0);
}

/// Regression: a refused partial window forgets the overlay once the object
/// body already matches the spool, so a remount does not append again.
#[test]
fn publish_refuses_partial_window_forgets_matching_object() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let prefix = generated_payload("pref-keep");
    let last = generated_payload("last-keep");
    let extra = generated_payload("partial-new");
    let archive = dir.path().join("a.tar.zst");
    write_split_tar_zst(
        &archive,
        &[ustar_file("old.txt", &prefix)],
        &[ustar_file("last.txt", &last)],
        false,
    );
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_tar_zst_base(&archive, false), &overlay);
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let remote = Arc::new(Mutex::new((
        "\"e1\"".to_string(),
        fs::read(&archive).unwrap(),
    )));
    let remote_h = Arc::clone(&remote);
    let remote_dl = Arc::clone(&remote);
    let remote_pub = Arc::clone(&remote);
    let puts = Arc::new(AtomicU64::new(0));
    let puts_p = Arc::clone(&puts);
    ov.install_remote_live_commit(
        Box::new(move || {
            let g = remote_h.lock().expect("remote");
            Ok(RemoteObjectHead {
                etag: Some(g.0.clone()),
                len: g.1.len() as u64,
            })
        }),
        Box::new(move || {
            let bytes = remote_dl.lock().expect("remote").1.clone();
            Ok(spool_from_bytes(&bytes))
        }),
        Box::new(move |req| {
            let n = puts_p.fetch_add(1, Ordering::SeqCst);
            if !req.skip_object_put {
                let bytes = fs::read(&req.staged).expect("staged");
                let mut g = remote_pub.lock().expect("remote");
                g.1 = bytes;
                g.0 = format!("\"put-{n}\"");
            }
            if n == 0 {
                return Err(RemotePublishError::Retryable(
                    "timeout after the body was stored".into(),
                ));
            }
            assert!(
                req.skip_object_put,
                "second publish must see the object that already matches the spool"
            );
            assert!(
                req.window.window_start > 0,
                "last-frame splice must keep a partial window"
            );
            Err(RemotePublishError::PointerRefused(
                "sidecar file table was not rebuilt from the uploaded spool; leaving the previous pointer"
                    .into(),
            ))
        }),
        Duration::from_millis(200),
    );
    let err = ov
        .enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("timeout must not reopen")
        })
        .unwrap_err()
        .to_string();
    assert!(err.contains("timeout"), "{err}");
    assert!(overlay.join("new.txt").is_file());
    assert_eq!(ov.persist_count_for_test(), 1);

    assert_eq!(
        ov.enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |p| {
            reopen_tar_zst(p, false)
        })
        .expect("pointer refusal forgets the stashed plan"),
        CommitOutcome::DidWork
    );
    assert!(
        !overlay.join("new.txt").exists(),
        "refused partial window must not leave the overlay file in place"
    );
    assert_eq!(ov.persist_count_for_test(), 1);
    assert!(!ov.interval_disabled());
    let stored = remote.lock().expect("remote").1.clone();
    assert_eq!(count_member(&stored, dir.path(), "/new.txt"), 1);
    assert_eq!(count_member(&stored, dir.path(), "/old.txt"), 1);
    assert_eq!(
        ov.enqueue_commit(&archive, CommitKind::IntervalIdle(Duration::ZERO), |_| {
            panic!("empty overlay must not publish")
        })
        .expect("nothing left to splice"),
        CommitOutcome::Nothing
    );
    assert_eq!(ov.persist_count_for_test(), 1);
}

/// Regression: remote on-exit must not wait forever for a new interval PUT.
#[test]
fn remote_on_exit_bounds_wait_without_disabling() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let seed = generated_payload("exit-seed");
    let extra = generated_payload("exit-new");
    let archive = dir.path().join("a.tar.zst");
    write_single_frame_tar_zst(&archive, &[ustar_file("seed.txt", &seed)]);
    let overlay = dir.path().join("ov");
    let ov = Arc::new(overlay_with_base(
        open_tar_zst_base(&archive, false),
        &overlay,
    ));
    fs::write(overlay.join("new.txt"), &extra).unwrap();
    let puts = Arc::new(AtomicU64::new(0));
    let puts_p = Arc::clone(&puts);
    let archive_dl = archive.clone();
    ov.set_persist_delay_for_test(Duration::from_secs(5));
    ov.set_on_exit_wait_min_for_test(Duration::from_millis(50));
    ov.install_remote_live_commit(
        Box::new(|| {
            Ok(RemoteObjectHead {
                etag: Some("\"e\"".into()),
                len: 1,
            })
        }),
        Box::new(move || Ok(fresh_spool(&archive_dl))),
        Box::new(move |_| {
            puts_p.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
        Duration::from_millis(200),
    );
    let ov_i = Arc::clone(&ov);
    let archive_i = archive.clone();
    let worker = std::thread::spawn(move || {
        ov_i.enqueue_commit(&archive_i, CommitKind::IntervalIdle(Duration::ZERO), |p| {
            reopen_tar_zst(p, false)
        })
    });
    let started = Instant::now();
    while !ov.persist_inflight_for_test() && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        ov.persist_inflight_for_test(),
        "interval thread did not take the inflight flag"
    );
    let t0 = Instant::now();
    let err = ov
        .enqueue_commit(&archive, CommitKind::OnExit, |_| unreachable!())
        .unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "remote on-exit waited {elapsed:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout, got {err}"
    );
    assert!(!ov.interval_disabled());
    assert_eq!(ov.persist_count_for_test(), 0, "timeout must not splice");
    assert_eq!(ov.commit_generation(), 0);
    assert_eq!(
        puts.load(Ordering::SeqCst),
        0,
        "interval must not start a PUT during the on-exit wait"
    );
    assert!(overlay.join("new.txt").is_file());
    let _ = worker.join().expect("interval thread");
}

/// In-memory archive: each path has a body the COW path can read.
struct MemBase {
    files: BTreeMap<String, FileInfo>,
    bodies: BTreeMap<String, Vec<u8>>,
}

impl MemBase {
    fn with(entries: &[(&str, &[u8])]) -> Self {
        let mut files = BTreeMap::new();
        let mut bodies = BTreeMap::new();
        for (path, body) in entries {
            bodies.insert((*path).to_string(), body.to_vec());
            files.insert((*path).to_string(), mem_file_info(path, body.len() as u64));
        }
        Self { files, bodies }
    }

    fn with_dir(path: &str) -> Self {
        let mut files = BTreeMap::new();
        files.insert(
            path.to_string(),
            FileInfo {
                size: 0,
                mtime: 0.0,
                mode: ratarmount_core::S_IFDIR | 0o755,
                linkname: String::new(),
                uid: 0,
                gid: 0,
                userdata: vec![],
            },
        );
        Self {
            files,
            bodies: BTreeMap::new(),
        }
    }
}

fn mem_file_info(path: &str, size: u64) -> FileInfo {
    FileInfo {
        size,
        mtime: 0.0,
        mode: ratarmount_core::S_IFREG | 0o644,
        linkname: String::new(),
        uid: 0,
        gid: 0,
        userdata: vec![
            UserData::Tar(ratarmount_core::SQLiteIndexedTarUserData {
                offset: 0,
                offsetheader: Some(0),
                istar: true,
                issparse: false,
                isgenerated: false,
                recursiondepth: 0,
            }),
            UserData::Other(format!("mem:{path}")),
        ],
    }
}

impl MountSource for MemBase {
    fn list(&self, path: &str) -> Option<ListResult> {
        if path != "/" {
            return None;
        }
        let mut map = BTreeMap::new();
        for (path, fi) in &self.files {
            let name = path.trim_start_matches('/');
            if !name.is_empty() && !name.contains('/') {
                map.insert(name.to_string(), fi.clone());
            }
        }
        Some(ListResult::Infos(map))
    }

    fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
        if path == "/" {
            Some(create_root_file_info())
        } else {
            self.files.get(path).cloned()
        }
    }

    fn open(
        &self,
        file_info: &FileInfo,
        _: i32,
    ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        let path = file_info.userdata.iter().rev().find_map(|u| match u {
            UserData::Other(s) => s.strip_prefix("mem:"),
            _ => None,
        });
        let Some(path) = path else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "mem base"));
        };
        let body = self.bodies.get(path).cloned().unwrap_or_default();
        Ok(Box::new(std::io::Cursor::new(body)))
    }

    fn is_immutable(&self) -> bool {
        true
    }
}

fn put_overlay_bytes(ov: &WriteOverlay, path: &str, bytes: &[u8]) {
    let fd = ov.create_file(path, 0o644).unwrap();
    let n = unsafe { libc::write(fd, bytes.as_ptr() as *const _, bytes.len()) };
    assert_eq!(n as usize, bytes.len(), "write {path}");
    unsafe { libc::close(fd) };
}

fn is_overlay_fi(fi: &FileInfo) -> bool {
    matches!(fi.userdata.last(), Some(UserData::Other(s)) if s.starts_with("overlay:"))
}

fn deleted_flag(ov: &WriteOverlay, path: &str) -> Option<i64> {
    ov.files_deleted_flag(path).expect("files row")
}

fn host_ino(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).unwrap().ino()
}

fn fd_ino(fd: &impl std::os::unix::io::AsRawFd) -> u64 {
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    assert_eq!(rc, 0, "fstat: {}", io::Error::last_os_error());
    st.st_ino as u64
}

/// Regression: rename-over must not unlink first (#88). Overlay-backed,
/// archive-only, and tombstoned targets each end on the new bytes.
#[test]
fn rename_over_overlay_archive_and_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/final", b"old-dest");
    put_overlay_bytes(&ov, "/swap", b"new-src");
    let parked = ov
        .rename_parked("/swap", "/final")
        .expect("overlay rename")
        .expect("overlay-backed target is parked");
    let (fi, fd) = parked.into_parts();
    assert!(fd.is_some(), "regular file park keeps an fd");
    assert_eq!(fi.size, b"old-dest".len() as u64);
    drop(fd);
    assert_eq!(fs::read(overlay.join("final")).unwrap(), b"new-src");
    assert!(ov.lookup("/swap", 0).is_none());
    assert!(!ov.is_deleted("/swap"));
    assert!(!ov.is_deleted("/final"));
    let fi = ov.lookup("/final", 0).expect("final");
    assert!(is_overlay_fi(&fi));
    assert_eq!(deleted_flag(&ov, "/final"), Some(0));
    assert_eq!(deleted_flag(&ov, "/swap"), None);
    ov.mkdir("/dir", 0o755).unwrap();
    put_overlay_bytes(&ov, "/file", b"keep");
    let err = ov.rename("/file", "/dir").expect_err("directory target");
    match err {
        OverlayError::Io(e) => {
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        }
        other => panic!("expected Io, got {other}"),
    }
    assert_eq!(fs::read(overlay.join("file")).unwrap(), b"keep");
    assert!(ratarmount_core::is_dir_mode(
        ov.lookup("/dir", 0).expect("dir").mode
    ));

    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[
        ("/src", b"archive-src"),
        ("/final", b"archive-final"),
    ])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    assert!(!is_overlay_fi(&ov.lookup("/final", 0).unwrap()));
    let parked = ov.rename_parked("/src", "/final").expect("archive rename");
    assert!(parked.is_none(), "archive-only target has no host inode");
    assert_eq!(fs::read(overlay.join("final")).unwrap(), b"archive-src");
    assert!(is_overlay_fi(&ov.lookup("/final", 0).unwrap()));
    assert!(
        ov.lookup("/src", 0).is_none(),
        "archive source is tombstoned"
    );
    assert!(ov.is_deleted("/src"));
    assert!(!ov.is_deleted("/final"));
    assert_eq!(deleted_flag(&ov, "/src"), Some(1));
    assert_eq!(deleted_flag(&ov, "/final"), Some(0));
    drop(ov);
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert!(
        ov.is_deleted("/src"),
        "persisted tombstone hides the archive source"
    );
    assert_eq!(fs::read(overlay.join("final")).unwrap(), b"archive-src");
    assert!(is_overlay_fi(&ov.lookup("/final", 0).unwrap()));

    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/final", b"archived")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.unlink("/final").unwrap();
    assert!(ov.lookup("/final", 0).is_none());
    assert!(ov.is_deleted("/final"));
    assert!(!overlay.join("final").exists());
    put_overlay_bytes(&ov, "/swap", b"replacement");
    let parked = ov
        .rename_parked("/swap", "/final")
        .expect("rename over tombstone");
    assert!(parked.is_none(), "tombstoned target has no host inode yet");
    assert!(!ov.is_deleted("/final"));
    assert!(is_overlay_fi(&ov.lookup("/final", 0).expect("visible")));
    assert_eq!(fs::read(overlay.join("final")).unwrap(), b"replacement");
    assert_eq!(deleted_flag(&ov, "/final"), Some(0));
    assert!(ov.lookup("/swap", 0).is_none());
}

/// Lookup oracles must fail instead of spinning when the in-memory rename
/// update disappears. `thread::scope` joins every child, so a parent assert
/// that never sets `stop` would hang the child until the job is killed.
const LOOKUP_ORACLE_DEADLINE: Duration = Duration::from_secs(10);

struct StopLookupOnDrop<'a>(&'a AtomicBool);

impl Drop for StopLookupOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn assert_lookup_oracle_deadline(deadline: Instant, waiting_for: &str) {
    assert!(
        Instant::now() < deadline,
        "lookup loop exceeded 10s waiting for {waiting_for}; a missing in-memory rename update must fail the test, not hang"
    );
}

/// Regression: a visible rename-over target never resolves as missing (#88).
#[test]
fn rename_visible_lookup_never_none() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/final", b"seed");
    let nones = AtomicU64::new(0);
    let samples = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let some_to_none = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let deadline = Instant::now() + LOOKUP_ORACLE_DEADLINE;
            let mut prev = true;
            let mut flips = 0u64;
            while !stop.load(Ordering::SeqCst) {
                assert_lookup_oracle_deadline(deadline, "the rename loop to stop");
                let some = ov.lookup("/final", 0).is_some();
                samples.fetch_add(1, Ordering::SeqCst);
                if !some {
                    nones.fetch_add(1, Ordering::SeqCst);
                }
                if prev && !some {
                    flips += 1;
                }
                prev = some;
            }
            flips
        });
        // Drop sets `stop` before `handle` joins, including when an assert
        // panics. Declared after `handle` so it runs first.
        let _stop_on_unwind = StopLookupOnDrop(&stop);
        let start = Instant::now();
        while samples.load(Ordering::SeqCst) == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "lookup loop did not start"
            );
            std::thread::yield_now();
        }
        for i in 0..80 {
            put_overlay_bytes(&ov, "/swap", format!("n{i:04}").as_bytes());
            ov.rename("/swap", "/final").expect("rename");
        }
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("lookup thread")
    });
    assert!(samples.load(Ordering::SeqCst) > 0);
    assert_eq!(
        nones.load(Ordering::SeqCst),
        0,
        "visible target was None in {} lookups",
        samples.load(Ordering::SeqCst)
    );
    assert_eq!(some_to_none, 0);
    assert_eq!(fs::read(overlay.join("final")).unwrap(), b"n0079");
    assert!(ov.lookup("/swap", 0).is_none());
}

/// Regression: a tombstoned target stays missing until the rename commits,
/// then becomes visible once (#88).
#[test]
fn rename_tombstone_lookup_none_to_some_once() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov = WriteOverlay::new_for_tests(
        Arc::new(MemBase::with(&[("/final", b"archived")])) as Arc<dyn MountSource>,
        &overlay,
    )
    .unwrap();
    ov.unlink("/final").unwrap();
    assert!(ov.lookup("/final", 0).is_none());
    let seen_none = AtomicBool::new(false);
    let none_to_some = AtomicU64::new(0);
    let some_to_none = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let deadline = Instant::now() + LOOKUP_ORACLE_DEADLINE;
            let mut prev = false;
            let mut saw_none = false;
            while !stop.load(Ordering::SeqCst) {
                assert_lookup_oracle_deadline(deadline, "stop after None->Some");
                let some = ov.lookup("/final", 0).is_some();
                if !some {
                    saw_none = true;
                    seen_none.store(true, Ordering::SeqCst);
                }
                if !prev && some && saw_none {
                    none_to_some.fetch_add(1, Ordering::SeqCst);
                }
                if prev && !some {
                    some_to_none.fetch_add(1, Ordering::SeqCst);
                }
                prev = some;
                std::thread::yield_now();
            }
        });
        // Drop sets `stop` before `handle` joins, including when an assert
        // panics. Declared after `handle` so it runs first.
        let _stop_on_unwind = StopLookupOnDrop(&stop);
        let start = Instant::now();
        while !seen_none.load(Ordering::SeqCst) {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "lookup loop did not observe the tombstone"
            );
            std::thread::yield_now();
        }
        put_overlay_bytes(&ov, "/swap", b"replacement");
        ov.rename("/swap", "/final").unwrap();
        let start = Instant::now();
        while none_to_some.load(Ordering::SeqCst) == 0 {
            assert!(
                start.elapsed() < LOOKUP_ORACLE_DEADLINE,
                "lookup loop exceeded 10s waiting for None->Some; a missing in-memory rename update must fail the test, not hang (some_to_none={})",
                some_to_none.load(Ordering::SeqCst)
            );
            std::thread::yield_now();
        }
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("lookup thread");
    });
    assert_eq!(none_to_some.load(Ordering::SeqCst), 1);
    assert_eq!(some_to_none.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(overlay.join("final")).unwrap(), b"replacement");
}

/// Regression: a failed tombstone transaction after the host rename still
/// returns success. When every retry fails, durable state matches the #88
/// crash table and the rows sit in `pending_rows`. Drop tries one last
/// replay; when that also fails, the queue is lost the same way a process
/// crash loses it. This session's tombstones match the completed rename.
/// Same-session replay is covered by the commit test.
#[test]
fn rename_tx_failure_matches_crash_table() {
    // Visible `to`, archive `from`: `from` reappears from the archive.
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/src", b"archive-src")])) as Arc<dyn MountSource>;
    let ov = Arc::new(WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap());
    put_overlay_bytes(&ov, "/dst", b"old-dest");
    let probe = Arc::downgrade(&ov);
    let host = overlay.clone();
    // The one-shot hook fails only the first attempt and does not consume a
    // failure. Two retries consume 2. Drop's replay gets three more attempts;
    // 8 leaves those failing so the queue is lost like a crash.
    ov.set_rename_tx_failures(8);
    ov.set_rename_before_tx_hook(Some(Box::new(move || {
        let probe = probe.upgrade().expect("overlay");
        assert_eq!(fs::read(host.join("dst")).unwrap(), b"archive-src");
        assert!(!host.join("src").exists());
        let src = probe.lookup("/src", 0).expect("archive from reappears");
        assert!(
            !is_overlay_fi(&src),
            "crash window serves the archive member"
        );
        assert!(is_overlay_fi(&probe.lookup("/dst", 0).unwrap()));
        assert_eq!(deleted_flag(&probe, "/src"), None);
        // #328: the overlay-only create of `/dst` wrote no row.
        assert_eq!(deleted_flag(&probe, "/dst"), None);
        Err(OverlayError::Msg("injected rename tx failure".into()))
    })));
    ov.rename_parked("/src", "/dst")
        .expect("tx failure still returns success");
    assert!(ov.pending_row_count() >= 1, "queued the failed rename");
    assert!(ov.is_deleted("/src"), "in-memory tombstone applied");
    assert!(ov.lookup("/src", 0).is_none());
    assert!(is_overlay_fi(&ov.lookup("/dst", 0).unwrap()));
    assert_eq!(
        deleted_flag(&ov, "/src"),
        None,
        "db still has no from tombstone"
    );
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"archive-src");
    drop(ov);
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    let src = ov
        .lookup("/src", 0)
        .expect("duplicate archive member accepted");
    assert!(!is_overlay_fi(&src));
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"archive-src");
    assert!(is_overlay_fi(&ov.lookup("/dst", 0).unwrap()));

    // Overlay-only `from` with a row (a chmod wrote one; since #328 a plain
    // create writes none): lookup is None and a stale deleted=0 row remains.
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov = Arc::new(
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap(),
    );
    put_overlay_bytes(&ov, "/dst", b"old-dest");
    put_overlay_bytes(&ov, "/src", b"new-src");
    ov.set_metadata(
        "/src",
        &OverlayMetadata {
            mode: Some(0o640),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(deleted_flag(&ov, "/src"), Some(0));
    let probe = Arc::downgrade(&ov);
    let host = overlay.clone();
    // Same budget as the archive-from case: Drop's replay must also fail.
    ov.set_rename_tx_failures(8);
    ov.set_rename_before_tx_hook(Some(Box::new(move || {
        let probe = probe.upgrade().expect("overlay");
        assert_eq!(fs::read(host.join("dst")).unwrap(), b"new-src");
        assert!(!host.join("src").exists());
        assert!(probe.lookup("/src", 0).is_none());
        assert!(is_overlay_fi(&probe.lookup("/dst", 0).unwrap()));
        assert_eq!(deleted_flag(&probe, "/src"), Some(0));
        Err(OverlayError::Msg("injected rename tx failure".into()))
    })));
    ov.rename("/src", "/dst").expect("success");
    assert!(ov.pending_row_count() >= 1, "queued the failed rename");
    assert!(!ov.is_deleted("/src"));
    assert!(ov.lookup("/src", 0).is_none());
    assert_eq!(deleted_flag(&ov, "/src"), Some(0), "stale present row kept");
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"new-src");
    drop(ov);
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    assert!(ov.lookup("/src", 0).is_none());
    assert_eq!(deleted_flag(&ov, "/src"), Some(0));
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"new-src");

    // Tombstoned `to`: hidden until open recovery, which must keep the bytes.
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/dst", b"archived")])) as Arc<dyn MountSource>;
    let ov = Arc::new(WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap());
    ov.unlink("/dst").unwrap();
    put_overlay_bytes(&ov, "/src", b"replacement");
    let probe = Arc::downgrade(&ov);
    let host = overlay.clone();
    // Same budget as the archive-from case: Drop's replay must also fail.
    ov.set_rename_tx_failures(8);
    ov.set_rename_before_tx_hook(Some(Box::new(move || {
        let probe = probe.upgrade().expect("overlay");
        assert_eq!(fs::read(host.join("dst")).unwrap(), b"replacement");
        assert!(probe.lookup("/dst", 0).is_none(), "still tombstoned");
        assert!(probe.is_deleted("/dst"));
        assert_eq!(deleted_flag(&probe, "/dst"), Some(1));
        Err(OverlayError::Msg("injected rename tx failure".into()))
    })));
    ov.rename("/src", "/dst").expect("success");
    assert!(ov.pending_row_count() >= 1, "queued the failed rename");
    assert!(!ov.is_deleted("/dst"), "in-memory clear");
    assert!(is_overlay_fi(&ov.lookup("/dst", 0).unwrap()));
    assert_eq!(deleted_flag(&ov, "/dst"), Some(1), "db row still deleted");
    drop(ov);
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert!(!ov.is_deleted("/dst"), "open clears the tombstone");
    assert_eq!(deleted_flag(&ov, "/dst"), Some(0));
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"replacement");
    assert!(is_overlay_fi(&ov.lookup("/dst", 0).unwrap()));
}

/// Regression: opening the overlay clears a tombstone that has a host file
/// and leaves a tombstone with no host file (#88). Recovery does not
/// delete the host file.
#[test]
fn clear_tombstone_with_host_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[
        ("/keep.txt", b"archived-keep"),
        ("/other.txt", b"archived-other"),
    ])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    ov.unlink("/keep.txt").unwrap();
    ov.unlink("/other.txt").unwrap();
    assert!(ov.is_deleted("/keep.txt"));
    assert!(ov.is_deleted("/other.txt"));
    fs::write(overlay.join("keep.txt"), b"hidden-but-committed").unwrap();
    drop(ov);

    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    assert!(!ov.is_deleted("/keep.txt"));
    assert!(is_overlay_fi(&ov.lookup("/keep.txt", 0).expect("visible")));
    assert_eq!(
        fs::read(overlay.join("keep.txt")).unwrap(),
        b"hidden-but-committed"
    );
    assert_eq!(deleted_flag(&ov, "/keep.txt"), Some(0));
    assert!(ov.is_deleted("/other.txt"));
    assert!(ov.lookup("/other.txt", 0).is_none());
    assert_eq!(deleted_flag(&ov, "/other.txt"), Some(1));
    assert!(overlay.join(HIDDEN_DB).is_file());
    assert!(overlay.join(OVERLAY_MARKER).is_file());
    drop(ov);

    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert!(!ov.is_deleted("/keep.txt"), "clear was persisted");
    assert!(ov.is_deleted("/other.txt"));
    assert_eq!(
        fs::read(overlay.join("keep.txt")).unwrap(),
        b"hidden-but-committed"
    );
}

/// Regression: a host directory with the same name as a tombstone does not
/// clear that tombstone on open (#88).
///
/// Parent directories are created for nested overlay files (`ensure_parent`
/// / `create_dir_all`) while a directory tombstone stays set. That directory
/// is not evidence the archive directory was replaced. Clearing it would
/// resurrect the archive directory and its children. Only a non-directory
/// host entry (file or symlink) is the crash window that should become visible.
#[test]
fn clear_tombstone_keeps_host_directory() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with_dir("/sub")) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    ov.rmdir("/sub").expect("tombstone the archive directory");
    assert!(ov.is_deleted("/sub"));
    assert_eq!(deleted_flag(&ov, "/sub"), Some(1));
    assert!(!overlay.join("sub").exists());
    fs::create_dir(overlay.join("sub")).unwrap();
    drop(ov);

    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert!(
        overlay.join("sub").is_dir(),
        "open must not delete the host directory"
    );
    assert!(
        ov.is_deleted("/sub"),
        "a host directory must not clear the tombstone"
    );
    assert_eq!(deleted_flag(&ov, "/sub"), Some(1));
    assert!(ov.lookup("/sub", 0).is_none());
}

/// Regression: one injected tombstone failure is retried and the rename
/// commits. The caller sees success and nothing is queued (#88).
#[test]
fn rename_tx_retry_transient() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/src", b"archive-src")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.set_rename_tx_failures(1);
    ov.rename_parked("/src", "/dst")
        .expect("a single transient failure is retried");
    assert_eq!(ov.pending_row_count(), 0, "retry committed; nothing queued");
    assert_eq!(deleted_flag(&ov, "/src"), Some(1));
    assert_eq!(deleted_flag(&ov, "/dst"), Some(0));
    assert!(ov.is_deleted("/src"));
    assert!(ov.lookup("/src", 0).is_none());
    assert!(is_overlay_fi(&ov.lookup("/dst", 0).unwrap()));
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"archive-src");
}

/// Regression: queued rename rows are written at the start of the next
/// `files` update (`mark_present`), not only at commit time (#88).
#[test]
fn rename_tx_pending_replays_on_next_db_write() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/src", b"archive-src")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.rename("/src", "/dst").expect("rename returns success");
    assert_eq!(ov.pending_row_count(), 1);
    assert_eq!(deleted_flag(&ov, "/src"), None, "sql missed the tombstone");
    assert!(ov.is_deleted("/src"), "memory already hides from");
    ov.set_rename_tx_failures(0);
    put_overlay_bytes(&ov, "/other", b"trigger-replay");
    assert_eq!(
        ov.pending_row_count(),
        0,
        "mark_present replayed the queued rename"
    );
    assert_eq!(deleted_flag(&ov, "/src"), Some(1));
    assert_eq!(deleted_flag(&ov, "/dst"), Some(0));
    assert!(ov.is_deleted("/src"));
    assert!(ov.lookup("/src", 0).is_none());
    assert_eq!(fs::read(overlay.join("other")).unwrap(), b"trigger-replay");
}

/// Regression: a persistent tombstone-tx failure must not let `commit_live`
/// publish an archive `from` that the mount already hides (#88).
///
/// While the fault is installed, commit refuses (the plan would omit the
/// `from` delete, then the overlay reset would show `from` again). After
/// the fault is cleared, the next commit replays the queued rows and
/// deletes `from` from the archive.
#[test]
fn rename_tx_pending_commit_refuses_then_replays() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let payload = b"pending-src-payload\n";
    let tar = make_tiny_tar(dir.path(), &[("src.txt", payload), ("keep.txt", b"keep\n")]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&tar, true), &overlay);
    // Rename retries plus the commit's replay retries.
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS) * 2);
    ov.rename("/src.txt", "/dst.txt")
        .expect("rename returns success");
    assert!(ov.pending_row_count() >= 1);
    assert!(ov.is_deleted("/src.txt"));
    assert!(
        ov.lookup("/src.txt", 0).is_none(),
        "mount hides archive from"
    );
    assert_eq!(
        deleted_flag(&ov, "/src.txt"),
        None,
        "sql has no from tombstone yet"
    );
    assert_eq!(fs::read(overlay.join("dst.txt")).unwrap(), payload);

    match ov.commit_live(&tar, |p| Ok(open_uncompressed_tar_base(p, true))) {
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("refusing to commit") && msg.contains("reappear"),
                "{msg}"
            );
        }
        Ok(published) => {
            panic!("commit published while rename rows were pending: {published}")
        }
    }
    assert!(
        ov.lookup("/src.txt", 0).is_none(),
        "refused commit must keep from hidden"
    );
    assert!(ov.is_deleted("/src.txt"));
    assert!(
        ov.pending_row_count() >= 1,
        "rows stay queued after the refusal"
    );
    let mid = open_uncompressed_tar_base(&tar, true);
    assert!(
        mid.lookup("/src.txt", 0).is_some(),
        "refused commit must leave the archive member in place"
    );
    assert!(
        mid.lookup("/dst.txt", 0).is_none(),
        "refused commit must not append dst"
    );

    ov.set_rename_tx_failures(0);
    match ov.commit_live(&tar, |p| Ok(open_uncompressed_tar_base(p, true))) {
        Ok(true) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        other => panic!("replay commit: {other:?}"),
    }
    assert_eq!(ov.pending_row_count(), 0, "replay drained the queue");
    let after = open_uncompressed_tar_base(&tar, true);
    assert!(
        after.lookup("/src.txt", 0).is_none(),
        "replayed tombstone deleted archive from; it must not stay as a duplicate"
    );
    assert_eq!(read_member(after.as_ref(), "/dst.txt"), payload);
    assert!(
        ov.lookup("/src.txt", 0).is_none(),
        "mount must not show a duplicate from"
    );
    assert!(after.lookup("/keep.txt", 0).is_some());
    let dst = ov.lookup("/dst.txt", 0).expect("dst visible after commit");
    assert_eq!(dst.size, payload.len() as u64);
}

/// Regression: archive `/a` and `/x`, rename `a`→`x` queued, then `x`→`y`
/// while replay still fails. The second rename must stay behind the first.
/// After the fault clears, remount must hide `/a` and `/x` and show `/y`
/// (#88). Replaying `a`→`x` after `x`→`y` would mark `/x` present again.
#[test]
fn rename_tx_pending_second_rename_keeps_intermediate_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base =
        Arc::new(MemBase::with(&[("/a", b"from-a"), ("/x", b"orig-x")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    // First rename's direct attempts, then the second rename's replay.
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS) * 2);
    ov.rename("/a", "/x").expect("a->x returns success");
    assert_eq!(ov.pending_row_count(), 1, "a->x queued");
    assert_eq!(deleted_flag(&ov, "/a"), None, "sql has no a tombstone yet");
    ov.rename("/x", "/y").expect("x->y returns success");
    assert_eq!(ov.pending_row_count(), 2, "x->y appended behind a->x");
    assert_eq!(deleted_flag(&ov, "/a"), None);
    assert_eq!(
        deleted_flag(&ov, "/x"),
        None,
        "x->y must not tombstone x while a->x is still queued"
    );
    assert_eq!(deleted_flag(&ov, "/y"), None);
    assert!(ov.lookup("/a", 0).is_none(), "mount hides a");
    assert!(ov.lookup("/x", 0).is_none(), "mount hides x");
    assert!(is_overlay_fi(&ov.lookup("/y", 0).expect("y visible")));
    assert_eq!(fs::read(overlay.join("y")).unwrap(), b"from-a");

    ov.set_rename_tx_failures(0);
    drop(ov);
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));
    assert_eq!(deleted_flag(&ov, "/x"), Some(1), "/x must stay deleted");
    assert_eq!(deleted_flag(&ov, "/y"), Some(0));
    assert!(ov.lookup("/a", 0).is_none(), "remount must not show /a");
    assert!(
        ov.lookup("/x", 0).is_none(),
        "remount must not show /x; a later a->x replay would resurrect it"
    );
    let y = ov.lookup("/y", 0).expect("/y present");
    assert!(is_overlay_fi(&y));
    assert_eq!(fs::read(overlay.join("y")).unwrap(), b"from-a");
}

/// Regression: replay holds `pending_rows` across take, the failure path,
/// and restore. A contending rename must not write `/x` while `a`→`x` is
/// off the queue (#88).
#[test]
fn rename_tx_pending_replay_holds_queue_lock() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base =
        Arc::new(MemBase::with(&[("/a", b"from-a"), ("/x", b"orig-x")])) as Arc<dyn MountSource>;
    let ov = Arc::new(WriteOverlay::new_for_tests(base, &overlay).unwrap());
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.rename("/a", "/x").expect("a->x queued");
    assert_eq!(ov.pending_row_count(), 1);
    ov.set_rename_tx_failures(0);

    let in_replay = Arc::new(AtomicBool::new(false));
    let t2_tried = Arc::new(AtomicBool::new(false));
    let lock_was_held = Arc::new(AtomicBool::new(false));
    let in_replay_hook = Arc::clone(&in_replay);
    let t2_tried_hook = Arc::clone(&t2_tried);
    ov.set_replay_hold_hook(Some(Box::new(move || {
        in_replay_hook.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        while !t2_tried_hook.load(Ordering::SeqCst) {
            if start.elapsed() > Duration::from_secs(5) {
                return Err(OverlayError::Msg(
                    "replay hook timed out waiting for contender".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // Fail this attempt so the batch is restored while the lock is held.
        Err(OverlayError::Msg("injected replay hold failure".into()))
    })));

    let ov_t2 = Arc::clone(&ov);
    let in_replay_t2 = Arc::clone(&in_replay);
    let t2_tried_t2 = Arc::clone(&t2_tried);
    let lock_was_held_t2 = Arc::clone(&lock_was_held);
    let t2 = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !in_replay_t2.load(Ordering::SeqCst) {
            if start.elapsed() > Duration::from_secs(5) {
                panic!("replay hook did not run");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        match ov_t2.pending_rows.try_lock() {
            Ok(guard) => {
                drop(guard);
                lock_was_held_t2.store(false, Ordering::SeqCst);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                lock_was_held_t2.store(true, Ordering::SeqCst);
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                panic!("pending queue poisoned");
            }
        }
        t2_tried_t2.store(true, Ordering::SeqCst);
        ov_t2.rename("/x", "/y").expect("contending rename");
    });

    ov.mkdir("/trigger", 0o755).expect("trigger replay");
    t2.join().expect("contender");
    assert!(
        lock_was_held.load(Ordering::SeqCst),
        "replay dropped the queue lock before apply/restore"
    );
    assert_eq!(ov.pending_row_count(), 0, "both renames reached sql");
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));
    assert_eq!(deleted_flag(&ov, "/x"), Some(1));
    assert_eq!(deleted_flag(&ov, "/y"), Some(0));
    assert!(ov.lookup("/a", 0).is_none());
    assert!(ov.lookup("/x", 0).is_none());
    assert!(is_overlay_fi(&ov.lookup("/y", 0).expect("y")));
    assert_eq!(fs::read(overlay.join("y")).unwrap(), b"from-a");
}

/// Regression: an unlink tombstone write replays queued rows first (#88).
/// Skipping that replay would leave archive `/a` visible in SQL.
#[test]
fn rename_tx_pending_unlink_replays_before_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base =
        Arc::new(MemBase::with(&[("/a", b"from-a"), ("/z", b"zzz")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.rename("/a", "/b").expect("queued");
    assert_eq!(ov.pending_row_count(), 1);
    assert_eq!(deleted_flag(&ov, "/a"), None);
    ov.set_rename_tx_failures(0);
    ov.unlink("/z").expect("unlink replays, then tombstones z");
    assert_eq!(ov.pending_row_count(), 0, "unlink drained the queue");
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));
    assert_eq!(deleted_flag(&ov, "/b"), Some(0));
    assert_eq!(deleted_flag(&ov, "/z"), Some(1));
    assert!(ov.lookup("/a", 0).is_none());
    assert!(ov.lookup("/z", 0).is_none());
    assert!(is_overlay_fi(&ov.lookup("/b", 0).expect("b")));
    assert_eq!(fs::read(overlay.join("b")).unwrap(), b"from-a");
}

/// Regression: when replay fails, unlink queues behind the rename instead
/// of tombstoning `/x` in SQL. A later `a`→`x` replay would otherwise
/// mark `/x` present and the unlinked name would come back (#88).
#[test]
fn rename_tx_pending_unlink_queues_behind_failed_replay() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base =
        Arc::new(MemBase::with(&[("/a", b"from-a"), ("/x", b"orig-x")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap();
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS) * 2);
    ov.rename("/a", "/x").expect("queued");
    ov.unlink("/x").expect("unlink returns success");
    assert_eq!(ov.pending_row_count(), 2, "unlink appended");
    assert_eq!(
        deleted_flag(&ov, "/x"),
        None,
        "unlink must not write the tombstone ahead of a->x"
    );
    assert!(ov.lookup("/x", 0).is_none(), "memory already hides x");
    ov.set_rename_tx_failures(0);
    drop(ov);
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert_eq!(ov.pending_row_count(), 0);
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));
    assert_eq!(deleted_flag(&ov, "/x"), Some(1));
    assert!(ov.lookup("/a", 0).is_none());
    assert!(ov.lookup("/x", 0).is_none());
}

/// Regression: a failed replay puts the batch back. The next present-mark
/// stays behind those rows, and a later successful replay still tombstones
/// `/a` (#88).
///
/// The fault is raised inside `apply_pending_ops_sql` after the first
/// statement. The transaction rolls back, and
/// `try_replay_pending_once_with` restores the batch on that error.
/// Removing that restore drops `a`→`b` and this test's pending count is
/// no longer 2.
#[test]
fn rename_tx_failed_replay_keeps_rows() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/a", b"from-a")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.rename("/a", "/b").expect("queued");
    assert_eq!(ov.pending_row_count(), 1);
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.mkdir("/c", 0o755)
        .expect("present queues behind the failed replay");
    assert_eq!(
        ov.pending_row_count(),
        2,
        "failed replay must keep a->b and queue present /c"
    );
    assert_eq!(deleted_flag(&ov, "/a"), None, "a->b still unsaved");
    assert_eq!(deleted_flag(&ov, "/c"), None, "present /c still unsaved");
    ov.set_rename_tx_failures(0);
    ov.mkdir("/d", 0o755)
        .expect("later present replays the queue");
    assert_eq!(ov.pending_row_count(), 0);
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));
    assert_eq!(deleted_flag(&ov, "/b"), Some(0));
    assert_eq!(deleted_flag(&ov, "/c"), Some(0));
    assert_eq!(deleted_flag(&ov, "/d"), Some(0));
    assert!(ov.lookup("/a", 0).is_none());
}

/// Regression: restoring a failed batch keeps those rows ahead of anything
/// already queued. Appending them would apply `x`→`y` before `a`→`x` and
/// resurrect `/x` (#88).
#[test]
fn restore_pending_front_keeps_older_rows_ahead() {
    let older = vec![PendingFilesOp::Rename {
        from: "/a".to_string(),
        to: "/x".to_string(),
        mode: ratarmount_core::S_IFREG | 0o644,
        hides_from: true,
        reset_to_xattrs: false,
        xattrs: BTreeMap::new(),
    }];
    let newer = PendingFilesOp::Rename {
        from: "/x".to_string(),
        to: "/y".to_string(),
        mode: ratarmount_core::S_IFREG | 0o644,
        hides_from: true,
        reset_to_xattrs: false,
        xattrs: BTreeMap::new(),
    };
    let mut queued = vec![newer.clone()];
    restore_pending_front(&mut queued, older.clone());
    assert_eq!(
        queued.first().map(|op| op.to_string()),
        Some(older[0].to_string())
    );
    assert_eq!(queued, vec![older[0].clone(), newer]);

    let mut empty = Vec::new();
    restore_pending_front(&mut empty, older.clone());
    assert_eq!(empty, older);
}

/// Regression: on-exit `commit_atomic` is the plan-builder call site that
/// does not refuse on its own. The plan must still refuse, name `/a` and
/// `/x`, and warn that an offline `--commit-overlay` would publish them
/// (#88). `commit_live` refuses before `plan_for_commit`, so it does not
/// cover deleting the check inside the plan builder.
#[test]
fn rename_tx_pending_on_exit_names_reappear_paths() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let tar = make_tiny_tar(dir.path(), &[("a", b"from-a"), ("x", b"orig-x")]);
    let overlay = dir.path().join("ov");
    let ov = overlay_with_base(open_uncompressed_tar_base(&tar, true), &overlay);
    // a->x direct attempts, x->y replay, and commit_atomic's replay.
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS) * 3);
    ov.rename("/a", "/x").expect("a->x queued");
    ov.rename("/x", "/y").expect("x->y queued");
    assert_eq!(ov.pending_row_count(), 2);
    assert_eq!(deleted_flag(&ov, "/x"), None);
    let err = ov
        .commit_atomic(&tar)
        .expect_err("on-exit commit must refuse while rows are queued");
    let msg = err.to_string();
    assert!(
        msg.contains("refusing to commit")
            && msg.contains("reappear")
            && msg.contains("/a")
            && msg.contains("/x")
            && msg.contains("offline --commit-overlay"),
        "{msg}"
    );
    assert_eq!(ov.pending_row_count(), 2, "refusal must keep the queue");
    let archive = open_uncompressed_tar_base(&tar, true);
    assert!(
        archive.lookup("/a", 0).is_some(),
        "refused commit must leave /a in the archive"
    );
    assert!(
        archive.lookup("/x", 0).is_some(),
        "refused commit must leave /x in the archive"
    );
    assert!(
        archive.lookup("/y", 0).is_none(),
        "refused commit must not publish /y"
    );
}

struct DropCaptureLog;

static DROP_CAPTURED_LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

impl log::Log for DropCaptureLog {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Error
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Ok(mut lines) = DROP_CAPTURED_LOGS.lock() {
            lines.push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

fn install_drop_capture_log() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        log::set_logger(&DropCaptureLog).expect("install overlay drop log capture");
        log::set_max_level(log::LevelFilter::Error);
    });
}

/// Regression: drop replays once more, then logs the archive paths that
/// will reappear and warns that an offline `--commit-overlay` publishes
/// them (#88).
#[test]
fn rename_tx_pending_drop_logs_reappear_paths() {
    install_drop_capture_log();
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base =
        Arc::new(MemBase::with(&[("/a", b"from-a"), ("/x", b"orig-x")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    // Direct attempts plus Drop's three replay attempts.
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS) * 2);
    ov.rename("/a", "/x").expect("queued");
    assert_eq!(ov.pending_row_count(), 1);
    let root = overlay.display().to_string();
    drop(ov);
    let lines = DROP_CAPTURED_LOGS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let hit = lines.iter().any(|line| {
        line.contains(&root)
            && line.contains("/a")
            && line.contains("will reappear")
            && line.contains("offline --commit-overlay")
    });
    assert!(hit, "drop log missing reappear paths for {root}: {lines:?}");
}

fn drop_log_reappear_list(root: &str) -> String {
    let lines = DROP_CAPTURED_LOGS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let line = lines
        .iter()
        .rev()
        .find(|line| line.contains(root) && line.contains("these paths will reappear on remount:"))
        .unwrap_or_else(|| panic!("drop log missing for {root}: {lines:?}"));
    line.split_once("these paths will reappear on remount: ")
        .and_then(|(_, rest)| rest.split_once('.'))
        .map(|(paths, _)| paths.to_string())
        .unwrap_or_else(|| panic!("could not parse drop log: {line}"))
}

/// Regression: a direct writer's retry holds `pending_rows` across the
/// backoff. Thread B (`x`→`y`) runs in that window. If the lock is free,
/// B tombstones `/x` and A's retry then marks `/x` present (#88).
#[test]
fn rename_tx_retry_window_second_thread_cannot_resurrect_x() {
    for trial in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let overlay = dir.path().join("ov");
        let base = Arc::new(MemBase::with(&[("/a", b"from-a"), ("/x", b"orig-x")]))
            as Arc<dyn MountSource>;
        let ov = Arc::new(WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap());
        let entered = Arc::new(AtomicBool::new(false));
        let sampled = Arc::new(AtomicBool::new(false));
        let lock_was_held = Arc::new(AtomicBool::new(false));
        ov.set_rename_before_tx_hook(Some(Box::new(|| {
            Err(OverlayError::Msg(
                "injected first attempt, before the retry wait".into(),
            ))
        })));
        let entered_hook = Arc::clone(&entered);
        let sampled_hook = Arc::clone(&sampled);
        ov.set_direct_retry_wait_hook(Some(Box::new(move || {
            entered_hook.store(true, Ordering::SeqCst);
            let start = Instant::now();
            while !sampled_hook.load(Ordering::SeqCst) {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "trial {trial}: contender did not sample the retry window"
                );
                std::thread::yield_now();
            }
        })));
        let ov_b = Arc::clone(&ov);
        let entered_b = Arc::clone(&entered);
        let sampled_b = Arc::clone(&sampled);
        let lock_b = Arc::clone(&lock_was_held);
        let contender = std::thread::spawn(move || {
            let start = Instant::now();
            while !entered_b.load(Ordering::SeqCst) {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "trial {trial}: retry window did not open"
                );
                std::thread::yield_now();
            }
            match ov_b.pending_rows.try_lock() {
                Ok(guard) => {
                    drop(guard);
                    lock_b.store(false, Ordering::SeqCst);
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    lock_b.store(true, Ordering::SeqCst);
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    panic!("trial {trial}: pending queue poisoned");
                }
            }
            sampled_b.store(true, Ordering::SeqCst);
            ov_b.rename("/x", "/y").expect("x->y");
        });
        ov.rename("/a", "/x").expect("a->x");
        contender.join().expect("contender");
        assert!(
            lock_was_held.load(Ordering::SeqCst),
            "trial {trial}: queue lock was free during the retry wait"
        );
        assert_eq!(
            ov.pending_row_count(),
            0,
            "trial {trial}: both renames committed"
        );
        assert_eq!(deleted_flag(&ov, "/a"), Some(1), "trial {trial}");
        assert_eq!(
            deleted_flag(&ov, "/x"),
            Some(1),
            "trial {trial}: /x resurrected before reopen"
        );
        assert_eq!(deleted_flag(&ov, "/y"), Some(0), "trial {trial}");
        drop(ov);
        let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        assert_eq!(deleted_flag(&ov, "/a"), Some(1), "trial {trial}");
        assert_eq!(
            deleted_flag(&ov, "/x"),
            Some(1),
            "trial {trial}: /x resurrected on reopen"
        );
        assert_eq!(deleted_flag(&ov, "/y"), Some(0), "trial {trial}");
        assert!(
            ov.lookup("/x", 0).is_none(),
            "trial {trial}: remount shows /x"
        );
        let y = ov.lookup("/y", 0).expect("trial {trial}: /y");
        assert!(is_overlay_fi(&y), "trial {trial}");
        assert_eq!(fs::read(overlay.join("y")).unwrap(), b"from-a");
    }
}

/// Regression: `Drop` recovers a poisoned `pending_rows` or `db` lock and
/// still replays. `expect` on those locks aborts the process (#88).
#[test]
fn drop_recovers_poisoned_pending_and_db_locks() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/a", b"from-a")])) as Arc<dyn MountSource>;
    let ov = Arc::new(WriteOverlay::new_for_tests(Arc::clone(&base), &overlay).unwrap());
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.rename("/a", "/b").expect("queued");
    assert_eq!(ov.pending_row_count(), 1);
    ov.set_rename_tx_failures(0);
    {
        let ov_poison = Arc::clone(&ov);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ov_poison.pending_rows.lock().expect("pending");
            panic!("poison pending rows");
        }));
        assert!(poisoned.is_err(), "pending poison panic was swallowed");
    }
    {
        let ov_poison = Arc::clone(&ov);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ov_poison.db.lock().expect("db");
            panic!("poison db");
        }));
        assert!(poisoned.is_err(), "db poison panic was swallowed");
    }
    assert!(
        ov.pending_rows.lock().is_err(),
        "pending lock must stay poisoned"
    );
    assert!(ov.db.lock().is_err(), "db lock must stay poisoned");
    let ov = Arc::try_unwrap(ov).unwrap_or_else(|_| panic!("only the test holds the overlay"));
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(ov)));
    assert!(dropped.is_ok(), "drop panicked on a poisoned overlay lock");
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    assert_eq!(deleted_flag(&ov, "/a"), Some(1), "drop replay must land");
    assert_eq!(deleted_flag(&ov, "/b"), Some(0));
    assert!(ov.lookup("/a", 0).is_none());
}

/// Regression: resetting the overlay clears `pending_rows`. A later `files`
/// write must not replay rows the reset just wiped (#88).
#[test]
fn reset_overlay_contents_clears_pending_rows() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/a", b"archive-a")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.set_rename_tx_failures(u64::from(RENAME_TX_ATTEMPTS));
    ov.rename("/a", "/b").expect("queued");
    assert_eq!(ov.pending_row_count(), 1);
    // Clear the fault first. A leftover queue whose replay still fails
    // would leave `/a` without a SQL tombstone, and the lookup below would
    // pass even if the queue survived the reset.
    ov.set_rename_tx_failures(0);
    ov.reset_overlay_contents().expect("reset");
    assert_eq!(
        ov.pending_row_count(),
        0,
        "reset must drop queued files updates"
    );
    ov.mkdir("/c", 0o755).expect("later write");
    assert_eq!(
        ov.pending_row_count(),
        0,
        "later write must not replay wiped rows"
    );
    assert_eq!(
        deleted_flag(&ov, "/a"),
        None,
        "queued a->b must not be rewritten after reset"
    );
    assert!(ov.lookup("/a", 0).is_some(), "archive /a stays visible");
}

/// Regression: the drop log lists only names that are still hidden. A later
/// rename that re-exposes an earlier hidden name must not be listed (#88).
/// Keeping `hide.remove(to)` out of the fold lists `/reexposed` as well.
#[test]
fn rename_tx_pending_drop_log_omits_reexposed_name() {
    install_drop_capture_log();
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[
        ("/still-hidden", b"stay"),
        ("/reexposed", b"old"),
    ])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    put_overlay_bytes(&ov, "/fresh", b"new-bytes");
    ov.set_rename_tx_failures(20);
    ov.unlink("/still-hidden").expect("queue still-hidden");
    ov.unlink("/reexposed").expect("queue reexposed behind it");
    ov.rename("/fresh", "/reexposed")
        .expect("re-expose /reexposed");
    assert_eq!(
        ov.pending_reappear_paths(),
        vec!["/still-hidden".to_string()],
        "fold must drop the re-exposed name"
    );
    let root = overlay.display().to_string();
    drop(ov);
    assert_eq!(
        drop_log_reappear_list(&root),
        "/still-hidden",
        "drop log must not list /reexposed"
    );
}

/// Regression: a path SQL already tombstones is not logged as reappearing.
/// Dropping the `deleted = 1` filter lists `/already` (#88).
#[test]
fn rename_tx_pending_drop_log_omits_sql_tombstone() {
    install_drop_capture_log();
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[
        ("/already", b"gone"),
        ("/still-hidden", b"stay"),
    ])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
    ov.unlink("/already").expect("sql tombstone");
    assert_eq!(deleted_flag(&ov, "/already"), Some(1));
    ov.set_rename_tx_failures(20);
    ov.unlink("/still-hidden").expect("queue still-hidden");
    ov.unlink("/already")
        .expect("queue a path sql already hides");
    assert_eq!(
        ov.pending_reappear_paths(),
        vec!["/still-hidden".to_string()],
        "sql tombstone must be filtered out"
    );
    let root = overlay.display().to_string();
    drop(ov);
    assert_eq!(drop_log_reappear_list(&root), "/still-hidden");
}

/// Regression: mode 000 must not block rename or unlink (#88). Linux parks
/// with `O_PATH`; elsewhere a refused open is metadata-only.
#[test]
fn park_mode000_rename_and_unlink() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/dst", b"old-mode");
    fs::set_permissions(overlay.join("dst"), fs::Permissions::from_mode(0o000)).unwrap();
    let old_ino = host_ino(&overlay.join("dst"));
    put_overlay_bytes(&ov, "/src", b"kept");
    let parked = ov
        .rename_parked("/src", "/dst")
        .expect("mode 000 rename")
        .expect("parked");
    match parked.fd() {
        Some(fd) => assert_eq!(fd_ino(fd), old_ino),
        None => assert_eq!(parked.file_info().size, b"old-mode".len() as u64),
    }
    #[cfg(target_os = "linux")]
    assert!(parked.fd().is_some(), "Linux O_PATH parks a mode-000 file");
    drop(parked);
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"kept");
    assert!(ov.lookup("/src", 0).is_none());

    put_overlay_bytes(&ov, "/locked", b"secret");
    fs::set_permissions(overlay.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
    let old_ino = host_ino(&overlay.join("locked"));
    let parked = ov.unlink_parked("/locked").expect("mode 000 unlink");
    let parked = parked.expect("host file was parked");
    match parked.fd() {
        Some(fd) => assert_eq!(fd_ino(fd), old_ino),
        None => assert_eq!(parked.file_info().size, b"secret".len() as u64),
    }
    #[cfg(target_os = "linux")]
    assert!(
        parked.fd().is_some(),
        "Linux O_PATH parks a mode-000 unlink"
    );
    drop(parked);
    assert!(!overlay.join("locked").exists());
    assert!(ov.lookup("/locked", 0).is_none());
}

/// Regression: the parked fd is the pre-rename inode (#88).
#[test]
fn park_fstat_old_inode() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/dst", b"old-inode");
    put_overlay_bytes(&ov, "/src", b"new-inode");
    let old_ino = host_ino(&overlay.join("dst"));
    let src_ino = host_ino(&overlay.join("src"));
    assert_ne!(old_ino, src_ino);
    let parked = ov.rename_parked("/src", "/dst").unwrap().expect("parked");
    let fd = parked.fd().expect("park open");
    assert_eq!(fd_ino(fd), old_ino);
    assert_eq!(host_ino(&overlay.join("dst")), src_ino);
    assert_ne!(host_ino(&overlay.join("dst")), old_ino);
}

/// Regression: a symlink target is snapshotted, not opened (#88).
#[test]
fn park_symlink_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    ov.create_symlink("/link", "old-target").unwrap();
    put_overlay_bytes(&ov, "/src", b"file");
    let parked = ov
        .rename_parked("/src", "/link")
        .unwrap()
        .expect("symlink parked");
    assert!(parked.fd().is_none(), "symlinks are not opened");
    assert_eq!(parked.file_info().linkname, "old-target");
    assert!(ratarmount_core::is_lnk_mode(parked.file_info().mode));
    let now = ov.lookup("/link", 0).unwrap();
    assert!(!ratarmount_core::is_lnk_mode(now.mode));
    assert!(now.linkname.is_empty());
    assert_eq!(fs::read(overlay.join("link")).unwrap(), b"file");
    assert!(ov.lookup("/src", 0).is_none());
}

/// Regression: plain rename and unlink never open the target (#88).
/// An installed EMFILE park hook must not run, and the park-open counter stays 0.
#[test]
fn plain_rename_and_unlink_do_not_park() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/dst", b"old-dst");
    put_overlay_bytes(&ov, "/src", b"new-src");
    let hook_calls = Arc::new(AtomicU64::new(0));
    let hook_calls2 = Arc::clone(&hook_calls);
    ov.set_park_open_hook(Some(Box::new(move || {
        hook_calls2.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::from_raw_os_error(libc::EMFILE))
    })));
    ov.rename("/src", "/dst")
        .expect("plain rename over a target");
    assert_eq!(ov.park_open_count(), 0);
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"new-src");
    assert!(!overlay.join("src").exists());
    assert!(ov.lookup("/src", 0).is_none());

    put_overlay_bytes(&ov, "/gone", b"bye");
    ov.unlink("/gone").expect("plain unlink of a target");
    assert_eq!(ov.park_open_count(), 0);
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert!(!overlay.join("gone").exists());
    assert!(ov.lookup("/gone", 0).is_none());
}

/// Regression: park open EMFILE/ENFILE fails rename with `to` unchanged
/// and fails unlink with nothing removed (#88).
#[test]
fn park_open_emfile_leaves_names_unchanged() {
    for code in [libc::EMFILE, libc::ENFILE] {
        let dir = tempfile::tempdir().unwrap();
        let overlay = dir.path().join("ov");
        // `/victim` is a base name, so its copy-up has a row that a wrongly
        // run delete would turn into a tombstone (#328: overlay-only names
        // have none).
        let base = Arc::new(MemBase::with(&[("/victim", b"archived")])) as Arc<dyn MountSource>;
        let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();
        put_overlay_bytes(&ov, "/dst", b"keep-dst");
        put_overlay_bytes(&ov, "/src", b"keep-src");
        ov.set_park_open_hook(Some(Box::new(move || {
            Err(io::Error::from_raw_os_error(code))
        })));
        let err = ov
            .rename_parked("/src", "/dst")
            .expect_err("park open must fail the rename");
        let OverlayError::Io(err) = err else {
            panic!("expected Io, got {err}");
        };
        assert_eq!(err.raw_os_error(), Some(code), "errno {code}");
        assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"keep-dst");
        assert_eq!(fs::read(overlay.join("src")).unwrap(), b"keep-src");
        assert!(ov.lookup("/dst", 0).is_some());
        assert!(ov.lookup("/src", 0).is_some());
        assert!(!ov.is_deleted("/dst"));
        assert_eq!(ov.park_open_count(), 1, "errno {code}");

        put_overlay_bytes(&ov, "/victim", b"stay");
        let err = ov
            .unlink_parked("/victim")
            .expect_err("park open must fail the unlink");
        let OverlayError::Io(err) = err else {
            panic!("expected Io, got {err}");
        };
        assert_eq!(err.raw_os_error(), Some(code), "errno {code}");
        assert_eq!(fs::read(overlay.join("victim")).unwrap(), b"stay");
        assert!(ov.lookup("/victim", 0).is_some());
        assert!(!ov.is_deleted("/victim"));
        assert_eq!(deleted_flag(&ov, "/victim"), Some(0));
        assert_eq!(ov.park_open_count(), 2, "errno {code}");
    }
}

/// Regression: the before-tx hook fires once and is not restored (#88).
/// A single `Err` fails only that attempt; the retry commits the rename.
#[test]
fn rename_before_tx_hook_is_one_shot() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/dst", b"old");
    put_overlay_bytes(&ov, "/src", b"new");
    let calls = Arc::new(AtomicU64::new(0));
    let calls2 = Arc::clone(&calls);
    ov.set_rename_before_tx_hook(Some(Box::new(move || {
        calls2.fetch_add(1, Ordering::SeqCst);
        Err(OverlayError::Msg("injected rename tx failure".into()))
    })));
    ov.rename("/src", "/dst")
        .expect("tx failure still returns success");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        deleted_flag(&ov, "/src"),
        None,
        "retry committed the overlay-only delete"
    );
    assert_eq!(ov.pending_row_count(), 0, "retry did not queue the rename");

    put_overlay_bytes(&ov, "/src2", b"second");
    put_overlay_bytes(&ov, "/dst2", b"old2");
    ov.rename("/src2", "/dst2").expect("second rename");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "hook was not restored");
    assert_eq!(deleted_flag(&ov, "/src2"), None, "second tx committed");
    assert_eq!(fs::read(overlay.join("dst2")).unwrap(), b"second");
}

/// Regression: non-Linux park opens add O_NONBLOCK so a FIFO cannot block (#88).
///
/// `#[cfg]` rather than `cfg!`: macOS libc has no `O_PATH`, so that name
/// must not be compiled off Linux.
#[cfg(unix)]
#[test]
fn park_open_flags_set_nonblock_off_linux() {
    let flags = park_open_flags();
    assert_ne!(flags & libc::O_NOFOLLOW, 0);
    assert_ne!(flags & libc::O_CLOEXEC, 0);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(flags, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        assert_eq!(flags & libc::O_NONBLOCK, 0);
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(
            flags,
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC
        );
    }
}

/// Regression: park-open EACCES is metadata-only (#88).
/// `rename_parked` and `unlink_parked` still change the names; `fd` is
/// `None` and `last_fi` keeps the pre-change attributes.
#[test]
fn park_open_eacces_is_metadata_only() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/dst", b"old-dst");
    put_overlay_bytes(&ov, "/src", b"new-src");
    let dst_before = ov.lookup("/dst", 0).expect("dst metadata");
    ov.set_park_open_hook(Some(Box::new(|| {
        Err(io::Error::from_raw_os_error(libc::EACCES))
    })));
    let parked = ov
        .rename_parked("/src", "/dst")
        .expect("EACCES park open still renames")
        .expect("destination parked");
    assert!(parked.fd().is_none(), "metadata-only park");
    assert_eq!(parked.file_info().size, dst_before.size);
    assert_eq!(parked.file_info().mode, dst_before.mode);
    assert_eq!(parked.file_info().linkname, dst_before.linkname);
    assert_eq!(parked.file_info().size, b"old-dst".len() as u64);
    drop(parked);
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"new-src");
    assert!(!overlay.join("src").exists());
    assert!(ov.lookup("/src", 0).is_none());
    assert!(ov.lookup("/dst", 0).is_some());
    assert_eq!(ov.park_open_count(), 1);

    put_overlay_bytes(&ov, "/victim", b"stay-bytes");
    let victim_before = ov.lookup("/victim", 0).expect("victim metadata");
    let parked = ov
        .unlink_parked("/victim")
        .expect("EACCES park open still unlinks")
        .expect("victim parked");
    assert!(parked.fd().is_none(), "metadata-only park");
    assert_eq!(parked.file_info().size, victim_before.size);
    assert_eq!(parked.file_info().mode, victim_before.mode);
    assert_eq!(parked.file_info().linkname, victim_before.linkname);
    assert_eq!(parked.file_info().size, b"stay-bytes".len() as u64);
    drop(parked);
    assert!(!overlay.join("victim").exists());
    assert!(ov.lookup("/victim", 0).is_none());
    assert_eq!(ov.park_open_count(), 2);
}

/// Regression: the before-tx hook runs after its mutex guard is dropped (#88).
#[test]
fn rename_before_tx_hook_runs_after_mutex_drop() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov = Arc::new(
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap(),
    );
    put_overlay_bytes(&ov, "/dst", b"old");
    put_overlay_bytes(&ov, "/src", b"new");
    let probe = Arc::downgrade(&ov);
    ov.set_rename_before_tx_hook(Some(Box::new(move || {
        let probe = probe.upgrade().expect("overlay");
        assert!(
            probe.rename_before_tx_hook.try_lock().is_ok(),
            "hook ran while its mutex was still held"
        );
        Ok(())
    })));
    ov.rename("/src", "/dst").expect("rename");
    assert_eq!(fs::read(overlay.join("dst")).unwrap(), b"new");
    assert!(!overlay.join("src").exists());
}

fn overlay_entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}
#[test]
fn regression_oplog_meta_value_reads_the_exclusively_held_connection() {
    let dir = tempfile::tempdir().unwrap();
    let overlay =
        WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[("/base", b"data")])), dir.path())
            .unwrap();
    assert!(overlay.meta_value("journal_path").unwrap().is_none());
    overlay.set_meta("journal_path", "/trace.jsonl").unwrap();
    assert_eq!(
        overlay.meta_value("journal_path").unwrap().as_deref(),
        Some("/trace.jsonl")
    );
    assert_eq!(
        overlay.base_serving_layer("/base"),
        Some(crate::LayerIndex::Base)
    );
    assert_eq!(overlay.base_serving_layer("/missing"), None);
}

/// Regression (Ilya #2): writes under the virtual `/.ratarmount-control`
/// folder landed in the overlay. Reserved only while the control folder is
/// served; every entry point refuses with `PermissionDenied`.
#[cfg(unix)]
#[test]
fn regression_control_name_reserved_at_every_entry_point() {
    type Op = fn(&WriteOverlay, &str) -> io::Result<()>;
    let ops: Vec<(&str, Op)> = vec![
        ("create_file", |o, p| {
            o.create_file(p, 0o644).map(close_fd).map_err(into_io)
        }),
        ("open O_CREAT", |o, p| {
            o.open_overlay_fd_with_mode(p, libc::O_CREAT | libc::O_WRONLY, 0o644)
                .map(close_fd)
                .map_err(into_io)
        }),
        ("open O_TRUNC", |o, p| {
            o.open_overlay_fd_with_mode(p, libc::O_TRUNC | libc::O_WRONLY, 0o644)
                .map(close_fd)
                .map_err(into_io)
        }),
        ("mkdir", |o, p| o.mkdir(p, 0o755).map_err(into_io)),
        ("symlink", |o, p| o.create_symlink(p, "t").map_err(into_io)),
        ("unlink", |o, p| o.unlink(p).map_err(into_io)),
        ("rmdir", |o, p| o.rmdir(p).map_err(into_io)),
        ("truncate", |o, p| o.truncate(p, 0).map_err(into_io)),
        ("rename source", |o, p| {
            o.rename(p, "/dest").map_err(into_io)
        }),
        ("rename dest", |o, p| o.rename("/a", p).map_err(into_io)),
        ("set_xattr", |o, p| {
            o.set_xattr(p, "user.k", b"v", 0).map_err(into_io)
        }),
        ("remove_xattr", |o, p| {
            o.remove_xattr(p, "user.k").map_err(into_io)
        }),
        ("chmod", |o, p| {
            let m = OverlayMetadata {
                mode: Some(0o600),
                ..Default::default()
            };
            o.set_attributes(p, None, &m).map_err(into_io)
        }),
        ("utimens", |o, p| {
            let m = OverlayMetadata {
                mtime: Some(5.0),
                ..Default::default()
            };
            o.set_attributes(p, None, &m).map_err(into_io)
        }),
        ("set_metadata", |o, p| {
            let m = OverlayMetadata {
                mode: Some(0o600),
                ..Default::default()
            };
            o.set_metadata(p, &m).map_err(into_io)
        }),
        ("set_attributes size", |o, p| {
            o.set_attributes(p, Some(0), &OverlayMetadata::default())
                .map_err(into_io)
        }),
    ];
    fn close_fd(fd: i32) {
        unsafe { libc::close(fd) };
    }
    fn into_io(e: OverlayError) -> io::Error {
        match e {
            OverlayError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
    let spellings = [
        "/.ratarmount-control/x",
        "./.ratarmount-control/x",
        "//.ratarmount-control/x",
        "/a/../.ratarmount-control/x",
        "/.ratarmount-control",
    ];
    // The base already holds the reserved name, for unlink/xattr/chmod/rename-from.
    let base = || {
        Arc::new(MemBase::with(&[
            ("/a", b"a"),
            ("/.ratarmount-control/x", b"x"),
            ("/sub/.ratarmount-control/x", b"x"),
        ])) as Arc<dyn MountSource>
    };
    let td = tempfile::tempdir().unwrap();
    let mut on = WriteOverlay::new_for_tests(base(), td.path()).unwrap();
    on.set_control_reserved(true);
    for (name, op) in &ops {
        for path in spellings {
            let err = op(&on, path).expect_err(&format!("{name} {path}"));
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "{name} {path}: {err}"
            );
        }
        // Names that only look similar stay ordinary (the error, if any, is not the refusal).
        for path in ["/sub/.ratarmount-control/x", "/.ratarmount-controlx"] {
            if let Err(e) = op(&on, path) {
                assert!(
                    !e.to_string().contains("reserved control folder"),
                    "{name} {path}: {e}"
                );
            }
        }
    }
    assert!(!td.path().join(".ratarmount-control").exists());
    // Off (no --control-interface, or --control-socket-only): ordinary names.
    let td = tempfile::tempdir().unwrap();
    let off = WriteOverlay::new_for_tests(base(), td.path()).unwrap();
    off.create_file("/.ratarmount-control/new", 0o644)
        .map(close_fd)
        .unwrap();
    off.mkdir("/.ratarmount-control/d", 0o755).unwrap();
    off.set_xattr("/.ratarmount-control/x", "user.k", b"v", 0)
        .unwrap();
    for path in spellings {
        assert!(is_control_reserved_path(path), "{path}");
    }
    assert!(!is_control_reserved_path("/sub/.ratarmount-control/x"));
    assert!(!is_control_reserved_path("/.ratarmount-controlx"));
}

/// Regression: (R11-S7, #151): the remote spool fingerprint and comparison
/// (`file_sha256`, `presplice_fingerprint`, both operands of
/// `files_same_len_and_hash`) hashed with raw `File`s; a spool that is
/// another name of a database open in this process lost its lock.
#[cfg(unix)]
#[test]
fn regression_remote_spool_hash_keeps_aliased_database_lock() {
    use ratarmount_index::managed_read::lock_probe::other_process_sees_lock;
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path().canonicalize().unwrap();
    let db = dir.join("spool.sqlite");
    let c = Connection::open(&db).unwrap();
    c.execute_batch("CREATE TABLE t(x BLOB); INSERT INTO t VALUES (randomblob(100000));")
        .unwrap();
    drop(c);
    let alias = dir.join("alias");
    fs::hard_link(&db, &alias).unwrap();
    let h = Connection::open(&db).unwrap();
    h.execute_batch("BEGIN").unwrap();
    let _: i64 = h
        .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert!(other_process_sees_lock(&db));
    let fp = presplice_fingerprint(&alias).unwrap();
    assert_eq!(fp.sha256, file_sha256(&db).unwrap());
    assert!(files_same_len_and_hash(&db, &alias).unwrap());
    assert!(other_process_sees_lock(&db), "lock kept");
    drop(fs::File::open(&alias).unwrap());
    assert!(!other_process_sees_lock(&db), "oracle check");
    drop(h);
}

/// Regression #254: an implied parent directory (no TAR member; the index
/// row is `isgenerated` with offsetheader 0) must not count as an archive
/// member. Metadata changes on it must commit as a pure append, and
/// removing it must classify as overlay-only, for live and offline commits.
#[test]
fn regression_254_implied_parent_dir_commit() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for compressed in [true, false] {
        for (offline, idle, remove) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (false, false, true),
            (true, false, true),
        ] {
            let cell =
                format!("compressed={compressed}, offline={offline}, idle={idle}, remove={remove}");
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join(if compressed {
                "base.tar.zst"
            } else {
                "base.tar"
            });
            let members = [ustar_file("a/b/f", b"payload")];
            if compressed {
                write_single_frame_tar_zst(&archive, &members);
            } else {
                fs::write(&archive, pack_tar(&members)).unwrap();
            }
            let root = dir.path().join("ov");
            let ov = WriteOverlay::new_for_tests(
                Arc::new(provenance_base(&archive, "utf-8").unwrap()),
                &root,
            )
            .unwrap();
            if remove {
                ov.unlink("/a/b/f").unwrap();
                ov.rmdir("/a/b").unwrap();
            } else {
                ov.set_metadata(
                    "/a/b",
                    &OverlayMetadata {
                        mode: Some(0o700),
                        ..Default::default()
                    },
                )
                .unwrap();
                assert!(ov.metadata_for_path("/a/b").is_some(), "{cell}");
            }
            let result = if offline {
                drop(ov);
                commit_overlay(
                    &root,
                    &archive,
                    &CommitOverlayOptions {
                        yes: true,
                        ..Default::default()
                    },
                )
            } else {
                let reopen =
                    |p: &Path| Ok(Arc::new(provenance_base(p, "utf-8")?) as Arc<dyn MountSource>);
                let result = if idle {
                    ov.commit_live_idle(&archive, Duration::ZERO, reopen)
                } else {
                    ov.commit_live(&archive, reopen)
                };
                if result.as_ref().is_ok_and(|committed| *committed) && !remove {
                    assert!(ov.metadata_for_path("/a/b").is_none(), "{cell}");
                    if idle {
                        let before = fs::read(&archive).unwrap();
                        assert!(
                            !ov.commit_live_idle(&archive, Duration::ZERO, |_| {
                                panic!("empty second idle tick must not reopen the base")
                            })
                            .unwrap(),
                            "{cell}"
                        );
                        assert_eq!(fs::read(&archive).unwrap(), before, "{cell}");
                    }
                }
                result
            };
            let ok = match result {
                Err(error)
                    if !compressed && (!offline || remove) && soft_skip_gnu_tar_commit(&error) =>
                {
                    eprintln!("skip: {cell} needs working GNU tar: {error}");
                    continue;
                }
                result => result.unwrap_or_else(|error| panic!("{cell}: {error}")),
            };
            assert!(ok, "commit ({cell})");
            let committed = provenance_base(&archive, "utf-8").unwrap();
            if remove {
                assert!(committed.lookup("/a/b/f", 0).is_none(), "{cell}");
                assert!(committed.lookup("/a/b", 0).is_none(), "{cell}");
            } else {
                let fi = committed.lookup("/a/b", 0).unwrap();
                assert!(ratarmount_core::is_dir_mode(fi.mode), "{cell}");
                assert_eq!(fi.mode & 0o7777, 0o700, "{cell}");
                assert_eq!(read_member(&committed, "/a/b/f"), b"payload", "{cell}");
            }
        }
    }
}

/// Regression: generated offsets are not TAR member offsets; real offset zero,
/// sparse members and recursion depth must still participate in classification.
#[test]
fn regression_254_tar_offsetheaders_in_ignores_generated_entries() {
    let mut fi = tar_fi_at(0);
    if let UserData::Tar(t) = &mut fi.userdata[0] {
        t.isgenerated = true;
    }
    fi.userdata.push(UserData::Other("wrapper".into()));
    fi.userdata.extend(tar_fi_at(0).userdata);
    let mut sparse = tar_fi_at(1024);
    if let UserData::Tar(t) = &mut sparse.userdata[0] {
        t.issparse = true;
        t.recursiondepth = 1;
    }
    fi.userdata.extend(sparse.userdata);
    assert_eq!(tar_offsetheaders_in(&fi).collect::<Vec<_>>(), [0, 1024]);
}

/// Regression: implied-only histories have no rewrite members, but missing
/// provenance in any visited version must still fail both empty-offset checks.
#[test]
fn regression_254_all_tar_offsetheaders_implied_versions() {
    struct Versions {
        nver: u32,
        version_paths: bool,
        history: Vec<FileInfo>,
        current: FileInfo,
    }
    impl MountSource for Versions {
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn lookup(&self, path: &str, version: i32) -> Option<FileInfo> {
            if self.version_paths {
                if let Some(version) = path.strip_prefix("/entry.versions/") {
                    let index = version.parse::<usize>().ok()?.checked_sub(1)?;
                    return self.history.get(index).cloned();
                }
            }
            if path != "/entry" {
                return None;
            }
            if version == 0 {
                Some(self.current.clone())
            } else {
                self.history.get((version - 1) as usize).cloned()
            }
        }
        fn versions(&self, _: &str) -> u32 {
            self.nver
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            panic!("offset classification must not open members")
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }

    let mut implied = tar_fi_at(0);
    if let UserData::Tar(t) = &mut implied.userdata[0] {
        t.isgenerated = true;
    }
    implied.userdata.extend(implied.userdata.clone());
    implied.userdata.push(UserData::Other("wrapper".into()));
    let mut no_offset = tar_fi_at(0);
    if let UserData::Tar(t) = &mut no_offset.userdata[0] {
        t.offsetheader = None;
    }
    let mut no_tar = implied.clone();
    no_tar.userdata = vec![UserData::Other("no TAR provenance".into())];
    let mut mixed = implied.clone();
    mixed.userdata.extend(no_offset.userdata.clone());

    assert!(all_tar_offsetheaders(&NullBase, "/absent")
        .unwrap()
        .is_empty());
    for (nver, version_paths) in [(0, true), (1, true), (2, false)] {
        let mut base = Versions {
            nver,
            version_paths,
            history: Vec::new(),
            current: implied.clone(),
        };
        assert!(all_tar_offsetheaders(&base, "entry").unwrap().is_empty());
        base.history = vec![implied.clone(), implied.clone()];
        assert!(all_tar_offsetheaders(&base, "/entry").unwrap().is_empty());
        for bad in [&no_offset, &no_tar, &mixed] {
            base.current = bad.clone();
            base.history = vec![implied.clone(), implied.clone()];
            let err = all_tar_offsetheaders(&base, "/entry").unwrap_err();
            assert!(err.to_string().contains("cannot classify"), "{err}");
            base.current = implied.clone();
            base.history = vec![bad.clone(), implied.clone()];
            let err = all_tar_offsetheaders(&base, "/entry").unwrap_err();
            assert!(err.to_string().contains("cannot classify"), "{err}");
        }
        base.history = vec![tar_fi_at(1024), tar_fi_at(0)];
        assert_eq!(all_tar_offsetheaders(&base, "/entry").unwrap(), [0, 1024]);
    }
}

/// `(files, overlay_metadata, xattrs)` row counts for `path` (#328).
fn regression_328_rows(ov: &WriteOverlay, path: &str) -> (i64, i64, i64) {
    let (folder, name) = WriteOverlay::split(path);
    let path = normpath(path);
    let db = ov.db.lock().unwrap();
    let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> i64 {
        db.query_row(sql, p, |r| r.get(0)).unwrap()
    };
    (
        count(
            r#"SELECT count(*) FROM "files" WHERE path=?1 AND name=?2"#,
            &[&folder, &name],
        ),
        count(
            "SELECT count(*) FROM overlay_metadata WHERE path=?1",
            &[&path],
        ),
        count("SELECT count(*) FROM xattrs WHERE path=?1", &[&path]),
    )
}

/// Regression (#328): create and unlink of a regular file the lower view
/// lacks cost one durable SQLite transaction each. They now write no rows:
/// the file is still listed, read and served with the mode it was created
/// with; unlink, unlink-then-recreate and rename behave as before; a rename
/// (and later unlink of the destination) still writes its rows, and mkdir
/// and symlinks keep theirs.
#[test]
fn regression_328_overlay_only_create_unlink_write_no_rows() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/base", b"archived")])) as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();

    let fd = ov.create_file("/new", 0o751).unwrap();
    assert_eq!(unsafe { libc::write(fd, b"hello".as_ptr().cast(), 5) }, 5);
    ov.close_overlay_fd(fd);
    assert_eq!(regression_328_rows(&ov, "/new"), (0, 0, 0));
    let fi = ov.lookup("/new", 0).expect("listed without a row");
    assert_eq!(fi.mode & ratarmount_core::S_IFMT, ratarmount_core::S_IFREG);
    assert_eq!(fi.mode & 0o7777, 0o751);
    assert_eq!(fi.size, 5);
    let names = match ov.list("/").unwrap() {
        ListResult::Infos(m) => m.into_keys().collect::<Vec<_>>(),
        ListResult::Names(n) => n,
    };
    assert!(names.iter().any(|n| n == "new"), "{names:?}");
    let mut body = Vec::new();
    ov.open(&fi, 0).unwrap().read_to_end(&mut body).unwrap();
    assert_eq!(body, b"hello");

    // Unlink: no tombstone and no `xattrs` reset row for a name the base lacks.
    ov.unlink("/new").unwrap();
    assert_eq!(regression_328_rows(&ov, "/new"), (0, 0, 0));
    assert!(ov.lookup("/new", 0).is_none());
    assert!(!ov.is_deleted("/new"));
    // Unlink then recreate.
    put_overlay_bytes(&ov, "/new", b"again");
    assert_eq!(regression_328_rows(&ov, "/new"), (0, 0, 0));
    assert_eq!(fs::read(overlay.join("new")).unwrap(), b"again");

    // A rename of a row-less file still records the destination.
    ov.rename("/new", "/moved").unwrap();
    assert_eq!(deleted_flag(&ov, "/moved"), Some(0));
    assert_eq!(deleted_flag(&ov, "/new"), None);
    assert!(ov.lookup("/new", 0).is_none());
    assert_eq!(ov.lookup("/moved", 0).unwrap().mode & 0o7777, 0o644);
    // ... and its unlink removes that row.
    ov.unlink("/moved").unwrap();
    assert_eq!(deleted_flag(&ov, "/moved"), None);
    assert!(ov.lookup("/moved", 0).is_none());

    // mkdir, files under it, rmdir of the emptied directory.
    ov.mkdir("/d", 0o750).unwrap();
    assert_eq!(deleted_flag(&ov, "/d"), Some(0), "mkdir keeps its row");
    put_overlay_bytes(&ov, "/d/inner", b"x");
    assert_eq!(regression_328_rows(&ov, "/d/inner"), (0, 0, 0));
    ov.unlink("/d/inner").unwrap();
    ov.rmdir("/d").unwrap();
    assert_eq!(
        regression_328_rows(&ov, "/d"),
        (0, 0, 0),
        "rmdir leaves no orphan xattrs reset row"
    );
    assert!(ov.lookup("/d", 0).is_none());
    // Symlinks keep their row.
    ov.create_symlink("/link", "target").unwrap();
    assert_eq!(deleted_flag(&ov, "/link"), Some(0));
    assert_eq!(ov.pending_row_count(), 0);
}

/// Regression (#328): the elision never applies to a name the lower view
/// has, nor to a name with rows of its own. A base delete still tombstones,
/// a create over the tombstone still clears it, an O_TRUNC re-create after a
/// chmod still drops the metadata row, and an unlink of a file with user
/// xattrs still clears them (a re-create sees none).
#[test]
fn regression_328_base_names_and_existing_rows_still_write() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/a", b"archived"), ("/b", b"archived")]))
        as Arc<dyn MountSource>;
    let ov = WriteOverlay::new_for_tests(base, &overlay).unwrap();

    ov.unlink("/a").unwrap();
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));
    assert!(ov.is_deleted("/a"));
    put_overlay_bytes(&ov, "/a", b"replacement");
    assert_eq!(deleted_flag(&ov, "/a"), Some(0), "create over a tombstone");
    assert!(!ov.is_deleted("/a"));
    assert_eq!(fs::read(overlay.join("a")).unwrap(), b"replacement");
    // A copy-up of a base name is not touched either: unlink tombstones again.
    ov.unlink("/a").unwrap();
    assert_eq!(deleted_flag(&ov, "/a"), Some(1));

    // A base name without a tombstone: the create is still recorded.
    put_overlay_bytes(&ov, "/b", b"over the base");
    assert_eq!(deleted_flag(&ov, "/b"), Some(0), "create over a base name");

    put_overlay_bytes(&ov, "/c", b"c");
    ov.set_metadata(
        "/c",
        &OverlayMetadata {
            mode: Some(0o600),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(regression_328_rows(&ov, "/c"), (1, 1, 0));
    let fd = ov.create_file("/c", 0o640).unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(
        regression_328_rows(&ov, "/c"),
        (1, 0, 0),
        "Present still drops the metadata row"
    );
    assert_eq!(ov.lookup("/c", 0).unwrap().mode & 0o7777, 0o640);

    // A metadata row without a `files` row: `overlay unseal` leaves the
    // modes seal pinned. The re-create must still drop it.
    put_overlay_bytes(&ov, "/p", b"p");
    ov.db
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO overlay_metadata(path,mode) VALUES ('/p',420)",
            [],
        )
        .unwrap();
    assert_eq!(regression_328_rows(&ov, "/p"), (0, 1, 0));
    let fd = ov.create_file("/p", 0o600).unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(regression_328_rows(&ov, "/p"), (1, 0, 0));
    assert_eq!(ov.lookup("/p", 0).unwrap().mode & 0o7777, 0o600);

    put_overlay_bytes(&ov, "/x", b"x");
    ov.set_xattr("/x", "user.k", b"v", 0).unwrap();
    ov.unlink("/x").unwrap();
    let (files, metadata, _) = regression_328_rows(&ov, "/x");
    assert_eq!((files, metadata), (0, 0));
    let named: i64 = ov
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM xattrs WHERE path='/x' AND name<>''",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(named, 0, "unlink cleared the user xattr");
    put_overlay_bytes(&ov, "/x", b"x2");
    assert!(ov.xattrs_for_path("/x").unwrap().is_empty());
}

/// Regression (#328, #88): an elidable op is never skipped while older rows
/// are queued. A queued rename to `/b` followed by an unlink of `/b` must
/// queue the delete behind it; skipping it would replay into a present row
/// with no host file (fsck `missing_content`).
#[test]
fn regression_328_queued_rows_are_not_elided() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov =
        WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay).unwrap();
    put_overlay_bytes(&ov, "/a", b"a");
    // Three direct rename attempts, then three replay attempts in the unlink.
    ov.set_rename_tx_failures(6);
    ov.rename("/a", "/b").unwrap();
    assert_eq!(ov.pending_row_count(), 1);
    ov.unlink("/b").unwrap();
    assert_eq!(ov.pending_row_count(), 2, "unlink queued behind the rename");
    // Likewise a create while rows are queued: appended, not skipped.
    ov.set_rename_tx_failures(3);
    put_overlay_bytes(&ov, "/c", b"c");
    assert_eq!(ov.pending_row_count(), 3);
    ov.replay_pending_rows().unwrap();
    assert_eq!(ov.pending_row_count(), 0);
    assert_eq!(
        deleted_flag(&ov, "/b"),
        None,
        "rename row removed by replay"
    );
    assert_eq!(deleted_flag(&ov, "/a"), None);
    assert_eq!(deleted_flag(&ov, "/c"), Some(0));
    drop(ov);
    let report = crate::overlay_fsck::fsck(&overlay, false).unwrap();
    assert_eq!(report.errors(), 0, "{report:?}");
}

/// Regression (#328): a failed absence probe must fall back to persistence,
/// retaining the operation for replay if the database cannot be updated either.
#[test]
fn regression_328_probe_error_queues_create_and_unlink() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("ov");
    let ov = WriteOverlay::new_for_tests(Arc::new(NullBase), &overlay).unwrap();
    put_overlay_bytes(&ov, "/gone", b"gone");
    assert_eq!(regression_328_rows(&ov, "/gone"), (0, 0, 0));
    for create in [true, false] {
        // A missing table fails the SELECT probe and the normal transaction.
        ov.db
            .lock()
            .unwrap()
            .execute_batch("ALTER TABLE overlay_metadata RENAME TO saved_metadata")
            .unwrap();
        if create {
            let fd = ov
                .open_overlay_fd_with_mode("/new", libc::O_CREAT | libc::O_RDWR, 0o751)
                .unwrap();
            ov.close_overlay_fd(fd);
            assert_eq!(
                ov.pending_row_count(),
                1,
                "Present queued without redundant ClearDeleted"
            );
        } else {
            ov.unlink("/gone").unwrap();
            assert_eq!(ov.pending_row_count(), 1, "Deleted must not be elided");
        }
        ov.db
            .lock()
            .unwrap()
            .execute_batch("ALTER TABLE saved_metadata RENAME TO overlay_metadata")
            .unwrap();
        ov.replay_pending_rows().unwrap();
        assert_eq!(ov.pending_row_count(), 0);
    }
    assert_eq!(regression_328_rows(&ov, "/new"), (1, 0, 0));
    assert_eq!(regression_328_rows(&ov, "/gone"), (0, 0, 0));
    assert_eq!(ov.lookup("/new", 0).unwrap().mode & 0o7777, 0o751);
    assert!(ov.lookup("/gone", 0).is_none());
    drop(ov);
    assert_eq!(
        crate::overlay_fsck::fsck(&overlay, false).unwrap().errors(),
        0
    );
}

/// Regression (#328): concurrent creates of the same row-less name and its
/// unlink must check the base while the commit gate excludes base replacement.
#[test]
fn regression_328_concurrent_creates_probe_under_commit_gate() {
    struct ObservedBase {
        owner: Mutex<std::sync::Weak<WriteOverlay>>,
        probes: AtomicU64,
    }
    impl MountSource for ObservedBase {
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            if path == "/new" {
                let overlay = self.owner.lock().unwrap().upgrade().unwrap();
                assert!(matches!(
                    overlay.commit_gate.try_write(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                self.probes.fetch_add(1, Ordering::SeqCst);
            }
            None
        }
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            unreachable!("empty base has no payload")
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let base = Arc::new(ObservedBase {
        owner: Mutex::new(std::sync::Weak::new()),
        probes: AtomicU64::new(0),
    });
    let ov = Arc::new(WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap());
    *base.owner.lock().unwrap() = Arc::downgrade(&ov);
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                let fd = ov.create_file("/new", 0o751).unwrap();
                ov.close_overlay_fd(fd);
            });
        }
    });
    assert_eq!(base.probes.load(Ordering::SeqCst), 2);
    assert_eq!(regression_328_rows(&ov, "/new"), (0, 0, 0));
    assert_eq!(ov.lookup("/new", 0).unwrap().mode & 0o7777, 0o751);
    ov.unlink("/new").unwrap();
    assert_eq!(base.probes.load(Ordering::SeqCst), 3);
    assert_eq!(regression_328_rows(&ov, "/new"), (0, 0, 0));
    assert!(!dir.path().join("new").exists());
}

/// Regression (#328): an overlay whose overlay-only files have no rows and a
/// copy with the rows the old code wrote agree on everything that reads the
/// overlay: the change set and canonical hash, the manifest, the layer
/// digest a seal records, fsck (clean; only `unrowed` differs) and the
/// commit plan. A crash before a row was written left that row-less state.
#[test]
fn regression_328_rowless_and_rowed_overlays_agree() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().join("base");
    fs::create_dir_all(base_dir.join("sub")).unwrap();
    fs::write(base_dir.join("kept"), b"kept\n").unwrap();
    fs::write(base_dir.join("sub/gone"), b"gone\n").unwrap();
    let base =
        || Arc::new(crate::FolderMountSource::new(&base_dir).unwrap()) as Arc<dyn MountSource>;
    let rowless = dir.path().join("rowless");
    {
        let ov = WriteOverlay::new_for_tests(base(), &rowless).unwrap();
        let fd = ov.create_file("/new.sh", 0o751).unwrap();
        ov.close_overlay_fd(fd);
        fs::write(rowless.join("new.sh"), b"#!/bin/sh\n").unwrap();
        put_overlay_bytes(&ov, "/sub/added", b"added\n");
        put_overlay_bytes(&ov, "/tmp-gone", b"temp\n");
        ov.unlink("/tmp-gone").unwrap();
        ov.unlink("/sub/gone").unwrap();
        ov.mkdir("/empty", 0o700).unwrap();
        for path in ["/new.sh", "/sub/added", "/tmp-gone"] {
            assert_eq!(regression_328_rows(&ov, path), (0, 0, 0), "{path}");
        }
    }
    let rowed = dir.path().join("rowed");
    let st = StdCommand::new("cp")
        .arg("-a")
        .arg(&rowless)
        .arg(&rowed)
        .status()
        .unwrap();
    assert!(st.success());
    {
        // What the old `Present` and `Deleted` transactions left behind.
        let conn = Connection::open(rowed.join(HIDDEN_DB)).unwrap();
        conn.execute_batch(
            r#"INSERT INTO "files"(path,name,mode,deleted) VALUES ('','new.sh',33257,0);
               INSERT INTO "files"(path,name,mode,deleted) VALUES ('/sub','added',33188,0);
               INSERT INTO xattrs(path,name,value) VALUES ('/tmp-gone','',NULL);"#,
        )
        .unwrap();
    }
    let opts = crate::overlay_changes::ChangeOptions::default();
    let changes = |top: &Path| crate::overlay_changes::change_set(top, base(), &opts).unwrap();
    let (a, b) = (changes(&rowless), changes(&rowed));
    let hash = |c: &[crate::overlay_changes::Change]| {
        crate::overlay_changes::canonical_hash(c, &opts).unwrap()
    };
    assert_eq!(hash(&a), hash(&b));
    let manifest = |c: &[crate::overlay_changes::Change]| {
        let mut out = Vec::new();
        crate::overlay_changes::write_manifest(c, &mut out).unwrap();
        out
    };
    assert_eq!(manifest(&a), manifest(&b));
    let text = String::from_utf8(manifest(&a)).unwrap();
    assert!(
        text.contains("new.sh") && text.contains("sub/added"),
        "{text}"
    );
    assert!(!text.contains("tmp-gone"), "{text}");
    assert_eq!(
        crate::overlay_seal::current_layer_digest(&rowless, base()).unwrap(),
        crate::overlay_seal::current_layer_digest(&rowed, base()).unwrap()
    );
    let (fa, fb) = (
        crate::overlay_fsck::fsck(&rowless, false).unwrap(),
        crate::overlay_fsck::fsck(&rowed, false).unwrap(),
    );
    assert_eq!((fa.errors(), fb.errors()), (0, 0), "{fa:?} {fb:?}");
    assert_eq!(fa.unrowed, fb.unrowed + 2, "{fa:?} {fb:?}");
    let (pa, pb) = (
        collect_overlay_commit_plan(&rowless).unwrap(),
        collect_overlay_commit_plan(&rowed).unwrap(),
    );
    assert_eq!(pa.appends_nul, pb.appends_nul);
    assert_eq!(pa.deletions_nul, pb.deletions_nul);
    assert_eq!(pa.deleted_paths, pb.deleted_paths);
    assert_eq!(pa.append_entries, pb.append_entries);
    assert_eq!(format!("{:?}", pa.metadata), format!("{:?}", pb.metadata));
    assert!(pa.append_entries.contains(&("empty".to_string(), true)));
    assert!(pa.xattrs.is_empty(), "{:?}", pa.xattrs);
    // The old reset row named a path that is not a member.
    assert_eq!(pb.xattrs.keys().collect::<Vec<_>>(), ["tmp-gone"]);
    for top in [&rowless, &rowed] {
        crate::overlay_seal::seal_impl(top, None, base()).unwrap();
        assert!(crate::overlay_seal::verify(top, base()).unwrap().ok);
        crate::overlay_seal::unseal(top).unwrap();
    }
}

/// Regression (#328): an offline `--commit-overlay` writes a row-less
/// overlay-only file with the mode it was created with and leaves out one
/// that was created and unlinked.
#[test]
fn regression_328_rowless_file_commits_with_host_mode() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("data");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("old.txt"), b"old\n").unwrap();
    let tar = dir.path().join("a.tar");
    let st = StdCommand::new("tar")
        .arg("-cf")
        .arg(&tar)
        .arg("-C")
        .arg(&src)
        .arg("old.txt")
        .status()
        .unwrap();
    assert!(st.success());
    let overlay = dir.path().join("ov");
    {
        let ov = WriteOverlay::new_for_tests(Arc::new(NullBase) as Arc<dyn MountSource>, &overlay)
            .unwrap();
        let fd = ov.create_file("/tool.sh", 0o751).unwrap();
        assert_eq!(unsafe { libc::write(fd, b"run\n".as_ptr().cast(), 4) }, 4);
        ov.close_overlay_fd(fd);
        put_overlay_bytes(&ov, "/scratch", b"tmp");
        ov.unlink("/scratch").unwrap();
        assert_eq!(regression_328_rows(&ov, "/tool.sh"), (0, 0, 0));
    }
    let opts = CommitOverlayOptions {
        yes: true,
        ..Default::default()
    };
    match commit_overlay(&overlay, &tar, &opts) {
        Ok(_) => {}
        Err(e) if soft_skip_gnu_tar_commit(&e) => {
            eprintln!("skip: {e}");
            return;
        }
        Err(e) => panic!("commit_overlay: {e}"),
    }
    let list = StdCommand::new("tar")
        .arg("-tvf")
        .arg(&tar)
        .output()
        .unwrap();
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout);
    let tool = text
        .lines()
        .find(|l| l.ends_with(" tool.sh"))
        .unwrap_or_else(|| panic!("tool.sh missing: {text}"));
    assert!(tool.starts_with("-rwxr-x--x "), "{tool}");
    assert!(text.lines().any(|l| l.ends_with(" old.txt")), "{text}");
    assert!(!text.contains("scratch"), "{text}");
    let body = StdCommand::new("tar")
        .arg("-xOf")
        .arg(&tar)
        .arg("tool.sh")
        .output()
        .unwrap();
    assert_eq!(body.stdout, b"run\n");
}

/// Regression (#328): live and interval commits publish a row-less
/// overlay-only file with its create mode and leave out one created and
/// unlinked. After the base swap the name is a base name: unlink tombstones
/// it and a re-create writes a row again.
#[test]
fn regression_328_rowless_file_live_and_interval_commit() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for idle in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("base.tar");
        fs::write(&archive, pack_tar(&[ustar_file("old", b"original")])).unwrap();
        let overlay = dir.path().join("overlay");
        let mut ov = overlay_with_base(open_uncompressed_tar_base(&archive, false), &overlay);
        ov.set_commit_mode(CommitMode::Append);
        let fd = ov.create_file("/tool.sh", 0o751).unwrap();
        assert_eq!(unsafe { libc::write(fd, b"run\n".as_ptr().cast(), 4) }, 4);
        ov.close_overlay_fd(fd);
        // `close_overlay_fd` releases the write pin an interval commit checks.
        let fd = ov.create_file("/scratch", 0o644).unwrap();
        ov.close_overlay_fd(fd);
        ov.unlink("/scratch").unwrap();
        assert_eq!(regression_328_rows(&ov, "/tool.sh"), (0, 0, 0));
        assert_eq!(regression_328_rows(&ov, "/scratch"), (0, 0, 0));
        let reopen = |path: &Path| Ok(open_uncompressed_tar_base(path, false));
        let committed = if idle {
            ov.commit_live_idle(&archive, Duration::ZERO, reopen)
        } else {
            ov.commit_live(&archive, reopen)
        };
        assert!(committed.unwrap(), "idle={idle}");
        assert!(!overlay.join("tool.sh").exists(), "idle={idle}");
        let list = StdCommand::new("tar")
            .arg("-tvf")
            .arg(&archive)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&list.stdout);
        let tool = text
            .lines()
            .find(|l| l.ends_with(" tool.sh"))
            .unwrap_or_else(|| panic!("idle={idle}: tool.sh missing: {text}"));
        assert!(tool.starts_with("-rwxr-x--x "), "idle={idle}: {tool}");
        assert!(!text.contains("scratch"), "idle={idle}: {text}");
        let fi = ov.lookup("/tool.sh", 0).expect("served from the new base");
        assert_eq!(fi.mode & 0o7777, 0o751, "idle={idle}");

        ov.unlink("/tool.sh").unwrap();
        assert_eq!(deleted_flag(&ov, "/tool.sh"), Some(1), "idle={idle}");
        assert!(ov.lookup("/tool.sh", 0).is_none());
        put_overlay_bytes(&ov, "/tool.sh", b"again");
        assert_eq!(deleted_flag(&ov, "/tool.sh"), Some(0), "idle={idle}");
    }
}

/// Regression (#316): mkdir of an existing directory changed its mode
/// instead of failing. POSIX mkdir fails with EEXIST for any existing entry
/// (base or overlay directory, file, `/`) and leaves it as it was; a base
/// directory is not materialized on the host. EEXIST is returned before a
/// read-only rule's EROFS, as Linux mkdir(2) does on a read-only mount, and
/// mkdir over a tombstoned base directory still succeeds.
#[test]
fn regression_316_mkdir_existing_entry_is_eexist_and_keeps_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut base = MemBase::with(&[("/bfile", b"base")]);
    base.files.extend(MemBase::with_dir("/based").files);
    let mut link = mem_file_info("/blink", 0);
    link.mode = ratarmount_core::S_IFLNK | 0o777;
    link.linkname = "missing".into();
    base.files.insert("/blink".into(), link);
    let root = dir.path().join("ov");
    let mut ov = WriteOverlay::new_for_tests(Arc::new(base), &root).unwrap();
    ov.mkdir("/mine", 0o750).unwrap();
    put_overlay_bytes(&ov, "/ofile", b"overlay");
    ov.create_symlink("/olink", "missing").unwrap();
    let paths = [
        "/", "/based", "/mine", "/bfile", "/ofile", "/blink", "/olink",
    ];
    let before: Vec<_> = paths.iter().map(|p| mode(&ov, p)).collect();
    fn mode(ov: &WriteOverlay, p: &str) -> u32 {
        ov.lookup(p, 0).unwrap().mode
    }
    let eexist = |r: Result<()>| {
        assert!(
            matches!(&r, Err(OverlayError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists),
            "{r:?}"
        )
    };
    for p in paths.into_iter().chain(["/based/"]) {
        eexist(ov.mkdir(p, 0o700));
    }
    let after: Vec<_> = paths.iter().map(|p| mode(&ov, p)).collect();
    assert_eq!(after, before, "no entry changed");
    assert_eq!(mode(&ov, "/based"), ratarmount_core::S_IFDIR | 0o755);
    assert_eq!(
        mode(&ov, "/bfile") & ratarmount_core::S_IFMT,
        ratarmount_core::S_IFREG
    );
    assert!(
        fs::symlink_metadata(root.join("based")).is_err(),
        "a refused mkdir materializes nothing"
    );
    assert!(fs::symlink_metadata(root.join("bfile")).is_err());
    assert!(fs::symlink_metadata(root.join("blink")).is_err());
    assert_eq!(
        fs::read_link(root.join("olink")).unwrap(),
        Path::new("missing")
    );
    assert_eq!(
        fs::metadata(root.join("mine"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o750
    );

    let rules = Arc::new(crate::ReadOnlyGlobs::new(["based", "newro"]).unwrap());
    ov.set_policy(Some(rules.clone()));
    eexist(ov.mkdir("/based", 0o700));
    assert_eq!(rules.erofs_denied(), 0, "EEXIST precedes EROFS");
    assert!(matches!(ov.mkdir("/newro", 0o700),
        Err(OverlayError::Io(e)) if e.kind() == io::ErrorKind::ReadOnlyFilesystem));
    assert_eq!(rules.erofs_denied(), 1);
    ov.set_policy(None);

    ov.rmdir("/based").unwrap();
    assert!(ov.lookup("/based", 0).is_none());
    ov.mkdir("/based", 0o700).unwrap();
    assert_eq!(mode(&ov, "/based"), ratarmount_core::S_IFDIR | 0o700);

    // Exclusive leaf creation retains the existing convenience of creating
    // missing parents, without re-moding them on a repeated request.
    ov.mkdir("/new/parents/leaf", 0o750).unwrap();
    eexist(ov.mkdir("/new/parents/leaf", 0o700));
    assert_eq!(mode(&ov, "/new/parents/leaf") & 0o7777, 0o750);
}

/// Regression (#316): create_dir_all accepted a host directory installed
/// after the visibility probe, so the losing mkdir changed its mode.
#[cfg(unix)]
#[test]
fn regression_316_mkdir_host_winner_keeps_mode() {
    use std::os::unix::fs::PermissionsExt;

    struct HostWinner {
        path: PathBuf,
        probes: AtomicU64,
    }
    impl MountSource for HostWinner {
        fn list(&self, _: &str) -> Option<ListResult> {
            None
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            // The second overlay lookup has already checked the host. Model
            // another host writer winning before mkdir creates the leaf.
            if path == "/race" && self.probes.fetch_add(1, Ordering::SeqCst) == 1 {
                fs::create_dir(&self.path).unwrap();
                fs::set_permissions(&self.path, fs::Permissions::from_mode(0o751)).unwrap();
            }
            None
        }
        fn open(&self, _: &FileInfo, _: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            Err(io::ErrorKind::NotFound.into())
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }

    for policy in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("overlay");
        let base = Arc::new(HostWinner {
            path: root.join("race"),
            probes: AtomicU64::new(0),
        });
        let mut ov = WriteOverlay::new_for_tests(base.clone(), &root).unwrap();
        if policy {
            ov.set_policy(Some(Arc::new(CountingPolicy::new(u64::MAX))));
        }
        let result = ov.mkdir("/race", 0o700);
        assert!(base.probes.load(Ordering::SeqCst) >= 2);
        assert!(
            matches!(result, Err(OverlayError::Io(ref e))
            if e.kind() == io::ErrorKind::AlreadyExists),
            "{result:?}"
        );
        assert_eq!(
            metadata_mode(&fs::metadata(&base.path).unwrap()) & 0o7777,
            0o751
        );
        assert_eq!(deleted_flag(&ov, "/race"), None, "no mkdir row on failure");
    }
}

/// Regression (#316): competing mkdirs must have one winner, including
/// recreation of a deleted lower name; the losing request cannot re-mode it.
#[cfg(unix)]
#[test]
fn regression_316_concurrent_mkdir_has_one_winner() {
    for policy in [false, true] {
        for tombstoned in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = if tombstoned {
                MemBase::with_dir("/race")
            } else {
                MemBase::with(&[])
            };
            let mut ov = WriteOverlay::new_for_tests(Arc::new(base), tmp.path()).unwrap();
            if policy {
                ov.set_policy(Some(Arc::new(CountingPolicy::new(u64::MAX))));
            }
            if tombstoned {
                ov.rmdir("/race").unwrap();
            }
            let barrier = std::sync::Barrier::new(2);
            let results = std::thread::scope(|scope| {
                let handles: Vec<_> = [0o750, 0o700]
                    .into_iter()
                    .map(|mode| {
                        let ov = &ov;
                        let barrier = &barrier;
                        scope.spawn(move || {
                            barrier.wait();
                            (mode, ov.mkdir("/race", mode))
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            assert_eq!(
                results.iter().filter(|(_, r)| r.is_ok()).count(),
                1,
                "{results:?}"
            );
            let winner_mode = results.iter().find(|(_, r)| r.is_ok()).unwrap().0;
            let error = &results.iter().find(|(_, r)| r.is_err()).unwrap().1;
            assert!(
                matches!(error, Err(OverlayError::Io(e))
                if e.kind() == io::ErrorKind::AlreadyExists),
                "{error:?}"
            );
            assert_eq!(ov.lookup("/race", 0).unwrap().mode & 0o7777, winner_mode);
            assert_eq!(
                metadata_mode(&fs::metadata(tmp.path().join("race")).unwrap()) & 0o7777,
                winner_mode
            );
            assert_eq!(deleted_flag(&ov, "/race"), Some(0));
            assert!(!ov.is_deleted("/race"));
            ov.rmdir("/race").unwrap();
            assert!(!tmp.path().join("race").exists(), "no stray host directory");
        }
    }
}

/// Regression (#316): unlink could publish an old tombstone after mkdir
/// recreated the name, hiding the new host directory despite mkdir succeeding.
#[cfg(unix)]
#[test]
fn regression_316_mkdir_waits_for_unlink_tombstone() {
    use std::sync::mpsc;

    struct DelayedLookup {
        base: MemBase,
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl MountSource for DelayedLookup {
        fn list(&self, path: &str) -> Option<ListResult> {
            self.base.list(path)
        }
        fn lookup(&self, path: &str, version: i32) -> Option<FileInfo> {
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            self.base.lookup(path, version)
        }
        fn open(
            &self,
            fi: &FileInfo,
            flags: i32,
        ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            self.base.open(fi, flags)
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }

    for policy in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = Arc::new(DelayedLookup {
            base: MemBase::with(&[("/race", b"old")]),
            hook: Mutex::new(None),
        });
        let mut ov = WriteOverlay::new_for_tests(base.clone(), tmp.path()).unwrap();
        if policy {
            ov.set_policy(Some(Arc::new(CountingPolicy::new(u64::MAX))));
        }
        let ov = Arc::new(ov);
        ov.unlink("/race").unwrap();
        let (removed_tx, removed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        *base.hook.lock().unwrap() = Some(Box::new(move || {
            // mark_deleted checks the base after removing the host entry.
            removed_tx.send(()).unwrap();
            resume_rx.recv().unwrap();
        }));
        let unlink = {
            let ov = ov.clone();
            std::thread::spawn(move || ov.unlink("/race"))
        };
        removed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let mkdir = {
            let ov = ov.clone();
            std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                let result = ov.mkdir("/race", 0o750);
                done_tx.send(()).unwrap();
                result
            })
        };
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let early = done_rx.recv_timeout(Duration::from_millis(100));
        resume_tx.send(()).unwrap();
        unlink.join().unwrap().unwrap();
        mkdir.join().unwrap().unwrap();
        assert!(
            ov.lookup("/race", 0).is_some(),
            "unlink hid the recreated directory"
        );
        assert_eq!(deleted_flag(&ov, "/race"), Some(0));
        assert!(!ov.is_deleted("/race"));
        assert!(
            matches!(early, Err(mpsc::RecvTimeoutError::Timeout)),
            "mkdir must wait for unlink publication"
        );
    }
}

/// `(path, name, offsetheader, isgenerated)` rows of one directory entry.
fn regression_255_rows(sidecar: &Path, path: &str, name: &str) -> Vec<(i64, bool)> {
    let conn =
        rusqlite::Connection::open_with_flags(sidecar, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut stmt = conn
        .prepare(
            r#"SELECT offsetheader, COALESCE(isgenerated, 0) != 0 FROM "files"
               WHERE path = ?1 AND name = ?2 ORDER BY offsetheader"#,
        )
        .unwrap();
    let rows = stmt
        .query_map(rusqlite::params![path, name], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    rows.map(|r| r.unwrap()).collect()
}

/// Regression #255: a seekable sidecar holds two rows for a directory that
/// has its own TAR member and children: the real member row and the implied
/// (`isgenerated`, offset 0) parent row the parser synthesized for its
/// children, either during the cold parse or during an earlier commit's
/// suffix parse. Removing the directory through the overlay rewrote the
/// archive but the sidecar patch deleted only the window's offsets, so the
/// implied row survived and the removed directory came back on warm reopen.
/// Also cover a legacy duplicate whose last child was removed in an older
/// commit: deleting the already-empty directory must prune that row too.
#[test]
fn regression_255_implied_dir_row_does_not_resurrect_after_remove() {
    let _process_guard = ratarmount_index::test_process::spawning();
    let dir_member = |path: &'static str| UstarMember {
        xattrs: &[],
        path,
        payload: UstarPayload::Directory,
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime: 0,
    };
    // `suffix_parse`: the directory's child arrives through a first commit,
    // so its implied row is written by that commit's suffix parse.
    // `legacy_empty`: an older build already removed the last child while
    // retaining both rows of the now-empty explicit directory.
    for (suffix_parse, legacy_empty) in [(false, false), (true, false), (false, true)] {
        let cell = format!("suffix_parse={suffix_parse}, legacy_empty={legacy_empty}");
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.zst");
        let keep = generated_payload("r255-keep");
        let payload = generated_payload("r255-f");
        let tail = generated_payload("r255-tail");
        let f0 = pack_tar_no_eof(&[ustar_file("keep", &keep)]);
        let f1 = if suffix_parse || legacy_empty {
            pack_tar_no_eof(&[dir_member("a/b")])
        } else {
            pack_tar_no_eof(&[dir_member("a/b"), ustar_file("a/b/f", &payload)])
        };
        let mut f2 = pack_tar_no_eof(&[ustar_file("tail", &tail)]);
        ratarmount_formats_tar::write_tar_eof(&mut f2).unwrap();
        fs::write(&archive, concat_zstd_frames(&[&f0, &f1, &f2], false)).unwrap();

        let sidecar = ratarmount_index::default_index_path(&archive);
        {
            let body = open_seekable_zstd(&archive).expect("open zstd");
            let _ = ratarmount_formats_tar::SqliteIndexedTar::create_index_body(
                &archive,
                body,
                Some(&sidecar),
                &OpenOptions::default(),
                "test",
            )
            .expect("create sidecar");
        }
        let overlay = dir.path().join("ov");
        if suffix_parse {
            let first = dir.path().join("ov-first");
            fs::create_dir_all(first.join("a/b")).unwrap();
            fs::write(first.join("a/b/f"), &payload).unwrap();
            assert!(
                commit_overlay(&first, &archive, &yes_commit_opts()).expect("first commit"),
                "{cell}"
            );
        }
        if legacy_empty {
            let conn = rusqlite::Connection::open(&sidecar).unwrap();
            // The archive and its stamps are current; only this generated
            // duplicate remains from the older commit that removed a/b/f.
            assert_eq!(
                conn.execute(
                    r#"INSERT INTO files
                       (path, name, offsetheader, offset, size, mtime, mode, type,
                        linkname, uid, gid, istar, issparse, isgenerated, recursiondepth)
                       SELECT path, name, 0, 0, 0, mtime, mode, type,
                              linkname, uid, gid, 0, 0, 1, 0
                       FROM files WHERE path = '/a' AND name = 'b'"#,
                    [],
                )
                .unwrap(),
                1
            );
        }
        let rows = regression_255_rows(&sidecar, "/a", "b");
        assert_eq!(rows[0], (0, true), "{cell}: implied a/b row: {rows:?}");
        assert!(
            rows.len() >= 2 && rows[1..].iter().all(|&(oh, gen)| oh > 0 && !gen),
            "{cell}: real a/b rows: {rows:?}"
        );

        let base = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
            &archive,
            open_seekable_zstd(&archive).expect("open existing zstd"),
            &sidecar,
            OpenOptions::default(),
        )
        .expect("warm-open before removal");
        let ov = overlay_with_base(Arc::new(base), &overlay);
        if !legacy_empty {
            ov.unlink("/a/b/f").unwrap();
        }
        ov.rmdir("/a/b").unwrap();
        drop(ov);
        assert!(
            commit_overlay(&overlay, &archive, &yes_commit_opts()).expect("remove commit"),
            "{cell}"
        );

        let idx = ratarmount_index::SqliteIndex::open_read_only(&sidecar).expect("open patched");
        idx.check_tarstats_matches_archive(&archive)
            .expect("patched sidecar must match the archive");
        drop(idx);
        assert!(
            regression_255_rows(&sidecar, "/a", "b").is_empty(),
            "{cell}: no a/b row may survive the patch"
        );
        let body = open_seekable_zstd(&archive).expect("fresh zstd");
        let warm = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
            &archive,
            body,
            &sidecar,
            OpenOptions::default(),
        )
        .expect("warm-open patched sidecar");
        let cold = open_tar_zst_base(&archive, false);
        for path in ["/a/b/f", "/a/b"] {
            assert!(warm.lookup(path, 0).is_none(), "{cell}: {path} resurrected");
            assert!(cold.lookup(path, 0).is_none(), "{cell}: {path} in archive");
        }
        // `/a` stays only when a commit appended an `a/` member of its own.
        assert_eq!(
            warm.lookup("/a", 0).is_some(),
            cold.lookup("/a", 0).is_some(),
            "{cell}: warm and cold /a disagree"
        );
        assert_eq!(cold.lookup("/a", 0).is_some(), suffix_parse, "{cell}");
        assert_eq!(read_member(&warm, "/keep"), keep, "{cell}");
        assert_eq!(read_member(&warm, "/tail"), tail, "{cell}");
    }
}

/// Regression: an implied row can overwrite a real first directory member at
/// offset zero in an older sidecar. Pruning it after deleting its last child
/// must not hide the explicit directory that remains in the archive prefix.
#[test]
fn regression_255_first_directory_survives_child_removal() {
    let _process_guard = ratarmount_index::test_process::spawning();
    for legacy in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.zst");
        let keep = generated_payload("r255-first-keep");
        let payload = generated_payload("r255-first-child");
        let tail = generated_payload("r255-first-tail");
        let first = UstarMember {
            xattrs: &[],
            path: "a",
            payload: UstarPayload::Directory,
            mode: 0o700,
            uid: 0,
            gid: 0,
            mtime: 0,
        };
        write_split_tar_zst(
            &archive,
            &[first, ustar_file("keep", &keep)],
            &[ustar_file("a/f", &payload), ustar_file("tail", &tail)],
            false,
        );
        let sidecar = ratarmount_index::default_index_path(&archive);
        {
            let body = open_seekable_zstd(&archive).unwrap();
            ratarmount_formats_tar::SqliteIndexedTar::create_index_body(
                &archive,
                body,
                Some(&sidecar),
                &OpenOptions::default(),
                "test",
            )
            .unwrap();
        }
        if legacy {
            let conn = rusqlite::Connection::open(&sidecar).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE files SET isgenerated = 1, offset = 0, mode = 16877
                     WHERE path = '' AND name = 'a' AND offsetheader = 0",
                    [],
                )
                .unwrap(),
                1
            );
        }
        let base = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
            &archive,
            open_seekable_zstd(&archive).unwrap(),
            &sidecar,
            OpenOptions::default(),
        )
        .unwrap();
        let overlay = dir.path().join("ov");
        let ov = overlay_with_base(Arc::new(base), &overlay);
        ov.unlink("/a/f").unwrap();
        drop(ov);
        assert!(commit_overlay(&overlay, &archive, &yes_commit_opts()).unwrap());
        let warm = ratarmount_formats_tar::SqliteIndexedTar::open_with_existing_index_body(
            &archive,
            open_seekable_zstd(&archive).unwrap(),
            &sidecar,
            OpenOptions::default(),
        )
        .unwrap();
        let cold = open_tar_zst_base(&archive, false);
        assert!(cold.lookup("/a", 0).is_some(), "legacy={legacy}");
        let kept = warm
            .lookup("/a", 0)
            .unwrap_or_else(|| panic!("legacy={legacy}: real first directory disappeared"));
        assert_eq!(kept.mode & 0o7777, 0o700, "legacy={legacy}");
        assert!(warm.lookup("/a/f", 0).is_none());
        assert_eq!(read_member(&warm, "/keep"), keep);
        assert_eq!(read_member(&warm, "/tail"), tail);
    }
}

/// Regression: `open_overlay_fd_with_mode` must skip `ClearDeleted` when live
/// with no pending rows, skip write-policy/CoW/ClearDeleted on `O_RDONLY` opens
/// of existing overlay files, and reuse the created fd (even with mode 0o444).
#[cfg(unix)]
#[test]
fn regression_open_overlay_fd_skips_clear_deleted_and_rdonly_no_write() {
    use std::os::unix::io::FromRawFd;
    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let mut ov = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &ov_dir).unwrap();
    let rules = Arc::new(crate::ReadOnlyGlobs::new(["protected/**"]).unwrap());
    ov.set_policy(Some(rules.clone()));

    // Create a new file with mode 0o444 via O_WRONLY|O_CREAT: reusing the created fd
    // must succeed and write bytes without failing on reopen with EACCES.
    let fd = ov
        .open_overlay_fd_with_mode("/ro-created", libc::O_WRONLY | libc::O_CREAT, 0o444)
        .unwrap();
    let file = unsafe { File::from_raw_fd(fd) };
    ov.write_all_at(&file, "/ro-created", 0, b"written-once")
        .unwrap();
    ov.finish_owned_write_fd(file);
    assert_eq!(
        fs::read(ov_dir.join("ro-created")).unwrap(),
        b"written-once"
    );

    // Pre-existing overlay file under a protected path: O_RDONLY open must skip
    // write-policy checks and ClearDeleted (0 EROFS denials, 0 SQLite row writes).
    fs::create_dir_all(ov_dir.join("protected")).unwrap();
    fs::write(ov_dir.join("protected/item"), b"secret").unwrap();
    let db_before = fs::read(ov_dir.join(HIDDEN_DB)).unwrap();
    let rfd = ov
        .open_overlay_fd("/protected/item", libc::O_RDONLY)
        .unwrap();
    let mut rfile = unsafe { File::from_raw_fd(rfd) };
    let mut data = Vec::new();
    rfile.read_to_end(&mut data).unwrap();
    ov.finish_owned_write_fd(rfile);
    assert_eq!(data, b"secret");
    assert_eq!(rules.erofs_denied(), 0);
    assert_eq!(fs::read(ov_dir.join(HIDDEN_DB)).unwrap(), db_before);

    // Writing to an already-live overlay file must skip ClearDeleted SQLite TX.
    let wfd = ov
        .open_overlay_fd_with_mode("/live.txt", libc::O_RDWR | libc::O_CREAT, 0o644)
        .unwrap();
    ov.close_overlay_fd(wfd);
    let db_after_create = fs::read(ov_dir.join(HIDDEN_DB)).unwrap();
    let wfd2 = ov.open_overlay_fd("/live.txt", libc::O_RDWR).unwrap();
    let f2 = unsafe { File::from_raw_fd(wfd2) };
    ov.write_all_at(&f2, "/live.txt", 0, b"payload").unwrap();
    ov.finish_owned_write_fd(f2);
    assert_eq!(
        fs::read(ov_dir.join(HIDDEN_DB)).unwrap(),
        db_after_create,
        "opening an already-live overlay file must not dirty SQLite with ClearDeleted"
    );
}

/// Regression: in-memory `overlay_metadata` and `xattrs_cache` must stay 100%
/// consistent across create, set_metadata, set_xattr, remove_xattr, rename,
/// unlink, reset, and reopen recovery, and `get_xattr` must fast-return `None`
/// for non-`user.*` keys on overlay-only files.
#[cfg(unix)]
#[test]
fn regression_in_memory_metadata_and_xattrs_cache_consistency() {
    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let base: Arc<dyn MountSource> = Arc::new(MemBase::with(&[("/base.txt", b"base")]));
    let ov = WriteOverlay::new_for_tests(base.clone(), &ov_dir).unwrap();

    // Create + chmod + xattr on overlay-only file
    let fd = ov.create_file("/a.txt", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    ov.set_metadata(
        "/a.txt",
        &OverlayMetadata {
            mode: Some(0o751),
            mtime: Some(1234.0),
            ..Default::default()
        },
    )
    .unwrap();
    ov.set_xattr("/a.txt", "user.k1", b"v1", 0).unwrap();
    ov.set_xattr("/a.txt", "user.k2", b"v2", 0).unwrap();
    let fi_a = ov.lookup("/a.txt", 0).unwrap();
    assert_eq!(fi_a.mode & 0o7777, 0o751);
    assert_eq!(ov.get_xattr(&fi_a, "user.k1"), Some(b"v1".to_vec()));
    assert_eq!(ov.get_xattr(&fi_a, "security.capability"), None);
    ov.remove_xattr("/a.txt", "user.k2").unwrap();
    assert_eq!(ov.get_xattr(&fi_a, "user.k2"), None);
    assert_eq!(ov.list_xattr(&fi_a), vec!["user.k1".to_string()]);

    // Rename transfers metadata and xattrs in memory too.
    ov.rename("/a.txt", "/b.txt").unwrap();
    assert!(ov.lookup("/a.txt", 0).is_none());
    let fi_b = ov.lookup("/b.txt", 0).unwrap();
    assert_eq!(fi_b.mode & 0o7777, 0o751);
    assert_eq!(ov.get_xattr(&fi_b, "user.k1"), Some(b"v1".to_vec()));

    // Metadata-only override on base file works through lookup, list, list_dirents.
    ov.set_metadata(
        "/base.txt",
        &OverlayMetadata {
            mode: Some(0o700),
            ..Default::default()
        },
    )
    .unwrap();
    let fi_base = ov.lookup("/base.txt", 0).unwrap();
    assert_eq!(fi_base.mode & 0o7777, 0o700);
    assert_eq!(ov.get_xattr(&fi_base, "security.capability"), None);
    let dents = ov.list_dirents("/").unwrap();
    let base_dent = dents.iter().find(|d| d.name == "base.txt").unwrap();
    assert_eq!(base_dent.mode & 0o7777, 0o700);

    // Reopen recovers exact same metadata and xattrs from SQLite into caches.
    drop(ov);
    let reopened = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();
    let fi_b2 = reopened.lookup("/b.txt", 0).unwrap();
    assert_eq!(fi_b2.mode & 0o7777, 0o751);
    assert_eq!(reopened.get_xattr(&fi_b2, "user.k1"), Some(b"v1".to_vec()));
    assert_eq!(
        reopened.lookup("/base.txt", 0).unwrap().mode & 0o7777,
        0o700
    );

    // Unlink clears caches; reset clears all remaining caches.
    reopened.unlink("/b.txt").unwrap();
    assert!(reopened.metadata_for_path("/b.txt").is_none());
    reopened.reset_overlay_contents().unwrap();
    assert!(reopened.metadata_for_path("/base.txt").is_none());
    assert_eq!(
        reopened.lookup("/base.txt", 0).unwrap().mode & 0o7777,
        0o644
    );
}

/// Regression (Profile A2): create/unlink loops on overlay-only files must not
/// grow the `xattrs` table with unnecessary `('', NULL)` reset rows, while
/// unlinking a base file with xattrs still masks inherited base xattrs.
#[cfg(unix)]
#[test]
fn regression_profile_a2_create_delete_loop_no_xattrs_growth() {
    struct XattrBase(MemBase);
    impl MountSource for XattrBase {
        fn list(&self, p: &str) -> Option<ListResult> {
            self.0.list(p)
        }
        fn lookup(&self, p: &str, v: i32) -> Option<FileInfo> {
            self.0.lookup(p, v)
        }
        fn open(&self, fi: &FileInfo, b: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            self.0.open(fi, b)
        }
        fn is_immutable(&self) -> bool {
            true
        }
        fn list_xattr(&self, fi: &FileInfo) -> Vec<String> {
            if fi
                .userdata
                .iter()
                .any(|u| matches!(u, UserData::Other(s) if s == "/with_xattr"))
            {
                vec!["user.orig".into()]
            } else {
                Vec::new()
            }
        }
        fn get_xattr(&self, fi: &FileInfo, key: &str) -> Option<Vec<u8>> {
            if key == "user.orig"
                && fi
                    .userdata
                    .iter()
                    .any(|u| matches!(u, UserData::Other(s) if s == "/with_xattr"))
            {
                Some(b"old".to_vec())
            } else {
                None
            }
        }
    }

    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let base: Arc<dyn MountSource> = Arc::new(XattrBase(MemBase::with(&[
        ("/with_xattr", b"base"),
        ("/plain_base", b"plain"),
    ])));
    let ov = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();

    for i in 0..50 {
        let p = format!("/tmp_{i}.o");
        let fd = ov.create_file(&p, 0o644).unwrap();
        ov.close_overlay_fd(fd);
        ov.unlink(&p).unwrap();
    }
    ov.unlink("/plain_base").unwrap();
    let xattr_rows: i64 = ov
        .db
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM xattrs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        xattr_rows, 0,
        "create/delete loop and no-xattr base unlink must not insert reset rows into xattrs"
    );

    // Deleting a base file WITH xattrs MUST insert the reset row so recreating it
    // does not inherit `user.orig`.
    ov.unlink("/with_xattr").unwrap();
    let fd = ov.create_file("/with_xattr", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    let fi = ov.lookup("/with_xattr", 0).unwrap();
    assert_eq!(ov.get_xattr(&fi, "user.orig"), None);
    assert!(ov.list_xattr(&fi).is_empty());
}

/// Regression: `write_at` with read-only globs skips write accounting without
/// bypassing glob protection, while `CompositeOverlayPolicy` with `OverlayQuota`
/// still enforces both byte quota and read-only rules without double denials.
#[cfg(unix)]
#[test]
fn regression_write_at_policy_no_accounting_and_quota_enforced() {
    use std::os::unix::io::FromRawFd;
    let td = tempfile::tempdir().unwrap();

    // 1) ReadOnlyGlobs alone: needs_write_accounting() == false.
    let ro_dir = td.path().join("ro");
    let mut ov_ro = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &ro_dir).unwrap();
    let rules = Arc::new(crate::ReadOnlyGlobs::new(["protected/**"]).unwrap());
    assert!(!rules.needs_write_accounting());
    ov_ro.set_policy(Some(rules.clone()));

    let fd = ov_ro.create_file("/ok.txt", 0o644).unwrap();
    let file = unsafe { File::from_raw_fd(fd) };
    assert_eq!(ov_ro.write_at(&file, "/ok.txt", 0, b"hello").unwrap(), 5);
    let err = ov_ro
        .write_at(&file, "/protected/x", 0, b"nope")
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ReadOnlyFilesystem);
    assert_eq!(rules.erofs_denied(), 1);
    ov_ro.finish_owned_write_fd(file);

    // 2) CompositeOverlayPolicy([ReadOnlyGlobs, OverlayQuota]): needs_write_accounting() == true.
    let comp_dir = td.path().join("comp");
    let mut ov_comp = WriteOverlay::new_for_tests(Arc::new(MemBase::with(&[])), &comp_dir).unwrap();
    let rules2 = Arc::new(crate::ReadOnlyGlobs::new(["protected/**"]).unwrap());
    let quota = Arc::new(crate::OverlayQuota::new(&comp_dir, Some(10), Some(2)).unwrap());
    let composite = Arc::new(crate::CompositeOverlayPolicy(vec![
        rules2.clone(),
        quota.clone(),
    ]));
    assert!(composite.needs_write_accounting());
    ov_comp.set_policy(Some(composite));

    let fd = ov_comp.create_file("/data.txt", 0o644).unwrap();
    let file = unsafe { File::from_raw_fd(fd) };
    assert_eq!(
        ov_comp.write_at(&file, "/data.txt", 0, b"123456").unwrap(),
        6
    );
    assert_eq!(quota.usage().bytes, 6);
    // Exceeding byte quota fails with QuotaExceeded.
    let qerr = ov_comp
        .write_at(&file, "/data.txt", 6, b"12345")
        .unwrap_err();
    assert_eq!(qerr.kind(), io::ErrorKind::QuotaExceeded);
    // Protected path fails with ReadOnlyFilesystem and increments denial counter ONCE.
    let perr = ov_comp
        .write_at(&file, "/protected/x", 0, b"a")
        .unwrap_err();
    assert_eq!(perr.kind(), io::ErrorKind::ReadOnlyFilesystem);
    assert_eq!(rules2.erofs_denied(), 1);
    ov_comp.finish_owned_write_fd(file);
}

/// Regression: unpoliced `open_overlay_fd(..., O_TRUNC)` on a base file must
/// honor the truncate hint and copy 0 bytes instead of reading the whole member.
#[cfg(unix)]
#[test]
fn regression_cow_unpoliced_o_trunc_zero_copy() {
    struct CountingOpenBase {
        inner: MemBase,
        opens: AtomicU64,
    }
    impl MountSource for CountingOpenBase {
        fn list(&self, p: &str) -> Option<ListResult> {
            self.inner.list(p)
        }
        fn lookup(&self, p: &str, v: i32) -> Option<FileInfo> {
            self.inner.lookup(p, v)
        }
        fn open(&self, fi: &FileInfo, b: i32) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            self.inner.open(fi, b)
        }
        fn is_immutable(&self) -> bool {
            true
        }
    }

    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let big = vec![b'x'; 128 * 1024];
    let base = Arc::new(CountingOpenBase {
        inner: MemBase::with(&[("/big.bin", &big)]),
        opens: AtomicU64::new(0),
    });
    let ov = WriteOverlay::new_for_tests(base.clone(), &ov_dir).unwrap();
    let fd = ov
        .open_overlay_fd("/big.bin", libc::O_WRONLY | libc::O_TRUNC)
        .unwrap();
    ov.close_overlay_fd(fd);
    assert_eq!(
        base.opens.load(Ordering::SeqCst),
        0,
        "unpoliced O_TRUNC CoW must not open or copy base payload bytes"
    );
    assert_eq!(fs::read(ov_dir.join("big.bin")).unwrap(), b"");
}

/// Regression: relaxed durability CoW skips `sync_all` while preserving
/// staging-file + atomic `persist_noclobber` SIGKILL crash safety (#126).
#[cfg(unix)]
#[test]
fn regression_cow_relaxed_keeps_sigkill_staging_safety() {
    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/item.txt", b"complete-payload")]));
    let ov = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();
    ov.set_durability(crate::OverlayDurability::Relaxed)
        .unwrap();

    let saw_staging_without_final = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&saw_staging_without_final);
    let check_dir = ov_dir.clone();
    *ov.cow_before_persist_hook.lock().unwrap() = Some(Box::new(move || {
        let final_absent = !check_dir.join("item.txt").exists();
        let has_staging = fs::read_dir(&check_dir).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(COW_STAGING_PREFIX)
        });
        flag.store(final_absent && has_staging, Ordering::SeqCst);
    }));
    ov.ensure_modifiable("/item.txt").unwrap();
    assert!(
        saw_staging_without_final.load(Ordering::SeqCst),
        "relaxed CoW must still stage into COW_STAGING_PREFIX before atomic rename"
    );
    assert_eq!(
        fs::read(ov_dir.join("item.txt")).unwrap(),
        b"complete-payload"
    );
}

/// Regression: `rmdir` using cheap `has_any_child` must refuse non-empty dirs
/// from either base or overlay and allow removal once emptied.
#[cfg(unix)]
#[test]
fn regression_rmdir_has_any_child_matches_union_view() {
    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    fs::create_dir_all(base_dir.join("dir")).unwrap();
    fs::write(base_dir.join("dir/base_file"), b"hello").unwrap();
    let ov_dir = td.path().join("ov");
    let base: Arc<dyn MountSource> = Arc::new(crate::FolderMountSource::new(&base_dir).unwrap());
    let ov = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();

    // Base child blocks rmdir.
    let err = ov.rmdir("/dir").unwrap_err();
    assert!(
        matches!(&err, OverlayError::Io(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty),
        "expected DirectoryNotEmpty, got {err}"
    );
    // Add overlay child, unlink base child -> overlay child still blocks rmdir.
    let fd = ov.create_file("/dir/ov_file", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    ov.unlink("/dir/base_file").unwrap();
    let err = ov.rmdir("/dir").unwrap_err();
    assert!(
        matches!(&err, OverlayError::Io(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty),
        "expected DirectoryNotEmpty, got {err}"
    );
    // Unlink overlay child -> now empty and rmdir succeeds.
    ov.unlink("/dir/ov_file").unwrap();
    ov.rmdir("/dir").unwrap();
    assert!(ov.lookup("/dir", 0).is_none());
}

/// Regression: concurrent `WriteOverlay` mutations (`create_file`, `unlink`,
/// `rename`, `set_metadata`, `set_xattr`, `remove_xattr`, `open_overlay_fd`)
/// must update in-memory caches in the exact SQLite commit order under
/// `pending_rows -> db -> caches`, with zero cache-vs-DB divergence.
#[cfg(unix)]
#[test]
fn regression_concurrent_cache_matches_sqlite() {
    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    let ov_dir = td.path().join("ov");
    fs::create_dir(&base_dir).unwrap();
    for i in 0..8 {
        fs::write(base_dir.join(format!("base{i}")), format!("base-data-{i}")).unwrap();
    }
    let base: Arc<dyn MountSource> = Arc::new(crate::FolderMountSource::new(&base_dir).unwrap());
    let ov = Arc::new(WriteOverlay::new_for_tests(base.clone(), &ov_dir).unwrap());

    std::thread::scope(|scope| {
        for tid in 0..4usize {
            let ov = Arc::clone(&ov);
            scope.spawn(move || {
                for step in 0..40usize {
                    let b_idx = (tid * 7 + step) % 8;
                    let o_idx = (tid * 5 + step * 3) % 8;
                    let b_path = format!("/base{b_idx}");
                    let o_path = format!("/ov{o_idx}");
                    let o_dst = format!("/ov{}", (o_idx + 1) % 8);
                    match (tid + step) % 7 {
                        0 => {
                            if let Ok(fd) = ov.create_file(&o_path, 0o644) {
                                ov.close_overlay_fd(fd);
                            }
                        }
                        1 => {
                            let _ = ov.unlink(&b_path);
                        }
                        2 => {
                            let _ = ov.unlink(&o_path);
                        }
                        3 => {
                            let _ = ov.rename(&o_path, &o_dst);
                        }
                        4 => {
                            let mode = if step % 2 == 0 { 0o600 } else { 0o644 };
                            let _ = ov.set_metadata(
                                &b_path,
                                &OverlayMetadata {
                                    mode: Some(mode),
                                    mtime: Some(1_700_000_000.0 + step as f64),
                                    ..Default::default()
                                },
                            );
                        }
                        5 => {
                            if step % 3 == 0 {
                                let _ = ov.remove_xattr(&b_path, "user.tag");
                            } else {
                                let val = format!("t{tid}-s{step}");
                                let _ = ov.set_xattr(&b_path, "user.tag", val.as_bytes(), 0);
                            }
                        }
                        _ => {
                            if let Ok(fd) =
                                ov.open_overlay_fd(&b_path, libc::O_RDWR | libc::O_CREAT)
                            {
                                ov.close_overlay_fd(fd);
                            }
                            if let Ok(fd) = ov.open_overlay_fd(&o_path, libc::O_RDONLY) {
                                ov.close_overlay_fd(fd);
                            }
                        }
                    }
                }
            });
        }
    });

    // Verify in-memory caches match SQLite row-for-row.
    let (db_tombstones, db_meta, db_xattrs) = {
        let db = ov.db.lock().unwrap();
        (
            tombstone_set_from_conn(&db).unwrap(),
            overlay_metadata_from_conn(&db).unwrap(),
            xattrs_cache_from_conn(&db).unwrap(),
        )
    };
    assert_eq!(ov.load_tombstone_paths(), db_tombstones);
    type MetaTuple = (
        Option<u32>,
        Option<u32>,
        Option<u32>,
        Option<f64>,
        Option<f64>,
    );
    let normalize_meta = |m: &HashMap<String, OverlayMetadata>| -> BTreeMap<String, MetaTuple> {
        let mut out = BTreeMap::new();
        for (k, v) in m {
            out.insert(k.clone(), (v.mode, v.uid, v.gid, v.atime, v.mtime));
        }
        out
    };
    assert_eq!(
        normalize_meta(&ov.overlay_metadata.read().unwrap()),
        normalize_meta(&db_meta)
    );
    assert_eq!(*ov.xattrs_cache.read().unwrap(), db_xattrs);

    // Reopen fresh WriteOverlay and verify identical visible state across all paths.
    let mut mem_snapshot = Vec::new();
    for i in 0..8 {
        for p in [format!("/base{i}"), format!("/ov{i}")] {
            mem_snapshot.push((
                p.clone(),
                ov.is_deleted(&p),
                ov.lookup(&p, 0).map(|fi| (fi.mode, fi.size, fi.mtime)),
                ov.xattrs_for_path(&p).ok(),
            ));
        }
    }
    drop(ov);

    let reopened = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();
    for (p, del, info, xattrs) in mem_snapshot {
        assert_eq!(reopened.is_deleted(&p), del, "tombstone mismatch on {p}");
        assert_eq!(
            reopened
                .lookup(&p, 0)
                .map(|fi| (fi.mode, fi.size, fi.mtime)),
            info,
            "lookup mismatch on {p}"
        );
        assert_eq!(
            reopened.xattrs_for_path(&p).ok(),
            xattrs,
            "xattr mismatch on {p}"
        );
    }
}

/// Regression: `clear_deleted_if_needed` with non-empty `pending_rows` must
/// either replay or queue `ClearDeleted` behind pending ops under `pending_rows`,
/// and `O_RDONLY` must refuse a tombstoned path even if a lingering host file exists.
#[cfg(unix)]
#[test]
fn regression_clear_deleted_with_nonempty_pending_rows() {
    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let base = Arc::new(MemBase::with(&[
        ("/a.txt", b"alpha"),
        ("/b.txt", b"beta"),
        ("/lingering.txt", b"stale"),
    ]));
    let ov = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();

    // Case 1: pending Deleted on /a.txt + replay failure -> ClearDeleted queued behind it.
    ov.set_rename_tx_failures(1);
    ov.unlink("/a.txt").unwrap();
    assert_eq!(ov.pending_row_count(), 1);
    assert!(ov.is_deleted("/a.txt"));

    // Replay attempts will fail; clear_deleted_if_needed must queue ClearDeleted behind Deleted.
    ov.set_rename_tx_failures(RENAME_TX_ATTEMPTS as u64 + 2);
    ov.clear_deleted_if_needed("/a.txt").unwrap();
    assert_eq!(ov.pending_row_count(), 2);
    assert!(!ov.is_deleted("/a.txt"));

    // Once DB recovers, replaying both ops in order leaves /a.txt live (deleted = 0).
    ov.set_rename_tx_failures(0);
    ov.replay_pending_rows().unwrap();
    assert_eq!(ov.pending_row_count(), 0);
    assert_eq!(ov.files_deleted_flag("/a.txt").unwrap(), Some(0));
    assert!(!ov.is_deleted("/a.txt"));

    // Case 2: pending Deleted on /b.txt + replay succeeds -> ClearDeleted commits cleanly.
    ov.set_rename_tx_failures(1);
    ov.unlink("/b.txt").unwrap();
    assert_eq!(ov.pending_row_count(), 1);
    assert!(ov.is_deleted("/b.txt"));
    ov.set_rename_tx_failures(0);
    ov.clear_deleted_if_needed("/b.txt").unwrap();
    assert_eq!(ov.pending_row_count(), 0);
    assert_eq!(ov.files_deleted_flag("/b.txt").unwrap(), Some(0));
    assert!(!ov.is_deleted("/b.txt"));

    // Case 3: tombstoned path with a lingering host file must still fail O_RDONLY with ENOENT.
    ov.unlink("/lingering.txt").unwrap();
    assert!(ov.is_deleted("/lingering.txt"));
    fs::write(ov_dir.join("lingering.txt"), b"planted-lingering").unwrap();
    let err = ov
        .open_overlay_fd("/lingering.txt", libc::O_RDONLY)
        .unwrap_err();
    assert!(
        matches!(&err, OverlayError::Io(e) if e.kind() == io::ErrorKind::NotFound),
        "expected NotFound for tombstoned O_RDONLY, got {err}"
    );
}

/// Regression: CoW `backing_extent` fast path must honor `truncate < fi.size`
/// and `truncate > fi.size`, and must reject a growing mutable base file
/// (`ext.len > fi.size`) with `cow_length_mismatch` instead of silently truncating.
#[cfg(unix)]
#[test]
fn regression_cow_backing_extent_truncate_and_growing_base() {
    struct GrowingBase {
        inner: crate::FolderMountSource,
        reported_size: u64,
    }
    impl MountSource for GrowingBase {
        fn list(&self, path: &str) -> Option<ListResult> {
            self.inner.list(path)
        }
        fn list_mode(&self, path: &str) -> Option<ListModeResult> {
            self.inner.list_mode(path)
        }
        fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo> {
            let mut fi = self.inner.lookup(path, file_version)?;
            if fi.mode & ratarmount_core::S_IFMT == ratarmount_core::S_IFREG {
                fi.size = self.reported_size;
            }
            Some(fi)
        }
        fn open(
            &self,
            fi: &FileInfo,
            buffering: i32,
        ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
            self.inner.open(fi, buffering)
        }
        fn versions(&self, path: &str) -> u32 {
            self.inner.versions(path)
        }
        fn is_immutable(&self) -> bool {
            false
        }
        fn supports_backing_extents(&self) -> bool {
            self.inner.supports_backing_extents()
        }
        fn backing_extent(&self, fi: &FileInfo) -> Option<BackingExtent> {
            self.inner.backing_extent(fi)
        }
    }

    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    fs::create_dir(&base_dir).unwrap();
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    fs::write(base_dir.join("file.bin"), &payload).unwrap();
    let folder_base: Arc<dyn MountSource> =
        Arc::new(crate::FolderMountSource::new(&base_dir).unwrap());

    // 1. Truncate strictly below fi.size copies prefix via backing_extent.
    let ov_shrink =
        WriteOverlay::new_for_tests(folder_base.clone(), td.path().join("ov_shrink")).unwrap();
    ov_shrink.truncate("/file.bin", 100).unwrap();
    assert_eq!(
        fs::read(td.path().join("ov_shrink/file.bin")).unwrap(),
        &payload[..100]
    );

    // 2. Truncate above fi.size copies exact fi.size via backing_extent and zero-extends.
    let ov_extend = WriteOverlay::new_for_tests(folder_base, td.path().join("ov_extend")).unwrap();
    ov_extend.truncate("/file.bin", 1500).unwrap();
    let extended = fs::read(td.path().join("ov_extend/file.bin")).unwrap();
    assert_eq!(extended.len(), 1500);
    assert_eq!(&extended[..1024], &payload[..]);
    assert!(extended[1024..].iter().all(|&b| b == 0));

    // 3. Growing mutable base (lookup reports 512, actual backing_extent & file are 1024):
    //    both unpoliced and policed CoW must reject with cow_length_mismatch instead of
    //    silently truncating to 512.
    let growing: Arc<dyn MountSource> = Arc::new(GrowingBase {
        inner: crate::FolderMountSource::new(&base_dir).unwrap(),
        reported_size: 512,
    });
    let ov_unpoliced_dir = td.path().join("ov_growing_unpoliced");
    let ov_unpoliced = WriteOverlay::new_for_tests(growing.clone(), &ov_unpoliced_dir).unwrap();
    let err = ov_unpoliced.ensure_modifiable("/file.bin").unwrap_err();
    assert!(
        err.to_string().contains("copy-on-write"),
        "expected cow_length_mismatch error, got {err}"
    );
    assert!(!ov_unpoliced_dir.join("file.bin").exists());

    // Extending above stale fi.size also rejects growing base.
    let err = ov_unpoliced.truncate("/file.bin", 1500).unwrap_err();
    assert!(
        err.to_string().contains("copy-on-write"),
        "expected cow_length_mismatch on extending truncate, got {err}"
    );
    assert!(!ov_unpoliced_dir.join("file.bin").exists());

    // Truncating strictly below stale fi.size succeeds with exact prefix.
    ov_unpoliced.truncate("/file.bin", 200).unwrap();
    assert_eq!(
        fs::read(ov_unpoliced_dir.join("file.bin")).unwrap(),
        &payload[..200]
    );

    // Policed (`copy_with_reservation`) also rejects growing mutable base.
    let ov_policed_dir = td.path().join("ov_growing_policed");
    let mut ov_policed = WriteOverlay::new_for_tests(growing, &ov_policed_dir).unwrap();
    let quota =
        Arc::new(crate::OverlayQuota::new(&ov_policed_dir, Some(1024 * 1024), Some(100)).unwrap());
    ov_policed.set_policy(Some(quota));
    let err = ov_policed.ensure_modifiable("/file.bin").unwrap_err();
    assert!(
        err.to_string().contains("copy-on-write"),
        "expected cow_length_mismatch in copy_with_reservation, got {err}"
    );
    assert!(!ov_policed_dir.join("file.bin").exists());
}

/// Regression: a second concurrent opener must fail on `BEGIN EXCLUSIVE`, and
/// in-memory caches (`tombstones`, `overlay_metadata`, `xattrs_cache`) must
/// never be loaded before the exclusive SQLite lock is acquired.
#[test]
fn regression_exclusive_lock_precedes_cache_load() {
    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/a.txt", b"alpha")]));

    // Seed an overlay with rows in files, overlay_metadata, and xattrs.
    {
        let ov = WriteOverlay::new_for_tests(base.clone(), &ov_dir).unwrap();
        ov.set_metadata(
            "/a.txt",
            &OverlayMetadata {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();
        ov.set_xattr("/a.txt", "user.k", b"v", 0).unwrap();
        ov.unlink("/a.txt").unwrap();
    }

    // (1) While a first `WriteOverlay` holds `LOCKING_MODE = EXCLUSIVE`, a second
    //     opener must fail without loading any in-memory caches.
    let first = WriteOverlay::new_for_tests(base.clone(), &ov_dir).unwrap();
    CACHE_LOAD_COUNT.set(0);
    let err = WriteOverlay::new_for_tests(base.clone(), &ov_dir)
        .err()
        .expect("second concurrent WriteOverlay must fail");
    assert!(
        err.to_string().to_lowercase().contains("locked")
            || err.to_string().to_lowercase().contains("busy"),
        "expected SQLite lock error, got {err}"
    );
    assert_eq!(
        CACHE_LOAD_COUNT.get(),
        0,
        "caches must not be populated before exclusive DB lock is acquired"
    );
    drop(first);

    // (2) Even when another connection only holds a SHARED read lock (so the
    //     pre-transaction `sqlite_master` probe succeeds), `BEGIN EXCLUSIVE`
    //     must reject the open BEFORE any cache loader executes.
    let reader = Connection::open(ov_dir.join(HIDDEN_DB)).unwrap();
    reader.busy_timeout(Duration::ZERO).unwrap();
    reader.execute_batch("BEGIN DEFERRED;").unwrap();
    let _probe: i64 = reader
        .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
        .unwrap();
    CACHE_LOAD_COUNT.set(0);
    let err = WriteOverlay::new_for_tests(base.clone(), &ov_dir)
        .err()
        .expect("opener must fail BEGIN EXCLUSIVE while SHARED reader holds DB");
    assert!(
        err.to_string().to_lowercase().contains("locked")
            || err.to_string().to_lowercase().contains("busy"),
        "expected SQLite lock error on BEGIN EXCLUSIVE, got {err}"
    );
    assert_eq!(
        CACHE_LOAD_COUNT.get(),
        0,
        "caches must not be loaded when BEGIN EXCLUSIVE fails"
    );
    drop(reader);

    // (3) Once the blocking lock releases, opening succeeds and loads caches once.
    CACHE_LOAD_COUNT.set(0);
    let reopened = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();
    assert_eq!(CACHE_LOAD_COUNT.get(), 1);
    assert!(reopened.is_deleted("/a.txt"));
}

/// Regression: after a deterministic seeded sequence of mixed overlay mutations
/// (create, write, rename file/dir, delete-then-recreate, chmod/metadata, xattr
/// set/overwrite/reset/remove), a full dump of all three in-memory caches must
/// exactly equal both SQLite tables and a freshly reopened `WriteOverlay`.
#[cfg(unix)]
#[test]
fn regression_overlay_caches_match_db_after_randomized_ops() {
    use std::os::fd::FromRawFd;

    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    let ov_dir = td.path().join("ov");
    fs::create_dir_all(base_dir.join("d0")).unwrap();
    for i in 0..6 {
        fs::write(base_dir.join(format!("b{i}")), format!("base-{i}\n")).unwrap();
    }
    fs::write(base_dir.join("d0/f0"), b"dir-file-0\n").unwrap();
    fs::write(base_dir.join("d0/f1"), b"dir-file-1\n").unwrap();
    let base: Arc<dyn MountSource> = Arc::new(crate::FolderMountSource::new(&base_dir).unwrap());
    let ov = WriteOverlay::new_for_tests(base.clone(), &ov_dir).unwrap();

    let file_pool = [
        "/b0", "/b1", "/b2", "/b3", "/b4", "/b5", "/d0/f0", "/d0/f1", "/o0", "/o1", "/o2", "/o3",
        "/o4", "/o5",
    ];
    let xattr_keys = ["user.a", "user.b", "user.c"];
    let mut rng: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u64 = || -> u64 {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        rng
    };

    // Exercise directory creation, chmod, rename-of-file-inside-dir, and rmdir as well.
    ov.mkdir("/sub_a", 0o755).unwrap();
    ov.set_metadata(
        "/sub_a",
        &OverlayMetadata {
            mode: Some(0o750),
            mtime: Some(1_700_000_010.0),
            ..Default::default()
        },
    )
    .unwrap();
    let fd = ov.create_file("/sub_a/inside", 0o644).unwrap();
    ov.close_overlay_fd(fd);
    ov.set_xattr("/sub_a/inside", "user.dir", b"in", 0).unwrap();
    ov.rename("/sub_a/inside", "/o5").unwrap();
    ov.rmdir("/sub_a").unwrap();
    // Directory rename attempt (overlay returns EISDIR / error cleanly without corrupting caches).
    ov.mkdir("/sub_b", 0o755).unwrap();
    let _ = ov.rename("/sub_b", "/sub_c");

    for step in 0..220usize {
        let p = file_pool[(next_u64() as usize) % file_pool.len()];
        let q = file_pool[(next_u64() as usize) % file_pool.len()];
        let k = xattr_keys[(next_u64() as usize) % xattr_keys.len()];
        match (next_u64() % 9) as u8 {
            0 => {
                // Create + write.
                if let Ok(fd) = ov.create_file(p, 0o644) {
                    let f = unsafe { File::from_raw_fd(fd) };
                    let _ = ov.write_at(&f, p, 0, format!("step-{step}").as_bytes());
                    ov.finish_owned_write_fd(f);
                }
            }
            1 => {
                // Open O_RDWR | O_CREAT | O_TRUNC + write.
                if let Ok(fd) = ov.open_overlay_fd(p, libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC)
                {
                    let f = unsafe { File::from_raw_fd(fd) };
                    let _ = ov.write_at(&f, p, 0, format!("trunc-{step}").as_bytes());
                    ov.finish_owned_write_fd(f);
                }
            }
            2 => {
                // Rename file p -> q (including overwrites & base files).
                if p != q {
                    let _ = ov.rename(p, q);
                }
            }
            3 => {
                // Delete-then-recreate cycle (exercises tombstone + xattrs reset sentinel + ClearDeleted/Present).
                let _ = ov.unlink(p);
                if (next_u64() & 1) == 0 {
                    if let Ok(fd) = ov.create_file(p, 0o640) {
                        ov.close_overlay_fd(fd);
                    }
                }
            }
            4 => {
                // Chmod / metadata update.
                let mode = if step % 2 == 0 { 0o600 } else { 0o751 };
                let _ = ov.set_metadata(
                    p,
                    &OverlayMetadata {
                        mode: Some(mode),
                        mtime: Some(1_700_000_000.0 + step as f64),
                        atime: Some(1_700_001_000.0 + step as f64),
                        ..Default::default()
                    },
                );
            }
            5 => {
                // Xattr set or overwrite.
                let val = format!("val-{step}");
                let _ = ov.set_xattr(p, k, val.as_bytes(), 0);
            }
            6 => {
                // Xattr remove.
                let _ = ov.remove_xattr(p, k);
            }
            7 => {
                // Unlink alone.
                let _ = ov.unlink(p);
            }
            _ => {
                // Read-only open + lookup + list_dirents.
                if let Ok(fd) = ov.open_overlay_fd(p, libc::O_RDONLY) {
                    ov.close_overlay_fd(fd);
                }
                let _ = ov.lookup(p, 0);
                let _ = ov.list_dirents("/");
            }
        }
    }

    type MetaTuple = (
        Option<u32>,
        Option<u32>,
        Option<u32>,
        Option<f64>,
        Option<f64>,
    );
    let dump_meta = |m: &HashMap<String, OverlayMetadata>| -> BTreeMap<String, MetaTuple> {
        m.iter()
            .map(|(k, v)| (k.clone(), (v.mode, v.uid, v.gid, v.atime, v.mtime)))
            .collect()
    };

    let mem_tombstones = ov.load_tombstone_paths();
    let mem_meta = dump_meta(&ov.overlay_metadata.read().unwrap());
    let mem_xattrs = ov.xattrs_cache.read().unwrap().clone();

    let (db_tombstones, db_meta, db_xattrs) = {
        let db = ov.db.lock().unwrap();
        (
            tombstone_set_from_conn(&db).unwrap(),
            dump_meta(&overlay_metadata_from_conn(&db).unwrap()),
            xattrs_cache_from_conn(&db).unwrap(),
        )
    };
    assert_eq!(mem_tombstones, db_tombstones, "tombstones diverged from DB");
    assert_eq!(mem_meta, db_meta, "overlay_metadata diverged from DB");
    assert_eq!(mem_xattrs, db_xattrs, "xattrs_cache diverged from DB");

    let mut before_views = Vec::new();
    for p in file_pool
        .iter()
        .chain(&["/sub_a", "/sub_b", "/sub_c", "/d0"])
    {
        before_views.push((
            *p,
            ov.is_deleted(p),
            ov.lookup(p, 0).map(|fi| (fi.mode, fi.size, fi.mtime)),
            ov.xattrs_for_path(p).ok(),
        ));
    }
    drop(ov);

    let reopened = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();
    assert_eq!(
        reopened.load_tombstone_paths(),
        mem_tombstones,
        "reopened tombstones mismatch"
    );
    assert_eq!(
        dump_meta(&reopened.overlay_metadata.read().unwrap()),
        mem_meta,
        "reopened overlay_metadata mismatch"
    );
    assert_eq!(
        *reopened.xattrs_cache.read().unwrap(),
        mem_xattrs,
        "reopened xattrs_cache mismatch"
    );
    for (p, del, info, xattrs) in before_views {
        assert_eq!(reopened.is_deleted(p), del, "reopened is_deleted({p})");
        assert_eq!(
            reopened.lookup(p, 0).map(|fi| (fi.mode, fi.size, fi.mtime)),
            info,
            "reopened lookup({p})"
        );
        assert_eq!(
            reopened.xattrs_for_path(p).ok(),
            xattrs,
            "reopened xattrs_for_path({p})"
        );
    }
}

/// Regression: if clean-unmount `syncfs`/root sync fails when transitioning a
/// relaxed overlay back to `Full`, the error must propagate to the caller AND
/// the `relaxed_durability` dirty marker must remain intact in the overlay DB.
#[test]
fn regression_relaxed_cow_clean_unmount_sync_failure_keeps_marker() {
    let td = tempfile::tempdir().unwrap();
    let ov_dir = td.path().join("ov");
    let base = Arc::new(MemBase::with(&[("/big.txt", b"relaxed-cow-payload")]));
    let ov = WriteOverlay::new_for_tests(base, &ov_dir).unwrap();
    ov.set_durability(crate::OverlayDurability::Relaxed)
        .unwrap();
    assert_eq!(ov.durability(), crate::OverlayDurability::Relaxed);
    assert!(ov
        .meta_value(crate::relaxed_durability::RELAXED_DURABILITY_KEY)
        .unwrap()
        .is_some());

    // Perform a relaxed CoW (skips per-file sync_all).
    ov.ensure_modifiable("/big.txt").unwrap();
    assert_eq!(
        fs::read(ov_dir.join("big.txt")).unwrap(),
        b"relaxed-cow-payload"
    );

    // 1. Inject syncfs/root-sync failure on explicit clean transition to Full:
    //    error must propagate AND dirty marker must remain intact.
    FAIL_RELAXED_SYNCFS.set(true);
    let err = ov
        .set_durability(crate::OverlayDurability::Full)
        .unwrap_err();
    assert!(
        err.to_string().contains("injected relaxed syncfs failure"),
        "expected syncfs error to propagate, got {err}"
    );
    assert_eq!(
        ov.durability(),
        crate::OverlayDurability::Relaxed,
        "failed clean sync must leave overlay in Relaxed state"
    );
    assert!(
        ov.meta_value(crate::relaxed_durability::RELAXED_DURABILITY_KEY)
            .unwrap()
            .is_some(),
        "failed clean sync must keep relaxed_durability dirty marker in DB"
    );

    // 2. Clean recovery without failure injection: transitions to Full and clears marker.
    ov.set_durability(crate::OverlayDurability::Full).unwrap();
    assert_eq!(ov.durability(), crate::OverlayDurability::Full);
    assert!(ov
        .meta_value(crate::relaxed_durability::RELAXED_DURABILITY_KEY)
        .unwrap()
        .is_none());

    // 3. Re-enter Relaxed, inject failure on Drop (`finish_relaxed_durability`),
    //    and confirm the dirty marker stays persisted on disk without attempting
    //    to reopen (off Linux, `boot_id` is `unknown` and reopen intentionally
    //    fails closed until `fsck --repair`).
    ov.set_durability(crate::OverlayDurability::Relaxed)
        .unwrap();
    ov.unlink("/big.txt").unwrap();
    FAIL_RELAXED_SYNCFS.set(true);
    drop(ov);
    {
        let conn = Connection::open(ov_dir.join(HIDDEN_DB)).unwrap();
        let marker = crate::relaxed_durability::read_marker(&conn).unwrap();
        assert!(
            marker.is_some(),
            "failed Drop syncfs must keep relaxed_durability dirty marker on disk"
        );
    }
}
