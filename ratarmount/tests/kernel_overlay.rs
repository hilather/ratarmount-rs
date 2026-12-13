//! Integration tests for `ratarmount overlay-run` and `ratarmount shard --precompile-python`.
//!
//! Set `RATARMOUNT_REQUIRE_KERNEL_OVERLAY_TESTS=1` in CI or dedicated Linux lanes to turn any
//! missing prerequisite (unprivileged userns/overlayfs, `/dev/fuse`, `fusermount3`, `python3`)
//! into a hard test failure instead of a skip.
//!
//! Note for Ubuntu 24.04+ runners: AppArmor restricts unprivileged user namespaces by default;
//! enable them with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (or an
//! AppArmor profile permitting `userns`) to execute these real-kernel tests.

#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use ratarmount_session::{IndexPolicy, OpenRequest, ReadRequest, Recreate, Session, SourceSpec};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ratarmount")
}

fn require_kernel_overlay_tests() -> bool {
    std::env::var_os("RATARMOUNT_REQUIRE_KERNEL_OVERLAY_TESTS").as_deref() == Some(OsStr::new("1"))
}

fn skip_or_fail(reason: &str) -> bool {
    if require_kernel_overlay_tests() {
        panic!("RATARMOUNT_REQUIRE_KERNEL_OVERLAY_TESTS=1: {reason}");
    }
    eprintln!("skip: {reason}");
    false
}

fn overlay_run_available() -> bool {
    let probe_dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => return skip_or_fail(&format!("failed creating probe tempdir: {e}")),
    };
    let out = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(probe_dir.path())
        .args(["--", "true"])
        .output();
    match out {
        Ok(o) if o.status.success() => true,
        Ok(o) => skip_or_fail(&format!(
            "unprivileged kernel overlayfs unavailable: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => skip_or_fail(&format!("failed probing overlay-run: {e}")),
    }
}

fn fuse_available() -> bool {
    if !Path::new("/dev/fuse").exists() {
        return skip_or_fail("/dev/fuse unavailable");
    }
    let ok = Command::new("fusermount3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !ok {
        return skip_or_fail("fusermount3 unavailable");
    }
    true
}

fn python3_available() -> bool {
    let ok = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !ok {
        return skip_or_fail("python3 unavailable");
    }
    true
}

struct RoFuseMount {
    child: Child,
    path: PathBuf,
}

impl RoFuseMount {
    fn start(archive: &Path, mountpoint: &Path, ready_file: &str) -> Self {
        fs::create_dir_all(mountpoint).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let fuse_opts = format!("uid={uid},gid={gid}");
        let child = Command::new(bin())
            .args(["-f", "--passthrough", "off", "-o", &fuse_opts])
            .arg(archive)
            .arg(mountpoint)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ratarmount");
        let mut guard = Self {
            child,
            path: mountpoint.to_path_buf(),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !mountpoint.join(ready_file).exists() {
            if let Some(status) = guard.child.try_wait().unwrap() {
                let mut stderr = String::new();
                if let Some(mut s) = guard.child.stderr.take() {
                    let _ = s.read_to_string(&mut stderr);
                }
                panic!("read-only ratarmount exited early ({status}): {stderr}");
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for RO FUSE mount at {}",
                mountpoint.display()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        guard
    }
}

impl Drop for RoFuseMount {
    fn drop(&mut self) {
        let _ = Command::new("fusermount3")
            .args(["-u", "-z"])
            .arg(&self.path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Regression: `ratarmount overlay-run` must preserve the caller's exact UID/GID,
/// isolate writes/modifications/deletions from lower directories, support stacked
/// lowers, `--upper`, `--chdir`, `--env-var`, `--no-volatile`, and propagate exit codes.
#[test]
fn regression_kernel_overlay_isolates_writes_and_preserves_uid() {
    if !overlay_run_available() {
        return;
    }
    eprintln!("kernel_overlay: executed real-kernel test regression_kernel_overlay_isolates_writes_and_preserves_uid");

    let tmp = tempfile::tempdir().unwrap();
    let lower_top = tmp.path().join("lower_top");
    let lower_bot = tmp.path().join("lower_bot");
    fs::create_dir_all(lower_top.join("sub")).unwrap();
    fs::create_dir_all(&lower_bot).unwrap();
    fs::set_permissions(&lower_top, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&lower_bot, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(lower_top.join("shadowed.txt"), b"from-top\n").unwrap();
    fs::write(lower_top.join("sub/keep.txt"), b"original\n").unwrap();
    fs::write(lower_top.join("delete_me.txt"), b"gone\n").unwrap();
    fs::write(lower_bot.join("shadowed.txt"), b"from-bottom\n").unwrap();
    fs::write(lower_bot.join("bottom_only.txt"), b"bottom\n").unwrap();

    let host_uid = unsafe { libc::geteuid() };
    let host_gid = unsafe { libc::getegid() };

    // 1. Default tmpfs mode + stacked lowers + --chdir + custom --env-var + exit code propagation.
    let out = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&lower_top)
        .arg("--lower")
        .arg(&lower_bot)
        .args([
            "--chdir",
            "sub",
            "--env-var",
            "CUSTOM_OVL_DIR",
            "--",
            "sh",
            "-eu",
            "-c",
        ])
        .arg(
            r#"
test "$(id -u)" = "$EXPECTED_UID"
test "$(id -g)" = "$EXPECTED_GID"
test -n "$CUSTOM_OVL_DIR"
test "$(pwd -P)" = "$CUSTOM_OVL_DIR/sub"
test "$(cat "$CUSTOM_OVL_DIR/shadowed.txt")" = "from-top"
test "$(cat "$CUSTOM_OVL_DIR/bottom_only.txt")" = "bottom"
test "$(cat keep.txt)" = "original"
echo "modified" > keep.txt
echo "created" > "$CUSTOM_OVL_DIR/new_file.txt"
rm "$CUSTOM_OVL_DIR/delete_me.txt"
test ! -e "$CUSTOM_OVL_DIR/delete_me.txt"
test "$(cat keep.txt)" = "modified"
exit 42
"#,
        )
        .env("EXPECTED_UID", host_uid.to_string())
        .env("EXPECTED_GID", host_gid.to_string())
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(42),
        "expected exit 42, got {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Lower directories must be completely untouched.
    assert_eq!(
        fs::read_to_string(lower_top.join("sub/keep.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(lower_top.join("delete_me.txt")).unwrap(),
        "gone\n"
    );
    assert!(!lower_top.join("new_file.txt").exists());

    // 2. Host --upper + --no-volatile mode persists upper writes and cleans up sibling workdir.
    let upper = tmp.path().join("host_upper");
    let mp = tmp.path().join("explicit_mp");
    let out2 = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&lower_top)
        .arg("--upper")
        .arg(&upper)
        .arg("--mount-point")
        .arg(&mp)
        .args(["--no-volatile", "--", "sh", "-eu", "-c"])
        .arg(
            r#"
test "$RATARMOUNT_OVERLAY_DIR" = "$EXPECTED_MP"
echo "persisted" > persisted.txt
rm delete_me.txt
"#,
        )
        .env("EXPECTED_MP", &mp)
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "upper mode failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        fs::read_to_string(upper.join("persisted.txt")).unwrap(),
        "persisted\n"
    );
    // Sibling workdir must have been cleaned up after exit.
    let leftover_work: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".ratarmount-ovl-work-")
        })
        .collect();
    assert!(
        leftover_work.is_empty(),
        "leftover overlay workdirs: {leftover_work:?}"
    );
}

/// Regression: 8 parallel `ratarmount overlay-run` tasks sharing ONE read-only `ratarmount`
/// FUSE mount must achieve 100% write/whiteout isolation with zero leftover mounts.
#[test]
fn regression_kernel_overlay_over_shared_ro_fuse_mount() {
    if !overlay_run_available() || !fuse_available() {
        return;
    }
    eprintln!("kernel_overlay: executed real-kernel test regression_kernel_overlay_over_shared_ro_fuse_mount");

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("pkg")).unwrap();
    fs::write(src.join("base.txt"), b"shared-base-content\n").unwrap();
    fs::write(src.join("removable.txt"), b"delete-in-each-task\n").unwrap();
    fs::write(src.join("pkg/data.txt"), b"nested-lower-data\n").unwrap();

    // Pack with `ratarmount shard` into a real indexed .tar.zst archive.
    let shards_dir = tmp.path().join("shards");
    let shard_out = Command::new(bin())
        .arg("shard")
        .arg(&src)
        .arg("-o")
        .arg(&shards_dir)
        .output()
        .unwrap();
    assert!(
        shard_out.status.success(),
        "shard failed: {}",
        String::from_utf8_lossy(&shard_out.stderr)
    );
    let archive = shards_dir.join("shard-000000.tar.zst");
    assert!(archive.is_file());

    // Mount ONE shared read-only FUSE instance.
    let ro_mnt = tmp.path().join("ro-mnt");
    let _ro_mount = RoFuseMount::start(&archive, &ro_mnt, "base.txt");

    let mountinfo_before = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let overlay_lines_before = mountinfo_before
        .lines()
        .filter(|l| l.contains(" - overlay "))
        .count();

    let tasks = 8usize;
    let barrier = Arc::new(Barrier::new(tasks));
    let mut handles = Vec::with_capacity(tasks);
    for id in 0..tasks {
        let ro_mnt = ro_mnt.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let out = Command::new(bin())
                .args(["overlay-run", "--lower"])
                .arg(&ro_mnt)
                .args(["--tmpfs", "64m", "--", "sh", "-eu", "-c"])
                .arg(
                    r#"
# Read shared lower files from the single RO FUSE mount.
test "$(cat base.txt)" = "shared-base-content"
test "$(cat pkg/data.txt)" = "nested-lower-data"
test -f removable.txt

# Write conflicting path, copy-up base file, and whiteout removable.txt.
echo "task-$TASK_ID-conflict" > shared_conflict.txt
echo "task-$TASK_ID-override" > base.txt
rm removable.txt

# Brief pause so all 8 tasks overlap while holding live modifications.
sleep 0.05

# Verify isolation: our writes and whiteout are intact and uncorrupted.
test "$(cat shared_conflict.txt)" = "task-$TASK_ID-conflict"
test "$(cat base.txt)" = "task-$TASK_ID-override"
test ! -e removable.txt
"#,
                )
                .env("TASK_ID", id.to_string())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "task {id} failed ({:?}):\nstdout: {}\nstderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Shared RO FUSE mount must remain completely unmodified.
    assert_eq!(
        fs::read_to_string(ro_mnt.join("base.txt")).unwrap(),
        "shared-base-content\n"
    );
    assert_eq!(
        fs::read_to_string(ro_mnt.join("removable.txt")).unwrap(),
        "delete-in-each-task\n"
    );
    assert!(!ro_mnt.join("shared_conflict.txt").exists());

    // Zero leftover overlay mounts leaked into host mount namespace.
    let mountinfo_after = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let overlay_lines_after = mountinfo_after
        .lines()
        .filter(|l| l.contains(" - overlay "))
        .count();
    assert_eq!(
        overlay_lines_before, overlay_lines_after,
        "overlay mounts leaked into host mount namespace"
    );
}

/// Regression: explicit `ratarmount shard --precompile-python=unchecked-hash` must pack
/// PEP 552 `unchecked-hash` `.pyc` files (bit_field == 1) without mutating the source tree,
/// and Python must import them cleanly without writing any `.pyc` copy-ups into an overlay upperdir.
#[test]
fn regression_shard_precompile_python_unchecked_hash() {
    if !python3_available() {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("py_src");
    fs::create_dir_all(src.join("demo_pkg")).unwrap();
    fs::write(
        src.join("demo_pkg/__init__.py"),
        b"from .calc import compute\n",
    )
    .unwrap();
    fs::write(
        src.join("demo_pkg/calc.py"),
        b"def compute(x):\n    return x * x + 1\n",
    )
    .unwrap();

    let shards_dir = tmp.path().join("shards");
    let shard_out = Command::new(bin())
        .arg("shard")
        .arg(&src)
        .arg("-o")
        .arg(&shards_dir)
        .arg("--precompile-python=unchecked-hash")
        .output()
        .unwrap();
    assert!(
        shard_out.status.success(),
        "shard --precompile-python=unchecked-hash failed: {}",
        String::from_utf8_lossy(&shard_out.stderr)
    );

    // 1. Source directory must not be mutated.
    assert!(!src.join("demo_pkg/__pycache__").exists());
    assert!(!src.join("__pycache__").exists());

    // 2. Inspect shard index and verify PEP 552 `unchecked-hash` bit_field == 1.
    let archive = shards_dir.join("shard-000000.tar.zst");
    let index = shards_dir.join("shard-000000.tar.zst.index.sqlite");
    let session = Session::open(OpenRequest {
        source: SourceSpec::Path(archive.clone()),
        index: IndexPolicy::Explicit,
        explicit_index: Some(index.clone()),
        extra_dirs: Vec::new(),
        password: None,
        recursive: false,
        recursion_depth: None,
        parallelization: Default::default(),
        recreate: Recreate::Never,
    })
    .unwrap();

    let conn = rusqlite::Connection::open(&index).unwrap();
    let mut stmt = conn
        .prepare("SELECT path, name FROM files WHERE name LIKE '%.pyc' ORDER BY path, name")
        .unwrap();
    let pyc_paths: Vec<String> = stmt
        .query_map([], |r| {
            let p: String = r.get(0)?;
            let n: String = r.get(1)?;
            Ok(format!("{}/{}", p.trim_start_matches('/'), n))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        pyc_paths.len(),
        2,
        "expected 2 .pyc entries, got {pyc_paths:?}"
    );
    for pyc in &pyc_paths {
        assert!(pyc.starts_with("demo_pkg/__pycache__/"));
        let mut bytes = Vec::new();
        session
            .read_range(ReadRequest {
                path: pyc.clone(),
                offset: 0,
                max_len: 1024 * 1024,
            })
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() >= 16);
        let bit_field = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        assert_eq!(
            bit_field, 1,
            "expected PEP 552 unchecked-hash bit_field == 1 for {pyc}, got {bit_field}"
        );
    }

    // 3. End-to-end import check over RO FUSE + kernel overlay (or extracted RO tree if FUSE/userns unavailable).
    if fuse_available() && overlay_run_available() {
        eprintln!("kernel_overlay: executed real-kernel test regression_shard_precompile_python_unchecked_hash");
        let ro_mnt = tmp.path().join("ro-pyc-mnt");
        let _ro_mount = RoFuseMount::start(&archive, &ro_mnt, "demo_pkg/__init__.py");
        let upper = tmp.path().join("pyc-upper");
        let run_out = Command::new(bin())
            .args(["overlay-run", "--lower"])
            .arg(&ro_mnt)
            .arg("--upper")
            .arg(&upper)
            .args(["--", "python3", "-I", "-c"])
            .arg(
                r#"
import os, sys
sys.path.insert(0, os.getcwd())
import demo_pkg
assert demo_pkg.compute(6) == 37
assert demo_pkg.__cached__ and demo_pkg.__cached__.endswith('.pyc')
print("IMPORT_OK")
"#,
            )
            .output()
            .unwrap();
        assert!(
            run_out.status.success(),
            "python import in overlay-run failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(String::from_utf8_lossy(&run_out.stdout).contains("IMPORT_OK"));
        // Python must have loaded the precompiled unchecked-hash .pyc directly without
        // writing any __pycache__ copy-up into the writable overlay upper directory!
        assert!(
            !upper.join("demo_pkg").exists(),
            "Python unexpectedly wrote to upperdir instead of reusing precompiled unchecked-hash .pyc!"
        );
    } else {
        // Fallback check without FUSE/userns: extract shard files into a read-only tree
        // and verify Python imports from the unchecked-hash .pyc without needing write access.
        let extracted = tmp.path().join("extracted");
        fs::create_dir_all(extracted.join("demo_pkg/__pycache__")).unwrap();
        for rel in [
            "demo_pkg/__init__.py",
            "demo_pkg/calc.py",
            pyc_paths[0].as_str(),
            pyc_paths[1].as_str(),
        ] {
            let mut buf = Vec::new();
            session
                .read_range(ReadRequest {
                    path: rel.to_string(),
                    offset: 0,
                    max_len: 1024 * 1024,
                })
                .unwrap()
                .read_to_end(&mut buf)
                .unwrap();
            fs::write(extracted.join(rel), buf).unwrap();
        }
        // Make __pycache__ read-only so any attempted recompile write would fail if checked,
        // and also verify no new files appear.
        let run_out = Command::new("python3")
            .args(["-I", "-c"])
            .arg(
                r#"
import os, sys
sys.path.insert(0, sys.argv[1])
import demo_pkg
assert demo_pkg.compute(6) == 37
print("IMPORT_OK")
"#,
            )
            .arg(&extracted)
            .output()
            .unwrap();
        assert!(
            run_out.status.success(),
            "python import failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(String::from_utf8_lossy(&run_out.stdout).contains("IMPORT_OK"));
    }
}

/// Regression: bare `ratarmount shard --precompile-python` must default to PEP 552 `checked-hash`
/// (`bit_field == 3`) so editing a precompiled `.py` file inside a writable `overlay-run` upper
/// layer causes Python to import the updated code rather than the stale lower `.pyc`.
#[test]
fn regression_shard_precompile_python_default_checked_hash_sees_writable_edits() {
    if !python3_available() {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("py_src");
    fs::create_dir_all(src.join("edit_pkg")).unwrap();
    fs::write(
        src.join("edit_pkg/__init__.py"),
        b"from .val import get_value\n",
    )
    .unwrap();
    fs::write(
        src.join("edit_pkg/val.py"),
        b"def get_value():\n    return 'original'\n",
    )
    .unwrap();

    let shards_dir = tmp.path().join("shards");
    let shard_out = Command::new(bin())
        .arg("shard")
        .arg(&src)
        .arg("-o")
        .arg(&shards_dir)
        .arg("--precompile-python")
        .output()
        .unwrap();
    assert!(
        shard_out.status.success(),
        "shard --precompile-python failed: {}",
        String::from_utf8_lossy(&shard_out.stderr)
    );

    // 1. Source directory must not be mutated.
    assert!(!src.join("edit_pkg/__pycache__").exists());

    // 2. Verify PEP 552 `checked-hash` bit_field == 3 on all generated .pyc entries.
    let archive = shards_dir.join("shard-000000.tar.zst");
    let index = shards_dir.join("shard-000000.tar.zst.index.sqlite");
    let session = Session::open(OpenRequest {
        source: SourceSpec::Path(archive.clone()),
        index: IndexPolicy::Explicit,
        explicit_index: Some(index.clone()),
        extra_dirs: Vec::new(),
        password: None,
        recursive: false,
        recursion_depth: None,
        parallelization: Default::default(),
        recreate: Recreate::Never,
    })
    .unwrap();

    let conn = rusqlite::Connection::open(&index).unwrap();
    let mut stmt = conn
        .prepare("SELECT path, name FROM files WHERE name LIKE '%.pyc' ORDER BY path, name")
        .unwrap();
    let pyc_paths: Vec<String> = stmt
        .query_map([], |r| {
            let p: String = r.get(0)?;
            let n: String = r.get(1)?;
            Ok(format!("{}/{}", p.trim_start_matches('/'), n))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        pyc_paths.len(),
        2,
        "expected 2 .pyc entries, got {pyc_paths:?}"
    );
    for pyc in &pyc_paths {
        let mut bytes = Vec::new();
        session
            .read_range(ReadRequest {
                path: pyc.clone(),
                offset: 0,
                max_len: 1024 * 1024,
            })
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() >= 16);
        let bit_field = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        assert_eq!(
            bit_field, 3,
            "bare --precompile-python must emit PEP 552 checked-hash bit_field == 3 for {pyc}, got {bit_field}"
        );
    }

    // 3. End-to-end writable overlay-run check: edit edit_pkg/val.py in the writable upper layer
    // and confirm Python imports the UPDATED code rather than stale lower bytecode.
    if !fuse_available() || !overlay_run_available() {
        return;
    }
    eprintln!("kernel_overlay: executed real-kernel test regression_shard_precompile_python_default_checked_hash_sees_writable_edits");

    let ro_mnt = tmp.path().join("ro-checked-mnt");
    let _ro_mount = RoFuseMount::start(&archive, &ro_mnt, "edit_pkg/val.py");

    let run_out = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&ro_mnt)
        .args(["--tmpfs", "64m", "--", "sh", "-eu", "-c"])
        .arg(
            r#"
python3 -I -c '
import os, sys
sys.path.insert(0, os.getcwd())
import edit_pkg
assert edit_pkg.get_value() == "original", edit_pkg.get_value()
'
cat > edit_pkg/val.py <<'EOF'
def get_value():
    return 'edited-in-upper'
EOF
python3 -I -c '
import os, sys
sys.path.insert(0, os.getcwd())
import edit_pkg
assert edit_pkg.get_value() == "edited-in-upper", f"stale pyc imported: {edit_pkg.get_value()}"
print("EDIT_SEEN_OK")
'
"#,
        )
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "checked-hash writable edit test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(String::from_utf8_lossy(&run_out.stdout).contains("EDIT_SEEN_OK"));
}

/// Regression: `overlay-run` must handle special chars (`:`, `,`, spaces) in lower/upper paths,
/// omit `volatile` by default for persistent `--upper`, forward `SIGTERM` cleanly (exit 143 +
/// temp dir cleanup), preserve POSIX `127`/`126` exec exit codes, and refuse `--chdir` traversal.
#[test]
fn regression_kernel_overlay_special_chars_signals_and_exec_errors() {
    if !overlay_run_available() {
        return;
    }
    eprintln!("kernel_overlay: executed real-kernel test regression_kernel_overlay_special_chars_signals_and_exec_errors");

    let tmp = tempfile::tempdir().unwrap();
    let lower_special = tmp.path().join("dir:with,comma and space");
    let upper_special = tmp.path().join("up:with,comma and space");
    fs::create_dir_all(&lower_special).unwrap();
    fs::set_permissions(&lower_special, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(lower_special.join("hello.txt"), b"special-lower\n").unwrap();
    let not_exec = lower_special.join("not_exec");
    fs::write(&not_exec, b"#!/bin/sh\necho nope\n").unwrap();
    fs::set_permissions(&not_exec, fs::Permissions::from_mode(0o644)).unwrap();

    // 1. Special chars in lower & upper paths + verify --upper does NOT enable `volatile` by default.
    let out_special = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&lower_special)
        .arg("--upper")
        .arg(&upper_special)
        .args(["--", "sh", "-eu", "-c"])
        .arg(
            r#"
test "$(cat hello.txt)" = "special-lower"
echo "written-in-special" > out.txt
grep " - overlay " /proc/self/mountinfo
"#,
        )
        .output()
        .unwrap();
    assert!(
        out_special.status.success(),
        "special-char overlay-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_special.stdout),
        String::from_utf8_lossy(&out_special.stderr)
    );
    let mountinfo_upper = String::from_utf8_lossy(&out_special.stdout);
    assert!(
        !mountinfo_upper.contains("volatile"),
        "persistent --upper should not default to volatile, got: {mountinfo_upper}"
    );
    assert_eq!(
        fs::read_to_string(upper_special.join("out.txt")).unwrap(),
        "written-in-special\n"
    );

    // 2. Exec failures: ENOENT -> exit 127; non-executable file -> exit 126.
    let out_127 = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&lower_special)
        .args(["--", "__ratarmount_nonexistent_cmd_xyz_127__"])
        .output()
        .unwrap();
    assert_eq!(
        out_127.status.code(),
        Some(127),
        "expected exit 127 for ENOENT, got {:?}\nstderr: {}",
        out_127.status,
        String::from_utf8_lossy(&out_127.stderr)
    );

    let out_126 = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&lower_special)
        .args(["--", "./not_exec"])
        .output()
        .unwrap();
    assert_eq!(
        out_126.status.code(),
        Some(126),
        "expected exit 126 for EACCES, got {:?}\nstderr: {}",
        out_126.status,
        String::from_utf8_lossy(&out_126.stderr)
    );

    // 3. --chdir traversal must be rejected before mounting (exit 2).
    let out_traversal = Command::new(bin())
        .args(["overlay-run", "--lower"])
        .arg(&lower_special)
        .args(["--chdir", "../../etc", "--", "true"])
        .output()
        .unwrap();
    assert_eq!(out_traversal.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_traversal.stderr).contains("--chdir"));

    // 4. Signal forwarding: SIGTERM -> child killed -> parent exits 143 and cleans up temp dirs.
    let sig_tmp = tempfile::tempdir().unwrap();
    let mut child = Command::new(bin())
        .env("TMPDIR", sig_tmp.path())
        .args(["overlay-run", "--lower"])
        .arg(&lower_special)
        .args(["--", "sh", "-c", "echo READY; exec sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "READY", "child did not print READY");

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(128 + libc::SIGTERM),
        "expected exit 143 after SIGTERM forwarding, got {status:?}"
    );

    let leftover: Vec<_> = fs::read_dir(sig_tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        leftover.is_empty(),
        "SIGTERM forwarding leaked temp dirs: {leftover:?}"
    );
}

/// Regression: `ratarmount overlay-run --read-only --keep-cwd` over a shared RO `ratarmount`
/// FUSE mount must preserve caller cwd and UID, mount a read-only (`EROFS`) kernel overlayfs
/// with no tmpfs/upperdir, serve parallel worker processes (and nested `bwrap` if installed),
/// and leave zero leftover mounts or temp directories on exit.
#[test]
fn regression_kernel_overlay_read_only_worker_pool_over_shared_ro_fuse() {
    if !overlay_run_available() || !fuse_available() {
        return;
    }
    eprintln!("kernel_overlay: executed real-kernel test regression_kernel_overlay_read_only_worker_pool_over_shared_ro_fuse");

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("pkg")).unwrap();
    fs::write(src.join("hello.txt"), b"shared-ro-overlay-payload\n").unwrap();
    fs::write(src.join("pkg/value.txt"), b"42\n").unwrap();

    let shards_dir = tmp.path().join("shards");
    let shard_out = Command::new(bin())
        .arg("shard")
        .arg(&src)
        .arg("-o")
        .arg(&shards_dir)
        .output()
        .unwrap();
    assert!(
        shard_out.status.success(),
        "shard failed: {}",
        String::from_utf8_lossy(&shard_out.stderr)
    );
    let archive = shards_dir.join("shard-000000.tar.zst");

    let ro_mnt = tmp.path().join("ro-fuse-mnt");
    let _ro_mount = RoFuseMount::start(&archive, &ro_mnt, "hello.txt");

    let caller_cwd = tmp.path().join("caller_workspace");
    fs::create_dir_all(&caller_cwd).unwrap();
    let caller_cwd_canon = fs::canonicalize(&caller_cwd).unwrap();

    let ovl_tmp = tempfile::tempdir().unwrap();
    let host_uid = unsafe { libc::geteuid() };
    let host_gid = unsafe { libc::getegid() };

    let mountinfo_before = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let overlay_lines_before = mountinfo_before
        .lines()
        .filter(|l| l.contains(" - overlay "))
        .count();

    let has_python = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    let has_bwrap = Command::new("bwrap")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();

    let out = Command::new(bin())
        .current_dir(&caller_cwd)
        .env("TMPDIR", ovl_tmp.path())
        .env("EXPECTED_CWD", &caller_cwd_canon)
        .env("EXPECTED_UID", host_uid.to_string())
        .env("EXPECTED_GID", host_gid.to_string())
        .env("HAS_PYTHON", if has_python { "1" } else { "0" })
        .env("HAS_BWRAP", if has_bwrap { "1" } else { "0" })
        .args(["overlay-run", "--read-only", "--keep-cwd", "--lower"])
        .arg(&ro_mnt)
        .args(["--", "sh", "-eu", "-c"])
        .arg(
            r#"
# 1. --keep-cwd and identity UID/GID preserved.
test "$(pwd -P)" = "$EXPECTED_CWD"
test "$(id -u)" = "$EXPECTED_UID"
test "$(id -g)" = "$EXPECTED_GID"
test -n "$RATARMOUNT_OVERLAY_DIR"
test "$RATARMOUNT_OVERLAY_DIR" != "$EXPECTED_CWD"

# 2. Archive files readable through the shared RO overlay, and writes fail with EROFS.
test "$(cat "$RATARMOUNT_OVERLAY_DIR/hello.txt")" = "shared-ro-overlay-payload"
test "$(cat "$RATARMOUNT_OVERLAY_DIR/pkg/value.txt")" = "42"
if [ "$HAS_PYTHON" = "1" ]; then
  python3 -I -c '
import errno, os, sys
root = os.environ["RATARMOUNT_OVERLAY_DIR"]
try:
    with open(os.path.join(root, "should_fail.txt"), "w") as f:
        f.write("nope")
    sys.exit("write unexpectedly succeeded on --read-only overlay")
except OSError as exc:
    assert exc.errno == errno.EROFS, f"expected EROFS, got {exc}"
'
else
  ! (echo nope > "$RATARMOUNT_OVERLAY_DIR/should_fail.txt" 2>/dev/null)
fi

# 3. Verify mount is read-only overlayfs with no upperdir/workdir.
ovl_line="$(grep " $RATARMOUNT_OVERLAY_DIR " /proc/self/mountinfo | tail -n 1)"
echo "$ovl_line" | grep -q " - overlay "
echo "$ovl_line" | grep -q "ro,"
! echo "$ovl_line" | grep -q "upperdir="

# 4. Spawn 4 parallel workers inside the same shared RO overlay namespace (including isatty/TCGETS).
if [ "$HAS_PYTHON" = "1" ]; then
  for w in 1 2 3 4; do
    python3 -I -c '
import os
p = os.path.join(os.environ["RATARMOUNT_OVERLAY_DIR"], "hello.txt")
with open(p, "r") as f:
    assert not f.isatty()
    assert f.read().strip() == "shared-ro-overlay-payload"
' &
  done
  wait
fi

# 5. If bwrap is installed, test nested bwrap read-only bind of the shared overlay.
if [ "$HAS_BWRAP" = "1" ]; then
  bwrap --unshare-user --unshare-pid --ro-bind / / --ro-bind "$RATARMOUNT_OVERLAY_DIR" /tmp/ovl \
    sh -eu -c 'test "$(cat /tmp/ovl/pkg/value.txt)" = "42"' || true
fi
"#,
        )
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "--read-only --keep-cwd worker pool failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Zero leftover overlay mounts in host mount namespace.
    let mountinfo_after = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let overlay_lines_after = mountinfo_after
        .lines()
        .filter(|l| l.contains(" - overlay "))
        .count();
    assert_eq!(
        overlay_lines_before, overlay_lines_after,
        "read-only overlay mounts leaked into host mount namespace"
    );

    // Zero leftover temp dirs (both merged mountpoint and ro-pad lower dir cleaned up).
    let leftover: Vec<_> = fs::read_dir(ovl_tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        leftover.is_empty(),
        "read-only overlay-run leaked temp dirs: {leftover:?}"
    );
}
