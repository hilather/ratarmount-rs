use super::*;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

fn test_dir() -> tempfile::TempDir {
    // macOS's default temp path can include the system /var symlink.
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn fixture(path: &Path) -> (Repository, Oid, Oid, Oid) {
    let repo = Repository::init(path).unwrap();
    let initial = repo.blob(b"before\n").unwrap();
    let fix_blob = repo.blob(b"secret future fix\n").unwrap();
    let mut nested = repo.treebuilder(None).unwrap();
    nested.insert("code.txt", initial, 0o100644).unwrap();
    let subtree = nested.write().unwrap();
    let mut builder = repo.treebuilder(None).unwrap();
    builder.insert("code.txt", initial, 0o100644).unwrap();
    builder.insert("sub", subtree, 0o040000).unwrap();
    builder
        .insert("run", repo.blob(b"#!/bin/sh\n").unwrap(), 0o100755)
        .unwrap();
    #[cfg(unix)]
    builder
        .insert("link", repo.blob(b"code.txt").unwrap(), 0o120000)
        .unwrap();
    let first_tree = repo.find_tree(builder.write().unwrap()).unwrap();
    let sig = git2::Signature::new(
        "source",
        "source@example.test",
        &git2::Time::new(1_600_000_000, 60),
    )
    .unwrap();
    let first = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            "private original message",
            &first_tree,
            &[],
        )
        .unwrap();
    builder.insert("fix.txt", fix_blob, 0o100644).unwrap();
    let fix_tree = repo.find_tree(builder.write().unwrap()).unwrap();
    let second = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            "future fix",
            &fix_tree,
            &[&repo.find_commit(first).unwrap()],
        )
        .unwrap();
    drop((builder, nested, first_tree, fix_tree));
    (repo, first, second, fix_blob)
}

fn materialize(source: &dyn MountSource, vpath: &str, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in source.list_dirents(vpath).unwrap() {
        let path = format!("{}/{name}", vpath.trim_end_matches('/'), name = entry.name);
        let fi = source.lookup(&path, 0).unwrap();
        let target = destination.join(entry.name);
        match fi.mode & ratarmount_core::S_IFMT {
            ratarmount_core::S_IFDIR => materialize(source, &path, &target),
            #[cfg(unix)]
            ratarmount_core::S_IFLNK => std::os::unix::fs::symlink(&fi.linkname, target).unwrap(),
            _ => {
                let mut file = fs::File::create(&target).unwrap();
                io::copy(&mut source.open(&fi, 0).unwrap(), &mut file).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(fs::Permissions::from_mode(fi.mode & 0o777))
                        .unwrap();
                }
                let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(fi.mtime);
                file.set_modified(time).unwrap();
            }
        }
    }
}

/// Regression: a misspelled explicit ref silently mounted HEAD, exposing a later fix.
#[test]
fn regression_bad_ref_does_not_fall_back_to_head() {
    let dir = test_dir();
    let (repo, first, second, _) = fixture(dir.path());
    let src = GitMountSource::open(dir.path(), Some(&first.to_string())).unwrap();
    assert_eq!(src.resolved_commit(), first);
    assert!(src.lookup("/fix.txt", 0).is_none());
    assert!(src.lookup("/code.txt", 0).is_some());
    assert_eq!(
        src.get_xattr(&src.lookup("/", 0).unwrap(), COMMIT_XATTR),
        Some(first.to_string().into_bytes())
    );
    let error = GitMountSource::open(dir.path(), Some("missing-ref"))
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("cannot resolve git ref \"missing-ref\""),
        "{error}"
    );
    repo.set_head_detached(second).unwrap();
    assert_eq!(
        GitMountSource::open(dir.path(), None)
            .unwrap()
            .resolved_commit(),
        second
    );
    repo.set_head_detached(first).unwrap();
    assert_eq!(
        GitMountSource::open(dir.path(), None)
            .unwrap()
            .resolved_commit(),
        first
    );
}

/// Regression: inline ref parsing must preserve literal @ paths and reflog syntax.
#[test]
fn regression_inline_ref_preserves_literal_at_paths() {
    let dir = test_dir();
    let path = dir.path().join("repo@name.git");
    let (_, first, _, _) = fixture(&path);
    assert!(split_inline_reference(&path).is_none());
    let inline = PathBuf::from(format!("{}@{first}", path.display()));
    assert_eq!(
        split_inline_reference(&inline),
        Some((path.clone(), first.to_string()))
    );
    let inline = PathBuf::from(format!("{}@HEAD@{{0}}", path.display()));
    assert_eq!(
        split_inline_reference(&inline),
        Some((path, "HEAD@{0}".into()))
    );
}

/// Regression: synthetic Git must never copy future/history objects, refs or config.
#[test]
fn regression_synthetic_head_excludes_future_objects() {
    let dir = test_dir();
    let (repo, first, second, fix_blob) = fixture(&dir.path().join("source"));
    repo.remote("origin", "https://example.invalid/private")
        .unwrap();
    repo.tag_lightweight("future", &repo.find_object(second, None).unwrap(), false)
        .unwrap();
    let cache = dir.path().join("cache");
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);
    let synthetic = Repository::open(copy.join(".git")).unwrap();
    let head = synthetic.head().unwrap().peel_to_commit().unwrap();
    assert_eq!(head.parent_count(), 0);
    assert_eq!(head.author().name(), Some("ratarmount"));
    assert_eq!(head.committer().when().seconds(), 1_600_000_000);
    assert_eq!(head.committer().when().offset_minutes(), 0);
    assert_eq!(head.message(), Some("Synthetic sandbox HEAD\n"));
    assert_eq!(head.tree_id(), repo.find_commit(first).unwrap().tree_id());
    let odb = synthetic.odb().unwrap();
    let mut actual = BTreeSet::new();
    odb.foreach(|oid| {
        actual.insert(*oid);
        true
    })
    .unwrap();
    let mut expected = BTreeSet::from([head.id()]);
    fn walk(repo: &Repository, oid: Oid, expected: &mut BTreeSet<Oid>) {
        expected.insert(oid);
        for e in repo.find_tree(oid).unwrap().iter() {
            if e.kind() == Some(ObjectType::Tree) {
                walk(repo, e.id(), expected);
            } else {
                expected.insert(e.id());
            }
        }
    }
    walk(&repo, head.tree_id(), &mut expected);
    assert_eq!(actual, expected);
    for absent in [first, second, fix_blob] {
        assert!(!actual.contains(&absent));
    }
    assert_eq!(
        synthetic
            .references()
            .unwrap()
            .map(|r| r.unwrap().name().unwrap().to_owned())
            .collect::<Vec<_>>(),
        ["refs/heads/sandbox"]
    );
    for path in [
        "/logs",
        "/packed-refs",
        "/objects/info/alternates",
        "/hooks",
    ] {
        assert!(src.lookup(&format!("/.git{path}"), 0).is_none());
    }
    assert!(synthetic.remotes().unwrap().is_empty());
    let index = synthetic.index().unwrap();
    for entry in index.iter() {
        let path = format!("/{}", std::str::from_utf8(&entry.path).unwrap());
        let fi = src.lookup(&path, 0).unwrap();
        assert_eq!(entry.file_size as u64, fi.size);
        assert_eq!(entry.mtime.seconds() as f64, fi.mtime);
        assert_eq!(
            entry.mode & ratarmount_core::S_IFMT,
            fi.mode & ratarmount_core::S_IFMT
        );
        if entry.mode & ratarmount_core::S_IFMT == ratarmount_core::S_IFREG {
            assert_eq!(entry.mode & 0o100, fi.mode & 0o100);
        }
        assert_eq!(entry.flags & 0x8000, 0, "must not assume unchanged");
    }
    let before = src.lookup("/.git/index", 0).unwrap().mtime;
    let again = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    assert_eq!(again.lookup("/.git/index", 0).unwrap().mtime, before);
    let rebuilt = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&dir.path().join("other-cache"))
        .unwrap();
    let head_file = rebuilt.lookup("/.git/refs/heads/sandbox", 0).unwrap();
    assert_eq!(
        rebuilt.read(&head_file, 100, 0).unwrap(),
        format!("{}\n", head.id()).as_bytes()
    );
    assert!(src.lookup("/.git/../HEAD", 0).is_none());
}

/// Regression: prefix sandboxes must not include sibling trees or their blobs.
#[test]
fn regression_synthetic_prefix_has_only_selected_tree() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_prefix("sub")
        .unwrap()
        .with_synthetic_head(&dir.path().join("cache"))
        .unwrap();
    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);
    let synthetic = Repository::open(&copy).unwrap();
    assert_eq!(
        synthetic
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree_id(),
        repo.find_commit(first)
            .unwrap()
            .tree()
            .unwrap()
            .get_name("sub")
            .unwrap()
            .id()
    );
    assert!(src.lookup("/run", 0).is_none());
    assert!(src.lookup("/code.txt", 0).is_some());
    assert!(GitMountSource::open(repo.workdir().unwrap(), None)
        .unwrap()
        .with_prefix("missing")
        .is_err());
    assert!(GitMountSource::open(repo.workdir().unwrap(), None)
        .unwrap()
        .with_prefix("code.txt")
        .is_err());
    assert!(!synthetic
        .odb()
        .unwrap()
        .exists(repo.find_commit(first).unwrap().tree_id()));
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Agent",
            "-c",
            "user.email=agent@example.test",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TEST_CHECK_CACHE_TREE", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Regression: an exposed tree without a matching index makes Git status dirty.
#[test]
fn regression_synthetic_git_status_diff_add_and_stash() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skip: git CLI missing (pure git2 object/index tests still run)");
        return;
    }
    let dir = test_dir();
    let (repo, first, second, fix_blob) = fixture(&dir.path().join("repo"));
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&dir.path().join("cache"))
        .unwrap();
    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);
    assert_eq!(git(&copy, &["status", "--porcelain"]), "");
    assert_eq!(git(&copy, &["log", "--oneline"]).lines().count(), 1);
    assert_eq!(git(&copy, &["reflog"]), "");
    let all_objects = git(&copy, &["cat-file", "--batch-all-objects", "--batch-check"]);
    assert!(!all_objects.contains(&second.to_string()));
    assert!(!all_objects.contains(&fix_blob.to_string()));
    fs::write(copy.join("code.txt"), "agent edit\n").unwrap();
    assert!(git(&copy, &["diff"]).contains("+agent edit"));
    git(&copy, &["add", "code.txt"]);
    assert!(git(&copy, &["diff", "--cached"]).contains("+agent edit"));
    // Same-size edits immediately after staging must survive Git's stat shortcut.
    fs::write(copy.join("code.txt"), "other edit\n").unwrap();
    assert!(git(&copy, &["diff"]).contains("+other edit"));
    git(&copy, &["stash", "push", "-m", "attempt"]);
    assert_eq!(git(&copy, &["status", "--porcelain"]), "");
    git(&copy, &["stash", "pop"]);
    assert_eq!(fs::read(copy.join("code.txt")).unwrap(), b"other edit\n");
    assert!(git(&copy, &["diff"]).contains("+other edit"));
    assert_eq!(git(&copy, &["log", "--oneline"]).lines().count(), 1);
}

/// Regression: concurrent attempts must reuse one complete synthetic repository.
#[test]
fn regression_synthetic_cache_concurrent_open_is_atomic() {
    let dir = test_dir();
    let path = dir.path().join("repo");
    let (_, first, _, _) = fixture(&path);
    let cache = dir.path().join("cache");
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let src = GitMountSource::open(&path, Some(&first.to_string()))
                        .unwrap()
                        .with_synthetic_head(&cache)
                        .unwrap();
                    let fi = src.lookup("/.git/refs/heads/sandbox", 0).unwrap();
                    let head = src.read(&fi, 100, 0).unwrap();
                    assert!(src.lookup("/.git/index", 0).unwrap().size > 0);
                    head
                })
            })
            .collect();
        let heads: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(heads.iter().all(|h| h == &heads[0]));
    });
    assert_eq!(
        fs::read_dir(&cache)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_dir())
            .count(),
        1
    );
}

/// Regression: unavailable submodule commits must fail at open, not disappear in readdir.
#[test]
fn regression_synthetic_gitlink_fails_before_cache_publication() {
    let dir = test_dir();
    let repo = Repository::init(dir.path().join("repo")).unwrap();
    let mut builder = repo.treebuilder(None).unwrap();
    builder
        .insert(
            "submodule",
            Oid::from_str("1111111111111111111111111111111111111111").unwrap(),
            0o160000,
        )
        .unwrap();
    let tree = repo.find_tree(builder.write().unwrap()).unwrap();
    let sig = git2::Signature::now("test", "test@example.test").unwrap();
    repo.commit(Some("HEAD"), &sig, &sig, "gitlink", &tree, &[])
        .unwrap();
    let cache = dir.path().join("cache");
    let error = GitMountSource::open(repo.workdir().unwrap(), None)
        .unwrap()
        .with_synthetic_head(&cache)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("gitlinks"), "{error}");
    assert!(fs::read_dir(&cache)
        .unwrap()
        .all(|e| !e.unwrap().file_type().unwrap().is_dir()));
}

/// Regression: lossy symlink targets change the mounted bytes and make status dirty.
#[test]
fn regression_synthetic_unrepresentable_symlink_target_is_rejected() {
    let dir = test_dir();
    let repo = Repository::init(dir.path().join("repo")).unwrap();
    for target in [&b"bad\xff"[..], &b"bad\0target"[..]] {
        let blob = repo.blob(target).unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("a-regular", blob, 0o100644).unwrap();
        builder.insert("z-link", blob, 0o120000).unwrap();
        let tree = repo.find_tree(builder.write().unwrap()).unwrap();
        let sig = git2::Signature::now("test", "test@example.test").unwrap();
        let commit = repo.commit(None, &sig, &sig, "link", &tree, &[]).unwrap();
        let error = GitMountSource::open(repo.workdir().unwrap(), Some(&commit.to_string()))
            .unwrap()
            .with_synthetic_head(&dir.path().join("cache"))
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("UTF-8 symlink targets without NUL"),
            "{error}"
        );
    }
}

fn cache_entry(cache: &Path) -> PathBuf {
    fs::read_dir(cache)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap()
}

/// Regression: the source SHA xattr disclosed history lookup keys in synthetic sandboxes.
#[test]
fn regression_synthetic_source_commit_xattr_is_absent_on_every_path() {
    fn check(src: &GitMountSource, path: &str) {
        let fi = src.lookup(path, 0).unwrap();
        assert!(src.list_xattr(&fi).is_empty(), "{path}");
        assert!(src.get_xattr(&fi, COMMIT_XATTR).is_none(), "{path}");
        if fi.mode & ratarmount_core::S_IFMT == ratarmount_core::S_IFDIR {
            for entry in src.list_dirents(path).unwrap() {
                check(
                    src,
                    &format!("{}/{}", path.trim_end_matches('/'), entry.name),
                );
            }
        }
    }
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string())).unwrap();
    for path in ["/", "/code.txt", "/sub/code.txt"] {
        let fi = src.lookup(path, 0).unwrap();
        assert_eq!(src.list_xattr(&fi), [COMMIT_XATTR]);
        assert_eq!(
            src.get_xattr(&fi, COMMIT_XATTR),
            Some(first.to_string().into_bytes())
        );
    }
    let src = src.with_synthetic_head(&dir.path().join("cache")).unwrap();
    check(&src, "/");
}

/// Regression: a pre-existing cache could inject alternates, hooks, refs or altered objects.
#[test]
fn regression_synthetic_cache_rejects_untrusted_contents() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    for (i, path) in [
        "objects/info/alternates",
        "packed-refs",
        "hooks/pre-commit",
        "refs/heads/future",
        "HEAD",
        "config",
        "index",
        "refs/heads/sandbox",
        "object",
    ]
    .iter()
    .enumerate()
    {
        let cache = dir.path().join(format!("cache-{i}"));
        let open = || {
            GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
                .unwrap()
                .with_synthetic_head(&cache)
        };
        drop(open().unwrap());
        let root = cache_entry(&cache);
        let target = if *path == "object" {
            let head = fs::read_to_string(root.join("refs/heads/sandbox")).unwrap();
            root.join(format!("objects/{}/{}", &head[..2], head[2..].trim()))
        } else {
            root.join(path)
        };
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        if target.exists() {
            fs::remove_file(&target).unwrap();
        }
        fs::write(
            target,
            repo.path().join("objects").to_string_lossy().as_bytes(),
        )
        .unwrap();
        assert!(open().is_err(), "served altered {path}");
    }
}

/// Regression: writable roots and symlinked entries allowed cache redirection.
#[cfg(unix)]
#[test]
fn regression_synthetic_cache_refuses_unsafe_root_and_symlinked_entry() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let cache = dir.path().join("cache");
    fs::create_dir(&cache).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
    let open = || {
        GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
            .unwrap()
            .with_synthetic_head(&cache)
    };
    drop(open().unwrap());
    let root = cache_entry(&cache);
    assert_eq!(
        fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(open()
        .err()
        .unwrap()
        .to_string()
        .contains("not group/world-writable"));
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o700)).unwrap();
    let other = dir.path().join("other");
    fs::rename(&root, &other).unwrap();
    symlink(&other, &root).unwrap();
    assert!(open().is_err());
    fs::remove_file(&root).unwrap();
    fs::rename(&other, &root).unwrap();
    fs::rename(&cache, &other).unwrap();
    symlink(&other, &cache).unwrap();
    assert!(open().is_err());
}

/// Regression: replacing a validated file or ancestor with a symlink redirected reads.
#[cfg(unix)]
#[test]
fn regression_synthetic_cache_later_symlink_swap_cannot_redirect_reads() {
    use std::os::unix::fs::symlink;
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let cache = dir.path().join("cache");
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    let root = cache_entry(&cache);
    let fi = src.lookup("/.git/HEAD", 0).unwrap();
    fs::remove_file(root.join("HEAD")).unwrap();
    symlink(repo.path().join("HEAD"), root.join("HEAD")).unwrap();
    assert!(src.open(&fi, 0).is_err());
    let fi = src.lookup("/.git/refs/heads/sandbox", 0).unwrap();
    fs::rename(root.join("refs"), root.join("old-refs")).unwrap();
    symlink(root.join("old-refs"), root.join("refs")).unwrap();
    assert!(src.open(&fi, 0).is_err());
    // An ordinary replacement is also refused after validation.
    let fi = src.lookup("/.git/config", 0).unwrap();
    fs::write(root.join("config"), b"[core]\n bare=true\n").unwrap();
    assert!(src.open(&fi, 0).is_err());
}

/// Regression: overlay commits could trigger automatic GC/maintenance or fsmonitor hooks.
#[test]
fn regression_synthetic_config_disables_automatic_git_work() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&dir.path().join("cache"))
        .unwrap();
    let bytes = src
        .read(&src.lookup("/.git/config", 0).unwrap(), 4096, 0)
        .unwrap();
    assert_eq!(bytes, synthetic::CONFIG);
    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);
    let config = git2::Config::open(&copy.join(".git/config")).unwrap();
    assert_eq!(config.get_i64("gc.auto").unwrap(), 0);
    assert!(!config.get_bool("maintenance.auto").unwrap());
    assert!(!config.get_bool("core.fsmonitor").unwrap());
    assert!(config.get_string("core.hooksPath").is_err());
    assert!(src.lookup("/.git/hooks", 0).is_none());
}

/// Regression: commit times after 2038 wrapped to negative index mtimes.
#[test]
fn regression_synthetic_future_index_timestamp_is_clamped() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let time = i32::MAX as i64 + 86400;
    let sig = git2::Signature::new("test", "test@example.test", &git2::Time::new(time, 0)).unwrap();
    let future = repo
        .commit(
            None,
            &sig,
            &sig,
            "future date",
            &repo.find_commit(first).unwrap().tree().unwrap(),
            &[],
        )
        .unwrap();
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&future.to_string()))
        .unwrap()
        .with_synthetic_head(&dir.path().join("cache"))
        .unwrap();
    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);
    let synthetic = Repository::open(&copy).unwrap();
    assert_eq!(
        synthetic
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .time()
            .seconds(),
        time
    );
    for entry in synthetic.index().unwrap().iter() {
        assert_eq!(entry.mtime.seconds(), i32::MAX);
        assert_eq!(entry.ctime.seconds(), i32::MAX);
        assert_eq!(entry.flags & 0x8000, 0);
    }
    assert_eq!(src.lookup("/code.txt", 0).unwrap().mtime, time as f64);
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skip: git CLI missing; index timestamp assertions ran with git2");
        return;
    }
    assert_eq!(git(&copy, &["status", "--porcelain"]), "");
}

/// Regression: an agent with a different uid needs explicit trust of the mounted path.
#[test]
fn regression_synthetic_different_uid_requires_safe_directory() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&dir.path().join("cache"))
        .unwrap();
    for path in ["/", "/code.txt", "/.git", "/.git/HEAD"] {
        assert_eq!(
            src.lookup(path, 0).unwrap().uid,
            ratarmount_core::effective_uid()
        );
    }
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skip: git CLI missing; mounted ownership assertions ran");
        return;
    }
    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);
    let run = |safe: &str| {
        Command::new("git")
            .arg("-C")
            .arg(&copy)
            .args(["-c", "safe.directory=", "-c", safe, "status", "--porcelain"])
            .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .unwrap()
    };
    let rejected = run("safe.directory=");
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("dubious ownership"));
    let trusted = run(&format!("safe.directory={}", copy.display()));
    assert!(
        trusted.status.success(),
        "{}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    assert!(trusted.stdout.is_empty());
}

/// Regression: a malformed file-mode entry must not admit a source commit into the cache allowlist.
#[test]
fn regression_synthetic_file_entry_cannot_reference_commit_object() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let mut raw = b"100644 disguised-commit\0".to_vec();
    raw.extend_from_slice(first.as_bytes());
    let tree = repo.odb().unwrap().write(ObjectType::Tree, &raw).unwrap();
    let sig = git2::Signature::now("test", "test@example.test").unwrap();
    let commit = repo
        .commit(
            None,
            &sig,
            &sig,
            "malformed tree",
            &repo.find_tree(tree).unwrap(),
            &[],
        )
        .unwrap();
    let cache = dir.path().join("cache");
    let error = GitMountSource::open(repo.workdir().unwrap(), Some(&commit.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("unexpected Git object type"), "{error}");
    assert_eq!(fs::read_dir(cache).unwrap().count(), 0);
}

/// Regression (#187): the cache root lock was released only by closing its
/// descriptor, so a git child forked meanwhile (holding a copy of it until
/// it execs) kept the lock after the open returned.
#[cfg(unix)]
#[test]
fn regression_187_synthetic_cache_lock_released_while_copy_is_held() {
    use std::os::fd::AsFd;
    let dir = test_dir();
    let path = dir.path().join("repo");
    let (_, first, _, _) = fixture(&path);
    let cache = dir.path().join("cache");
    let copy: std::rc::Rc<std::cell::RefCell<Option<std::os::fd::OwnedFd>>> = Default::default();
    let held = copy.clone();
    super::synthetic::AFTER_CACHE_LOCK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |file: &fs::File| {
            *held.borrow_mut() = Some(file.as_fd().try_clone_to_owned().unwrap());
        }));
    });
    let src = GitMountSource::open(&path, Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    assert!(copy.borrow().is_some(), "the hook ran");
    // The copy (a child's inherited descriptor) is still open.
    assert!(
        fs::File::open(&cache).unwrap().try_lock().is_ok(),
        "the cache root lock outlived the open"
    );
    drop(copy);
    drop(src);
}

/// Regression: failing to build a synthetic tree must release the cache lock
/// too, while preserving the original build error and any inherited descriptor.
#[cfg(unix)]
#[test]
fn regression_187_synthetic_cache_error_unlocks_while_copy_is_held() {
    let dir = test_dir();
    let path = dir.path().join("repo");
    let (repo, first, _, _) = fixture(&path);
    let cache = dir.path().join("cache");
    let copy = std::rc::Rc::new(std::cell::RefCell::new(None));
    let captured = copy.clone();
    super::synthetic::AFTER_CACHE_LOCK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |file| {
            *captured.borrow_mut() = Some(file.try_clone().unwrap());
        }));
    });
    let result = super::synthetic::SyntheticGit::build(&repo, &path, first, Oid::zero(), 0, &cache);
    assert!(
        matches!(result, Err(GitError::Git(_))),
        "missing tree must fail"
    );
    assert!(copy.borrow().is_some(), "lock hook ran");
    fs::File::open(&cache).unwrap().try_lock().unwrap();
}

/// Regression: `.git/index` must include a valid `TREE` cache-tree extension
/// sorted by `(name.len(), name.as_bytes())` (matching Git's `subtree_name_cmp`,
/// e.g. `z` before `aa` and `foo` before `foo-bar`), handle empty subtrees by
/// omitting them and invalidating ancestors, and pass `GIT_TEST_CHECK_CACHE_TREE=1`.
#[test]
fn regression_synthetic_index_has_valid_tree_extension_and_git_commands_pass() {
    let dir = test_dir();
    let repo_dir = dir.path().join("repo");
    let repo = Repository::init(&repo_dir).unwrap();

    let empty_oid = repo.treebuilder(None).unwrap().write().unwrap();
    let make_single = |name: &str, data: &[u8]| {
        let mut tb = repo.treebuilder(None).unwrap();
        tb.insert(name, repo.blob(data).unwrap(), 0o100644).unwrap();
        tb.write().unwrap()
    };
    let a_oid = make_single("1.txt", b"a\n");
    let z_oid = make_single("2.txt", b"z\n");
    let aa_oid = make_single("3.txt", b"aa\n");
    let foo_oid = make_single("a.txt", b"foo\n");
    let foo_bar_oid = make_single("b.txt", b"foo-bar\n");
    let foo_baz_oid = make_single("c.txt", b"foo.baz\n");
    let deep_leaf = make_single("d.txt", b"deep\n");
    let mut deep_tb = repo.treebuilder(None).unwrap();
    deep_tb.insert("nested", deep_leaf, 0o040000).unwrap();
    let deep_oid = deep_tb.write().unwrap();

    // Case 1: non-empty subtrees with mixed name lengths (`z` len 1 vs `aa` len 2)
    // and prefix/separator names (`foo` vs `foo-bar` vs `foo.baz`).
    let mut root_tb = repo.treebuilder(None).unwrap();
    root_tb.insert("a", a_oid, 0o040000).unwrap();
    root_tb.insert("z", z_oid, 0o040000).unwrap();
    root_tb.insert("aa", aa_oid, 0o040000).unwrap();
    root_tb.insert("foo", foo_oid, 0o040000).unwrap();
    root_tb.insert("foo-bar", foo_bar_oid, 0o040000).unwrap();
    root_tb.insert("foo.baz", foo_baz_oid, 0o040000).unwrap();
    root_tb.insert("deep", deep_oid, 0o040000).unwrap();
    root_tb
        .insert("root.txt", repo.blob(b"root\n").unwrap(), 0o100644)
        .unwrap();
    let root_tree_oid = root_tb.write().unwrap();
    let root_tree = repo.find_tree(root_tree_oid).unwrap();
    let sig = git2::Signature::new(
        "source",
        "source@example.test",
        &git2::Time::new(1_650_000_000, 0),
    )
    .unwrap();
    let commit = repo
        .commit(Some("HEAD"), &sig, &sig, "tree ext", &root_tree, &[])
        .unwrap();
    drop(root_tree);

    let cache = dir.path().join("cache");
    let src = GitMountSource::open(&repo_dir, Some(&commit.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    let index_fi = src.lookup("/.git/index", 0).unwrap();
    let mut index_bytes = Vec::new();
    src.open(&index_fi, 0)
        .unwrap()
        .read_to_end(&mut index_bytes)
        .unwrap();
    assert!(
        index_bytes.windows(4).any(|w| w == b"TREE"),
        "expected TREE cache-tree extension in .git/index"
    );

    // Verify cache-hit path produces identical index bytes.
    let cached_src = GitMountSource::open(&repo_dir, Some(&commit.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    let cached_fi = cached_src.lookup("/.git/index", 0).unwrap();
    let mut cached_bytes = Vec::new();
    cached_src
        .open(&cached_fi, 0)
        .unwrap()
        .read_to_end(&mut cached_bytes)
        .unwrap();
    assert_eq!(cached_bytes, index_bytes);

    let copy = dir.path().join("copy");
    materialize(&src, "/", &copy);

    let synth_repo = Repository::open(&copy).unwrap();
    let idx = synth_repo.index().unwrap();
    assert_eq!(idx.len(), 8);

    // Case 2: tree containing an empty subtree alongside valid siblings.
    root_tb.insert("empty", empty_oid, 0o040000).unwrap();
    let with_empty_tree_oid = root_tb.write().unwrap();
    let with_empty_tree = repo.find_tree(with_empty_tree_oid).unwrap();
    let commit_with_empty = repo
        .commit(None, &sig, &sig, "empty subtree", &with_empty_tree, &[])
        .unwrap();
    drop(with_empty_tree);
    let src_empty = GitMountSource::open(&repo_dir, Some(&commit_with_empty.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    let copy_empty = dir.path().join("copy-empty");
    materialize(&src_empty, "/", &copy_empty);

    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skip: git CLI missing (pure git2 TREE extension checks ran)");
        return;
    }
    // `git()` runs with GIT_TEST_CHECK_CACHE_TREE=1.
    git(&copy, &["fsck", "--full"]);
    assert_eq!(git(&copy, &["status", "--porcelain"]), "");
    assert_eq!(git(&copy, &["diff"]), "");
    assert_eq!(
        git(&copy, &["write-tree"]).trim(),
        root_tree_oid.to_string()
    );
    let debug = git(&copy, &["ls-files", "--debug"]);
    for expected_path in [
        "a/1.txt",
        "aa/3.txt",
        "deep/nested/d.txt",
        "foo-bar/b.txt",
        "foo.baz/c.txt",
        "foo/a.txt",
        "root.txt",
        "z/2.txt",
    ] {
        assert!(debug.contains(expected_path), "missing {expected_path}");
    }
    fs::write(copy.join("z/2.txt"), b"edited-z\n").unwrap();
    assert!(git(&copy, &["diff"]).contains("+edited-z"));
    git(&copy, &["add", "z/2.txt"]);
    git(&copy, &["commit", "-m", "agent commit"]);
    assert_eq!(git(&copy, &["status", "--porcelain"]), "");
    assert_eq!(git(&copy, &["log", "--oneline"]).lines().count(), 2);

    // Verify empty-subtree commit passes GIT_TEST_CHECK_CACHE_TREE=1 across all commands.
    git(&copy_empty, &["fsck", "--full"]);
    assert_eq!(git(&copy_empty, &["status", "--porcelain"]), "");
    git(&copy_empty, &["write-tree"]);
    fs::write(copy_empty.join("foo/a.txt"), b"edited-with-empty\n").unwrap();
    git(&copy_empty, &["add", "foo/a.txt"]);
    git(&copy_empty, &["commit", "-m", "edit alongside empty dir"]);
    assert_eq!(git(&copy_empty, &["status", "--porcelain"]), "");
}

/// Regression: warm synthetic cache hits must take a shared lock so concurrent
/// workers never serialize against each other.
#[test]
fn regression_synthetic_cache_hits_run_concurrently_under_shared_lock() {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    let dir = test_dir();
    let path = dir.path().join("repo");
    let (_, first, _, _) = fixture(&path);
    let cache = dir.path().join("cache");

    // Warm the cache first.
    drop(
        GitMountSource::open(&path, Some(&first.to_string()))
            .unwrap()
            .with_synthetic_head(&cache)
            .unwrap(),
    );

    let arrived = Arc::new((Mutex::new(0usize), Condvar::new()));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let arrived = Arc::clone(&arrived);
                let path = &path;
                let cache = &cache;
                scope.spawn(move || {
                    let cache_for_hook = cache.clone();
                    super::synthetic::AFTER_CACHE_LOCK.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(move |_| {
                            // Another fd can take LOCK_SH simultaneously, but NOT LOCK_EX.
                            let probe = fs::File::open(&cache_for_hook).unwrap();
                            assert!(
                                probe.try_lock_shared().is_ok(),
                                "cache hit must hold LOCK_SH, not LOCK_EX"
                            );
                            probe.unlock().unwrap();
                            assert!(
                                probe.try_lock().is_err(),
                                "cache root must still be locked during validation"
                            );
                            let (lock, cvar) = &*arrived;
                            let mut count = lock.lock().unwrap();
                            *count += 1;
                            cvar.notify_all();
                            let deadline = std::time::Instant::now() + Duration::from_secs(5);
                            while *count < 2 {
                                let remaining =
                                    deadline.saturating_duration_since(std::time::Instant::now());
                                assert!(
                                    !remaining.is_zero(),
                                    "second cache-hit reader was blocked by exclusive lock"
                                );
                                let (guard, _) = cvar.wait_timeout(count, remaining).unwrap();
                                count = guard;
                            }
                        }));
                    });
                    GitMountSource::open(path, Some(&first.to_string()))
                        .unwrap()
                        .with_synthetic_head(cache)
                        .unwrap()
                })
            })
            .collect();
        for h in handles {
            let src = h.join().unwrap();
            assert!(src.lookup("/.git/index", 0).unwrap().size > 0);
        }
    });
}

/// Regression: threads racing on a cold synthetic cache miss (`lock_shared` ->
/// unlock -> `lock` upgrade) must all succeed with identical data and publish
/// exactly one cache entry without leaving staging directories behind.
#[test]
fn regression_synthetic_git_concurrent_cache_miss_publishes_once() {
    use std::sync::{Arc, Barrier};

    const THREADS: usize = 4;
    let dir = test_dir();
    let path = dir.path().join("repo");
    let (_, first, _, _) = fixture(&path);
    let cache = dir.path().join("cache");
    // Pre-create private cache root so all threads open the same root inode
    // and synchronize right inside the shared-lock phase on a cold miss.
    fs::create_dir(&cache).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let barrier = Arc::new(Barrier::new(THREADS));
    let results: Vec<(Vec<u8>, Vec<u8>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                let path = &path;
                let cache = &cache;
                scope.spawn(move || {
                    super::synthetic::AFTER_CACHE_LOCK.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(move |_| {
                            // All threads hold LOCK_SH simultaneously here before
                            // seeing NotFound and racing through unlock -> LOCK_EX.
                            barrier.wait();
                        }));
                    });
                    let src = GitMountSource::open(path, Some(&first.to_string()))
                        .unwrap()
                        .with_synthetic_head(cache)
                        .unwrap();
                    let head_fi = src.lookup("/.git/refs/heads/sandbox", 0).unwrap();
                    let mut head = Vec::new();
                    src.open(&head_fi, 0)
                        .unwrap()
                        .read_to_end(&mut head)
                        .unwrap();
                    let index_fi = src.lookup("/.git/index", 0).unwrap();
                    let mut index = Vec::new();
                    src.open(&index_fi, 0)
                        .unwrap()
                        .read_to_end(&mut index)
                        .unwrap();
                    (head, index)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for pair in &results[1..] {
        assert_eq!(
            pair, &results[0],
            "all racing threads must observe identical data"
        );
    }
    let entries: Vec<_> = fs::read_dir(&cache).unwrap().map(|e| e.unwrap()).collect();
    assert_eq!(
        entries.len(),
        1,
        "exactly one cache entry must be published (no leftover staging dirs): {:?}",
        entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
    );
    assert!(entries[0].file_type().unwrap().is_dir());
    assert!(
        !entries[0]
            .file_name()
            .to_string_lossy()
            .starts_with(".building-"),
        "published entry must not be a staging directory"
    );
}

/// Regression: `.git/index` mtime must not be pushed into the future past wall-clock
/// `now`, so a same-size edit on a fresh commit (`commit_time == now_secs`) is still
/// detected by Git's racy-git check instead of silently reporting clean.
#[test]
fn regression_synthetic_fresh_commit_same_size_edit_is_detected() {
    let dir = test_dir();
    let repo_dir = dir.path().join("repo");
    let repo = Repository::init(&repo_dir).unwrap();
    let mut tb = repo.treebuilder(None).unwrap();
    tb.insert("fresh.txt", repo.blob(b"before\n").unwrap(), 0o100644)
        .unwrap();
    let tree = repo.find_tree(tb.write().unwrap()).unwrap();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sig =
        git2::Signature::new("now", "now@example.test", &git2::Time::new(now_secs, 0)).unwrap();
    let commit = repo
        .commit(Some("HEAD"), &sig, &sig, "fresh commit", &tree, &[])
        .unwrap();
    drop(tree);

    let cache = dir.path().join("cache");
    let cold = GitMountSource::open(&repo_dir, Some(&commit.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    let after_build_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cold_mtime = cold.lookup("/.git/index", 0).unwrap().mtime;
    assert!(
        (cold_mtime as i64) <= after_build_secs,
        "index mtime {cold_mtime} must not be in the future past wall clock {after_build_secs}"
    );

    let warm = GitMountSource::open(&repo_dir, Some(&commit.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();
    assert_eq!(warm.lookup("/.git/index", 0).unwrap().mtime, cold_mtime);

    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skip: git CLI missing (pure mtime bounds ran)");
        return;
    }
    let copy = dir.path().join("copy");
    materialize(&cold, "/", &copy);
    // Simulate a same-size edit occurring in the exact same second as the commit
    // and index creation (pinning both index and file mtime to `now_secs` so the
    // test is deterministic even if the wall clock crossed a second boundary).
    let same_sec = std::time::UNIX_EPOCH + std::time::Duration::from_secs(now_secs as u64);
    fs::File::options()
        .write(true)
        .open(copy.join(".git/index"))
        .unwrap()
        .set_modified(same_sec)
        .unwrap();
    let edited = copy.join("fresh.txt");
    fs::write(&edited, b"after!\n").unwrap();
    assert_eq!(b"before\n".len(), b"after!\n".len());
    fs::File::options()
        .write(true)
        .open(&edited)
        .unwrap()
        .set_modified(same_sec)
        .unwrap();
    assert!(
        git(&copy, &["status", "--porcelain"]).contains("M fresh.txt"),
        "same-size edit on a fresh commit must be detected by git status"
    );
    assert!(
        git(&copy, &["diff"]).contains("+after!"),
        "same-size edit on a fresh commit must appear in git diff"
    );
}

/// Regression: synthetic `.git` directory listings must return only direct children
/// across `list`, `list_dirents`, and `list_mode`.
#[test]
fn regression_synthetic_list_dirents_and_mode_return_exact_direct_children() {
    let dir = test_dir();
    let (repo, first, _, _) = fixture(&dir.path().join("repo"));
    let cache = dir.path().join("cache");
    let src = GitMountSource::open(repo.workdir().unwrap(), Some(&first.to_string()))
        .unwrap()
        .with_synthetic_head(&cache)
        .unwrap();

    let expected_top: BTreeSet<String> = ["HEAD", "config", "index", "objects", "refs"]
        .into_iter()
        .map(String::from)
        .collect();

    let ListResult::Infos(top_infos) = src.list("/.git").unwrap() else {
        panic!("expected Infos for /.git");
    };
    assert_eq!(
        top_infos.keys().cloned().collect::<BTreeSet<_>>(),
        expected_top
    );
    let top_dents: BTreeSet<String> = src
        .list_dirents("/.git")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(top_dents, expected_top);
    let ListModeResult::Modes(top_modes) = src.list_mode("/.git").unwrap() else {
        panic!("expected Modes for /.git");
    };
    assert_eq!(
        top_modes.keys().cloned().collect::<BTreeSet<_>>(),
        expected_top
    );
    assert_eq!(top_modes["objects"], ratarmount_core::S_IFDIR | 0o755);
    assert_eq!(top_modes["HEAD"], ratarmount_core::S_IFREG | 0o644);

    // Every direct child of /.git/objects must be a 2-hex shard directory.
    let obj_dents = src.list_dirents("/.git/objects").unwrap();
    assert!(!obj_dents.is_empty());
    for d in &obj_dents {
        assert_eq!(d.name.len(), 2, "unexpected object dir child: {}", d.name);
        assert_eq!(d.mode, ratarmount_core::S_IFDIR | 0o755);
    }

    let ListResult::Infos(refs_infos) = src.list("/.git/refs").unwrap() else {
        panic!("expected Infos for /.git/refs");
    };
    assert_eq!(refs_infos.keys().collect::<Vec<_>>(), ["heads"]);
    let ListResult::Infos(heads_infos) = src.list("/.git/refs/heads").unwrap() else {
        panic!("expected Infos for /.git/refs/heads");
    };
    assert_eq!(heads_infos.keys().collect::<Vec<_>>(), ["sandbox"]);
    assert!(src.list("/.git/HEAD").is_none());
    assert!(src.list_dirents("/.git/HEAD").is_none());
    assert!(src.list_mode("/.git/HEAD").is_none());
}
