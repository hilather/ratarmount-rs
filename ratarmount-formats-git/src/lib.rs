#![forbid(unused_macros)]
#![cfg_attr(not(internal_read_inventory), allow(unfulfilled_lint_expectations))]

//! Git repository tree MountSource (`backendName=GitMountSource`).
//!
//! Opens a git repository (worktree with `.git`, or bare) and mounts the tree at
//! HEAD (or a given ref) as a live filesystem-style MountSource (no SQLite index).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use git2::{ObjectType, Oid, Repository, Tree};
use ratarmount_core::{CheapDirent, FileInfo, ListModeResult, ListResult, MountSource, UserData};
use thiserror::Error;

mod synthetic;
#[cfg(all(test, unix))]
mod synthetic_tests;

pub const COMMIT_XATTR: &str = "user.ratarmount.git.commit";

pub const BACKEND_NAME: &str = "GitMountSource";

#[derive(Debug, Error)]
pub enum GitError {
    #[error(transparent)]
    Git(#[from] git2::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Msg(String),
}

pub type Result<T> = std::result::Result<T, GitError>;

/// True if `path` is a git worktree (has `.git`) or a bare repository.
pub fn looks_like_git(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    if path.join(".git").exists() {
        return true;
    }
    // Bare repo heuristics: HEAD + objects/ + refs/
    path.join("HEAD").is_file() && path.join("objects").is_dir() && path.join("refs").is_dir()
}

/// Split a local `repo@revision` only when its repository exists. An existing
/// literal path wins, so repositories whose names contain `@` remain usable.
pub fn split_inline_reference(path: &Path) -> Option<(PathBuf, String)> {
    if path.exists() {
        return None;
    }
    let text = path.to_str()?;
    for (at, _) in text.rmatch_indices('@') {
        let candidate = Path::new(&text[..at]);
        if looks_like_git(candidate) {
            return Some((candidate.to_path_buf(), text[at + 1..].to_owned()));
        }
    }
    None
}

/// Parse a local `git:///absolute/path#revision` alias. The fragment defaults to HEAD.
/// `@` is always part of the path here, unlike the legacy inline-ref syntax.
pub fn parse_git_url(input: &str) -> Result<Option<(PathBuf, Option<String>)>> {
    let Some(local) = input.strip_prefix("git://") else {
        return Ok(None);
    };
    if !local.starts_with('/') {
        return Err(GitError::Msg(
            "network git URLs are not supported; clone locally".into(),
        ));
    }
    let (encoded, reference) = match local.split_once('#') {
        Some((path, "")) => return Err(GitError::Msg(format!("empty git revision in {path}"))),
        Some((path, reference)) => (path, Some(reference.to_owned())),
        None => (local, None),
    };
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let hi = bytes.next().and_then(|b| (b as char).to_digit(16));
            let lo = bytes.next().and_then(|b| (b as char).to_digit(16));
            match (hi, lo) {
                (Some(hi), Some(lo)) => (hi * 16 + lo) as u8,
                _ => {
                    return Err(GitError::Msg(
                        "invalid percent escape in git URL path".into(),
                    ))
                }
            }
        } else {
            byte
        });
    }
    if decoded.contains(&0) {
        return Err(GitError::Msg("NUL in git URL path".into()));
    }
    let path = String::from_utf8(decoded)
        .map_err(|_| GitError::Msg("git URL path must be UTF-8".into()))?;
    Ok(Some((PathBuf::from(path), reference)))
}

fn git_path_userdata(path: &str) -> UserData {
    UserData::Other(format!("git:{path}"))
}

fn git_oid_userdata(oid: Oid) -> UserData {
    UserData::Other(format!("git-oid:{oid}"))
}

fn oid_from_userdata(fi: &FileInfo) -> Option<Oid> {
    fi.userdata.iter().rev().find_map(|u| match u {
        UserData::Other(s) => s
            .strip_prefix("git-oid:")
            .and_then(|hex| Oid::from_str(hex).ok()),
        _ => None,
    })
}

fn path_from_userdata(fi: &FileInfo) -> Option<String> {
    fi.userdata.iter().rev().find_map(|u| match u {
        UserData::Other(s) => s.strip_prefix("git:").map(str::to_owned),
        _ => None,
    })
}

fn mode_from_filemode(filemode: i32) -> u32 {
    // git filemodes: 0o100644, 0o100755, 0o120000 (link), 0o040000 (tree), 0o160000 (submodule)
    match filemode {
        0o040000 => ratarmount_core::S_IFDIR | 0o755,
        0o120000 => ratarmount_core::S_IFLNK | 0o777,
        _ => ratarmount_core::S_IFREG | if filemode & 0o111 != 0 { 0o755 } else { 0o644 },
    }
}

fn normalize_vpath(path: &str) -> String {
    let p = path.trim_matches('/');
    if p.is_empty() {
        String::new()
    } else {
        p.to_string()
    }
}

pub struct GitMountSource {
    repo_path: PathBuf,
    /// Commit time (unix seconds) for mtime of all entries.
    commit_time: i64,
    /// Tree oid at the resolved ref.
    tree_oid: Oid,
    commit_oid: Oid,
    synthetic: Option<synthetic::SyntheticGit>,
    /// Keep repository open under a mutex (git2 Repository is not Sync).
    repo: Mutex<Repository>,
    /// Submodule paths that already emitted a skip warning for this mount.
    warned_submodules: Mutex<HashSet<String>>,
}

impl GitMountSource {
    /// Object id of the selected tree, including any `with_prefix` subtree.
    pub fn tree_id(&self) -> String {
        self.tree_oid.to_string()
    }

    pub fn open(path: impl AsRef<Path>, reference: Option<&str>) -> Result<Self> {
        let path = path.as_ref();
        if !looks_like_git(path) {
            return Err(GitError::Msg(format!(
                "{} is not a git repository",
                path.display()
            )));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = r###"internal-read:v1 {"id":"IR-B0315-M01","item":"<ratarmount_formats_git::GitMountSource>::open","disposition":"residual","reason":"libgit2 opens the repository (config, HEAD, refs, packs, loose objects) by pathname with its own descriptors; the git backend's ownership is outside this process's Rust readers (a repository file aliasing an open database would be closed by libgit2)","family":"foreign-library-or-caller-owned","issue":"#196","category":"foreign-library-or-caller-owned","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
        )]
        let repo = Repository::open(path)?;
        let reference = reference
            .map(|s| s.to_string())
            .unwrap_or_else(|| default_reference(&repo));

        let (tree_oid, commit_time, commit_oid) = {
            let commit = resolve_commit(&repo, &reference)?;
            let tree = commit.tree()?;
            let commit_time = commit.time().seconds();
            let tree_oid = tree.id();
            let commit_oid = commit.id();
            // Drop commit/tree before moving repo into Mutex.
            drop(tree);
            drop(commit);
            (tree_oid, commit_time, commit_oid)
        };

        log::info!(
            "git: {} ref {reference:?} resolved to {commit_oid}",
            path.display()
        );
        Ok(Self {
            repo_path: repo.path().canonicalize()?,
            commit_time,
            tree_oid,
            commit_oid,
            synthetic: None,
            repo: Mutex::new(repo),
            warned_submodules: Mutex::new(HashSet::new()),
        })
    }

    /// Select a subtree before creating the synthetic repository.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Result<Self> {
        if self.synthetic.is_some() {
            return Err(GitError::Msg(
                "select --git-prefix before synthetic HEAD".into(),
            ));
        }
        let prefix = normalize_vpath(&prefix.into());
        if prefix.is_empty() {
            return Ok(self);
        }
        self.tree_oid = self.with_repo(|repo| {
            let (parent, name) = match prefix.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", prefix.as_str()),
            };
            let Some(parent_tree) = self.look_up_tree(repo, parent)? else {
                return Err(GitError::Msg(format!(
                    "git prefix {prefix:?} does not exist"
                )));
            };
            let Some(entry) = parent_tree.get_name(name) else {
                return Err(GitError::Msg(format!(
                    "git prefix {prefix:?} does not exist"
                )));
            };
            if entry.filemode() == 0o160000 {
                return Err(GitError::Msg(format!(
                    "git prefix {prefix:?} does not exist"
                )));
            }
            if entry.filemode() != 0o040000 {
                return Err(GitError::Msg(format!(
                    "git prefix {prefix:?} is not a directory"
                )));
            }
            Ok(repo.find_tree(entry.id())?.id())
        })?;
        Ok(self)
    }

    pub fn resolved_commit(&self) -> Oid {
        self.commit_oid
    }

    /// Cache a standalone repository and expose its files under `/.git`.
    pub fn with_synthetic_head(mut self, cache_root: &Path) -> Result<Self> {
        self.synthetic = Some(self.with_repo(|repo| {
            synthetic::SyntheticGit::build(
                repo,
                &self.repo_path,
                self.commit_oid,
                self.tree_oid,
                self.commit_time,
                cache_root,
            )
        })?);
        Ok(self)
    }

    fn with_repo<R>(&self, f: impl FnOnce(&Repository) -> Result<R>) -> Result<R> {
        let repo = self
            .repo
            .lock()
            .map_err(|_| GitError::Msg("git repo lock poisoned".into()))?;
        f(&repo)
    }

    fn root_tree<'a>(&self, repo: &'a Repository) -> Result<Tree<'a>> {
        Ok(repo.find_tree(self.tree_oid)?)
    }

    fn warn_submodule_once(&self, parent: &str, name: &str) {
        let base = normalize_vpath(parent);
        let key = if base.is_empty() {
            format!("/{name}")
        } else {
            format!("/{base}/{name}")
        };
        let first_time = self
            .warned_submodules
            .lock()
            .map(|mut seen| seen.insert(key))
            .unwrap_or(true);
        if first_time {
            ratarmount_core::eprintln!("warning: skipping Git submodule {parent}/{name}");
        }
    }

    /// Walk from `root_tree` to the directory tree at `path` using only `find_tree`
    /// on `0o040000` tree entries (never reading or inflating blob objects).
    fn look_up_tree<'a>(&self, repo: &'a Repository, path: &str) -> Result<Option<Tree<'a>>> {
        let mut tree = self.root_tree(repo)?;
        let rel = normalize_vpath(path);
        if rel.is_empty() {
            return Ok(Some(tree));
        }
        for name in rel.split('/').filter(|s| !s.is_empty()) {
            let next_oid = {
                let Some(entry) = tree.get_name(name) else {
                    return Ok(None);
                };
                if entry.filemode() != 0o040000 {
                    return Ok(None);
                }
                entry.id()
            };
            tree = repo.find_tree(next_oid)?;
        }
        Ok(Some(tree))
    }

    fn entry_to_file_info(
        &self,
        repo: &Repository,
        odb: &git2::Odb<'_>,
        oid: Oid,
        filemode: i32,
    ) -> Result<FileInfo> {
        let mode = mode_from_filemode(filemode);
        let (size, linkname, userdata) = match mode & ratarmount_core::S_IFMT {
            ratarmount_core::S_IFLNK => {
                let blob = repo.find_blob(oid)?;
                let target = String::from_utf8_lossy(blob.content()).into_owned();
                (blob.size() as u64, target, Vec::new())
            }
            ratarmount_core::S_IFDIR => (0, String::new(), Vec::new()),
            _ => {
                let (size, kind) = odb.read_header(oid)?;
                let size = if kind == ObjectType::Blob {
                    size as u64
                } else {
                    0
                };
                (size, String::new(), vec![git_oid_userdata(oid)])
            }
        };
        Ok(FileInfo {
            size,
            mtime: self.commit_time as f64,
            mode,
            linkname,
            uid: ratarmount_core::effective_uid(),
            gid: ratarmount_core::effective_gid(),
            userdata,
        })
    }

    fn root_file_info(&self) -> FileInfo {
        FileInfo {
            size: 0,
            mtime: self.commit_time as f64,
            mode: ratarmount_core::S_IFDIR | 0o755,
            linkname: String::new(),
            uid: ratarmount_core::effective_uid(),
            gid: ratarmount_core::effective_gid(),
            userdata: Vec::new(),
        }
    }

    fn list_dir(&self, path: &str) -> Option<BTreeMap<String, FileInfo>> {
        if let Some(synthetic) = &self.synthetic {
            if synthetic::is_git_path(path) {
                return synthetic.list(path);
            }
        }
        self.with_repo(|repo| {
            let Some(tree) = self.look_up_tree(repo, path)? else {
                return Ok(None);
            };
            let odb = repo.odb()?;
            let mut map = BTreeMap::new();
            for entry in tree.iter() {
                let Some(name) = entry.name() else {
                    continue;
                };
                if entry.filemode() == 0o160000 {
                    self.warn_submodule_once(path, name);
                    continue;
                }
                let fi = self.entry_to_file_info(repo, &odb, entry.id(), entry.filemode())?;
                map.insert(name.to_string(), fi);
            }
            if normalize_vpath(path).is_empty() {
                if let Some(synthetic) = &self.synthetic {
                    map.insert(".git".into(), synthetic.lookup("/.git").unwrap());
                }
            }
            Ok(Some(map))
        })
        .ok()
        .flatten()
    }

    /// Cheap readdir: tree entry `filemode` + ODB header size (no blob decompression).
    fn list_dirents_inner(&self, path: &str) -> Option<Vec<CheapDirent>> {
        if let Some(synthetic) = &self.synthetic {
            if synthetic::is_git_path(path) {
                return synthetic.list_dirents(path);
            }
        }
        self.with_repo(|repo| {
            let Some(tree) = self.look_up_tree(repo, path)? else {
                return Ok(None);
            };
            let odb = repo.odb()?;
            let mut dents = Vec::with_capacity(tree.len() + usize::from(self.synthetic.is_some()));
            for entry in tree.iter() {
                let Some(name) = entry.name() else {
                    continue;
                };
                if entry.filemode() == 0o160000 {
                    self.warn_submodule_once(path, name);
                    continue;
                }
                let mode = mode_from_filemode(entry.filemode());
                let size = match mode & ratarmount_core::S_IFMT {
                    ratarmount_core::S_IFREG | ratarmount_core::S_IFLNK => {
                        match odb.read_header(entry.id())? {
                            (size, ObjectType::Blob) => size as u64,
                            _ => 0,
                        }
                    }
                    _ => 0,
                };
                dents.push(CheapDirent {
                    name: name.to_string(),
                    mode,
                    size,
                });
            }
            if self.synthetic.is_some() && normalize_vpath(path).is_empty() {
                dents.push(CheapDirent {
                    name: ".git".into(),
                    mode: ratarmount_core::S_IFDIR | 0o755,
                    size: 0,
                });
            }
            Ok(Some(dents))
        })
        .ok()
        .flatten()
    }
}

fn resolve_commit<'a>(repo: &'a Repository, reference: &str) -> Result<git2::Commit<'a>> {
    // Fast-path full 40-hex commit OIDs without walking refs via revparse.
    if reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(oid) = Oid::from_str(reference) {
            if let Ok(commit) = repo.find_commit(oid) {
                return Ok(commit);
            }
        }
    }
    let obj = repo
        .revparse_single(reference)
        .map_err(|e| GitError::Msg(format!("cannot resolve git ref {reference:?}: {e}")))?;
    obj.peel_to_commit()
        .map_err(|e| GitError::Msg(format!("ref {reference} is not a commit: {e}")))
}

fn default_reference(repo: &Repository) -> String {
    if repo.head().is_ok() {
        return "HEAD".into();
    }
    for branch in ["master", "main"] {
        if repo.find_reference(&format!("refs/heads/{branch}")).is_ok() {
            return branch.to_string();
        }
    }
    "HEAD".into()
}

impl MountSource for GitMountSource {
    fn list(&self, path: &str) -> Option<ListResult> {
        let map = self.list_dir(path)?;
        Some(ListResult::Infos(map))
    }

    fn list_mode(&self, path: &str) -> Option<ListModeResult> {
        if let Some(synthetic) = &self.synthetic {
            if synthetic::is_git_path(path) {
                return synthetic.list_mode(path).map(ListModeResult::Modes);
            }
        }
        self.with_repo(|repo| {
            let Some(tree) = self.look_up_tree(repo, path)? else {
                return Ok(None);
            };
            let mut modes = BTreeMap::new();
            for entry in tree.iter() {
                let Some(name) = entry.name() else {
                    continue;
                };
                if entry.filemode() == 0o160000 {
                    self.warn_submodule_once(path, name);
                    continue;
                }
                modes.insert(name.to_string(), mode_from_filemode(entry.filemode()));
            }
            if self.synthetic.is_some() && normalize_vpath(path).is_empty() {
                modes.insert(".git".into(), ratarmount_core::S_IFDIR | 0o755);
            }
            Ok(Some(ListModeResult::Modes(modes)))
        })
        .ok()
        .flatten()
    }

    fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        self.list_dirents_inner(path)
    }

    fn lookup(&self, path: &str, _file_version: i32) -> Option<FileInfo> {
        if let Some(synthetic) = &self.synthetic {
            if synthetic::is_git_path(path) {
                return synthetic.lookup(path);
            }
        }
        let rel = normalize_vpath(path);
        if rel.is_empty() {
            return Some(self.root_file_info());
        }
        let (parent, name) = match rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", rel.as_str()),
        };
        self.with_repo(|repo| {
            let Some(parent_tree) = self.look_up_tree(repo, parent)? else {
                return Ok(None);
            };
            let Some(entry) = parent_tree.get_name(name) else {
                return Ok(None);
            };
            if entry.filemode() == 0o160000 {
                return Ok(None);
            }
            let odb = repo.odb()?;
            Ok(Some(self.entry_to_file_info(
                repo,
                &odb,
                entry.id(),
                entry.filemode(),
            )?))
        })
        .ok()
        .flatten()
    }

    fn open(
        &self,
        file_info: &FileInfo,
        _buffering: i32,
    ) -> io::Result<Box<dyn ratarmount_core::ArchiveRead>> {
        if file_info.mode & ratarmount_core::S_IFMT == ratarmount_core::S_IFDIR {
            return Err(io::Error::new(
                io::ErrorKind::IsADirectory,
                "is a directory",
            ));
        }
        if file_info.mode & ratarmount_core::S_IFMT == ratarmount_core::S_IFLNK {
            return Ok(Box::new(Cursor::new(
                file_info.linkname.as_bytes().to_vec(),
            )));
        }
        if let Some(oid) = oid_from_userdata(file_info) {
            let data = self
                .with_repo(|repo| {
                    let odb = repo.odb()?;
                    let obj = odb.read(oid)?;
                    if obj.kind() != ObjectType::Blob {
                        return Err(GitError::Msg(format!("not a blob: {oid}")));
                    }
                    Ok(obj.data().to_vec())
                })
                .map_err(|e| io::Error::other(e.to_string()))?;
            return Ok(Box::new(Cursor::new(data)));
        }
        let path = path_from_userdata(file_info).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing git path userdata")
        })?;
        if let Some(synthetic) = &self.synthetic {
            if synthetic::is_git_path(&path) {
                return synthetic.open(&path);
            }
        }
        let rel = normalize_vpath(&path);
        let (parent, name) = match rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", rel.as_str()),
        };
        let data = self
            .with_repo(|repo| {
                let parent_tree = self
                    .look_up_tree(repo, parent)?
                    .ok_or_else(|| GitError::Msg(format!("not found: {path}")))?;
                let entry_oid = {
                    let entry = parent_tree
                        .get_name(name)
                        .ok_or_else(|| GitError::Msg(format!("not found: {path}")))?;
                    if entry.filemode() == 0o160000 {
                        return Err(GitError::Msg(format!("not found: {path}")));
                    }
                    entry.id()
                };
                let odb = repo.odb()?;
                let obj = odb.read(entry_oid)?;
                if obj.kind() != ObjectType::Blob {
                    return Err(GitError::Msg(format!("not a blob: {path}")));
                }
                Ok(obj.data().to_vec())
            })
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Box::new(Cursor::new(data)))
    }

    fn list_xattr(&self, _file_info: &FileInfo) -> Vec<String> {
        if self.synthetic.is_some() {
            Vec::new()
        } else {
            vec![COMMIT_XATTR.into()]
        }
    }

    fn get_xattr(&self, _file_info: &FileInfo, key: &str) -> Option<Vec<u8>> {
        (self.synthetic.is_none() && key == COMMIT_XATTR)
            .then(|| self.commit_oid.to_string().into_bytes())
    }

    fn is_immutable(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: URL fragments select refs without interpreting `@` in directory names.
    #[test]
    fn regression_git_url_local_paths_and_at_names() {
        for (url, path, reference) in [
            (
                "git:///srv/my%20repo%40home.git#release@1",
                "/srv/my repo@home.git",
                Some("release@1"),
            ),
            ("git:///srv/repo/.git", "/srv/repo/.git", None),
            (
                "git:///srv/repo%23one%25.git#HEAD~1",
                "/srv/repo#one%.git",
                Some("HEAD~1"),
            ),
            ("git:///srv/a+b@c#HEAD", "/srv/a+b@c", Some("HEAD")),
        ] {
            assert_eq!(
                parse_git_url(url).unwrap(),
                Some((PathBuf::from(path), reference.map(str::to_owned)))
            );
        }
        assert!(parse_git_url("/srv/repo@HEAD").unwrap().is_none());
        for url in [
            "git://host/repo#HEAD",
            "git://localhost/repo",
            "git://user@host/repo",
        ] {
            assert_eq!(
                parse_git_url(url).unwrap_err().to_string(),
                "network git URLs are not supported; clone locally"
            );
        }
        for url in [
            "git:///srv/repo%",
            "git:///srv/repo%2",
            "git:///srv/%xx",
            "git:///srv/%00",
            "git:///srv/%ff",
            "git:///srv/repo#",
        ] {
            assert!(parse_git_url(url).is_err(), "{url}");
        }
    }

    /// Regression: gitlinks with absent objects must not hide their sibling files.
    #[test]
    fn regression_git_gitlink_skipped_and_committed_modes_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(temp.path()).unwrap();
        let empty = repo.treebuilder(None).unwrap().write().unwrap();
        let mut tree = repo.treebuilder(None).unwrap();
        tree.insert("dir", empty, 0o040000).unwrap();
        tree.insert("file", repo.blob(b"contents").unwrap(), 0o100644)
            .unwrap();
        tree.insert("run", repo.blob(b"script").unwrap(), 0o100755)
            .unwrap();
        tree.insert("link", repo.blob(b"file").unwrap(), 0o120000)
            .unwrap();
        // A gitlink's target is normally absent in the superproject object database.
        tree.insert(
            "module",
            Oid::from_str("1234567890123456789012345678901234567890").unwrap(),
            0o160000,
        )
        .unwrap();
        let tree_id = tree.write().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let signature =
            git2::Signature::new("Test", "test@example.com", &git2::Time::new(1234567890, 0))
                .unwrap();
        repo.commit(Some("HEAD"), &signature, &signature, "fixture", &tree, &[])
            .unwrap();
        let source = GitMountSource::open(temp.path(), Some("HEAD")).unwrap();
        assert_eq!(
            format!("git-tree:{}", source.tree_id()),
            format!("git-tree:{tree_id}")
        );
        assert!(source.is_immutable());
        let Some(ListResult::Infos(infos)) = source.list("/") else {
            panic!("missing listing")
        };
        assert!(!infos.contains_key("module"));
        assert!(source.lookup("/module", 0).is_none());
        let dents = source.list_dirents("/").unwrap();
        assert_eq!(dents.len(), 4);
        for (name, mode) in [
            ("dir", 0o040755),
            ("file", 0o100644),
            ("run", 0o100755),
            ("link", 0o120777),
        ] {
            assert_eq!(infos[name].mode, mode);
            assert_eq!(source.lookup(name, 0).unwrap().mode, mode);
            assert_eq!(dents.iter().find(|d| d.name == name).unwrap().mode, mode);
        }
        assert_eq!(source.lookup("link", 0).unwrap().linkname, "file");
        assert_eq!(
            source.with_prefix("dir").unwrap().tree_id(),
            empty.to_string()
        );
    }

    #[test]
    fn open_ratarmount_rs_repo() {
        let path = PathBuf::from("/home/mbrewer/projects/ratarmount-rs");
        if !looks_like_git(&path) {
            return;
        }
        let m = GitMountSource::open(&path, None).unwrap();
        let list = m.list("/").expect("list root");
        match list {
            ListResult::Infos(map) => {
                assert!(
                    map.contains_key("Cargo.toml") || map.contains_key("README.md"),
                    "keys: {:?}",
                    map.keys().collect::<Vec<_>>()
                );
            }
            _ => panic!("expected infos"),
        }
        if let Some(fi) = m.lookup("/Cargo.toml", 0) {
            assert!(fi.size > 0);
            let mut r = m.open(&fi, 0).unwrap();
            let mut s = String::new();
            r.read_to_string(&mut s).unwrap();
            assert!(s.contains("[workspace]") || s.contains("ratarmount"));
        }
    }

    fn commit_workdir(dir: &Path) -> git2::Repository {
        let repo = git2::Repository::init(dir).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["."].iter(), git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("ratarmount", "ratarmount@example.test").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])
            .unwrap();
        drop(tree);
        repo
    }

    /// Regression: cheap readdirplus sizes.
    #[test]
    fn list_dirents_sizes_match_lookup_without_requiring_list() {
        let dir = tempfile::tempdir().unwrap();
        let hello = b"hello-git-dirents";
        std::fs::write(dir.path().join("hello.txt"), hello).unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("nested.bin"), b"abcd").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let exec = dir.path().join("run.sh");
            std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink("hello.txt", dir.path().join("link")).unwrap();
        }
        let _repo = commit_workdir(dir.path());

        let src = GitMountSource::open(dir.path(), None).unwrap();
        let dents = src.list_dirents("/").expect("dirents");
        let by_name: BTreeMap<_, _> = dents
            .into_iter()
            .map(|d| (d.name, (d.mode, d.size)))
            .collect();

        let hello_fi = src.lookup("/hello.txt", 0).expect("lookup hello.txt");
        let (hello_mode, hello_size) = by_name.get("hello.txt").copied().expect("hello.txt dirent");
        assert_eq!(hello_size, hello.len() as u64);
        assert_eq!(hello_size, hello_fi.size);
        assert_eq!(hello_mode, hello_fi.mode);
        assert_eq!(
            hello_mode & ratarmount_core::S_IFMT,
            ratarmount_core::S_IFREG
        );

        let sub_fi = src.lookup("/sub", 0).expect("lookup sub");
        let (sub_mode, sub_size) = by_name.get("sub").copied().expect("sub dirent");
        assert_eq!(sub_size, 0);
        assert_eq!(sub_size, sub_fi.size);
        assert_eq!(sub_mode, sub_fi.mode);
        assert_eq!(sub_mode & ratarmount_core::S_IFMT, ratarmount_core::S_IFDIR);

        #[cfg(unix)]
        {
            let link_fi = src.lookup("/link", 0).expect("lookup link");
            let (link_mode, link_size) = by_name.get("link").copied().expect("link dirent");
            assert_eq!(link_size, "hello.txt".len() as u64);
            assert_eq!(link_size, link_fi.size);
            assert_eq!(link_mode, link_fi.mode);
            assert_eq!(
                link_mode & ratarmount_core::S_IFMT,
                ratarmount_core::S_IFLNK
            );

            let run_fi = src.lookup("/run.sh", 0).expect("lookup run.sh");
            let (run_mode, run_size) = by_name.get("run.sh").copied().expect("run.sh dirent");
            assert_eq!(run_size, run_fi.size);
            assert_eq!(run_mode, run_fi.mode);
            assert_eq!(run_mode & 0o111, 0o111);
        }

        let nested = src.list_dirents("/sub").expect("sub dirents");
        let n = nested.iter().find(|e| e.name == "nested.bin").unwrap();
        assert_eq!(n.size, 4);
        assert_eq!(src.lookup("/sub/nested.bin", 0).unwrap().size, n.size);
        assert_eq!(src.lookup("/sub/nested.bin", 0).unwrap().mode, n.mode);

        assert!(src.list_dirents("/hello.txt").is_none());
    }

    /// Regression: list_mode/list_dirents/list/lookup must not inflate regular blobs,
    /// open must read directly by OID without tree walks, root lookup must carry commit_time
    /// and 0755, and symlinks must report target byte length in ordinary mode.
    #[test]
    fn regression_git_no_blob_inflation_oid_open_root_mtime_and_symlink_size() {
        let temp = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(temp.path()).unwrap();

        let real_blob = repo.blob(b"hello direct oid read").unwrap();
        let link_target = b"sub/nested.txt";
        let link_blob = repo.blob(link_target).unwrap();
        // Create valid placeholder blobs first so libgit2's treebuilder accepts them;
        // we replace/remove their loose object files right after committing.
        let header_only_oid = repo.blob(b"placeholder-for-header-only").unwrap();
        let missing_oid = repo.blob(b"placeholder-for-missing").unwrap();

        let mut sub_tb = repo.treebuilder(None).unwrap();
        sub_tb.insert("nested.txt", real_blob, 0o100644).unwrap();
        sub_tb
            .insert("header_only.bin", header_only_oid, 0o100755)
            .unwrap();
        let sub_oid = sub_tb.write().unwrap();

        let mut absent_tb = repo.treebuilder(None).unwrap();
        absent_tb
            .insert("ghost.bin", missing_oid, 0o100644)
            .unwrap();
        absent_tb.insert("exec.sh", missing_oid, 0o100755).unwrap();
        absent_tb.insert("sym", missing_oid, 0o120000).unwrap();
        let absent_oid = absent_tb.write().unwrap();

        let mut root_tb = repo.treebuilder(None).unwrap();
        root_tb.insert("sub", sub_oid, 0o040000).unwrap();
        root_tb.insert("absent", absent_oid, 0o040000).unwrap();
        root_tb.insert("link", link_blob, 0o120000).unwrap();
        root_tb.insert("real.txt", real_blob, 0o100644).unwrap();
        let root_tree_oid = root_tb.write().unwrap();
        let root_tree = repo.find_tree(root_tree_oid).unwrap();

        let commit_time = 1_712_345_678i64;
        let sig =
            git2::Signature::new("Test", "test@example.com", &git2::Time::new(commit_time, 0))
                .unwrap();
        let commit_oid = repo
            .commit(Some("HEAD"), &sig, &sig, "perf-test", &root_tree, &[])
            .unwrap();
        // Annotated tag pointing to the commit to verify 40-hex OID fallback works too.
        let tag_oid = repo
            .tag(
                "v1",
                &repo.find_object(commit_oid, None).unwrap(),
                &sig,
                "release",
                false,
            )
            .unwrap();
        drop((sub_tb, absent_tb, root_tb, root_tree));
        drop(repo);

        // Replace `header_only_oid` with a truncated loose object whose zlib header
        // decodes "blob 1048576\0" as a non-final stored deflate block with no payload
        // bytes so `odb.read_header` succeeds while full blob inflation (`odb.read` /
        // `to_object` / `find_blob`) fails.
        let header_bytes = b"blob 1048576\0";
        let len = header_bytes.len() as u16;
        let mut zlib_partial = vec![0x78, 0x01, 0x00]; // zlib header + BFINAL=0, BTYPE=00 (stored)
        zlib_partial.extend_from_slice(&len.to_le_bytes());
        zlib_partial.extend_from_slice(&(!len).to_le_bytes());
        zlib_partial.extend_from_slice(header_bytes);
        let obj_path = |oid: Oid| {
            let hex = oid.to_string();
            temp.path().join("objects").join(&hex[..2]).join(&hex[2..])
        };
        let hdr_obj = obj_path(header_only_oid);
        // Loose objects are created read-only (0o444); remove before rewriting.
        std::fs::remove_file(&hdr_obj).unwrap();
        std::fs::write(&hdr_obj, &zlib_partial).unwrap();
        // Remove `missing_oid` completely so any ODB call during `list_mode` would fail.
        std::fs::remove_file(obj_path(missing_oid)).unwrap();

        // Open by full 40-hex commit OID (fast path) and by 40-hex annotated tag OID (fallback).
        let src = GitMountSource::open(temp.path(), Some(&commit_oid.to_string())).unwrap();
        assert_eq!(src.resolved_commit(), commit_oid);
        let from_tag = GitMountSource::open(temp.path(), Some(&tag_oid.to_string())).unwrap();
        assert_eq!(from_tag.resolved_commit(), commit_oid);

        // Root lookup carries commit_time and 0755 (not create_root_file_info's 0.0 / 0777).
        let root_fi = src.lookup("/", 0).unwrap();
        assert_eq!(root_fi.mode, ratarmount_core::S_IFDIR | 0o755);
        assert_eq!(root_fi.mtime, commit_time as f64);

        // Symlink size equals target byte length in ordinary mode across lookup, list, list_dirents.
        let link_fi = src.lookup("/link", 0).unwrap();
        assert_eq!(link_fi.mode, ratarmount_core::S_IFLNK | 0o777);
        assert_eq!(link_fi.size, link_target.len() as u64);
        assert_eq!(link_fi.linkname, "sub/nested.txt");
        let ListResult::Infos(root_infos) = src.list("/").unwrap() else {
            panic!("expected Infos");
        };
        assert_eq!(root_infos["link"].size, link_target.len() as u64);
        let root_dents = src.list_dirents("/").unwrap();
        assert_eq!(
            root_dents.iter().find(|d| d.name == "link").unwrap().size,
            link_target.len() as u64
        );

        // Header-only blob: list_dirents, list, and lookup all succeed without inflating body.
        let sub_dents = src.list_dirents("/sub").unwrap();
        let hdr_dent = sub_dents
            .iter()
            .find(|d| d.name == "header_only.bin")
            .unwrap();
        assert_eq!(hdr_dent.size, 1_048_576);
        assert_eq!(hdr_dent.mode, ratarmount_core::S_IFREG | 0o755);

        let ListResult::Infos(sub_infos) = src.list("/sub").unwrap() else {
            panic!("expected Infos");
        };
        assert_eq!(sub_infos["header_only.bin"].size, 1_048_576);
        assert_eq!(
            sub_infos["header_only.bin"].mode,
            ratarmount_core::S_IFREG | 0o755
        );

        let hdr_fi = src.lookup("/sub/header_only.bin", 0).unwrap();
        assert_eq!(hdr_fi.size, 1_048_576);
        assert_eq!(hdr_fi.mode, ratarmount_core::S_IFREG | 0o755);

        // `list_mode` requires zero blob ODB calls: succeeds even when blob objects are absent.
        let ListModeResult::Modes(absent_modes) = src.list_mode("/absent").unwrap() else {
            panic!("expected Modes");
        };
        assert_eq!(absent_modes["ghost.bin"], ratarmount_core::S_IFREG | 0o644);
        assert_eq!(absent_modes["exec.sh"], ratarmount_core::S_IFREG | 0o755);
        assert_eq!(absent_modes["sym"], ratarmount_core::S_IFLNK | 0o777);

        // `open` uses `git-oid:` userdata directly without walking trees:
        // remove the root tree loose object so any tree traversal would fail.
        let nested_fi = src.lookup("/sub/nested.txt", 0).unwrap();
        assert!(nested_fi
            .userdata
            .iter()
            .any(|u| matches!(u, UserData::Other(s) if s == &format!("git-oid:{real_blob}"))));
        let tree_hex = root_tree_oid.to_string();
        let tree_obj_path = temp
            .path()
            .join("objects")
            .join(&tree_hex[..2])
            .join(&tree_hex[2..]);
        std::fs::remove_file(&tree_obj_path).unwrap();
        let mut content = Vec::new();
        src.open(&nested_fi, 0)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content, b"hello direct oid read");
    }
}
