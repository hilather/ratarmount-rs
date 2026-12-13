//! A private object store, validated before publication and served without following links.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::Path;

use git2::{Oid, Repository};
use ratarmount_core::{ArchiveRead, CheapDirent, FileInfo, S_IFDIR, S_IFREG};

use crate::{git_path_userdata, GitError, Result};

#[cfg(unix)]
use {
    flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status},
    git2::ObjectType,
    sha1::{Digest, Sha1},
    std::{
        collections::HashSet,
        fmt::Write as _,
        fs::{self, File},
        io::{Read, Write},
        path::Component,
        time::UNIX_EPOCH,
    },
};

#[cfg(unix)]
#[path = "secure_cache.rs"]
mod secure_cache;
#[cfg(unix)]
use secure_cache::{Directory, Stamp};

#[cfg(unix)]
const HEAD: &[u8] = b"ref: refs/heads/sandbox\n";
#[cfg(unix)]
pub(super) const CONFIG: &[u8] = b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfilemode = true\n\tlogallrefupdates = false\n\tcheckStat = minimal\n\ttrustctime = false\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n";
#[cfg(unix)]
const ZLIB_BUF_SIZE: usize = 64 * 1024;

#[cfg(all(test, unix))]
type CacheLockHook = Box<dyn FnOnce(&File)>;

#[cfg(all(test, unix))]
thread_local! {
    /// Runs right after `build` locks the cache root, with that descriptor.
    pub(crate) static AFTER_CACHE_LOCK: std::cell::RefCell<Option<CacheLockHook>> =
        const { std::cell::RefCell::new(None) };
}

struct SyntheticMeta {
    size: u64,
    mtime: f64,
    is_dir: bool,
}

impl SyntheticMeta {
    fn mode(&self) -> u32 {
        if self.is_dir {
            S_IFDIR | 0o755
        } else {
            S_IFREG | 0o644
        }
    }

    fn to_file_info(&self, vpath: &str) -> FileInfo {
        FileInfo {
            size: self.size,
            mtime: self.mtime,
            mode: self.mode(),
            linkname: String::new(),
            uid: ratarmount_core::effective_uid(),
            gid: ratarmount_core::effective_gid(),
            userdata: if self.is_dir {
                Vec::new()
            } else {
                vec![git_path_userdata(&format!("/{vpath}"))]
            },
        }
    }
}

pub(crate) struct SyntheticGit {
    #[cfg(unix)]
    root: Directory,
    #[cfg(unix)]
    stamps: HashMap<String, Stamp>,
    entries: HashMap<String, SyntheticMeta>,
    children: HashMap<String, Vec<String>>,
}

pub(crate) fn is_git_path(path: &str) -> bool {
    let path = path.trim_matches('/');
    path == ".git" || path.starts_with(".git/")
}

impl SyntheticGit {
    pub(crate) fn build(
        source: &Repository,
        repo_path: &Path,
        commit: Oid,
        tree: Oid,
        timestamp: i64,
        cache_root: &Path,
    ) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (source, repo_path, commit, tree, timestamp, cache_root);
            Err(GitError::Msg(
                "synthetic Git currently requires Unix no-follow cache access".into(),
            ))
        }
        #[cfg(unix)]
        {
            let cache = Directory::root(cache_root)?;
            // Lock the directory itself: no removable lock inode or stale new lock files.
            // Start with a shared lock so concurrent cache hits never serialize against each other.
            cache.0.lock_shared()?;
            #[cfg(test)]
            AFTER_CACHE_LOCK.with(|hook| {
                if let Some(hook) = hook.borrow_mut().take() {
                    hook(&cache.0);
                }
            });
            // Unlock explicitly (#187): a git child forked meanwhile by any
            // thread holds a copy of the descriptor, and the lock, until it
            // execs, so closing ours would not release it.
            let mut locked = true;
            let built = Self::build_locked(
                &cache,
                &mut locked,
                source,
                repo_path,
                commit,
                tree,
                timestamp,
            );
            let unlocked = if locked { cache.0.unlock() } else { Ok(()) };
            let built = built?;
            unlocked?;
            Ok(built)
        }
    }

    #[cfg(unix)]
    fn build_locked(
        cache: &Directory,
        locked: &mut bool,
        source: &Repository,
        repo_path: &Path,
        commit: Oid,
        tree: Oid,
        timestamp: i64,
    ) -> Result<Self> {
        let repo_key =
            Oid::hash_object(ObjectType::Blob, repo_path.as_os_str().as_encoded_bytes())?;
        let key = format!("{repo_key}-{commit}-{tree}");
        let expected = expected_files(source, tree, timestamp)?;
        match cache.child(key.as_ref()) {
            Ok(root) => Self::validate_cached(root, &expected),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Release shared lock before taking exclusive lock so concurrent
                // cache misses cannot deadlock trying to upgrade simultaneously.
                cache.0.unlock()?;
                *locked = false;
                cache.0.lock()?;
                *locked = true;
                cache.reclaim(std::time::SystemTime::now())?;
                match cache.child(key.as_ref()) {
                    Ok(root) => Self::validate_cached(root, &expected),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let (name, staging) = cache.staging()?;
                        let built = build_repository(source, tree, timestamp, &staging, &expected)
                            .and_then(|res| {
                                cache.publish(&name, key.as_ref())?;
                                Ok(res)
                            });
                        let (entries, stamps) = match built {
                            Ok(res) => res,
                            Err(e) => {
                                let _ = cache.discard(&name);
                                return Err(e);
                            }
                        };
                        let children = build_children(&entries);
                        Ok(Self {
                            root: staging,
                            stamps,
                            entries,
                            children,
                        })
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(unix)]
    fn validate_cached(root: Directory, expected: &BTreeMap<String, Expected>) -> Result<Self> {
        let mut ctx = ValidateCtx {
            expected,
            actual: HashSet::with_capacity(expected.len()),
            entries: HashMap::with_capacity(expected.len() + 32),
            stamps: HashMap::with_capacity(expected.len()),
            decompress: Decompress::new(true),
            in_buf: vec![0u8; ZLIB_BUF_SIZE],
            out_buf: vec![0u8; ZLIB_BUF_SIZE],
        };
        validate_directory(&root, "", &mut ctx).map_err(|e| {
            GitError::Msg(format!(
                "invalid synthetic Git cache (unmount and remove the entry before retrying): {e}"
            ))
        })?;
        if ctx.actual.len() != expected.len() {
            return Err(GitError::Msg(
                "incomplete synthetic Git cache; remove the entry before retrying".into(),
            ));
        }
        let children = build_children(&ctx.entries);
        Ok(Self {
            root,
            stamps: ctx.stamps,
            entries: ctx.entries,
            children,
        })
    }

    pub(crate) fn lookup(&self, path: &str) -> Option<FileInfo> {
        let vpath = path.trim_matches('/');
        let meta = self.entries.get(vpath)?;
        Some(meta.to_file_info(vpath))
    }

    pub(crate) fn list(&self, path: &str) -> Option<BTreeMap<String, FileInfo>> {
        let vpath = path.trim_matches('/');
        let kids = self.children.get(vpath)?;
        let mut out = BTreeMap::new();
        for name in kids {
            let child_vpath = format!("{vpath}/{name}");
            if let Some(meta) = self.entries.get(&child_vpath) {
                out.insert(name.clone(), meta.to_file_info(&child_vpath));
            }
        }
        Some(out)
    }

    pub(crate) fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        let vpath = path.trim_matches('/');
        let kids = self.children.get(vpath)?;
        let mut dents = Vec::with_capacity(kids.len());
        for name in kids {
            let child_vpath = format!("{vpath}/{name}");
            if let Some(meta) = self.entries.get(&child_vpath) {
                dents.push(CheapDirent {
                    name: name.clone(),
                    mode: meta.mode(),
                    size: meta.size,
                });
            }
        }
        Some(dents)
    }

    pub(crate) fn list_mode(&self, path: &str) -> Option<BTreeMap<String, u32>> {
        let vpath = path.trim_matches('/');
        let kids = self.children.get(vpath)?;
        let mut out = BTreeMap::new();
        for name in kids {
            let child_vpath = format!("{vpath}/{name}");
            if let Some(meta) = self.entries.get(&child_vpath) {
                out.insert(name.clone(), meta.mode());
            }
        }
        Some(out)
    }

    pub(crate) fn open(&self, path: &str) -> io::Result<Box<dyn ArchiveRead>> {
        let path = path.trim_matches('/');
        if !self.entries.get(path).is_some_and(|meta| !meta.is_dir) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no synthetic Git file",
            ));
        }
        #[cfg(unix)]
        {
            let mut parts = path[5..].split('/').peekable();
            let mut current: Option<Directory> = None;
            while let Some(part) = parts.next() {
                let dir = current.as_ref().unwrap_or(&self.root);
                if parts.peek().is_some() {
                    current = Some(dir.child(part.as_ref())?);
                } else {
                    let file = dir.file(part.as_ref())?;
                    if self.stamps.get(path) != Some(&Stamp::of(&file.metadata()?)) {
                        return Err(io::Error::other(
                            "synthetic Git cache changed after validation",
                        ));
                    }
                    return Ok(Box::new(file));
                }
            }
        }
        Err(io::Error::other("synthetic Git file unavailable"))
    }
}

#[cfg(unix)]
fn build_children(entries: &HashMap<String, SyntheticMeta>) -> HashMap<String, Vec<String>> {
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for (vpath, meta) in entries {
        if meta.is_dir {
            children.entry(vpath.clone()).or_default();
        }
        if let Some((parent, name)) = vpath.rsplit_once('/') {
            children
                .entry(parent.to_owned())
                .or_default()
                .push(name.to_owned());
        }
    }
    for kids in children.values_mut() {
        kids.sort();
    }
    children
}

#[cfg(unix)]
fn commit_bytes(tree: Oid, timestamp: i64) -> Vec<u8> {
    // Inherit only the committer timestamp, normalized to UTC.
    let signature = format!("ratarmount <sandbox@ratarmount.invalid> {timestamp} +0000");
    format!("tree {tree}\nauthor {signature}\ncommitter {signature}\n\nSynthetic sandbox HEAD\n")
        .into_bytes()
}

#[cfg(unix)]
struct IndexEntryData {
    path: String,
    mode: u32,
    oid: Oid,
    size: usize,
}

#[cfg(unix)]
struct CacheTreeNode {
    /// `None` when this node or a descendant omitted an empty subtree (invalidated entry `-1`).
    oid: Option<Oid>,
    entry_count: usize,
    /// Subtrees sorted by `(name.len(), name.as_bytes())`, matching Git's `subtree_name_cmp`.
    subtrees: Vec<(String, CacheTreeNode)>,
}

#[cfg(unix)]
fn write_cache_tree_node(name: &str, node: &CacheTreeNode, out: &mut Vec<u8>) {
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    if let Some(oid) = node.oid {
        let _ = writeln!(
            out_fmt_str(out),
            "{} {}",
            node.entry_count,
            node.subtrees.len()
        );
        out.extend_from_slice(oid.as_bytes());
    } else {
        let _ = writeln!(out_fmt_str(out), "-1 {}", node.subtrees.len());
    }
    for (child_name, child) in &node.subtrees {
        write_cache_tree_node(child_name, child, out);
    }
}

#[cfg(unix)]
struct VecFmt<'a>(&'a mut Vec<u8>);

#[cfg(unix)]
impl std::fmt::Write for VecFmt<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

#[cfg(unix)]
fn out_fmt_str(out: &mut Vec<u8>) -> VecFmt<'_> {
    VecFmt(out)
}

#[cfg(unix)]
fn index_bytes(
    mut entries: Vec<IndexEntryData>,
    cache_tree: &CacheTreeNode,
    timestamp: i64,
) -> Result<Vec<u8>> {
    // Git index v2 requires entries sorted in ascending unsigned byte order of path.
    entries.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let entry_count = u32::try_from(entries.len())
        .map_err(|_| GitError::Msg("synthetic Git index exceeds u32 entry limit".into()))?;
    // Serialize the documented v2 format plus the standard `TREE` cache-tree extension.
    let mut bytes = Vec::with_capacity(12 + entries.len() * 80 + 64);
    bytes.extend_from_slice(b"DIRC");
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&entry_count.to_be_bytes());
    let time = timestamp.clamp(0, i32::MAX as i64) as u32;
    for entry in &entries {
        let start = bytes.len();
        // ctime, mtime, dev, ino, mode, uid, gid, size (Git truncates size to 32 bits).
        for field in [time, 0, time, 0, 0, 0, entry.mode, 0, 0, entry.size as u32] {
            bytes.extend_from_slice(&field.to_be_bytes());
        }
        bytes.extend_from_slice(entry.oid.as_bytes());
        let path_bytes = entry.path.as_bytes();
        bytes.extend_from_slice(&(path_bytes.len().min(0xfff) as u16).to_be_bytes());
        bytes.extend_from_slice(path_bytes);
        bytes.push(0);
        while !(bytes.len() - start).is_multiple_of(8) {
            bytes.push(0);
        }
    }
    let mut tree_ext = Vec::new();
    write_cache_tree_node("", cache_tree, &mut tree_ext);
    if let Ok(ext_len) = u32::try_from(tree_ext.len()) {
        bytes.extend_from_slice(b"TREE");
        bytes.extend_from_slice(&ext_len.to_be_bytes());
        bytes.extend_from_slice(&tree_ext);
    }
    let checksum = Sha1::digest(&bytes);
    bytes.extend_from_slice(&checksum);
    Ok(bytes)
}

#[cfg(unix)]
fn compress_to_file(
    compress: &mut Compress,
    out_buf: &mut [u8],
    file: &mut File,
    mut input: &[u8],
    flush: FlushCompress,
) -> Result<()> {
    loop {
        let before_in = compress.total_in();
        let before_out = compress.total_out();
        let status = compress
            .compress(input, out_buf, flush)
            .map_err(|e| GitError::Msg(format!("zlib compress failed: {e}")))?;
        let consumed = (compress.total_in() - before_in) as usize;
        let produced = (compress.total_out() - before_out) as usize;
        input = &input[consumed..];
        if produced > 0 {
            file.write_all(&out_buf[..produced])?;
        }
        match flush {
            FlushCompress::Finish => {
                if status == Status::StreamEnd {
                    return Ok(());
                }
                if consumed == 0 && produced == 0 {
                    return Err(GitError::Msg("zlib compress stalled during finish".into()));
                }
            }
            _ => {
                if input.is_empty() {
                    return Ok(());
                }
                if consumed == 0 && produced == 0 {
                    return Err(GitError::Msg("zlib compress stalled".into()));
                }
            }
        }
    }
}

#[cfg(unix)]
struct BuildCtx<'a> {
    odb: &'a git2::Odb<'a>,
    tree: Oid,
    timestamp: i64,
    compress: Compress,
    out_buf: Vec<u8>,
    entries: HashMap<String, SyntheticMeta>,
    stamps: HashMap<String, Stamp>,
}

#[cfg(unix)]
impl BuildCtx<'_> {
    fn write_file(
        &mut self,
        dir: &Directory,
        file_name: &str,
        rel_path: &str,
        value: &Expected,
    ) -> Result<()> {
        let mut file = dir.create_file(file_name.as_ref())?;
        match value {
            Expected::Bytes(bytes) => {
                file.write_all(bytes)?;
            }
            Expected::Object(oid, kind, size) => {
                let header = format!("{} {size}\0", kind.str());
                let mut hash = Sha1::new();
                hash.update(header.as_bytes());
                self.compress.reset();
                compress_to_file(
                    &mut self.compress,
                    &mut self.out_buf,
                    &mut file,
                    header.as_bytes(),
                    FlushCompress::None,
                )?;
                let actual_len = if *kind == ObjectType::Commit {
                    let data = commit_bytes(self.tree, self.timestamp);
                    hash.update(&data);
                    compress_to_file(
                        &mut self.compress,
                        &mut self.out_buf,
                        &mut file,
                        &data,
                        FlushCompress::Finish,
                    )?;
                    data.len()
                } else {
                    let obj = self.odb.read(*oid)?;
                    let data = obj.data();
                    hash.update(data);
                    compress_to_file(
                        &mut self.compress,
                        &mut self.out_buf,
                        &mut file,
                        data,
                        FlushCompress::Finish,
                    )?;
                    data.len()
                };
                if actual_len != *size || hash.finalize().as_slice() != oid.as_bytes() {
                    return Err(GitError::Msg("cache object content mismatch".into()));
                }
            }
        }
        let meta = file.metadata()?;
        secure_cache::check_private(&meta)?;
        self.stamps
            .insert(format!(".git/{rel_path}"), Stamp::of(&meta));
        insert_metadata(rel_path, &meta, &mut self.entries);
        Ok(())
    }
}

#[cfg(unix)]
fn build_repository(
    source: &Repository,
    tree: Oid,
    timestamp: i64,
    root: &Directory,
    expected: &BTreeMap<String, Expected>,
) -> Result<(HashMap<String, SyntheticMeta>, HashMap<String, Stamp>)> {
    // Everything, including staging and intermediate directories, is created
    // relative to pinned directory fds. No templates or source config are used.
    let odb = source.odb()?;
    let mut ctx = BuildCtx {
        odb: &odb,
        tree,
        timestamp,
        compress: Compress::new(Compression::fast(), true),
        out_buf: vec![0u8; ZLIB_BUF_SIZE],
        entries: HashMap::with_capacity(expected.len() + 32),
        stamps: HashMap::with_capacity(expected.len()),
    };
    let mut objects_dir: Option<Directory> = None;
    let mut active_shard: Option<(String, Directory)> = None;

    for (path, value) in expected {
        if let Some(rest) = path.strip_prefix("objects/") {
            if let Some((shard, file_name)) = rest.split_once('/') {
                if !file_name.contains('/') {
                    let objects = match &objects_dir {
                        Some(d) => d,
                        None => {
                            root.mkdir("objects".as_ref())?;
                            objects_dir.insert(root.child("objects".as_ref())?)
                        }
                    };
                    let need_new_shard = active_shard
                        .as_ref()
                        .is_none_or(|(current, _)| current != shard);
                    if need_new_shard {
                        if let Some((old_shard, old_dir)) = active_shard.take() {
                            insert_metadata(
                                &format!("objects/{old_shard}"),
                                &old_dir.0.metadata()?,
                                &mut ctx.entries,
                            );
                        }
                        objects.mkdir(shard.as_ref())?;
                        let dir = objects.child(shard.as_ref())?;
                        active_shard = Some((shard.to_owned(), dir));
                    }
                    let shard_dir = &active_shard.as_ref().expect("shard just opened").1;
                    ctx.write_file(shard_dir, file_name, path, value)?;
                    continue;
                }
            }
        }

        let mut current: Option<Directory> = None;
        let mut prefix = String::new();
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            let dir = current.as_ref().unwrap_or(root);
            if parts.peek().is_some() {
                dir.mkdir(part.as_ref())?;
                let child = dir.child(part.as_ref())?;
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                insert_metadata(&prefix, &child.0.metadata()?, &mut ctx.entries);
                current = Some(child);
            } else {
                ctx.write_file(dir, part, path, value)?;
            }
        }
    }

    if let Some((old_shard, old_dir)) = active_shard.take() {
        insert_metadata(
            &format!("objects/{old_shard}"),
            &old_dir.0.metadata()?,
            &mut ctx.entries,
        );
    }
    if let Some(objects) = objects_dir.take() {
        insert_metadata("objects", &objects.0.metadata()?, &mut ctx.entries);
    }
    insert_metadata("", &root.0.metadata()?, &mut ctx.entries);
    Ok((ctx.entries, ctx.stamps))
}

#[cfg(unix)]
enum Expected {
    Bytes(Vec<u8>),
    Object(Oid, ObjectType, usize),
}

#[cfg(unix)]
fn object_path(oid: Oid) -> String {
    let hex = oid.to_string();
    format!("objects/{}/{}", &hex[..2], &hex[2..])
}

#[cfg(unix)]
fn expected_files(
    source: &Repository,
    tree: Oid,
    timestamp: i64,
) -> Result<BTreeMap<String, Expected>> {
    struct WalkCtx<'a> {
        source: &'a Repository,
        odb: &'a git2::Odb<'a>,
        files: BTreeMap<String, Expected>,
        seen: HashMap<Oid, (ObjectType, usize)>,
        leaves: Vec<IndexEntryData>,
    }

    fn walk_tree(ctx: &mut WalkCtx<'_>, tree_oid: Oid, prefix: &str) -> Result<CacheTreeNode> {
        let git_tree = ctx.source.find_tree(tree_oid)?;
        let mut subtrees = Vec::new();
        let mut entry_count = 0usize;
        let mut valid = true;
        for entry in git_tree.iter() {
            let (name, size) =
                validate_tree_entry(ctx.source, ctx.odb, &entry, &mut ctx.seen, &mut ctx.files)?;
            let child_path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if entry.filemode() == 0o040000 {
                let child_node = walk_tree(ctx, entry.id(), &child_path)?;
                if child_node.entry_count == 0 {
                    // Git indexes cannot represent empty subtrees; omit the empty
                    // subtree and invalidate ancestors so `GIT_TEST_CHECK_CACHE_TREE=1`
                    // stays valid while non-empty sibling subtrees remain cached.
                    valid = false;
                } else {
                    if child_node.oid.is_none() {
                        valid = false;
                    }
                    entry_count += child_node.entry_count;
                    subtrees.push((name.to_owned(), child_node));
                }
            } else {
                entry_count += 1;
                ctx.leaves.push(IndexEntryData {
                    path: child_path,
                    mode: entry.filemode() as u32,
                    oid: entry.id(),
                    size,
                });
            }
        }
        // Match Git's `subtree_name_cmp`: length first, then raw byte order.
        subtrees.sort_unstable_by(|(a, _), (b, _)| {
            (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes()))
        });
        Ok(CacheTreeNode {
            oid: valid.then_some(tree_oid),
            entry_count,
            subtrees,
        })
    }

    let odb = source.odb()?;
    let (root_size, root_kind) = odb.read_header(tree)?;
    if root_kind != ObjectType::Tree {
        return Err(GitError::Msg(format!(
            "unexpected Git object type for tree {tree}"
        )));
    }
    let commit = commit_bytes(tree, timestamp);
    let head = Oid::hash_object(ObjectType::Commit, &commit)?;
    let mut ctx = WalkCtx {
        source,
        odb: &odb,
        files: BTreeMap::new(),
        seen: HashMap::new(),
        leaves: Vec::new(),
    };
    ctx.seen.insert(tree, (root_kind, root_size));
    ctx.files.insert(
        object_path(tree),
        Expected::Object(tree, root_kind, root_size),
    );
    let cache_tree = walk_tree(&mut ctx, tree, "")?;
    ctx.files.extend([
        ("HEAD".into(), Expected::Bytes(HEAD.to_vec())),
        ("config".into(), Expected::Bytes(CONFIG.to_vec())),
        (
            "refs/heads/sandbox".into(),
            Expected::Bytes(format!("{head}\n").into_bytes()),
        ),
        (
            "index".into(),
            Expected::Bytes(index_bytes(ctx.leaves, &cache_tree, timestamp)?),
        ),
        (
            object_path(head),
            Expected::Object(head, ObjectType::Commit, commit.len()),
        ),
    ]);
    Ok(ctx.files)
}

#[cfg(unix)]
fn has_expected_prefix(expected: &BTreeMap<String, Expected>, dir_path: &str) -> bool {
    let prefix = format!("{dir_path}/");
    expected
        .range::<str, _>((
            std::ops::Bound::Included(prefix.as_str()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|(key, _)| key.starts_with(&prefix))
}

#[cfg(unix)]
struct ValidateCtx<'a> {
    expected: &'a BTreeMap<String, Expected>,
    actual: HashSet<String>,
    entries: HashMap<String, SyntheticMeta>,
    stamps: HashMap<String, Stamp>,
    decompress: Decompress,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

#[cfg(unix)]
fn validate_directory(dir: &Directory, path: &str, ctx: &mut ValidateCtx<'_>) -> Result<()> {
    let dir_meta = dir.0.metadata()?;
    secure_cache::check_private(&dir_meta)?;
    insert_metadata(path, &dir_meta, &mut ctx.entries);
    for name in dir.names()? {
        let name_str = name
            .to_str()
            .ok_or_else(|| GitError::Msg("non-UTF-8 cache filename".into()))?;
        let child = if path.is_empty() {
            name_str.into()
        } else {
            format!("{path}/{name_str}")
        };
        if let Some(value) = ctx.expected.get(&child) {
            let mut file = dir.file(&name)?;
            let before = file.metadata()?;
            validate_file(&mut file, value, before.len(), ctx)?;
            let stamp = Stamp::of(&before);
            if stamp != Stamp::of(&file.metadata()?) {
                return Err(GitError::Msg("cache file changed during validation".into()));
            }
            ctx.stamps.insert(format!(".git/{child}"), stamp);
            insert_metadata(&child, &before, &mut ctx.entries);
            ctx.actual.insert(child);
        } else if has_expected_prefix(ctx.expected, &child) {
            validate_directory(&dir.child(&name)?, &child, ctx)?;
        } else {
            return Err(GitError::Msg(format!("unexpected cache path {child}")));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_file(
    file: &mut File,
    expected: &Expected,
    compressed_len: u64,
    ctx: &mut ValidateCtx<'_>,
) -> Result<()> {
    match expected {
        Expected::Bytes(bytes) => {
            if compressed_len != bytes.len() as u64 {
                return Err(GitError::Msg("cache metadata content mismatch".into()));
            }
            let mut actual = Vec::with_capacity(bytes.len());
            file.take(bytes.len() as u64 + 1).read_to_end(&mut actual)?;
            if &actual != bytes {
                return Err(GitError::Msg("cache metadata content mismatch".into()));
            }
        }
        Expected::Object(oid, kind, size) => {
            let header = format!("{} {size}\0", kind.str());
            let header_bytes = header.as_bytes();
            let mut header_pos = 0usize;
            let mut body_seen = 0usize;
            let mut hash = Sha1::new();
            ctx.decompress.reset(true);

            let mut in_pos = 0usize;
            let mut in_len = 0usize;
            let mut eof = false;
            loop {
                if in_pos == in_len && !eof {
                    in_len = file.read(&mut ctx.in_buf)?;
                    in_pos = 0;
                    if in_len == 0 {
                        eof = true;
                    }
                }
                let before_in = ctx.decompress.total_in();
                let before_out = ctx.decompress.total_out();
                let status = ctx
                    .decompress
                    .decompress(
                        &ctx.in_buf[in_pos..in_len],
                        &mut ctx.out_buf,
                        FlushDecompress::None,
                    )
                    .map_err(|e| GitError::Msg(format!("cache object zlib error: {e}")))?;
                let consumed = (ctx.decompress.total_in() - before_in) as usize;
                let produced = (ctx.decompress.total_out() - before_out) as usize;
                in_pos += consumed;
                if produced > 0 {
                    let chunk = &ctx.out_buf[..produced];
                    hash.update(chunk);
                    let mut offset = 0usize;
                    if header_pos < header_bytes.len() {
                        let take = (header_bytes.len() - header_pos).min(chunk.len());
                        if chunk[..take] != header_bytes[header_pos..header_pos + take] {
                            return Err(GitError::Msg("cache object header mismatch".into()));
                        }
                        header_pos += take;
                        offset = take;
                    }
                    body_seen = body_seen.saturating_add(chunk.len() - offset);
                    if body_seen > *size {
                        return Err(GitError::Msg("cache object content mismatch".into()));
                    }
                }
                match status {
                    Status::StreamEnd => break,
                    Status::Ok | Status::BufError => {
                        if consumed == 0 && produced == 0 && eof {
                            return Err(GitError::Msg("cache object content mismatch".into()));
                        }
                    }
                }
            }
            if header_pos != header_bytes.len()
                || body_seen != *size
                || ctx.decompress.total_in() != compressed_len
                || in_pos != in_len
                || (!eof && file.read(&mut [0u8; 1])? != 0)
                || hash.finalize().as_slice() != oid.as_bytes()
            {
                return Err(GitError::Msg("cache object content mismatch".into()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn insert_metadata(path: &str, meta: &fs::Metadata, entries: &mut HashMap<String, SyntheticMeta>) {
    let vpath = if path.is_empty() {
        ".git".into()
    } else {
        format!(".git/{path}")
    };
    let mtime = meta
        .modified()
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    entries.insert(
        vpath,
        SyntheticMeta {
            size: if meta.is_file() { meta.len() } else { 0 },
            mtime,
            is_dir: meta.is_dir(),
        },
    );
}

#[cfg(unix)]
fn validate_tree_entry<'a>(
    source: &Repository,
    odb: &git2::Odb<'_>,
    entry: &'a git2::TreeEntry<'_>,
    seen: &mut HashMap<Oid, (ObjectType, usize)>,
    files: &mut BTreeMap<String, Expected>,
) -> Result<(&'a str, usize)> {
    let name = entry
        .name()
        .ok_or_else(|| GitError::Msg("synthetic Git requires UTF-8 filenames".into()))?;
    if name.eq_ignore_ascii_case(".git")
        || name.contains('\\')
        || Path::new(name).components().count() != 1
        || !matches!(
            Path::new(name).components().next(),
            Some(Component::Normal(_))
        )
    {
        return Err(GitError::Msg(format!(
            "unsupported synthetic Git tree entry {name:?}"
        )));
    }
    let expected_kind = if entry.filemode() == 0o040000 {
        ObjectType::Tree
    } else {
        ObjectType::Blob
    };
    let size = if entry.filemode() == 0o160000 {
        0
    } else {
        let oid = entry.id();
        let (kind, size) = if let Some(&cached) = seen.get(&oid) {
            cached
        } else {
            let (size, kind) = odb.read_header(oid)?;
            seen.insert(oid, (kind, size));
            files.insert(object_path(oid), Expected::Object(oid, kind, size));
            (kind, size)
        };
        if kind != expected_kind {
            return Err(GitError::Msg(format!(
                "unexpected Git object type at {name:?}"
            )));
        }
        size
    };
    match entry.filemode() {
        0o040000 | 0o100644 | 0o100755 => {}
        0o120000 => {
            let target = source.find_blob(entry.id())?;
            if std::str::from_utf8(target.content()).is_err() || target.content().contains(&0) {
                return Err(GitError::Msg(format!(
                    "synthetic Git requires UTF-8 symlink targets without NUL: {name:?}"
                )));
            }
        }
        _ => {
            return Err(GitError::Msg(format!(
                "synthetic Git does not support gitlinks or mode {:o} at {name:?}",
                entry.filemode()
            )))
        }
    }
    Ok((name, size))
}

#[cfg(all(test, not(unix)))]
mod tests {
    use super::*;

    /// Regression: platforms without no-follow cache access must fail closed.
    #[test]
    fn regression_synthetic_cache_requires_supported_no_follow_access() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init(dir.path()).unwrap();
        let error =
            SyntheticGit::build(&repo, repo.path(), Oid::zero(), Oid::zero(), 0, dir.path())
                .err()
                .unwrap()
                .to_string();
        assert!(error.contains("requires Unix no-follow cache access"));
    }
}
