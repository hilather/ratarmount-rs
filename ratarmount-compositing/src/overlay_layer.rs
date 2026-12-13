//! Read-only views of write-overlay directories, composed from bottom to top.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ratarmount_core::{
    create_root_file_info, metadata_mode, normpath, normpath_cow, read_exact_or_short, ArchiveRead,
    BackingExtent, CheapDirent, FileInfo, ListModeResult, ListResult, MountSource, UserData,
    S_IFMT, S_IFREG,
};
use rusqlite::OpenFlags;

use crate::write_overlay::{file_info_from_overlay_meta, open_options_nofollow, set_info_atime};
use crate::{is_overlay_internal_path, OverlayMetadata, HIDDEN_DB};

/// Whether the caller guarantees that the overlay directory will not change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Immutability {
    /// A sealed layer. SQLite opens with `mode=ro&immutable=1` and takes no locks.
    Immutable,
    /// An unsealed layer. SQLite opens read-only and can report a busy writer.
    /// Rows are still a construction-time snapshot; reopen to refresh them.
    Shared,
}

/// Entry provenance in a composed lower view. Lower layers are numbered from 1,
/// bottom to top, matching their order in [`compose_stack`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayerIndex {
    Base,
    Lower(usize),
}

impl std::fmt::Display for LayerIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Base => f.write_str("base"),
            Self::Lower(index) => write!(f, "lower:{index}"),
        }
    }
}

/// Pre-scanned host entry index for sealed (`Immutability::Immutable`) layers.
/// Caches host `FileInfo` (including mode overrides, symlink targets, and layer
/// cookies) so sealed-layer lookups and directory listings do 0 host syscalls.
struct SealedHostEntry {
    is_dir: bool,
    info: Option<FileInfo>,
}

struct SealedHostIndex {
    /// Normalized mount path (e.g. `"/lib/Foo.pm"`) -> directory flag + cached `FileInfo`.
    entries: HashMap<String, SealedHostEntry>,
    /// Normalized parent dir (e.g. `"/"` or `"/lib"`) -> non-internal child names.
    children: HashMap<String, Vec<String>>,
}

enum SealedPathStatus<'a> {
    /// Entry exists on host (all proper ancestors are real directories).
    Present(Option<&'a FileInfo>),
    /// A proper ancestor on host is a non-directory (file or symlink); hide descendants.
    BlockedByNonDir,
    /// Not present on host and no non-directory ancestor blocks it.
    Absent,
}

enum SealedDirStatus<'a> {
    /// Path or an ancestor on host is a non-directory; directory listing must fail.
    BlockedByNonDir,
    /// Directory exists on host with these non-internal child names.
    HostDir(&'a [String]),
    /// Directory does not exist on host (and no non-directory ancestor blocks it).
    NotOnHost,
}

impl SealedHostIndex {
    fn build(
        root: &Path,
        layer_index: usize,
        metadata: &HashMap<String, OverlayMetadata>,
    ) -> Option<Self> {
        let mut entries = HashMap::new();
        let mut children: HashMap<String, Vec<String>> = HashMap::new();
        fn walk(
            dir: &Path,
            mount_dir: &str,
            layer_index: usize,
            metadata: &HashMap<String, OverlayMetadata>,
            entries: &mut HashMap<String, SealedHostEntry>,
            children: &mut HashMap<String, Vec<String>>,
        ) -> io::Result<()> {
            let mut dir_children = Vec::new();
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_overlay_internal_path(&name) {
                    continue;
                }
                let child_path = entry.path();
                let meta = fs::symlink_metadata(&child_path)?;
                let is_dir = meta.is_dir();
                let full = join(mount_dir, &name);
                let mut fi = file_info_from_overlay_meta(&full, &child_path, &meta);
                if let Some(mode) = metadata.get(&full).and_then(|m| m.mode) {
                    fi.mode = (fi.mode & !0o7777) | (mode & 0o7777);
                }
                fi.userdata.pop();
                fi.userdata.push(UserData::Other(format!(
                    "overlay-layer:{layer_index}:host:{full}"
                )));
                entries.insert(
                    full.clone(),
                    SealedHostEntry {
                        is_dir,
                        info: Some(fi),
                    },
                );
                dir_children.push(name);
                if is_dir {
                    walk(&child_path, &full, layer_index, metadata, entries, children)?;
                }
            }
            if !dir_children.is_empty() {
                children.insert(mount_dir.to_string(), dir_children);
            }
            Ok(())
        }
        walk(
            root,
            "/",
            layer_index,
            metadata,
            &mut entries,
            &mut children,
        )
        .ok()?;
        Some(Self { entries, children })
    }

    fn from_relative_entries(rel_entries: impl IntoIterator<Item = (String, bool)>) -> Self {
        let mut entries = HashMap::new();
        let mut children: HashMap<String, Vec<String>> = HashMap::new();
        for (rel, is_dir) in rel_entries {
            if rel.is_empty() {
                continue;
            }
            let full = format!("/{rel}");
            let (parent, name) = match full.rsplit_once('/') {
                Some(("", name)) => ("/", name.to_string()),
                Some((p, name)) => (p, name.to_string()),
                None => continue,
            };
            entries.insert(full.clone(), SealedHostEntry { is_dir, info: None });
            children.entry(parent.to_string()).or_default().push(name);
        }
        Self { entries, children }
    }

    fn has_nondir_ancestor(&self, norm_path: &str) -> bool {
        if self.entries.is_empty() || norm_path == "/" {
            return false;
        }
        let bytes = norm_path.as_bytes();
        for (i, &b) in bytes.iter().enumerate().skip(1) {
            if b == b'/' {
                match self.entries.get(&norm_path[..i]) {
                    Some(e) if !e.is_dir => return true,
                    Some(_) => {}
                    None => return false,
                }
            }
        }
        false
    }

    fn lookup_status(&self, norm_path: &str) -> SealedPathStatus<'_> {
        if self.entries.is_empty() {
            return SealedPathStatus::Absent;
        }
        if let Some(entry) = self.entries.get(norm_path) {
            return SealedPathStatus::Present(entry.info.as_ref());
        }
        if self.has_nondir_ancestor(norm_path) {
            return SealedPathStatus::BlockedByNonDir;
        }
        SealedPathStatus::Absent
    }

    fn cached_info(&self, norm_path: &str) -> Option<&FileInfo> {
        self.entries.get(norm_path).and_then(|e| e.info.as_ref())
    }

    fn dir_status(&self, norm_path: &str) -> SealedDirStatus<'_> {
        if norm_path == "/" {
            return match self.children.get("/") {
                Some(names) => SealedDirStatus::HostDir(names.as_slice()),
                None => SealedDirStatus::NotOnHost,
            };
        }
        if self.entries.is_empty() {
            return SealedDirStatus::NotOnHost;
        }
        match self.entries.get(norm_path) {
            Some(e) if !e.is_dir => SealedDirStatus::BlockedByNonDir,
            Some(_) => match self.children.get(norm_path) {
                Some(names) => SealedDirStatus::HostDir(names.as_slice()),
                None => SealedDirStatus::HostDir(&[]),
            },
            None => {
                if self.has_nondir_ancestor(norm_path) {
                    SealedDirStatus::BlockedByNonDir
                } else {
                    SealedDirStatus::NotOnHost
                }
            }
        }
    }
}

/// One overlay directory over an existing view. Construction reads all SQL rows
/// in one transaction and closes the database; lookups never query SQLite.
/// Host files remain on disk and are opened independently for each reader.
///
/// Like `WriteOverlay`, host metadata supplies materialized entries, with
/// permission overrides from `overlay_metadata` (also used to preserve sealed
/// modes). All metadata overrides apply to entries inherited from the inner view.
/// This includes rows created by chmod/utime without copying a payload.
pub struct ReadOnlyOverlayLayer {
    inner: Arc<dyn MountSource>,
    root: PathBuf,
    immutability: Immutability,
    index: usize,
    // The files table's mode/mtime/uid/gid are bookkeeping, not read metadata.
    rows: HashMap<String, bool>,
    metadata: HashMap<String, OverlayMetadata>,
    xattrs: HashMap<String, BTreeMap<String, Option<Vec<u8>>>>,
    sealed_host: Option<SealedHostIndex>,
}

impl ReadOnlyOverlayLayer {
    pub fn new(
        inner: Arc<dyn MountSource>,
        overlay: impl AsRef<Path>,
        immutability: Immutability,
    ) -> io::Result<Self> {
        let dir = overlay.as_ref();
        let root = dir.canonicalize().map_err(|e| directory_error(dir, e))?;
        // Fail at construction, rather than quietly presenting only the base.
        for entry in fs::read_dir(&root).map_err(|e| directory_error(dir, e))? {
            entry.map_err(|e| directory_error(dir, e))?;
        }
        let db_path = root.join(HIDDEN_DB);
        let db_meta = fs::symlink_metadata(&db_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("overlay database {}: {e}", db_path.display()),
            )
        })?;
        if !db_meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "overlay database {} is not a regular file",
                    db_path.display()
                ),
            ));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let name = match immutability {
            Immutability::Immutable => crate::DbName::Immutable,
            Immutability::Shared => crate::DbName::Path,
        };
        let conn = crate::open_overlay_db(&db_path, flags, name)
            .map_err(|e| e.into_io_with(|e| database_error(&root, e)))?;
        conn.busy_timeout(std::time::Duration::ZERO)
            .map_err(|e| database_error(&root, e))?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| database_error(&root, e))?;
        // Read the marker and rows in the same snapshot, including when an
        // immutable lower changed after the supervisor's preflight.
        let marker = crate::relaxed_durability::read_marker(&tx).map_err(|error| match error {
            crate::OverlayError::Sqlite(error) => database_error(&root, error),
            other => io::Error::other(other),
        })?;
        crate::relaxed_durability::refuse_unclean_marker(marker.as_deref())
            .map_err(|e| io::Error::other(format!("overlay {}: {e}", root.display())))?;
        let tables: Vec<String> = tx
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .and_then(|mut stmt| stmt.query_map([], |r| r.get(0))?.collect())
            .map_err(|e| database_error(&root, e))?;
        if !tables.iter().any(|t| t == "files") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "overlay database {} has no files table; its deletions would be lost \
                     (unlinked archive members reappear). Restore it, or use a new empty folder",
                    db_path.display()
                ),
            ));
        }
        let rows = tx
            .prepare("SELECT path,name,deleted FROM files")
            .and_then(|mut stmt| {
                stmt.query_map([], |r| {
                    let folder: String = r.get(0)?;
                    let name: String = r.get(1)?;
                    let deleted: Option<i64> = r.get(2)?;
                    Ok((normpath(&join(&folder, &name)), deleted == Some(1)))
                })?
                .collect::<rusqlite::Result<HashMap<_, _>>>()
            })
            .map_err(|e| database_error(&root, e))?;
        // Legacy overlays can predate either auxiliary table. A writer would
        // create the missing tables empty; a read-only layer leaves them absent.
        let mut metadata = HashMap::new();
        if tables.iter().any(|t| t == "overlay_metadata") {
            let mut stmt = tx
                .prepare("SELECT path,mode,atime,mtime FROM overlay_metadata")
                .map_err(|e| database_error(&root, e))?;
            let attrs = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        OverlayMetadata {
                            mode: r.get(1)?,
                            atime: r.get(2)?,
                            mtime: r.get(3)?,
                            ..Default::default()
                        },
                    ))
                })
                .map_err(|e| database_error(&root, e))?;
            for row in attrs {
                let (path, attrs) = row.map_err(|e| database_error(&root, e))?;
                metadata.insert(normpath(&path), attrs);
            }
        }
        let mut xattrs = HashMap::<_, BTreeMap<_, _>>::new();
        if tables.iter().any(|t| t == "xattrs") {
            let mut stmt = tx
                .prepare("SELECT path,name,value FROM xattrs")
                .map_err(|e| database_error(&root, e))?;
            let attrs = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                })
                .map_err(|e| database_error(&root, e))?;
            for row in attrs {
                let (path, name, value) = row.map_err(|e| database_error(&root, e))?;
                xattrs
                    .entry(normpath(&path))
                    .or_default()
                    .insert(name, value);
            }
        }
        tx.commit().map_err(|e| database_error(&root, e))?;
        // Root cookies retain the depth even when a host entry replaces all of
        // the inner entry's cookies. This also supports manually nested layers.
        let index = inner
            .lookup("/", 0)
            .and_then(|fi| fi.userdata.iter().rev().find_map(layer_tag).map(|t| t.0))
            .unwrap_or(0)
            + 1;
        let sealed_host = if immutability == Immutability::Immutable {
            SealedHostIndex::build(&root, index, &metadata)
        } else {
            None
        };
        Ok(Self {
            inner,
            root,
            immutability,
            index,
            rows,
            metadata,
            xattrs,
            sealed_host,
        })
    }

    /// Open a read-only layer and collect validated `mentioned_paths` in a single
    /// SQLite transaction and host walk, avoiding duplicate DB opens and tree walks.
    pub(crate) fn open_with_mentioned_paths(
        inner: Arc<dyn MountSource>,
        overlay: impl AsRef<Path>,
        immutability: Immutability,
        host_entries: Vec<(String, bool)>,
    ) -> io::Result<(Self, BTreeSet<String>)> {
        let dir = overlay.as_ref();
        let root = dir.canonicalize().map_err(|e| directory_error(dir, e))?;
        let db_path = root.join(HIDDEN_DB);
        let db_meta = fs::symlink_metadata(&db_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("overlay database {}: {e}", db_path.display()),
            )
        })?;
        if !db_meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "overlay database {} is not a regular file",
                    db_path.display()
                ),
            ));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let name = match immutability {
            Immutability::Immutable => crate::DbName::Immutable,
            Immutability::Shared => crate::DbName::Path,
        };
        let conn = crate::open_overlay_db(&db_path, flags, name)
            .map_err(|e| e.into_io_with(|e| database_error(&root, e)))?;
        conn.busy_timeout(std::time::Duration::ZERO)
            .map_err(|e| database_error(&root, e))?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| database_error(&root, e))?;
        let marker = crate::relaxed_durability::read_marker(&tx).map_err(|error| match error {
            crate::OverlayError::Sqlite(error) => database_error(&root, error),
            other => io::Error::other(other),
        })?;
        crate::relaxed_durability::refuse_unclean_marker(marker.as_deref())
            .map_err(|e| io::Error::other(format!("overlay {}: {e}", root.display())))?;
        let tables: Vec<String> = tx
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .and_then(|mut stmt| stmt.query_map([], |r| r.get(0))?.collect())
            .map_err(|e| database_error(&root, e))?;
        if !tables.iter().any(|t| t == "files") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "overlay database {} has no files table; its deletions would be lost \
                     (unlinked archive members reappear). Restore it, or use a new empty folder",
                    db_path.display()
                ),
            ));
        }
        let mut rows = HashMap::new();
        let mut mentioned = BTreeSet::new();
        {
            let mut stmt = tx
                .prepare("SELECT path,name,deleted FROM files")
                .map_err(|e| database_error(&root, e))?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(|e| database_error(&root, e))?;
            for row in mapped {
                let (folder, name, deleted) = row.map_err(|e| database_error(&root, e))?;
                let original = format!("({folder:?}, {name:?})");
                if folder.is_empty() && name.is_empty() {
                    mentioned.insert(String::new());
                } else {
                    if name.contains('/') {
                        return Err(crate::overlay_changes::corrupt_row(&original));
                    }
                    crate::overlay_changes::validate_relative_path(&name)
                        .map_err(|_| crate::overlay_changes::corrupt_row(&original))?;
                    let parent = folder.strip_prefix('/').unwrap_or(&folder);
                    if !parent.is_empty() {
                        crate::overlay_changes::validate_relative_path(parent)
                            .map_err(|_| crate::overlay_changes::corrupt_row(&original))?;
                    }
                    mentioned.insert(if parent.is_empty() {
                        name.clone()
                    } else {
                        format!("{parent}/{name}")
                    });
                }
                rows.insert(normpath(&join(&folder, &name)), deleted == Some(1));
            }
        }
        let mut metadata = HashMap::new();
        if tables.iter().any(|t| t == "overlay_metadata") {
            let mut stmt = tx
                .prepare("SELECT path,mode,atime,mtime FROM overlay_metadata")
                .map_err(|e| database_error(&root, e))?;
            let attrs = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        OverlayMetadata {
                            mode: r.get(1)?,
                            atime: r.get(2)?,
                            mtime: r.get(3)?,
                            ..Default::default()
                        },
                    ))
                })
                .map_err(|e| database_error(&root, e))?;
            for row in attrs {
                let (path, attrs) = row.map_err(|e| database_error(&root, e))?;
                if path != "/" {
                    let rel = path.strip_prefix('/').unwrap_or(&path);
                    crate::overlay_changes::validate_relative_path(rel)
                        .map_err(|_| crate::overlay_changes::corrupt_row(&path))?;
                    mentioned.insert(rel.to_owned());
                }
                metadata.insert(normpath(&path), attrs);
            }
        }
        let mut xattrs = HashMap::<_, BTreeMap<_, _>>::new();
        if tables.iter().any(|t| t == "xattrs") {
            let mut stmt = tx
                .prepare("SELECT path,name,value FROM xattrs")
                .map_err(|e| database_error(&root, e))?;
            let attrs = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                })
                .map_err(|e| database_error(&root, e))?;
            for row in attrs {
                let (path, name, value) = row.map_err(|e| database_error(&root, e))?;
                xattrs
                    .entry(normpath(&path))
                    .or_default()
                    .insert(name, value);
            }
        }
        tx.commit().map_err(|e| database_error(&root, e))?;

        for (rel, _) in &host_entries {
            mentioned.insert(rel.clone());
        }
        mentioned.retain(|path| !crate::overlay_changes::internal_path(path));

        let index = inner
            .lookup("/", 0)
            .and_then(|fi| fi.userdata.iter().rev().find_map(layer_tag).map(|t| t.0))
            .unwrap_or(0)
            + 1;
        let sealed_host = if immutability == Immutability::Immutable {
            Some(SealedHostIndex::from_relative_entries(host_entries))
        } else {
            None
        };
        Ok((
            Self {
                inner,
                root,
                immutability,
                index,
                rows,
                metadata,
                xattrs,
                sealed_host,
            },
            mentioned,
        ))
    }

    /// Top-most layer supplying an entry or overriding its metadata/xattrs.
    /// Tombstoned and absent paths return `None`. For a writable top, callers
    /// determine `top` there before consulting this lower-view provenance.
    pub fn serving_layer(&self, path: &str) -> Option<LayerIndex> {
        serving_layer(self, path)
    }

    fn is_deleted(&self, path: &str) -> bool {
        path != "/" && self.rows.get(path) == Some(&true)
    }

    fn mentions(&self, path: &str) -> bool {
        self.rows.contains_key(path)
            || self.metadata.contains_key(path)
            || self.xattrs.contains_key(path)
    }

    /// Do not traverse symlinks in any host parent, even if their targets stay
    /// inside the layer. Symlinks are mount entries, never host directory aliases.
    fn host_path(&self, path: &str) -> io::Result<PathBuf> {
        let mut host = self.root.clone();
        let mut parts = path.trim_start_matches('/').split('/').peekable();
        while let Some(part) = parts.next() {
            host.push(part);
            if parts.peek().is_some() {
                let meta = fs::symlink_metadata(&host)?;
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!("overlay parent {} is not a directory", host.display()),
                    ));
                }
            }
        }
        Ok(host)
    }

    fn host_info_at(&self, host: &Path, meta: &fs::Metadata, path: &str) -> FileInfo {
        let mut fi = file_info_from_overlay_meta(path, host, meta);
        if let Some(mode) = self.metadata.get(path).and_then(|m| m.mode) {
            fi.mode = (fi.mode & !0o7777) | (mode & 0o7777);
        }
        fi.userdata.pop(); // Replace WriteOverlay's cookie with this layer's cookie.
        self.tag(&mut fi, "host", path);
        fi
    }

    fn host_path_direct(&self, norm_path: &str) -> PathBuf {
        if norm_path == "/" {
            self.root.clone()
        } else {
            self.root.join(norm_path.trim_start_matches('/'))
        }
    }

    /// Resolve a directory on host once for `list`/`list_dirents`, avoiding
    /// separate `can_list` and `host_entries` ancestor walks.
    /// Returns `None` if listing must be denied (tombstoned or non-directory on host).
    /// Returns `Some(Ok(Some(rd)))` for a host directory, `Some(Ok(None))` when not on host.
    fn prepare_shared_dir(&self, path: &str) -> Option<Option<fs::ReadDir>> {
        if self.is_deleted(path) {
            return None;
        }
        match self.host_path(path) {
            Ok(host) => match fs::symlink_metadata(&host) {
                Ok(meta) if meta.is_dir() => Some(fs::read_dir(&host).ok()),
                Ok(_) => None,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
                Err(_) => None,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
            Err(_) => None,
        }
    }

    fn apply_metadata(&self, path: &str, fi: &mut FileInfo) {
        if let Some(attrs) = self.metadata.get(path) {
            if let Some(mode) = attrs.mode {
                fi.mode = (fi.mode & !0o7777) | (mode & 0o7777);
            }
            if let Some(mtime) = attrs.mtime {
                fi.mtime = mtime;
            }
            if let Some(atime) = attrs.atime {
                set_info_atime(fi, atime);
            }
        }
    }

    fn tag(&self, fi: &mut FileInfo, kind: &str, path: &str) {
        fi.userdata.push(UserData::Other(format!(
            "overlay-layer:{}:{kind}:{path}",
            self.index
        )));
    }

    fn tag_inner(&self, fi: &mut FileInfo, path: &str) {
        self.apply_metadata(path, fi);
        self.tag(
            fi,
            if self.mentions(path) {
                "metadata"
            } else {
                "inner"
            },
            path,
        );
    }

    fn cookie<'a>(&self, fi: &'a FileInfo) -> Option<(&'a str, &'a str)> {
        let (index, kind, path) = layer_tag(fi.userdata.last()?)?;
        (index == self.index).then_some((kind, path))
    }

    fn inner_info(&self, fi: &FileInfo) -> FileInfo {
        let mut fi = fi.clone();
        if self.cookie(&fi).is_some() {
            fi.userdata.pop();
        }
        fi
    }

    fn open_host(&self, path: &str) -> io::Result<File> {
        if is_overlay_internal_path(path) || self.is_deleted(path) {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let host = self.host_path(path)?;
        if fs::symlink_metadata(&host)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("overlay refuses to follow symlink at {}", host.display()),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Pin each parent descriptor: checking symlink_metadata alone
            // leaves a race if an unsealed layer swaps a directory for a link.
            let mut file = {
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-B0149-M01","item":"<ratarmount_compositing::overlay_layer::ReadOnlyOverlayLayer>::open_host","disposition":"support","category":"builder-setup","reason":"Prepare the builder for this item's separately reviewed open/create leaf.","creation":{"policy":"none","basis":"Builder construction/setup only; the separate open/create leaf owns pathname acquisition and permissions."},"supports_disposition":"out-of-family","baseline_reason":"O_DIRECTORY | O_NOFOLLOW descriptor of the layer root that pins the openat walk; reads no file content"}"###
                )]
                let mut __inventory_value_0 = open_options_nofollow();
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-B0149-M02","item":"<ratarmount_compositing::overlay_layer::ReadOnlyOverlayLayer>::open_host","disposition":"out-of-family","category":"directory-handle-or-durability","reason":"O_DIRECTORY | O_NOFOLLOW descriptor of the layer root that pins the openat walk; reads no file content","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
                )]
                let __inventory_value_1 = __inventory_value_0
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(&self.root);
                __inventory_value_1
            }?;
            let path = normpath_cow(path);
            let mut parts = path.trim_start_matches('/').split('/').peekable();
            while let Some(part) = parts.next() {
                let flags = libc::O_RDONLY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK
                    | if parts.peek().is_some() {
                        libc::O_DIRECTORY
                    } else {
                        0
                    };
                // Admitted (R10-C): another name of an open overlay database
                // is refused without a descriptor of it being closed.
                #[expect(
                    clippy::disallowed_methods,
                    reason = r###"internal-read:v1 {"id":"IR-B0151-M01","item":"<ratarmount_compositing::overlay_layer::ReadOnlyOverlayLayer>::open_host","disposition":"residual","reason":"overlay payload descriptor (admitted open or borrowed raw descriptor); reverse-order payload ownership needs the excluded coordinator (db_inodes.rs:33)","family":"payload-admitted-readers","issue":"#196","category":"payload-admitted-readers","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
                )]
                let __inventory_assigned = File::from(ratarmount_core::db_inodes::openat_admitted(
                    Some(std::os::fd::AsFd::as_fd(&file)),
                    Path::new(part),
                    flags,
                    0,
                )?);
                file = __inventory_assigned;
            }
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            let mut options = open_options_nofollow();
            options.read(true);
            #[expect(
                clippy::disallowed_methods,
                reason = r###"internal-read:v1 {"id":"IR-B0152-I01","disposition":"residual","family":"payload-admitted-readers","issue":"#196","reason":"non-Unix overlay payload open (no admitted open off Unix); payload ownership needs the excluded coordinator","item":"<ratarmount_compositing::overlay_layer::ReadOnlyOverlayLayer>::open_host","native_observed":false,"creation":{"policy":"none","basis":"Existing non-Unix overlay payload opened read-only; there is no creation request."},"category":"overlay-payload"}"###
            )]
            let opened = options.open(host);
            opened
        }
    }

    fn attrs(&self, fi: &FileInfo) -> BTreeMap<String, Vec<u8>> {
        let Some((_, path)) = self.cookie(fi) else {
            return source_xattrs(self.inner.as_ref(), fi);
        };
        if self.lookup(path, 0).is_none() {
            return BTreeMap::new();
        }
        let mut attrs = self
            .inner
            .lookup(path, 0)
            .map(|fi| source_xattrs(self.inner.as_ref(), &fi))
            .unwrap_or_default();
        if let Some(rows) = self.xattrs.get(path) {
            // BTreeMap puts the replacement sentinel before every named row.
            for (name, value) in rows {
                if name.is_empty() {
                    attrs.clear();
                } else if let Some(value) = value {
                    attrs.insert(name.clone(), value.clone());
                } else {
                    attrs.remove(name);
                }
            }
        }
        attrs
    }
}

impl MountSource for ReadOnlyOverlayLayer {
    fn list(&self, path: &str) -> Option<ListResult> {
        if is_overlay_internal_path(path) {
            return None;
        }
        let path = normpath_cow(path);
        if self.is_deleted(&path) {
            return None;
        }
        let mut host_dir_rd = None;
        let mut sealed_children: Option<&[String]> = None;
        if let Some(index) = &self.sealed_host {
            match index.dir_status(&path) {
                SealedDirStatus::BlockedByNonDir => return None,
                SealedDirStatus::HostDir(names) => sealed_children = Some(names),
                SealedDirStatus::NotOnHost => {}
            }
        } else {
            host_dir_rd = self.prepare_shared_dir(&path)?;
        }

        let mut entries = BTreeMap::new();
        if let Some(base) = self.inner.list(&path) {
            let base = match base {
                ListResult::Infos(map) => map,
                ListResult::Names(names) => names
                    .into_iter()
                    .filter_map(|name| {
                        self.inner
                            .lookup(&join(&path, &name), 0)
                            .map(|fi| (name, fi))
                    })
                    .collect(),
            };
            for (name, mut fi) in base {
                let full = join(&path, &name);
                if !is_overlay_internal_path(&name) && !self.is_deleted(&full) {
                    self.tag_inner(&mut fi, &full);
                    entries.insert(name, fi);
                }
            }
        }
        if let Some(names) = sealed_children {
            let index = self.sealed_host.as_ref().expect("sealed host index");
            let mut parent_host: Option<PathBuf> = None;
            for name in names {
                let full = join(&path, name);
                if !self.is_deleted(&full) {
                    if let Some(fi) = index.cached_info(&full) {
                        entries.insert(name.clone(), fi.clone());
                    } else {
                        let parent =
                            parent_host.get_or_insert_with(|| self.host_path_direct(&path));
                        let child_host = parent.join(name);
                        if let Ok(meta) = fs::symlink_metadata(&child_host) {
                            entries
                                .insert(name.clone(), self.host_info_at(&child_host, &meta, &full));
                        }
                    }
                }
            }
        } else if let Some(rd) = host_dir_rd {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                let full = join(&path, &name);
                if !is_overlay_internal_path(&name) && !self.is_deleted(&full) {
                    let child_host = ent.path();
                    if let Ok(meta) = fs::symlink_metadata(&child_host) {
                        entries.insert(name, self.host_info_at(&child_host, &meta, &full));
                    }
                }
            }
        }
        if path == "/" || !entries.is_empty() || self.inner.is_dir(&path) {
            Some(ListResult::Infos(entries))
        } else {
            None
        }
    }

    fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        if is_overlay_internal_path(path) {
            return None;
        }
        let path = normpath_cow(path);
        if self.is_deleted(&path) {
            return None;
        }
        let mut host_dir_rd = None;
        let mut sealed_children: Option<&[String]> = None;
        if let Some(index) = &self.sealed_host {
            match index.dir_status(&path) {
                SealedDirStatus::BlockedByNonDir => return None,
                SealedDirStatus::HostDir(names) => sealed_children = Some(names),
                SealedDirStatus::NotOnHost => {}
            }
        } else {
            host_dir_rd = self.prepare_shared_dir(&path)?;
        }

        let mut entries = BTreeMap::new();
        if let Some(base) = self.inner.list_dirents(&path) {
            for mut d in base {
                let full = join(&path, &d.name);
                if is_overlay_internal_path(&d.name) || self.is_deleted(&full) {
                    continue;
                }
                if let Some(mode) = self.metadata.get(&full).and_then(|m| m.mode) {
                    d.mode = (d.mode & !0o7777) | (mode & 0o7777);
                }
                entries.insert(d.name.clone(), d);
            }
        }
        if let Some(names) = sealed_children {
            let index = self.sealed_host.as_ref().expect("sealed host index");
            let mut parent_host: Option<PathBuf> = None;
            for name in names {
                let full = join(&path, name);
                if self.is_deleted(&full) {
                    continue;
                }
                if let Some(fi) = index.cached_info(&full) {
                    entries.insert(
                        name.clone(),
                        CheapDirent {
                            name: name.clone(),
                            mode: fi.mode,
                            size: fi.size,
                        },
                    );
                } else {
                    let parent = parent_host.get_or_insert_with(|| self.host_path_direct(&path));
                    if let Ok(meta) = fs::symlink_metadata(parent.join(name)) {
                        entries.insert(
                            name.clone(),
                            CheapDirent {
                                name: name.clone(),
                                mode: self
                                    .metadata
                                    .get(&full)
                                    .and_then(|m| m.mode)
                                    .map_or(metadata_mode(&meta), |mode| {
                                        (metadata_mode(&meta) & !0o7777) | (mode & 0o7777)
                                    }),
                                size: meta.len(),
                            },
                        );
                    }
                }
            }
        } else if let Some(rd) = host_dir_rd {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                let full = join(&path, &name);
                if is_overlay_internal_path(&name) || self.is_deleted(&full) {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(ent.path()) {
                    entries.insert(
                        name.clone(),
                        CheapDirent {
                            name,
                            mode: self
                                .metadata
                                .get(&full)
                                .and_then(|m| m.mode)
                                .map_or(metadata_mode(&meta), |mode| {
                                    (metadata_mode(&meta) & !0o7777) | (mode & 0o7777)
                                }),
                            size: meta.len(),
                        },
                    );
                }
            }
        }
        if path == "/" || !entries.is_empty() || self.inner.is_dir(&path) {
            Some(entries.into_values().collect())
        } else {
            None
        }
    }

    fn list_mode(&self, path: &str) -> Option<ListModeResult> {
        Some(ListModeResult::Modes(
            self.list_dirents(path)?
                .into_iter()
                .map(|d| (d.name, d.mode))
                .collect(),
        ))
    }

    fn lookup(&self, path: &str, file_version: i32) -> Option<FileInfo> {
        if is_overlay_internal_path(path) {
            return None;
        }
        let path = normpath_cow(path);
        if path == "/" {
            let mut fi = create_root_file_info();
            self.apply_metadata(&path, &mut fi);
            self.tag(&mut fi, "root", &path);
            return Some(fi);
        }
        if self.is_deleted(&path) {
            return None;
        }
        if let Some(index) = &self.sealed_host {
            match index.lookup_status(&path) {
                SealedPathStatus::Present(Some(fi)) => return Some(fi.clone()),
                SealedPathStatus::Present(None) => {
                    let host = self.host_path_direct(&path);
                    if let Ok(meta) = fs::symlink_metadata(&host) {
                        return Some(self.host_info_at(&host, &meta, &path));
                    }
                }
                SealedPathStatus::BlockedByNonDir => return None,
                SealedPathStatus::Absent => {}
            }
        } else {
            match self.host_path(&path) {
                Ok(host) => {
                    if let Ok(meta) = fs::symlink_metadata(&host) {
                        return Some(self.host_info_at(&host, &meta, &path));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        self.inner.lookup(&path, file_version).map(|mut fi| {
            self.tag_inner(&mut fi, &path);
            fi
        })
    }

    fn open(&self, fi: &FileInfo, buffering: i32) -> io::Result<Box<dyn ArchiveRead>> {
        if let Some(("host", path)) = self.cookie(fi) {
            return Ok(Box::new(self.open_host(path)?));
        }
        self.inner.open(&self.inner_info(fi), buffering)
    }

    fn read(&self, fi: &FileInfo, size: usize, offset: u64) -> io::Result<Vec<u8>> {
        if let Some(("host", path)) = self.cookie(fi) {
            let mut file = self.open_host(path)?;
            file.seek(io::SeekFrom::Start(offset))?;
            let mut bytes = vec![0; size];
            let n = read_exact_or_short(&mut file, &mut bytes)?;
            bytes.truncate(n);
            return Ok(bytes);
        }
        self.inner.read(&self.inner_info(fi), size, offset)
    }

    fn member_seek_is_cheap(&self, fi: &FileInfo) -> bool {
        matches!(self.cookie(fi), Some(("host", _)))
            || self.inner.member_seek_is_cheap(&self.inner_info(fi))
    }

    fn supports_backing_extents(&self) -> bool {
        true
    }

    fn backing_extent(&self, fi: &FileInfo) -> Option<BackingExtent> {
        if let Some(("host", path)) = self.cookie(fi) {
            if fi.mode & S_IFMT != S_IFREG || !fi.linkname.is_empty() {
                return None;
            }
            let file = self.open_host(path).ok()?;
            let meta = file.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            return Some(BackingExtent {
                file,
                offset: 0,
                len: meta.len(),
            });
        }
        self.inner.backing_extent(&self.inner_info(fi))
    }

    fn content_generation(&self) -> u64 {
        self.inner.content_generation()
    }

    fn is_immutable(&self) -> bool {
        self.immutability == Immutability::Immutable && self.inner.is_immutable()
    }

    fn list_xattr(&self, fi: &FileInfo) -> Vec<String> {
        self.attrs(fi).into_keys().collect()
    }

    fn get_xattr(&self, fi: &FileInfo, key: &str) -> Option<Vec<u8>> {
        let Some((kind, path)) = self.cookie(fi) else {
            return self.inner.get_xattr(fi, key);
        };
        if self.is_deleted(path) {
            return None;
        }
        if let Some(rows) = self.xattrs.get(path) {
            if let Some(val) = rows.get(key) {
                return val.clone();
            }
            if rows.contains_key("") {
                return None;
            }
        }
        if kind == "host" {
            if !key.starts_with("user.") {
                return None;
            }
            return self
                .inner
                .lookup(path, 0)
                .and_then(|bfi| self.inner.get_xattr(&bfi, key));
        }
        self.inner.get_xattr(&self.inner_info(fi), key)
    }
}

/// Compose layers in bottom-to-top order. An empty list returns the base.
pub fn compose_stack(
    mut base: Arc<dyn MountSource>,
    layers: &[(PathBuf, Immutability)],
) -> io::Result<Arc<dyn MountSource>> {
    for (path, immutability) in layers {
        base = Arc::new(ReadOnlyOverlayLayer::new(base, path, *immutability)?);
    }
    Ok(base)
}

/// Extract provenance from an already-resolved [`FileInfo`] without another `lookup`.
pub(crate) fn serving_layer_from_info(fi: &FileInfo) -> LayerIndex {
    fi.userdata
        .iter()
        .rev()
        .filter_map(layer_tag)
        .find(|(_, kind, _)| *kind != "inner")
        .map_or(LayerIndex::Base, |(index, _, _)| LayerIndex::Lower(index))
}

/// Provenance for a path in the view returned by [`compose_stack`]. Metadata-only
/// mentions count as this layer; an untouched entry retains its lower origin.
pub fn serving_layer(source: &dyn MountSource, path: &str) -> Option<LayerIndex> {
    let fi = source.lookup(path, 0)?;
    Some(serving_layer_from_info(&fi))
}

fn layer_tag(data: &UserData) -> Option<(usize, &str, &str)> {
    let UserData::Other(tag) = data else {
        return None;
    };
    let (index, rest) = tag.strip_prefix("overlay-layer:")?.split_once(':')?;
    let (kind, path) = rest.split_once(':')?;
    Some((index.parse().ok()?, kind, path))
}

fn join(parent: &str, name: &str) -> String {
    format!("{}/{name}", parent.trim_end_matches('/'))
}

fn source_xattrs(source: &dyn MountSource, fi: &FileInfo) -> BTreeMap<String, Vec<u8>> {
    source
        .list_xattr(fi)
        .into_iter()
        .filter_map(|name| source.get_xattr(fi, &name).map(|value| (name, value)))
        .collect()
}

fn directory_error(dir: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("cannot read overlay directory {}: {error}", dir.display()),
    )
}

fn database_error(dir: &Path, error: rusqlite::Error) -> io::Error {
    let busy = matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    );
    io::Error::new(
        if busy {
            io::ErrorKind::WouldBlock
        } else {
            io::ErrorKind::InvalidData
        },
        format!(
            "cannot read overlay database in {}{}: {error}",
            dir.display(),
            if busy {
                " (busy: another writer may have the overlay mounted)"
            } else {
                ""
            }
        ),
    )
}

#[allow(dead_code)] // Retained main helper; checked overlay callers construct their URI internally.
pub(crate) fn immutable_uri(path: &Path) -> String {
    use std::fmt::Write;
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(byte) {
            uri.push(*byte as char);
        } else {
            write!(&mut uri, "%{byte:02X}").expect("write URI");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    uri
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{overlay_atime, WriteOverlay, OVERLAY_MARKER};
    use ratarmount_core::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
    use rusqlite::Connection;
    use std::io::{Cursor, Read};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Base {
        files: BTreeMap<String, FileInfo>,
        bodies: BTreeMap<String, Vec<u8>>,
        attrs: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
        fat_lists: AtomicUsize,
        immutable: bool,
    }

    impl Base {
        fn new() -> Self {
            let mut base = Self {
                files: BTreeMap::new(),
                bodies: BTreeMap::new(),
                attrs: BTreeMap::new(),
                fat_lists: AtomicUsize::new(0),
                immutable: true,
            };
            base.files.insert("/".into(), create_root_file_info());
            for (path, body) in [
                ("/Makefile", "all: original\n"),
                ("/lib/Foo.pm", "package Foo;\n"),
                ("/restore", "base restore"),
                ("/deleted", "base delete"),
                ("/chmod", "base chmod"),
                ("/untouched", "base untouched"),
                ("/renamed", "destination"),
                ("/xattr-only", "base xattr"),
            ] {
                base.add_file(path, body.as_bytes());
            }
            for path in ["/chmod", "/Makefile", "/renamed", "/xattr-only"] {
                base.attrs.insert(
                    path.into(),
                    BTreeMap::from([
                        ("user.keep".into(), b"inherited".to_vec()),
                        ("user.remove".into(), b"remove me".to_vec()),
                    ]),
                );
            }
            base
        }

        fn add_file(&mut self, path: &str, body: &[u8]) {
            let mut fi = create_root_file_info();
            fi.mode = S_IFREG | 0o644;
            fi.size = body.len() as u64;
            fi.mtime = 123.0;
            fi.userdata = vec![UserData::Other(format!("base:{path}"))];
            self.files.insert(path.into(), fi);
            self.bodies.insert(path.into(), body.to_vec());
            let mut parent = Path::new(path).parent();
            while let Some(dir) = parent {
                let path = dir.to_str().unwrap();
                self.files
                    .entry(path.into())
                    .or_insert_with(create_root_file_info);
                parent = dir.parent();
            }
        }

        fn path(fi: &FileInfo) -> &str {
            let Some(UserData::Other(tag)) = fi.userdata.last() else {
                panic!("missing base cookie");
            };
            tag.strip_prefix("base:")
                .expect("wrapper did not remove its cookie")
        }

        fn children(&self, path: &str) -> Option<BTreeMap<String, FileInfo>> {
            if !self.is_dir(path) {
                return None;
            }
            Some(
                self.files
                    .iter()
                    .filter_map(|(full, fi)| {
                        let (parent, name) = full.rsplit_once('/')?;
                        (full != "/" && parent == path.trim_end_matches('/'))
                            .then(|| (name.to_string(), fi.clone()))
                    })
                    .collect(),
            )
        }
    }

    impl MountSource for Base {
        fn list(&self, path: &str) -> Option<ListResult> {
            self.fat_lists.fetch_add(1, Ordering::Relaxed);
            self.children(path).map(ListResult::Infos)
        }
        fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
            Some(
                self.children(path)?
                    .into_iter()
                    .map(|(name, fi)| CheapDirent {
                        name,
                        mode: fi.mode,
                        size: fi.size,
                    })
                    .collect(),
            )
        }
        fn lookup(&self, path: &str, _: i32) -> Option<FileInfo> {
            self.files.get(path).cloned()
        }
        fn open(&self, fi: &FileInfo, _: i32) -> io::Result<Box<dyn ArchiveRead>> {
            Ok(Box::new(Cursor::new(self.bodies[Self::path(fi)].clone())))
        }
        fn is_immutable(&self) -> bool {
            self.immutable
        }
        fn content_generation(&self) -> u64 {
            19
        }
        fn member_seek_is_cheap(&self, fi: &FileInfo) -> bool {
            let _ = Self::path(fi);
            false
        }
        fn list_xattr(&self, fi: &FileInfo) -> Vec<String> {
            if fi.mode & S_IFMT == S_IFDIR {
                return Vec::new();
            }
            self.attrs
                .get(Self::path(fi))
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default()
        }
        fn get_xattr(&self, fi: &FileInfo, key: &str) -> Option<Vec<u8>> {
            if fi.mode & S_IFMT == S_IFDIR {
                return None;
            }
            self.attrs.get(Self::path(fi))?.get(key).cloned()
        }
    }

    #[cfg(unix)]
    fn write(overlay: &WriteOverlay, path: &str, offset: u64, bytes: &[u8]) {
        let fd = overlay
            .open_overlay_fd(path, libc::O_RDWR | libc::O_CREAT)
            .unwrap();
        let file = overlay.clone_overlay_fd(fd, path).unwrap();
        overlay.write_all_at(&file, path, offset, bytes).unwrap();
        overlay.finish_owned_write_fd(file);
        overlay.close_overlay_fd(fd);
    }

    fn bytes(source: &dyn MountSource, path: &str) -> Vec<u8> {
        let fi = source.lookup(path, 0).unwrap();
        let mut result = Vec::new();
        source
            .open(&fi, 0)
            .unwrap()
            .read_to_end(&mut result)
            .unwrap();
        assert_eq!(source.read(&fi, result.len() + 10, 0).unwrap(), result);
        assert!(source
            .read(&fi, 10, result.len() as u64 + 1)
            .unwrap()
            .is_empty());
        result
    }

    fn names(source: &dyn MountSource, path: &str) -> Vec<String> {
        source
            .list_dirents(path)
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect()
    }

    fn same_info(a: &FileInfo, b: &FileInfo) {
        assert_eq!(
            (a.size, a.mode, a.uid, a.gid, &a.linkname),
            (b.size, b.mode, b.uid, b.gid, &b.linkname)
        );
        assert_eq!(a.mtime, b.mtime);
        // Reading the shared host files/directories/symlinks changes their
        // atime between views. Check deterministic metadata-only atimes below.
    }

    fn compare_views(a: &dyn MountSource, b: &dyn MountSource, path: &str) {
        match (a.lookup(path, 0), b.lookup(path, 0)) {
            (None, None) => return,
            (Some(afi), Some(bfi)) => {
                same_info(&afi, &bfi);
                assert_eq!(source_xattrs(a, &afi), source_xattrs(b, &bfi), "{path}");
                if afi.mode & S_IFMT == S_IFREG {
                    assert_eq!(bytes(a, path), bytes(b, path));
                }
                if afi.mode & S_IFMT != S_IFDIR {
                    return;
                }
            }
            pair => panic!("lookup differs for {path}: {pair:?}"),
        }
        let ad = a.list_dirents(path).map(|v| {
            v.into_iter()
                .map(|d| (d.name, d.mode, d.size))
                .collect::<Vec<_>>()
        });
        let bd = b.list_dirents(path).map(|v| {
            v.into_iter()
                .map(|d| (d.name, d.mode, d.size))
                .collect::<Vec<_>>()
        });
        assert_eq!(ad, bd, "dirents for {path}");
        assert_eq!(
            format!("{:?}", a.list_mode(path)),
            format!("{:?}", b.list_mode(path))
        );
        match (a.list(path), b.list(path)) {
            (None, None) => {}
            (Some(ListResult::Infos(am)), Some(ListResult::Infos(bm))) => {
                assert_eq!(am.keys().collect::<Vec<_>>(), bm.keys().collect::<Vec<_>>());
                for (name, afi) in am {
                    let bfi = &bm[&name];
                    same_info(&afi, bfi);
                    assert_eq!(source_xattrs(a, &afi), source_xattrs(b, bfi));
                    if afi.mode & S_IFMT == S_IFREG {
                        assert_eq!(
                            a.read(&afi, afi.size as usize + 1, 0).unwrap(),
                            b.read(bfi, bfi.size as usize + 1, 0).unwrap()
                        );
                    }
                    compare_views(a, b, &join(path, &name));
                }
            }
            pair => panic!("listing differs for {path}: {pair:?}"),
        }
    }

    /// Regression: a read-only layer must preserve WriteOverlay's host metadata,
    /// metadata-only chmod/utime, inherited/removed xattrs, and rename sentinels.
    #[cfg(unix)]
    #[test]
    fn regression_read_only_view_matches_write_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap();
        let fd = writer.create_file("/new", 0o640).unwrap();
        writer.close_overlay_fd(fd);
        write(&writer, "/new", 0, b"new payload");
        write(&writer, "/Makefile", 5, b"changed!");
        writer.unlink("/deleted").unwrap();
        writer.mkdir("/made", 0o750).unwrap();
        write(&writer, "/made/child", 0, b"child");
        writer.mkdir("/empty", 0o700).unwrap();
        writer.create_symlink("/link", "missing-target").unwrap();
        for path in ["/chmod", "/new", "/"] {
            writer
                .set_metadata(
                    path,
                    &OverlayMetadata {
                        mode: Some(0o751),
                        atime: Some(1234.25),
                        mtime: Some(5678.5),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        writer.remove_xattr("/chmod", "user.remove").unwrap();
        writer
            .set_xattr("/chmod", "user.binary", b"\0\xff", 0)
            .unwrap();
        writer
            .set_xattr("/xattr-only", "user.new", b"no copy-up", 0)
            .unwrap();
        writer
            .set_xattr("/new", "user.only", b"new value", 0)
            .unwrap();
        writer.rename("/new", "/renamed").unwrap();
        assert!(!dir.path().join("chmod").exists());
        assert!(!dir.path().join("xattr-only").exists());
        drop(writer);
        for kind in [Immutability::Shared, Immutability::Immutable] {
            let layer = ReadOnlyOverlayLayer::new(base.clone(), dir.path(), kind).unwrap();
            let writer = WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap();
            compare_views(&layer, &writer, "/");
            compare_views(&layer, &writer, "/deleted");
            for source in [&layer as &dyn MountSource, &writer] {
                assert_eq!(overlay_atime(&source.lookup("/chmod", 0).unwrap()), 1234.25);
                assert_eq!(overlay_atime(&source.lookup("/", 0).unwrap()), 1234.25);
            }
            let fi = layer.lookup("/renamed", 0).unwrap();
            assert_eq!(layer.list_xattr(&fi), ["user.only"]);
            assert_eq!(
                layer.get_xattr(&fi, "user.only"),
                Some(b"new value".to_vec())
            );
        }
    }

    /// Regression: upper mentions must win, lower tombstones must hide base
    /// entries, and a later layer must be able to recreate a deleted path.
    #[cfg(unix)]
    #[test]
    fn regression_layer_stack_delete_recreate_and_provenance() {
        let temp = tempfile::tempdir().unwrap();
        let prepared = temp.path().join("prepared");
        let attempt = temp.path().join("attempt");
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), &prepared).unwrap();
        writer.mkdir("/blib", 0o755).unwrap();
        write(&writer, "/blib/x", 0, b"build x");
        write(&writer, "/blib/keep", 0, b"build keep");
        write(&writer, "/Makefile", 5, b"prepared");
        writer.unlink("/restore").unwrap();
        writer.unlink("/deleted").unwrap();
        drop(writer);
        let lower =
            compose_stack(base.clone(), &[(prepared.clone(), Immutability::Immutable)]).unwrap();
        assert!(lower.lookup("/restore", 0).is_none());
        let writer = WriteOverlay::new_for_tests(lower, &attempt).unwrap();
        write(&writer, "/lib/Foo.pm", 8, b"Bar");
        writer.unlink("/blib/x").unwrap();
        write(&writer, "/restore", 0, b"recreated");
        writer
            .set_metadata(
                "/Makefile",
                &OverlayMetadata {
                    mode: Some(0o751),
                    ..Default::default()
                },
            )
            .unwrap();
        writer
            .set_xattr("/blib/keep", "user.layer", b"attempt", 0)
            .unwrap();
        drop(writer);
        let stack = compose_stack(
            base,
            &[
                (prepared, Immutability::Immutable),
                (attempt, Immutability::Immutable),
            ],
        )
        .unwrap();
        assert_eq!(names(stack.as_ref(), "/blib"), ["keep"]);
        assert_eq!(names(stack.as_ref(), "/lib"), ["Foo.pm"]);
        assert!(!names(stack.as_ref(), "/").contains(&"deleted".to_string()));
        assert!(stack.lookup("/blib/x", 0).is_none());
        assert!(stack.lookup("/deleted", 0).is_none());
        assert_eq!(bytes(stack.as_ref(), "/Makefile"), b"all: prepared\n");
        assert_eq!(bytes(stack.as_ref(), "/lib/Foo.pm"), b"package Bar;\n");
        assert_eq!(bytes(stack.as_ref(), "/restore"), b"recreated");
        assert_eq!(bytes(stack.as_ref(), "/blib/keep"), b"build keep");
        let Some(ListResult::Infos(list)) = stack.list("/") else {
            panic!()
        };
        assert_eq!(list["Makefile"].mode & 0o7777, 0o751);
        assert_eq!(stack.lookup("/Makefile", 0).unwrap().mode & 0o7777, 0o751);
        let keep = stack.lookup("/blib/keep", 0).unwrap();
        assert_eq!(
            stack.get_xattr(&keep, "user.layer"),
            Some(b"attempt".to_vec())
        );
        for (path, index) in [
            ("/untouched", LayerIndex::Base),
            ("/blib", LayerIndex::Lower(1)),
            ("/restore", LayerIndex::Lower(2)),
            ("/Makefile", LayerIndex::Lower(2)),
            ("/blib/keep", LayerIndex::Lower(2)),
        ] {
            assert_eq!(serving_layer(stack.as_ref(), path), Some(index), "{path}");
        }
        assert_eq!(serving_layer(stack.as_ref(), "/deleted"), None);
        assert_eq!(LayerIndex::Lower(2).to_string(), "lower:2");
        assert_eq!(LayerIndex::Base.to_string(), "base");
        assert!(stack.is_immutable());
    }

    /// Regression: copy-up through stacked cookies must copy the lower layer's
    /// bytes and xattrs, including paths absent from the original base.
    #[cfg(unix)]
    #[test]
    fn regression_copy_up_reads_lower_layer_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let lower = temp.path().join("lower");
        let middle = temp.path().join("middle");
        let top = temp.path().join("top");
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), &lower).unwrap();
        write(&writer, "/only-lower", 0, b"lower bytes");
        writer
            .set_xattr("/only-lower", "user.build", b"prepared", 0)
            .unwrap();
        drop(writer);
        drop(WriteOverlay::new_for_tests(base.clone(), &middle).unwrap());
        let stack = compose_stack(
            base,
            &[
                (lower, Immutability::Immutable),
                (middle, Immutability::Immutable),
            ],
        )
        .unwrap();
        assert_eq!(
            serving_layer(stack.as_ref(), "/only-lower"),
            Some(LayerIndex::Lower(1))
        );
        let writer = WriteOverlay::new_for_tests(stack, &top).unwrap();
        assert_eq!(bytes(&writer, "/only-lower"), b"lower bytes");
        writer.ensure_modifiable("/only-lower").unwrap();
        assert_eq!(fs::read(top.join("only-lower")).unwrap(), b"lower bytes");
        write(&writer, "/only-lower", 11, b" + edit");
        assert_eq!(bytes(&writer, "/only-lower"), b"lower bytes + edit");
        assert_eq!(
            writer.xattrs_for_path("/only-lower").unwrap()["user.build"],
            b"prepared"
        );
    }

    /// Regression: row caches must not hide COW files from lookups, listings or reads.
    #[test]
    fn regression_cow_read_only_layer_matches_writer_without_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("overlay");
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), &dir).unwrap();
        crate::overlay_changes::cow_write(&writer, "/lib/Foo.pm", b"changed\n");
        drop(writer);
        let conn = Connection::open(dir.join(HIDDEN_DB)).unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(conn);
        let layer = ReadOnlyOverlayLayer::new(base.clone(), &dir, Immutability::Shared).unwrap();
        let writer = WriteOverlay::new_for_tests(base, &dir).unwrap();
        compare_views(&writer, &layer, "/");
        assert_eq!(bytes(&layer, "/lib/Foo.pm"), b"changed\n");
        assert_eq!(
            layer.serving_layer("/lib/Foo.pm"),
            Some(LayerIndex::Lower(1))
        );
    }

    /// Regression: opening a sealed chmod -w directory must not create SQLite
    /// sidecars or mutate the database, even for URI-special path characters.
    #[cfg(unix)]
    #[test]
    fn regression_immutable_layer_opens_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("layer ?#% ü");
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), &dir).unwrap();
        write(&writer, "/resident", 0, b"resident bytes");
        drop(writer);
        let before = fs::read(dir.join(HIDDEN_DB)).unwrap();
        fs::set_permissions(dir.join(HIDDEN_DB), fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let result = ReadOnlyOverlayLayer::new(base, &dir, Immutability::Immutable);
        // Restore on a failed assertion too, so the temp directory remains removable.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let layer = result.unwrap();
        assert_eq!(bytes(&layer, "/resident"), b"resident bytes");
        assert_eq!(fs::read(dir.join(HIDDEN_DB)).unwrap(), before);
        let mut names = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            [OVERLAY_MARKER, HIDDEN_DB, "resident"].map(std::ffi::OsString::from)
        );
    }

    /// Regression: independent stacks over one sealed layer must not share a
    /// SQLite lock or seek cursor between concurrent readers.
    #[cfg(unix)]
    #[test]
    fn regression_immutable_stacks_read_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let payload = (0..65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let writer = WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap();
        write(&writer, "/resident", 0, &payload);
        drop(writer);
        let layers = [(dir.path().to_path_buf(), Immutability::Immutable)];
        let a = compose_stack(base.clone(), &layers).unwrap();
        let b = compose_stack(base, &layers).unwrap();
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let stack = if thread % 2 == 0 {
                    a.clone()
                } else {
                    b.clone()
                };
                let payload = &payload;
                scope.spawn(move || {
                    let fi = stack.lookup("/resident", 0).unwrap();
                    let mut reader = stack.open(&fi, 0).unwrap();
                    for i in 0..64 {
                        let offset = (thread * 7919 + i * 997) % (payload.len() - 1024);
                        reader.seek(io::SeekFrom::Start(offset as u64)).unwrap();
                        let mut buf = [0; 1024];
                        reader.read_exact(&mut buf).unwrap();
                        assert_eq!(buf, payload[offset..offset + 1024]);
                    }
                });
            }
        });
    }

    /// Regression: bookkeeping names at every depth, including base entries,
    /// must stay hidden in lookups and both cheap and fat listings.
    #[test]
    fn regression_layer_internal_names_hidden() {
        let dir = tempfile::tempdir().unwrap();
        let mut base = Base::new();
        let internal = [
            HIDDEN_DB,
            ".RATARMOUNT.OVERLAY.SQLITE-wal",
            OVERLAY_MARKER,
            ".RATARMOUNT.OVERLAY.COW-temp",
        ];
        for name in internal {
            base.add_file(&format!("/{name}"), b"base bookkeeping");
            base.add_file(&format!("/nested/{name}"), b"nested bookkeeping");
        }
        let base: Arc<dyn MountSource> = Arc::new(base);
        drop(WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap());
        fs::create_dir(dir.path().join("nested")).unwrap();
        for name in internal {
            fs::write(dir.path().join("nested").join(name), b"host bookkeeping").unwrap();
        }
        let layer = ReadOnlyOverlayLayer::new(base, dir.path(), Immutability::Immutable).unwrap();
        for parent in ["/", "/nested"] {
            for name in internal {
                let path = join(parent, name);
                assert!(layer.lookup(&path, 0).is_none());
                assert!(layer.list(&path).is_none());
                assert!(layer.list_dirents(&format!("{path}/child")).is_none());
            }
            assert!(names(&layer, parent)
                .iter()
                .all(|name| !is_overlay_internal_path(name)));
            let Some(ListResult::Infos(map)) = layer.list(parent) else {
                panic!()
            };
            assert!(map.keys().all(|name| !is_overlay_internal_path(name)));
        }
    }

    /// Regression: a host symlink to an outside file/directory must remain a
    /// symlink entry; neither open nor lookup/list through it may read its target.
    #[cfg(unix)]
    #[test]
    fn regression_layer_symlink_never_follows_host_target() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("layer");
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"secret").unwrap();
        let mut base = Base::new();
        base.add_file("/dir-link/secret", b"shadowed base directory");
        let base: Arc<dyn MountSource> = Arc::new(base);
        let writer = WriteOverlay::new_for_tests(base.clone(), &dir).unwrap();
        writer.unlink("/dir-link/secret").unwrap();
        writer.rmdir("/dir-link").unwrap();
        for (path, target) in [
            ("/file-link", outside.join("secret")),
            ("/dir-link", outside.clone()),
        ] {
            writer
                .create_symlink(path, target.to_str().unwrap())
                .unwrap();
        }
        drop(writer);
        let layer = ReadOnlyOverlayLayer::new(base, &dir, Immutability::Immutable).unwrap();
        let fi = layer.lookup("/file-link", 0).unwrap();
        assert_eq!(fi.mode & S_IFMT, S_IFLNK);
        assert_eq!(fi.linkname, outside.join("secret").to_str().unwrap());
        assert!(layer.open(&fi, 0).is_err());
        assert!(layer.read(&fi, 20, 0).is_err());
        assert!(layer.lookup("/dir-link/secret", 0).is_none());
        assert!(layer.list("/dir-link").is_none());
        assert!(layer.list_dirents("/dir-link").is_none());
        assert!(names(&layer, "/").contains(&"dir-link".into()));
        let Some(ListResult::Infos(map)) = layer.list("/") else {
            panic!()
        };
        assert_eq!(map["file-link"].linkname, fi.linkname);
        assert_eq!(layer.lookup("/dir-link", 0).unwrap().mode & S_IFMT, S_IFLNK);
    }

    /// Regression: cookies issued before a host file/parent is replaced by a
    /// symlink must not open the replacement's target.
    #[cfg(unix)]
    #[test]
    fn regression_layer_stale_cookie_refuses_replaced_symlink() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("layer");
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), b"secret").unwrap();
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), &dir).unwrap();
        writer.mkdir("/parent", 0o755).unwrap();
        write(&writer, "/parent/file", 0, b"layer file");
        drop(writer);
        let layer = ReadOnlyOverlayLayer::new(base, &dir, Immutability::Shared).unwrap();
        let fi = layer.lookup("/parent/file", 0).unwrap();
        fs::remove_file(dir.join("parent/file")).unwrap();
        symlink(outside.join("file"), dir.join("parent/file")).unwrap();
        assert!(layer.open(&fi, 0).is_err());
        fs::remove_file(dir.join("parent/file")).unwrap();
        fs::remove_dir(dir.join("parent")).unwrap();
        symlink(&outside, dir.join("parent")).unwrap();
        assert!(layer.open(&fi, 0).is_err());
        assert!(layer.list("/parent").is_none());
        assert!(layer.list_dirents("/parent").is_none());
        assert!(layer.lookup("/parent/file", 0).is_none());
    }

    /// Regression: missing/table-less layer databases must fail closed with
    /// the directory named, never recreate an empty tombstone set (#96).
    #[test]
    fn regression_layer_missing_or_tableless_database_refused() {
        let temp = tempfile::tempdir().unwrap();
        for kind in [Immutability::Shared, Immutability::Immutable] {
            let dir = temp.path().join(format!("{kind:?}"));
            fs::create_dir(&dir).unwrap();
            let open = || {
                ReadOnlyOverlayLayer::new(Arc::new(Base::new()), &dir, kind)
                    .err()
                    .expect("must refuse")
            };
            let error = open();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert!(error.to_string().contains(dir.to_str().unwrap()));
            assert!(!dir.join(HIDDEN_DB).exists());
            let conn = Connection::open(dir.join(HIDDEN_DB)).unwrap();
            conn.execute_batch("CREATE TABLE unrelated(value TEXT)")
                .unwrap();
            drop(conn);
            let before = fs::read(dir.join(HIDDEN_DB)).unwrap();
            let error = open();
            assert!(error.to_string().contains("has no files table"));
            assert!(error.to_string().contains("its deletions would be lost"));
            assert!(error.to_string().contains(dir.to_str().unwrap()));
            assert_eq!(fs::read(dir.join(HIDDEN_DB)).unwrap(), before);
        }
    }

    /// Regression: a mounted writer must produce a clear read-only busy error,
    /// rather than an empty layer or a constructor that quietly writes schema.
    #[test]
    fn regression_shared_layer_reports_busy_writer() {
        let dir = tempfile::tempdir().unwrap();
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let _writer = WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap();
        let error = ReadOnlyOverlayLayer::new(base, dir.path(), Immutability::Shared)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(error.to_string().contains("busy"));
        assert!(error.to_string().contains(dir.path().to_str().unwrap()));
    }

    /// Regression: cached tombstones/metadata/xattrs must not query SQLite on
    /// lookup, and cheap listing must not call the inner source's fat listing.
    #[cfg(unix)]
    #[test]
    fn regression_layer_cached_rows_and_cheap_listing() {
        let dir = tempfile::tempdir().unwrap();
        let base = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap();
        writer.unlink("/deleted").unwrap();
        writer
            .set_metadata(
                "/chmod",
                &OverlayMetadata {
                    mode: Some(0o711),
                    ..Default::default()
                },
            )
            .unwrap();
        writer
            .set_xattr("/chmod", "user.cached", b"cached", 0)
            .unwrap();
        write(&writer, "/resident", 0, b"resident");
        drop(writer);
        let layer =
            ReadOnlyOverlayLayer::new(base.clone(), dir.path(), Immutability::Shared).unwrap();
        fs::remove_file(dir.path().join(HIDDEN_DB)).unwrap();
        let fi = layer.lookup("/chmod", 0).unwrap();
        assert_eq!(fi.mode & 0o7777, 0o711);
        assert_eq!(
            layer.get_xattr(&fi, "user.cached"),
            Some(b"cached".to_vec())
        );
        assert!(layer.lookup("/deleted", 0).is_none());
        assert_eq!(bytes(&layer, "/resident"), b"resident");
        base.fat_lists.store(0, Ordering::Relaxed);
        assert!(names(&layer, "/").contains(&"resident".into()));
        layer.list_mode("/").unwrap();
        assert_eq!(base.fat_lists.load(Ordering::Relaxed), 0);
        assert_eq!(layer.content_generation(), 19);
        assert!(!layer.is_immutable());
        assert!(!layer.member_seek_is_cheap(&fi));
        assert!(layer.member_seek_is_cheap(&layer.lookup("/resident", 0).unwrap()));
        assert_eq!(layer.serving_layer("/resident"), Some(LayerIndex::Lower(1)));
        assert_eq!(layer.versions("/deleted"), 0);
        assert_eq!(layer.versions("/resident"), 1);
    }

    /// Regression: legacy overlays without metadata/xattr tables must open
    /// without creating those tables, and a mutable inner source stays mutable.
    #[test]
    fn regression_legacy_layer_does_not_create_auxiliary_tables() {
        let dir = tempfile::tempdir().unwrap();
        let mut base = Base::new();
        base.immutable = false;
        let base: Arc<dyn MountSource> = Arc::new(base);
        drop(WriteOverlay::new_for_tests(base.clone(), dir.path()).unwrap());
        let conn = Connection::open(dir.path().join(HIDDEN_DB)).unwrap();
        conn.execute_batch("DROP TABLE overlay_metadata; DROP TABLE xattrs;")
            .unwrap();
        drop(conn);
        let before = fs::read(dir.path().join(HIDDEN_DB)).unwrap();
        let layer =
            ReadOnlyOverlayLayer::new(base.clone(), dir.path(), Immutability::Immutable).unwrap();
        assert_eq!(bytes(&layer, "/untouched"), b"base untouched");
        assert!(!layer.is_immutable());
        assert_eq!(layer.content_generation(), 19);
        assert_eq!(fs::read(dir.path().join(HIDDEN_DB)).unwrap(), before);
        let empty = compose_stack(base.clone(), &[]).unwrap();
        assert!(Arc::ptr_eq(&empty, &base));
    }

    /// Regression: unreadable/missing/non-directory layer paths must be named
    /// in the constructor error, rather than looking like an empty overlay.
    #[cfg(unix)]
    #[test]
    fn regression_layer_unreadable_directory_named_in_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let missing = dir.path().join("missing");
        let error = ReadOnlyOverlayLayer::new(base.clone(), &missing, Immutability::Immutable)
            .err()
            .unwrap();
        assert!(error.to_string().contains(missing.to_str().unwrap()));
        let file = dir.path().join("file");
        fs::write(&file, b"not a folder").unwrap();
        let error = ReadOnlyOverlayLayer::new(base.clone(), &file, Immutability::Immutable)
            .err()
            .unwrap();
        assert!(error.to_string().contains(file.to_str().unwrap()));
        if ratarmount_core::effective_uid() == 0 {
            eprintln!("skip: root bypasses directory permission checks");
            return;
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o0)).unwrap();
        let result = ReadOnlyOverlayLayer::new(base, dir.path(), Immutability::Immutable);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let error = result.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains(dir.path().to_str().unwrap()));
    }

    /// Regression: sealed layers index host entries at open time so untouched
    /// base paths avoid host syscalls, symlink ancestors still block descendants,
    /// `backing_extent` works for regular host entries (and forwards through `WriteOverlay`).
    #[cfg(unix)]
    #[test]
    fn regression_sealed_layer_host_index_and_backing_extent() {
        let dir = tempfile::tempdir().unwrap();
        let layer_dir = dir.path().join("sealed");
        let top_dir = dir.path().join("top");
        let base: Arc<dyn MountSource> = Arc::new(Base::new());
        let writer = WriteOverlay::new_for_tests(base.clone(), &layer_dir).unwrap();
        write(&writer, "/resident", 0, b"sealed-extent-payload");
        writer.create_symlink("/sym", "resident").unwrap();
        writer.mkdir("/sub", 0o755).unwrap();
        write(&writer, "/sub/nested", 0, b"nested-bytes");
        drop(writer);

        let layer = Arc::new(
            ReadOnlyOverlayLayer::new(base.clone(), &layer_dir, Immutability::Immutable).unwrap(),
        );
        assert!(layer.sealed_host.is_some());
        assert!(layer.supports_backing_extents());

        // Host regular file provides a BackingExtent with exact bytes.
        let res_fi = layer.lookup("/resident", 0).unwrap();
        let mut ext = layer
            .backing_extent(&res_fi)
            .expect("host regular file must supply backing_extent");
        assert_eq!(ext.offset, 0);
        assert_eq!(ext.len, b"sealed-extent-payload".len() as u64);
        let mut buf = Vec::new();
        ext.file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"sealed-extent-payload");

        // Symlink and directory do not provide backing extents, and symlink blocks descendants.
        assert!(layer
            .backing_extent(&layer.lookup("/sym", 0).unwrap())
            .is_none());
        assert!(layer
            .backing_extent(&layer.lookup("/sub", 0).unwrap())
            .is_none());
        assert!(layer.lookup("/sym/child", 0).is_none());
        assert!(layer.list("/sym").is_none());
        assert!(layer.list_dirents("/sym").is_none());

        // Fast-path get_xattr for non-user keys and inherited base xattrs.
        assert_eq!(layer.get_xattr(&res_fi, "security.capability"), None);
        let chmod_fi = layer.lookup("/chmod", 0).unwrap();
        assert_eq!(
            layer.get_xattr(&chmod_fi, "user.keep"),
            Some(b"inherited".to_vec())
        );

        // WriteOverlay forwards backing_extent to current_base() for non-overlay files,
        // and returns None for files materialized in the writable top overlay.
        let top = WriteOverlay::new_for_tests(layer.clone(), &top_dir).unwrap();
        assert!(top.supports_backing_extents());
        let inherited = top.lookup("/resident", 0).unwrap();
        let mut top_ext = top
            .backing_extent(&inherited)
            .expect("WriteOverlay must forward backing_extent for non-overlay file");
        let mut top_buf = Vec::new();
        top_ext.file.read_to_end(&mut top_buf).unwrap();
        assert_eq!(top_buf, b"sealed-extent-payload");

        write(&top, "/top-only", 0, b"mutable");
        let top_only = top.lookup("/top-only", 0).unwrap();
        assert!(top.backing_extent(&top_only).is_none());
    }
}
