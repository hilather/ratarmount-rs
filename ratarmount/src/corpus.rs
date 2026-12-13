//! Read-only, pinned Git corpora with a shared bounded repository cache.
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use ratarmount_compositing::{
    validate_mount_path, PrefixMountSource, UnionMountOptions, UnionMountSource,
};
use ratarmount_core::{
    normpath, ArchiveRead, CheapDirent, FileInfo, ListModeResult, ListResult, MountSource, UserData,
};
use ratarmount_formats_git::GitMountSource;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    repo: PathBuf,
    sha: String,
    mount_path: String,
}

pub(crate) fn parse_list(text: &str, base: &Path) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parsed = (|| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.is_empty() || fields.len() > 2 {
                return Err("expected REPO@SHA [MOUNT/PATH]".into());
            }
            let (repo, sha) = fields[0].rsplit_once('@').ok_or("expected REPO@SHA")?;
            if repo.is_empty() || sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(
                    "corpus entries require a repository and a full 40-digit commit SHA".into(),
                );
            }
            let path = Path::new(repo);
            let default = {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or("missing repository name")?;
                let name = name.strip_suffix(".git").unwrap_or(name);
                match path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                {
                    Some(org) => format!("{org}/{name}"),
                    None => name.to_string(),
                }
            };
            let mount_path = format!(
                "/{}",
                fields
                    .get(1)
                    .copied()
                    .unwrap_or(&default)
                    .trim_start_matches('/')
            );
            validate_mount_path(&mount_path)?;
            if mount_path.trim_matches('/').is_empty() {
                return Err("corpus mount paths must not be root".into());
            }
            Ok(Entry {
                repo: if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    base.join(path)
                },
                sha: sha.to_ascii_lowercase(),
                mount_path: normpath(&mount_path),
            })
        })();
        entries.push(parsed.map_err(|e: String| format!("corpus line {}: {e}", line_number + 1))?);
    }
    if entries.is_empty() {
        return Err("corpus list contains no repositories".into());
    }
    Ok(entries)
}

type Opener = dyn Fn(&Entry) -> io::Result<Arc<dyn MountSource>> + Send + Sync;

struct LruNode {
    key: usize,
    value: Arc<dyn MountSource>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// O(1) arena-indexed intrusive doubly-linked-list LRU cache.
struct LruMap {
    map: HashMap<usize, usize>,
    nodes: Vec<Option<LruNode>>,
    free: Vec<usize>,
    head: Option<usize>, // LRU (oldest)
    tail: Option<usize>, // MRU (newest)
}

impl LruMap {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn unlink(&mut self, slot: usize) {
        let (prev, next) = {
            let node = self.nodes[slot].as_ref().expect("valid lru slot");
            (node.prev, node.next)
        };
        match prev {
            Some(p) => self.nodes[p].as_mut().expect("valid prev").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].as_mut().expect("valid next").prev = prev,
            None => self.tail = prev,
        }
        let node = self.nodes[slot].as_mut().expect("valid lru slot");
        node.prev = None;
        node.next = None;
    }

    fn push_tail(&mut self, slot: usize) {
        let old_tail = self.tail;
        {
            let node = self.nodes[slot].as_mut().expect("valid lru slot");
            node.prev = old_tail;
            node.next = None;
        }
        match old_tail {
            Some(t) => self.nodes[t].as_mut().expect("valid tail").next = Some(slot),
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
    }

    fn get(&mut self, key: usize) -> Option<Arc<dyn MountSource>> {
        let &slot = self.map.get(&key)?;
        if self.tail != Some(slot) {
            self.unlink(slot);
            self.push_tail(slot);
        }
        Some(Arc::clone(
            &self.nodes[slot].as_ref().expect("valid lru slot").value,
        ))
    }

    fn insert(
        &mut self,
        key: usize,
        value: Arc<dyn MountSource>,
        capacity: usize,
    ) -> Option<Arc<dyn MountSource>> {
        if let Some(&slot) = self.map.get(&key) {
            let old = std::mem::replace(
                &mut self.nodes[slot].as_mut().expect("valid lru slot").value,
                value,
            );
            if self.tail != Some(slot) {
                self.unlink(slot);
                self.push_tail(slot);
            }
            return Some(old);
        }
        let mut evicted = None;
        if self.map.len() >= capacity {
            if let Some(old_head) = self.head {
                self.unlink(old_head);
                let node = self.nodes[old_head].take().expect("valid head");
                self.map.remove(&node.key);
                self.free.push(old_head);
                evicted = Some(node.value);
            }
        }
        let node = LruNode {
            key,
            value,
            prev: None,
            next: None,
        };
        let slot = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.map.insert(key, slot);
        self.push_tail(slot);
        evicted
    }
}

enum InflightState {
    Loading,
    Done(Result<Arc<dyn MountSource>, (io::ErrorKind, String)>),
}

struct Inflight {
    state: Mutex<InflightState>,
    ready: Condvar,
}

struct Cache {
    lru: LruMap,
    inflight: HashMap<usize, Arc<Inflight>>,
}

struct Pool {
    entries: Vec<Entry>,
    capacity: usize,
    cache: Mutex<Cache>,
    opener: Box<Opener>,
}

impl Pool {
    fn get(&self, index: usize) -> io::Result<Arc<dyn MountSource>> {
        enum Action {
            Hit(Arc<dyn MountSource>),
            Wait(Arc<Inflight>),
            Load(Arc<Inflight>),
        }

        let action = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| io::Error::other("corpus cache poisoned"))?;
            if let Some(source) = cache.lru.get(index) {
                Action::Hit(source)
            } else if let Some(flight) = cache.inflight.get(&index) {
                Action::Wait(Arc::clone(flight))
            } else {
                let flight = Arc::new(Inflight {
                    state: Mutex::new(InflightState::Loading),
                    ready: Condvar::new(),
                });
                cache.inflight.insert(index, Arc::clone(&flight));
                Action::Load(flight)
            }
        };

        match action {
            Action::Hit(source) => Ok(source),
            Action::Wait(flight) => {
                let mut state = flight
                    .state
                    .lock()
                    .map_err(|_| io::Error::other("corpus inflight poisoned"))?;
                while matches!(*state, InflightState::Loading) {
                    state = flight
                        .ready
                        .wait(state)
                        .map_err(|_| io::Error::other("corpus inflight poisoned"))?;
                }
                match &*state {
                    InflightState::Done(Ok(source)) => Ok(Arc::clone(source)),
                    InflightState::Done(Err((kind, msg))) => {
                        Err(io::Error::new(*kind, msg.clone()))
                    }
                    InflightState::Loading => unreachable!(),
                }
            }
            Action::Load(flight) => {
                struct InflightGuard<'a> {
                    pool: &'a Pool,
                    index: usize,
                    flight: Arc<Inflight>,
                    completed: bool,
                }
                impl Drop for InflightGuard<'_> {
                    fn drop(&mut self) {
                        if !self.completed {
                            if let Ok(mut cache) = self.pool.cache.lock() {
                                if cache
                                    .inflight
                                    .get(&self.index)
                                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
                                {
                                    cache.inflight.remove(&self.index);
                                }
                            }
                            if let Ok(mut state) = self.flight.state.lock() {
                                *state = InflightState::Done(Err((
                                    io::ErrorKind::Other,
                                    "corpus opener panicked".into(),
                                )));
                            }
                            self.flight.ready.notify_all();
                        }
                    }
                }
                let mut guard = InflightGuard {
                    pool: self,
                    index,
                    flight: Arc::clone(&flight),
                    completed: false,
                };

                // Run blocking repository open with the cache mutex released so
                // concurrent hits and openings of other entries never stall.
                let opened = (self.opener)(&self.entries[index]);

                let evicted = {
                    let mut cache = self
                        .cache
                        .lock()
                        .map_err(|_| io::Error::other("corpus cache poisoned"))?;
                    cache.inflight.remove(&index);
                    if let Ok(ref source) = opened {
                        cache.lru.insert(index, Arc::clone(source), self.capacity)
                    } else {
                        None
                    }
                };
                // Drop any evicted MountSource outside the cache mutex.
                drop(evicted);

                {
                    let mut state = flight
                        .state
                        .lock()
                        .map_err(|_| io::Error::other("corpus inflight poisoned"))?;
                    *state = match &opened {
                        Ok(source) => InflightState::Done(Ok(Arc::clone(source))),
                        Err(e) => InflightState::Done(Err((e.kind(), e.to_string()))),
                    };
                }
                guard.completed = true;
                flight.ready.notify_all();
                opened
            }
        }
    }
}

const CORPUS_COOKIE: &str = "corpus";

struct LazyRepo {
    pool: Arc<Pool>,
    index: usize,
}

impl LazyRepo {
    fn source(&self) -> Option<Arc<dyn MountSource>> {
        self.pool
            .get(self.index)
            .map_err(|e| {
                log::error!(
                    "corpus {}: {e}",
                    self.pool.entries[self.index].repo.display()
                );
            })
            .ok()
    }

    fn cookie(&self, mut fi: FileInfo) -> FileInfo {
        fi.userdata.push(UserData::Other(CORPUS_COOKIE.into()));
        fi
    }

    fn unwrap_cookie(&self, fi: &FileInfo) -> io::Result<FileInfo> {
        let Some(UserData::Other(cookie)) = fi.userdata.last() else {
            return Err(io::Error::other("missing corpus cookie"));
        };
        if cookie != CORPUS_COOKIE {
            return Err(io::Error::other("invalid corpus cookie"));
        }
        let mut inner = fi.clone();
        inner.userdata.pop();
        Ok(inner)
    }
}

impl MountSource for LazyRepo {
    fn list(&self, path: &str) -> Option<ListResult> {
        match self.source()?.list(path)? {
            ListResult::Infos(map) => Some(ListResult::Infos(
                map.into_iter()
                    .map(|(name, fi)| (name, self.cookie(fi)))
                    .collect(),
            )),
            names => Some(names),
        }
    }
    fn list_mode(&self, path: &str) -> Option<ListModeResult> {
        self.source()?.list_mode(path)
    }
    fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
        self.source()?.list_dirents(path)
    }
    fn lookup(&self, path: &str, version: i32) -> Option<FileInfo> {
        Some(self.cookie(self.source()?.lookup(path, version)?))
    }
    fn open(&self, fi: &FileInfo, buffering: i32) -> io::Result<Box<dyn ArchiveRead>> {
        let inner = self.unwrap_cookie(fi)?;
        let source = self.pool.get(self.index)?;
        source.open(&inner, buffering)
    }
    fn list_xattr(&self, fi: &FileInfo) -> Vec<String> {
        let Ok(inner) = self.unwrap_cookie(fi) else {
            return Vec::new();
        };
        let Ok(source) = self.pool.get(self.index) else {
            return Vec::new();
        };
        source.list_xattr(&inner)
    }
    fn get_xattr(&self, fi: &FileInfo, key: &str) -> Option<Vec<u8>> {
        if key != ratarmount_formats_git::COMMIT_XATTR {
            return None;
        }
        let inner = self.unwrap_cookie(fi).ok()?;
        let source = self.pool.get(self.index).ok()?;
        source.get_xattr(&inner, key)
    }
    // Prevent enclosing unions from eagerly walking the repositories to build
    // their directory cache. Each underlying committed tree remains pinned.
    fn is_immutable(&self) -> bool {
        false
    }
}

fn build(entries: Vec<Entry>, capacity: usize, opener: Box<Opener>) -> Arc<dyn MountSource> {
    let pool = Arc::new(Pool {
        entries,
        capacity: capacity.max(1),
        opener,
        cache: Mutex::new(Cache {
            lru: LruMap::new(),
            inflight: HashMap::new(),
        }),
    });
    let sources = pool
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            Arc::new(PrefixMountSource::new(
                &entry.mount_path,
                Arc::new(LazyRepo {
                    pool: Arc::clone(&pool),
                    index,
                }),
            )) as Arc<dyn MountSource>
        })
        .collect();
    Arc::new(UnionMountSource::new_with_options(
        sources,
        UnionMountOptions {
            max_cache_entries: 0,
            max_cache_depth: 1,
            max_seconds_to_cache: 0.0,
            ..Default::default()
        },
    ))
}

pub(crate) fn open(list: &Path, capacity: usize) -> Result<Arc<dyn MountSource>, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = r###"internal-read:v1 {"id":"IR-B0001-M01","item":"ratarmount::corpus::open","disposition":"out-of-family","category":"configuration-or-credentials","reason":"corpus list file named on the command line","creation":{"policy":"none","basis":"Existing input, admitted descriptor, or descriptor handoff; this baseline site creates no pathname."}}"###
    )]
    let text = std::fs::read_to_string(list).map_err(|e| format!("{}: {e}", list.display()))?;
    let entries = parse_list(&text, list.parent().unwrap_or(Path::new(".")))?;
    Ok(build(
        entries,
        capacity,
        Box::new(|entry| {
            let source =
                GitMountSource::open(&entry.repo, Some(&entry.sha)).map_err(io::Error::other)?;
            if source.resolved_commit().to_string() != entry.sha {
                return Err(io::Error::other(
                    "corpus revision did not resolve to the pinned commit",
                ));
            }
            Ok(Arc::new(source))
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratarmount_compositing::FolderMountSource;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Regression: corpus parsing must reject floating refs and escaping paths without opening repos.
    #[test]
    fn regression_corpus_list_requires_pinned_commits() {
        let sha = "a".repeat(40);
        let entries = parse_list(
            &format!(
                "# pinned corpus\n\norg/name.git@{sha}\nother.git@{sha} custom/deep # comment\n"
            ),
            Path::new("/lists"),
        )
        .unwrap();
        assert_eq!(entries[0].mount_path, "/org/name");
        assert_eq!(entries[0].repo, Path::new("/lists/org/name.git"));
        assert_eq!(entries[1].mount_path, "/custom/deep");
        for text in [
            "repo.git@HEAD".to_string(),
            format!("repo.git@{sha} ../escape"),
            format!("repo.git@{sha} /"),
            format!("repo.git@{sha} a extra"),
            "# empty".into(),
        ] {
            assert!(parse_list(&text, Path::new(".")).is_err(), "{text}");
        }
    }

    /// Regression: listing 10,000 corpus bindings eagerly opened all repositories.
    #[test]
    fn regression_corpus_root_listing_opens_zero_repositories() {
        let entries = (0..10_000)
            .map(|i| Entry {
                repo: PathBuf::from(format!("r{i}.git")),
                sha: "a".repeat(40),
                mount_path: format!("/org/r{i}"),
            })
            .collect();
        let source = build(
            entries,
            2,
            Box::new(|_| panic!("listing namespace must not open a repo")),
        );
        assert_eq!(source.list_dirents("/").unwrap()[0].name, "org");
        assert_eq!(source.list_dirents("/org").unwrap().len(), 10_000);
        assert!(source.lookup("/org/r123", 0).is_some());
        assert!(source.lookup("/other/file", 0).is_none());
        assert!(matches!(source.list("/"), Some(ListResult::Infos(map)) if map.len() == 1));
        let bundle = ratarmount_session::factory::build_mount_source_with_bindings(
            &[],
            &mut ratarmount_core::OpenOptions {
                index_in_memory: true,
                ..Default::default()
            },
            false,
            ratarmount_session::factory::CompositingOptions {
                recursive: true,
                lazy: true,
                file_versions: true,
                ..Default::default()
            },
            ratarmount_session::factory::SourceBindings {
                sources: vec![ratarmount_session::factory::DeclaredSource {
                    src: source,
                    kind: ratarmount_compositing::ServedKind::Folder,
                    location: None,
                    label: "corpus".to_owned(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(bundle.source.list_dirents("/").unwrap()[0].name, "org");
    }

    /// Regression: eviction must close idle repos and old metadata cookies must reopen pinned bytes.
    #[test]
    fn regression_corpus_lru_eviction_keeps_file_cookies_valid() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"pinned bytes").unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let weak_sources = Arc::new(Mutex::new(Vec::new()));
        let opened = Arc::clone(&opens);
        let weak = Arc::clone(&weak_sources);
        let root = dir.path().to_path_buf();
        let entries = (0..3)
            .map(|i| Entry {
                repo: root.clone(),
                sha: "a".repeat(40),
                mount_path: format!("/r{i}"),
            })
            .collect();
        let source = build(
            entries,
            2,
            Box::new(move |_| {
                opened.fetch_add(1, Ordering::SeqCst);
                let source =
                    Arc::new(FolderMountSource::new(&root).unwrap()) as Arc<dyn MountSource>;
                weak.lock().unwrap().push(Arc::downgrade(&source));
                Ok(source)
            }),
        );
        assert_eq!(opens.load(Ordering::SeqCst), 0);
        let first = source.lookup("/r0/file", 0).unwrap();
        let second = source.lookup("/r1/file", 0).unwrap();
        // Touch r0: r1 must be the least recently used source.
        assert_eq!(source.read(&first, 12, 0).unwrap(), b"pinned bytes");
        let _ = source.lookup("/r2/file", 0).unwrap();
        assert!(weak_sources.lock().unwrap()[1].upgrade().is_none());
        assert_eq!(opens.load(Ordering::SeqCst), 3);
        assert_eq!(source.read(&second, 12, 0).unwrap(), b"pinned bytes");
        assert_eq!(source.read(&first, 12, 0).unwrap(), b"pinned bytes");
        assert_eq!(opens.load(Ordering::SeqCst), 5);
        assert!(
            weak_sources
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s.upgrade().is_some())
                .count()
                <= 2
        );
        let ListResult::Infos(list) = source.list("/r2").unwrap() else {
            panic!("infos");
        };
        assert_eq!(source.read(&list["file"], 12, 0).unwrap(), b"pinned bytes");
    }

    /// Regression: corpus repos must read the listed commit after HEAD moves and after eviction.
    #[test]
    fn regression_corpus_reopen_uses_pinned_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("repo.git");
        let repo = git2::Repository::init_bare(&path).unwrap();
        let signature = git2::Signature::now("test", "test@example.test").unwrap();
        let mut tree = repo.treebuilder(None).unwrap();
        tree.insert("file", repo.blob(b"old").unwrap(), 0o100644)
            .unwrap();
        let tree = repo.find_tree(tree.write().unwrap()).unwrap();
        let first = repo
            .commit(Some("HEAD"), &signature, &signature, "first", &tree, &[])
            .unwrap();
        let mut next = repo.treebuilder(None).unwrap();
        next.insert("file", repo.blob(b"new").unwrap(), 0o100644)
            .unwrap();
        let next = repo.find_tree(next.write().unwrap()).unwrap();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "second",
            &next,
            &[&repo.find_commit(first).unwrap()],
        )
        .unwrap();
        let list = dir.path().join("list.txt");
        std::fs::write(
            &list,
            format!("repo.git@{first} org/a\nrepo.git@{first} org/b\n"),
        )
        .unwrap();
        let source = open(&list, 1).unwrap();
        let fi = source.lookup("/org/a/file", 0).unwrap();
        let _ = source.lookup("/org/b/file", 0).unwrap();
        assert_eq!(source.read(&fi, 100, 0).unwrap(), b"old");
        assert_eq!(
            source.get_xattr(&fi, ratarmount_formats_git::COMMIT_XATTR),
            Some(first.to_string().into_bytes())
        );
    }

    /// Regression: slow repository opens must not hold the cache mutex or block
    /// cache hits on other entries, and concurrent opens for the same entry must singleflight.
    #[test]
    fn regression_corpus_open_does_not_block_cache_hits_and_singleflights() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"hello").unwrap();
        let root = dir.path().to_path_buf();

        let entries = (0..2)
            .map(|i| Entry {
                repo: root.clone(),
                sha: format!("{i:040x}"),
                mount_path: format!("/r{i}"),
            })
            .collect();

        let r1_started = Arc::new((Mutex::new(false), Condvar::new()));
        let r1_release = Arc::new((Mutex::new(false), Condvar::new()));
        let r1_opens = Arc::new(AtomicUsize::new(0));

        let started = Arc::clone(&r1_started);
        let release = Arc::clone(&r1_release);
        let opens = Arc::clone(&r1_opens);
        let opener_root = root.clone();

        let source = build(
            entries,
            4,
            Box::new(move |entry| {
                if entry.mount_path == "/r1" {
                    opens.fetch_add(1, Ordering::SeqCst);
                    {
                        let (lock, cvar) = &*started;
                        *lock.lock().unwrap() = true;
                        cvar.notify_all();
                    }
                    let (lock, cvar) = &*release;
                    let mut go = lock.lock().unwrap();
                    while !*go {
                        go = cvar.wait(go).unwrap();
                    }
                }
                Ok(Arc::new(FolderMountSource::new(&opener_root).unwrap()) as Arc<dyn MountSource>)
            }),
        );

        // Warm r0 in cache first.
        let r0_fi = source.lookup("/r0/file", 0).unwrap();
        assert_eq!(source.read(&r0_fi, 16, 0).unwrap(), b"hello");

        std::thread::scope(|scope| {
            let src_a = Arc::clone(&source);
            let h1 = scope.spawn(move || src_a.lookup("/r1/file", 0).unwrap());

            // Wait until thread 1 is blocked inside opener("/r1").
            {
                let (lock, cvar) = &*r1_started;
                let mut is_started = lock.lock().unwrap();
                while !*is_started {
                    is_started = cvar.wait(is_started).unwrap();
                }
            }

            // Cache hit on r0 must complete immediately without blocking on r1's opener.
            assert_eq!(source.read(&r0_fi, 16, 0).unwrap(), b"hello");

            // Second concurrent requester for r1 must singleflight onto the in-flight open.
            let src_b = Arc::clone(&source);
            let h2 = scope.spawn(move || src_b.lookup("/r1/file", 0).unwrap());

            // Give h2 a moment to enter Wait state, then release opener("/r1").
            std::thread::sleep(std::time::Duration::from_millis(20));
            {
                let (lock, cvar) = &*r1_release;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }

            let fi1 = h1.join().unwrap();
            let fi2 = h2.join().unwrap();
            assert_eq!(source.read(&fi1, 16, 0).unwrap(), b"hello");
            assert_eq!(source.read(&fi2, 16, 0).unwrap(), b"hello");
        });
        assert_eq!(r1_opens.load(Ordering::SeqCst), 1);
    }

    /// Regression: LazyRepo::open, list_xattr, and get_xattr must not trigger
    /// redundant inner `lookup` calls.
    #[test]
    fn regression_corpus_open_and_xattr_skip_redundant_lookup() {
        struct CountingSource {
            inner: Arc<dyn MountSource>,
            lookups: Arc<AtomicUsize>,
        }
        impl MountSource for CountingSource {
            fn list(&self, path: &str) -> Option<ListResult> {
                self.inner.list(path)
            }
            fn list_mode(&self, path: &str) -> Option<ListModeResult> {
                self.inner.list_mode(path)
            }
            fn list_dirents(&self, path: &str) -> Option<Vec<CheapDirent>> {
                self.inner.list_dirents(path)
            }
            fn lookup(&self, path: &str, version: i32) -> Option<FileInfo> {
                self.lookups.fetch_add(1, Ordering::SeqCst);
                self.inner.lookup(path, version)
            }
            fn open(&self, fi: &FileInfo, buffering: i32) -> io::Result<Box<dyn ArchiveRead>> {
                self.inner.open(fi, buffering)
            }
            fn list_xattr(&self, fi: &FileInfo) -> Vec<String> {
                self.inner.list_xattr(fi)
            }
            fn get_xattr(&self, fi: &FileInfo, key: &str) -> Option<Vec<u8>> {
                self.inner.get_xattr(fi, key)
            }
            fn is_immutable(&self) -> bool {
                self.inner.is_immutable()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repo_path = dir.path().join("repo.git");
        let repo = git2::Repository::init_bare(&repo_path).unwrap();
        let sig = git2::Signature::now("test", "test@example.test").unwrap();
        let mut tb = repo.treebuilder(None).unwrap();
        tb.insert("doc.txt", repo.blob(b"corpus payload").unwrap(), 0o100644)
            .unwrap();
        let tree = repo.find_tree(tb.write().unwrap()).unwrap();
        let commit = repo
            .commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])
            .unwrap();
        drop((tb, tree));
        drop(repo);

        let lookups = Arc::new(AtomicUsize::new(0));
        let lookups_ref = Arc::clone(&lookups);
        let entries = vec![Entry {
            repo: repo_path,
            sha: commit.to_string(),
            mount_path: "/org/repo".into(),
        }];
        let source = build(
            entries,
            2,
            Box::new(move |entry| {
                let git = GitMountSource::open(&entry.repo, Some(&entry.sha))
                    .map_err(io::Error::other)?;
                Ok(Arc::new(CountingSource {
                    inner: Arc::new(git),
                    lookups: Arc::clone(&lookups_ref),
                }) as Arc<dyn MountSource>)
            }),
        );

        let fi = source.lookup("/org/repo/doc.txt", 0).unwrap();
        let after_lookup = lookups.load(Ordering::SeqCst);
        assert!(after_lookup >= 1);

        assert_eq!(source.read(&fi, 64, 0).unwrap(), b"corpus payload");
        assert_eq!(
            source.list_xattr(&fi),
            vec![ratarmount_formats_git::COMMIT_XATTR.to_string()]
        );
        assert_eq!(
            source.get_xattr(&fi, ratarmount_formats_git::COMMIT_XATTR),
            Some(commit.to_string().into_bytes())
        );
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            after_lookup,
            "open, list_xattr, and get_xattr must not call inner lookup"
        );
    }

    /// Regression: opener errors and panics must propagate to singleflight waiters,
    /// clean up `inflight` via `InflightGuard`, and allow subsequent retries to succeed.
    #[test]
    fn regression_corpus_opener_error_and_panic_recover_singleflight() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"recovered").unwrap();
        let root = dir.path().to_path_buf();

        let entries = vec![Entry {
            repo: root.clone(),
            sha: "b".repeat(40),
            mount_path: "/r0".into(),
        }];

        // Mode: 0 = fail with PermissionDenied, 1 = panic, 2 = succeed.
        let mode = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new((Mutex::new(0usize), Condvar::new()));
        let release = Arc::new((Mutex::new(0usize), Condvar::new()));

        let mode_c = Arc::clone(&mode);
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        let opener_root = root.clone();

        let pool = Arc::new(Pool {
            entries,
            capacity: 2,
            cache: Mutex::new(Cache {
                lru: LruMap::new(),
                inflight: HashMap::new(),
            }),
            opener: Box::new(move |_| {
                let m = mode_c.load(Ordering::SeqCst);
                if m <= 1 {
                    let round = m + 1;
                    {
                        let (lock, cvar) = &*entered_c;
                        *lock.lock().unwrap() = round;
                        cvar.notify_all();
                    }
                    let (lock, cvar) = &*release_c;
                    let mut go = lock.lock().unwrap();
                    while *go < round {
                        go = cvar.wait(go).unwrap();
                    }
                    if m == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "transient open error",
                        ));
                    }
                    panic!("simulated opener panic");
                }
                Ok(Arc::new(FolderMountSource::new(&opener_root).unwrap()) as Arc<dyn MountSource>)
            }),
        });

        // Round 1: error propagates to both loader and concurrent waiter.
        std::thread::scope(|scope| {
            let p1 = Arc::clone(&pool);
            let h1 = scope.spawn(move || p1.get(0));
            {
                let (lock, cvar) = &*entered;
                let mut cur = lock.lock().unwrap();
                while *cur < 1 {
                    cur = cvar.wait(cur).unwrap();
                }
            }
            let p2 = Arc::clone(&pool);
            let h2 = scope.spawn(move || p2.get(0));
            std::thread::sleep(std::time::Duration::from_millis(20));
            {
                let (lock, cvar) = &*release;
                *lock.lock().unwrap() = 1;
                cvar.notify_all();
            }
            let e1 = h1.join().unwrap().err().unwrap();
            let e2 = h2.join().unwrap().err().unwrap();
            assert_eq!(e1.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(e2.kind(), io::ErrorKind::PermissionDenied);
            assert!(e2.to_string().contains("transient open error"));
        });

        // Round 2: panic wakes concurrent waiter via InflightGuard without deadlock.
        mode.store(1, Ordering::SeqCst);
        std::thread::scope(|scope| {
            let p1 = Arc::clone(&pool);
            let h1 = scope.spawn(move || p1.get(0));
            {
                let (lock, cvar) = &*entered;
                let mut cur = lock.lock().unwrap();
                while *cur < 2 {
                    cur = cvar.wait(cur).unwrap();
                }
            }
            let p2 = Arc::clone(&pool);
            let h2 = scope.spawn(move || p2.get(0));
            std::thread::sleep(std::time::Duration::from_millis(20));
            {
                let (lock, cvar) = &*release;
                *lock.lock().unwrap() = 2;
                cvar.notify_all();
            }
            assert!(h1.join().is_err(), "loader thread must propagate panic");
            let e2 = h2.join().unwrap().err().unwrap();
            assert!(
                e2.to_string().contains("panicked"),
                "waiter must receive panic error: {e2}"
            );
        });

        // Round 3: subsequent retry succeeds cleanly once inflight was cleared.
        mode.store(2, Ordering::SeqCst);
        let src = pool.get(0).unwrap();
        let fi = src.lookup("/file", 0).unwrap();
        assert_eq!(src.read(&fi, 16, 0).unwrap(), b"recovered");
    }

    /// Regression: probing non-COMMIT_XATTR keys (e.g. FUSE `security.capability`)
    /// must fast-return `None` without opening or evicting cached repositories.
    #[test]
    fn regression_corpus_non_commit_xattr_does_not_open_or_evict() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"data").unwrap();
        let root = dir.path().to_path_buf();
        let opens = Arc::new(AtomicUsize::new(0));
        let opens_c = Arc::clone(&opens);
        let opener_root = root.clone();

        let entries = (0..2)
            .map(|i| Entry {
                repo: root.clone(),
                sha: format!("{i:040x}"),
                mount_path: format!("/r{i}"),
            })
            .collect();
        let source = build(
            entries,
            1,
            Box::new(move |_| {
                opens_c.fetch_add(1, Ordering::SeqCst);
                Ok(Arc::new(FolderMountSource::new(&opener_root).unwrap()) as Arc<dyn MountSource>)
            }),
        );

        let fi0 = source.lookup("/r0/file", 0).unwrap();
        let _fi1 = source.lookup("/r1/file", 0).unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 2);

        // r0 is now evicted; probing security.capability on fi0 must not reopen r0 or evict r1.
        assert_eq!(source.get_xattr(&fi0, "security.capability"), None);
        assert_eq!(source.get_xattr(&fi0, "security.selinux"), None);
        assert_eq!(opens.load(Ordering::SeqCst), 2);
        // r1 must still be hot in cache.
        assert!(source.lookup("/r1/file", 0).is_some());
        assert_eq!(opens.load(Ordering::SeqCst), 2);
    }
}
