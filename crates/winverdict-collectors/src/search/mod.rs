//! Instant search for file names.
//!
//! Every drive gets an index in memory. It is built by listing all folders once, and kept current
//! with the change notifications of Windows, so a search never touches the drive. The index is
//! stored between sessions; the stored one answers searches while the drive is listed again.

mod index;

pub use index::Filter;

#[cfg(windows)]
use crate::win32::{Change, DirectoryWatcher};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, unbounded};
use index::{Index, Query, ROOT};
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime};
use winverdict_core::fsutil::atomic_write;

/// More results than anyone reads. The total is counted as well.
pub const MAX_RESULTS: usize = 200;
const WALK_THREADS: usize = 4;
const MAX_DEPTH: usize = 200;
const MAX_INDEX_BYTES: u64 = 1 << 30;
/// Pause between two updates of the visible results after files changed.
const UPDATE_INTERVAL: Duration = Duration::from_secs(2);
#[cfg(windows)]
const ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;

type Notify = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub text: String,
    pub filter: Filter,
}

/// Read from the drive after the names are shown, because a hard disk may need a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Details {
    pub bytes: u64,
    pub modified: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub path: PathBuf,
    pub is_dir: bool,
    pub details: Option<Details>,
}

#[derive(Debug, Clone)]
pub struct Results {
    pub request: Request,
    pub hits: Vec<Hit>,
    pub total: usize,
    pub elapsed: Duration,
}

/// State of the index of one drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveStatus {
    pub root: PathBuf,
    pub entries: usize,
    /// The drive is being listed. Results may be incomplete or, with a stored index, outdated.
    pub indexing: bool,
}

struct Volume {
    root: PathBuf,
    index: RwLock<Index>,
    indexing: AtomicBool,
}

impl Volume {
    fn read(&self) -> RwLockReadGuard<'_, Index> {
        self.index.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Index> {
        self.index.write().unwrap_or_else(|e| e.into_inner())
    }
}

struct Shared {
    volumes: Vec<Arc<Volume>>,
    /// Changes whenever any index does.
    generation: AtomicU64,
    /// Whether the results are visible and worth updating.
    active: AtomicBool,
    stop: AtomicBool,
    results: Mutex<Option<Results>>,
    notify: Notify,
}

/// Running search service. Dropping it ends its threads.
pub struct FileSearch {
    shared: Arc<Shared>,
    requests: Sender<Request>,
}

impl Drop for FileSearch {
    fn drop(&mut self) {
        self.shared.stop.store(true, Relaxed);
    }
}

impl FileSearch {
    /// Starts indexing `roots`. `notify` is called when new results or states are available.
    pub fn start(
        roots: Vec<PathBuf>,
        cache_dir: Option<PathBuf>,
        notify: impl Fn() + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        let volumes = roots.into_iter().map(|root| {
            Arc::new(Volume {
                index: RwLock::new(Index::new(&root.to_string_lossy())),
                root,
                indexing: AtomicBool::new(true),
            })
        });
        let shared = Arc::new(Shared {
            volumes: volumes.collect(),
            generation: AtomicU64::new(0),
            active: AtomicBool::new(true),
            stop: AtomicBool::new(false),
            results: Mutex::new(None),
            notify: Arc::new(notify),
        });
        let (requests, receiver) = unbounded();
        let service = Self {
            shared: shared.clone(),
            requests,
        };
        for volume in &shared.volumes {
            let (volume, shared) = (volume.clone(), shared.clone());
            let cache = cache_dir.as_ref().map(|dir| cache_file(dir, &volume.root));
            std::thread::Builder::new()
                .name("winverdict-index".to_string())
                .spawn(move || maintain(&volume, cache.as_deref(), &shared))?;
        }
        std::thread::Builder::new()
            .name("winverdict-search".to_string())
            .spawn(move || answer(&receiver, &shared))?;
        Ok(service)
    }

    pub fn search(&self, request: Request) {
        let _ = self.requests.send(request);
    }

    /// Results that arrived since the last call.
    pub fn take_results(&self) -> Option<Results> {
        let mut results = self
            .shared
            .results
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        results.take()
    }

    pub fn set_active(&self, active: bool) {
        self.shared.active.store(active, Relaxed);
    }

    pub fn status(&self) -> Vec<DriveStatus> {
        let volumes = self.shared.volumes.iter();
        volumes
            .map(|volume| DriveStatus {
                root: volume.root.clone(),
                entries: volume.read().len(),
                indexing: volume.indexing.load(Relaxed),
            })
            .collect()
    }
}

fn cache_file(dir: &Path, root: &Path) -> PathBuf {
    let name: String = root
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect();
    dir.join(format!("{}.index", name.trim_end_matches('_')))
}

// --- Index maintenance -------------------------------------------------------------------------

/// Builds the index of a drive and keeps it current until the service ends.
fn maintain(volume: &Volume, cache: Option<&Path>, shared: &Shared) {
    let root = volume.root.to_string_lossy();
    if let Some(stored) = cache.and_then(|path| load(path, &root)) {
        *volume.write() = stored;
        shared.generation.fetch_add(1, Relaxed);
        (shared.notify)();
    }
    while !shared.stop.load(Relaxed) {
        // Watching starts first, so nothing that happens during the listing is missed.
        let watcher = DirectoryWatcher::start(&volume.root);
        volume.indexing.store(true, Relaxed);
        if !list_drive(volume, shared) {
            return;
        }
        volume.indexing.store(false, Relaxed);
        (shared.notify)();
        if let Some(path) = cache {
            let bytes = volume.read().to_bytes();
            let _ = atomic_write(path, &bytes);
        }
        let Some(watcher) = watcher else { return };
        if !follow_changes(volume, &watcher, shared) {
            return;
        }
        // Too many changes at once were lost, so the drive has to be listed again.
    }
}

fn load(path: &Path, root: &str) -> Option<Index> {
    let size = std::fs::metadata(path).ok()?.len();
    if size > MAX_INDEX_BYTES {
        return None;
    }
    Index::from_bytes(&std::fs::read(path).ok()?, root)
}

/// Returns `false` if the service ended.
fn list_drive(volume: &Volume, shared: &Shared) -> bool {
    let Ok(pool) = rayon::ThreadPoolBuilder::new()
        .num_threads(WALK_THREADS)
        .stack_size(8 * 1024 * 1024)
        .thread_name(|n| format!("winverdict-list-{n}"))
        .build()
    else {
        return false;
    };
    if volume.read().len() == 0 {
        // Nothing to lose: results appear while the drive is being listed.
        pool.install(|| list_folder(&volume.index, ROOT, &volume.root, 0, shared));
    } else if volume.root.is_dir() {
        let new = RwLock::new(Index::new(&volume.root.to_string_lossy()));
        pool.install(|| list_folder(&new, ROOT, &volume.root, 0, shared));
        if !shared.stop.load(Relaxed) {
            *volume.write() = new.into_inner().unwrap_or_else(|e| e.into_inner());
        }
    }
    shared.generation.fetch_add(1, Relaxed);
    !shared.stop.load(Relaxed)
}

/// Adds everything below `dir`. Links are listed, but never followed.
fn list_folder(index: &RwLock<Index>, id: u32, dir: &Path, depth: usize, shared: &Shared) {
    if shared.stop.load(Relaxed) || depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if let (Ok(meta), Ok(name)) = (entry.metadata(), entry.file_name().into_string()) {
            names.push((name, meta.is_dir(), is_listable(&meta)));
        }
    }
    let folders: Vec<(u32, String)> = {
        let mut index = index.write().unwrap_or_else(|e| e.into_inner());
        names
            .into_iter()
            .filter_map(|(name, is_dir, listable)| {
                let id = index.add(id, &name, is_dir)?;
                listable.then_some((id, name))
            })
            .collect()
    };
    shared.generation.fetch_add(1, Relaxed);
    folders.into_par_iter().for_each(|(id, name)| {
        list_folder(index, id, &dir.join(name), depth + 1, shared);
    });
}

/// Real folders whose content does not have to be downloaded first.
#[cfg(windows)]
fn is_listable(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.is_dir() && meta.file_attributes() & ATTRIBUTE_RECALL_ON_OPEN == 0
}

#[cfg(not(windows))]
use unwatched::{Change, DirectoryWatcher, is_listable};

/// Without change notifications an index is only as current as its last listing.
#[cfg(not(windows))]
mod unwatched {
    pub enum Change {
        Added(String),
        Removed(String),
        RenamedFrom(String),
        RenamedTo(String),
        Lost,
    }

    pub struct DirectoryWatcher(crossbeam_channel::Receiver<Change>);

    impl DirectoryWatcher {
        pub fn start(_root: &std::path::Path) -> Option<Self> {
            None
        }

        pub fn changes(&self) -> &crossbeam_channel::Receiver<Change> {
            &self.0
        }
    }

    pub fn is_listable(meta: &std::fs::Metadata) -> bool {
        meta.is_dir()
    }
}

/// Applies change notifications. Returns `false` if the service ended, `true` if some were lost.
fn follow_changes(volume: &Volume, watcher: &DirectoryWatcher, shared: &Shared) -> bool {
    let mut renamed = None;
    loop {
        if shared.stop.load(Relaxed) {
            return false;
        }
        let change = match watcher.changes().recv_timeout(Duration::from_millis(500)) {
            Ok(change) => change,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return false,
        };
        match change {
            Change::Added(path) => add(volume, &path, shared),
            Change::Removed(path) => {
                let mut index = volume.write();
                if let Some(id) = index.find(&path) {
                    index.remove(id);
                }
            }
            Change::RenamedFrom(path) => {
                renamed = Some(path);
                continue;
            }
            Change::RenamedTo(path) => rename(volume, renamed.take(), &path, shared),
            Change::Lost => return true,
        }
        if volume.read().needs_compaction() {
            let compacted = volume.read().compacted();
            *volume.write() = compacted;
        }
        shared.generation.fetch_add(1, Relaxed);
    }
}

fn add(volume: &Volume, relative: &str, shared: &Shared) {
    let path = volume.root.join(relative);
    let Ok(meta) = path.symlink_metadata() else {
        return;
    };
    let (parent, name) = relative.rsplit_once('\\').unwrap_or(("", relative));
    let id = {
        let mut index = volume.write();
        let Some(parent) = index.find(parent).filter(|id| index.is_dir(*id)) else {
            return;
        };
        if let Some(existing) = index.child(parent, name) {
            if index.is_dir(existing) == meta.is_dir() {
                return;
            }
            index.remove(existing);
        }
        index.add(parent, name, meta.is_dir())
    };
    // A folder moved here from elsewhere arrives with its content, but with one notification.
    if let Some(id) = id.filter(|_| is_listable(&meta)) {
        list_folder(&volume.index, id, &path, 0, shared);
    }
}

fn rename(volume: &Volume, from: Option<String>, to: &str, shared: &Shared) {
    let from = from.and_then(|path| volume.read().find(&path));
    let (parent, name) = to.rsplit_once('\\').unwrap_or(("", to));
    if let Some(id) = from {
        let mut index = volume.write();
        // Replaces an existing file, as programs do when they save.
        if let Some(parent) = index.find(parent)
            && let Some(existing) = index.child(parent, name).filter(|e| *e != id)
        {
            index.remove(existing);
        }
        index.rename(id, name);
    } else {
        add(volume, to, shared);
    }
}

// --- Searching ---------------------------------------------------------------------------------

fn answer(requests: &Receiver<Request>, shared: &Shared) {
    let mut current: Option<Results> = None;
    let mut generation = 0;
    while !shared.stop.load(Relaxed) {
        let request = match requests.recv_timeout(UPDATE_INTERVAL) {
            // Only the latest text matters while the user is typing.
            Ok(first) => requests.try_iter().last().unwrap_or(first),
            Err(RecvTimeoutError::Timeout) => {
                let changed = shared.generation.load(Relaxed) != generation;
                match &current {
                    Some(results) if changed && shared.active.load(Relaxed) => {
                        results.request.clone()
                    }
                    _ => continue,
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        generation = shared.generation.load(Relaxed);
        let mut results = search(&request, shared);
        if let Some(previous) = current.as_ref().filter(|p| p.request == request) {
            let same_files = |a: &Hit, b: &Hit| a.path == b.path && a.is_dir == b.is_dir;
            if previous.total == results.total
                && previous
                    .hits
                    .iter()
                    .zip(&results.hits)
                    .all(|(a, b)| same_files(a, b))
            {
                continue;
            }
            // Keeps sizes and dates on screen while they are read again.
            let known: HashMap<&Path, Option<Details>> = previous
                .hits
                .iter()
                .map(|hit| (hit.path.as_path(), hit.details))
                .collect();
            for hit in &mut results.hits {
                hit.details = known.get(hit.path.as_path()).copied().flatten();
            }
        }
        publish(&results, shared);
        if read_details(&mut results, requests, shared) {
            publish(&results, shared);
        }
        current = Some(results);
    }
}

fn publish(results: &Results, shared: &Shared) {
    *shared.results.lock().unwrap_or_else(|e| e.into_inner()) = Some(results.clone());
    (shared.notify)();
}

fn search(request: &Request, shared: &Shared) -> Results {
    let started = Instant::now();
    let mut hits = Vec::new();
    let mut total = 0;
    if let Some(query) = Query::parse(&request.text) {
        for volume in &shared.volumes {
            let index = volume.read();
            let matches = index.search(&query, request.filter, MAX_RESULTS);
            total += matches.total;
            hits.extend(matches.best.into_iter().map(|(rank, id)| {
                let hit = Hit {
                    path: index.path(id),
                    is_dir: index.is_dir(id),
                    details: None,
                };
                (rank, hit)
            }));
        }
    }
    hits.sort_by(|a, b| (a.0, &a.1.path).cmp(&(b.0, &b.1.path)));
    hits.truncate(MAX_RESULTS);
    Results {
        request: request.clone(),
        hits: hits.into_iter().map(|(_, hit)| hit).collect(),
        total,
        elapsed: started.elapsed(),
    }
}

/// Reads size and date, and drops files a stored index still contains but that are gone.
/// Stops and returns `false` as soon as another request arrives.
fn read_details(results: &mut Results, requests: &Receiver<Request>, shared: &Shared) -> bool {
    let mut missing = Vec::new();
    for (position, hit) in results.hits.iter_mut().enumerate() {
        if !requests.is_empty() || shared.stop.load(Relaxed) {
            return false;
        }
        match hit.path.symlink_metadata() {
            Ok(meta) => {
                hit.details = Some(Details {
                    bytes: meta.len(),
                    modified: meta.modified().ok(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing.push(position),
            Err(_) => {}
        }
    }
    for position in missing.into_iter().rev() {
        results.hits.remove(position);
        results.total -= 1;
    }
    true
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn wait_for(search: &FileSearch, text: &str, expected: &[&str]) {
        let request = Request {
            text: text.to_string(),
            filter: Filter::default(),
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut names = Vec::new();
        search.search(request.clone());
        while Instant::now() < deadline {
            if let Some(results) = search.take_results().filter(|r| r.request == request) {
                names = results
                    .hits
                    .iter()
                    .map(|h| h.path.file_name().unwrap().to_str().unwrap().to_string())
                    .collect();
                names.sort_unstable();
            }
            if names == expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{text}: {names:?} instead of {expected:?}");
    }

    #[test]
    fn index_follows_changes_and_is_stored() {
        let base = std::env::temp_dir().join(format!("winverdict_search_{}", std::process::id()));
        let (root, other, cache) = (base.join("root"), base.join("other"), base.join("cache"));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(other.join("deep")).unwrap();
        std::fs::write(root.join("sub").join("needle-1.txt"), "x").unwrap();
        std::fs::write(other.join("deep").join("needle-moved.txt"), "x").unwrap();

        let start = || FileSearch::start(vec![root.clone()], Some(cache.clone()), || {}).unwrap();
        let search = start();
        wait_for(&search, "needle", &["needle-1.txt"]);
        while search.status()[0].indexing {
            std::thread::sleep(Duration::from_millis(10));
        }

        std::fs::write(root.join("needle-2.txt"), "x").unwrap();
        wait_for(&search, "needle", &["needle-1.txt", "needle-2.txt"]);
        std::fs::rename(root.join("needle-2.txt"), root.join("needle-3.txt")).unwrap();
        wait_for(&search, "needle", &["needle-1.txt", "needle-3.txt"]);
        // One notification for a whole folder, both when it arrives and when it leaves.
        std::fs::rename(other.join("deep"), root.join("deep")).unwrap();
        wait_for(&search, "needle mov", &["needle-moved.txt"]);
        std::fs::rename(root.join("sub"), other.join("sub")).unwrap();
        wait_for(&search, "needle", &["needle-3.txt", "needle-moved.txt"]);
        // Renaming a folder keeps its content.
        std::fs::rename(root.join("deep"), root.join("deeper")).unwrap();
        wait_for(&search, "deep", &["deeper"]);
        wait_for(&search, "needle", &["needle-3.txt", "needle-moved.txt"]);
        drop(search);

        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 1);
        std::fs::remove_file(root.join("needle-3.txt")).unwrap();
        wait_for(&start(), "needle", &["needle-moved.txt"]);
        std::thread::sleep(Duration::from_millis(700));
        let _ = std::fs::remove_dir_all(&base);
    }
}
