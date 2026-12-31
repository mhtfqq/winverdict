//! Instant search for file names.
//!
//! Every drive gets an index in memory. It is built by listing all folders once, and kept current
//! with the change notifications of Windows, so a search never touches the drive. The index is
//! stored between sessions. The next session only lists the folders that changed since then
//! according to the change journal of NTFS, which works without administrator rights.

mod index;

pub use index::Filter;

#[cfg(windows)]
use crate::win32::{Change, ChangeJournal, DirectoryWatcher, file_id, list_folder};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, unbounded};
use index::{Index, Position, Query, ROOT};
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
                index: RwLock::new(Index::new(&root.to_string_lossy(), 0)),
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

/// Pause between two looks at the change journal.
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(60);
/// Far longer than a notification needs to arrive after the change was recorded in the journal.
const SETTLING_TIME: Duration = Duration::from_secs(5);

/// The stored copy of an index, which lets the next session start with the changes only.
struct Store<'a> {
    file: Option<&'a Path>,
    journal: Option<ChangeJournal>,
    /// The index in memory contains all changes up to this position.
    complete: Option<Position>,
    /// Likewise for the stored index.
    stored: Option<Position>,
}

impl Store<'_> {
    fn position(&self) -> Option<Position> {
        let state = self.journal.as_ref()?.state()?;
        Some(Position {
            journal: state.id,
            usn: state.next_usn,
        })
    }

    fn save(&mut self, volume: &Volume) {
        if let Some(file) = self.file {
            let bytes = volume.read().to_bytes(self.complete);
            let _ = atomic_write(file, &bytes);
        }
        self.stored = self.complete;
    }

    /// Stores the index long before the journal forgets the changes since the last time. Saving
    /// more often would only wear out the drive.
    fn save_if_outdated(&mut self, volume: &Volume) {
        let state = self.journal.as_ref().and_then(ChangeJournal::state);
        if let (Some(state), Some(complete)) = (state, self.complete) {
            let current = self.stored.is_some_and(|stored| {
                stored.journal == complete.journal
                    && complete.usn.saturating_sub(stored.usn) < (state.max_bytes / 4) as i64
            });
            if !current {
                self.save(volume);
            }
        }
    }
}

/// Builds the index of a drive and keeps it current until the service ends.
fn maintain(volume: &Volume, file: Option<&Path>, shared: &Shared) {
    let Ok(pool) = rayon::ThreadPoolBuilder::new()
        .num_threads(WALK_THREADS)
        .stack_size(8 * 1024 * 1024)
        .thread_name(|n| format!("winverdict-list-{n}"))
        .build()
    else {
        return;
    };
    let mut store = Store {
        file,
        journal: ChangeJournal::open(&volume.root),
        complete: None,
        stored: None,
    };
    if let Some((index, position)) = file.and_then(|path| load(path, &volume.root)) {
        *volume.write() = index;
        store.complete = position;
        store.stored = position;
        shared.generation.fetch_add(1, Relaxed);
        (shared.notify)();
    }
    while !shared.stop.load(Relaxed) {
        // Watching starts first, so nothing that happens from now on is missed.
        let watcher = DirectoryWatcher::start(&volume.root);
        volume.indexing.store(true, Relaxed);
        let now = store.position();
        let caught_up = match (&store.journal, store.complete) {
            (Some(journal), Some(since)) => {
                pool.install(|| catch_up(volume, journal, since, shared))
            }
            _ => false,
        };
        if !caught_up {
            pool.install(|| list_drive(volume, shared));
        }
        if shared.stop.load(Relaxed) {
            return;
        }
        store.complete = now;
        volume.indexing.store(false, Relaxed);
        shared.generation.fetch_add(1, Relaxed);
        (shared.notify)();
        if caught_up {
            store.save_if_outdated(volume);
        } else {
            store.save(volume);
        }
        let Some(watcher) = watcher else { return };
        if !follow_changes(volume, &watcher, &mut store, shared) {
            return;
        }
        // Too many changes at once were lost, so they are looked up like after a restart.
    }
}

fn load(path: &Path, root: &Path) -> Option<(Index, Option<Position>)> {
    let size = std::fs::metadata(path).ok()?.len();
    if size > MAX_INDEX_BYTES {
        return None;
    }
    Index::from_bytes(&std::fs::read(path).ok()?, &root.to_string_lossy())
}

/// Lists the whole drive.
fn list_drive(volume: &Volume, shared: &Shared) {
    let file_id = file_id(&volume.root).unwrap_or(0);
    let new = Index::new(&volume.root.to_string_lossy(), file_id);
    if volume.read().len() == 0 {
        // Nothing to lose: results appear while the drive is being listed.
        *volume.write() = new;
        list_below(&volume.index, ROOT, &volume.root, 0, shared);
    } else if volume.root.is_dir() {
        let new = RwLock::new(new);
        list_below(&new, ROOT, &volume.root, 0, shared);
        if !shared.stop.load(Relaxed) {
            *volume.write() = new.into_inner().unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Adds everything below `dir`. Links are listed, but never followed.
fn list_below(index: &RwLock<Index>, id: u32, dir: &Path, depth: usize, shared: &Shared) {
    if shared.stop.load(Relaxed) || depth > MAX_DEPTH {
        return;
    }
    let Ok(items) = list_folder(dir) else {
        return;
    };
    let folders: Vec<(u32, String)> = {
        let mut index = index.write().unwrap_or_else(|e| e.into_inner());
        items
            .into_iter()
            .filter_map(|item| {
                let id = index.add(id, &item.name, item.is_dir, item.file_id)?;
                item.listable.then_some((id, item.name))
            })
            .collect()
    };
    shared.generation.fetch_add(1, Relaxed);
    folders.into_par_iter().for_each(|(id, name)| {
        list_below(index, id, &dir.join(name), depth + 1, shared);
    });
}

/// Lists only the folders that changed since `since`. Returns `false` if the change journal does
/// not cover that time, or if listing the whole drive is hardly slower.
fn catch_up(volume: &Volume, journal: &ChangeJournal, since: Position, shared: &Shared) -> bool {
    let Some(changed) = journal.changed_folders(since.journal, since.usn) else {
        return false;
    };
    let mut folders = volume.read().folders_by_id();
    let mut pending: Vec<(usize, u64)> = {
        let index = volume.read();
        // Other folders are new, and are found with the folder above them.
        let known = changed
            .iter()
            .filter_map(|id| Some((*id, folders.get(id)?)));
        known.map(|(id, entry)| (index.depth(*entry), id)).collect()
    };
    if pending.len() > 1000 && pending.len() > folders.len() / 4 {
        return false;
    }
    // From the top, so that the paths of the remaining folders are always correct.
    pending.sort_unstable();
    for (_, id) in pending {
        if shared.stop.load(Relaxed) {
            break;
        }
        let entry = folders[&id];
        // It may have disappeared together with a folder above it.
        if volume.read().is_present(entry) {
            update_folder(volume, entry, &mut folders, shared);
        }
    }
    true
}

/// Compares a folder with the index. `folders` are the known entries by file ID.
fn update_folder(volume: &Volume, id: u32, folders: &mut HashMap<u64, u32>, shared: &Shared) {
    let dir = volume.read().path(id);
    // A folder in the cloud would have to be downloaded, and a link leads elsewhere.
    if !dir.symlink_metadata().is_ok_and(|meta| is_listable(&meta)) {
        return;
    }
    let Ok(items) = list_folder(&dir) else {
        return;
    };
    let mut new_folders = Vec::new();
    {
        let mut index = volume.write();
        // With exact names, because Windows can distinguish case in some folders.
        let mut known: HashMap<String, u32> =
            index.children(id).map(|id| (index.name(id), id)).collect();
        for item in items {
            if let Some(entry) = known.remove(&item.name) {
                let same_folder = !item.is_dir || index.file_id(entry) == item.file_id;
                if index.is_dir(entry) == item.is_dir && same_folder {
                    continue;
                }
                index.remove(entry);
            }
            let moved_from = folders.get(&item.file_id).copied();
            let moved = moved_from
                .filter(|entry| item.is_dir && index.is_present(*entry))
                .and_then(|entry| index.relocate(entry, id, &item.name));
            if let Some(entry) = moved {
                known.retain(|_, known| Some(*known) != moved_from);
                folders.insert(item.file_id, entry);
            } else if let Some(entry) = index.add(id, &item.name, item.is_dir, item.file_id)
                && item.listable
            {
                new_folders.push((entry, item.name));
            }
        }
        known.into_values().for_each(|entry| index.remove(entry));
    }
    shared.generation.fetch_add(1, Relaxed);
    for (id, name) in new_folders {
        list_below(&volume.index, id, &dir.join(name), 0, shared);
    }
}

/// Real folders whose content does not have to be downloaded first.
#[cfg(windows)]
fn is_listable(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.is_dir() && meta.file_attributes() & ATTRIBUTE_RECALL_ON_OPEN == 0
}

#[cfg(not(windows))]
use unwatched::{Change, ChangeJournal, DirectoryWatcher, file_id, is_listable, list_folder};

/// Without change notifications an index is only as current as its last listing.
#[cfg(not(windows))]
mod unwatched {
    use std::collections::HashSet;
    use std::path::Path;

    pub enum Change {
        Added(String),
        Removed(String),
        RenamedFrom(String),
        RenamedTo(String),
        Lost,
    }

    pub struct DirectoryWatcher(crossbeam_channel::Receiver<Change>);

    impl DirectoryWatcher {
        pub fn start(_root: &Path) -> Option<Self> {
            None
        }

        pub fn changes(&self) -> &crossbeam_channel::Receiver<Change> {
            &self.0
        }
    }

    pub struct JournalState {
        pub id: u64,
        pub next_usn: i64,
        pub max_bytes: u64,
    }

    pub struct ChangeJournal;

    impl ChangeJournal {
        pub fn open(_folder: &Path) -> Option<Self> {
            None
        }

        pub fn state(&self) -> Option<JournalState> {
            None
        }

        pub fn changed_folders(&self, _id: u64, _usn: i64) -> Option<HashSet<u64>> {
            None
        }
    }

    pub struct FolderItem {
        pub name: String,
        pub is_dir: bool,
        pub listable: bool,
        pub file_id: u64,
    }

    pub fn list_folder(path: &Path) -> std::io::Result<Vec<FolderItem>> {
        let mut items = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if let (Ok(kind), Ok(name)) = (entry.file_type(), entry.file_name().into_string()) {
                items.push(FolderItem {
                    name,
                    is_dir: kind.is_dir(),
                    listable: kind.is_dir(),
                    file_id: 0,
                });
            }
        }
        Ok(items)
    }

    pub fn file_id(_path: &Path) -> Option<u64> {
        None
    }

    pub fn is_listable(meta: &std::fs::Metadata) -> bool {
        meta.is_dir()
    }
}

/// Applies change notifications. Returns `false` if the service ended, `true` if some were lost.
fn follow_changes(
    volume: &Volume,
    watcher: &DirectoryWatcher,
    store: &mut Store,
    shared: &Shared,
) -> bool {
    let mut renamed = None;
    let mut checkpoint = (Instant::now(), store.position());
    loop {
        if shared.stop.load(Relaxed) {
            return false;
        }
        if watcher.changes().is_empty() && renamed.is_none() {
            // Everything before the checkpoint has arrived and been applied.
            let (taken, position) = checkpoint;
            if taken.elapsed() > SETTLING_TIME && position.is_some() {
                store.complete = position;
                store.save_if_outdated(volume);
                checkpoint.1 = None;
            }
            if taken.elapsed() > CHECKPOINT_INTERVAL {
                checkpoint = (Instant::now(), store.position());
            }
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
    let file_id = if meta.is_dir() {
        file_id(&path).unwrap_or(0)
    } else {
        0
    };
    let (parent, name) = relative.rsplit_once('\\').unwrap_or(("", relative));
    let id = {
        let mut index = volume.write();
        let Some(parent) = index.find(parent).filter(|id| index.is_dir(*id)) else {
            return;
        };
        if let Some(existing) = index.child(parent, name) {
            if index.is_dir(existing) == meta.is_dir() && index.file_id(existing) == file_id {
                return;
            }
            index.remove(existing);
        }
        index.add(parent, name, meta.is_dir(), file_id)
    };
    // A folder moved here from elsewhere arrives with its content, but with one notification.
    if let Some(id) = id.filter(|_| is_listable(&meta)) {
        list_below(&volume.index, id, &path, 0, shared);
    }
}

fn rename(volume: &Volume, from: Option<String>, to: &str, shared: &Shared) {
    let from = from.and_then(|path| volume.read().find(&path));
    let (parent, name) = to.rsplit_once('\\').unwrap_or(("", to));
    if let Some(id) = from {
        let mut index = volume.write();
        if let Some(parent) = index.find(parent) {
            // Replaces an existing file, as programs do when they save.
            if let Some(existing) = index.child(parent, name).filter(|e| *e != id) {
                index.remove(existing);
            }
            if index.relocate(id, parent, name).is_some() {
                return;
            }
        }
        index.remove(id);
    }
    add(volume, to, shared);
}

// --- Searching ---------------------------------------------------------------------------------

/// Everything the last search found. While a word is being typed, only this has to be searched.
struct Found {
    query: Query,
    filter: Filter,
    /// State of the index and the entries found for each drive.
    entries: Vec<(u64, Vec<u32>)>,
}

fn answer(requests: &Receiver<Request>, shared: &Shared) {
    let mut current: Option<Results> = None;
    let mut found = None;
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
        let mut results = search(&request, &mut found, shared);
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

fn search(request: &Request, found: &mut Option<Found>, shared: &Shared) -> Results {
    let started = Instant::now();
    let mut hits = Vec::new();
    let mut total = 0;
    let query = Query::parse(&request.text);
    let previous = found.take().filter(|previous| {
        let narrows = |query: &Query| query.narrows(&previous.query);
        previous.filter == request.filter && query.as_ref().is_some_and(narrows)
    });
    if let Some(query) = query {
        let mut entries = Vec::new();
        for (position, volume) in shared.volumes.iter().enumerate() {
            let index = volume.read();
            let within = previous
                .as_ref()
                .map(|previous| &previous.entries[position])
                .filter(|(stamp, _)| *stamp == index.stamp())
                .map(|(_, ids)| ids.as_slice())
                // Looking at many single names is slower than searching the text again.
                .filter(|ids| ids.len() < index.len() / 8);
            let matches = index.search(&query, request.filter, MAX_RESULTS, within);
            total += matches.all.len();
            entries.push((index.stamp(), matches.all));
            hits.extend(matches.best.into_iter().map(|(rank, id)| {
                let hit = Hit {
                    path: index.path(id),
                    is_dir: index.is_dir(id),
                    details: None,
                };
                (rank, hit)
            }));
        }
        *found = Some(Found {
            query,
            filter: request.filter,
            entries,
        });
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

    fn volume(root: &Path) -> (Volume, Shared) {
        let volume = Volume {
            root: root.to_path_buf(),
            index: RwLock::new(Index::new(&root.to_string_lossy(), 0)),
            indexing: AtomicBool::new(true),
        };
        let shared = Shared {
            volumes: Vec::new(),
            generation: AtomicU64::new(0),
            active: AtomicBool::new(true),
            stop: AtomicBool::new(false),
            results: Mutex::new(None),
            notify: Arc::new(|| {}),
        };
        list_drive(&volume, &shared);
        (volume, shared)
    }

    /// Path, type and file ID of everything in the index.
    fn content(volume: &Volume) -> Vec<(PathBuf, bool, u64)> {
        let index = volume.read();
        let mut content = Vec::new();
        let mut pending = vec![ROOT];
        while let Some(folder) = pending.pop() {
            for id in index.children(folder) {
                content.push((index.path(id), index.is_dir(id), index.file_id(id)));
                pending.push(id);
            }
        }
        assert_eq!(content.len(), index.len());
        content.sort_unstable();
        content
    }

    #[test]
    fn journal_leads_to_the_same_index_as_listing_everything() {
        let base = std::env::temp_dir().join(format!("winverdict_journal_{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let Some(journal) = ChangeJournal::open(&base) else {
            eprintln!("skipped: this drive has no change journal");
            return;
        };
        let position = || {
            let state = journal.state().unwrap();
            Position {
                journal: state.id,
                usn: state.next_usn,
            }
        };
        let mut since = position();
        let (volume, shared) = volume(&base);

        // A fixed sequence of pseudo-random changes.
        let mut state = 1u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        let mut folders_kept = 0;
        for round in 0..60 {
            let mut folders = vec![base.clone()];
            let mut files = Vec::new();
            for (path, is_dir, _) in content(&volume) {
                if is_dir {
                    folders.push(path);
                } else {
                    files.push(path);
                }
            }
            for step in 0..random(12) {
                let folder = folders[random(folders.len())].clone();
                let target = folder.join(format!("{}-{round}-{step}", ["a", "B", "é"][step % 3]));
                // Fails if an earlier step took the source away, which is just as good a test.
                match random(8) {
                    0 | 1 => drop(std::fs::create_dir_all(target.join("x").join("y"))),
                    2 | 3 => drop(std::fs::write(target, "x")),
                    4 | 5 => {
                        let source = &folders[random(folders.len())];
                        if *source != base {
                            drop(std::fs::rename(source, target));
                        }
                    }
                    6 if !files.is_empty() => {
                        let source = &files[random(files.len())];
                        if random(2) == 0 {
                            drop(std::fs::hard_link(source, target));
                        } else {
                            drop(std::fs::rename(source, target));
                        }
                    }
                    _ if folder != base && random(3) == 0 => {
                        drop(std::fs::remove_dir_all(folder));
                    }
                    _ if !files.is_empty() => {
                        drop(std::fs::remove_file(&files[random(files.len())]));
                    }
                    _ => {}
                }
            }
            let now = position();
            assert!(catch_up(&volume, &journal, since, &shared));
            since = now;
            let (fresh, _) = self::volume(&base);
            assert_eq!(content(&volume), content(&fresh), "round {round}");
            folders_kept += folders.len() - 1;
        }
        assert!(folders_kept > 100, "{folders_kept}");

        // A stored index continues at its position.
        let bytes = volume.read().to_bytes(Some(since));
        let (index, stored) = Index::from_bytes(&bytes, &base.to_string_lossy()).unwrap();
        assert_eq!(stored, Some(since));
        *volume.write() = index;
        std::fs::create_dir_all(base.join("later").join("deep")).unwrap();
        assert!(catch_up(&volume, &journal, since, &shared));
        assert!(volume.read().find(r"later\deep").is_some());

        let too_old = Position { usn: -1, ..since };
        let other = Position {
            journal: since.journal ^ 1,
            ..since
        };
        assert!(!catch_up(&volume, &journal, too_old, &shared));
        assert!(!catch_up(&volume, &journal, other, &shared));
        std::fs::remove_dir_all(&base).unwrap();
    }
}
