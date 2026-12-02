//! Metadata pages kept on this device across sessions (docs/FORMAT.md, the page cache).

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crymovault::store::ObjectInfo;
use crymovault::{
    Access, DeviceState, Id, KdfParams, MaintenanceStatus, ManualClock, MemStore, MemoryState, ObjectStore, Result,
    Secret, Upload, Vault, VaultConfig,
};

const PW: &str = "pw";

/// Counts reads of metadata pages (`o/`).
struct PageReads {
    inner: MemStore,
    pages: AtomicUsize,
}
impl PageReads {
    fn new() -> Arc<Self> {
        Arc::new(Self { inner: MemStore::new(clock()), pages: AtomicUsize::new(0) })
    }
    fn count(&self, path: &str) {
        if path.starts_with("o/") {
            self.pages.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn take(&self) -> usize {
        self.pages.swap(0, Ordering::SeqCst)
    }
}
impl ObjectStore for PageReads {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.count(path);
        self.inner.get(path)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        self.count(path);
        self.inner.get_range(path, start, len)
    }
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.put(path, data)
    }
    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.create_exclusive(path, data)
    }
    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.create_immutable(path, data)
    }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        self.inner.list(prefix)
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        self.inner.list_bounded(prefix, limit)
    }
    fn delete(&self, path: &str) -> Result<()> {
        self.inner.delete(path)
    }
    fn consistent_listing(&self) -> bool {
        true
    }
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn config(cache: Option<&Path>) -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, page_cache: cache.map(Path::to_owned), ..VaultConfig::default() }
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, cache: Option<&Path>) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(cache), state.clone(), saved, Access::Write)
        .unwrap()
}
fn file(name: &str, bytes: &'static [u8]) -> Upload<'static> {
    Upload {
        thumbnail: None,
        attrs: crymovault::UploadAttrs::default(),
        name: name.into(),
        size: bytes.len() as u64,
        reader: Box::new(bytes),
    }
}
fn read(vault: &Vault, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(vault.resolve(path).unwrap()).unwrap().read_to_end(&mut out).unwrap();
    out
}
/// What a user sees: every directory and file with its content, by path.
fn tree(vault: &Vault, dir: Id, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
    let mut items = vault.list(dir).unwrap();
    items.sort_by(|a, b| a.name.cmp(&b.name));
    for item in items {
        let path = format!("{prefix}/{}", item.name);
        if item.kind == crymovault::Kind::Dir {
            out.push((path.clone(), Vec::new()));
            tree(vault, item.id, &path, out);
        } else {
            out.push((path.clone(), read(vault, &path)));
        }
    }
}
fn everything(vault: &Vault) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    tree(vault, Id::ROOT, "", &mut out);
    out
}

/// A vault with a few directories, so the index has more than one level of pages.
fn populated() -> (Arc<PageReads>, Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let counting = PageReads::new();
    let store: Arc<dyn ObjectStore> = counting.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config(None))
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state, None);
    for d in 0..6 {
        let dir = vault.mkdir(Id::ROOT, &format!("dir {d}")).unwrap();
        let names: Vec<String> = (0..40).map(|f| format!("file {d}-{f}")).collect();
        vault.put_files(dir, names.iter().map(|n| file(n, b"content")).collect()).unwrap();
    }
    (counting, store, state)
}

#[test]
fn unlocking_again_reads_no_page_it_already_has_and_shows_the_same_vault() {
    let (counting, store, state) = populated();
    let cache = tempfile::tempdir().unwrap();
    let expected = everything(&open(&store, &state, None));
    counting.take();

    let first = open(&store, &state, Some(cache.path()));
    assert_eq!(everything(&first), expected);
    assert!(counting.take() > 0, "the first session downloads the pages");
    drop(first);

    let second = open(&store, &state, Some(cache.path()));
    assert_eq!(everything(&second), expected);
    assert_eq!(counting.take(), 0, "every page came from this device");
}

#[test]
fn another_devices_change_is_seen_at_unlock_even_with_every_old_page_cached() {
    let (counting, store, state) = populated();
    let cache = tempfile::tempdir().unwrap();
    everything(&open(&store, &state, Some(cache.path())));
    // Another device adds a file and deletes a directory.
    let other_state = MemoryState::new();
    let mut other = open(&store, &other_state, None);
    other.put_files(Id::ROOT, vec![file("new", b"from the other device")]).unwrap();
    other.remove(other.resolve("/dir 0").unwrap()).unwrap();
    let expected = everything(&other);
    drop(other);
    counting.take();

    let mine = open(&store, &state, Some(cache.path()));
    assert_eq!(everything(&mine), expected, "the first screen is the newest state");
    assert!(counting.take() > 0, "the new pages are downloaded");
}

#[test]
fn pages_reclaimed_elsewhere_stay_harmless_in_the_cache() {
    let (_, store, state) = populated();
    let cache = tempfile::tempdir().unwrap();
    let mut mine = open(&store, &state, Some(cache.path()));
    everything(&mine);
    // Another device deletes and reclaims while this session holds its view.
    let other_state = MemoryState::new();
    let mut other = open(&store, &other_state, None);
    other.remove(other.resolve("/dir 1").unwrap()).unwrap();
    other.put_files(Id::ROOT, vec![file("added", b"added")]).unwrap();
    assert_eq!(reclaim(&mut other).unwrap().status, MaintenanceStatus::Reclaimed);
    drop(other);
    // This session writes on its older view; the write and the other device's changes merge.
    mine.put_files(Id::ROOT, vec![file("mine", b"mine")]).unwrap();
    drop(mine);

    let fresh_state = MemoryState::new();
    let fresh = everything(&open(&store, &fresh_state, None));
    let cached = everything(&open(&store, &state, Some(cache.path())));
    assert_eq!(cached, fresh);
    let names: Vec<&str> = fresh.iter().map(|(path, _)| path.as_str()).collect();
    assert!(names.contains(&"/mine") && names.contains(&"/added") && !names.contains(&"/dir 1"), "{names:?}");
}

/// The page files in a cache directory.
fn cached(dir: &Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect()
}

#[test]
fn a_full_walk_by_maintenance_leaves_the_cache_as_it_was() {
    // An audit reads every page of the view; it uses cached copies but adds none, so the pages
    // a session uses stay cached instead of being evicted by a walk of a vault larger than the
    // cache.
    let counting = PageReads::new();
    let store: Arc<dyn ObjectStore> = counting.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config(None))
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state, None);
    // About 2,000 entries with long names: far more pages than one file's path.
    for batch in 0..2 {
        let names: Vec<String> = (0..1000).map(|n| format!("{batch}-{n}-{}", "x".repeat(200))).collect();
        vault.put_files(Id::ROOT, names.iter().map(|name| file(name, b"content")).collect()).unwrap();
    }
    drop(vault);
    let cache = tempfile::tempdir().unwrap();
    let vault = open(&store, &state, Some(cache.path()));
    read(&vault, &format!("0-0-{}", "x".repeat(200)));
    drop(vault);
    // A new session: nothing in memory, a few pages on disk.
    let mut vault = open(&store, &state, Some(cache.path()));
    let before = cached(cache.path());
    assert!(!before.is_empty());
    counting.take();
    let audit = vault.maintain(false).unwrap();
    assert_eq!(audit.status, MaintenanceStatus::Audited);
    let read = counting.take();
    assert!(read > 30, "the walk read the pages this device had not cached: {read}");
    let after = cached(cache.path());
    assert!(before.is_subset(&after), "nothing the session cached was evicted");
    // Discovery reads each writer's newest commit as usual; the walk's pages are not kept.
    assert!(after.len() - before.len() <= 2, "{} pages added", after.len() - before.len());
}

/// Reclaims with the user's consent to the writers seen now (with other writers in the vault,
/// reclaiming waits for it); the same as `maintain(true)` for a lone writer.
fn reclaim(vault: &mut Vault) -> crymovault::Result<crymovault::MaintenanceReport> {
    vault.refresh()?;
    let consent = vault.reclaim_consent();
    vault.maintain_with_consent(&consent)
}
