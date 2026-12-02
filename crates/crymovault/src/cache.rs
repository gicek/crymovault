//! Caches of immutable metadata objects: in memory for one open vault, and optionally on this
//! device's disk across sessions (the page cache in docs/FORMAT.md).
//!
//! Objects under `o/` are created once and never replaced ([`ObjectStore::create_immutable`]),
//! so their bytes, once fetched, stay correct for the life of the vault; every read is still
//! authenticated against the referencing page's digest, so a cached object can never substitute
//! for another. A cached copy whose digest does not match is dropped and the page is read from
//! storage. Mutable objects (the header, control slots) and content blocks pass through.
//! Each tier holds a bounded number of pages, least recently used first out.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::object::PAGE_SIZE;
use crate::store::ObjectInfo;
use crate::{ObjectStore, Result, crypto};

/// 16 MiB of metadata in memory, enough for the paths a session walks repeatedly.
pub const CAPACITY: usize = (16 << 20) / PAGE_SIZE;
/// 64 MiB of metadata on disk per vault.
pub const DISK_CAPACITY: usize = (64 << 20) / PAGE_SIZE;

/// Least recently used order of keys.
#[derive(Default)]
struct Order {
    tick: u64,
    by_key: HashMap<String, u64>,
    by_use: BTreeMap<u64, String>,
}

impl Order {
    fn touch(&mut self, key: &str) {
        self.tick += 1;
        if let Some(old) = self.by_key.insert(key.to_owned(), self.tick) {
            self.by_use.remove(&old);
        }
        self.by_use.insert(self.tick, key.to_owned());
    }
    fn forget(&mut self, key: &str) {
        if let Some(old) = self.by_key.remove(key) {
            self.by_use.remove(&old);
        }
    }
    fn oldest(&mut self) -> Option<String> {
        let (_, key) = self.by_use.pop_first()?;
        self.by_key.remove(&key);
        Some(key)
    }
}

/// Page ciphertext in a directory of this device, one file per page named by its ID. Nothing in
/// it is trusted: a copy is used only when its digest matches the reference being read. Every
/// failure here only means a page is read from storage instead.
struct Disk {
    dir: PathBuf,
    capacity: usize,
    order: Mutex<Order>,
}

impl Disk {
    fn open(dir: &Path, capacity: usize) -> Option<Disk> {
        std::fs::create_dir_all(dir).ok()?;
        let mut pages = Vec::new();
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !Self::valid(&name) {
                // A temporary file a crash left behind, or something that is not ours.
                if name.starts_with(".tmp-") {
                    let _ = std::fs::remove_file(entry.path());
                }
                continue;
            }
            let modified = entry.metadata().and_then(|meta| meta.modified()).ok();
            pages.push((modified, name));
        }
        pages.sort();
        let mut order = Order::default();
        for (_, name) in &pages {
            order.touch(name);
        }
        let disk = Disk { dir: dir.to_owned(), capacity, order: Mutex::new(order) };
        disk.evict();
        Some(disk)
    }
    /// A page ID as object names spell it (lowercase Base32, 26 characters).
    fn valid(name: &str) -> bool {
        name.len() == 26 && name.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    }
    fn name(path: &str) -> Option<&str> {
        let name = path.rsplit('/').next()?;
        Self::valid(name).then_some(name)
    }
    fn get(&self, path: &str) -> Option<Vec<u8>> {
        let bytes = self.peek(path)?;
        self.order.lock().expect("disk cache").touch(Self::name(path)?);
        Some(bytes)
    }
    /// The copy, without counting it as used.
    fn peek(&self, path: &str) -> Option<Vec<u8>> {
        std::fs::read(self.dir.join(Self::name(path)?)).ok()
    }
    fn put(&self, path: &str, bytes: &[u8]) {
        let Some(name) = Self::name(path) else { return };
        if self.capacity == 0 || bytes.len() != PAGE_SIZE {
            return;
        }
        let staged = self.dir.join(format!(".tmp-{}", crate::Id::random().encode()));
        if std::fs::write(&staged, bytes).is_err() || std::fs::rename(&staged, self.dir.join(name)).is_err() {
            let _ = std::fs::remove_file(&staged);
            return;
        }
        self.order.lock().expect("disk cache").touch(name);
        self.evict();
    }
    fn remove(&self, path: &str) {
        let Some(name) = Self::name(path) else { return };
        self.order.lock().expect("disk cache").forget(name);
        let _ = std::fs::remove_file(self.dir.join(name));
    }
    fn evict(&self) {
        let mut order = self.order.lock().expect("disk cache");
        while order.by_key.len() > self.capacity {
            let Some(oldest) = order.oldest() else { break };
            let _ = std::fs::remove_file(self.dir.join(oldest));
        }
    }
}

#[derive(Default)]
struct Pages {
    tick: u64,
    by_path: HashMap<String, (Arc<Vec<u8>>, u64)>,
    by_use: BTreeMap<u64, String>,
}

/// An [`ObjectStore`] in front of another that serves immutable metadata pages (paths
/// under `o/`) from memory, then from an optional directory on this device, then from the
/// inner store. Every other path, and every write, listing and deletion, goes straight to the
/// inner store; a page created or deleted through the cache is added to or dropped from both
/// tiers. Each tier holds at most its configured number of pages, least recently used first
/// out.
pub struct PageCache {
    inner: Arc<dyn ObjectStore>,
    pages: Mutex<Pages>,
    capacity: usize,
    disk: Option<Disk>,
}

impl PageCache {
    /// A cache of up to 512 pages (16 MiB) in memory and no disk tier.
    pub fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self::with_capacity(inner, CAPACITY)
    }
    /// A cache of up to `capacity` pages in memory and no disk tier; 0 caches nothing.
    pub fn with_capacity(inner: Arc<dyn ObjectStore>, capacity: usize) -> Self {
        Self { inner, pages: Mutex::new(Pages::default()), capacity, disk: None }
    }
    /// Also keeps pages in `dir` on this device, at most `pages` of them. A directory that
    /// cannot be used leaves the memory cache only.
    pub fn with_disk(inner: Arc<dyn ObjectStore>, dir: &Path, pages: usize) -> Self {
        Self { disk: Disk::open(dir, pages), ..Self::new(inner) }
    }
    /// The store the cache reads from and writes through to.
    pub fn inner(&self) -> &Arc<dyn ObjectStore> {
        &self.inner
    }
    fn cacheable(path: &str) -> bool {
        path.starts_with("o/")
    }
    fn lookup(&self, path: &str) -> Option<Arc<Vec<u8>>> {
        let mut pages = self.pages.lock().expect("page cache");
        pages.tick += 1;
        let tick = pages.tick;
        let (bytes, used) = pages.by_path.get_mut(path)?;
        let (bytes, old) = (bytes.clone(), std::mem::replace(used, tick));
        pages.by_use.remove(&old);
        pages.by_use.insert(tick, path.to_owned());
        Some(bytes)
    }
    fn remember(&self, path: &str, bytes: &[u8]) {
        if self.capacity == 0 || bytes.len() != PAGE_SIZE {
            return;
        }
        let mut pages = self.pages.lock().expect("page cache");
        pages.tick += 1;
        let tick = pages.tick;
        if let Some((_, old)) = pages.by_path.insert(path.to_owned(), (Arc::new(bytes.to_vec()), tick)) {
            pages.by_use.remove(&old);
        }
        pages.by_use.insert(tick, path.to_owned());
        while pages.by_path.len() > self.capacity {
            let (_, oldest) = pages.by_use.pop_first().expect("tracked page");
            pages.by_path.remove(&oldest);
        }
    }
    fn forget(&self, path: &str) {
        let mut pages = self.pages.lock().expect("page cache");
        if let Some((_, used)) = pages.by_path.remove(path) {
            pages.by_use.remove(&used);
        }
    }
    fn slice(bytes: &[u8], start: u64, len: u64) -> Vec<u8> {
        let start = (start.min(bytes.len() as u64)) as usize;
        let end = start.saturating_add(usize::try_from(len).unwrap_or(usize::MAX)).min(bytes.len());
        bytes[start..end].to_vec()
    }
}

impl ObjectStore for PageCache {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        if !Self::cacheable(path) {
            return self.inner.get(path);
        }
        if let Some(bytes) = self.lookup(path) {
            return Ok(bytes.to_vec());
        }
        let bytes = self.inner.get(path)?;
        self.remember(path, &bytes);
        Ok(bytes)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        if !Self::cacheable(path) {
            return self.inner.get_range(path, start, len);
        }
        if let Some(bytes) = self.lookup(path) {
            return Ok(Self::slice(&bytes, start, len));
        }
        let bytes = self.inner.get_range(path, start, len)?;
        // Only a read from the start that came back short is the whole object.
        if start == 0 && (bytes.len() as u64) < len {
            self.remember(path, &bytes);
        }
        Ok(bytes)
    }
    /// Memory, then disk, then storage; a copy whose digest does not match is dropped.
    fn get_page(&self, path: &str, digest: &[u8; 32]) -> Result<Vec<u8>> {
        if !Self::cacheable(path) {
            return self.inner.get_page(path, digest);
        }
        let matches = |bytes: &[u8]| bytes.len() == PAGE_SIZE && crypto::equal(digest, &crypto::sha256(bytes));
        if let Some(bytes) = self.lookup(path) {
            if matches(&bytes) {
                return Ok(bytes.to_vec());
            }
            self.forget(path);
        }
        if let Some(disk) = &self.disk {
            match disk.get(path) {
                Some(bytes) if matches(&bytes) => {
                    self.remember(path, &bytes);
                    return Ok(bytes);
                }
                Some(_) => disk.remove(path),
                None => {}
            }
        }
        let bytes = self.inner.get_page(path, digest)?;
        if matches(&bytes) {
            self.remember(path, &bytes);
            if let Some(disk) = &self.disk {
                disk.put(path, &bytes);
            }
        }
        Ok(bytes)
    }
    /// Memory, then disk, then storage, like [`PageCache::get_page`], but nothing is added,
    /// moved up or evicted in either tier.
    fn scan_page(&self, path: &str, digest: &[u8; 32]) -> Result<Vec<u8>> {
        if !Self::cacheable(path) {
            return self.inner.scan_page(path, digest);
        }
        let matches = |bytes: &[u8]| bytes.len() == PAGE_SIZE && crypto::equal(digest, &crypto::sha256(bytes));
        let held = self.pages.lock().expect("page cache").by_path.get(path).map(|(bytes, _)| bytes.clone());
        if let Some(bytes) = held.filter(|bytes| matches(bytes)) {
            return Ok(bytes.to_vec());
        }
        if let Some(bytes) = self.disk.as_ref().and_then(|disk| disk.peek(path)).filter(|bytes| matches(bytes)) {
            return Ok(bytes);
        }
        self.inner.scan_page(path, digest)
    }
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.put(path, data)
    }
    fn barrier(&self) -> Result<()> {
        self.inner.barrier()
    }
    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.create_exclusive(path, data)?;
        if Self::cacheable(path) {
            self.remember(path, data);
            if let Some(disk) = &self.disk {
                disk.put(path, data);
            }
        }
        Ok(())
    }
    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.create_immutable(path, data)?;
        if Self::cacheable(path) {
            self.remember(path, data);
            if let Some(disk) = &self.disk {
                disk.put(path, data);
            }
        }
        Ok(())
    }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        self.inner.list(prefix)
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        self.inner.list_bounded(prefix, limit)
    }
    fn delete(&self, path: &str) -> Result<()> {
        // Only maintenance deletes objects; a deleted object must not be served from a cache.
        self.forget(path);
        if let Some(disk) = &self.disk {
            disk.remove(path);
        }
        self.inner.delete(path)
    }
    fn present(&self, path: &str) -> Result<bool> {
        self.inner.present(path)
    }
    fn consistent_listing(&self) -> bool {
        self.inner.consistent_listing()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CountingStore, ManualClock, MemStore};
    use std::time::Duration;

    #[test]
    fn immutable_pages_are_served_from_memory_and_mutable_objects_never_are() {
        let inner = Arc::new(CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), Duration::ZERO));
        let cache = PageCache::with_capacity(inner.clone(), 2);
        for name in ["o/aa/one", "o/aa/two", "o/aa/three"] {
            inner.put(name, &[name.len() as u8; PAGE_SIZE]).unwrap();
        }
        inner.put("c/slot", &[1; PAGE_SIZE]).unwrap();
        inner.reset();
        assert_eq!(cache.get_range("o/aa/one", 0, PAGE_SIZE as u64 + 1).unwrap().len(), PAGE_SIZE);
        assert_eq!(cache.get_range("o/aa/one", 10, 5).unwrap(), vec![8; 5]);
        assert_eq!(inner.counts().ranges, 1, "second read from memory");
        cache.get_range("c/slot", 0, PAGE_SIZE as u64 + 1).unwrap();
        cache.get_range("c/slot", 0, PAGE_SIZE as u64 + 1).unwrap();
        assert_eq!(inner.counts().ranges, 3, "slots are mutable and always read");
        cache.get_range("o/aa/two", 0, PAGE_SIZE as u64 + 1).unwrap();
        cache.get_range("o/aa/one", 0, 1).unwrap();
        cache.get_range("o/aa/three", 0, PAGE_SIZE as u64 + 1).unwrap();
        inner.reset();
        cache.get_range("o/aa/one", 0, 1).unwrap();
        assert_eq!(inner.counts().ranges, 0, "recently used page kept");
        cache.get_range("o/aa/two", 0, 1).unwrap();
        assert_eq!(inner.counts().ranges, 1, "least recently used page evicted");
        // A partial read is not the whole object and is not remembered.
        inner.reset();
        cache.get_range("o/aa/three", 0, 10).unwrap();
        cache.delete("o/aa/one").unwrap();
        assert!(cache.get("o/aa/one").is_err());
    }

    fn page(seed: u8) -> Vec<u8> {
        vec![seed; PAGE_SIZE]
    }
    fn path(seed: u8) -> String {
        let id = crate::Id([seed; 16]).encode();
        format!("o/{}/{id}", &id[..2])
    }

    #[test]
    fn disk_pages_serve_a_new_session_only_when_their_digest_matches() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), Duration::ZERO));
        for seed in 1..=3 {
            inner.put(&path(seed), &page(seed)).unwrap();
        }
        let digest = |seed| crypto::sha256(&page(seed));
        let first = PageCache::with_disk(inner.clone(), dir.path(), 16);
        for seed in 1..=3 {
            assert_eq!(first.get_page(&path(seed), &digest(seed)).unwrap(), page(seed));
        }
        drop(first);
        // A new session (empty memory) reads nothing from storage.
        inner.reset();
        let second = PageCache::with_disk(inner.clone(), dir.path(), 16);
        for seed in 1..=3 {
            assert_eq!(second.get_page(&path(seed), &digest(seed)).unwrap(), page(seed));
        }
        assert_eq!(inner.counts().ranges + inner.counts().gets, 0);
        drop(second);
        // A damaged copy, a truncated one and another page's bytes are read again from storage
        // and replaced.
        let file = |seed: u8| dir.path().join(crate::Id([seed; 16]).encode());
        let mut damaged = page(1);
        damaged[100] ^= 1;
        std::fs::write(file(1), damaged).unwrap();
        std::fs::write(file(2), &page(2)[..100]).unwrap();
        std::fs::write(file(3), page(1)).unwrap();
        inner.reset();
        let third = PageCache::with_disk(inner.clone(), dir.path(), 16);
        for seed in 1..=3 {
            assert_eq!(third.get_page(&path(seed), &digest(seed)).unwrap(), page(seed));
            assert_eq!(std::fs::read(file(seed)).unwrap(), page(seed), "replaced");
        }
        assert_eq!(inner.counts().ranges, 3);
        // A page whose storage copy does not match is returned for the caller to reject, and
        // never cached.
        inner.put(&path(4), &page(5)).unwrap();
        assert_eq!(third.get_page(&path(4), &digest(4)).unwrap(), page(5));
        assert!(!file(4).exists());
    }

    #[test]
    fn the_disk_tier_is_bounded_and_deletions_and_new_pages_reach_it() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), Duration::ZERO));
        let cache = PageCache::with_disk(inner.clone(), dir.path(), 2);
        for seed in 1..=3 {
            cache.create_immutable(&path(seed), &page(seed)).unwrap();
        }
        let names = || {
            let mut names: Vec<_> =
                std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            names
        };
        assert_eq!(names().len(), 2, "least recently used page out");
        assert!(!names().contains(&crate::Id([1; 16]).encode()));
        cache.delete(&path(3)).unwrap();
        assert_eq!(names(), [crate::Id([2; 16]).encode()]);
        // Leftover temporary files go when the directory is opened again.
        std::fs::write(dir.path().join(".tmp-leftover"), b"x").unwrap();
        drop(cache);
        let _reopened = PageCache::with_disk(inner, dir.path(), 2);
        assert_eq!(names(), [crate::Id([2; 16]).encode()]);
    }

    #[test]
    fn an_unusable_directory_leaves_the_memory_cache() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_directory = dir.path().join("file");
        std::fs::write(&not_a_directory, b"x").unwrap();
        let inner = Arc::new(MemStore::new(Arc::new(ManualClock::new(0))));
        inner.put(&path(1), &page(1)).unwrap();
        let cache = PageCache::with_disk(inner, &not_a_directory, 16);
        assert_eq!(cache.get_page(&path(1), &crypto::sha256(&page(1))).unwrap(), page(1));
    }
}
