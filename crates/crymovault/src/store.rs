//! Object storage the vault lives on. The format only needs whole-object reads,
//! range reads, whole-object writes, prefix listing and deletes (docs/FORMAT.md, storage layout).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::Clock;
use crate::error::{Error, Result};

/// One object as a listing reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Full path relative to the vault root, `/`-separated.
    pub path: String,
    /// Length of the object in bytes.
    pub size: u64,
    /// When the object was last written, in milliseconds since the Unix epoch, as the
    /// storage reports it. Informational: nothing in the format depends on it.
    pub modified_ms: u64,
}

/// Every method that names an object fails with `Error::NotFound(path)` carrying the path as
/// the caller gave it when the object does not exist: callers decide from that path whether
/// a missing metadata page or block means their view was reclaimed.
pub trait ObjectStore: Send + Sync {
    /// The whole object at `path`. A missing object is `Error::NotFound(path)`; transport,
    /// timeout and authorization failures are `Error::Store` and must never be reported as
    /// a missing object.
    fn get(&self, path: &str) -> Result<Vec<u8>>;
    /// Up to `len` bytes from `start`; shorter only at the end of the object.
    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>>;
    /// Writes the whole object; readers see either the old or the new object.
    fn put(&self, path: &str, data: &[u8]) -> Result<()>;
    /// Atomically publishes a complete object only if the name is absent. If any object
    /// exists, even with the same contents, returns AlreadyExists and leaves it intact.
    /// Readers may only see absence or the complete contents. Unsupported adapters fail closed.
    fn create_exclusive(&self, _path: &str, _data: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    /// Creates an immutable object; different bytes must never replace an existing object
    /// (fails with `Unauthentic`). A retry with the same bytes succeeds, completing the object
    /// if an interrupted attempt left a strict prefix of them: object IDs are allocated by one
    /// serialized writer, so only that writer can have started it. Until the call returns a
    /// reader may see the object incomplete; callers reference it only afterwards, and readers
    /// authenticate every object. Unsupported adapters fail closed.
    fn create_immutable(&self, _path: &str, _data: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    /// Every object whose path starts with `prefix`, recursively.
    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>>;
    /// A complete prefix listing with a provider-enforced allocation/work budget.
    /// Exceeding the budget fails; returning a truncated success is forbidden.
    /// Unsupported providers fail closed rather than allocating an unbounded list.
    fn list_bounded(&self, _prefix: &str, _limit: usize) -> Result<Vec<ObjectInfo>> {
        Err(Error::ReadOnly)
    }
    /// Removes the object at `path`. Deleting an object that does not exist counts as
    /// success, not `NotFound`.
    fn delete(&self, path: &str) -> Result<()>;
    /// Makes everything this store wrote before durable, as far as the storage can promise
    /// (docs/FORMAT.md, storage contract): a local store hands every object to
    /// the drive as it is written and flushes the drive's cache here, once per commit, instead
    /// of once per object. Remote stores, which are durable on return, do nothing.
    fn barrier(&self) -> Result<()> {
        Ok(())
    }
    /// The whole metadata page at `path`, whose complete ciphertext has SHA-256 `digest`. A
    /// caching store answers from a local copy only when it matches (the page cache in
    /// docs/FORMAT.md);
    /// others read the page. The caller still authenticates what it gets.
    #[doc(hidden)]
    fn get_page(&self, path: &str, _digest: &[u8; 32]) -> Result<Vec<u8>> {
        crate::io::read_page(self, path)
    }
    /// [`ObjectStore::get_page`] for a read of every page of a view (maintenance): a caching
    /// store answers from a matching local copy but keeps no new one and evicts nothing, so a
    /// full walk does not push out the pages a session uses: a vault can hold far more pages
    /// than the cache, and an unfiltered walk would rewrite and evict the whole cache on every
    /// maintenance run.
    #[doc(hidden)]
    fn scan_page(&self, path: &str, digest: &[u8; 32]) -> Result<Vec<u8>> {
        self.get_page(path, digest)
    }
    /// Whether `path` exists, without reading its body. A sync placeholder that stands for the
    /// object counts ([`LocalStore`] removes `.<name>.icloud` on delete). Adapters that cannot
    /// answer without downloading the body fail closed.
    fn present(&self, _path: &str) -> Result<bool> {
        Err(Error::ReadOnly)
    }
    /// Whether a listing shows every object whose write had returned before it started, at
    /// once (a direct service, or a local folder no sync client fills). Maintenance
    /// reclaims objects only on such storage: its handshake with writers relies on it. A
    /// sync folder, where other devices' objects arrive later, must say no.
    fn consistent_listing(&self) -> bool {
        false
    }
}

/// Object bytes and modification time (ms).
type MemObject = (Arc<Vec<u8>>, u64);

/// In-memory store for tests and benchmarks.
pub struct MemStore {
    objects: Mutex<BTreeMap<String, MemObject>>,
    clock: Arc<dyn Clock>,
}

impl MemStore {
    /// An empty store; `clock` stamps each object's [`ObjectInfo::modified_ms`] as it is written.
    pub fn new(clock: Arc<dyn Clock>) -> MemStore {
        MemStore { objects: Mutex::new(BTreeMap::new()), clock }
    }

    /// Replaces an object's bytes without touching its timestamp (tamper tests).
    pub fn tamper(&self, path: &str, edit: impl FnOnce(&mut Vec<u8>)) {
        let mut objects = self.objects.lock().expect("store lock");
        let entry = objects.get_mut(path).expect("object exists");
        let mut data = entry.0.as_ref().clone();
        edit(&mut data);
        entry.0 = Arc::new(data);
    }

    /// A full copy of the store (rollback and old-header tests).
    pub fn snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        self.objects.lock().expect("store lock").iter().map(|(k, v)| (k.clone(), v.0.as_ref().clone())).collect()
    }

    /// Replaces every object with `objects` (a [`MemStore::snapshot`]), all stamped with the
    /// clock's current time.
    pub fn restore(&self, objects: BTreeMap<String, Vec<u8>>) {
        let now = self.clock.now_ms();
        *self.objects.lock().expect("store lock") = objects.into_iter().map(|(k, v)| (k, (Arc::new(v), now))).collect();
    }
}

impl ObjectStore for MemStore {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        let objects = self.objects.lock().expect("store lock");
        objects.get(path).map(|o| o.0.as_ref().clone()).ok_or_else(|| Error::NotFound(path.into()))
    }

    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        let objects = self.objects.lock().expect("store lock");
        let data = &objects.get(path).ok_or_else(|| Error::NotFound(path.into()))?.0;
        let start = (start as usize).min(data.len());
        let end = start.saturating_add(len as usize).min(data.len());
        Ok(data[start..end].to_vec())
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        let now = self.clock.now_ms();
        self.objects.lock().expect("store lock").insert(path.into(), (Arc::new(data.to_vec()), now));
        Ok(())
    }

    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        use std::collections::btree_map::Entry;
        match self.objects.lock().expect("store lock").entry(path.to_owned()) {
            Entry::Occupied(_) => Err(Error::AlreadyExists(path.into())),
            Entry::Vacant(vacant) => {
                vacant.insert((Arc::new(data.to_vec()), self.clock.now_ms()));
                Ok(())
            }
        }
    }

    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        let mut objects = self.objects.lock().expect("store lock");
        if let Some((bytes, _)) = objects.get(path) {
            if bytes.as_slice() == data {
                return Ok(());
            }
            if !data.starts_with(bytes) {
                return Err(Error::Unauthentic);
            }
        }
        objects.insert(path.into(), (Arc::new(data.to_vec()), self.clock.now_ms()));
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        let objects = self.objects.lock().expect("store lock");
        Ok(objects
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| ObjectInfo { path: k.clone(), size: v.0.len() as u64, modified_ms: v.1 })
            .collect())
    }

    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        let objects = self.objects.lock().expect("store lock");
        let mut out = Vec::new();
        for (path, (bytes, modified_ms)) in
            objects.range(prefix.to_string()..).take_while(|(path, _)| path.starts_with(prefix))
        {
            if out.len() == limit {
                return Err(Error::RequestTooLarge);
            }
            out.push(ObjectInfo { path: path.clone(), size: bytes.len() as u64, modified_ms: *modified_ms });
        }
        Ok(out)
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.objects.lock().expect("store lock").remove(path);
        Ok(())
    }
    fn present(&self, path: &str) -> Result<bool> {
        Ok(self.objects.lock().expect("store lock").contains_key(path))
    }
    fn consistent_listing(&self) -> bool {
        true
    }
}

/// Persist each newly created directory entry before publishing objects below it. A
/// directory this process has confirmed once stays confirmed: the state file next to a
/// vault is saved several times per commit, and flushing its parent's parent on every save
/// would multiply the cost of a commit.
pub(crate) fn durable_dirs(path: &std::path::Path) -> Result<()> {
    ensure_dirs(path).map(|_| ())
}

fn ensure_dirs(path: &std::path::Path) -> Result<bool> {
    static KNOWN: std::sync::OnceLock<Mutex<HashSet<PathBuf>>> = std::sync::OnceLock::new();
    durable_dirs_with(path, &sync_parent, KNOWN.get_or_init(Default::default))
}

fn durable_dirs_with(
    path: &std::path::Path,
    barrier: &impl Fn(&std::path::Path) -> Result<()>,
    known: &Mutex<HashSet<PathBuf>>,
) -> Result<bool> {
    if path.as_os_str().is_empty() {
        return Ok(false);
    }
    if path.is_dir() {
        // The mkdir may have landed before an earlier failed barrier, or be visible to
        // a concurrent creator. Confirm its directory entry before publishing below it,
        // once per process.
        if path.parent().is_none() || known.lock().expect("store lock").contains(path) {
            return Ok(false);
        }
        barrier(path)?;
        known.lock().expect("store lock").insert(path.to_path_buf());
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        durable_dirs_with(parent, barrier, known)?;
    }
    let created = match std::fs::create_dir(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => false,
        Err(e) => return Err(e.into()),
    };
    barrier(path)?;
    known.lock().expect("store lock").insert(path.to_path_buf());
    Ok(created)
}

/// Hands a file's or directory's writes to the drive (`fsync`), without flushing the drive's
/// cache: the barrier does that once for everything ([`ObjectStore::barrier`]).
fn sync_quick(file: &std::fs::File) -> std::io::Result<()> {
    rustix::fs::fsync(file).map_err(std::io::Error::from)
}

/// Flush a file or directory. Apple full-sync may be unavailable on mounted stores.
/// Only an unsupported full-sync command falls back to fsync; IO failures propagate.
pub fn sync_file(file: &std::fs::File) -> std::io::Result<()> {
    let result = file.sync_all();
    #[cfg(target_vendor = "apple")]
    {
        sync_with_fallback(result, || rustix::fs::fsync(file).map_err(std::io::Error::from))
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        result
    }
}

#[cfg(test)]
mod barrier_tests {
    use super::*;

    #[test]
    fn a_local_store_barrier_works_before_and_after_the_root_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.barrier().unwrap();
        store.create_immutable("o/ab/x", b"page").unwrap();
        store.put("c/slot", b"slot").unwrap();
        store.barrier().unwrap();
        assert_eq!(store.get("o/ab/x").unwrap(), b"page");
    }
}

#[cfg(any(target_vendor = "apple", test))]
fn sync_with_fallback(
    result: std::io::Result<()>,
    fallback: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    match result {
        Err(error) if matches!(error.raw_os_error(), Some(code) if code == rustix::io::Errno::NOTSUP.raw_os_error() || code == rustix::io::Errno::OPNOTSUPP.raw_os_error() || code == rustix::io::Errno::INVAL.raw_os_error()) => {
            fallback()
        }
        other => other,
    }
}

fn sync_parent(path: &std::path::Path) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    sync_file(&std::fs::File::open(parent)?)?;
    Ok(())
}

fn atomic_file(path: &std::path::Path, write: impl FnOnce(&mut std::fs::File) -> Result<u64>) -> Result<u64> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    durable_dirs(parent)?;
    let mut temp = tempfile::Builder::new().prefix(".tmp-").tempfile_in(parent)?;
    let n = write(temp.as_file_mut())?;
    // The data goes to the drive; the parent's full sync below flushes it with the rename.
    sync_quick(temp.as_file())?;
    temp.persist(path).map_err(|e| Error::from(e.error))?;
    sync_parent(path)?;
    Ok(n)
}

/// An exclusive OS lock for a device state path. Hold it from before loading the state until
/// after the last save. The persistent sidecar is deliberately never removed: unlinking it
/// could split the lock.
pub struct StateLock {
    _file: std::fs::File,
}

/// How long [`lock_state`] waits for a lock held by someone else before giving up: long enough
/// for a [`state_in_use`] probe, which holds the lock for an instant, to let go.
const STATE_LOCK_WAIT: Duration = Duration::from_millis(200);

/// The lock file beside the state file `path`.
fn state_lock_path(path: &std::path::Path) -> std::io::Result<PathBuf> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    let path = if path.exists() {
        path.canonicalize()?
    } else {
        let name = path.file_name().ok_or_else(|| std::io::Error::other("state file name"))?;
        parent.canonicalize()?.join(name)
    };
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    Ok(PathBuf::from(name))
}

/// Locks `path` (through `<path>.lock`) for this process, or fails with `StateInUse` if
/// another holder still has it after `STATE_LOCK_WAIT`. Different state paths are not
/// interchangeable locks for the same device.
pub fn lock_state(path: &std::path::Path) -> Result<StateLock> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    durable_dirs(parent)?;
    let name = state_lock_path(path)?;
    let file = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(name)?;
    let deadline = std::time::Instant::now() + STATE_LOCK_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(StateLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Err(Error::StateInUse),
        }
    }
}

/// Whether some process holds the lock of the state file `path` ([`lock_state`]). Asks with a
/// shared lock held for an instant, so two probes running together do not see each other as
/// holders, and an opener waits that instant out. Creates nothing: no lock file means nobody
/// holds it.
pub fn state_in_use(path: &std::path::Path) -> Result<bool> {
    let file = match state_lock_path(path).and_then(|name| std::fs::OpenOptions::new().read(true).open(name)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

pub(crate) fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    atomic_file(path, |file| {
        file.write_all(data)?;
        Ok(data.len() as u64)
    })
    .map(|_| ())
}

/// A user-selected root, pinned on first use. Object paths are resolved through directory
/// handles; untrusted entries cannot redirect an operation through a symbolic link.
pub struct LocalStore {
    #[cfg(target_os = "macos")]
    sidecars: crate::appledouble::VolumeCache,
    root: PathBuf,
    directory: Mutex<Option<RootDirectory>>,
    exclusive: bool,
    /// Directories below the root (`o`, `o/ab`, `c`, …) whose entry this process has made
    /// durable: synced when created, or the first time an object is written below them.
    durable: Mutex<HashSet<String>>,
    consistent_listing: bool,
}

struct RootDirectory {
    directory: std::fs::File,
    parent: Result<std::fs::File>,
    durable: bool,
}
impl RootDirectory {
    fn access(
        &mut self,
        create: bool,
        barrier: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<std::fs::File> {
        if create && !self.durable {
            barrier(self.parent.as_ref().map_err(Clone::clone)?)?;
            self.durable = true;
        }
        Ok(self.directory.try_clone()?)
    }
}

struct LocalTemp {
    directory: std::fs::File,
    name: Option<String>,
    file: std::fs::File,
}
impl LocalStore {
    fn temporary(&self, directory: std::fs::File) -> Result<LocalTemp> {
        use rustix::fs::{Mode, OFlags, openat};
        for _ in 0..16 {
            let name = format!(".tmp-{}", crate::Id::random().encode());
            match openat(
                &directory,
                &name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    #[cfg(target_os = "macos")]
                    self.sidecars.created_at(&directory, &name);
                    return Ok(LocalTemp { directory, name: Some(name), file: fd.into() });
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(error) => return Err(std::io::Error::from(error).into()),
            }
        }
        Err(Error::Store("temporary name budget".into()))
    }
}
impl Drop for LocalTemp {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            let _ = rustix::fs::unlinkat(&self.directory, name, rustix::fs::AtFlags::empty());
        }
    }
}

impl LocalStore {
    /// A store over the directory `root`. Nothing is opened until the first operation, which
    /// pins the directory handle and takes a shared lock on it (`Error::StateInUse` if an
    /// exclusive holder has it); a write creates the directory if it is missing, a read
    /// does not. Listings are not declared consistent until
    /// [`LocalStore::with_consistent_listing`].
    pub fn new(root: impl Into<PathBuf>) -> LocalStore {
        LocalStore {
            #[cfg(target_os = "macos")]
            sidecars: Default::default(),
            root: root.into(),
            directory: Mutex::new(None),
            exclusive: false,
            durable: Mutex::new(HashSet::new()),
            consistent_listing: false,
        }
    }

    /// Declares that no sync client fills this folder from other devices, so a listing is
    /// complete at once (see [`ObjectStore::consistent_listing`]). Only the caller can know;
    /// without it, maintenance does not reclaim here.
    pub fn with_consistent_listing(mut self) -> LocalStore {
        self.consistent_listing = true;
        self
    }

    /// Open an existing vault for exclusive local retirement. Readers and writers using
    /// any state file hold a shared lock on this same directory for their store's lifetime.
    pub fn for_retirement(mut self) -> Result<(Self, (u64, u64))> {
        self.exclusive = true;
        use std::os::unix::fs::MetadataExt;
        let dir = self.root_directory(false)?.metadata()?;
        Ok((self, (dir.dev(), dir.ino())))
    }

    fn parts(path: &str, allow_empty: bool) -> Result<Vec<&str>> {
        if path.is_empty() && allow_empty {
            return Ok(Vec::new());
        }
        let parts: Vec<_> = path.split('/').collect();
        if parts.iter().any(|part| part.is_empty() || matches!(*part, "." | "..") || part.contains('\0')) {
            return Err(Error::InvalidName("object path".into()));
        }
        Ok(parts)
    }

    fn io_error(path: &str, error: rustix::io::Errno) -> Error {
        if error == rustix::io::Errno::NOENT {
            Error::NotFound(path.into())
        } else {
            std::io::Error::from(error).into()
        }
    }

    /// A missing component anywhere below the root is the object `path` missing.
    fn located(path: &str, error: Error) -> Error {
        match error {
            Error::NotFound(_) => Error::NotFound(path.into()),
            error => error,
        }
    }

    fn root_directory(&self, create: bool) -> Result<std::fs::File> {
        self.root_directory_with(create, &sync_file)
    }

    fn root_directory_with(
        &self,
        create: bool,
        barrier: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<std::fs::File> {
        use rustix::fs::{Mode, OFlags, open, openat};
        let mut cached = self.directory.lock().expect("store lock");
        if let Some(root) = &mut *cached {
            return root.access(create, barrier);
        }
        // The caller-selected root is trusted, like the recovery destination. Every
        // storage-controlled component below this point is opened with NOFOLLOW.
        if create {
            let _created = ensure_dirs(&self.root)?;
            #[cfg(target_os = "macos")]
            if _created {
                self.sidecars.created(&self.root);
            }
        }
        let directory: std::fs::File =
            open(&self.root, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
                .map_err(|error| Self::io_error("", error))?
                .into();
        let lock = if self.exclusive { directory.try_lock() } else { directory.try_lock_shared() };
        match lock {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::StateInUse),
            Err(std::fs::TryLockError::Error(err))
                if !self.exclusive && err.kind() == std::io::ErrorKind::Unsupported => {}
            Err(std::fs::TryLockError::Error(err)) => return Err(err.into()),
        }
        // A read may pin a visible root after an earlier creation barrier failed.
        // Pin its parent too; a later write must complete that barrier without
        // resolving the possibly replaced root pathname. Parent permission errors
        // do not prevent reads, but prohibit that instance from becoming writable.
        // Get the actual parent through the pinned directory, including when the
        // caller's trusted root pathname is an alias. Never pair it with a separately
        // resolved pathname parent, which may describe an unrelated directory.
        let parent = openat(
            &directory,
            "..",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(|error| Self::io_error("root parent", error));
        *cached = Some(RootDirectory { directory, parent, durable: false });
        cached.as_mut().expect("root pinned").access(create, barrier)
    }

    fn child_directory(&self, parent: &std::fs::File, name: &str, create: bool) -> Result<std::fs::File> {
        self.child_directory_with(parent, name, create, create, &sync_file)
    }

    /// Opens (with `create`, makes) the directory `name` under `parent`. With `persist`, its
    /// entry in `parent` is flushed to the drive afterwards, even for an existing directory
    /// (an earlier creator's barrier may have failed); the caller remembers which
    /// directories it has persisted so that each is flushed once per process, not on every
    /// object written below it: a full sync per page or block object would dominate the cost
    /// of a commit.
    fn child_directory_with(
        &self,
        parent: &std::fs::File,
        name: &str,
        create: bool,
        persist: bool,
        barrier: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<std::fs::File> {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match openat(parent, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) if create => {
                match mkdirat(parent, name, Mode::RWXU) {
                    Ok(()) => {
                        #[cfg(target_os = "macos")]
                        self.sidecars.created_at(parent, name);
                    }
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(error) => return Err(Self::io_error(name, error)),
                }
                openat(parent, name, flags, Mode::empty()).map_err(|error| Self::io_error(name, error))?
            }
            Err(error) => return Err(Self::io_error(name, error)),
        };
        if persist {
            barrier(parent)?;
        }
        Ok(fd.into())
    }

    fn parent<'a>(&self, path: &'a str, create: bool) -> Result<(std::fs::File, &'a str)> {
        self.parent_with(path, create, &sync_file)
    }

    /// The directory holding `path` and the object's name in it. With `create`, missing
    /// directories are made, and every directory on the way is persisted the first time
    /// this process writes below it.
    fn parent_with<'a>(
        &self,
        path: &'a str,
        create: bool,
        barrier: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<(std::fs::File, &'a str)> {
        let parts = Self::parts(path, false)?;
        let mut directory = self.root_directory_with(create, barrier).map_err(|error| Self::located(path, error))?;
        let mut relative = String::new();
        for name in &parts[..parts.len() - 1] {
            if !relative.is_empty() {
                relative.push('/');
            }
            relative.push_str(name);
            let persist = create && !self.durable.lock().expect("store lock").contains(&relative);
            directory = self
                .child_directory_with(&directory, name, create, persist, barrier)
                .map_err(|error| Self::located(path, error))?;
            if persist {
                self.durable.lock().expect("store lock").insert(relative.clone());
            }
        }
        Ok((directory, parts[parts.len() - 1]))
    }

    /// A regular file at `name`, by its directory entry only: never opened, so a sync client's
    /// dataless file is not downloaded to answer.
    fn name_exists(directory: &std::fs::File, name: &str) -> Result<bool> {
        use rustix::fs::{AtFlags, FileType, statat};
        match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode as _) == FileType::RegularFile),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(Self::io_error(name, error)),
        }
    }

    fn unlink(directory: &std::fs::File, name: &str) -> Result<()> {
        match rustix::fs::unlinkat(directory, name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }

    fn regular_file(directory: &std::fs::File, name: &str) -> Result<std::fs::File> {
        use rustix::fs::{Mode, OFlags, openat};
        let file: std::fs::File = openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| Self::io_error(name, error))?
        .into();
        if !file.metadata()?.is_file() {
            return Err(Error::Store("object is not a regular file".into()));
        }
        Ok(file)
    }

    fn walk_with_budget(
        &self,
        directory: &std::fs::File,
        relative: &str,
        out: &mut Vec<ObjectInfo>,
        budget: &mut Option<usize>,
        depth: usize,
    ) -> Result<()> {
        use rustix::fs::{AtFlags, Dir, FileType, statat};
        if budget.is_some() && depth > 32 {
            return Err(Error::RequestTooLarge);
        }
        let entries = Dir::read_from(directory).map_err(std::io::Error::from)?;
        for entry in entries {
            let entry = entry.map_err(std::io::Error::from)?;
            // A name that is not UTF-8 has no object path: nothing this format wrote, and
            // nothing a caller could name. It is skipped, never opened: a stray file must not
            // stop discovery.
            let Ok(name) = entry.file_name().to_str() else { continue };
            if matches!(name, "." | "..") {
                continue;
            }
            if let Some(remaining) = budget {
                *remaining = remaining.checked_sub(1).ok_or(Error::RequestTooLarge)?;
            }
            let stat = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(std::io::Error::from)?;
            let path = if relative.is_empty() { name.to_owned() } else { format!("{relative}/{name}") };
            if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                let child = self.child_directory(directory, name, false)?;
                self.walk_with_budget(&child, &path, out, budget, depth + 1)?;
            } else if !name.starts_with(".tmp-") {
                // Preserve Unix basenames verbatim, including literal backslashes. A
                // symlink/special entry is reported but never followed or read here.
                let modified = i128::from(stat.st_mtime) * 1000 + i128::from(stat.st_mtime_nsec) / 1_000_000;
                out.push(ObjectInfo {
                    path,
                    size: u64::try_from(stat.st_size).unwrap_or(0),
                    modified_ms: modified.clamp(0, u64::MAX as i128) as u64,
                });
            }
        }
        Ok(())
    }

    fn listing(&self, prefix: &str, mut budget: Option<usize>) -> Result<Vec<ObjectInfo>> {
        if prefix.starts_with('/') {
            return Err(Error::InvalidName("object prefix".into()));
        }
        let trimmed = prefix.strip_suffix('/').unwrap_or(prefix);
        let parts = Self::parts(trimmed, true)?;
        let mut directory = match self.root_directory(false) {
            Ok(directory) => directory,
            Err(Error::NotFound(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut relative = String::new();
        for (index, name) in parts.iter().enumerate() {
            match self.child_directory(&directory, name, false) {
                Ok(child) => {
                    directory = child;
                    if !relative.is_empty() {
                        relative.push('/');
                    }
                    relative.push_str(name);
                }
                Err(Error::NotFound(_)) => return Ok(Vec::new()),
                Err(error) if index + 1 == parts.len() && !prefix.ends_with('/') => {
                    // Exact file prefixes are enumerated in the safe parent handle.
                    let stat = rustix::fs::statat(&directory, *name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(std::io::Error::from)?;
                    if rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        let mut out = Vec::new();
        self.walk_with_budget(&directory, &relative, &mut out, &mut budget, 0)?;
        out.retain(|info| info.path.starts_with(prefix));
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn write_with(&self, path: &str, write: impl FnOnce(&mut std::fs::File) -> Result<u64>) -> Result<u64> {
        let (directory, name) = self.parent(path, true)?;
        let mut temp = self.temporary(directory)?;
        let count = write(&mut temp.file)?;
        sync_quick(&temp.file)?;
        rustix::fs::renameat(&temp.directory, temp.name.as_ref().expect("unpublished temp"), &temp.directory, name)
            .map_err(std::io::Error::from)?;
        temp.name = None;
        sync_quick(&temp.directory)?;
        Ok(count)
    }
}

impl ObjectStore for LocalStore {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        use std::io::Read;
        let (directory, name) = self.parent(path, false)?;
        let mut file = Self::regular_file(&directory, name).map_err(|error| Self::located(path, error))?;
        let mut out = Vec::new();
        file.read_to_end(&mut out)?;
        Ok(out)
    }

    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let (directory, name) = self.parent(path, false)?;
        let mut file = Self::regular_file(&directory, name).map_err(|error| Self::located(path, error))?;
        file.seek(SeekFrom::Start(start))?;
        let mut out = Vec::with_capacity(len.min(64 << 20) as usize);
        file.take(len).read_to_end(&mut out)?;
        Ok(out)
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        use std::io::Write;
        self.write_with(path, |file| {
            file.write_all(data)?;
            Ok(data.len() as u64)
        })
        .map(|_| ())
    }

    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        use rustix::fs::{RenameFlags, renameat_with};
        use std::io::Write;
        let (directory, name) = self.parent(path, true)?;
        let mut temp = self.temporary(directory)?;
        temp.file.write_all(data)?;
        sync_quick(&temp.file)?;
        let staged = temp.name.as_ref().expect("unpublished temp");
        match renameat_with(&temp.directory, staged, &temp.directory, name, RenameFlags::NOREPLACE) {
            Ok(()) => temp.name = None,
            Err(rustix::io::Errno::EXIST) => return Err(Error::AlreadyExists(path.into())),
            Err(error) => return Err(std::io::Error::from(error).into()),
        }
        sync_quick(&temp.directory)?;
        Ok(())
    }

    /// Creates or opens the final name, takes an exclusive lock on it, and decides under the
    /// lock: no bytes or a strict prefix of `data` are completed by appending, equal bytes are
    /// made durable, anything else is refused and left untouched. Needs nothing beyond POSIX
    /// open and `flock`, so it holds on exFAT, FAT and network mounts, where no-replace renames
    /// and hard links are unavailable. The lock serializes racing creators on this host (one
    /// wins, the others see its bytes and are refused); where a file system has no locks,
    /// correctness rests on the contract that one serialized writer allocates each path.
    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        use rustix::fs::{Mode, OFlags, openat};
        use std::io::{Read, Seek, SeekFrom, Write};
        let (directory, name) = self.parent(path, true)?;
        let mut file: std::fs::File = openat(
            &directory,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| Self::io_error(path, error))?
        .into();
        if !file.metadata()?.is_file() {
            return Err(Error::Store("object is not a regular file".into()));
        }
        match file.lock() {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {}
            Err(error) => return Err(error.into()),
        }
        let mut existing = Vec::new();
        (&file).take(data.len() as u64 + 1).read_to_end(&mut existing)?;
        if existing.len() > data.len() || !data.starts_with(&existing) {
            return Err(Error::Unauthentic);
        }
        if existing.len() < data.len() {
            file.seek(SeekFrom::Start(existing.len() as u64))?;
            file.write_all(&data[existing.len()..])?;
            #[cfg(target_os = "macos")]
            if existing.is_empty() {
                self.sidecars.created_at(&directory, name);
            }
        }
        sync_quick(&file)?;
        sync_quick(&directory).map_err(Error::from)
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        self.listing(prefix, None)
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        self.listing(prefix, Some(limit))
    }

    fn delete(&self, path: &str) -> Result<()> {
        let (directory, name) = match self.parent(path, false) {
            Ok(value) => value,
            Err(Error::NotFound(_)) => return Ok(()),
            Err(error) => return Err(error),
        };
        Self::unlink(&directory, name)?;
        // Legacy iCloud Drive leaves the cloud object behind a hidden placeholder once it has
        // evicted the local bytes. Removing the placeholder is the delete the client propagates.
        let placeholder = format!(".{name}.icloud");
        Self::unlink(&directory, &placeholder)?;
        sync_quick(&directory).map_err(Error::from)
    }
    /// One full sync (`F_FULLFSYNC` on macOS, see [`sync_file`]) of the root directory: the
    /// drive flushes its cache, so every object and directory entry handed to it before is
    /// durable. Nothing to do before the root was ever opened.
    fn barrier(&self) -> Result<()> {
        let root =
            self.directory.lock().expect("store lock").as_ref().map(|root| root.directory.try_clone()).transpose()?;
        match root {
            Some(directory) => sync_file(&directory).map_err(Error::from),
            None => Ok(()),
        }
    }
    fn present(&self, path: &str) -> Result<bool> {
        let (directory, name) = match self.parent(path, false) {
            Ok(value) => value,
            Err(Error::NotFound(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        if Self::name_exists(&directory, name)? {
            return Ok(true);
        }
        let placeholder = format!(".{name}.icloud");
        Self::name_exists(&directory, &placeholder)
    }
    fn consistent_listing(&self) -> bool {
        self.consistent_listing
    }
}

/// Request counts seen by a [`CountingStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestCounts {
    /// Whole-object reads ([`ObjectStore::get`]).
    pub gets: u64,
    /// Range reads ([`ObjectStore::get_range`]).
    pub ranges: u64,
    /// Writes: [`ObjectStore::put`], [`ObjectStore::create_exclusive`] and
    /// [`ObjectStore::create_immutable`] together.
    pub puts: u64,
    /// Listings, bounded or not.
    pub lists: u64,
    /// Deletes ([`ObjectStore::delete`]).
    pub deletes: u64,
    /// Durability barriers ([`ObjectStore::barrier`]).
    pub barriers: u64,
    /// Bytes returned by whole-object and range reads.
    pub bytes_read: u64,
}

impl RequestCounts {
    /// Requests sent to the storage: every count but `barriers` and `bytes_read`.
    pub fn total(&self) -> u64 {
        self.gets + self.ranges + self.puts + self.lists + self.deletes
    }
}

/// Wraps a store, counts requests and optionally sleeps per request to simulate a remote round trip.
pub struct CountingStore<S> {
    inner: S,
    latency: Duration,
    gets: AtomicU64,
    ranges: AtomicU64,
    puts: AtomicU64,
    lists: AtomicU64,
    deletes: AtomicU64,
    barriers: AtomicU64,
    bytes_read: AtomicU64,
}

impl<S: ObjectStore> CountingStore<S> {
    /// Wraps `inner`, counting from zero. Every counted request except `barrier` first sleeps
    /// `latency`; zero sleeps not at all.
    pub fn new(inner: S, latency: Duration) -> CountingStore<S> {
        CountingStore {
            inner,
            latency,
            gets: AtomicU64::new(0),
            ranges: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            lists: AtomicU64::new(0),
            deletes: AtomicU64::new(0),
            barriers: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        }
    }

    /// The wrapped store.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// The counts since creation or the last [`CountingStore::reset`].
    pub fn counts(&self) -> RequestCounts {
        RequestCounts {
            gets: self.gets.load(Ordering::SeqCst),
            ranges: self.ranges.load(Ordering::SeqCst),
            puts: self.puts.load(Ordering::SeqCst),
            lists: self.lists.load(Ordering::SeqCst),
            deletes: self.deletes.load(Ordering::SeqCst),
            barriers: self.barriers.load(Ordering::SeqCst),
            bytes_read: self.bytes_read.load(Ordering::SeqCst),
        }
    }

    /// Sets every count back to zero.
    pub fn reset(&self) {
        for counter in
            [&self.gets, &self.ranges, &self.puts, &self.lists, &self.deletes, &self.barriers, &self.bytes_read]
        {
            counter.store(0, Ordering::SeqCst);
        }
    }

    fn wait(&self) {
        if !self.latency.is_zero() {
            std::thread::sleep(self.latency);
        }
    }
}

impl<S: ObjectStore> ObjectStore for CountingStore<S> {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.wait();
        self.gets.fetch_add(1, Ordering::SeqCst);
        let data = self.inner.get(path)?;
        self.bytes_read.fetch_add(data.len() as u64, Ordering::SeqCst);
        Ok(data)
    }

    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        self.wait();
        self.ranges.fetch_add(1, Ordering::SeqCst);
        let data = self.inner.get_range(path, start, len)?;
        self.bytes_read.fetch_add(data.len() as u64, Ordering::SeqCst);
        Ok(data)
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        self.wait();
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.put(path, data)
    }

    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        self.wait();
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.create_exclusive(path, data)
    }

    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        self.wait();
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.create_immutable(path, data)
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        self.wait();
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.inner.list(prefix)
    }

    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        self.wait();
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.inner.list_bounded(prefix, limit)
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.wait();
        self.deletes.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(path)
    }
    fn barrier(&self) -> Result<()> {
        self.barriers.fetch_add(1, Ordering::SeqCst);
        self.inner.barrier()
    }
    fn present(&self, path: &str) -> Result<bool> {
        self.inner.present(path)
    }
    fn consistent_listing(&self) -> bool {
        self.inner.consistent_listing()
    }
}

/// What a [`FaultStore`] does once its write budget is spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Every later write fails without happening: the client crashed before sending it.
    Lost,
    /// Every later write happens but reports failure: the connection dropped after the
    /// server stored it, so the client cannot tell.
    Landed,
    /// That write and every later request, reads included, fail without happening until
    /// [`FaultStore::heal`]: a network outage.
    Outage,
}

/// Lets the first `allowed` writes (put / delete) through, then fails as its [`Fault`] says.
pub struct FaultStore<S> {
    inner: S,
    remaining: AtomicU64,
    fault: Fault,
    down: AtomicBool,
}

impl<S: ObjectStore> FaultStore<S> {
    /// Fails every write after the first `allowed` ([`Fault::Lost`]), like a client that
    /// crashes at that point.
    pub fn new(inner: S, allowed: u64) -> FaultStore<S> {
        FaultStore::with_fault(inner, allowed, Fault::Lost)
    }

    /// Lets the first `allowed` writes (`put`, `create_exclusive`, `create_immutable`,
    /// `delete` and `barrier`) through, then fails as `fault` says; reads go through until a
    /// [`Fault::Outage`] begins. Injected failures are `Error::Store`.
    pub fn with_fault(inner: S, allowed: u64, fault: Fault) -> FaultStore<S> {
        FaultStore { inner, remaining: AtomicU64::new(allowed), fault, down: AtomicBool::new(false) }
    }

    /// Ends the fault: every later request goes through.
    pub fn heal(&self) {
        self.remaining.store(u64::MAX, Ordering::SeqCst);
        self.down.store(false, Ordering::SeqCst);
    }

    fn injected() -> Error {
        Error::Store("injected fault".into())
    }

    fn read<T>(&self, read: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.down.load(Ordering::SeqCst) { Err(Self::injected()) } else { read() }
    }

    fn write(&self, write: impl FnOnce() -> Result<()>) -> Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Self::injected());
        }
        if self.remaining.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() {
            return write();
        }
        match self.fault {
            Fault::Lost => {}
            Fault::Landed => write()?,
            Fault::Outage => self.down.store(true, Ordering::SeqCst),
        }
        Err(Self::injected())
    }
}

impl<S: ObjectStore> ObjectStore for FaultStore<S> {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.read(|| self.inner.get(path))
    }

    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        self.read(|| self.inner.get_range(path, start, len))
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        self.write(|| self.inner.put(path, data))
    }

    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        self.write(|| self.inner.create_exclusive(path, data))
    }

    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        self.write(|| self.inner.create_immutable(path, data))
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        self.read(|| self.inner.list(prefix))
    }

    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        self.read(|| self.inner.list_bounded(prefix, limit))
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.write(|| self.inner.delete(path))
    }
    fn barrier(&self) -> Result<()> {
        self.write(|| self.inner.barrier())
    }
    fn present(&self, path: &str) -> Result<bool> {
        self.read(|| self.inner.present(path))
    }
    fn consistent_listing(&self) -> bool {
        self.inner.consistent_listing()
    }
}

/// Hides chosen objects from reads and listings, like a sync client that has not delivered
/// them yet. Writes go through.
pub struct LaggingStore<S> {
    inner: S,
    hidden: Mutex<std::collections::HashSet<String>>,
}

impl<S: ObjectStore> LaggingStore<S> {
    /// Wraps `inner` with nothing hidden.
    pub fn new(inner: S) -> LaggingStore<S> {
        LaggingStore { inner, hidden: Mutex::new(Default::default()) }
    }

    /// Hides the object at `path` until [`LaggingStore::reveal_all`]: reads of it fail with
    /// `Error::NotFound(path)`, `present` answers false and listings leave it out. The object
    /// itself is untouched, and need not exist yet.
    pub fn hide(&self, path: &str) {
        self.hidden.lock().expect("hidden set").insert(path.to_string());
    }

    /// Shows every hidden object again.
    pub fn reveal_all(&self) {
        self.hidden.lock().expect("hidden set").clear();
    }

    fn check(&self, path: &str) -> Result<()> {
        if self.hidden.lock().expect("hidden set").contains(path) {
            return Err(Error::NotFound(path.into()));
        }
        Ok(())
    }
}

impl<S: ObjectStore> ObjectStore for LaggingStore<S> {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.check(path)?;
        self.inner.get(path)
    }

    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        self.check(path)?;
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
        let hidden = self.hidden.lock().expect("hidden set").clone();
        Ok(self.inner.list(prefix)?.into_iter().filter(|o| !hidden.contains(&o.path)).collect())
    }

    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        let hidden = self.hidden.lock().expect("hidden set").clone();
        Ok(self.inner.list_bounded(prefix, limit)?.into_iter().filter(|info| !hidden.contains(&info.path)).collect())
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.inner.delete(path)
    }
    fn barrier(&self) -> Result<()> {
        self.inner.barrier()
    }
    fn present(&self, path: &str) -> Result<bool> {
        if self.hidden.lock().expect("hidden set").contains(path) {
            return Ok(false);
        }
        self.inner.present(path)
    }
    /// Simulates storage whose listing lags behind writes.
    fn consistent_listing(&self) -> bool {
        false
    }
}

impl<T: ObjectStore + ?Sized> ObjectStore for Arc<T> {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        (**self).get(path)
    }
    fn get_page(&self, path: &str, digest: &[u8; 32]) -> Result<Vec<u8>> {
        (**self).get_page(path, digest)
    }
    fn scan_page(&self, path: &str, digest: &[u8; 32]) -> Result<Vec<u8>> {
        (**self).scan_page(path, digest)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        (**self).get_range(path, start, len)
    }
    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        (**self).put(path, data)
    }
    fn create_exclusive(&self, path: &str, data: &[u8]) -> Result<()> {
        (**self).create_exclusive(path, data)
    }

    fn create_immutable(&self, path: &str, data: &[u8]) -> Result<()> {
        (**self).create_immutable(path, data)
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        (**self).list(prefix)
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        (**self).list_bounded(prefix, limit)
    }

    fn delete(&self, path: &str) -> Result<()> {
        (**self).delete(path)
    }
    fn barrier(&self) -> Result<()> {
        (**self).barrier()
    }
    fn present(&self, path: &str) -> Result<bool> {
        (**self).present(path)
    }
    fn consistent_listing(&self) -> bool {
        (**self).consistent_listing()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn probing_the_state_lock_creates_nothing_and_sees_only_a_holder() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.cbor");
        assert!(!state_in_use(&dir.path().join("missing/state.cbor")).unwrap());
        assert!(!state_in_use(&state).unwrap());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "a probe created a file");
        let lock = lock_state(&state).unwrap();
        assert!(state_in_use(&state).unwrap());
        drop(lock);
        assert!(!state_in_use(&state).unwrap());
    }

    #[test]
    fn a_probe_neither_looks_like_a_holder_nor_keeps_an_opener_out() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.cbor");
        drop(lock_state(&state).unwrap());
        // Another probe, caught holding its shared lock: probes ignore it, and an opener waits
        // until it lets go instead of failing at once.
        let probe = std::fs::File::open(dir.path().join("state.cbor.lock")).unwrap();
        probe.try_lock_shared().unwrap();
        assert!(!state_in_use(&state).unwrap());
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(probe);
        });
        let lock = lock_state(&state).unwrap();
        release.join().unwrap();
        drop(lock);
    }

    #[test]
    fn a_held_state_lock_is_refused_after_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.cbor");
        let _held = lock_state(&state).unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(lock_state(&state), Err(Error::StateInUse)));
        assert!(started.elapsed() >= STATE_LOCK_WAIT);
    }

    #[test]
    fn local_paths_preserve_unix_names_and_reject_escape_links_and_special_files() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vault");
        let id = crate::Id([12; 16]).encode();
        std::fs::create_dir_all(root.join("c").join(&id)).unwrap();
        let literal = format!("{id}\\..\\..\\..\\canary");
        std::fs::write(root.join("c").join(&literal), b"inside").unwrap();
        let outside = temp.path().join("canary");
        std::fs::write(&outside, b"outside").unwrap();
        let store = LocalStore::new(&root);
        let path = format!("c/{literal}");
        assert_eq!(store.list_bounded("c/", 10).unwrap()[0].path, path);
        assert_eq!(store.get_range(&path, 0, 8).unwrap(), b"inside");
        for invalid in ["../canary", "c/../../canary", "/canary", "c/./canary"] {
            assert!(store.get(invalid).is_err());
            assert!(store.get_range(invalid, 0, 8).is_err());
            assert!(store.put(invalid, b"wrong").is_err());
            assert!(store.create_immutable(invalid, b"wrong").is_err());
            assert!(store.delete(invalid).is_err());
            assert!(store.list(invalid).is_err());
            assert!(store.list_bounded(invalid, 10).is_err());
        }
        symlink(&outside, root.join("c/link")).unwrap();
        assert!(store.get("c/link").is_err());
        assert!(store.get_range("c/link", 0, 8).is_err());
        assert!(store.create_immutable("c/link", b"wrong").is_err());
        store.put("c/link", b"replacement").unwrap(); // Replaces the link itself.
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
        assert_eq!(store.get("c/link").unwrap(), b"replacement");
        let _socket = std::os::unix::net::UnixListener::bind(root.join("c/socket")).unwrap();
        assert!(store.get_range("c/socket", 0, 8).is_err());
    }

    #[test]
    fn local_not_found_names_the_requested_path_and_non_utf8_names_are_skipped() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let temp = tempfile::tempdir().unwrap();
        let store = LocalStore::new(temp.path().join("vault"));
        // Before the root exists, below a missing directory, and beside existing objects: the
        // error names the object asked for, never a component of it.
        let missing = |result: Result<Vec<u8>>, path: &str| match result {
            Err(Error::NotFound(named)) => assert_eq!(named, path),
            other => panic!("{path}: {other:?}"),
        };
        missing(store.get("o/ab/missing"), "o/ab/missing");
        store.put("o/ab/one", b"1").unwrap();
        missing(store.get("o/cd/missing"), "o/cd/missing");
        missing(store.get("o/ab/missing"), "o/ab/missing");
        missing(store.get_range("b/ab/missing", 0, 1), "b/ab/missing");
        // Some file systems (APFS) refuse such names; where one can exist, it is skipped.
        let stray = temp.path().join("vault/o/ab").join(OsStr::from_bytes(b"not-utf8-\xff"));
        let written = std::fs::write(&stray, b"x").is_ok();
        let listed: Vec<String> = store.list("o/").unwrap().into_iter().map(|info| info.path).collect();
        assert_eq!(listed, ["o/ab/one"]);
        assert_eq!(store.list_bounded("o/", 10).unwrap().len(), 1);
        if written {
            assert_eq!(std::fs::read(&stray).unwrap(), b"x", "never touched");
        }
    }

    #[test]
    fn readonly_root_pin_does_not_skip_a_failed_creation_barrier() {
        use std::os::unix::fs::{MetadataExt, symlink};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let temp = tempfile::tempdir().unwrap();
        let actual_parent = temp.path().join("actual");
        std::fs::create_dir(&actual_parent).unwrap();
        let root = actual_parent.join("vault");
        std::fs::create_dir(&root).unwrap(); // Visible root, durability not yet trusted.
        let alias = temp.path().join("alias");
        symlink(&root, &alias).unwrap(); // User-selected root aliases remain supported.
        let expected = actual_parent.metadata().unwrap();
        let store = LocalStore::new(&alias);
        let calls = AtomicUsize::new(0);
        let barrier = |parent: &std::fs::File| {
            let metadata = parent.metadata().unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), (expected.dev(), expected.ino()));
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(std::io::Error::other("injected parent barrier failure"))
            } else {
                Ok(())
            }
        };
        store.root_directory_with(false, &barrier).unwrap();
        assert!(store.root_directory_with(true, &barrier).is_err());
        store.root_directory_with(false, &barrier).unwrap();
        store.root_directory_with(true, &barrier).unwrap();
        store.root_directory_with(true, &barrier).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let direct = LocalStore::new(&alias);
        let direct_calls = AtomicUsize::new(0);
        direct
            .root_directory_with(true, &|parent| {
                let metadata = parent.metadata().unwrap();
                assert_eq!((metadata.dev(), metadata.ino()), (expected.dev(), expected.ino()));
                direct_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .unwrap();
        assert_eq!(direct_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn local_directory_handles_reject_parent_links_and_remain_pinned_after_root_replacement() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vault");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("canary"), b"outside").unwrap();
        let store = LocalStore::new(&root);
        store.put("c/own", b"inside").unwrap();
        symlink(&outside, root.join("escape")).unwrap();
        assert!(store.get("escape/canary").is_err());
        assert!(store.get_range("escape/canary", 0, 8).is_err());
        assert!(store.put("escape/canary", b"wrong").is_err());
        assert!(store.create_immutable("escape/new", b"wrong").is_err());
        assert!(store.delete("escape/canary").is_err());
        assert!(store.list("escape/").is_err());
        assert!(store.list_bounded("escape/", 10).is_err());
        assert!(!store.list("").unwrap().iter().any(|item| item.path == "escape/canary"));
        let moved = temp.path().join("moved");
        std::fs::rename(&root, &moved).unwrap();
        symlink(&outside, &root).unwrap();
        assert_eq!(store.get("c/own").unwrap(), b"inside");
        store.put("c/new", b"pinned").unwrap();
        assert_eq!(std::fs::read(moved.join("c/new")).unwrap(), b"pinned");
        assert!(!outside.join("c").exists());
        assert_eq!(std::fs::read(outside.join("canary")).unwrap(), b"outside");
    }

    fn exercise(store: &dyn ObjectStore) {
        store.put("m/ab/one", b"hello").unwrap();
        store.put("b/cd/two", b"world!").unwrap();
        assert_eq!(store.get("m/ab/one").unwrap(), b"hello");
        assert_eq!(store.get_range("b/cd/two", 2, 3).unwrap(), b"rld");
        assert_eq!(store.get_range("b/cd/two", 4, 100).unwrap(), b"d!");
        let listed: Vec<_> = store.list("m/").unwrap().into_iter().map(|o| o.path).collect();
        assert_eq!(listed, vec!["m/ab/one"]);
        store.delete("m/ab/one").unwrap();
        assert!(matches!(store.get("m/ab/one"), Err(Error::NotFound(_))));
        store.delete("m/ab/one").unwrap();
    }

    #[test]
    fn bounded_listing_never_returns_a_truncated_success() {
        fn check(store: &dyn ObjectStore) {
            for name in ["a", "b", "c"] {
                store.put(&format!("c/{name}"), &[0]).unwrap();
            }
            assert!(matches!(store.list_bounded("c/", 2), Err(Error::RequestTooLarge)));
            assert_eq!(store.list_bounded("c/", 3).unwrap().len(), 3);
            assert!(store.list_bounded("absent/", 0).unwrap().is_empty());
        }
        check(&MemStore::new(Arc::new(ManualClock::new(0))));
        let temp = tempfile::tempdir().unwrap();
        check(&LocalStore::new(temp.path()));
        // Directory entries and depth also consume work, not just returned files.
        let nested = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(nested.path().join("c/a/b/c/d")).unwrap();
        assert!(matches!(LocalStore::new(nested.path()).list_bounded("c/", 2), Err(Error::RequestTooLarge)));
    }

    #[test]
    fn bounded_walk_counts_temporary_files_but_never_exposes_them_and_caps_depth() {
        let temp = tempfile::tempdir().unwrap();
        let store = LocalStore::new(temp.path());
        store.put("c/regular", &[0]).unwrap();
        store.put("c/.tmp-in-flight", &[0]).unwrap();
        assert_eq!(store.list("c/").unwrap().len(), 1);
        assert_eq!(store.list_bounded("c/", 2).unwrap().len(), 1);
        assert!(matches!(store.list_bounded("c/", 1), Err(Error::RequestTooLarge)));
        let deep = tempfile::tempdir().unwrap();
        let mut path = deep.path().join("c");
        for _ in 0..33 {
            path = path.join("d");
        }
        std::fs::create_dir_all(path).unwrap();
        assert!(matches!(LocalStore::new(deep.path()).list_bounded("c/", 100), Err(Error::RequestTooLarge)));
    }

    #[test]
    fn immutable_create_is_idempotent_and_racing_different_bytes_never_overwrite() {
        fn check(store: &dyn ObjectStore) {
            let barrier = std::sync::Barrier::new(8);
            let results = std::thread::scope(|scope| {
                let tasks: Vec<_> = (0..8u8)
                    .map(|value| {
                        let barrier = &barrier;
                        scope.spawn(move || {
                            barrier.wait();
                            (value, store.create_immutable("o/immutable", &[value; 4096]))
                        })
                    })
                    .collect();
                tasks.into_iter().map(|task| task.join().unwrap()).collect::<Vec<_>>()
            });
            let successes: Vec<_> = results.iter().filter(|(_, result)| result.is_ok()).collect();
            assert_eq!(successes.len(), 1);
            let value = successes[0].0;
            assert_eq!(store.get("o/immutable").unwrap(), vec![value; 4096]);
            store.create_immutable("o/immutable", &[value; 4096]).unwrap();
            assert!(matches!(
                store.create_immutable("o/immutable", &[value.wrapping_add(1); 4096]),
                Err(Error::Unauthentic)
            ));
            assert_eq!(store.get("o/immutable").unwrap(), vec![value; 4096]);
        }
        check(&MemStore::new(Arc::new(ManualClock::new(0))));
        let temp = tempfile::tempdir().unwrap();
        check(&LocalStore::new(temp.path()));
    }

    #[test]
    fn an_interrupted_immutable_create_is_completed_and_never_rewritten() {
        fn check(store: &dyn ObjectStore, leave_prefix: &dyn Fn(&[u8])) {
            let data: Vec<u8> = (0..4096u32).map(|n| n as u8).collect();
            leave_prefix(&data[..1000]);
            store.create_immutable("o/ab/partial", &data).unwrap();
            assert_eq!(store.get("o/ab/partial").unwrap(), data);
            leave_prefix(&[]);
            store.create_immutable("o/ab/partial", &data).unwrap();
            assert_eq!(store.get("o/ab/partial").unwrap(), data);
            // Not a prefix of the bytes being created: never touched.
            let mut other = data[..1000].to_vec();
            other[999] ^= 1;
            leave_prefix(&other);
            assert!(matches!(store.create_immutable("o/ab/partial", &data), Err(Error::Unauthentic)));
            assert_eq!(store.get("o/ab/partial").unwrap(), other);
            leave_prefix(&[data.as_slice(), &[0]].concat());
            assert!(matches!(store.create_immutable("o/ab/partial", &data), Err(Error::Unauthentic)));
        }
        let memory = MemStore::new(Arc::new(ManualClock::new(0)));
        check(&memory, &|bytes| memory.put("o/ab/partial", bytes).unwrap());
        let temp = tempfile::tempdir().unwrap();
        let local = LocalStore::new(temp.path());
        let path = temp.path().join("o/ab/partial");
        check(&local, &|bytes| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
        });
    }

    #[test]
    fn failed_directory_barrier_is_retried_before_child_creation() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("one");
        let second = first.join("two");
        let failed = AtomicBool::new(false);
        let seen = Mutex::new(Vec::new());
        let barrier = |path: &std::path::Path| {
            seen.lock().expect("store lock").push(path.to_path_buf());
            if path == first && !failed.swap(true, Ordering::SeqCst) {
                Err(Error::Store("injected directory barrier".into()))
            } else {
                Ok(())
            }
        };
        let known = Mutex::new(HashSet::new());
        assert!(durable_dirs_with(&second, &barrier, &known).is_err());
        assert!(first.is_dir());
        assert!(!second.exists());
        durable_dirs_with(&second, &barrier, &known).unwrap();
        let paths = seen.lock().expect("store lock");
        assert_eq!(paths.iter().filter(|path| *path == &first).count(), 2);
        assert_eq!(paths.last(), Some(&second));
        // Confirmed once, a directory is not flushed again by a later save beside it.
        drop(paths);
        durable_dirs_with(&second, &barrier, &known).unwrap();
        durable_dirs_with(&first, &barrier, &known).unwrap();
        assert_eq!(seen.lock().expect("store lock").len(), 4);
    }

    #[test]
    fn a_parent_directory_is_persisted_once_per_process() {
        let temp = tempfile::tempdir().unwrap();
        let store = LocalStore::new(temp.path());
        let flushed = Mutex::new(Vec::new());
        let barrier = |file: &std::fs::File| {
            flushed.lock().expect("store lock").push(file.metadata().map(|m| m.len()).unwrap_or(0));
            Ok(())
        };
        store.parent_with("o/ab/x", true, &barrier).unwrap();
        // The root's parent (the root entry), the root (for `o`) and `o` (for `ab`).
        assert_eq!(flushed.lock().expect("store lock").len(), 3);
        store.parent_with("o/ab/y", true, &barrier).unwrap();
        assert_eq!(flushed.lock().expect("store lock").len(), 3, "a second object below the same directories");
        store.parent_with("o/cd/z", true, &barrier).unwrap();
        assert_eq!(flushed.lock().expect("store lock").len(), 4, "only the new `o/cd` is flushed");
        store.parent_with("o/ab/w", false, &barrier).unwrap();
        assert_eq!(flushed.lock().expect("store lock").len(), 4, "reads flush nothing");
    }

    #[test]
    fn a_failed_parent_directory_barrier_is_retried_on_the_next_write() {
        let temp = tempfile::tempdir().unwrap();
        let store = LocalStore::new(temp.path());
        let failed = AtomicBool::new(false);
        let calls = AtomicU64::new(0);
        let barrier = |_: &std::fs::File| {
            // The third flush is `o` for `ab`; fail it once.
            if calls.fetch_add(1, Ordering::SeqCst) == 2 && !failed.swap(true, Ordering::SeqCst) {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        };
        assert!(store.parent_with("o/ab/x", true, &barrier).is_err());
        assert!(temp.path().join("o/ab").is_dir());
        store.parent_with("o/ab/x", true, &barrier).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4, "`o` is flushed again for `ab`, the rest were remembered");
        store.parent_with("o/ab/y", true, &barrier).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn mem_store_contract() {
        exercise(&MemStore::new(Arc::new(ManualClock::new(0))));
    }

    #[test]
    fn local_store_contract() {
        let dir = tempfile::tempdir().unwrap();
        exercise(&LocalStore::new(dir.path()));
    }

    #[test]
    fn fault_store_fails_after_budget() {
        let store = FaultStore::new(MemStore::new(Arc::new(ManualClock::new(0))), 1);
        store.put("a", b"1").unwrap();
        assert!(store.put("b", b"2").is_err());
        assert_eq!(store.get("a").unwrap(), b"1");
        assert!(matches!(store.get("b"), Err(Error::NotFound(_))), "a lost write does not happen");
    }

    #[test]
    fn landed_fault_stores_the_write_but_reports_failure() {
        let store = FaultStore::with_fault(MemStore::new(Arc::new(ManualClock::new(0))), 0, Fault::Landed);
        assert!(store.put("a", b"1").is_err());
        assert_eq!(store.get("a").unwrap(), b"1");
        assert!(store.delete("a").is_err());
        assert!(matches!(store.get("a"), Err(Error::NotFound(_))));
    }

    #[test]
    fn outage_fails_everything_until_healed() {
        let store = FaultStore::with_fault(MemStore::new(Arc::new(ManualClock::new(0))), 1, Fault::Outage);
        store.put("a", b"1").unwrap();
        assert!(store.put("b", b"2").is_err());
        assert!(store.get("a").is_err() && store.list("").is_err());
        store.heal();
        assert_eq!(store.get("a").unwrap(), b"1");
        assert!(matches!(store.get("b"), Err(Error::NotFound(_))));
        store.put("b", b"2").unwrap();
    }
    #[test]
    fn failed_local_write_keeps_the_old_object_and_removes_the_temp() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.put("object", b"old").unwrap();
        let result = store.write_with("object", |file| {
            file.write_all(b"partial")?;
            Err(Error::Store("injected write failure".into()))
        });
        assert!(result.is_err());
        assert_eq!(store.get("object").unwrap(), b"old");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_icloud_placeholder_is_present_and_delete_removes_it_without_downloading() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        let path = "b/ab/abcdef";
        std::fs::create_dir_all(dir.path().join("b/ab")).unwrap();
        let placeholder = dir.path().join("b/ab/.abcdef.icloud");
        std::fs::write(&placeholder, b"placeholder").unwrap();
        assert!(store.present(path).unwrap());
        assert!(store.get(path).is_err(), "presence does not require the file body");
        store.delete(path).unwrap();
        assert!(!placeholder.exists());
        assert!(!store.present(path).unwrap());
        store.delete(path).unwrap();
    }
}

#[cfg(test)]
mod sync_tests {
    use super::*;
    #[test]
    fn unsupported_full_sync_falls_back_but_io_and_access_errors_do_not() {
        for errno in [rustix::io::Errno::NOTSUP, rustix::io::Errno::OPNOTSUPP, rustix::io::Errno::INVAL] {
            let mut called = false;
            sync_with_fallback(Err(errno.into()), || {
                called = true;
                Ok(())
            })
            .unwrap();
            assert!(called);
        }
        for errno in [rustix::io::Errno::IO, rustix::io::Errno::ACCESS] {
            let error = sync_with_fallback(Err(errno.into()), || panic!("must not retry real failures")).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(errno.raw_os_error()));
        }
        assert!(
            sync_with_fallback(Err(rustix::io::Errno::OPNOTSUPP.into()), || Err(rustix::io::Errno::IO.into())).is_err()
        );
        sync_with_fallback(Ok(()), || panic!("must not repeat a successful flush")).unwrap();
    }
}
