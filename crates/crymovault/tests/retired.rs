//! Blocks of content versions this device removed, registered for manual reclaiming in a sync
//! folder (docs/FORMAT.md).

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crymovault::store::ObjectInfo;
use crymovault::{
    Access, DeviceState, Error, Fault, FaultStore, Id, KdfParams, LaggingStore, MaintenanceStatus, ManualClock,
    MemStore, MemoryState, ObjectStore, Result, RetiredReclaim, Secret, Splice, StateFile, Upload, Vault, VaultConfig,
};

const AUDIT: RetiredReclaim = RetiredReclaim::Audit;
const DELETE: RetiredReclaim = RetiredReclaim::DeleteAsOnlyWriter;

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, register_retired: true, ..VaultConfig::default() }
}
fn unregistered() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, Access::Write).unwrap()
}
/// Storage that cannot list completely (a sync folder): the only kind this path registers on.
fn synced() -> Arc<dyn ObjectStore> {
    Arc::new(LaggingStore::new(MemStore::new(clock())))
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
fn blocks(store: &dyn ObjectStore) -> Vec<String> {
    let mut paths: Vec<String> = store.list("b/").unwrap().into_iter().map(|info| info.path).collect();
    paths.sort();
    paths
}
fn read_at(vault: &Vault, name: &str) -> Vec<u8> {
    let id = vault.resolve(name).unwrap();
    let mut reader = vault.open_file(id).unwrap();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn deleting_a_file_reclaims_its_blocks_and_leaves_another_file() {
    let store = synced();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("keep", b"keep-me")]).unwrap();
    vault.put_files(Id::ROOT, vec![file("drop", b"drop-me!!")]).unwrap();
    let id = vault.resolve("/drop").unwrap();
    vault.remove(id).unwrap();
    assert_eq!(vault.retired_report().unwrap().registered, 1);
    let before = blocks(store.as_ref());
    let audit = vault.reclaim_retired(AUDIT).unwrap();
    assert_eq!(audit.status, MaintenanceStatus::Audited);
    assert!(audit.reclaimable_blocks >= 1);
    assert_eq!(audit.deleted_blocks, 0);
    assert_eq!(blocks(store.as_ref()), before);
    let done = vault.reclaim_retired(DELETE).unwrap();
    assert_eq!(done.status, MaintenanceStatus::Reclaimed);
    assert!(done.deleted_blocks >= 1);
    assert_eq!(done.deleted_bytes, done.reclaimable_bytes);
    assert_eq!(read_at(&vault, "/keep"), b"keep-me");
    assert!(vault.resolve("/drop").is_err());
}

#[test]
fn a_shared_block_stays_until_its_last_file_is_deleted() {
    let store = synced();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("a", b"aaaa"), file("b", b"bbbb")]).unwrap();
    let before = blocks(store.as_ref());
    assert_eq!(before.len(), 1, "two small files share a block");
    vault.remove(vault.resolve("/a").unwrap()).unwrap();
    let first = vault.reclaim_retired(DELETE).unwrap();
    assert_eq!(first.deleted_blocks, 0);
    assert_eq!(first.protected_blocks, 1);
    assert_eq!(blocks(store.as_ref()), before);
    assert_eq!(read_at(&vault, "/b"), b"bbbb");
    vault.remove(vault.resolve("/b").unwrap()).unwrap();
    let second = vault.reclaim_retired(DELETE).unwrap();
    assert_eq!(second.deleted_blocks, 1);
    assert!(blocks(store.as_ref()).is_empty());
}

#[test]
fn replacing_and_editing_reclaim_only_blocks_the_new_version_does_not_use() {
    let store = synced();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("notes", b"hello world")]).unwrap();
    let before = blocks(store.as_ref());
    vault.put_files(Id::ROOT, vec![file("notes", b"replaced-content")]).unwrap();
    assert!(blocks(store.as_ref()).len() > before.len());
    let replaced = vault.reclaim_retired(DELETE).unwrap();
    assert!(replaced.deleted_blocks >= 1);
    assert_eq!(read_at(&vault, "/notes"), b"replaced-content");
    let id = vault.resolve("/notes").unwrap();
    let base = vault.content_version(id).unwrap();
    let size = vault.stat(id).unwrap().size;
    vault.edit(id, &base, vec![Splice { start: 0, end: size, len: 0, data: Box::new(std::io::empty()) }]).unwrap();
    assert_eq!(vault.stat(id).unwrap().size, 0);
    vault.reclaim_retired(DELETE).unwrap();
    assert_eq!(vault.stat(id).unwrap().size, 0);
    assert!(vault.open_file(id).is_ok());
}

#[test]
fn an_empty_file_and_a_directory_delete_only_record_real_blocks() {
    let store = synced();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("empty", b"")]).unwrap();
    let registered = vault.retired_report().unwrap().registered;
    vault.remove(vault.resolve("/empty").unwrap()).unwrap();
    assert_eq!(vault.retired_report().unwrap().registered, registered);
    let dir = vault.mkdir(Id::ROOT, "dir").unwrap();
    vault.put_files(dir, vec![file("inside", b"inside")]).unwrap();
    vault.put_files(Id::ROOT, vec![file("keep", b"keep")]).unwrap();
    vault.remove(dir).unwrap();
    vault.reclaim_retired(DELETE).unwrap();
    assert_eq!(read_at(&vault, "/keep"), b"keep");
    assert!(vault.resolve("/dir/inside").is_err());
}

#[test]
fn a_failed_commit_after_registration_deletes_nothing() {
    let inner = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(inner.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&(inner.clone() as Arc<dyn ObjectStore>), &state);
    vault.put_files(Id::ROOT, vec![file("doc", b"document")]).unwrap();
    let id = vault.resolve("/doc").unwrap();
    let before = blocks(inner.as_ref());
    drop(vault);
    let synced = Arc::new(LaggingStore::new(inner.clone()));
    let fault: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(synced, 0, Fault::Lost));
    let mut vault = open(&fault, &state);
    assert!(vault.remove(id).is_err());
    // The delete has not landed. Reclaim may fail while it tries to publish, and must not delete blocks.
    let _ = vault.reclaim_retired(DELETE);
    assert_eq!(blocks(inner.as_ref()), before);
}

#[test]
fn a_delete_whose_success_was_lost_is_not_counted_twice() {
    let inner = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(inner.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let wrapped = Arc::new(LoseDelete { inner: inner.clone(), lost: AtomicBool::new(false) });
    let store: Arc<dyn ObjectStore> = wrapped.clone();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("doc", b"document-x")]).unwrap();
    vault.put_files(Id::ROOT, vec![file("keep", b"yyyy")]).unwrap();
    vault.remove(vault.resolve("/doc").unwrap()).unwrap();
    let before = blocks(inner.as_ref());
    assert!(vault.reclaim_retired(DELETE).is_err());
    assert!(blocks(inner.as_ref()).len() < before.len());
    let again = vault.reclaim_retired(DELETE).unwrap();
    assert_eq!(again.deleted_blocks, 0);
    assert_eq!(again.deleted_bytes, 0);
    assert_eq!(read_at(&vault, "/keep"), b"yyyy");
}

/// Performs the delete, then reports failure once: the client cannot tell that it landed.
struct LoseDelete {
    inner: Arc<MemStore>,
    lost: AtomicBool,
}
impl ObjectStore for LoseDelete {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.inner.get(path)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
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
        self.inner.delete(path)?;
        if path.starts_with("b/") && !self.lost.swap(true, Ordering::SeqCst) {
            return Err(Error::Store("response lost".into()));
        }
        Ok(())
    }
    fn present(&self, path: &str) -> Result<bool> {
        self.inner.present(path)
    }
    fn consistent_listing(&self) -> bool {
        false
    }
}

#[test]
fn an_absent_block_is_kept_pending_and_a_read_only_open_does_not_delete() {
    let inner = Arc::new(MemStore::new(clock()));
    let lagging = Arc::new(LaggingStore::new(inner.clone()));
    let store: Arc<dyn ObjectStore> = lagging.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("doc", b"document")]).unwrap();
    vault.remove(vault.resolve("/doc").unwrap()).unwrap();
    for path in blocks(inner.as_ref()) {
        lagging.hide(&path);
    }
    let hidden = vault.reclaim_retired(DELETE).unwrap();
    assert!(hidden.absent_blocks >= 1);
    assert_eq!(hidden.deleted_blocks, 0);
    assert!(!blocks(inner.as_ref()).is_empty());
    assert!(matches!(vault.maintain(true).unwrap().status, MaintenanceStatus::Unsupported));
    lagging.reveal_all();
    let done = vault.reclaim_retired(DELETE).unwrap();
    assert!(done.deleted_blocks >= 1);
    assert!(blocks(inner.as_ref()).is_empty());

    let inner = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(inner.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut writer = open(&(inner.clone() as Arc<dyn ObjectStore>), &state);
    writer.put_files(Id::ROOT, vec![file("doc", b"document")]).unwrap();
    writer.remove(writer.resolve("/doc").unwrap()).unwrap();
    drop(writer);
    let saved = state.saved().unwrap();
    let mut reader =
        Vault::unlock(inner.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, Access::Read)
            .unwrap();
    assert!(matches!(reader.reclaim_retired(DELETE), Err(Error::ReadOnly)));
    let before = blocks(inner.as_ref());
    assert_eq!(reader.reclaim_retired(AUDIT).unwrap().deleted_blocks, 0);
    assert_eq!(blocks(inner.as_ref()), before);
}

#[test]
fn maintenance_after_moving_to_complete_listings_takes_over_the_registered_versions() {
    let inner = Arc::new(MemStore::new(clock()));
    let synced: Arc<dyn ObjectStore> = Arc::new(LaggingStore::new(inner.clone()));
    let state = MemoryState::new();
    Vault::prepare_create(synced.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&synced, &state);
    vault.put_files(Id::ROOT, vec![file("doc", b"document")]).unwrap();
    vault.put_files(Id::ROOT, vec![file("keep", b"keep")]).unwrap();
    vault.remove(vault.resolve("/doc").unwrap()).unwrap();
    assert_eq!(vault.retired_report().unwrap().registered, 1);
    drop(vault);
    // The same vault later opened where listings are complete: maintenance reclaims the blocks
    // and the registration goes with it.
    let direct: Arc<dyn ObjectStore> = inner.clone();
    let mut vault = open(&direct, &state);
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Reclaimed);
    assert_eq!(vault.retired_report().unwrap().registered, 0);
    let retired = vault.reclaim_retired(DELETE).unwrap();
    assert_eq!((retired.deleted_blocks, retired.deleted_bytes), (0, 0));
    assert_eq!(read_at(&vault, "/keep"), b"keep");
}

#[test]
fn nothing_is_registered_unless_the_configuration_asks() {
    let store = synced();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, unregistered())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let saved = state.saved().unwrap();
    let mut vault = Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password(PW),
        unregistered(),
        state.clone(),
        saved,
        Access::Write,
    )
    .unwrap();
    vault.put_files(Id::ROOT, vec![file("doc", b"document")]).unwrap();
    vault.put_files(Id::ROOT, vec![file("doc", b"replaced")]).unwrap();
    vault.remove(vault.resolve("/doc").unwrap()).unwrap();
    assert_eq!(vault.retired_report().unwrap().registered, 0);
}

#[test]
fn storage_with_complete_listings_registers_nothing() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    vault.put_files(Id::ROOT, vec![file("doc", b"document")]).unwrap();
    vault.put_files(Id::ROOT, vec![file("doc", b"replaced")]).unwrap();
    vault.remove(vault.resolve("/doc").unwrap()).unwrap();
    assert_eq!(vault.retired_report().unwrap().registered, 0);
}

/// Counts the device state saves.
struct CountingState {
    inner: Arc<MemoryState>,
    saves: std::sync::atomic::AtomicUsize,
}
impl StateFile for CountingState {
    fn save(&self, state: &DeviceState) -> Result<()> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        self.inner.save(state)
    }
}

/// Saves of the device state while removing a directory of `files` files.
fn saves_removing(files: usize) -> (usize, u64) {
    let store = synced();
    let memory = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), memory.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &memory);
    let dir = vault.mkdir(Id::ROOT, "dir").unwrap();
    let uploads = (0..files).map(|i| file(&format!("f{i}"), b"some bytes")).collect();
    vault.put_files(dir, uploads).unwrap();
    drop(vault);
    let counting = Arc::new(CountingState { inner: memory.clone(), saves: Default::default() });
    let saved = memory.saved().unwrap();
    let mut vault =
        Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), counting.clone(), saved, Access::Write)
            .unwrap();
    let before = counting.saves.load(Ordering::SeqCst);
    vault.remove(dir).unwrap();
    let saves = counting.saves.load(Ordering::SeqCst) - before;
    (saves, vault.retired_report().unwrap().registered)
}

#[test]
fn registering_a_whole_directory_takes_no_extra_state_saves() {
    let (few, few_registered) = saves_removing(3);
    let (many, many_registered) = saves_removing(60);
    assert_eq!((few_registered, many_registered), (3, 60));
    assert_eq!(few, many, "the registrations ride on the commit's own state save");
}

#[test]
fn an_upload_that_never_finished_is_not_registered() {
    let store = synced();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    let short = Upload {
        thumbnail: None,
        attrs: crymovault::UploadAttrs::default(),
        name: "partial".into(),
        size: 1000,
        reader: Box::new(&b"short"[..]),
    };
    assert!(vault.put_files(Id::ROOT, vec![short]).is_err());
    assert_eq!(vault.retired_report().unwrap().registered, 0);
    assert_eq!(vault.reclaim_retired(DELETE).unwrap().deleted_blocks, 0);
}

#[test]
fn deleting_a_conflict_copy_reclaims_only_that_version() {
    let store = synced();
    let mac = MemoryState::new();
    let phone = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), mac.clone(), DeviceState::new())
        .unwrap();
    open(&store, &mac).put_files(Id::ROOT, vec![file("f", b"seed")]).unwrap();
    let mut mac_vault = open(&store, &mac);
    let mut phone_vault = open(&store, &phone);
    mac_vault.put_files(Id::ROOT, vec![file("f", b"from-mac")]).unwrap();
    phone_vault.put_files(Id::ROOT, vec![file("f", b"from-phone")]).unwrap();
    let mut phone_vault = open(&store, &phone);
    let current = read_at(&phone_vault, "/f");
    let listed = phone_vault.list(Id::ROOT).unwrap();
    assert_eq!(listed.len(), 2);
    let copy = listed.into_iter().find(|item| item.name != "f").unwrap();
    phone_vault.remove(copy.id).unwrap();
    assert!(phone_vault.retired_report().unwrap().registered >= 1);
    phone_vault.reclaim_retired(DELETE).unwrap();
    // The other writer's commit still names the surviving version, so its block stays.
    assert_eq!(read_at(&phone_vault, "/f"), current);
    assert_eq!(phone_vault.list(Id::ROOT).unwrap().len(), 1);
    assert!(!blocks(store.as_ref()).is_empty());
}
