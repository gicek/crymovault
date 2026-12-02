//! What an application relies on when it only reads (docs/FORMAT.md, reading files): a
//! backend that implements reads alone, random access within a pinned version, request limits,
//! tamper and truncation detection, fixed error texts, and file information and download plans
//! that need no content I/O.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crymovault::store::ObjectInfo;
use crymovault::{
    Access, DeviceState, Error, ErrorCode, Id, KdfParams, MAX_READ_SIZE, ManualClock, MemStore, MemoryState,
    ObjectStore, RecoveryKey, Secret, Splice, Upload, Vault, VaultConfig,
};

const PW: &str = "reader test password";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}

/// Implements reads only; every write is refused, as by an application's read-only backend.
struct Remote {
    store: Arc<MemStore>,
    requests: AtomicUsize,
}
impl Remote {
    fn new(store: Arc<MemStore>) -> Arc<Remote> {
        Arc::new(Remote { store, requests: AtomicUsize::new(0) })
    }
    fn count(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }
}
impl ObjectStore for Remote {
    fn get(&self, path: &str) -> crymovault::Result<Vec<u8>> {
        self.count();
        self.store.get(path)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> crymovault::Result<Vec<u8>> {
        self.count();
        self.store.get_range(path, start, len)
    }
    fn put(&self, _path: &str, _data: &[u8]) -> crymovault::Result<()> {
        Err(Error::ReadOnly)
    }
    fn list(&self, prefix: &str) -> crymovault::Result<Vec<ObjectInfo>> {
        self.count();
        self.store.list(prefix)
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> crymovault::Result<Vec<ObjectInfo>> {
        self.count();
        self.store.list_bounded(prefix, limit)
    }
    fn delete(&self, _path: &str) -> crymovault::Result<()> {
        Err(Error::ReadOnly)
    }
}

fn fixture() -> (Arc<MemStore>, Vault, RecoveryKey) {
    let store = Arc::new(MemStore::new(clock()));
    let (writer, recovery) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), MemoryState::new(), DeviceState::new())
        .unwrap();
    (store, writer, recovery)
}
fn reader(store: Arc<dyn ObjectStore>, secret: &Secret) -> Result<Vault, Error> {
    Vault::unlock(store, clock(), secret, config(), MemoryState::new(), DeviceState::new(), Access::Read)
}

#[test]
fn a_read_only_backend_browses_and_reads_without_mutating_objects() {
    let (store, mut writer, recovery) = fixture();
    let dir = writer.mkdir(Id::ROOT, "文档").unwrap();
    let node = writer.put_file(dir, "内容.txt", 7, &b"payload"[..]).unwrap();
    let empty = writer.put_file(Id::ROOT, "empty", 0, &[][..]).unwrap();
    let before = store.snapshot();
    let remote = Remote::new(store.clone());
    let mut vault = reader(remote.clone(), &Secret::Password(PW)).unwrap();
    assert!(!vault.can_write());
    assert_eq!(vault.vault_id(), writer.vault_id());
    assert_eq!(vault.resolve("/文档/内容.txt").unwrap(), node);
    assert_eq!(vault.resolve("/").unwrap(), Id::ROOT);
    assert_eq!(vault.list(dir).unwrap()[0], vault.stat(node).unwrap());
    assert_eq!(vault.stat(node).unwrap().name, "内容.txt");
    assert_eq!(vault.open_read_only_file(node).unwrap().read_at(0, 20).unwrap(), b"payload");
    let mut file = vault.open_read_only_file(empty).unwrap();
    assert_eq!(file.size(), 0);
    assert!(file.read_at(0, 1).unwrap().is_empty());
    file.verify().unwrap();
    assert!(vault.open_file(dir).is_err());
    assert_eq!(vault.mkdir(Id::ROOT, "no"), Err(Error::ReadOnly));
    vault.refresh().unwrap();
    let by_recovery = reader(remote.clone(), &Secret::Recovery(&recovery)).unwrap();
    assert_eq!(by_recovery.open_read_only_file(node).unwrap().read_at(0, 7).unwrap(), b"payload");
    assert!(matches!(reader(remote, &Secret::Password("wrong")), Err(Error::WrongPassword)));
    assert_eq!(store.snapshot(), before);
}

#[test]
fn random_reads_cross_chunks_and_blocks_and_enforce_the_request_limit() {
    let (store, mut writer, _) = fixture();
    let data: Vec<u8> = (0..crymovault::block::CAPACITY + 100_000).map(|i| (i % 251) as u8).collect();
    let node = writer.put_file(Id::ROOT, "large", data.len() as u64, data.as_slice()).unwrap();
    let vault = reader(store, &Secret::Password(PW)).unwrap();
    let mut file = vault.open_read_only_file(node).unwrap();
    for (start, len) in [(0, 64), (65_500, 100), (8_300_000, 120_000), (data.len() - 3, 20)] {
        let expected = &data[start..(start + len).min(data.len())];
        assert_eq!(file.read_at(start as u64, len as u64).unwrap(), expected);
    }
    assert_eq!(file.read_at(0, MAX_READ_SIZE).unwrap(), data[..MAX_READ_SIZE as usize]);
    assert!(file.read_at(data.len() as u64, 100).unwrap().is_empty());
    assert!(file.read_at(u64::MAX, 1).unwrap().is_empty());
    assert!(file.read_at(1, 0).unwrap().is_empty());
    for offset in [0, data.len() as u64, u64::MAX] {
        assert_eq!(file.read_at(offset, MAX_READ_SIZE + 1), Err(Error::RequestTooLarge));
        assert_eq!(file.read_at(offset, u64::MAX), Err(Error::RequestTooLarge));
    }
    file.verify().unwrap();
}

#[test]
fn an_oversized_read_fails_before_any_storage_access() {
    let (store, mut writer, _) = fixture();
    let node = writer.put_file(Id::ROOT, "file", 1, &b"x"[..]).unwrap();
    let remote = Remote::new(store);
    let vault = reader(remote.clone(), &Secret::Password(PW)).unwrap();
    let mut file = vault.open_read_only_file(node).unwrap();
    remote.requests.store(0, Ordering::Relaxed);
    assert_eq!(file.read_at(0, MAX_READ_SIZE + 1), Err(Error::RequestTooLarge));
    assert_eq!(remote.requests.load(Ordering::Relaxed), 0);
    assert_eq!(file.read_at(0, 1).unwrap(), b"x");
    assert!(remote.requests.load(Ordering::Relaxed) > 0);
}

#[test]
fn refresh_shows_the_new_view_but_an_open_file_keeps_its_version() {
    let (store, mut writer, _) = fixture();
    let node = writer.put_file(Id::ROOT, "file", 3, &b"old"[..]).unwrap();
    let mut vault = reader(store, &Secret::Password(PW)).unwrap();
    let mut old = vault.open_read_only_file(node).unwrap();
    writer.put_file(Id::ROOT, "file", 3, &b"new"[..]).unwrap();
    writer.mkdir(Id::ROOT, "fresh").unwrap();
    assert!(vault.resolve("fresh").is_err());
    vault.refresh().unwrap();
    assert!(vault.resolve("fresh").is_ok());
    assert_eq!(vault.open_read_only_file(node).unwrap().read_at(0, 3).unwrap(), b"new");
    drop(vault);
    assert_eq!(old.read_at(0, 3).unwrap(), b"old");
}

#[test]
fn reads_and_verification_detect_tampering_and_truncation() {
    let (store, mut writer, _) = fixture();
    let data = vec![7u8; 200_000];
    let node = writer.put_file(Id::ROOT, "file", data.len() as u64, data.as_slice()).unwrap();
    let vault = reader(store.clone(), &Secret::Password(PW)).unwrap();
    let original = store.snapshot();
    let block = &original.keys().find(|p| p.starts_with("b/")).unwrap().clone();
    // The first range stays valid while an unvisited later chunk is damaged.
    store.tamper(block, |bytes| bytes[crymovault::block::HEADER_LEN + 2 * crymovault::block::CHUNK_CT] ^= 1);
    let mut file = vault.open_read_only_file(node).unwrap();
    assert_eq!(file.read_at(0, 1).unwrap(), [7]);
    assert_eq!(file.verify(), Err(Error::Unauthentic));
    store.restore(original.clone());
    store.tamper(block, |bytes| bytes.truncate(crymovault::block::HEADER_LEN + crymovault::block::CHUNK_CT));
    let mut file = vault.open_read_only_file(node).unwrap();
    assert_eq!(file.read_at(0, 1).unwrap(), [7]);
    assert_eq!(file.read_at(150_000, 1), Err(Error::Truncated));
}

#[test]
fn a_changed_password_needs_a_new_unlock_and_the_backup_header_is_used_only_when_the_header_is_gone() {
    let (store, mut writer, _) = fixture();
    let node = writer.put_file(Id::ROOT, "file", 3, &b"old"[..]).unwrap();
    let original = store.get(crymovault::header::FILE_NAME).unwrap();
    writer.change_password("new password").unwrap();
    store.put(crymovault::header::BACKUP_NAME, &original).unwrap();
    // A readable header with another password never falls back to the stale backup.
    assert!(matches!(reader(store.clone(), &Secret::Password(PW)), Err(Error::WrongPassword)));
    // Without the header (a replacement interrupted), the backup opens.
    store.delete(crymovault::header::FILE_NAME).unwrap();
    let vault = reader(store, &Secret::Password(PW)).unwrap();
    assert_eq!(vault.open_read_only_file(node).unwrap().read_at(0, 3).unwrap(), b"old");
}

#[test]
fn every_error_has_a_code_and_fixed_english_display() {
    let input = "中文/secret-name password";
    let cases = [
        (Error::WrongPassword, ErrorCode::WrongPassword),
        (Error::HeaderChanged, ErrorCode::HeaderChanged),
        (Error::HeaderTampered, ErrorCode::HeaderTampered),
        (Error::Unauthentic, ErrorCode::Unauthentic),
        (Error::Truncated, ErrorCode::Truncated),
        (Error::ContentMismatch, ErrorCode::ContentMismatch),
        (Error::RollbackDetected, ErrorCode::RollbackDetected),
        (Error::StaleVersion, ErrorCode::StaleVersion),
        (Error::InvalidRange(input.into()), ErrorCode::InvalidRange),
        (Error::NotFound(input.into()), ErrorCode::NotFound),
        (Error::AlreadyExists(input.into()), ErrorCode::AlreadyExists),
        (Error::InvalidName(input.into()), ErrorCode::InvalidName),
        (Error::UploadIncomplete, ErrorCode::UploadIncomplete),
        (Error::Corrupt(input.into()), ErrorCode::Corrupt),
        (Error::Store(input.into()), ErrorCode::Store),
        (Error::ReadOnly, ErrorCode::ReadOnly),
        (Error::RequestTooLarge, ErrorCode::RequestTooLarge),
        (Error::StateRequired, ErrorCode::StateRequired),
        (Error::Cancelled, ErrorCode::Cancelled),
        (Error::UnsupportedFormat(1), ErrorCode::UnsupportedFormat),
    ];
    for (error, code) in cases {
        assert_eq!(error.code(), code);
        assert!(error.to_string().is_ascii());
        assert_eq!(format!("{error:?}"), format!("{code:?}"));
        assert!(!error.to_string().contains(input));
    }
    assert_eq!(Error::from(std::io::Error::other(input)).to_string(), "storage error");
}

#[test]
fn file_info_and_plan_are_pinned_and_need_no_content_io() {
    use crymovault::ByteRange;
    use crymovault::block::{CAPACITY, CHUNK_CT, CHUNK_PT, HEADER_LEN};
    let (store, mut writer, _) = fixture();
    let small = vec![1; 100];
    let large = vec![2; CAPACITY + 100];
    let nodes = writer
        .put_files(
            Id::ROOT,
            vec![
                Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: "small".into(),
                    size: small.len() as u64,
                    reader: Box::new(small.as_slice()),
                },
                Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: "large".into(),
                    size: large.len() as u64,
                    reader: Box::new(large.as_slice()),
                },
            ],
        )
        .unwrap();
    let remote = Remote::new(store);
    let mut vault = reader(remote.clone(), &Secret::Password(PW)).unwrap();
    let before = remote.requests.load(Ordering::Relaxed);
    let file = vault.open_read_only_file(nodes[0]).unwrap();
    let large_file = vault.open_read_only_file(nodes[1]).unwrap();
    // Only metadata pages (the layout index), no content block.
    let after = remote.requests.load(Ordering::Relaxed);
    assert!(after - before <= 4, "{}", after - before);
    let now = 1_700_000_000_000;
    assert_eq!(file.info().size, 100);
    assert_eq!(file.info().mtime_ms, now);
    assert_eq!(file.info().created_ms, Some(now));
    assert_eq!(file.info().object_count, 1);
    assert_eq!(file.info().ciphertext_bytes, (HEADER_LEN + CHUNK_CT) as u64);
    assert_eq!(file.read_plan().objects[0].ranges, vec![ByteRange { start: 0, len: (HEADER_LEN + CHUNK_CT) as u64 }]);
    assert_eq!(file.read_plan().objects[0].path, large_file.read_plan().mappings[0].path);
    assert_eq!(file.read_plan().cached_plaintext_ranges(|_, _| true), vec![ByteRange { start: 0, len: 100 }]);
    assert!(file.read_plan().cached_plaintext_ranges(|_, r| r.start != 0).is_empty());
    let coverage = large_file.read_plan().cached_plaintext_ranges(|_, r| r.start == 0 || r.start == HEADER_LEN as u64);
    assert_eq!(coverage[0], ByteRange { start: 0, len: (CHUNK_PT - 100) as u64 });
    assert_eq!(large_file.info().object_count, 2);
    let old = file.info().clone();
    let base = writer.content_version(nodes[0]).unwrap();
    writer.edit(nodes[0], &base, vec![Splice::bytes(30, 31, &[9])]).unwrap();
    vault.refresh().unwrap();
    let new = vault.open_read_only_file(nodes[0]).unwrap();
    assert_ne!(new.info().version, old.version);
    assert_eq!(file.info(), &old);
    assert_eq!(new.read_plan().cached_plaintext_ranges(|_, _| true), vec![ByteRange { start: 0, len: 100 }]);
    let empty = writer.put_file(Id::ROOT, "empty-plan", 0, &[][..]).unwrap();
    vault.refresh().unwrap();
    let empty = vault.open_read_only_file(empty).unwrap();
    assert!(empty.read_plan().objects.is_empty());
    assert_eq!(empty.info().ciphertext_bytes, 0);
    // The reader reads what it planned.
    let mut bytes = Vec::new();
    vault.open_file(nodes[1]).unwrap().read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, large);
}
