//! Compacting deleted entries (docs/FORMAT.md, deletion compaction).

use std::io::Read;
use std::sync::Arc;

use crymovault::{
    Access, DeletionCompaction, DeviceState, Error, Id, KdfParams, ManualClock, MemStore, MemoryState, ObjectStore,
    Secret, Vault, VaultConfig,
};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn create() -> (Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (store, state)
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, Access::Write).unwrap()
}
fn read_only(store: &Arc<dyn ObjectStore>) -> Vault {
    Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Read,
    )
    .unwrap()
}
fn put(vault: &mut Vault, parent: Id, name: &str, body: &[u8]) -> Id {
    vault.put_file(parent, name, body.len() as u64, body).unwrap()
}
fn read(vault: &Vault, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(vault.resolve(path).unwrap()).unwrap().read_to_end(&mut out).unwrap();
    out
}
fn listing(vault: &Vault) -> Vec<String> {
    fn walk(vault: &Vault, dir: Id, prefix: &str, out: &mut Vec<String>) {
        for item in vault.list(dir).unwrap() {
            let path = format!("{prefix}/{}", item.name);
            out.push(path.clone());
            if item.kind == crymovault::Kind::Dir {
                walk(vault, item.id, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(vault, Id::ROOT, "", &mut out);
    out
}

#[test]
fn a_single_writer_compacts_its_deleted_entries_and_shows_the_same() {
    let (store, state) = create();
    let mut vault = open(&store, &state);
    let dir = vault.mkdir(Id::ROOT, "projects").unwrap();
    let mut doomed = Vec::new();
    for n in 0..40 {
        doomed.push(put(&mut vault, dir, &format!("secret-plan-{n}.txt"), format!("plan {n}").as_bytes()));
    }
    put(&mut vault, dir, "kept.txt", b"kept");
    let gone_dir = vault.mkdir(Id::ROOT, "old-project").unwrap();
    put(&mut vault, gone_dir, "inner.txt", b"inner");
    for id in &doomed {
        vault.remove(*id).unwrap();
    }
    vault.remove(gone_dir).unwrap();
    let shown = listing(&vault);

    let before = vault.deletions().unwrap();
    assert_eq!(before.deleted, 42, "40 files, a directory and its file");
    assert_eq!((before.compact, before.compactable, before.other_writers), (0, 42, 0));
    assert!(before.compacted_bytes * 2 < before.compactable_bytes, "{before:?}");

    let report = vault.compact_deletions().unwrap();
    assert!(matches!(report, DeletionCompaction::Compacted { entries: 42, .. }), "{report:?}");
    let after = vault.deletions().unwrap();
    assert_eq!((after.deleted, after.compact, after.compactable), (42, 42, 0));
    assert_eq!(vault.compact_deletions().unwrap(), DeletionCompaction::Compacted { entries: 0, commits: 0 });

    // Nothing shown changed, on this device, after a reopen, and for a reader.
    assert_eq!(listing(&vault), shown);
    assert_eq!(read(&vault, "projects/kept.txt"), b"kept");
    assert!(matches!(vault.resolve("projects/secret-plan-3.txt"), Err(Error::NotFound(_))));
    assert_eq!(listing(&open(&store, &state)), shown);
    assert_eq!(listing(&read_only(&store)), shown);
    // The names are free again, and maintenance reclaims what the compaction replaced.
    let mut vault = open(&store, &state);
    put(&mut vault, dir, "secret-plan-3.txt", b"again");
    assert_eq!(read(&vault, "projects/secret-plan-3.txt"), b"again");
    vault.maintain(true).unwrap();
    assert_eq!(read(&read_only(&store), "projects/secret-plan-3.txt"), b"again");
    assert_eq!(read(&read_only(&store), "projects/kept.txt"), b"kept");
}

#[test]
fn nothing_is_compacted_while_the_vault_has_another_writer() {
    let (store, state) = create();
    let mut vault = open(&store, &state);
    let id = put(&mut vault, Id::ROOT, "a.txt", b"a");
    vault.remove(id).unwrap();
    // A second device writes once: it may still hold the full record of anything deleted.
    let other_state = MemoryState::new();
    let mut other = open(&store, &other_state);
    put(&mut other, Id::ROOT, "b.txt", b"b");
    vault.refresh().unwrap();
    assert_eq!(vault.deletions().unwrap().other_writers, 1);
    assert_eq!(vault.compact_deletions().unwrap(), DeletionCompaction::OtherWriters { writers: 1 });
    assert_eq!(vault.deletions().unwrap().compact, 0);
}

#[test]
fn a_writer_joining_after_compaction_sees_the_deletions() {
    let (store, state) = create();
    let mut vault = open(&store, &state);
    let ids: Vec<Id> = (0..5).map(|n| put(&mut vault, Id::ROOT, &format!("f{n}"), b"x")).collect();
    for id in &ids[..3] {
        vault.remove(*id).unwrap();
    }
    assert!(matches!(vault.compact_deletions().unwrap(), DeletionCompaction::Compacted { entries: 3, .. }));
    let shown = listing(&vault);
    let other_state = MemoryState::new();
    let mut other = open(&store, &other_state);
    put(&mut other, Id::ROOT, "g", b"y");
    other.remove(other.resolve("f3").unwrap()).unwrap();
    vault.refresh().unwrap();
    let mut expected: Vec<String> = shown.into_iter().filter(|p| p != "/f3").collect();
    expected.push("/g".into());
    expected.sort();
    let mut seen = listing(&vault);
    seen.sort();
    assert_eq!(seen, expected);
    let mut reader = listing(&read_only(&store));
    reader.sort();
    assert_eq!(reader, expected);
}

#[test]
fn a_deleted_entry_still_shown_or_uploading_is_left_alone() {
    let (store, state) = create();
    let mut vault = open(&store, &state);
    // A file deleted and nothing else: compactable. A live file: not deleted at all.
    let gone = put(&mut vault, Id::ROOT, "gone", b"g");
    put(&mut vault, Id::ROOT, "live", b"l");
    vault.remove(gone).unwrap();
    // An abandoned upload (incomplete, then removed while incomplete) holds an allocation.
    let session = vault.begin_upload(Id::ROOT, "partial", 10).unwrap();
    drop(session);
    let partial = vault.resolve("partial").unwrap();
    vault.remove(partial).unwrap();
    let stats = vault.deletions().unwrap();
    assert_eq!(stats.deleted, 2);
    assert!(matches!(vault.compact_deletions().unwrap(), DeletionCompaction::Compacted { .. }));
    assert_eq!(read(&vault, "live"), b"l");
}
