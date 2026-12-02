//! One writer: files and directories, listings, the header, first-screen cost (docs/FORMAT.md).

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use crymovault::{Access, DeviceState, MemoryState, Vault};
use crymovault::{
    CountingStore, Error, Fault, FaultStore, Id, KdfParams, Kind, ManualClock, MemStore, ObjectStore, Secret, Upload,
    VaultConfig,
};

const PW: &str = "correct horse battery staple";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}
fn read_all(vault: &Vault, id: Id) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
    out
}
fn names(vault: &Vault, dir: Id) -> Vec<String> {
    vault.list(dir).unwrap().into_iter().map(|l| l.name).collect()
}
/// A new vault and the device state it left, to reopen with.
fn create(store: Arc<dyn ObjectStore>) -> (Vault, Arc<MemoryState>) {
    let state = MemoryState::new();
    let (vault, _) = Vault::prepare_create(store, PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (vault, state)
}
fn reopen(store: Arc<dyn ObjectStore>, state: &Arc<MemoryState>, access: Access) -> Result<Vault, Error> {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store, clock(), &Secret::Password(PW), config(), state.clone(), saved, access)
}

#[test]
fn files_and_directories_round_trip_across_sessions() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = create(store.clone());
    let docs = vault.mkdir(Id::ROOT, "Docs").unwrap();
    let nested = vault.mkdir(docs, "Nested").unwrap();
    let big = pattern(20 << 20, 1);
    let small = pattern(5_000, 2);
    let ids = vault
        .put_files(
            docs,
            vec![
                Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: "big.mkv".into(),
                    size: big.len() as u64,
                    reader: Box::new(big.as_slice()),
                },
                Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: "notes.txt".into(),
                    size: small.len() as u64,
                    reader: Box::new(small.as_slice()),
                },
            ],
        )
        .unwrap();
    vault.put_file(nested, "empty", 0, &[][..]).unwrap();
    assert!(matches!(vault.mkdir(Id::ROOT, "Docs"), Err(Error::AlreadyExists(_))));
    drop(vault);

    let vault = reopen(store.clone(), &state, Access::Read).unwrap();
    assert!(vault.is_complete());
    assert_eq!(names(&vault, Id::ROOT), ["Docs"]);
    assert_eq!(names(&vault, docs), ["Nested", "big.mkv", "notes.txt"]);
    assert_eq!(vault.resolve("/Docs/big.mkv").unwrap(), ids[0]);
    assert_eq!(read_all(&vault, ids[0]), big);
    assert_eq!(read_all(&vault, ids[1]), small);
    assert_eq!(read_all(&vault, vault.resolve("Docs/Nested/empty").unwrap()), b"");
    let stat = vault.stat(ids[0]).unwrap();
    assert_eq!((stat.kind, stat.size, stat.name.as_str()), (Kind::File, big.len() as u64, "big.mkv"));
    assert!(stat.created_ms.is_some());
    let mut file = vault.open_file(ids[0]).unwrap();
    assert_eq!(file.read_at(15 << 20, 10).unwrap(), &big[15 << 20..(15 << 20) + 10]);
    assert!(matches!(
        Vault::unlock(
            store,
            clock(),
            &Secret::Password("nope"),
            config(),
            state.clone(),
            DeviceState::new(),
            Access::Read
        ),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn replace_rename_move_and_remove() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = create(store.clone());
    let a = vault.mkdir(Id::ROOT, "a").unwrap();
    let b = vault.mkdir(a, "b").unwrap();
    let f = vault.put_file(Id::ROOT, "f.txt", 3, &b"one"[..]).unwrap();
    assert_eq!(vault.put_file(Id::ROOT, "f.txt", 3, &b"two"[..]).unwrap(), f, "same name replaces in place");
    assert_eq!(read_all(&vault, f), b"two");
    assert!(matches!(vault.put_file(Id::ROOT, "a", 1, &b"x"[..]), Err(Error::AlreadyExists(_))));

    vault.rename(f, b, "g.txt").unwrap();
    assert!(matches!(vault.rename(a, b, "loop"), Err(Error::InvalidName(_))));
    let other = vault.put_file(b, "h.txt", 1, &b"h"[..]).unwrap();
    assert!(matches!(vault.rename(other, b, "g.txt"), Err(Error::AlreadyExists(_))));
    vault.rename(f, b, "g.txt").unwrap();
    assert_eq!(vault.resolve("a/b/g.txt").unwrap(), f);
    assert_eq!(names(&vault, Id::ROOT), ["a"]);

    vault.remove(a).unwrap();
    assert!(names(&vault, Id::ROOT).is_empty());
    assert!(matches!(vault.stat(f), Err(Error::NotFound(_))));
    assert!(vault.open_file(f).is_err());
    let reopened = reopen(store, &state, Access::Write).unwrap();
    assert!(names(&reopened, Id::ROOT).is_empty());
    assert!(matches!(reopened.resolve("a"), Err(Error::NotFound(_))));
}

#[test]
fn another_format_number_is_refused_never_mistaken_for_an_empty_vault() {
    let store = Arc::new(MemStore::new(clock()));
    create(store.clone());
    // The same header layout with an unsupported format number: refused by number before any
    // key is tried. Another refused number is covered by its frozen vector in golden.rs.
    store.tamper(crymovault::header::FILE_NAME, |bytes| {
        // CBOR text `format` followed by the current number (a single byte below 24).
        let key = [&b"\x66format"[..], &[u8::try_from(crymovault::header::FORMAT).unwrap()]].concat();
        let at = bytes.windows(key.len()).position(|w| w == key).unwrap();
        bytes[at + key.len() - 1] = 9;
    });
    let opened = Vault::unlock(
        store,
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Read,
    );
    assert!(matches!(opened, Err(Error::UnsupportedFormat(9))));
}

#[test]
fn recovery_key_and_password_change() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    let (mut vault, recovery) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    vault.put_file(Id::ROOT, "kept", 4, &b"kept"[..]).unwrap();
    vault.change_password("new password").unwrap();
    drop(vault);
    let saved = state.saved().unwrap();
    assert!(matches!(
        Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            state.clone(),
            saved.clone(),
            Access::Read
        ),
        Err(Error::WrongPassword)
    ));
    let by_password = Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password("new password"),
        config(),
        state.clone(),
        saved.clone(),
        Access::Read,
    )
    .unwrap();
    assert_eq!(names(&by_password, Id::ROOT), ["kept"]);
    drop(by_password);
    let by_recovery =
        Vault::unlock(store, clock(), &Secret::Recovery(&recovery), config(), state.clone(), saved, Access::Read)
            .unwrap();
    assert_eq!(read_all(&by_recovery, by_recovery.resolve("kept").unwrap()), b"kept");
}

#[test]
fn read_access_never_writes_and_never_registers_a_writer() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = create(store.clone());
    vault.put_file(Id::ROOT, "shared", 6, &b"shared"[..]).unwrap();
    drop(vault);
    let mut reader = reopen(store.clone(), &state, Access::Read).unwrap();
    assert!(!reader.can_write());
    assert!(matches!(reader.mkdir(Id::ROOT, "x"), Err(Error::ReadOnly)));
    let other = Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Read,
    )
    .unwrap();
    assert_eq!(names(&other, Id::ROOT), ["shared"]);
    assert_eq!(store.list("c/").unwrap().len(), 2, "reading registers no writer");
}

#[test]
fn an_interrupted_publication_is_resumed_on_the_next_open() {
    for allowed in [1, 2, 4, 6] {
        let inner = Arc::new(MemStore::new(clock()));
        let (vault, state) = create(inner.clone());
        drop(vault);
        let faulty: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(inner.clone(), allowed, Fault::Landed));
        let mut vault = reopen(faulty, &state, Access::Write).unwrap();
        let result = vault.mkdir(Id::ROOT, "made");
        drop(vault);
        let vault = reopen(inner.clone(), &state, Access::Write).unwrap();
        assert_eq!(names(&vault, Id::ROOT), ["made"], "allowed {allowed}: {result:?}");
    }
}

#[test]
fn large_directories_page_by_name_and_delete_in_one_commit() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = create(store.clone());
    let dir = vault.mkdir(Id::ROOT, "many").unwrap();
    let uploads: Vec<Upload> = (0..2500)
        .map(|i| Upload {
            thumbnail: None,
            attrs: crymovault::UploadAttrs::default(),
            name: format!("file {i:05}.txt"),
            size: 1,
            reader: Box::new(&b"x"[..]),
        })
        .collect();
    vault.put_files(dir, uploads).unwrap();
    let first = vault.list_page(dir, None, 1000).unwrap();
    assert_eq!(first.items.len(), 1000);
    assert_eq!(first.items[0].name, "file 00000.txt");
    let second = vault.list_page(dir, first.next.as_ref(), 1000).unwrap();
    assert_eq!(second.items[0].name, "file 01000.txt");
    assert!(vault.list_page(Id::ROOT, first.next.as_ref(), 10).is_err(), "a cursor belongs to its directory");
    assert_eq!(vault.list(dir).unwrap().len(), 2500);
    vault.remove(dir).unwrap();
    assert!(names(&vault, Id::ROOT).is_empty());
    drop(vault);
    let reopened = reopen(store, &state, Access::Read).unwrap();
    assert!(names(&reopened, Id::ROOT).is_empty());
}

#[test]
fn opening_and_listing_the_root_do_not_grow_with_the_rest_of_the_vault() {
    let mut costs = Vec::new();
    for files in [1_000usize, 10_000] {
        let counting = Arc::new(CountingStore::new(MemStore::new(clock()), Duration::ZERO));
        let store: Arc<dyn ObjectStore> = counting.clone();
        let (mut vault, state) = create(store.clone());
        for top in ["Photos", "Videos", "Documents"] {
            vault.mkdir(Id::ROOT, top).unwrap();
        }
        let deep = vault.mkdir(vault.resolve("Photos").unwrap(), "Archive").unwrap();
        for chunk in 0..files / 1000 {
            let uploads: Vec<Upload> = (0..1000)
                .map(|i| Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: format!("{chunk}-{i}.jpg"),
                    size: 1,
                    reader: Box::new(&b"j"[..]),
                })
                .collect();
            vault.put_files(deep, uploads).unwrap();
        }
        drop(vault);
        counting.reset();
        let vault = reopen(store, &state, Access::Read).unwrap();
        assert_eq!(names(&vault, Id::ROOT), ["Documents", "Photos", "Videos"]);
        let counts = counting.counts();
        assert_eq!(counts.lists, 1, "only the control area is listed");
        costs.push(counts.gets + counts.ranges);
    }
    assert!(costs[1] <= costs[0] + 2, "first screen grows only with index height: {costs:?}");
}

#[test]
fn slots_are_4_kib_and_metadata_pages_32_kib_on_storage() {
    let store = Arc::new(MemStore::new(clock()));
    create(store.clone());
    let sizes = |prefix: &str| -> std::collections::BTreeSet<u64> {
        store.list(prefix).unwrap().into_iter().map(|info| info.size).collect()
    };
    assert_eq!(sizes("c/"), [crymovault::SLOT_SIZE as u64].into());
    assert_eq!(sizes("o/"), [crymovault::PAGE_SIZE as u64].into());
    assert_eq!(crymovault::PAGE_SIZE, 32 * 1024);
}

#[test]
fn a_commit_asks_the_store_for_two_barriers_pages_then_slots() {
    let counting = Arc::new(crymovault::CountingStore::new(MemStore::new(clock()), Duration::ZERO));
    let store: Arc<dyn ObjectStore> = counting.clone();
    let (mut vault, _) = create(store);
    counting.reset();
    vault.mkdir(Id::ROOT, "d").unwrap();
    let counts = counting.counts();
    assert_eq!(counts.barriers, 2, "{counts:?}: after the pages, after the slot");
    counting.reset();
    vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
    let counts = counting.counts();
    assert_eq!(counts.barriers, 4, "{counts:?}: the announcing and the finishing commit, two each");
}

#[test]
fn competing_prepared_creators_leave_only_the_winning_header() {
    let temp = tempfile::tempdir().unwrap();
    for store in
        [Arc::new(MemStore::new(clock())) as Arc<dyn ObjectStore>, Arc::new(crymovault::LocalStore::new(temp.path()))]
    {
        let first = Vault::prepare_create(store.clone(), PW, config()).unwrap();
        let second = Vault::prepare_create(store.clone(), "other password", config()).unwrap();
        let start = std::sync::Barrier::new(2);
        let publish = |prepared: crymovault::vault::PreparedVault| {
            start.wait();
            prepared.publish(clock(), MemoryState::new(), DeviceState::new())
        };
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| publish(first));
            (publish(second), a.join().unwrap())
        });
        let (winner, key) = match (a, b) {
            (Ok(winner), Err(Error::AlreadyExists(_))) | (Err(Error::AlreadyExists(_)), Ok(winner)) => winner,
            _ => panic!("exactly one initialization must win"),
        };
        let opened = Vault::unlock(
            store,
            clock(),
            &Secret::Recovery(&key),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap();
        assert_eq!(opened.vault_id(), winner.vault_id());
    }
}

#[test]
fn a_lost_initial_header_response_is_recoverable_with_the_key_already_delivered() {
    let store = Arc::new(FaultStore::with_fault(MemStore::new(clock()), 0, Fault::Landed));
    let prepared = Vault::prepare_create(store.clone(), PW, config()).unwrap();
    let id = prepared.vault_id();
    let recovery = crymovault::RecoveryKey::parse(&prepared.recovery_key().display()).unwrap();
    assert!(prepared.publish(clock(), MemoryState::new(), DeviceState::new()).is_err());
    store.heal();
    let mut vault = Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Recovery(&recovery),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Write,
    )
    .unwrap();
    assert_eq!(vault.vault_id(), id);
    vault.mkdir(Id::ROOT, "resumed").unwrap();
    assert!(matches!(Vault::prepare_create(store, PW, config()), Err(Error::AlreadyExists(_))));
}

#[test]
fn a_header_older_than_this_device_unlocked_is_refused_as_a_rollback() {
    // The header carries an epoch every password change advances; a device remembers the
    // highest it unlocked. Storage history bringing an old header back (with its replaced
    // password slot) is then a rollback, not a working old password.
    let inner = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = inner.clone();
    let (mut vault, state) = create(store.clone());
    let old_header = store.get("main.crymovault").unwrap();
    vault.change_password("new password").unwrap();
    drop(vault);
    let with = |secret: &str, state: Arc<MemoryState>| {
        let saved = state.saved().unwrap_or_default();
        Vault::unlock(store.clone(), clock(), &Secret::Password(secret), config(), state, saved, Access::Write)
    };
    assert!(with("new password", state.clone()).is_ok());
    assert!(matches!(with(PW, state.clone()), Err(Error::WrongPassword)));
    // The old header comes back from storage history.
    store.put("main.crymovault", &old_header).unwrap();
    assert!(matches!(with(PW, state.clone()), Err(Error::RollbackDetected)), "this device knows a newer epoch");
    assert!(matches!(with("new password", state.clone()), Err(Error::WrongPassword)));
    // A device that never saw the newer header cannot tell: the format offers no more.
    assert!(with(PW, MemoryState::new()).is_ok());
}
