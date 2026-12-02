//! Uploads are visible while they run (docs/FORMAT.md, uploads).

use std::io::Read;
use std::sync::Arc;

use crymovault::{Access, DeviceState, MemoryState, Vault};
use crymovault::{Error, Id, KdfParams, ManualClock, MemStore, ObjectStore, Secret, Upload, VaultConfig};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, label: &str) -> Vault {
    let saved = state.saved().unwrap_or_else(|| {
        let mut device = DeviceState::new();
        device.set_label(label);
        device
    });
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
/// Two devices on one vault.
fn setup() -> (Arc<dyn ObjectStore>, Arc<MemoryState>, Arc<MemoryState>) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let mac = MemoryState::new();
    let mut initial = DeviceState::new();
    initial.set_label("Mac");
    Vault::prepare_create(store.clone(), PW, config()).unwrap().publish(clock(), mac.clone(), initial).unwrap();
    (store, mac, MemoryState::new())
}
/// A source that fails after `good` bytes: the upload stops midway.
struct Failing {
    good: usize,
}
impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.good == 0 {
            return Err(std::io::Error::other("source lost"));
        }
        let n = buf.len().min(self.good);
        buf[..n].fill(7);
        self.good -= n;
        Ok(n)
    }
}
fn read(vault: &Vault, id: Id) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
    out
}
/// (name, incomplete) of every item in the root.
fn root(vault: &Vault) -> Vec<(String, bool)> {
    vault.list(Id::ROOT).unwrap().into_iter().map(|item| (item.name, item.incomplete)).collect()
}

#[test]
fn an_upload_that_stops_midway_is_listed_everywhere_as_incomplete_and_can_be_deleted() {
    let (store, mac, phone) = setup();
    let mut vault = open(&store, &phone, "iPhone");
    let failed = vault.put_file(Id::ROOT, "movie.mkv", 1 << 20, Failing { good: 4096 });
    assert!(failed.is_err());
    // Another device sees it, marked incomplete; it cannot be read, and it can be deleted.
    let mut other = open(&store, &mac, "Mac");
    assert_eq!(root(&other), [("movie.mkv".to_string(), true)]);
    let id = other.resolve("movie.mkv").unwrap();
    assert!(matches!(other.open_file(id), Err(Error::UploadIncomplete)));
    assert!(other.stat(id).unwrap().incomplete);
    other.remove(id).unwrap();
    assert!(root(&read_only(&store)).is_empty());
}

#[test]
fn an_independent_upload_keeps_the_same_writers_unfinished_file() {
    let (store, _mac, phone) = setup();
    let mut vault = open(&store, &phone, "iPhone");
    assert!(vault.put_file(Id::ROOT, "photo.heic", 8, Failing { good: 2 }).is_err());
    let mut vault = open(&store, &phone, "iPhone");
    vault.put_file(Id::ROOT, "photo.heic", 4, &b"done"[..]).unwrap();
    let reader = read_only(&store);
    assert_eq!(root(&reader).len(), 2);
    assert_eq!(root(&reader).iter().filter(|(_, pending)| *pending).count(), 1);
    assert_eq!(read(&reader, reader.resolve("photo.heic").unwrap()), b"done");
}

#[test]
fn another_devices_upload_in_progress_is_kept_apart_and_never_takes_a_finished_files_name() {
    let (store, mac, phone) = setup();
    let mut vault = open(&store, &mac, "Mac");
    vault.put_file(Id::ROOT, "notes.txt", 2, &b"v1"[..]).unwrap();
    // The phone starts replacing the file and stops midway.
    let mut phone_vault = open(&store, &phone, "iPhone");
    assert!(phone_vault.put_file(Id::ROOT, "notes.txt", 100, Failing { good: 10 }).is_err());
    let reader = read_only(&store);
    let listed = root(&reader);
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(listed.contains(&("notes.txt".to_string(), false)), "the finished file keeps the name");
    assert_eq!(read(&reader, reader.resolve("notes.txt").unwrap()), b"v1");
    assert!(listed.iter().any(|(name, incomplete)| *incomplete && name.starts_with("notes (conflict ")));
    // The Mac uploads the same name again: the phone's incomplete upload is not its own, so it
    // stays listed; the Mac's file is replaced.
    let mut vault = open(&store, &mac, "Mac");
    vault.put_file(Id::ROOT, "notes.txt", 2, &b"v2"[..]).unwrap();
    let reader = read_only(&store);
    assert_eq!(read(&reader, reader.resolve("notes.txt").unwrap()), b"v2");
    assert_eq!(root(&reader).iter().filter(|(_, incomplete)| *incomplete).count(), 1);
}

#[test]
fn a_finished_replacement_leaves_no_incomplete_entry() {
    let (store, mac, phone) = setup();
    open(&store, &mac, "Mac").put_file(Id::ROOT, "a.bin", 1, &b"1"[..]).unwrap();
    let mut vault = open(&store, &phone, "iPhone");
    let uploads: Vec<Upload> = (0..20)
        .map(|i| Upload {
            thumbnail: None,
            attrs: crymovault::UploadAttrs::default(),
            name: if i == 0 { "a.bin".into() } else { format!("n{i:02}") },
            size: 3,
            reader: Box::new(&b"new"[..]),
        })
        .collect();
    vault.put_files(Id::ROOT, uploads).unwrap();
    let reader = read_only(&store);
    let listed = root(&reader);
    assert_eq!(listed.len(), 20);
    assert!(listed.iter().all(|(_, incomplete)| !incomplete));
    assert_eq!(read(&reader, reader.resolve("a.bin").unwrap()), b"new");
}

/// A source the user cancels after `good` bytes (the library's cancellation marker).
struct CancelledAfter {
    good: usize,
}
impl Read for CancelledAfter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.good == 0 {
            return Err(std::io::Error::other(crymovault::Cancelled));
        }
        let n = buf.len().min(self.good);
        buf[..n].fill(3);
        self.good -= n;
        Ok(n)
    }
}

#[test]
fn a_cancelled_upload_leaves_nothing_listed_and_its_blocks_are_reclaimed() {
    let (store, mac, phone) = setup();
    let mut vault = open(&store, &phone, "iPhone");
    let size = 3 * crymovault::block::CAPACITY as u64;
    let cancelled =
        vault.put_file(Id::ROOT, "movie.mkv", size, CancelledAfter { good: 2 * crymovault::block::CAPACITY });
    assert!(matches!(cancelled, Err(Error::Cancelled)));
    // Unlike an upload that stopped by itself, a cancelled one is withdrawn: no device lists it.
    assert!(root(&read_only(&store)).is_empty());
    assert!(root(&vault).is_empty());
    // Whatever blocks were written are reclaimed.
    let mut other = open(&store, &mac, "Mac");
    reclaim(&mut other).unwrap();
    assert!(store.list("b/").unwrap().is_empty());
    // And the next upload works.
    vault.put_file(Id::ROOT, "movie.mkv", 2, &b"ok"[..]).unwrap();
    assert_eq!(read(&vault, vault.resolve("movie.mkv").unwrap()), b"ok");
}

#[test]
fn an_upload_carries_its_attributes_into_the_commit_that_gives_it_content() {
    // No `set_attrs` commit after a batch upload: the attributes travel with the upload.
    let (store, mac, _) = setup();
    let mut vault = open(&store, &mac, "mac");
    let attrs = crymovault::UploadAttrs {
        mode: Some(0o640),
        mtime_ns: Some(1_700_000_000_123_456_789),
        atime_ns: Some(1_700_000_001_000_000_000),
        owner: Some((501, 20)),
    };
    let ids = vault
        .put_files(
            Id::ROOT,
            vec![
                Upload { thumbnail: None, attrs, name: "a".into(), size: 3, reader: Box::new(&b"abc"[..]) },
                Upload {
                    thumbnail: None,
                    attrs: Default::default(),
                    name: "b".into(),
                    size: 1,
                    reader: Box::new(&b"x"[..]),
                },
            ],
        )
        .unwrap();
    let a = vault.stat(ids[0]).unwrap();
    assert_eq!(
        (a.mode, a.mtime_ns, a.atime_ns, a.owner),
        (Some(0o640), 1_700_000_000_123_456_789, 1_700_000_001_000_000_000, Some((501, 20)))
    );
    let b = vault.stat(ids[1]).unwrap();
    assert_eq!((b.mode, b.owner), (None, None));
    // A replacement keeps the entry and takes the new attributes.
    let later = crymovault::UploadAttrs { mode: Some(0o600), ..Default::default() };
    let again = vault
        .put_files(
            Id::ROOT,
            vec![Upload { thumbnail: None, attrs: later, name: "a".into(), size: 2, reader: Box::new(&b"zz"[..]) }],
        )
        .unwrap();
    assert_eq!(again[0], ids[0]);
    assert_eq!(vault.stat(ids[0]).unwrap().mode, Some(0o600));
    let bad = crymovault::UploadAttrs { mode: Some(0o10000), ..Default::default() };
    assert!(matches!(
        vault.put_files(
            Id::ROOT,
            vec![Upload { thumbnail: None, attrs: bad, name: "c".into(), size: 0, reader: Box::new(&b""[..]) }]
        ),
        Err(Error::InvalidRange(_))
    ));
}

/// Reclaims with the user's consent to the writers seen now (with other writers in the vault,
/// reclaiming waits for it); the same as `maintain(true)` for a lone writer.
fn reclaim(vault: &mut Vault) -> crymovault::Result<crymovault::MaintenanceReport> {
    vault.refresh()?;
    let consent = vault.reclaim_consent();
    vault.maintain_with_consent(&consent)
}

fn upload(name: &str, bytes: &'static [u8]) -> Upload<'static> {
    Upload {
        name: name.into(),
        reader: Box::new(bytes),
        size: bytes.len() as u64,
        attrs: Default::default(),
        thumbnail: None,
    }
}

#[test]
fn independent_live_streams_with_the_same_name_both_finish() {
    let (store, state, _) = setup();
    let mut vault = open(&store, &state, "Mac");
    let mut first = vault.begin_upload(Id::ROOT, "f", 3).unwrap();
    let mut second = vault.begin_upload(Id::ROOT, "f", 3).unwrap();
    first.write(&mut vault, b"one").unwrap();
    second.write(&mut vault, b"two").unwrap();
    let a = first.finish(&mut vault).unwrap();
    let b = second.finish(&mut vault).unwrap();
    let reader = read_only(&store);
    assert_eq!(root(&reader).len(), 2);
    assert_eq!(read(&reader, a), b"one");
    assert_eq!(read(&reader, b), b"two");
}

#[test]
fn a_ticket_replaces_only_its_registration_and_confirms_its_exact_version() {
    let (store, state, outsider) = setup();
    let mut vault = open(&store, &state, "Mac");
    let holder = vault.put_file(Id::ROOT, "f", 3, &b"old"[..]).unwrap();
    let alias = vault.link(holder, Id::ROOT, "alias").unwrap();
    let version = vault.content_version(alias).unwrap();
    let ticket = vault.plan_upload(Id::ROOT, "alias", Some((alias, &version))).unwrap();
    let broken = Upload { reader: Box::new(Failing { good: 1 }), ..upload("alias", b"new") };
    assert!(vault.put_planned(vec![(ticket.clone(), broken)]).is_err());
    let other = vault.begin_upload(Id::ROOT, "alias", 3).unwrap();
    let mut vault = open(&store, &state, "Mac");
    let next = vault.retry_upload(&ticket).unwrap();
    assert_ne!(next.registrations().next(), ticket.registrations().next());
    for _ in 0..2 {
        assert_eq!(vault.put_planned(vec![(next.clone(), upload("alias", b"new"))]).unwrap(), [holder]);
        assert_eq!(vault.uploaded(&next).unwrap(), Some(holder));
        assert_eq!(read(&vault, alias), b"new");
    }
    assert_eq!(root(&vault).iter().filter(|(_, pending)| *pending).count(), 1);
    other.cancel(&mut vault).unwrap();
    let mut peer = open(&store, &outsider, "peer");
    assert!(matches!(peer.retry_upload(&next), Err(Error::StaleVersion)));
    peer.put_file(Id::ROOT, "f", 5, &b"later"[..]).unwrap();
    vault.refresh().unwrap();
    assert!(matches!(vault.put_planned(vec![(next, upload("alias", b"new"))]), Err(Error::StaleVersion)));
    assert_eq!(read(&vault, holder), b"later");
}

#[test]
fn replay_after_the_last_group_fails_keeps_earlier_groups_and_foreign_files() {
    let (store, state, peer_state) = setup();
    let mut vault = open(&store, &state, "Mac");
    let dirs =
        vault.mkdirs((0..129).map(|i| (crymovault::DirParent::Existing(Id::ROOT), format!("d{i}"))).collect()).unwrap();
    let mut tickets: Vec<_> = dirs.iter().map(|dir| vault.plan_upload(*dir, "f", None).unwrap()).collect();
    let mut uploads: Vec<_> = tickets.iter().map(|t| (t.clone(), upload("f", b"new"))).collect();
    uploads.last_mut().unwrap().1.reader = Box::new(Failing { good: 0 });
    assert!(vault.put_planned(uploads).is_err());
    assert_eq!(vault.uploaded(&tickets[0]).unwrap(), Some(tickets[0].owner()));
    assert_eq!(vault.uploaded(tickets.last().unwrap()).unwrap(), None);
    let mut peer = open(&store, &peer_state, "peer");
    let foreign = peer.put_file(*dirs.last().unwrap(), "f", 4, &b"peer"[..]).unwrap();
    vault.refresh().unwrap();
    for t in &mut tickets {
        *t = vault.retry_upload(t).unwrap();
    }
    for _ in 0..2 {
        let ids = vault.put_planned(tickets.iter().map(|t| (t.clone(), upload("f", b"new"))).collect()).unwrap();
        for id in ids {
            assert_eq!(read(&vault, id), b"new");
        }
    }
    assert_eq!(vault.list(*dirs.last().unwrap()).unwrap().len(), 2);
    assert_eq!(read(&vault, foreign), b"peer");
}

#[test]
fn a_moved_or_deleted_target_keeps_its_peers_change() {
    for remove in [false, true] {
        let (store, state, peer_state) = setup();
        let mut vault = open(&store, &state, "Mac");
        let id = vault.put_file(Id::ROOT, "f", 3, &b"old"[..]).unwrap();
        let version = vault.content_version(id).unwrap();
        let ticket = vault.plan_upload(Id::ROOT, "f", Some((id, &version))).unwrap();
        let mut peer = open(&store, &peer_state, "peer");
        if remove {
            peer.remove(id).unwrap();
        } else {
            peer.rename(id, Id::ROOT, "moved").unwrap();
        }
        vault.refresh().unwrap();
        assert!(vault.put_planned(vec![(ticket, upload("f", b"new"))]).is_err());
        assert!(vault.resolve("f").is_err());
        if !remove {
            assert_eq!(read(&vault, id), b"old");
        }
    }
}

#[test]
fn restarting_a_partially_written_stream_allocates_distinct_blocks() {
    let (store, state, _) = setup();
    let mut vault = open(&store, &state, "Mac");
    let mut ticket = vault.plan_upload(Id::ROOT, "movie", None).unwrap();
    let size = 10 << 20;
    for byte in [1, 2] {
        let before = store.list("b/").unwrap();
        let mut stream = vault.begin_planned_stream(&ticket, size).unwrap();
        stream.write(&mut vault, &vec![byte; size as usize]).unwrap();
        // The block sealer runs asynchronously. Interrupt only after a full block landed.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let after = loop {
            let blocks = store.list("b/").unwrap();
            if blocks.len() > before.len() {
                break blocks;
            }
            assert!(std::time::Instant::now() < deadline, "no complete block landed");
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        assert!(before.iter().all(|block| after.contains(block)));
        if byte == 1 {
            drop(stream);
            ticket = vault.retry_upload(&ticket).unwrap();
        } else {
            let id = stream.finish(&mut vault).unwrap();
            assert_eq!(read(&vault, id), vec![byte; size as usize]);
        }
    }
}
