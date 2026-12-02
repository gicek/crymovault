//! What the writers did lately, read off the entries.

use std::sync::Arc;

use crymovault::{
    Access, Activity, Attrs, Change, DeviceState, Id, KdfParams, Kind, ManualClock, MemStore, MemoryState, ObjectStore,
    Secret, Vault, VaultConfig,
};

const PW: &str = "pw";
const START: u64 = 1_700_000_000_000;

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn create(clock: &Arc<ManualClock>) -> (Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock.clone()));
    let state = MemoryState::new();
    let mut device = DeviceState::new();
    device.set_label("Mac");
    Vault::prepare_create(store.clone(), PW, config()).unwrap().publish(clock.clone(), state.clone(), device).unwrap();
    (store, state)
}
fn open(store: &Arc<dyn ObjectStore>, clock: &Arc<ManualClock>, state: &Arc<MemoryState>, label: &str) -> Vault {
    let mut device = state.saved().unwrap_or_default();
    device.set_label(label);
    Vault::unlock(store.clone(), clock.clone(), &Secret::Password(PW), config(), state.clone(), device, Access::Write)
        .unwrap()
}
fn put(vault: &mut Vault, parent: Id, name: &str, body: &[u8]) -> Id {
    vault.put_file(parent, name, body.len() as u64, body).unwrap()
}
/// The recent changes as (change, folder/name, writer label), newest first.
fn summary(vault: &Vault, limit: usize) -> Vec<(Change, String, String)> {
    let report = vault.activity(limit).unwrap();
    let label = |activity: &Activity| {
        let writer = activity.writer.expect("attributed");
        report.writers.iter().find(|w| w.writer == writer).map(|w| w.label.clone()).unwrap_or_default()
    };
    report
        .recent
        .iter()
        .map(|a| {
            let path = match (&a.folder, &a.name) {
                (Some(folder), Some(name)) if folder.is_empty() => name.clone(),
                (Some(folder), Some(name)) => format!("{folder}/{name}"),
                (None, Some(name)) => format!("?/{name}"),
                (_, None) => "?".to_string(),
            };
            (a.change, path, label(a))
        })
        .collect()
}

#[test]
fn a_lone_writers_changes_are_listed_newest_first() {
    let clock = Arc::new(ManualClock::new(START));
    let (store, state) = create(&clock);
    let mut vault = open(&store, &clock, &state, "Mac");
    let tick = || clock.advance(1_000);
    let docs = vault.mkdir(Id::ROOT, "docs").unwrap();
    tick();
    put(&mut vault, docs, "a.txt", b"a");
    tick();
    put(&mut vault, Id::ROOT, "b.txt", b"b1");
    tick();
    put(&mut vault, Id::ROOT, "b.txt", b"b2");
    tick();
    let c = put(&mut vault, Id::ROOT, "c.txt", b"c");
    tick();
    vault.rename(c, docs, "c-moved.txt").unwrap();
    tick();
    let e = put(&mut vault, Id::ROOT, "e.txt", b"e");
    tick();
    vault.set_attrs(&[Attrs { node: e, mode: Some(0o600), mtime_ns: None, atime_ns: None, owner: None }]).unwrap();
    tick();
    let f = put(&mut vault, docs, "f.txt", b"f");
    tick();
    vault.remove(f).unwrap();
    tick();
    // A hard link, made and removed: both its own changes, though it has no content.
    let link = vault.link(e, Id::ROOT, "e-link.txt").unwrap();
    tick();
    vault.remove(link).unwrap();
    let mac = "Mac".to_string();
    assert_eq!(
        summary(&vault, 100),
        vec![
            (Change::Deleted, "e-link.txt".to_string(), mac.clone()),
            (Change::Deleted, "docs/f.txt".to_string(), mac.clone()),
            (Change::Attributes, "e.txt".to_string(), mac.clone()),
            (Change::Moved, "docs/c-moved.txt".to_string(), mac.clone()),
            (Change::Modified, "b.txt".to_string(), mac.clone()),
            (Change::Added, "docs/a.txt".to_string(), mac.clone()),
            (Change::Added, "docs".to_string(), mac.clone()),
        ]
    );
    let report = vault.activity(2).unwrap();
    assert_eq!(report.recent.len(), 2);
    assert_eq!(report.recent[0].time_ms, START + 11_000);
    assert_eq!(report.recent[0].kind, Kind::File);
    assert!(report.complete);
    let [me] = report.writers.as_slice() else { panic!("one writer") };
    assert!(me.this_device);
    assert_eq!(me.last_change_ms, Some(START + 11_000));
    assert_eq!(me.latest_changes, 7);
    // No recent changes asked for: the writers are still reported.
    let quiet = vault.activity(0).unwrap();
    assert!(quiet.recent.is_empty());
    assert_eq!(quiet.writers.len(), 1);
}

#[test]
fn each_writer_is_credited_with_its_own_changes_and_last_change() {
    let clock = Arc::new(ManualClock::new(START));
    let (store, mac_state) = create(&clock);
    let phone_state = MemoryState::new();
    let mut mac = open(&store, &clock, &mac_state, "Mac");
    put(&mut mac, Id::ROOT, "shared.txt", b"from the mac");
    put(&mut mac, Id::ROOT, "mac-only.txt", b"m");
    clock.advance(60_000);
    let mut phone = open(&store, &clock, &phone_state, "Phone");
    put(&mut phone, Id::ROOT, "shared.txt", b"from the phone");
    clock.advance(60_000);
    let photo = put(&mut phone, Id::ROOT, "photo.jpg", b"jpg");
    phone.remove(photo).unwrap();
    // Read on the Mac, after it learns of the phone's commits.
    let mut mac = open(&store, &clock, &mac_state, "Mac");
    mac.refresh().unwrap();
    assert_eq!(
        summary(&mac, 10),
        vec![
            (Change::Deleted, "photo.jpg".to_string(), "Phone".to_string()),
            (Change::Modified, "shared.txt".to_string(), "Phone".to_string()),
            (Change::Added, "mac-only.txt".to_string(), "Mac".to_string()),
        ]
    );
    let report = mac.activity(10).unwrap();
    let by_label = |label: &str| report.writers.iter().find(|w| w.label == label).expect(label).clone();
    let (mac_writer, phone_writer) = (by_label("Mac"), by_label("Phone"));
    assert!(mac_writer.this_device && !phone_writer.this_device);
    assert_eq!(mac_writer.last_change_ms, Some(START));
    assert_eq!(phone_writer.last_change_ms, Some(START + 120_000));
    assert_eq!((mac_writer.latest_changes, phone_writer.latest_changes), (1, 2));
    // What the Mac would consent to is the phone at the commit the report shows.
    let consent = mac.reclaim_consent();
    assert_eq!(consent.writers().get(&phone_writer.writer), Some(&phone_writer.seq));
}

#[test]
fn a_deleted_folders_contents_and_compacted_deletions_keep_what_is_known() {
    let clock = Arc::new(ManualClock::new(START));
    let (store, state) = create(&clock);
    let mut vault = open(&store, &clock, &state, "Mac");
    let old = vault.mkdir(Id::ROOT, "old").unwrap();
    put(&mut vault, old, "inside.txt", b"i");
    clock.advance(1_000);
    let gone = put(&mut vault, Id::ROOT, "gone.txt", b"g");
    clock.advance(1_000);
    vault.remove(gone).unwrap();
    clock.advance(1_000);
    vault.remove(old).unwrap();
    let report = vault.activity(10).unwrap();
    let find = |name: &str| report.recent.iter().find(|a| a.name.as_deref() == Some(name)).expect(name).clone();
    // The folder is gone, so where its file was is no longer known; the root still is.
    assert_eq!(find("inside.txt").folder, None);
    assert_eq!(find("inside.txt").change, Change::Deleted);
    assert_eq!(find("old").folder.as_deref(), Some(""));
    assert_eq!(find("gone.txt").folder.as_deref(), Some(""));
    // Compacted, the names leave the vault: the deletions stay, without them.
    vault.compact_deletions().unwrap();
    let report = vault.activity(10).unwrap();
    assert_eq!(report.recent.len(), 3);
    assert!(report.recent.iter().all(|a| a.change == Change::Deleted && a.name.is_none() && a.folder.is_none()));
}

#[test]
fn a_merge_not_yet_published_is_read_with_its_drafts() {
    // Both devices write without seeing each other: the Mac's refresh merges the two views in
    // memory, and nothing it has to publish carries the merge. Walking such a view must work.
    let clock = Arc::new(ManualClock::new(START));
    let (store, mac_state) = create(&clock);
    let phone_state = MemoryState::new();
    let mut mac = open(&store, &clock, &mac_state, "Mac");
    put(&mut mac, Id::ROOT, "notes", b"one");
    let mut phone = open(&store, &clock, &phone_state, "Phone");
    clock.advance(1_000);
    let photos = phone.mkdir(Id::ROOT, "Photos").unwrap();
    clock.advance(1_000);
    mac.remove(mac.resolve("/notes").unwrap()).unwrap();
    mac.refresh().unwrap();
    let mut names: Vec<String> = mac.places().unwrap().into_iter().map(|place| place.path).collect();
    names.sort();
    assert_eq!(names, ["Photos"]);
    assert_eq!(mac.deletions().unwrap().deleted, 1);
    assert_eq!(
        summary(&mac, 10),
        vec![
            (Change::Deleted, "notes".to_string(), "Mac".to_string()),
            (Change::Added, "Photos".to_string(), "Phone".to_string())
        ]
    );
    assert_eq!(phone.list(photos).unwrap().len(), 0);
}
