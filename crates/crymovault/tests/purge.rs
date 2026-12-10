//! Removing deletion records (docs/FORMAT.md, origin): the deleted entries leave the vault for
//! good, and no device brings them back — not one that was away, not one holding changes it
//! never published, not after a run that stopped half-way.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Fault, FaultStore, Id, KdfParams, Kind, MaintenanceStatus, ManualClock, MemStore, MemoryState,
    ObjectStore, Secret, Vault, VaultConfig,
};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn try_open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, access: Access) -> crymovault::Result<Vault> {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, access)
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    try_open(store, state, Access::Write).unwrap()
}
fn read_only(store: &Arc<dyn ObjectStore>) -> Vault {
    try_open(store, &MemoryState::new(), Access::Read).unwrap()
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
fn put(vault: &mut Vault, parent: Id, name: &str, body: &[u8]) -> Id {
    vault.put_file(parent, name, body.len() as u64, body).unwrap()
}
/// Every path the vault shows, with a file's bytes (`None` for a directory or an upload
/// that never finished).
fn tree(vault: &Vault) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(vault: &Vault, dir: Id, prefix: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for item in vault.list(dir).unwrap() {
            let path = format!("{prefix}/{}", item.name);
            if item.kind == Kind::Dir {
                out.insert(path.clone(), None);
                walk(vault, item.id, &path, out);
            } else if item.incomplete {
                out.insert(path, None);
            } else {
                let mut body = Vec::new();
                vault.open_file(item.id).unwrap().read_to_end(&mut body).unwrap();
                out.insert(path, Some(body));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(vault, Id::ROOT, "", &mut out);
    out
}
fn paths(vault: &Vault) -> Vec<String> {
    tree(vault).into_keys().collect()
}
/// Removes the deletion records as the user does after agreeing to the writers seen now.
fn purge(vault: &mut Vault) -> u64 {
    vault.refresh().unwrap();
    let consent = vault.reclaim_consent();
    let report = vault.purge_deletions(Some(&consent)).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed, "{:?}", vault.issues());
    report.purged
}
fn reclaim(vault: &mut Vault) {
    vault.refresh().unwrap();
    let consent = vault.reclaim_consent();
    assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::Reclaimed);
}
fn objects(store: &Arc<dyn ObjectStore>, prefix: &str) -> usize {
    store.list(prefix).unwrap().len()
}

#[test]
fn deleted_entries_leave_a_vault_with_one_writer() {
    let (store, state) = create();
    let mut vault = open(&store, &state);
    let dir = vault.mkdir(Id::ROOT, "photos").unwrap();
    for i in 0..300 {
        put(&mut vault, dir, &format!("{i:03}.jpg"), &[i as u8; 40]);
    }
    put(&mut vault, Id::ROOT, "keep", b"kept");
    let trip = vault.mkdir(Id::ROOT, "trip").unwrap();
    put(&mut vault, trip, "note", b"stays");
    vault.remove(dir).unwrap();
    assert_eq!(vault.deletions().unwrap().deleted, 301);
    let pages_before = objects(&store, "o/");
    // The directory, its files, and what the run's own housekeeping left deleted.
    assert!(purge(&mut vault) >= 301);
    assert_eq!(vault.deletions().unwrap().deleted, 0);
    assert!(objects(&store, "o/") < pages_before, "the pages that held the records are reclaimed");
    let expected: BTreeMap<String, Option<Vec<u8>>> = [
        ("/keep".to_string(), Some(b"kept".to_vec())),
        ("/trip".to_string(), None),
        ("/trip/note".to_string(), Some(b"stays".to_vec())),
    ]
    .into();
    assert_eq!(tree(&vault), expected);
    // Every session opened from now on starts from the plan's origin.
    assert_eq!(tree(&read_only(&store)), expected);
    drop(vault);
    let mut vault = open(&store, &state);
    assert_eq!(tree(&vault), expected);
    assert_eq!(vault.deletions().unwrap().deleted, 0);
    // The vault goes on as before: writes, deletions, plain reclaims, another purge.
    put(&mut vault, Id::ROOT, "photos", b"a file now");
    vault.remove(vault.resolve("/keep").unwrap()).unwrap();
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Reclaimed);
    assert!(vault.deletions().unwrap().deleted >= 1);
    assert!(purge(&mut vault) >= 1);
    assert_eq!(vault.deletions().unwrap().deleted, 0);
    assert_eq!(purge(&mut vault), 0, "nothing left to remove: a plain reclaim");
    let last = tree(&vault);
    assert_eq!(last.get("/photos"), Some(&Some(b"a file now".to_vec())));
    assert!(!last.contains_key("/keep"));
    assert_eq!(tree(&read_only(&store)), last);
}

#[test]
fn a_device_that_was_away_does_not_bring_deleted_entries_back() {
    let (store, state) = create();
    let (phone, tablet) = (MemoryState::new(), MemoryState::new());
    let mut mac = open(&store, &state);
    put(&mut mac, Id::ROOT, "a", b"1");
    put(&mut mac, Id::ROOT, "b", b"2");
    // Both devices have written: each holds a view of its own with `a` in it.
    put(&mut open(&store, &phone), Id::ROOT, "p", b"p");
    put(&mut open(&store, &tablet), Id::ROOT, "t", b"t");
    mac.refresh().unwrap();
    mac.remove(mac.resolve("/a").unwrap()).unwrap();
    assert!(purge(&mut mac) >= 1);
    let expected = paths(&mac);
    assert_eq!(expected, ["/b", "/p", "/t"]);
    // The phone returns right after; its own view (with `a`) is not read again.
    let mut phone_vault = open(&store, &phone);
    assert_eq!(paths(&phone_vault), expected);
    assert_eq!(phone_vault.deletions().unwrap().deleted, 0);
    assert!(phone_vault.is_complete(), "{:?}", phone_vault.issues());
    put(&mut phone_vault, Id::ROOT, "c", b"3");
    // A plain reclaim follows, made by the phone. The tablet returns only now: two plans
    // later, its old view still stays out.
    reclaim(&mut phone_vault);
    let mut tablet_vault = open(&store, &tablet);
    assert_eq!(paths(&tablet_vault), ["/b", "/c", "/p", "/t"]);
    put(&mut tablet_vault, Id::ROOT, "d", b"4");
    mac.refresh().unwrap();
    assert_eq!(tree(&mac), tree(&tablet_vault));
    assert_eq!(tree(&read_only(&store)), tree(&tablet_vault));
    // Another purge, made by the tablet, leaves the same files and no deletion record.
    purge(&mut tablet_vault);
    assert_eq!(tablet_vault.deletions().unwrap().deleted, 0);
    assert_eq!(paths(&tablet_vault), ["/b", "/c", "/d", "/p", "/t"]);
    mac.refresh().unwrap();
    assert_eq!(tree(&mac), tree(&tablet_vault));
}

/// One point at which a change on the phone was cut off, in a vault of its own that the Mac
/// and the phone both write to; `change` is what the phone tried.
struct Cut {
    fault: u64,
    store: Arc<dyn ObjectStore>,
    mac: Vault,
    phone: Arc<MemoryState>,
}

fn cuts(prepare: impl Fn(&mut Vault), change: impl Fn(&mut Vault) -> crymovault::Result<()>) -> Vec<Cut> {
    let mut cuts = Vec::new();
    for fault in 1..60 {
        let (store, state) = create();
        let phone = MemoryState::new();
        let mut mac = open(&store, &state);
        prepare(&mut mac);
        put(&mut open(&store, &phone), Id::ROOT, "p", b"p");
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), fault, Fault::Lost));
        let Ok(mut vault) = try_open(&flaky, &phone, Access::Write) else { continue };
        if change(&mut vault).is_ok() {
            break;
        }
        drop(vault);
        mac.refresh().unwrap();
        cuts.push(Cut { fault, store, mac, phone });
    }
    assert!(!cuts.is_empty());
    cuts
}

#[test]
fn a_change_never_published_to_an_entry_deleted_since_is_not_applied() {
    let prepare = |mac: &mut Vault| {
        put(mac, Id::ROOT, "doc", b"old");
    };
    // The phone renames the file; the commit does not get out.
    let rename = |phone: &mut Vault| phone.rename(phone.resolve("/doc")?, Id::ROOT, "renamed");
    for mut cut in cuts(prepare, rename) {
        let fault = cut.fault;
        // Whatever the phone got out, the Mac deletes the file and removes the record.
        for name in ["/doc", "/renamed"] {
            if let Ok(node) = cut.mac.resolve(name) {
                cut.mac.remove(node).unwrap();
            }
        }
        purge(&mut cut.mac);
        assert_eq!(paths(&cut.mac), ["/p"], "fault {fault}");
        let phone = open(&cut.store, &cut.phone);
        assert_eq!(paths(&phone), ["/p"], "fault {fault}: the deletion stands");
        assert!(phone.is_complete(), "fault {fault}: {:?}", phone.issues());
        assert_eq!(phone.deletions().unwrap().deleted, 0, "fault {fault}");
        assert!(phone.drafts().unwrap().is_empty(), "fault {fault}: a rename holds no content");
        assert_eq!(paths(&read_only(&cut.store)), ["/p"], "fault {fault}");
    }
}

#[test]
fn content_written_for_an_entry_deleted_since_is_kept_as_a_draft() {
    let prepare = |mac: &mut Vault| {
        put(mac, Id::ROOT, "doc", b"old");
    };
    let replace = |phone: &mut Vault| phone.put_file(Id::ROOT, "doc", 3, &b"new"[..]).map(|_| ());
    let mut kept = 0;
    for mut cut in cuts(prepare, replace) {
        let fault = cut.fault;
        let Ok(node) = cut.mac.resolve("/doc") else { continue };
        // The Mac may see the phone's version or not; it deletes the file either way.
        cut.mac.remove(node).unwrap();
        purge(&mut cut.mac);
        let phone = open(&cut.store, &cut.phone);
        assert!(phone.is_complete(), "fault {fault}: {:?}", phone.issues());
        assert_eq!(paths(&read_only(&cut.store)), paths(&phone), "fault {fault}");
        // At most the phone's own registration of its upload is listed, unfinished: the
        // deleted file does not come back with content.
        assert!(tree(&phone).get("/doc").is_none_or(Option::is_none), "fault {fault}: {:?}", tree(&phone));
        for draft in phone.drafts().unwrap() {
            kept += 1;
            assert_eq!((draft.name.as_str(), draft.size), ("doc", 3), "fault {fault}");
        }
    }
    assert!(kept > 0, "some cut leaves the new content unpublished");
}

#[test]
fn an_entry_created_under_a_directory_deleted_since_is_not_added() {
    let prepare = |mac: &mut Vault| {
        mac.mkdir(Id::ROOT, "dir").unwrap();
    };
    let create = |phone: &mut Vault| {
        let dir = phone.resolve("/dir")?;
        let sub = phone.mkdir(dir, "sub")?;
        phone.mkdir(sub, "deeper").map(|_| ())
    };
    let mut removed = 0;
    for mut cut in cuts(prepare, create) {
        let fault = cut.fault;
        // The directory can be deleted with its record only while the Mac sees it empty.
        if paths(&cut.mac) != ["/dir", "/p"] {
            continue;
        }
        cut.mac.remove(cut.mac.resolve("/dir").unwrap()).unwrap();
        removed += purge(&mut cut.mac);
        let phone = open(&cut.store, &cut.phone);
        assert_eq!(paths(&phone), ["/p"], "fault {fault}");
        assert!(phone.is_complete(), "fault {fault}: {:?}", phone.issues());
        assert_eq!(phone.places().unwrap().len(), paths(&phone).len(), "fault {fault}: nothing is left unlisted");
        assert_eq!(paths(&read_only(&cut.store)), ["/p"], "fault {fault}");
    }
    assert!(removed > 0);
}

#[test]
fn an_upload_cut_off_before_a_purge_is_finished_after_it() {
    let prepare = |mac: &mut Vault| {
        put(mac, Id::ROOT, "a", b"1");
    };
    let upload = |phone: &mut Vault| phone.put_file(Id::ROOT, "offline", 3, &b"off"[..]).map(|_| ());
    let mut finished = 0;
    for mut cut in cuts(prepare, upload) {
        let fault = cut.fault;
        cut.mac.remove(cut.mac.resolve("/a").unwrap()).unwrap();
        purge(&mut cut.mac);
        let phone = open(&cut.store, &cut.phone);
        assert!(phone.is_complete(), "fault {fault}: {:?}", phone.issues());
        assert!(phone.drafts().unwrap().is_empty(), "fault {fault}: one generation behind");
        let shown = tree(&phone);
        assert_eq!(tree(&read_only(&cut.store)), shown, "fault {fault}");
        assert!(!shown.contains_key("/a"), "fault {fault}");
        if shown.get("/offline") == Some(&Some(b"off".to_vec())) {
            finished += 1;
        }
    }
    assert!(finished > 1, "the saved commit of a finished upload is published on the origin");
}

#[test]
fn a_purge_that_stops_anywhere_leaves_a_vault_every_device_reads_alike() {
    let mut stopped = 0;
    for fault in 1..200 {
        let (store, state) = create();
        let phone = MemoryState::new();
        let mut mac = open(&store, &state);
        let dir = mac.mkdir(Id::ROOT, "dir").unwrap();
        for i in 0..40 {
            put(&mut mac, dir, &format!("{i:02}"), &[i as u8; 64]);
        }
        put(&mut mac, Id::ROOT, "keep", b"kept");
        put(&mut open(&store, &phone), Id::ROOT, "p", b"p");
        mac.refresh().unwrap();
        mac.remove(dir).unwrap();
        let expected = tree(&mac);
        let consent = mac.reclaim_consent();
        drop(mac);
        // The Mac's run stops after `fault` writes.
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), fault, Fault::Lost));
        let outcome = try_open(&flaky, &state, Access::Write).and_then(|mut mac| mac.purge_deletions(Some(&consent)));
        let done = outcome.is_ok_and(|report| report.status == MaintenanceStatus::Reclaimed);
        if !done {
            stopped += 1;
        }
        // Whatever was written, every device shows the same files, all of them readable.
        let mut phone_vault = open(&store, &phone);
        assert_eq!(tree(&phone_vault), expected, "fault {fault}");
        assert_eq!(tree(&read_only(&store)), expected, "fault {fault}");
        put(&mut phone_vault, Id::ROOT, "after", b"x");
        // The Mac comes back and finishes; nothing deleted returns, nothing kept is lost.
        let mut mac = open(&store, &state);
        purge(&mut mac);
        assert_eq!(mac.deletions().unwrap().deleted, 0, "fault {fault}");
        let mut expected = expected;
        expected.insert("/after".to_string(), Some(b"x".to_vec()));
        assert_eq!(tree(&mac), expected, "fault {fault}");
        phone_vault.refresh().unwrap();
        assert_eq!(tree(&phone_vault), expected, "fault {fault}");
        assert_eq!(tree(&read_only(&store)), expected, "fault {fault}");
        if done {
            break;
        }
    }
    assert!(stopped > 10, "the run was cut at many points");
}

#[test]
fn two_devices_purging_at_once_agree_on_one_plan() {
    let (store, state) = create();
    let phone = MemoryState::new();
    let mut mac = open(&store, &state);
    put(&mut mac, Id::ROOT, "a", b"1");
    put(&mut mac, Id::ROOT, "b", b"2");
    let mut phone_vault = open(&store, &phone);
    put(&mut phone_vault, Id::ROOT, "p", b"p");
    mac.refresh().unwrap();
    mac.remove(mac.resolve("/a").unwrap()).unwrap();
    phone_vault.refresh().unwrap();
    // Both have agreed to the writers they see; the phone runs second, on the Mac's plan.
    let (mac_consent, phone_consent) = (mac.reclaim_consent(), phone_vault.reclaim_consent());
    assert!(mac.purge_deletions(Some(&mac_consent)).unwrap().purged >= 1);
    let second = phone_vault.purge_deletions(Some(&phone_consent)).unwrap();
    assert_ne!(second.status, MaintenanceStatus::Incomplete);
    phone_vault.refresh().unwrap();
    mac.refresh().unwrap();
    assert_eq!(paths(&mac), ["/b", "/p"]);
    assert_eq!(tree(&phone_vault), tree(&mac));
    assert_eq!(phone_vault.deletions().unwrap().deleted, 0);
}
