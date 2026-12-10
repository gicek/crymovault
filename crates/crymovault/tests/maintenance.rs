//! Maintenance reclaims what no current view needs, with no other device's help
//! (docs/FORMAT.md, maintenance).

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::{Arc, Mutex};

use crymovault::store::ObjectInfo;
use crymovault::{Access, DeviceState, DirParent, MaintenanceStatus, MemoryState, Splice, StateFile, Vault};
use crymovault::{
    Error, Fault, FaultStore, Id, KdfParams, LaggingStore, LocalStore, ManualClock, MemStore, ObjectStore, Result,
    Secret, Upload, VaultConfig,
};

/// Hides chosen paths from listing and reading, as a sync client that has not yet delivered
/// another device's objects would. Listings stay complete for the rest.
struct Hiding {
    inner: Arc<dyn ObjectStore>,
    hidden: Mutex<BTreeSet<String>>,
}
impl Hiding {
    fn new(inner: Arc<dyn ObjectStore>) -> Arc<Self> {
        Arc::new(Self { inner, hidden: Mutex::new(BTreeSet::new()) })
    }
    fn hide(&self, path: &str) {
        self.hidden.lock().unwrap().insert(path.to_owned());
    }
    fn unhide(&self, path: &str) {
        self.hidden.lock().unwrap().remove(path);
    }
    fn is_hidden(&self, path: &str) -> bool {
        self.hidden.lock().unwrap().contains(path)
    }
}
impl ObjectStore for Hiding {
    fn get(&self, path: &str) -> Result<Vec<u8>> {
        if self.is_hidden(path) {
            return Err(Error::NotFound(path.into()));
        }
        self.inner.get(path)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
        if self.is_hidden(path) {
            return Err(Error::NotFound(path.into()));
        }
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
    fn delete(&self, path: &str) -> Result<()> {
        self.inner.delete(path)
    }
    fn present(&self, path: &str) -> Result<bool> {
        if self.is_hidden(path) {
            return Ok(false);
        }
        self.inner.present(path)
    }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>> {
        Ok(self.inner.list(prefix)?.into_iter().filter(|info| !self.is_hidden(&info.path)).collect())
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectInfo>> {
        Ok(self.inner.list_bounded(prefix, limit)?.into_iter().filter(|info| !self.is_hidden(&info.path)).collect())
    }
    fn consistent_listing(&self) -> bool {
        true
    }
}

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, Access::Write).unwrap()
}

/// Reclaims with the user's consent to the writers seen now (with other writers in the vault,
/// reclaiming waits for it); the same as `maintain(true)` for a lone writer.
fn reclaim(vault: &mut Vault) -> crymovault::Result<crymovault::MaintenanceReport> {
    vault.refresh()?;
    let consent = vault.reclaim_consent();
    vault.maintain_with_consent(&consent)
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
fn create() -> (Arc<MemStore>, Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let inner = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = inner.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (inner, store, state)
}
fn put(vault: &mut Vault, name: &str, body: &[u8]) {
    vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap();
}
fn read(vault: &Vault, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(vault.resolve(path).unwrap()).unwrap().read_to_end(&mut out).unwrap();
    out
}
/// Every path with its content, for comparing what devices show.
fn contents(vault: &Vault) -> Vec<(String, Vec<u8>)> {
    fn walk(vault: &Vault, dir: Id, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
        for item in vault.list(dir).unwrap() {
            let path = format!("{prefix}/{}", item.name);
            match item.kind {
                crymovault::Kind::Dir => walk(vault, item.id, &path, out),
                crymovault::Kind::File if item.incomplete => out.push((path, b"<incomplete>".to_vec())),
                crymovault::Kind::Symlink => out.push((path, vault.read_link(item.id).unwrap().into_bytes())),
                crymovault::Kind::File => {
                    let mut body = Vec::new();
                    vault.open_file(item.id).unwrap().read_to_end(&mut body).unwrap();
                    out.push((path, body));
                }
                other => out.push((path, format!("<{other:?}>").into_bytes())),
            }
        }
    }
    let mut out = Vec::new();
    walk(vault, Id::ROOT, "", &mut out);
    out
}
fn objects(store: &MemStore) -> usize {
    store.snapshot().keys().filter(|path| path.starts_with("o/") || path.starts_with("b/")).count()
}

#[test]
fn reclaiming_removes_what_replacements_and_deletions_left_and_keeps_everything_shown() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    for round in 0..5 {
        put(&mut vault, "doc", format!("version {round}").as_bytes());
        put(&mut vault, &format!("temp {round}"), b"t");
    }
    for round in 0..5 {
        vault.remove(vault.resolve(&format!("temp {round}")).unwrap()).unwrap();
    }
    let before = contents(&read_only(&store));
    let audit = vault.maintain(false).unwrap();
    assert_eq!(audit.status, MaintenanceStatus::Audited);
    assert!(audit.objects > 0, "{audit:?}");
    let objects_before = objects(&inner);
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    assert_eq!(report.deleted, report.objects);
    assert!(objects(&inner) < objects_before);
    // Everything shown is still there, on every device.
    assert_eq!(contents(&read_only(&store)), before);
    assert_eq!(contents(&open(&store, &state)), before);
    // What is left unreachable is only what maintenance's own commit (announcing the
    // generation) replaced: a few pages, reclaimed by the next run, never accumulating.
    let mut vault = open(&store, &state);
    let again = vault.maintain(false).unwrap();
    assert_eq!(again.status, MaintenanceStatus::Audited);
    assert!(again.objects <= 4, "{again:?}");
    // Run after run, storage stays bounded: each run's own commit and the log nodes it merges
    // are reclaimed by a later run (the count varies with the log's shape, never trends up).
    let mut counts = Vec::new();
    for _ in 0..20 {
        vault.maintain(true).unwrap();
        counts.push(objects(&inner));
    }
    assert!(counts[10..].iter().max() <= counts[..10].iter().max(), "{counts:?}");
    assert_eq!(contents(&read_only(&store)), before);
    assert!(read_only(&store).is_complete());
}

#[test]
fn reclaiming_on_a_real_local_store_removes_the_unreferenced_objects_and_keeps_the_rest() {
    // On real storage the reclaim handshake and the "reclaimed, refresh" signal depend on a
    // missing object erroring with its full path, not a bare basename.
    let temp = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalStore::new(temp.path().join("vault")).with_consistent_listing());
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    for round in 0..5 {
        put(&mut vault, "doc", format!("version {round}").as_bytes());
        put(&mut vault, &format!("temp {round}"), b"t");
    }
    for round in 0..5 {
        vault.remove(vault.resolve(&format!("temp {round}")).unwrap()).unwrap();
    }
    let count = |prefix: &str| store.list(prefix).unwrap().len();
    let before = count("o/") + count("b/");
    // A session reading a to-be-reclaimed object is told to refresh, not handed a wrong error.
    let mut session = read_only(&store);
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Reclaimed);
    assert!(count("o/") + count("b/") < before);
    let doc = session.resolve("doc").unwrap();
    let stale = session.open_file(doc).and_then(|mut file| {
        let mut out = Vec::new();
        file.read_to_end(&mut out).map_err(Error::from).map(|_| out)
    });
    if let Err(error) = &stale {
        assert_eq!(*error, Error::StaleVersion, "a reclaimed page reads as stale");
    }
    session.refresh().unwrap();
    assert_eq!(read(&session, "doc"), b"version 4");
    assert!(read_only(&store).is_complete());
    assert_eq!(read(&open(&store, &state), "doc"), b"version 4");
}

#[test]
fn a_writer_transiently_hidden_from_a_reclaimer_is_never_reclaimed_away() {
    // The Mac created the vault; the phone joined and wrote its own file.
    let base = Arc::new(MemStore::new(clock()));
    let hiding = Hiding::new(base.clone());
    let store: Arc<dyn ObjectStore> = hiding.clone();
    let mac = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), mac.clone(), DeviceState::new())
        .unwrap();
    put(&mut open(&store, &mac), "mac-file", b"m");
    let phone = MemoryState::new();
    put(&mut open(&store, &phone), "phone-file", b"p");
    // The Mac has now seen the phone (its anchors name it), then the phone's control slots are
    // hidden, as a sync client that has not finished delivering them would.
    let before = contents(&read_only(&store));
    let mut mac_vault = open(&store, &mac);
    for slot in base.snapshot().keys().filter(|path| path.starts_with("c/")) {
        if base.get(slot).is_ok() {
            // Hide the phone's slots: the ones the Mac's own writer does not own.
            hiding.hide(slot);
        }
    }
    // With the phone unreadable, maintenance refuses to plan rather than delete its data.
    let report = mac_vault.maintain(true).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Incomplete, "a hidden writer blocks reclaiming");
    // The phone's file and blocks are untouched: once visible again, everything is intact.
    for slot in base.snapshot().keys().filter(|path| path.starts_with("c/")).cloned().collect::<Vec<_>>() {
        hiding.hidden.lock().unwrap().remove(&slot);
    }
    for vault in [read_only(&store), open(&store, &phone), open(&store, &mac)] {
        assert_eq!(contents(&vault), before);
        assert!(vault.is_complete(), "{:?}", vault.issues());
    }
}

#[test]
fn a_planner_that_stopped_after_its_marker_does_not_block_uploads_for_good() {
    // Something to reclaim, and a reclaimer that dies right after creating its marker.
    let (inner, store, mac) = create();
    let mut vault = open(&store, &mac);
    put(&mut vault, "a.txt", b"one");
    put(&mut vault, "a.txt", b"two");
    let before = contents(&read_only(&store));
    let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), 1, Fault::Lost));
    assert!(reclaim(&mut open(&flaky, &MemoryState::new())).is_err());
    let control = |suffix: &str| inner.snapshot().keys().filter(|k| k.starts_with("g/") && k.ends_with(suffix)).count();
    assert_eq!(control(".plan"), 0, "the plan was never written");
    assert!(control("") >= 1, "the marker was");
    // A writer's next upload registers, sees the newer generation, finds no plan. Rather than
    // waiting for a planner that will never come, a device whose listings are complete writes
    // the plan itself and goes on; the upload succeeds in one call.
    put(&mut vault, "b.txt", b"three");
    assert_eq!(control(".plan"), 1, "the writer planned generation 1 itself");
    assert_eq!(read(&vault, "b.txt"), b"three");
    // Any device can now finish the reclaim, and nothing shown is lost.
    let other = MemoryState::new();
    let report = reclaim(&mut open(&store, &other)).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    let mut expected = before;
    expected.push(("/b.txt".into(), b"three".to_vec()));
    for vault in [read_only(&store), open(&store, &mac), open(&store, &other)] {
        assert_eq!(contents(&vault), expected);
        assert!(vault.is_complete(), "{:?}", vault.issues());
    }
}

/// Root listing names, sorted.
fn names(vault: &Vault) -> Vec<String> {
    let mut out: Vec<String> = vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    out.sort();
    out
}

/// A device that learned of a plan without publishing a commit that names its generation
/// (it planned the generation itself on refresh, or adopted a plan it found listed) must
/// still announce the generation before it deletes anything: readers learn of
/// generations from commits only, and without one they go on reading commits the plan set
/// aside, whose pages are gone.
#[test]
fn a_device_that_learned_of_a_plan_without_announcing_it_announces_before_it_deletes() {
    for planner_wrote_plan in [false, true] {
        // 1. C holds an old session; A replaces a file.
        let (inner, store, a) = create();
        put(&mut open(&store, &a), "doc", b"v1");
        let c = MemoryState::new();
        let mut c_session = open(&store, &c);
        put(&mut open(&store, &a), "doc", b"v2");
        let plans = || inner.snapshot().keys().filter(|k| k.starts_with("g/") && k.ends_with(".plan")).count();
        // 2. A's reclaim stops after its marker, or right after its plan: before announcing.
        let mut allowed = 1;
        loop {
            let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), allowed, Fault::Lost));
            let copy = MemoryState::new();
            copy.save(&a.saved().unwrap()).unwrap();
            assert!(open(&flaky, &copy).maintain(true).is_err(), "interrupted after {allowed} writes");
            if plans() == usize::from(planner_wrote_plan) {
                break;
            }
            assert_eq!(plans(), 0, "the plan is written once, last");
            allowed += 1;
        }
        // 3. B makes a folder (no upload, so nothing forces a commit naming the generation),
        //    learns of the generation on refresh, then reclaims.
        let b = MemoryState::new();
        let mut b_vault = open(&store, &b);
        b_vault.mkdir(Id::ROOT, "from-b").unwrap();
        b_vault.refresh().unwrap();
        assert_eq!(plans(), 1, "B knows the plan (made or adopted)");
        let report = b_vault.maintain(true).unwrap();
        assert_eq!(report.status, MaintenanceStatus::Reclaimed);
        assert!(report.deleted > 0);
        // 4. C writes on its old session.
        c_session.mkdir(Id::ROOT, "from-c").unwrap();
        // 5. A fresh reader sees every writer and opens every file it lists. C's commit on the
        //    set-aside view is never read: C republished its folder on the plan's view as soon
        //    as its commit found the newer generation.
        let reader = read_only(&store);
        assert!(reader.is_complete(), "plan written: {planner_wrote_plan}: {:?}", reader.issues());
        assert_eq!(read(&reader, "doc"), b"v2", "plan written: {planner_wrote_plan}");
        assert_eq!(names(&reader), ["doc", "from-b", "from-c"], "plan written: {planner_wrote_plan}");
        c_session.refresh().unwrap();
        for vault in [read_only(&store), open(&store, &a), open(&store, &b), c_session] {
            assert!(vault.is_complete(), "{:?}", vault.issues());
            assert_eq!(names(&vault), ["doc", "from-b", "from-c"], "plan written: {planner_wrote_plan}");
            assert_eq!(read(&vault, "doc"), b"v2");
        }
    }
}

#[test]
fn storage_without_complete_listings_is_never_reclaimed() {
    let inner = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = Arc::new(LaggingStore::new(inner.clone()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    put(&mut vault, "a", b"1");
    put(&mut vault, "a", b"2");
    let before = inner.snapshot().len();
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Unsupported);
    assert_eq!(inner.snapshot().len(), before);
}

#[test]
fn an_interrupted_uploads_blocks_are_kept_until_the_user_deletes_it() {
    let blocks = |store: &MemStore| store.snapshot().keys().filter(|path| path.starts_with("b/")).count();
    let size = 3 * (crymovault::block::CAPACITY as u64);
    // The phone's connection drops partway through the blocks: find a point where some blocks
    // landed and the upload did not finish.
    let mut found = None;
    for allowed in 1..200 {
        let (inner, store, state) = create();
        let phone = MemoryState::new();
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), allowed, Fault::Lost));
        let mut phone_vault = open(&flaky, &phone);
        if phone_vault.put_file(Id::ROOT, "movie", size, std::io::repeat(7).take(size)).is_ok() {
            break;
        }
        let shown = read_only(&store).list(Id::ROOT).unwrap();
        if blocks(&inner) >= 1 && shown.iter().any(|item| item.name == "movie" && item.incomplete) {
            found = Some((inner, store, state));
            break;
        }
    }
    let (inner, store, state) = found.expect("an upload stopped with blocks written");
    let written = blocks(&inner);
    let mut vault = open(&store, &state);
    assert_eq!(reclaim(&mut vault).unwrap().status, MaintenanceStatus::Reclaimed);
    assert_eq!(blocks(&inner), written, "the upload in progress keeps its blocks");
    // The user deletes the incomplete file; the next maintenance frees its blocks.
    let mut vault = open(&store, &state);
    vault.remove(vault.resolve("movie").unwrap()).unwrap();
    reclaim(&mut vault).unwrap();
    assert_eq!(blocks(&inner), 0);
}

#[test]
fn a_device_that_writes_on_a_view_older_than_a_reclaim_keeps_its_change() {
    let (_inner, store, state) = create();
    let phone = MemoryState::new();
    let mut vault = open(&store, &state);
    put(&mut vault, "shared", b"0");
    // The phone opens now and writes later, after the Mac replaced files and reclaimed.
    let mut phone_vault = open(&store, &phone);
    put(&mut vault, "shared", b"1");
    put(&mut vault, "other", b"o");
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Reclaimed);
    put(&mut phone_vault, "from phone", b"p");
    // Its commit was built on a view the plan did not keep: readers use the plan's head for it
    // until it publishes again, which it does on its next open.
    drop(phone_vault);
    let phone_vault = open(&store, &phone);
    for vault in [read_only(&store), phone_vault, open(&store, &state)] {
        assert_eq!(read(&vault, "from phone"), b"p");
        assert_eq!(read(&vault, "shared"), b"1");
        assert!(vault.is_complete(), "{:?}", vault.issues());
    }
}

#[test]
fn a_pending_commit_whose_base_was_reclaimed_is_published_again_from_its_changes() {
    // The phone's connection drops at every point of its write in turn.
    let mut whole = 0;
    for allowed in 0.. {
        let (_inner, store, state) = create();
        let phone = MemoryState::new();
        let mut vault = open(&store, &state);
        put(&mut vault, "a", b"1");
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), allowed, Fault::Lost));
        let mut phone_vault = open(&flaky, &phone);
        if phone_vault.put_file(Id::ROOT, "offline", 3, &b"off"[..]).is_ok() {
            break;
        }
        drop(phone_vault);
        // Meanwhile the Mac changes things and reclaims.
        put(&mut vault, "a", b"2");
        vault.maintain(true).unwrap();
        // The phone comes back: what it saved is published again, and every device agrees.
        let phone_vault = open(&store, &phone);
        let status = phone_vault.save_status().unwrap();
        assert!(!status.pending && status.drafts == 0, "fault after {allowed} writes: {status:?}");
        let shown = contents(&phone_vault);
        for vault in [read_only(&store), open(&store, &state)] {
            assert_eq!(read(&vault, "a"), b"2", "fault after {allowed} writes");
            assert!(vault.is_complete(), "fault after {allowed} writes: {:?}", vault.issues());
            assert_eq!(contents(&vault), shown, "fault after {allowed} writes");
        }
        if shown.contains(&("/offline".to_string(), b"off".to_vec())) {
            whole += 1;
        }
    }
    // Where the blocks were written and only the commit was lost, the file arrives whole.
    assert!(whole > 0);
}

#[test]
fn a_session_on_a_reclaimed_view_is_told_to_refresh() {
    let (_inner, store, state) = create();
    let mut vault = open(&store, &state);
    let dir = vault.mkdir(Id::ROOT, "photos").unwrap();
    let uploads: Vec<Upload> = (0..200)
        .map(|i| Upload {
            thumbnail: None,
            attrs: crymovault::UploadAttrs::default(),
            name: format!("{i:03}"),
            size: 1,
            reader: Box::new(&b"x"[..]),
        })
        .collect();
    vault.put_files(dir, uploads).unwrap();
    let mut session = read_only(&store);
    // Everything in the folder is replaced, then reclaimed: the session's pages are gone.
    let uploads: Vec<Upload> = (0..200)
        .map(|i| Upload {
            thumbnail: None,
            attrs: crymovault::UploadAttrs::default(),
            name: format!("{i:03}"),
            size: 1,
            reader: Box::new(&b"y"[..]),
        })
        .collect();
    vault.put_files(dir, uploads).unwrap();
    vault.maintain(true).unwrap();
    // Whichever read first meets a reclaimed page or block says so; nothing wrong is ever
    // returned. (With 32 KiB pages the folder's pages may still be in the session's memory, so
    // it can be the content read that finds its block gone.)
    let attempt = session
        .resolve("photos/007")
        .and_then(|file| session.open_file(file))
        .and_then(|mut reader| reader.read_at(0, 1));
    assert!(matches!(attempt, Err(Error::StaleVersion)), "{attempt:?}");
    session.refresh().unwrap();
    assert_eq!(read(&session, "photos/007"), b"y");
}

#[test]
fn a_device_whose_trusted_history_was_reclaimed_still_opens() {
    let (_inner, store, state) = create();
    let laptop = MemoryState::new();
    let mut vault = open(&store, &state);
    put(&mut vault, "a", b"0");
    // The laptop opens once (remembering the Mac's history), then stays away a long time.
    drop(open(&store, &laptop));
    for round in 0..40 {
        put(&mut vault, "a", format!("{round}").as_bytes());
    }
    vault.maintain(true).unwrap();
    let laptop_vault = open(&store, &laptop);
    assert!(laptop_vault.is_complete(), "{:?}", laptop_vault.issues());
    assert_eq!(read(&laptop_vault, "a"), b"39");
}

#[test]
fn devices_writing_on_stale_views_while_others_reclaim_lose_nothing() {
    for seed in 1..=8u64 {
        let mut random = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut below = |n: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random % n as u64) as usize
        };
        let (inner, store, first) = create();
        let states = [first, MemoryState::new(), MemoryState::new()];
        // Sessions stay open across other devices' writes and reclaims: their views go stale.
        let mut sessions: Vec<Vault> = states.iter().map(|state| open(&store, state)).collect();
        // What each device's own files hold: every device writes and deletes only its own.
        let mut expected: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
        for step in 0..60 {
            let d = below(3);
            match below(6) {
                0 | 1 => {
                    let name = format!("d{d}-{}", below(6));
                    let body = format!("{seed}-{step}").into_bytes();
                    put(&mut sessions[d], &name, &body);
                    expected.insert(name, body);
                }
                2 => {
                    let mine: Vec<String> =
                        expected.keys().filter(|name| name.starts_with(&format!("d{d}-"))).cloned().collect();
                    if !mine.is_empty() {
                        let name = &mine[below(mine.len())];
                        // The session may be stale: it finds the name in its own view.
                        let id = sessions[d].resolve(name).or_else(|_| {
                            sessions[d].refresh().unwrap();
                            sessions[d].resolve(name)
                        });
                        sessions[d].remove(id.unwrap()).unwrap();
                        expected.remove(name);
                    }
                }
                3 => {
                    let report = reclaim(&mut sessions[d]).unwrap();
                    assert!(
                        matches!(report.status, MaintenanceStatus::Reclaimed | MaintenanceStatus::Incomplete),
                        "{report:?}"
                    );
                }
                4 => sessions[d] = open(&store, &states[d]),
                _ => {}
            }
        }
        // Every device opens again (publishing whatever is unconfirmed), one more reclaim, and
        // then every device shows exactly every file, readable.
        for state in &states {
            drop(open(&store, state));
        }
        reclaim(&mut open(&store, &states[0])).unwrap();
        let expected: Vec<(String, Vec<u8>)> =
            expected.into_iter().map(|(name, body)| (format!("/{name}"), body)).collect();
        for vault in [read_only(&store), open(&store, &states[1]), open(&store, &states[2])] {
            assert_eq!(contents(&vault), expected, "seed {seed}");
            assert!(vault.is_complete(), "seed {seed}: {:?}", vault.issues());
        }
        assert!(objects(&inner) > 0);
    }
}

#[test]
fn two_devices_reclaiming_at_once_agree_and_lose_nothing() {
    let (_inner, store, first) = create();
    let second = MemoryState::new();
    let mut vault = open(&store, &first);
    for round in 0..20 {
        put(&mut vault, &format!("f{}", round % 7), format!("{round}").as_bytes());
    }
    let before = contents(&read_only(&store));
    let mut a = open(&store, &first);
    let mut b = open(&store, &second);
    let (ra, rb) = std::thread::scope(|scope| {
        let ta = scope.spawn(|| a.maintain(true));
        let tb = scope.spawn(|| b.maintain(true));
        (ta.join().unwrap(), tb.join().unwrap())
    });
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert!(ra.status == MaintenanceStatus::Reclaimed || rb.status == MaintenanceStatus::Reclaimed, "{ra:?} {rb:?}");
    for vault in [read_only(&store), open(&store, &first), open(&store, &second)] {
        assert_eq!(contents(&vault), before);
        assert!(vault.is_complete(), "{:?}", vault.issues());
    }
}

#[test]
fn a_conflict_copy_kept_on_a_stale_view_never_comes_back_without_its_content() {
    let (_inner, store, mac) = create();
    let phone = MemoryState::new();
    open(&store, &mac).put_file(Id::ROOT, "f", 1, &b"0"[..]).unwrap();
    // Both change the file without seeing each other: a conflict copy.
    let mut mac_vault = open(&store, &mac);
    let mut phone_vault = open(&store, &phone);
    put(&mut mac_vault, "f", b"mac");
    put(&mut phone_vault, "f", b"phone");
    // The Mac reads both versions (its session caches their layouts), then the phone deletes
    // the file and its copy and reclaims: every block of both versions is gone.
    let mut mac_vault = open(&store, &mac);
    let copy = mac_vault.list(Id::ROOT).unwrap().into_iter().find(|item| item.name != "f").unwrap();
    assert_eq!(contents(&mac_vault).len(), 2);
    let mut phone_vault = open(&store, &phone);
    // Deleting a conflicted file settles it first (the copy becomes a file of its own), so
    // delete until nothing is left.
    while let Some(item) = phone_vault.list(Id::ROOT).unwrap().into_iter().next() {
        phone_vault.remove(item.id).unwrap();
    }
    // A later generation must not forget the evidence for blocks already deleted.
    for _ in 0..3 {
        phone_vault.maintain(true).unwrap();
    }
    assert!(read_only(&store).list(Id::ROOT).unwrap().is_empty());
    // On its stale view the Mac keeps the copy as a file of its own: a change made on blocks
    // that no longer exist. Rebased, it is left out (the deletion came first), never shown
    // without content.
    mac_vault.rename(copy.id, Id::ROOT, "kept").unwrap();
    drop(mac_vault);
    for vault in [open(&store, &mac), read_only(&store), open(&store, &phone)] {
        let shown = contents(&vault);
        assert!(shown.iter().all(|(_, body)| !body.is_empty()), "{shown:?}");
        assert!(vault.is_complete(), "{:?}", vault.issues());
    }
}

#[test]
fn maintenance_interrupted_at_any_write_loses_nothing_and_any_device_finishes_it() {
    for previous_generation in [false, true] {
        // A vault with plenty to reclaim.
        let (inner, store, mac) = create();
        let mut vault = open(&store, &mac);
        for round in 0..6 {
            put(&mut vault, &format!("f{}", round % 3), format!("{round}").as_bytes());
        }
        vault.remove(vault.resolve("f2").unwrap()).unwrap();
        if previous_generation {
            reclaim(&mut vault).unwrap();
            put(&mut vault, "f0", b"next");
            put(&mut vault, "f0", b"newest");
        }
        let before = contents(&read_only(&store));
        let snapshot = inner.snapshot();
        let mac_state = mac.saved().unwrap();
        let mut interrupted = 0;
        for allowed in 0..400u64 {
            // A fresh copy of the same vault for each interruption point.
            let copy = Arc::new(MemStore::new(clock()));
            for (path, bytes) in &snapshot {
                copy.put(path, bytes).unwrap();
            }
            let store: Arc<dyn ObjectStore> = copy.clone();
            let state = MemoryState::new();
            state.save(&mac_state).unwrap();
            let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), allowed, Fault::Lost));
            let result = Vault::unlock(
                flaky,
                clock(),
                &Secret::Password(PW),
                config(),
                state.clone(),
                mac_state.clone(),
                Access::Write,
            )
            .and_then(|mut vault| reclaim(&mut vault));
            if result.is_ok() {
                break;
            }
            interrupted += 1;
            // Whatever was done, every view is intact.
            assert_eq!(contents(&read_only(&store)), before, "interrupted after {allowed} writes");
            // Another device finishes (or redoes) the work.
            let other = MemoryState::new();
            let report = reclaim(&mut open(&store, &other)).unwrap();
            assert_eq!(report.status, MaintenanceStatus::Reclaimed, "after {allowed}");
            for vault in [read_only(&store), open(&store, &other)] {
                assert_eq!(contents(&vault), before, "finished after {allowed}");
                assert!(vault.is_complete(), "after {allowed}: {:?}", vault.issues());
            }
            let audit = open(&store, &other).maintain(false).unwrap();
            assert!(audit.objects <= 8, "after {allowed}: {audit:?}");
        }
        assert!(interrupted > 10, "every step of maintenance was interrupted once: {interrupted}");
    }
}

/// Thresholds for [`Vault::maintain_if_due`] tests: only the named one can trip.
fn due_after(pages: u64, retired: u64, solo_blocks: u64) -> VaultConfig {
    VaultConfig {
        maintain_after_pages: pages,
        maintain_after_retired: retired,
        maintain_after_solo_blocks: solo_blocks,
        maintain_after_solo_bytes: u64::MAX,
        ..config()
    }
}
fn open_with(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, config: VaultConfig) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config, state.clone(), saved, Access::Write).unwrap()
}

#[test]
fn maintenance_runs_when_a_version_was_dropped_and_then_clears_its_counters() {
    let (inner, store, state) = create();
    let mut vault = open_with(&store, &state, due_after(u64::MAX, 1, u64::MAX));
    put(&mut vault, "doc", b"first");
    assert!(vault.maintain_if_due().unwrap().is_none(), "a new file drops no version");
    put(&mut vault, "doc", b"second");
    let before = objects(&inner);
    let report = vault.maintain_if_due().unwrap().expect("the replaced version is due");
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    assert!(objects(&inner) < before, "the first version's block and pages went");
    assert!(vault.maintain_if_due().unwrap().is_none(), "counters cleared by the run");
    // The counters survive reopening: dropped again, due again.
    drop(vault);
    let mut vault = open_with(&store, &state, due_after(u64::MAX, 1, u64::MAX));
    assert!(vault.maintain_if_due().unwrap().is_none());
    vault.remove(vault.resolve("doc").unwrap()).unwrap();
    assert!(vault.maintain_if_due().unwrap().is_some());
}

#[test]
fn maintenance_is_due_after_enough_pages_or_files_written_alone() {
    let (_, store, state) = create();
    let mut vault = open_with(&store, &state, due_after(4, u64::MAX, u64::MAX));
    vault.mkdir(Id::ROOT, "a").unwrap();
    // One small commit writes a few pages; a few commits cross four.
    let mut ran = false;
    for name in ["b", "c", "d"] {
        vault.mkdir(Id::ROOT, name).unwrap();
        ran |= vault.maintain_if_due().unwrap().is_some();
    }
    assert!(ran, "metadata-only commits pile up pages");
    // Files written on their own: each is a block of one file, which maintenance packs.
    let mut vault = open_with(&store, &state, due_after(u64::MAX, u64::MAX, 2));
    assert!(vault.maintain_if_due().unwrap().is_none());
    put(&mut vault, "tiny", b"t");
    assert!(vault.maintain_if_due().unwrap().is_none(), "one block of one file");
    put(&mut vault, "tiny2", b"t");
    assert!(vault.maintain_if_due().unwrap().is_some(), "two blocks of one file each");
}

#[test]
fn maintenance_due_on_storage_without_complete_listings_does_nothing() {
    let inner = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = Arc::new(LaggingStore::new(inner.clone()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open_with(&store, &state, due_after(1, 1, 1));
    put(&mut vault, "a", b"1");
    put(&mut vault, "a", b"2");
    let before = inner.snapshot().len();
    assert!(vault.maintain_if_due().unwrap().is_none());
    assert_eq!(inner.snapshot().len(), before);
}

#[test]
fn a_due_run_that_found_a_writer_incomplete_keeps_its_counters() {
    let base = Arc::new(MemStore::new(clock()));
    let hiding = Hiding::new(base.clone());
    let store: Arc<dyn ObjectStore> = hiding.clone();
    let mac = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), mac.clone(), DeviceState::new())
        .unwrap();
    put(&mut open(&store, &mac), "mac-file", b"m");
    let phone = MemoryState::new();
    put(&mut open(&store, &phone), "phone-file", b"p");
    let mut mac_vault = open_with(&store, &mac, due_after(u64::MAX, 1, u64::MAX));
    put(&mut mac_vault, "mac-file", b"m2");
    // Another writer: a due run waits for the user, at no cost and keeping the counters.
    let report = mac_vault.maintain_if_due().unwrap().expect("due");
    assert_eq!(report.status, MaintenanceStatus::NeedsConsent);
    for slot in base.snapshot().keys().filter(|path| path.starts_with("c/")) {
        hiding.hide(slot);
    }
    let consent = mac_vault.reclaim_consent();
    assert_eq!(mac_vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::Incomplete);
    for slot in base.snapshot().keys().filter(|path| path.starts_with("c/")).cloned().collect::<Vec<_>>() {
        hiding.hidden.lock().unwrap().remove(&slot);
    }
    let report = mac_vault.maintain_if_due().unwrap().expect("still due: nothing was reclaimed");
    assert_eq!(report.status, MaintenanceStatus::NeedsConsent);
    assert_eq!(reclaim(&mut mac_vault).unwrap().status, MaintenanceStatus::Reclaimed);
    assert!(mac_vault.maintain_if_due().unwrap().is_none());
}

fn blocks(store: &MemStore) -> usize {
    store.snapshot().keys().filter(|path| path.starts_with("b/")).count()
}
fn version_of(vault: &Vault, path: &str) -> crymovault::Versions {
    vault.content_version(vault.resolve(path).unwrap()).unwrap()
}

#[test]
fn compaction_rewrites_under_filled_blocks_into_one_and_reclaims_them() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    // Four uploads, one at a time: four blocks, each nearly empty.
    for n in 0..4 {
        put(&mut vault, &format!("f{n}"), format!("body {n}").repeat(100).as_bytes());
    }
    vault
        .set_attrs(&[crymovault::Attrs {
            node: vault.resolve("f1").unwrap(),
            mode: None,
            mtime_ns: Some(5_000_000),
            atime_ns: None,
            owner: None,
        }])
        .unwrap();
    assert_eq!(blocks(&inner), 4);
    let before = contents(&read_only(&store));
    let shown_time = vault.stat(vault.resolve("f1").unwrap()).unwrap().mtime_ms;
    let versions: Vec<_> = (0..4).map(|n| version_of(&vault, &format!("f{n}"))).collect();
    let audit = vault.maintain(false).unwrap();
    assert_eq!((audit.compacted_blocks, audit.compacted_bytes), (4, 4 * 600), "{audit:?}");
    assert_eq!(blocks(&inner), 4, "an audit moves nothing");
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    assert_eq!((report.compacted_blocks, report.compacted_bytes), (4, 4 * 600), "{report:?}");
    assert_eq!(blocks(&inner), 1, "four blocks' live bytes in one, the four reclaimed in the same run");
    for vault in [read_only(&store), open(&store, &state)] {
        assert_eq!(contents(&vault), before);
        assert!(vault.is_complete());
    }
    let vault = open(&store, &state);
    for (n, version) in versions.iter().enumerate() {
        assert_ne!(&version_of(&vault, &format!("f{n}")), version, "a relayout is a new version");
    }
    assert_eq!(vault.stat(vault.resolve("f1").unwrap()).unwrap().mtime_ms, shown_time, "the shown time stays");
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 4, "no incomplete or conflict copies appear");
    // Nothing else to compact: the one full-enough block stays.
    let mut vault = open(&store, &state);
    let again = vault.maintain(true).unwrap();
    assert_eq!(again.compacted_blocks, 0, "{again:?}");
    assert_eq!(blocks(&inner), 1);
}

#[test]
fn a_single_under_filled_block_is_left_alone() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    put(&mut vault, "only", b"tiny");
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 0, "moving one block into another frees nothing");
    assert_eq!(blocks(&inner), 1);
}

#[test]
fn compaction_moves_only_the_pieces_in_under_filled_blocks_and_bounds_each_run() {
    let (inner, store, state) = create();
    let mut vault = open_with(&store, &state, VaultConfig { compact_batch_blocks: 1, ..config() });
    // Four files of 3 MiB: four blocks at 37%. One block of output per run.
    let bodies: Vec<Vec<u8>> = (0..4u8).map(|n| vec![n + 1; 3 << 20]).collect();
    for (n, body) in bodies.iter().enumerate() {
        put(&mut vault, &format!("big{n}"), body);
    }
    assert_eq!(blocks(&inner), 4);
    let first = vault.maintain(true).unwrap();
    assert_eq!(first.compacted_blocks, 2, "two fit one block of output: {first:?}");
    assert_eq!(blocks(&inner), 3);
    let second = vault.maintain(true).unwrap();
    assert_eq!(second.compacted_blocks, 2, "{second:?}");
    assert_eq!(blocks(&inner), 2);
    let third = vault.maintain(true).unwrap();
    assert_eq!(third.compacted_blocks, 0, "both remaining blocks are 75% full: {third:?}");
    for (n, body) in bodies.iter().enumerate() {
        assert_eq!(&read(&vault, &format!("/big{n}")), body);
    }
    // A file spanning a full block and an under-filled one keeps the full block's piece.
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    let long = vec![7u8; crymovault::block::CAPACITY + 1000];
    put(&mut vault, "long", &long);
    put(&mut vault, "small", b"s");
    assert_eq!(blocks(&inner), 3);
    // The first block holds what its manifest room leaves; the rest is the tail.
    let plan = vault.open_read_only_file(vault.resolve("long").unwrap()).unwrap().read_plan().clone();
    let tail = plan.mappings.iter().map(|m| m.len).min().unwrap();
    assert!(tail > 1000 && tail < 8192, "{tail}");
    let report = vault.maintain(true).unwrap();
    assert_eq!((report.compacted_blocks, report.compacted_bytes), (2, tail + 1), "the tail and the small file");
    assert_eq!(blocks(&inner), 2);
    assert_eq!(read(&vault, "/long"), long);
    assert_eq!(read(&vault, "/small"), b"s");
}

#[test]
fn an_edit_made_from_the_origin_elsewhere_wins_over_compaction_without_a_conflict_copy() {
    let (inner, store, state) = create();
    let mut here = open(&store, &state);
    for n in 0..3 {
        put(&mut here, &format!("f{n}"), format!("v{n}").as_bytes());
    }
    // A session elsewhere still shows the versions before compaction.
    let other_state = MemoryState::new();
    let mut elsewhere = open(&store, &other_state);
    assert_eq!(read(&elsewhere, "/f1"), b"v1");
    let report = here.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 3);
    // It replaces f1 and deletes f2 from what it saw, without refreshing.
    put(&mut elsewhere, "f1", b"edited elsewhere");
    elsewhere.remove(elsewhere.resolve("f2").unwrap()).unwrap();
    for vault in [read_only(&store), open(&store, &state), open(&store, &other_state)] {
        assert_eq!(
            contents(&vault),
            vec![("/f0".to_string(), b"v0".to_vec()), ("/f1".to_string(), b"edited elsewhere".to_vec())],
            "the edit wins, the deletion holds, no copies"
        );
    }
    // The next run reclaims the relayout versions that lost.
    let mut here = open(&store, &state);
    here.maintain(true).unwrap();
    assert!(blocks(&inner) <= 2, "{}", blocks(&inner));
}

#[test]
fn compaction_interrupted_after_announcing_leaves_nothing_visible_and_its_next_run_withdraws() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    for n in 0..3 {
        put(&mut vault, &format!("f{n}"), format!("v{n}").as_bytes());
    }
    let before = contents(&read_only(&store));
    let snapshot = inner.snapshot();
    let saved = state.saved().unwrap();
    let mut checked = 0;
    for allowed in 0..200u64 {
        // A fresh copy of the vault and of the device state for each interruption point.
        let copy = Arc::new(MemStore::new(clock()));
        for (path, bytes) in &snapshot {
            copy.put(path, bytes).unwrap();
        }
        let store: Arc<dyn ObjectStore> = copy.clone();
        let state = MemoryState::new();
        state.save(&saved).unwrap();
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), allowed, Fault::Lost));
        let result =
            Vault::unlock(flaky, clock(), &Secret::Password(PW), config(), state.clone(), saved.clone(), Access::Write)
                .and_then(|mut vault| vault.maintain(true));
        if result.is_ok() {
            break;
        }
        // Whatever the run got to, nothing of it shows: no incomplete entry, no copy.
        assert_eq!(contents(&read_only(&store)), before, "interrupted after {allowed} writes");
        let vault = open(&store, &state);
        assert_eq!(vault.list(Id::ROOT).unwrap().len(), 3, "after {allowed}: no incomplete copies listed");
        if blocks(&copy) > 3 {
            // A block of the run was written before it stopped: the next run withdraws the
            // announcement, compacts afresh and reclaims that block too.
            checked += 1;
            let mut vault = open(&store, &state);
            let report = vault.maintain(true).unwrap();
            assert_eq!(report.status, MaintenanceStatus::Reclaimed, "after {allowed}");
            assert_eq!(contents(&read_only(&store)), before, "after {allowed}");
            assert_eq!(blocks(&copy), 1, "after {allowed}: the abandoned block went too");
        }
    }
    assert!(checked > 0, "some run wrote a block and then failed");
}

#[test]
fn a_streaming_upload_announces_once_extends_its_allocation_and_finishes_once() {
    let (inner, store, state) = create();
    let counting = Arc::new(crymovault::CountingStore::new(MemStore::new(clock()), std::time::Duration::ZERO));
    let _ = (&inner, &store, &state);
    let store: Arc<dyn ObjectStore> = counting.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    counting.reset();
    // Announced for a few KB; 20 MiB arrive in 1 MiB pieces: the allocation is extended on
    // the way, every commit is a pair of barriers.
    let mut upload = vault.begin_upload(Id::ROOT, "stream.bin", 4096).unwrap();
    assert_eq!(counting.counts().barriers, 2, "announced");
    let body: Vec<u8> = (0..20u32 << 20).map(|i| (i % 253) as u8).collect();
    for piece in body.chunks(1 << 20) {
        upload.write(&mut vault, piece).unwrap();
    }
    assert_eq!(upload.written(), body.len() as u64);
    let before_finish = counting.counts().barriers;
    assert!((4..=8).contains(&before_finish), "one or a few extensions: {before_finish}");
    assert!(vault.list(Id::ROOT).unwrap().iter().any(|item| item.name == "stream.bin" && item.incomplete));
    let id = upload.finish(&mut vault).unwrap();
    assert_eq!(counting.counts().barriers, before_finish + 2, "finished in one commit");
    assert_eq!(read(&vault, "/stream.bin"), body);
    assert_eq!(vault.stat(id).unwrap().size, body.len() as u64);
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1, "no incomplete entry left");
    // Replacing by streaming keeps the old version only until the finish.
    let mut upload = vault.begin_upload(Id::ROOT, "stream.bin", 0).unwrap();
    upload.write(&mut vault, b"short").unwrap();
    assert_eq!(read(&vault, "/stream.bin"), body, "the old content shows until the finish");
    upload.finish(&mut vault).unwrap();
    assert_eq!(read(&vault, "/stream.bin"), b"short");
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1);
}

#[test]
fn a_stream_written_past_its_size_hint_can_be_recovered_from_its_blocks() {
    // The block manifests name the file's size as far as known when each piece was written,
    // not the size hint: a size fixed at the hint would make every block past it unreadable
    // for recovery.
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    let mut upload = vault.begin_upload(Id::ROOT, "grown.bin", 1 << 20).unwrap();
    let body: Vec<u8> = (0..20u32 << 20).map(|i| (i % 241) as u8).collect();
    for piece in body.chunks(1 << 20) {
        upload.write(&mut vault, piece).unwrap();
    }
    upload.finish(&mut vault).unwrap();
    let recovery = crymovault::Recovery::scan(inner.clone(), &Secret::Password(PW)).unwrap();
    assert!(recovery.unreadable.is_empty(), "{:?}", recovery.unreadable);
    let file = recovery.files.iter().find(|file| file.path == "/grown.bin" && file.missing == 0).expect("recovered");
    let mut out = Vec::new();
    recovery.open(file).unwrap().read_to_end(&mut out).unwrap();
    assert!(out == body);
}

#[test]
fn maintenance_during_a_streaming_upload_keeps_its_blocks_and_a_cancel_frees_them() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    put(&mut vault, "other", b"o");
    let mut upload = vault.begin_upload(Id::ROOT, "stream.bin", 1024).unwrap();
    let body = vec![9u8; (5 << 20) + 17];
    for piece in body.chunks(1 << 20) {
        upload.write(&mut vault, piece).unwrap();
    }
    // Another device reclaims while the upload is in progress: the extended allocation
    // keeps every block written so far.
    let other = MemoryState::new();
    let report = reclaim(&mut open(&store, &other)).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    upload.write(&mut vault, b"tail").unwrap();
    upload.finish(&mut vault).unwrap();
    let mut expected = body.clone();
    expected.extend_from_slice(b"tail");
    for vault in [read_only(&store), open(&store, &other)] {
        assert_eq!(read(&vault, "/stream.bin"), expected);
    }
    // A cancelled stream leaves nothing listed; its blocks go with the next maintenance.
    let mut vault = open(&store, &state);
    let blocks_before = blocks(&inner);
    let mut upload = vault.begin_upload(Id::ROOT, "gone.bin", 0).unwrap();
    upload.write(&mut vault, &vec![1u8; 9 << 20]).unwrap();
    upload.cancel(&mut vault).unwrap();
    assert!(!vault.list(Id::ROOT).unwrap().iter().any(|item| item.name == "gone.bin"));
    reclaim(&mut vault).unwrap();
    assert!(blocks(&inner) <= blocks_before, "{} > {blocks_before}", blocks(&inner));
}

#[test]
fn an_abandoned_streaming_upload_is_replaced_with_its_ticket() {
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let ticket = vault.plan_upload(Id::ROOT, "doc.bin", None).unwrap();
    let mut upload = vault.begin_planned_stream(&ticket, 0).unwrap();
    upload.write(&mut vault, b"half").unwrap();
    drop(upload); // the process died
    drop(vault);
    let mut vault = open(&store, &state);
    assert!(vault.list(Id::ROOT).unwrap().iter().any(|item| item.name == "doc.bin" && item.incomplete));
    let ticket = vault.retry_upload(&ticket).unwrap();
    let mut stream = vault.begin_planned_stream(&ticket, 5).unwrap();
    stream.write(&mut vault, b"whole").unwrap();
    stream.finish(&mut vault).unwrap();
    let items = vault.list(Id::ROOT).unwrap();
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(read(&vault, "/doc.bin"), b"whole");
}

// ---- hard links, special files, owners and access times ----

#[test]
fn a_rename_replacing_a_linked_file_leaves_its_link_the_content() {
    // A rename over a file deletes it through the same path as a removal: its surviving hard
    // link takes the content over, rather than pointing at a deleted holder whose blocks are
    // retired.
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let a = vault.put_file(Id::ROOT, "a", 6, &b"linked"[..]).unwrap();
    vault.link(a, Id::ROOT, "b").unwrap();
    let tmp = vault.put_file(Id::ROOT, "tmp", 3, &b"new"[..]).unwrap();
    vault.replace(tmp, Id::ROOT, "a").unwrap();
    assert_eq!(read(&vault, "/a"), b"new");
    assert_eq!(read(&vault, "/b"), b"linked");
    let mut other = open(&store, &MemoryState::new());
    other.maintain(true).unwrap();
    assert_eq!(read(&other, "/b"), b"linked", "its blocks were not retired");
}

#[test]
fn a_stream_written_through_a_link_writes_its_holder() {
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let a = vault.put_file(Id::ROOT, "a", 3, &b"old"[..]).unwrap();
    let b = vault.link(a, Id::ROOT, "b").unwrap();
    let mut upload = vault.begin_upload(Id::ROOT, "b", 3).unwrap();
    upload.write(&mut vault, b"new").unwrap();
    upload.finish(&mut vault).unwrap();
    assert_eq!(read(&vault, "/a"), b"new");
    assert_eq!(read(&vault, "/b"), b"new");
    assert_eq!(vault.stat(b).unwrap().alias_of, Some(a), "still a link");
    assert_eq!(vault.stat(a).unwrap().nlink, 2);
}

#[test]
fn a_hard_link_is_another_name_of_the_same_file_and_inherits_it_when_the_holder_goes() {
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let a = vault.put_file(Id::ROOT, "a", 6, &b"shared"[..]).unwrap();
    let dir = vault.mkdir(Id::ROOT, "d").unwrap();
    let b = vault.link(a, Id::ROOT, "b").unwrap();
    let c = vault.link(b, dir, "c").unwrap();
    assert!(vault.link(dir, Id::ROOT, "x").is_err(), "directories cannot be linked");
    let (sa, sb, sc) = (vault.stat(a).unwrap(), vault.stat(b).unwrap(), vault.stat(c).unwrap());
    assert_eq!((sa.nlink, sb.nlink, sc.nlink), (3, 3, 3));
    assert_eq!((sb.size, sc.size, sb.alias_of, sc.alias_of), (6, 6, Some(a), Some(a)), "links point at the holder");
    assert_eq!(read(&vault, "/b"), b"shared");
    assert_eq!(read(&vault, "/d/c"), b"shared");
    // Writing through a link writes the holder; chmod through a link sets the holder's bits.
    let base = vault.content_version(c).unwrap();
    vault.edit(c, &base, vec![Splice::bytes(6, 6, b"!")]).unwrap();
    vault
        .set_attrs(&[crymovault::Attrs { node: b, mode: Some(0o600), mtime_ns: None, atime_ns: None, owner: None }])
        .unwrap();
    assert_eq!(read(&vault, "/a"), b"shared!");
    assert_eq!((vault.stat(a).unwrap().mode, vault.stat(c).unwrap().mode), (Some(0o600), Some(0o600)));
    // Removing the holder: the link with the smallest ID takes over, the other points at it.
    let heir = b.min(c);
    vault.remove(a).unwrap();
    let names: Vec<String> = vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(names, ["b", "d"]);
    assert_eq!(read(&vault, "/b"), b"shared!");
    assert_eq!(read(&vault, "/d/c"), b"shared!");
    assert_eq!(vault.stat(heir).unwrap().alias_of, None, "the heir holds the content");
    assert_eq!(vault.stat(b.max(c)).unwrap().alias_of, Some(heir));
    assert_eq!(vault.stat(b).unwrap().nlink, 2);
    // Every device agrees, and the blocks stayed referenced through the move.
    let before = contents(&read_only(&store));
    let mut other = open(&store, &MemoryState::new());
    assert_eq!(contents(&other), before);
    other.maintain(true).unwrap();
    assert_eq!(read(&other, "/d/c"), b"shared!");
    // Removing a link only removes the name.
    other.remove(b.max(c)).unwrap();
    assert_eq!(read(&other, if heir == b { "/b" } else { "/d/c" }), b"shared!");
    assert_eq!(other.stat(heir).unwrap().nlink, 1);
}

#[test]
fn special_files_owners_and_access_times_are_entries() {
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let fifo = vault.mknod(Id::ROOT, "pipe", crymovault::Kind::Fifo, 0).unwrap();
    let dev = vault.mknod(Id::ROOT, "null", crymovault::Kind::Char, 0x0300_0003).unwrap();
    assert!(vault.mknod(Id::ROOT, "f", crymovault::Kind::File, 0).is_err());
    assert!(vault.open_file(fifo).is_err(), "no content");
    vault
        .set_attrs(&[crymovault::Attrs {
            node: dev,
            mode: Some(0o660),
            mtime_ns: None,
            atime_ns: Some(1_234_567_891_234),
            owner: Some((0, 5)),
        }])
        .unwrap();
    let doc = vault.put_file(Id::ROOT, "doc", 3, &b"abc"[..]).unwrap();
    for vault in [read_only(&store), open(&store, &state)] {
        let items = vault.list(Id::ROOT).unwrap();
        let pipe = items.iter().find(|item| item.name == "pipe").unwrap();
        let null = items.iter().find(|item| item.name == "null").unwrap();
        let doc = items.iter().find(|item| item.name == "doc").unwrap();
        assert_eq!((pipe.kind, pipe.rdev, pipe.nlink), (crymovault::Kind::Fifo, 0, 1));
        assert_eq!(
            (null.kind, null.rdev, null.mode, null.owner),
            (crymovault::Kind::Char, 0x0300_0003, Some(0o660), Some((0, 5)))
        );
        assert_eq!(null.atime_ns, 1_234_567_891_234);
        assert_eq!(doc.owner, None);
        assert_eq!(doc.atime_ns, doc.mtime_ns, "no access time set: the modification time");
        assert!(doc.ctime_ns >= doc.mtime_ns);
        assert_eq!(doc.mtime_ms, doc.mtime_ns / 1_000_000);
    }
    let _ = doc;
    vault.remove(fifo).unwrap();
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 2);
}

#[test]
fn mkdirs_makes_a_tree_level_in_one_call_and_refuses_a_taken_name_whole() {
    let (_, store, state) = create();
    let counting = Arc::new(crymovault::CountingStore::new(MemStore::new(clock()), std::time::Duration::ZERO));
    let _ = (&store, &state);
    let store: Arc<dyn ObjectStore> = counting.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    counting.reset();
    let top = vault.mkdirs((0..50).map(|n| (DirParent::Existing(Id::ROOT), format!("d{n}"))).collect()).unwrap();
    assert_eq!(top.len(), 50);
    assert_eq!(counting.counts().barriers, 2, "one commit for the level");
    // A child under a directory made in the same call.
    let nested = vault
        .mkdirs(vec![(DirParent::Existing(top[3]), "inner".into()), (DirParent::Existing(top[4]), "inner".into())])
        .unwrap();
    assert_eq!(vault.stat(nested[0]).unwrap().name, "inner");
    assert_eq!(vault.list(top[3]).unwrap().len(), 1);
    // One taken name fails the whole call: nothing else of it appears.
    let before = vault.list(Id::ROOT).unwrap().len();
    assert!(matches!(
        vault.mkdirs(vec![(DirParent::Existing(Id::ROOT), "new".into()), (DirParent::Existing(Id::ROOT), "d7".into())]),
        Err(Error::AlreadyExists(_))
    ));
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), before);
}

#[test]
fn remove_many_removes_trees_and_files_in_a_few_commits() {
    let counting = Arc::new(crymovault::CountingStore::new(MemStore::new(clock()), std::time::Duration::ZERO));
    let store: Arc<dyn ObjectStore> = counting.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open(&store, &state);
    let dirs = vault
        .mkdirs(vec![
            (DirParent::Existing(Id::ROOT), "a".into()),
            (DirParent::Made(0), "b".into()),
            (DirParent::Existing(Id::ROOT), "keep".into()),
        ])
        .unwrap();
    let uploads = |n: usize| -> Vec<Upload> {
        (0..n)
            .map(|i| Upload {
                thumbnail: None,
                attrs: crymovault::UploadAttrs::default(),
                name: format!("f{i}"),
                size: 1,
                reader: Box::new(std::io::Cursor::new(vec![i as u8])),
            })
            .collect()
    };
    vault.put_files(dirs[0], uploads(40)).unwrap();
    vault.put_files(dirs[1], uploads(40)).unwrap();
    let loose = vault.put_files(dirs[2], uploads(40)).unwrap();
    counting.reset();
    // A whole tree, single files of a directory that stays, an entry already gone, a repeat.
    let mut doomed = vec![dirs[0], dirs[1], Id([9; 16])];
    doomed.extend(&loose[..30]);
    vault.remove_many(&doomed).unwrap();
    assert!(counting.counts().barriers <= 4, "{:?}: one commit per entry would be 112", counting.counts());
    assert!(vault.resolve("a").is_err());
    assert_eq!(vault.list(dirs[2]).unwrap().len(), 10);
    let other = open(&store, &MemoryState::new());
    assert!(other.resolve("a/b/f0").is_err());
    assert_eq!(other.list(dirs[2]).unwrap().len(), 10);
    assert!(matches!(vault.remove_many(&[Id::ROOT]), Err(Error::InvalidName(_))));
}

#[test]
fn files_in_many_directories_upload_in_bounded_groups_and_a_name_counts_once_per_call() {
    // 1,000 files in as many directories go up in groups of at most 128 directories (a bound
    // on the pages one announce edits; not reached by these adjacent, empty directories).
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let dirs = vault.mkdirs((0..1000).map(|n| (DirParent::Existing(Id::ROOT), format!("d{n:04}"))).collect()).unwrap();
    let uploads: Vec<(Id, Upload)> = dirs
        .iter()
        .enumerate()
        .map(|(n, dir)| {
            (
                *dir,
                Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: "f".into(),
                    size: 2,
                    reader: Box::new(std::io::Cursor::new(vec![n as u8; 2])),
                },
            )
        })
        .collect();
    let ids = vault.put_files_at(uploads).unwrap();
    assert_eq!(ids.len(), 1000);
    assert_eq!(read(&vault, "/d0999/f"), vec![231u8; 2]);
    // The same name twice in one call is refused before anything is written.
    let twice = vec![
        (
            dirs[0],
            Upload {
                thumbnail: None,
                attrs: crymovault::UploadAttrs::default(),
                name: "g".into(),
                size: 1,
                reader: Box::new(&b"1"[..]),
            },
        ),
        (
            dirs[0],
            Upload {
                thumbnail: None,
                attrs: crymovault::UploadAttrs::default(),
                name: "g".into(),
                size: 1,
                reader: Box::new(&b"2"[..]),
            },
        ),
    ];
    assert!(matches!(vault.put_files_at(twice), Err(Error::AlreadyExists(_))));
    assert!(vault.resolve("/d0000/g").is_err());
}

#[test]
fn mkdirs_builds_a_whole_tree_of_new_directories_in_one_call() {
    let (_, store, state) = create();
    let mut vault = open(&store, &state);
    let ids = vault
        .mkdirs(vec![
            (DirParent::Existing(Id::ROOT), "a".into()),
            (DirParent::Made(0), "b".into()),
            (DirParent::Made(1), "c".into()),
            (DirParent::Made(0), "b2".into()),
        ])
        .unwrap();
    assert_eq!(vault.resolve("a/b/c").unwrap(), ids[2]);
    assert_eq!(vault.resolve("a/b2").unwrap(), ids[3]);
    assert!(
        matches!(vault.mkdirs(vec![(DirParent::Made(0), "x".into())]), Err(Error::NotFound(_))),
        "a position the call has not made yet"
    );
    assert!(matches!(
        vault.mkdirs(vec![(DirParent::Existing(Id::ROOT), "a".into()), (DirParent::Made(0), "y".into())]),
        Err(Error::AlreadyExists(_))
    ));
    assert!(vault.resolve("a/y").is_err(), "the call that failed made nothing");
}

fn put_together(vault: &mut Vault, files: &[(&str, Vec<u8>)]) {
    let uploads = files
        .iter()
        .map(|(name, body)| Upload {
            thumbnail: None,
            attrs: crymovault::UploadAttrs::default(),
            name: (*name).into(),
            size: body.len() as u64,
            reader: Box::new(body.as_slice()),
        })
        .collect();
    vault.put_files(Id::ROOT, uploads).unwrap();
}

fn block_sizes(store: &MemStore) -> Vec<usize> {
    let mut sizes: Vec<usize> =
        store.snapshot().iter().filter(|(path, _)| path.starts_with("b/")).map(|(_, bytes)| bytes.len()).collect();
    sizes.sort_unstable();
    sizes
}

#[test]
fn uploads_leave_blocks_of_the_shortest_valid_length() {
    // Block length and layout (docs/FORMAT.md): a 10 KB file alone takes 12 KiB, not 8 MiB; a
    // batch of small files one block barely longer than its bytes; a large file full blocks
    // and a tail.
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    put(&mut vault, "alone", &vec![1; 10_000]);
    assert_eq!(block_sizes(&inner), [12_288]);
    let batch: Vec<(String, Vec<u8>)> = (0..300).map(|n| (format!("s{n}"), vec![n as u8; 10_000])).collect();
    let refs: Vec<(&str, Vec<u8>)> = batch.iter().map(|(name, body)| (name.as_str(), body.clone())).collect();
    put_together(&mut vault, &refs);
    let sizes = block_sizes(&inner);
    assert_eq!(sizes.len(), 2);
    assert!(sizes[1] < 3_000_000 * 105 / 100, "3 MB of small files and their manifest: {sizes:?}");
    let big = vec![7u8; 30_721_024];
    put(&mut vault, "big", &big);
    let sizes = block_sizes(&inner);
    assert_eq!(sizes.iter().filter(|size| **size == 8 << 20).count(), 3, "{sizes:?}");
    let total: usize = sizes.iter().sum();
    assert!(total < (10_000 + 3_000_000 + big.len()) * 103 / 100, "{total} bytes of blocks");
    for size in &sizes {
        assert!(crymovault::block::is_valid_len(*size));
    }
    assert_eq!(read(&vault, "big"), big);
    assert_eq!(read(&vault, "s299"), vec![43u8; 10_000]);
}

#[test]
fn files_written_alone_are_packed_together_once_there_are_enough() {
    // Blocks holding one file each (a snapshot would show each file's size class) are packed
    // once there are `maintain_after_solo_blocks` of them.
    let (inner, store, state) = create();
    let config = VaultConfig { maintain_after_solo_blocks: 8, maintain_after_solo_bytes: u64::MAX, ..config() };
    let mut vault = open_with(&store, &state, config.clone());
    for n in 0..7u8 {
        put(&mut vault, &format!("note{n}"), &vec![n; 3000]);
    }
    assert_eq!(blocks(&inner), 7);
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 0, "seven dense blocks of one file are left as they are: {report:?}");
    put(&mut vault, "note7", &[7; 3000]);
    let before = contents(&read_only(&store));
    let report = vault.maintain_if_due().unwrap().expect("eight blocks of one file are due");
    assert_eq!(report.compacted_blocks, 8, "{report:?}");
    assert_eq!(blocks(&inner), 1, "one block holds the eight files");
    for vault in [read_only(&store), open_with(&store, &state, config.clone())] {
        assert_eq!(contents(&vault), before);
        assert_eq!(vault.list(Id::ROOT).unwrap().len(), 8, "no incomplete or conflict copies");
    }
    let mut vault = open_with(&store, &state, config);
    assert!(vault.maintain_if_due().unwrap().is_none(), "nothing left to pack: the counters cleared");
}

#[test]
fn sparseness_is_measured_against_the_blocks_own_length() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    // Two batches, each one block of two files: dense for its length, so not compacted
    // (against a full block's capacity both would count as nearly empty).
    for batch in 0..2u8 {
        put_together(
            &mut vault,
            &[(&format!("keep{batch}"), vec![batch; 20_000]), (&format!("drop{batch}"), vec![9; 60_000])],
        );
    }
    assert_eq!(blocks(&inner), 2);
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 0, "{report:?}");
    // Deleting the larger file of each leaves both blocks a quarter full: now they are sparse.
    for batch in 0..2 {
        vault.remove(vault.resolve(&format!("drop{batch}")).unwrap()).unwrap();
    }
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 2, "{report:?}");
    assert_eq!(blocks(&inner), 1);
    assert_eq!(read(&vault, "keep0"), vec![0; 20_000]);
    assert_eq!(read(&vault, "keep1"), vec![1; 20_000]);
}

#[test]
fn recovery_reads_blocks_of_every_length_and_flags_a_cut_one() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    put(&mut vault, "small", &[1; 5000]);
    put(&mut vault, "medium", &vec![2; 9_000_000]);
    drop(vault);
    let recovery = crymovault::Recovery::scan(store.clone(), &Secret::Password(PW)).unwrap();
    assert!(recovery.unreadable.is_empty());
    let mut found: Vec<(String, u64)> = recovery.files.iter().map(|f| (f.path.clone(), f.size)).collect();
    found.sort();
    assert_eq!(found, [("/medium".to_string(), 9_000_000), ("/small".to_string(), 5000)]);
    for file in &recovery.files {
        let mut body = Vec::new();
        recovery.open(file).unwrap().read_to_end(&mut body).unwrap();
        assert_eq!(body.len() as u64, file.size);
    }
    // A short block cut by one unit: its header names a length the object no longer has.
    let short = inner
        .snapshot()
        .into_iter()
        .find(|(path, bytes)| path.starts_with("b/") && bytes.len() == 8192)
        .map(|(path, _)| path)
        .expect("the small file's block");
    inner.tamper(&short, |bytes| bytes.truncate(4096));
    let recovery = crymovault::Recovery::scan(store, &Secret::Password(PW)).unwrap();
    assert_eq!(recovery.unreadable.len(), 1);
}

#[test]
fn a_bounded_reclaim_deletes_its_share_per_call_and_goes_on_next_call() {
    // `reclaim_batch_objects`: an integrator that holds a lock while it maintains gets short
    // runs; the plan is one generation throughout.
    let (inner, store, state) = create();
    let saved = state.saved().unwrap_or_default();
    let config = VaultConfig { reclaim_batch_objects: 3, ..config() };
    let mut vault =
        Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config, state.clone(), saved, Access::Write)
            .unwrap();
    for round in 0..6 {
        put(&mut vault, &format!("temp {round}"), b"t");
    }
    for round in 0..6 {
        vault.remove(vault.resolve(&format!("temp {round}")).unwrap()).unwrap();
    }
    let before = contents(&read_only(&store));
    let first = vault.maintain(true).unwrap();
    assert_eq!(first.status, MaintenanceStatus::Reclaiming);
    assert_eq!(first.deleted, 3);
    assert!(first.objects > 3, "{first:?}");
    let generation = first.generation;
    let mut deleted = first.deleted;
    let mut calls = 1;
    loop {
        let report = vault.maintain(true).unwrap();
        assert_eq!(report.generation, generation, "the same plan to the end");
        deleted += report.deleted;
        calls += 1;
        assert!(calls < 100);
        if report.status == MaintenanceStatus::Reclaimed {
            break;
        }
        assert_eq!(report.status, MaintenanceStatus::Reclaiming);
        assert_eq!(report.deleted, 3);
    }
    assert_eq!(deleted, first.objects, "every object of the plan, each once");
    assert_eq!(contents(&read_only(&store)), before);
    assert!(objects(&inner) > 0);
    // Counters were kept until the generation finished: nothing is due right after.
    assert!(vault.maintain_if_due().unwrap().is_none());
}

#[test]
fn a_device_that_only_sees_heads_naming_a_forgotten_generation_still_opens() {
    // Generation N's plan is forgotten once N+1 finishes. A device whose discovery misses the
    // finisher's slots (an outage, a sync client behind) sees heads naming N only; the newest
    // plan supersedes the forgotten one and the open succeeds.
    let (inner, store, x_state) = create();
    put(&mut open(&store, &x_state), "x1", b"1");
    // X's two slots exist now and never change; Y's come with its first commit.
    let x_slots: Vec<String> = inner.snapshot().keys().filter(|path| path.starts_with("c/")).cloned().collect();
    assert_eq!(x_slots.len(), 2);
    let y_state = MemoryState::new();
    put(&mut open(&store, &y_state), "y1", b"1");
    let mut x = open(&store, &x_state);
    put(&mut x, "x2", b"2");
    x.remove(x.resolve("x1").unwrap()).unwrap();
    reclaim(&mut x).unwrap();
    drop(x);
    // Y commits on generation 1.
    let mut y = open(&store, &y_state);
    put(&mut y, "y2", b"2");
    drop(y);
    // X runs generation 2, which forgets generation 1's control objects.
    let mut x = open(&store, &x_state);
    x.remove(x.resolve("x2").unwrap()).unwrap();
    reclaim(&mut x).unwrap();
    drop(x);
    let generations: Vec<String> = inner.snapshot().keys().filter(|path| path.starts_with("g/")).cloned().collect();
    assert!(!generations.iter().any(|path| path.starts_with("g/0000000000000001")), "{generations:?}");
    assert!(generations.iter().any(|path| path.starts_with("g/0000000000000002")), "{generations:?}");
    // A fresh device discovers while X's slots are hidden: only Y's head, naming generation 1.
    let hiding = Hiding::new(store.clone());
    for slot in &x_slots {
        hiding.hide(slot);
    }
    let hidden: Arc<dyn ObjectStore> = hiding.clone();
    let mut fresh = Vault::unlock(
        hidden,
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Write,
    )
    .unwrap_or_else(|error| panic!("{error:?}"));
    // A first open cannot tell a hidden writer from one that never was: the view is Y's, on
    // the newest plan; the bytes generation 2 relaid are X's commit to show.
    let names = |vault: &Vault| {
        let mut listed: Vec<String> = vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
        listed.sort();
        listed
    };
    assert_eq!(names(&fresh), ["x2", "y1", "y2"], "Y's view: X's later deletion is hidden with X");
    for slot in &x_slots {
        hiding.unhide(slot);
    }
    fresh.refresh().unwrap();
    assert_eq!(names(&fresh), ["y1", "y2"]);
    assert_eq!(read(&fresh, "/y1"), b"1");
    assert_eq!(read(&fresh, "/y2"), b"2");
}
