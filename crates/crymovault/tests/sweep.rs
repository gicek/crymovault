//! Reclaiming with a delay (docs/FORMAT.md, delayed reclamation): on storage without
//! complete listings nothing is deleted the moment it looks unneeded, only after it has
//! stayed unneeded for the grace period, and never what an active device's view still holds.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Fault, FaultStore, Id, KdfParams, LaggingStore, MaintenanceStatus, ManualClock, MemStore,
    MemoryState, ObjectStore, OptimizeOptions, Secret, Vault, VaultConfig,
};

const PW: &str = "pw";
const DAY: u64 = 24 * 60 * 60 * 1000;

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
/// One world: a store whose listings are not complete at once, and the time every device
/// reads.
struct World {
    clock: Arc<ManualClock>,
    inner: Arc<MemStore>,
    store: Arc<dyn ObjectStore>,
}
impl World {
    fn new() -> (World, Arc<MemoryState>) {
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let inner = Arc::new(MemStore::new(clock.clone()));
        let store: Arc<dyn ObjectStore> = Arc::new(LaggingStore::new(inner.clone()));
        let state = MemoryState::new();
        Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock.clone(), state.clone(), DeviceState::new())
            .unwrap();
        (World { clock, inner, store }, state)
    }
    fn open_with(&self, store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, config: VaultConfig) -> Vault {
        let saved = state.saved().unwrap_or_default();
        let secret = Secret::Password(PW);
        Vault::unlock(store.clone(), self.clock.clone(), &secret, config, state.clone(), saved, Access::Write).unwrap()
    }
    fn open(&self, state: &Arc<MemoryState>) -> Vault {
        self.open_with(&self.store, state, config())
    }
    fn reader(&self) -> Vault {
        let (state, secret) = (MemoryState::new(), Secret::Password(PW));
        let saved = DeviceState::new();
        Vault::unlock(self.store.clone(), self.clock.clone(), &secret, config(), state, saved, Access::Read).unwrap()
    }
    fn blocks(&self) -> usize {
        self.inner.list("b/").unwrap().len()
    }
    fn pages(&self) -> usize {
        self.inner.list("o/").unwrap().len()
    }
}
fn put(vault: &mut Vault, name: &str, body: &[u8]) -> Id {
    vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap()
}
fn tree(vault: &Vault) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for item in vault.list(Id::ROOT).unwrap() {
        let mut body = Vec::new();
        vault.open_file(item.id).unwrap().read_to_end(&mut body).unwrap();
        out.insert(item.name, body);
    }
    out
}
fn big(byte: u8) -> Vec<u8> {
    vec![byte; 300_000]
}

#[test]
fn nothing_is_deleted_before_the_grace_period_and_everything_unneeded_after_it() {
    let (world, state) = World::new();
    let mut vault = world.open(&state);
    assert!(vault.reclaims_with_delay());
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Unsupported);
    put(&mut vault, "keep", &big(1));
    put(&mut vault, "gone", &big(2));
    vault.remove(vault.resolve("/gone").unwrap()).unwrap();
    let (blocks, pages) = (world.blocks(), world.pages());
    // Counting changes nothing and remembers nothing.
    let audit = vault.sweep(false).unwrap();
    assert_eq!((audit.status, audit.deleted, audit.due), (MaintenanceStatus::Audited, 0, 0));
    assert!(audit.waiting > 0 && audit.waiting_bytes >= 300_000);
    // The first run only marks.
    let first = vault.sweep(true).unwrap();
    assert_eq!((first.status, first.deleted), (MaintenanceStatus::Reclaimed, 0));
    assert_eq!(first.waiting, audit.waiting);
    assert_eq!(first.next_due_ms, Some(1_700_000_000_000 + 7 * DAY));
    assert_eq!((world.blocks(), world.pages()), (blocks, pages));
    // Six days later: still waiting, counted from the first sighting. The marks outlive the
    // session.
    world.clock.advance(6 * DAY);
    drop(vault);
    let mut vault = world.open(&state);
    let second = vault.sweep(true).unwrap();
    assert_eq!((second.deleted, second.waiting), (0, first.waiting));
    assert_eq!(second.next_due_ms, first.next_due_ms);
    assert_eq!((world.blocks(), world.pages()), (blocks, pages));
    // The grace period over: the deleted file's block and the pages of old views go.
    world.clock.advance(DAY);
    let third = vault.sweep(true).unwrap();
    assert_eq!((third.status, third.deleted), (MaintenanceStatus::Reclaimed, first.waiting));
    assert!(third.deleted_bytes >= 300_000);
    assert!(world.blocks() < blocks && world.pages() < pages);
    let expected: BTreeMap<String, Vec<u8>> = [("keep".to_string(), big(1))].into();
    assert_eq!(tree(&vault), expected);
    assert_eq!(tree(&world.reader()), expected);
    drop(vault);
    let mut vault = world.open(&state);
    assert_eq!(tree(&vault), expected);
    // Nothing waits any more, and the vault goes on.
    let last = vault.sweep(true).unwrap();
    assert_eq!((last.deleted, last.waiting, last.next_due_ms), (0, 0, None));
    put(&mut vault, "more", b"x");
    assert_eq!(tree(&world.reader()).len(), 2);
}

#[test]
fn an_object_needed_again_starts_over() {
    let (world, state) = World::new();
    let phone = MemoryState::new();
    let mut mac = world.open(&state);
    put(&mut mac, "doc", &big(1));
    let mut phone_vault = world.open(&phone);
    put(&mut phone_vault, "p", b"p");
    // The phone's own view still holds `doc`'s block when the Mac deletes the file: an
    // active device's newest view is kept whole.
    mac.refresh().unwrap();
    mac.remove(mac.resolve("/doc").unwrap()).unwrap();
    let blocks = world.blocks();
    let report = mac.sweep(true).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    world.clock.advance(8 * DAY);
    mac.sweep(true).unwrap();
    assert_eq!(world.blocks(), blocks, "the phone's view keeps the block");
    // The phone catches up and publishes: its view moves on, and only then the wait begins.
    phone_vault.refresh().unwrap();
    put(&mut phone_vault, "q", b"q");
    let blocks = world.blocks();
    let marked = mac.sweep(true).unwrap();
    assert_eq!(marked.deleted, 0);
    assert!(marked.waiting > 0);
    assert_eq!(world.blocks(), blocks);
    world.clock.advance(7 * DAY);
    let swept = mac.sweep(true).unwrap();
    assert!(swept.deleted > 0);
    assert!(world.blocks() < blocks);
    phone_vault.refresh().unwrap();
    assert_eq!(tree(&phone_vault), tree(&mac));
    assert_eq!(tree(&mac).keys().collect::<Vec<_>>(), ["p", "q"]);
}

#[test]
fn a_commit_made_on_a_view_read_within_the_grace_period_finds_everything_it_builds_on() {
    let (world, state) = World::new();
    let phone = MemoryState::new();
    let mut mac = world.open(&state);
    for i in 0..50u8 {
        put(&mut mac, &format!("f{i:02}"), &[i; 100]);
    }
    let mut phone_vault = world.open(&phone);
    put(&mut phone_vault, "p", b"p");
    // The phone reads the Mac's view and goes quiet. The Mac rewrites everything and sweeps
    // on each of the next six days.
    phone_vault.refresh().unwrap();
    for day in 0..6u8 {
        mac.refresh().unwrap();
        for i in 0..50u8 {
            put(&mut mac, &format!("f{i:02}"), &[day; 100]);
        }
        mac.sweep(true).unwrap();
        world.clock.advance(DAY);
    }
    // The phone writes on the view it holds, without reading again first.
    put(&mut phone_vault, "late", b"late");
    mac.refresh().unwrap();
    assert!(mac.is_complete(), "{:?}", mac.issues());
    let shown = tree(&mac);
    assert_eq!(shown.get("late"), Some(&b"late".to_vec()));
    assert_eq!(shown.get("f00"), Some(&vec![5u8; 100]));
    assert_eq!(tree(&world.reader()), shown);
}

#[test]
fn a_device_behind_publishes_what_it_merged_before_it_sweeps() {
    let (world, state) = World::new();
    let phone = MemoryState::new();
    let mut mac = world.open(&state);
    put(&mut mac, "a", &big(1));
    let mut phone_vault = world.open(&phone);
    put(&mut phone_vault, "p", b"p");
    phone_vault.remove(phone_vault.resolve("/a").unwrap()).unwrap();
    // The Mac's own view still holds `a`. Optimizing publishes the merge first, so its
    // newest view no longer needs the block.
    let blocks = world.blocks();
    let report = mac.optimize(&OptimizeOptions::default()).unwrap();
    let sweep = report.sweep.expect("a delayed reclaim");
    assert!(report.reclaim.is_none());
    assert!(sweep.waiting_bytes >= 300_000, "{sweep:?}");
    world.clock.advance(7 * DAY);
    let report = mac.optimize(&OptimizeOptions::default()).unwrap();
    assert!(report.sweep.unwrap().deleted > 0);
    assert!(world.blocks() < blocks);
    phone_vault.refresh().unwrap();
    assert_eq!(tree(&phone_vault), tree(&mac));
}

#[test]
fn automatic_sweeping_is_the_users_choice() {
    let (world, state) = World::new();
    let mut vault = world.open(&state);
    put(&mut vault, "a", &big(1));
    vault.remove(vault.resolve("/a").unwrap()).unwrap();
    for _ in 0..80 {
        put(&mut vault, "b", b"again");
    }
    // Left to the user by default: nothing runs however much has piled up.
    assert!(vault.optimize_if_due().unwrap().is_none());
    drop(vault);
    let automatic = VaultConfig { sweep_automatically: true, sweep_grace_ms: DAY, ..config() };
    let mut vault = world.open_with(&world.store, &state, automatic);
    let blocks = world.blocks();
    let first = vault.optimize_if_due().unwrap().expect("due: pages written").sweep.unwrap();
    assert!(first.waiting > 0 && first.deleted == 0);
    assert!(vault.optimize_if_due().unwrap().is_none(), "nothing new, nothing due yet");
    world.clock.advance(DAY);
    let second = vault.optimize_if_due().unwrap().expect("due: the grace period is over").sweep.unwrap();
    assert!(second.deleted > 0);
    assert!(world.blocks() < blocks);
    assert_eq!(tree(&vault).keys().collect::<Vec<_>>(), ["b"]);
}

#[test]
fn the_clean_up_settings_change_in_an_open_vault() {
    let (world, state) = World::new();
    let mut vault = world.open(&state);
    put(&mut vault, "a", &big(1));
    vault.remove(vault.resolve("/a").unwrap()).unwrap();
    for _ in 0..80 {
        put(&mut vault, "b", b"again");
    }
    let blocks = world.blocks();
    // Marked under the default seven days.
    let first = vault.sweep(true).unwrap();
    assert!(first.waiting > 0 && first.deleted == 0);
    world.clock.advance(DAY);
    assert_eq!(vault.sweep(true).unwrap().deleted, 0);
    // A day is enough once the user picks it: the marks keep their first sighting.
    vault.set_sweep_grace_ms(DAY);
    let second = vault.sweep(true).unwrap();
    assert_eq!(second.deleted, first.waiting);
    assert!(world.blocks() < blocks);
    // Automatic clean-up follows the switch too.
    for _ in 0..80 {
        put(&mut vault, "b", b"more");
    }
    assert!(vault.optimize_if_due().unwrap().is_none());
    vault.set_sweep_automatically(true);
    assert!(vault.optimize_if_due().unwrap().is_some());
    for _ in 0..80 {
        put(&mut vault, "b", b"again");
    }
    vault.set_sweep_automatically(false);
    assert!(vault.optimize_if_due().unwrap().is_none());
    vault.set_sweep_automatically(true);
    assert!(vault.optimize_if_due().unwrap().is_some());
    assert_eq!(tree(&vault).keys().collect::<Vec<_>>(), ["b"]);
}

#[test]
fn a_device_on_complete_listings_waits_too_while_another_writes_through_a_sync_folder() {
    let (world, state) = World::new();
    // The Mac reaches the same objects through storage with complete listings.
    let direct: Arc<dyn ObjectStore> = world.inner.clone();
    assert!(direct.consistent_listing());
    let phone = MemoryState::new();
    let mut mac = world.open_with(&direct, &state, config());
    put(&mut mac, "a", &big(1));
    assert!(!mac.reclaims_with_delay());
    // The phone writes through the sync folder.
    let mut phone_vault = world.open(&phone);
    put(&mut phone_vault, "p", b"p");
    mac.refresh().unwrap();
    assert!(mac.reclaims_with_delay());
    mac.remove(mac.resolve("/a").unwrap()).unwrap();
    let consent = mac.reclaim_consent();
    assert_eq!(mac.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::Unsupported);
    let options = OptimizeOptions { consent: Some(consent), purge: true };
    let report = mac.optimize(&options).unwrap();
    assert!(report.reclaim.is_none() && report.sweep.is_some());
    // Once the phone is retired, the Mac reclaims at once again.
    let writer = mac.members().into_iter().find(|member| !member.this_device).unwrap().writer;
    mac.retire_writer(writer).unwrap();
    assert!(!mac.reclaims_with_delay());
    let report = mac.optimize(&OptimizeOptions { consent: None, purge: true }).unwrap();
    let reclaim = report.reclaim.expect("reclaimed at once");
    assert_eq!(reclaim.status, MaintenanceStatus::Reclaimed);
    assert!(reclaim.purged >= 1);
    assert_eq!(tree(&mac).keys().collect::<Vec<_>>(), ["p"]);
}

#[test]
fn a_device_that_moved_to_complete_listings_reclaims_at_once_again() {
    let (world, state) = World::new();
    let mut vault = world.open(&state);
    put(&mut vault, "a", &big(1));
    vault.remove(vault.resolve("/a").unwrap()).unwrap();
    drop(vault);
    let direct: Arc<dyn ObjectStore> = world.inner.clone();
    let mut vault = world.open_with(&direct, &state, config());
    // Its newest commit went through the sync folder; the first reclaim says otherwise.
    assert!(!vault.reclaims_with_delay());
    let blocks = world.blocks();
    let report = vault.optimize(&OptimizeOptions { purge: true, consent: None }).unwrap().reclaim.unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    assert_eq!(report.purged, 1);
    assert!(!vault.reclaims_with_delay());
    assert!(world.blocks() < blocks);
}

const HOUR: u64 = 60 * 60 * 1000;

#[test]
fn a_view_read_long_ago_is_read_again_before_a_commit_is_made_on_it() {
    let (world, state) = World::new();
    let phone = MemoryState::new();
    let mut mac = world.open(&state);
    put(&mut mac, "a", b"1");
    let mut phone_vault = world.open(&phone);
    put(&mut phone_vault, "p", b"p");
    // The phone's session stays open; the Mac goes on writing.
    mac.refresh().unwrap();
    put(&mut mac, "m", b"m");
    world.clock.advance(11 * HOUR);
    put(&mut phone_vault, "soon", b"s");
    assert!(!tree(&phone_vault).contains_key("m"), "within half a day the view is used as it is");
    world.clock.advance(13 * HOUR);
    put(&mut phone_vault, "late", b"l");
    assert_eq!(tree(&phone_vault).keys().collect::<Vec<_>>(), ["a", "late", "m", "p", "soon"]);
    mac.refresh().unwrap();
    assert_eq!(tree(&mac), tree(&phone_vault));
}

#[test]
fn a_commit_prepared_long_ago_is_published_again_from_its_changes() {
    let mut resumed = 0;
    for fault in 1..40 {
        let (world, state) = World::new();
        let phone = MemoryState::new();
        let mut mac = world.open(&state);
        put(&mut mac, "a", &big(1));
        put(&mut world.open(&phone), "p", b"p");
        // The phone's upload is cut off; it comes back a month later.
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(world.store.clone(), fault, Fault::Lost));
        let cut = {
            let mut vault = world.open_with(&flaky, &phone, config());
            vault.put_file(Id::ROOT, "offline", 3, &b"off"[..]).is_err()
        };
        if !cut {
            break;
        }
        // Meanwhile the Mac rewrites its file and reclaims, every day.
        for day in 0..30u8 {
            mac.refresh().unwrap();
            put(&mut mac, "a", &big(day));
            mac.sweep(true).unwrap();
            world.clock.advance(DAY);
        }
        let phone_vault = world.open(&phone);
        assert!(phone_vault.is_complete(), "fault {fault}: {:?}", phone_vault.issues());
        assert!(phone_vault.save_status().unwrap().is_saved(), "fault {fault}");
        let reader = world.reader();
        let listed = reader.list(Id::ROOT).unwrap();
        let mut body = Vec::new();
        reader.open_file(reader.resolve("/a").unwrap()).unwrap().read_to_end(&mut body).unwrap();
        assert_eq!(body, big(29), "fault {fault}");
        if let Some(item) = listed.iter().find(|item| item.name == "offline") {
            // Cut before its blocks were all written, the upload stays listed as unfinished.
            if !item.incomplete {
                resumed += 1;
                let mut body = Vec::new();
                reader.open_file(item.id).unwrap().read_to_end(&mut body).unwrap();
                assert_eq!(body, b"off", "fault {fault}");
            }
        }
        mac.refresh().unwrap();
        assert!(mac.is_complete(), "fault {fault}: {:?}", mac.issues());
    }
    assert!(resumed > 1, "a commit cut off after its blocks were written is published from the saved changes");
}

#[test]
fn the_grace_period_is_at_least_a_day_while_another_device_writes() {
    let (world, state) = World::new();
    let hasty = VaultConfig { sweep_grace_ms: 0, ..config() };
    let mut mac = world.open_with(&world.store, &state, hasty.clone());
    put(&mut mac, "a", &big(1));
    mac.remove(mac.resolve("/a").unwrap()).unwrap();
    // Alone in the vault, the configured period holds, even none at all.
    let blocks = world.blocks();
    assert!(mac.sweep(true).unwrap().deleted > 0);
    assert!(world.blocks() < blocks);
    // With a phone writing too, nothing goes in less than a day.
    put(&mut mac, "b", &big(2));
    let mut phone_vault = world.open(&MemoryState::new());
    put(&mut phone_vault, "p", b"p");
    mac.refresh().unwrap();
    mac.remove(mac.resolve("/b").unwrap()).unwrap();
    phone_vault.refresh().unwrap();
    put(&mut phone_vault, "q", b"q");
    let blocks = world.blocks();
    let first = mac.sweep(true).unwrap();
    assert!(first.waiting > 0 && first.deleted == 0, "{first:?}");
    world.clock.advance(23 * HOUR);
    phone_vault.refresh().unwrap();
    assert_eq!(mac.sweep(true).unwrap().deleted, 0);
    assert_eq!(world.blocks(), blocks);
    world.clock.advance(HOUR);
    assert!(mac.sweep(true).unwrap().deleted > 0);
    assert!(world.blocks() < blocks);
    assert_eq!(tree(&mac).keys().collect::<Vec<_>>(), ["p", "q"]);
}

#[test]
fn retiring_a_writer_releases_blocks_only_its_superseded_view_uses() {
    let (world, state) = World::new();
    let mut mac = world.open(&state);
    let mut phone = world.open(&MemoryState::new());
    let id = put(&mut phone, "old", &big(1));
    mac.refresh().unwrap();
    mac.remove(id).unwrap();
    let blocks = world.blocks();
    mac.sweep(true).unwrap();
    world.clock.advance(8 * DAY);
    mac.sweep(true).unwrap();
    assert_eq!(world.blocks(), blocks);
    let writer = mac.members().into_iter().find(|member| !member.this_device).unwrap().writer;
    mac.retire_writer(writer).unwrap();
    mac.sweep(true).unwrap();
    world.clock.advance(8 * DAY);
    mac.sweep(true).unwrap();
    assert_eq!(world.blocks(), 0);
}

#[test]
fn a_sweep_keeps_the_purge_origin_readable_after_a_new_commit() {
    let (world, state) = World::new();
    let direct: Arc<dyn ObjectStore> = world.inner.clone();
    let mut vault = world.open_with(&direct, &state, config());
    put(&mut vault, "live", b"original");
    let deleted = put(&mut vault, "deleted", b"old");
    vault.remove(deleted).unwrap();
    assert_eq!(vault.purge_deletions(None).unwrap().purged, 1);
    put(&mut vault, "live", b"new");
    vault.sweep(true).unwrap();
    world.clock.advance(8 * DAY);
    assert!(vault.sweep(true).unwrap().deleted > 0);
    assert_eq!(tree(&world.reader())["live"], b"new");
}
