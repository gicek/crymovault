//! Reclaiming space: on its own with one writer, with the user's consent with several.

use std::io::Read;
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Id, KdfParams, LaggingStore, MaintenanceStatus, ManualClock, MemStore, MemoryState,
    ObjectStore, ReclaimConsent, RetiredReclaim, Secret, Upload, Vault, VaultConfig,
};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn create_on(inner: Arc<MemStore>) -> (Arc<MemStore>, Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let store: Arc<dyn ObjectStore> = inner.clone();
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (inner, store, state)
}
fn create() -> (Arc<MemStore>, Arc<dyn ObjectStore>, Arc<MemoryState>) {
    create_on(Arc::new(MemStore::new(clock())))
}
fn open_with(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, config: VaultConfig) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config, state.clone(), saved, Access::Write).unwrap()
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    open_with(store, state, config())
}
fn read_only(store: &Arc<dyn ObjectStore>) -> Vault {
    let (state, device) = (MemoryState::new(), DeviceState::new());
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state, device, Access::Read).unwrap()
}
fn put(vault: &mut Vault, name: &str, body: &[u8]) {
    vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap();
}
/// Every file in the root with its content.
fn contents(vault: &Vault) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for item in vault.list(Id::ROOT).unwrap() {
        let mut body = Vec::new();
        vault.open_file(item.id).unwrap().read_to_end(&mut body).unwrap();
        out.push((item.name, body));
    }
    out
}
fn objects(store: &MemStore) -> Vec<String> {
    store.snapshot().keys().filter(|path| path.starts_with("o/") || path.starts_with("b/")).cloned().collect()
}
/// A Mac and a phone both writing, with versions replaced on both: something to reclaim.
fn two_writers() -> (Arc<MemStore>, Arc<dyn ObjectStore>, Arc<MemoryState>, Arc<MemoryState>) {
    let (inner, store, mac) = create();
    let phone = MemoryState::new();
    for round in 0..3 {
        put(&mut open(&store, &mac), "mac", format!("mac {round}").as_bytes());
        put(&mut open(&store, &phone), "phone", format!("phone {round}").as_bytes());
    }
    (inner, store, mac, phone)
}

#[test]
fn a_lone_writer_reclaims_on_its_own_and_consents_to_nobody() {
    let (inner, store, state) = create();
    let mut vault = open(&store, &state);
    for round in 0..3 {
        put(&mut vault, "doc", format!("version {round}").as_bytes());
    }
    // A device that only reads never joins: it does not make the vault multi-writer.
    let reader = read_only(&store);
    assert!(reader.reclaim_consent().writers().len() == 1, "a reader sees the one writer as another");
    assert_eq!(vault.reclaim_consent(), ReclaimConsent::default());
    assert_eq!(vault.reclaim_consent().to_token(), "none");
    let before = objects(&inner).len();
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Reclaimed);
    assert!(objects(&inner).len() < before);
    assert_eq!(contents(&open(&store, &state)), vec![("doc".to_string(), b"version 2".to_vec())]);
}

#[test]
fn with_another_writer_nothing_is_compacted_or_reclaimed_without_consent() {
    let (inner, store, mac, _phone) = two_writers();
    let due = VaultConfig { maintain_after_pages: 1, ..config() };
    let mut vault = open_with(&store, &mac, due);
    let before = objects(&inner);
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::NeedsConsent);
    let report = vault.maintain_if_due().unwrap().expect("due");
    assert_eq!(report.status, MaintenanceStatus::NeedsConsent);
    // A consent given while the vault had no other writer does not stand for this one.
    assert_eq!(
        vault.maintain_with_consent(&ReclaimConsent::default()).unwrap().status,
        MaintenanceStatus::NeedsConsent
    );
    assert_eq!(objects(&inner), before, "nothing was written or deleted");
    // Counting needs no consent.
    let audit = vault.maintain(false).unwrap();
    assert_eq!(audit.status, MaintenanceStatus::Audited);
    assert!(audit.objects > 0);
    assert_eq!(objects(&inner), before);
}

#[test]
fn consent_to_the_writers_seen_reclaims_and_every_device_keeps_everything() {
    let (inner, store, mac, phone) = two_writers();
    let mut vault = open(&store, &mac);
    let expected = contents(&vault);
    let consent = vault.reclaim_consent();
    assert_eq!(consent.writers().len(), 1);
    // Handed over as text, as the command line does.
    let consent = ReclaimConsent::from_token(&consent.to_token()).unwrap();
    let before = objects(&inner).len();
    let report = vault.maintain_with_consent(&consent).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    assert!(report.deleted > 0 && objects(&inner).len() < before);
    for vault in [read_only(&store), open(&store, &mac), open(&store, &phone)] {
        assert_eq!(contents(&vault), expected);
    }
}

#[test]
fn consent_lapses_when_a_writer_writes_or_joins_after_it() {
    let (_inner, store, mac, phone) = two_writers();
    let mut vault = open(&store, &mac);
    let consent = vault.reclaim_consent();
    // The phone writes after the user looked: the consent no longer covers what it did.
    put(&mut open(&store, &phone), "phone", b"later");
    assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::NeedsConsent);
    let consent = vault.reclaim_consent();
    // A new device joins after the user looked.
    put(&mut open(&store, &MemoryState::new()), "tablet", b"t");
    assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::NeedsConsent);
    let consent = vault.reclaim_consent();
    assert_eq!(consent.writers().len(), 2);
    assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::Reclaimed);
    assert_eq!(contents(&read_only(&store)).len(), 3);
}

#[test]
fn a_generation_published_with_consent_is_finished_by_any_device_without_it() {
    let (inner, store, mac, phone) = two_writers();
    let expected = contents(&read_only(&store));
    // The Mac reclaims in small batches and stops after the first.
    let mut vault = open_with(&store, &mac, VaultConfig { reclaim_batch_objects: 1, ..config() });
    let consent = vault.reclaim_consent();
    assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::Reclaiming);
    drop(vault);
    // The decision is made and announced: the phone finishes it with no consent of its own.
    let left = objects(&inner).len();
    let report = open(&store, &phone).maintain(true).unwrap();
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    assert!(objects(&inner).len() < left);
    // A new generation would need consent again.
    assert_eq!(open(&store, &phone).maintain(true).unwrap().status, MaintenanceStatus::NeedsConsent);
    for vault in [read_only(&store), open(&store, &mac), open(&store, &phone)] {
        assert_eq!(contents(&vault), expected);
    }
}

#[test]
fn reclaiming_a_devices_own_retired_blocks_in_a_sync_folder_follows_the_same_rule() {
    let synced: Arc<dyn ObjectStore> = Arc::new(LaggingStore::new(MemStore::new(clock())));
    let retired = VaultConfig { register_retired: true, ..config() };
    let mac = MemoryState::new();
    Vault::prepare_create(synced.clone(), PW, retired.clone())
        .unwrap()
        .publish(clock(), mac.clone(), DeviceState::new())
        .unwrap();
    let mut vault = open_with(&synced, &mac, retired.clone());
    let upload = |name: &str, body: &'static [u8]| Upload {
        thumbnail: None,
        attrs: Default::default(),
        name: name.into(),
        size: body.len() as u64,
        reader: Box::new(body),
    };
    vault.put_files(Id::ROOT, vec![upload("drop", b"drop-me")]).unwrap();
    // Alone, the declaration that the other devices are synced is enough.
    vault.remove(vault.resolve("/drop").unwrap()).unwrap();
    let blocks = |store: &Arc<dyn ObjectStore>| store.list("b/").unwrap().len();
    let alone = vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap();
    assert_eq!(alone.status, MaintenanceStatus::Reclaimed);
    assert!(alone.deleted_blocks >= 1);
    // With a phone writing too, deleting waits for the user.
    let phone = MemoryState::new();
    open_with(&synced, &phone, retired.clone()).put_files(Id::ROOT, vec![upload("phone", b"p")]).unwrap();
    vault.put_files(Id::ROOT, vec![upload("drop2", b"drop-me-too")]).unwrap();
    vault.remove(vault.resolve("/drop2").unwrap()).unwrap();
    let before = blocks(&synced);
    let waiting = vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap();
    assert_eq!(waiting.status, MaintenanceStatus::NeedsConsent);
    assert_eq!(blocks(&synced), before);
    // Counting still works without it.
    assert_eq!(vault.reclaim_retired(RetiredReclaim::Audit).unwrap().status, MaintenanceStatus::Audited);
    let consent = vault.reclaim_consent();
    let done = vault.reclaim_retired_with_consent(&consent).unwrap();
    assert_eq!(done.status, MaintenanceStatus::Reclaimed);
    assert!(done.deleted_blocks >= 1 && blocks(&synced) < before);
    let mut body = Vec::new();
    let vault = open_with(&synced, &phone, retired);
    vault.open_file(vault.resolve("/phone").unwrap()).unwrap().read_to_end(&mut body).unwrap();
    assert_eq!(body, b"p");
}

fn retired(vault: &Vault, writer: Id) -> bool {
    vault.members().iter().find(|m| m.writer == writer).expect("a member").retired
}
fn other_writer(vault: &Vault) -> Id {
    vault.members().iter().find(|m| !m.this_device).expect("another writer").writer
}

#[test]
fn retiring_the_other_writer_restores_automatic_reclamation_and_deletes_nothing() {
    let (inner, store, mac, _phone) = two_writers();
    let due = VaultConfig { maintain_after_pages: 1, ..config() };
    let mut vault = open_with(&store, &mac, due.clone());
    let phone_id = other_writer(&vault);
    let before = objects(&inner);
    let expected = contents(&vault);
    vault.retire_writer(phone_id).unwrap();
    assert!(retired(&vault, phone_id));
    assert!(
        !objects(&inner).iter().any(|o| !before.contains(o) && !o.starts_with("o/") && !o.starts_with("c/")),
        "one commit, no block"
    );
    assert_eq!(vault.reclaim_consent().writers().len(), 0, "the retired identity needs no consent");
    assert_eq!(vault.reclaim_consent().to_token(), "none");
    // Retiring again at the same commit publishes nothing.
    let after = objects(&inner);
    vault.retire_writer(phone_id).unwrap();
    assert_eq!(objects(&inner), after);
    // Maintenance now runs on its own, and every device still sees the phone's files.
    let report = vault.maintain_if_due().unwrap().expect("due");
    assert_eq!(report.status, MaintenanceStatus::Reclaimed);
    for other in [read_only(&store), open_with(&store, &mac, due), open(&store, &_phone)] {
        assert_eq!(contents(&other), expected);
        assert!(retired(&other, phone_id), "every device sees the retirement");
    }
    // The activity report says so too.
    let report = vault.activity(10).unwrap();
    assert!(report.writers.iter().any(|w| w.writer == phone_id && w.retired));
}

#[test]
fn a_retired_writer_that_writes_again_is_revived_and_needs_consent_again() {
    let (_inner, store, mac, phone) = two_writers();
    let mut vault = open(&store, &mac);
    let phone_id = other_writer(&vault);
    vault.retire_writer(phone_id).unwrap();
    // The old device was not gone after all.
    put(&mut open(&store, &phone), "phone", b"back");
    vault.refresh().unwrap();
    assert!(!retired(&vault, phone_id), "a commit past the retirement revives the identity");
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::NeedsConsent);
    assert_eq!(vault.reclaim_consent().writers().len(), 1);
    assert_eq!(contents(&vault).iter().find(|(n, _)| n == "phone").unwrap().1, b"back");
    // Retired again, after its newest change is merged.
    vault.retire_writer(phone_id).unwrap();
    assert!(retired(&vault, phone_id));
    assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::Reclaimed);
    // The phone itself keeps working and sees itself retired until it writes.
    let phone_vault = open(&store, &phone);
    assert!(phone_vault.members().iter().any(|m| m.this_device && m.retired));
}

#[test]
fn retiring_is_refused_for_this_device_unknown_writers_readers_and_unmerged_heads() {
    let (_inner, store, mac, phone) = two_writers();
    let mut vault = open(&store, &mac);
    let own = vault.members().iter().find(|m| m.this_device).unwrap().writer;
    let phone_id = other_writer(&vault);
    assert!(matches!(vault.retire_writer(own), Err(crymovault::Error::InvalidName(_))));
    assert!(matches!(vault.retire_writer(Id([77; 16])), Err(crymovault::Error::NotFound(_))));
    assert!(matches!(read_only(&store).retire_writer(phone_id), Err(crymovault::Error::ReadOnly)));
    // The phone writes; a refresh merges its newest commit, after which retiring is allowed.
    put(&mut open(&store, &phone), "phone", b"newer");
    vault.refresh().unwrap();
    vault.retire_writer(phone_id).unwrap();
    assert_eq!(contents(&vault).iter().find(|(n, _)| n == "phone").unwrap().1, b"newer");
}

#[test]
fn retirement_converges_whatever_order_three_devices_merge_in() {
    let (_inner, store, mac, phone) = two_writers();
    let tablet = MemoryState::new();
    put(&mut open(&store, &tablet), "tablet", b"t");
    let phone_id = open(&store, &phone).members().iter().find(|m| m.this_device).unwrap().writer;
    // The mac retires the phone while the tablet, unaware, merges a newer phone commit.
    let mut mac_vault = open(&store, &mac);
    mac_vault.refresh().unwrap();
    mac_vault.retire_writer(phone_id).unwrap();
    put(&mut open(&store, &phone), "phone", b"after");
    let mut tablet_vault = open(&store, &tablet);
    tablet_vault.refresh().unwrap();
    put(&mut tablet_vault, "tablet", b"t2");
    // Every device, in any order, ends with the phone active: its newest commit is past the retirement.
    for state in [&mac, &tablet, &phone] {
        let mut v = open(&store, state);
        v.refresh().unwrap();
        assert!(!retired(&v, phone_id), "the phone wrote after it was retired");
        assert_eq!(contents(&v).iter().find(|(n, _)| n == "phone").unwrap().1, b"after");
    }
    // Retired again once everyone has merged: it stays retired everywhere.
    let mut v = open(&store, &mac);
    v.refresh().unwrap();
    v.retire_writer(phone_id).unwrap();
    for state in [&mac, &tablet] {
        let mut v = open(&store, state);
        v.refresh().unwrap();
        assert!(retired(&v, phone_id));
        let consent = v.reclaim_consent();
        assert_eq!(consent.writers().len(), 1, "only the other active device remains in the consent");
        assert!(!consent.writers().contains_key(&phone_id));
    }
}
