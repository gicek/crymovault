//! Changes left unpublished across maintenance generations (docs/FORMAT.md, deletion evidence
//! and drafts): one generation behind they are published as before; further behind, the
//! versions made here are kept as drafts instead.

use std::io::Read;
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Error, Fault, FaultStore, Id, KdfParams, MaintenanceStatus, ManualClock, MemStore,
    MemoryState, ObjectStore, Secret, Splice, Vault, VaultConfig,
};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn open_as(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, access: Access) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, access).unwrap()
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    open_as(store, state, Access::Write)
}
fn read_only(store: &Arc<dyn ObjectStore>) -> Vault {
    open_as(store, &MemoryState::new(), Access::Read)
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
fn put(vault: &mut Vault, name: &str, body: &[u8]) -> Id {
    vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap()
}
fn read(vault: &Vault, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(vault.resolve(path).unwrap()).unwrap().read_to_end(&mut out).unwrap();
    out
}
fn names(vault: &Vault) -> Vec<(String, bool)> {
    let mut names: Vec<(String, bool)> =
        vault.list(Id::ROOT).unwrap().into_iter().map(|item| (item.name, item.incomplete)).collect();
    names.sort();
    names
}
/// Reclaims as the Mac does when the user has agreed to the writers seen now.
fn reclaim(vault: &mut Vault) {
    vault.refresh().unwrap();
    let consent = vault.reclaim_consent();
    let status = vault.maintain_with_consent(&consent).unwrap().status;
    assert_eq!(status, MaintenanceStatus::Reclaimed, "{:?} {:?}", vault.issues(), vault.list(Id::ROOT).unwrap());
}

/// One point at which the phone's upload of `offline` was cut off.
struct Cut {
    fault: u64,
    store: Arc<dyn ObjectStore>,
    mac: Vault,
    phone: Arc<MemoryState>,
    /// Whether the Mac sees the upload as announced and unfinished.
    announced: bool,
}

/// Every point at which the phone's upload of `offline` can be cut off, each in a vault of
/// its own that the Mac and the phone both write to. Depending on the point, the commit
/// that announces the upload or the one that gives the file its content stays saved in the
/// phone's state, unpublished.
fn cuts() -> Vec<Cut> {
    let mut cuts = Vec::new();
    for fault in 1..40 {
        let (_inner, store, state) = create();
        let phone = MemoryState::new();
        let mut mac = open(&store, &state);
        put(&mut mac, "a", b"1");
        put(&mut open(&store, &phone), "p", b"p");
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), fault, Fault::Lost));
        let saved = phone.saved().unwrap();
        let Ok(mut vault) =
            Vault::unlock(flaky, clock(), &Secret::Password(PW), config(), phone.clone(), saved, Access::Write)
        else {
            continue;
        };
        if vault.put_file(Id::ROOT, "offline", 3, &b"off"[..]).is_ok() {
            break;
        }
        drop(vault);
        mac.refresh().unwrap();
        let announced = names(&mac).contains(&("offline".to_string(), true));
        cuts.push(Cut { fault, store, mac, phone, announced });
    }
    assert!(cuts.iter().any(|cut| cut.announced) && cuts.iter().any(|cut| !cut.announced));
    cuts
}

#[test]
fn changes_one_generation_behind_are_published_when_the_device_returns() {
    let mut finished = 0;
    for mut cut in cuts() {
        put(&mut cut.mac, "a", b"2");
        reclaim(&mut cut.mac);
        let phone = open(&cut.store, &cut.phone);
        assert!(phone.drafts().unwrap().is_empty(), "fault {}", cut.fault);
        assert!(phone.is_complete(), "fault {}: {:?}", cut.fault, phone.issues());
        let other = read_only(&cut.store);
        assert_eq!(names(&other), names(&phone), "fault {}", cut.fault);
        if names(&phone).contains(&("offline".to_string(), false)) {
            finished += 1;
            assert_eq!(read(&other, "offline"), b"off", "fault {}", cut.fault);
        }
    }
    assert!(finished > 1, "the saved commit of a finished upload is published");
}

#[test]
fn changes_two_generations_behind_keep_their_versions_as_drafts() {
    let mut kept = 0;
    for mut cut in cuts() {
        let fault = cut.fault;
        for body in [b"2", b"3"] {
            put(&mut cut.mac, "a", body);
            reclaim(&mut cut.mac);
        }
        // The phone returns two generations later: nothing tells it whether the blocks of
        // its upload are still there, so the file is not given that content.
        let phone = open(&cut.store, &cut.phone);
        assert!(phone.is_complete(), "fault {fault}: {:?}", phone.issues());
        assert_eq!(names(&read_only(&cut.store)), names(&phone), "fault {fault}");
        let drafts = phone.drafts().unwrap();
        if drafts.is_empty() {
            continue;
        }
        kept += 1;
        assert!(names(&phone).contains(&("offline".to_string(), true)), "fault {fault}");
        assert_eq!(drafts.len(), 1, "fault {fault}");
        assert_eq!((drafts[0].name.as_str(), drafts[0].size), ("offline", 3));
        // The upload was announced before the first reclaim, so its blocks were kept: the
        // draft reads whole, and the user puts it back as a new upload.
        let mut body = Vec::new();
        phone.open_draft(drafts[0].id).unwrap().read_to_end(&mut body).unwrap();
        assert_eq!(body, b"off");
        // The drafts outlive the session.
        drop(phone);
        let mut phone = open(&cut.store, &cut.phone);
        assert_eq!(phone.drafts().unwrap(), drafts);
        put(&mut phone, "offline", &body);
        phone.discard_drafts(&[drafts[0].id, Id([9; 16])]).unwrap();
        assert!(phone.drafts().unwrap().is_empty());
        assert!(matches!(phone.open_draft(drafts[0].id), Err(Error::NotFound(_))));
        drop(phone);
        assert!(open(&cut.store, &cut.phone).drafts().unwrap().is_empty());
        assert_eq!(read(&read_only(&cut.store), "offline"), b"off");
    }
    assert!(kept > 1, "a finished upload left unpublished becomes a draft");
}

#[test]
fn an_upload_cancelled_elsewhere_leaves_no_draft() {
    for mut cut in cuts().into_iter().filter(|cut| cut.announced) {
        // The user deletes the unfinished upload on the Mac; two reclaims follow.
        cut.mac.remove(cut.mac.resolve("offline").unwrap()).unwrap();
        reclaim(&mut cut.mac);
        put(&mut cut.mac, "a", b"2");
        reclaim(&mut cut.mac);
        let phone = open(&cut.store, &cut.phone);
        assert_eq!(names(&phone), [("a".to_string(), false), ("p".to_string(), false)], "fault {}", cut.fault);
        assert!(phone.drafts().unwrap().is_empty(), "fault {}", cut.fault);
        assert_eq!(names(&read_only(&cut.store)), names(&phone), "fault {}", cut.fault);
    }
}

#[test]
fn an_edit_two_generations_behind_leaves_the_file_as_the_vault_has_it() {
    // Every point at which the phone's edit can be cut off, each in a vault of its own.
    let mut drafts_seen = 0;
    let mut cut_off = 0;
    for fault in 1..60 {
        let (_inner, store, state) = create();
        let phone = MemoryState::new();
        let mut mac = open(&store, &state);
        put(&mut mac, "doc", &vec![7u8; 200_000]);
        let version = {
            let mut plain = open(&store, &phone);
            put(&mut plain, "p", b"p");
            plain.content_version(plain.resolve("doc").unwrap()).unwrap()
        };
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), fault, Fault::Lost));
        let saved = phone.saved().unwrap_or_default();
        let Ok(mut vault) =
            Vault::unlock(flaky, clock(), &Secret::Password(PW), config(), phone.clone(), saved, Access::Write)
        else {
            continue;
        };
        let Ok(node) = vault.resolve("doc") else { continue };
        if vault.edit(node, &version, vec![Splice::bytes(0, 4, b"edit")]).is_ok() {
            continue;
        }
        drop(vault);
        cut_off += 1;
        // The Mac replaces the file and reclaims twice: the edit's base version is gone.
        for round in 0..2u8 {
            put(&mut mac, "doc", &[round; 10]);
            reclaim(&mut mac);
        }
        let phone_vault = open(&store, &phone);
        assert_eq!(read(&phone_vault, "doc"), [1u8; 10], "fault {fault}: the vault's version stays");
        assert!(phone_vault.is_complete(), "fault {fault}: {:?}", phone_vault.issues());
        assert_eq!(read(&read_only(&store), "doc"), [1u8; 10], "fault {fault}");
        for draft in phone_vault.drafts().unwrap() {
            drafts_seen += 1;
            assert_eq!(draft.name, "doc");
            let mut out = Vec::new();
            // Its unchanged part was in blocks the Mac's reclaim deleted.
            let read = phone_vault.open_draft(draft.id).and_then(|mut r| Ok(r.read_to_end(&mut out)?));
            assert!(read.is_err(), "fault {fault}");
        }
    }
    assert!(cut_off > 0);
    assert!(drafts_seen > 0, "some cut leaves the edit's commit unpublished");
}
