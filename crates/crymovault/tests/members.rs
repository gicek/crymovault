//! Writer identities and the member list (docs/FORMAT.md, members). Identities have no
//! lifecycle state; a device joins anew whenever it cannot go on under its identity (state
//! lost, restored from a backup, continued elsewhere).

use std::io::Read;
use std::sync::Arc;

use crymovault::{Access, DeviceState, MemoryState, StateFile, Vault};
use crymovault::{Fault, FaultStore, Id, KdfParams, ManualClock, MemStore, ObjectStore, Secret, VaultConfig};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}

struct Device {
    store: Arc<dyn ObjectStore>,
    state: Arc<MemoryState>,
    label: &'static str,
}
impl Device {
    fn new(store: &Arc<dyn ObjectStore>, label: &'static str) -> Self {
        Self { store: store.clone(), state: MemoryState::new(), label }
    }
    fn create(store: &Arc<dyn ObjectStore>, label: &'static str) -> Self {
        let device = Self::new(store, label);
        let mut initial = DeviceState::new();
        initial.set_label(label);
        Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock(), device.state.clone(), initial)
            .unwrap();
        device
    }
    fn saved(&self) -> DeviceState {
        self.state.saved().unwrap_or_else(|| {
            let mut state = DeviceState::new();
            state.set_label(self.label);
            state
        })
    }
    fn open(&self) -> Vault {
        Vault::unlock(
            self.store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            self.state.clone(),
            self.saved(),
            Access::Write,
        )
        .unwrap()
    }
    /// Opens with an earlier copy of this device's state (a backup restored).
    fn open_with(&self, state: DeviceState) -> Vault {
        Vault::unlock(
            self.store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            state,
            Access::Write,
        )
        .unwrap()
    }
    fn reader(&self) -> Vault {
        Vault::unlock(
            self.store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap()
    }
}

fn names(vault: &Vault) -> Vec<String> {
    vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect()
}
fn read(vault: &Vault, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(vault.resolve(path).unwrap()).unwrap().read_to_end(&mut out).unwrap();
    out
}
/// (label, newest commit) of every member, for comparing what devices know.
fn roster(vault: &Vault) -> Vec<(String, u64)> {
    let mut out: Vec<_> = vault.members().into_iter().map(|member| (member.label, member.seq)).collect();
    out.sort();
    out
}
fn put(vault: &mut Vault, name: &str, body: &[u8]) {
    vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap();
}

#[test]
fn writers_join_with_their_device_names_and_readers_never_join() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let mac = Device::create(&store, "Mac");
    let phone = Device::new(&store, "iPhone");
    put(&mut phone.open(), "from phone", b"p");
    let reader = mac.reader();
    assert_eq!(reader.list(Id::ROOT).unwrap().len(), 1);
    let members = mac.open().members();
    assert_eq!(members.len(), 2, "the reader did not join");
    assert!(members.iter().all(|member| member.seq > 0));
    assert_eq!(roster(&reader).iter().map(|(label, _)| label.as_str()).collect::<Vec<_>>(), ["Mac", "iPhone"]);
    assert_eq!(members.iter().filter(|member| member.this_device).count(), 1);
    // Opening to write without writing registers nothing either.
    let tablet = Device::new(&store, "iPad");
    drop(tablet.open());
    assert_eq!(mac.reader().members().len(), 2);
}

#[test]
fn a_device_whose_state_was_lost_rejoins_under_a_new_identity() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let mac = Device::create(&store, "Mac");
    let phone = Device::new(&store, "iPhone");
    put(&mut phone.open(), "a", b"1");
    // The phone is set up again (its state gone) and writes.
    let mut fresh = DeviceState::new();
    fresh.set_label("iPhone");
    let mut again = phone.open_with(fresh);
    assert_eq!(names(&again), ["a"]);
    put(&mut again, "b", b"2");
    let reader = mac.reader();
    assert_eq!(names(&reader), ["a", "b"]);
    assert!(reader.is_complete(), "{:?}", reader.issues());
    let members = reader.members();
    assert_eq!(members.len(), 3);
    assert_eq!(members.iter().filter(|member| member.label == "iPhone").count(), 2);
    // The old identity's last commit is still what the member list shows for it.
    assert!(members.iter().all(|member| member.seq > 0));
}

#[test]
fn a_device_whose_slots_storage_lost_while_it_had_a_pending_publication_heals_itself() {
    // When the pending publication cannot go out because this identity's own slots are gone,
    // the device joins anew and publishes its saved changes under the new identity instead of
    // failing for good.
    let base = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = base.clone();
    let mac = Device::create(&store, "Mac");
    put(&mut mac.open(), "one", b"1");
    let snapshot = base.snapshot();
    let saved = mac.saved();
    let mut interrupted = 0;
    for allowed in 0..60u64 {
        // Every interruption point of the next write, each on a fresh copy of the vault.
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
                .and_then(|mut vault| vault.put_file(Id::ROOT, "two", 1, &b"2"[..]));
        if result.is_ok() {
            break;
        }
        interrupted += 1;
        // Storage then loses every slot of this writer (the only one).
        for slot in copy.snapshot().keys().filter(|path| path.starts_with("c/")).cloned().collect::<Vec<_>>() {
            copy.delete(&slot).unwrap();
        }
        let again = Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            state.clone(),
            state.saved().unwrap(),
            Access::Write,
        );
        let mut vault = again.unwrap_or_else(|error| panic!("after {allowed} writes: {error:?}"));
        assert_eq!(read(&vault, "one"), b"1", "after {allowed}");
        put(&mut vault, "three", b"3");
        let reader = Device::new(&store, "reader").reader();
        assert!(names(&reader).iter().any(|name| name == "three"), "after {allowed}: {:?}", names(&reader));
        assert_eq!(read(&reader, "one"), b"1", "after {allowed}");
        // The new identity is a second "Mac"; the lost one is reported, not hidden.
        assert_eq!(reader.members().iter().filter(|member| member.label == "Mac").count(), 2, "after {allowed}");
    }
    assert!(interrupted >= 3, "the write was interrupted at each of its writes: {interrupted}");
}

#[test]
fn a_device_restored_from_an_old_state_rejoins_instead_of_forking() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let mac = Device::create(&store, "Mac");
    let phone = Device::new(&store, "iPhone");
    put(&mut phone.open(), "one", b"1");
    let backup = phone.saved();
    put(&mut phone.open(), "two", b"2");
    // The phone is restored from the backup and writes again.
    let mut restored = phone.open_with(backup);
    assert_eq!(names(&restored), ["one", "two"], "what was published stays readable");
    put(&mut restored, "three", b"3");
    let reader = mac.reader();
    assert_eq!(names(&reader), ["one", "three", "two"]);
    assert!(reader.is_complete(), "no fork: {:?}", reader.issues());
    assert_eq!(reader.members().iter().filter(|member| member.label == "iPhone").count(), 2);
    // The copy that kept the newer state can still write under the old identity.
    put(&mut phone.open(), "four", b"4");
    assert_eq!(names(&mac.reader()), ["four", "one", "three", "two"]);
    assert!(mac.reader().is_complete());
}

#[test]
fn members_and_names_converge_whatever_order_devices_learn_them_in() {
    for seed in 1..=10u64 {
        let mut random = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut below = |n: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random % n as u64) as usize
        };
        let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
        let labels = ["d0", "d1", "d2", "d3"];
        let devices: Vec<Device> = labels
            .iter()
            .enumerate()
            .map(|(i, label)| if i == 0 { Device::create(&store, label) } else { Device::new(&store, label) })
            .collect();
        let mut vaults: Vec<Option<Vault>> = devices.iter().map(|device| Some(device.open())).collect();
        let mut uploaded = Vec::new();
        let (mut restores, mut rejoined) = (0, 0);
        for step in 0..40 {
            let d = below(devices.len());
            let Some(vault) = vaults[d].as_mut() else {
                vaults[d] = Some(devices[d].open());
                continue;
            };
            match below(6) {
                0 => vaults[d] = Some(devices[d].open()),
                1 | 2 => {
                    if vault.can_write() {
                        let name = format!("s{seed}-{step:02}");
                        put(vault, &name, b"x");
                        uploaded.push(name);
                    }
                }
                3 => {
                    // A backup of this device's state is restored and written from.
                    let mut restored = devices[d].open_with(devices[d].saved());
                    if restored.can_write() {
                        let name = format!("s{seed}-{step:02}-restored");
                        put(&mut restored, &name, b"r");
                        uploaded.push(name);
                        restores += 1;
                    }
                }
                4 if below(3) == 0 => {
                    // The device is set up again from nothing and writes.
                    let mut fresh = DeviceState::new();
                    fresh.set_label(labels[d]);
                    let mut again = devices[d].open_with(fresh);
                    let name = format!("s{seed}-{step:02}-rejoined");
                    put(&mut again, &name, b"j");
                    uploaded.push(name);
                    rejoined += 1;
                }
                _ => vaults[d] = None,
            }
        }
        // Every device opens (rescuing what it wrote after being stopped), then all agree.
        for device in &devices {
            drop(device.open());
        }
        let expected_roster = roster(&devices[0].reader());
        let expected_names = names(&devices[0].reader());
        for device in &devices {
            let vault = device.open();
            assert_eq!(roster(&vault), expected_roster, "seed {seed}");
            assert_eq!(names(&vault), expected_names, "seed {seed}");
            assert!(vault.is_complete(), "seed {seed}: {:?}", vault.issues());
        }
        // Nothing written was lost, whoever was stopped meanwhile: every upload is listed.
        uploaded.sort();
        assert_eq!(expected_names, uploaded, "seed {seed}");
        eprintln!(
            "seed {seed}: {} uploads, {restores} restored states, {rejoined} rejoined, {} members",
            uploaded.len(),
            expected_roster.len()
        );
    }
}

#[test]
fn two_copies_of_one_state_writing_at_once_both_keep_their_changes() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let mac = Device::create(&store, "Mac");
    let phone = Device::new(&store, "iPhone");
    put(&mut phone.open(), "base", b"0");
    // Two copies of the same state are open at once and both write.
    let mut first = phone.open();
    let mut second = phone.open_with(phone.saved());
    put(&mut first, "from first", b"1");
    // The second finds its identity continued by the first: it writes under a new one, with
    // no error for the caller, and its change lands.
    put(&mut second, "from second", b"2");
    assert!(second.can_write());
    let reader = mac.reader();
    assert_eq!(names(&reader), ["base", "from first", "from second"]);
    assert_eq!(read(&reader, "from second"), b"2");
    assert!(reader.is_complete(), "{:?}", reader.issues());
    assert_eq!(reader.members().iter().filter(|member| member.label == "iPhone").count(), 2);
}

/// Fails every read of the control area with a storage error while `down`, as an outage or a
/// sync client that has not delivered a slot yet would. Listings and everything else go through.
struct ControlOutage {
    inner: Arc<dyn ObjectStore>,
    down: std::sync::atomic::AtomicBool,
    truncate: bool,
}
impl ControlOutage {
    fn new(inner: Arc<dyn ObjectStore>, truncate: bool) -> Arc<Self> {
        Arc::new(Self { inner, down: std::sync::atomic::AtomicBool::new(true), truncate })
    }
    fn heal(&self) {
        self.down.store(false, std::sync::atomic::Ordering::SeqCst);
    }
    fn failing(&self, path: &str) -> bool {
        self.down.load(std::sync::atomic::Ordering::SeqCst) && path.starts_with("c/")
    }
}
impl ObjectStore for ControlOutage {
    fn get(&self, path: &str) -> crymovault::Result<Vec<u8>> {
        if self.failing(path) {
            return Err(crymovault::Error::Store("outage".into()));
        }
        self.inner.get(path)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> crymovault::Result<Vec<u8>> {
        if self.failing(path) {
            if self.truncate {
                return Ok(self.inner.get_range(path, start, len)?.into_iter().take(100).collect());
            }
            return Err(crymovault::Error::Store("outage".into()));
        }
        self.inner.get_range(path, start, len)
    }
    fn put(&self, path: &str, data: &[u8]) -> crymovault::Result<()> {
        self.inner.put(path, data)
    }
    fn create_exclusive(&self, path: &str, data: &[u8]) -> crymovault::Result<()> {
        self.inner.create_exclusive(path, data)
    }
    fn create_immutable(&self, path: &str, data: &[u8]) -> crymovault::Result<()> {
        self.inner.create_immutable(path, data)
    }
    fn delete(&self, path: &str) -> crymovault::Result<()> {
        self.inner.delete(path)
    }
    fn present(&self, path: &str) -> crymovault::Result<bool> {
        self.inner.present(path)
    }
    fn list(&self, prefix: &str) -> crymovault::Result<Vec<crymovault::store::ObjectInfo>> {
        self.inner.list(prefix)
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> crymovault::Result<Vec<crymovault::store::ObjectInfo>> {
        self.inner.list_bounded(prefix, limit)
    }
    fn consistent_listing(&self) -> bool {
        true
    }
}

#[test]
fn a_transient_error_reading_its_own_slot_keeps_the_identity() {
    // An outage or a half-delivered slot is an error of this open, not a fact about the
    // identity: only a permanent loss of the device's own slots makes it join anew. Replacing
    // the identity on a transient error would leave a dead member behind, whose consent a
    // single-device vault would then wait for before reclaiming.
    for truncate in [false, true] {
        let base: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
        let mac = Device::create(&base, "Mac");
        put(&mut mac.open(), "one", b"1");
        let outage = ControlOutage::new(base.clone(), truncate);
        let flaky: Arc<dyn ObjectStore> = outage.clone();
        let during = Vault::unlock(
            flaky.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            mac.state.clone(),
            mac.saved(),
            Access::Write,
        );
        let expected = if truncate { "Truncated" } else { "Store" };
        assert_eq!(format!("{:?}", during.err().expect("the open fails during the outage")), expected);
        outage.heal();
        let mut vault = Vault::unlock(
            flaky,
            clock(),
            &Secret::Password(PW),
            config(),
            mac.state.clone(),
            mac.saved(),
            Access::Write,
        )
        .unwrap();
        put(&mut vault, "two", b"2");
        assert_eq!(vault.members().len(), 1, "the identity was kept (truncate = {truncate})");
        assert!(vault.members()[0].this_device);
        assert_eq!(read(&vault, "one"), b"1");
        assert_eq!(Device::new(&base, "reader").reader().members().len(), 1);
    }
}
