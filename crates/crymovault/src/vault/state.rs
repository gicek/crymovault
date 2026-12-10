use super::*;
use crate::retired;

/// Largest local state: a pending publication holds at most 16 MiB of pages.
pub(super) const MAX_STATE_BYTES: usize = 64 << 20;

/// What this device keeps for one vault: its trusted anchors, its writer identity and
/// pending publication (encrypted pages only), its clock, the device name it joins with, and
/// its own changes not yet published (encrypted with a key derived from the vault's root key).
/// No keys, and no vault metadata in plaintext.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceState {
    /// Layout of this record; a file from a newer build is refused as a whole rather than
    /// misread.
    #[serde(default)]
    pub(super) schema: u16,
    pub(super) vault: Option<Id>,
    /// The highest header epoch this device unlocked: an older header (one brought back by
    /// the storage's version history, with a password slot that has been replaced) is refused
    /// with `RollbackDetected`.
    #[serde(default)]
    pub(super) header_epoch: u64,
    /// Two permitted local cache receipts during an atomic cache replacement, equal once confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mount_receipts: Option<[[u8; 32]; 2]>,
    pub(super) anchors: Vec<Anchor>,
    pub(super) writer: Option<WriterState>,
    pub(super) hlc: u64,
    /// Shown to the user in the member list of every device (encrypted in the vault).
    #[serde(default)]
    pub(super) label: String,
    /// This device's changes of the commit being published, until it is known to have landed
    /// safely (published, and not made unsafe by maintenance).
    #[serde(default)]
    pub(super) changes: Option<SavedChanges>,
    /// The latest maintenance plan this device knows (its heads select the views to read).
    #[serde(default)]
    pub(super) plan: Option<maintenance::Plan>,
    /// Content versions this device removed, until it reclaims their unreferenced blocks.
    /// `nonce(24) | ciphertext` under `K_local`, AAD `cmv/retired | vault_id` (see `retired.rs`).
    #[serde(default, with = "crate::object::byte_string")]
    pub(super) retired: Vec<u8>,
    /// What this device wrote since its last maintenance, for [`Vault::maintain_if_due`].
    #[serde(default)]
    pub(super) maintain: MaintainCounters,
    /// Hidden incomplete entries of a run of this identity (compaction, thumbnails) that may
    /// not have finished (announced, not yet completed); withdrawn by the next run.
    #[serde(default)]
    pub(super) compacting: Vec<Id>,
    /// Content versions this device made and could not publish: its changes were more than
    /// one maintenance generation behind, so nothing could tell whether their blocks were
    /// still in storage ([`Vault::drafts`]). A change set of those versions alone,
    /// `nonce(24) | ciphertext` under `K_local`, AAD `cmv/drafts | vault_id`.
    #[serde(default, with = "crate::object::byte_string")]
    pub(super) drafts: Vec<u8>,
    /// Objects [`Vault::sweep`] saw unneeded, by when it first did: deleted once they have
    /// stayed so for the grace period.
    #[serde(default)]
    pub(super) sweep: Vec<super::sweep::SweepMark>,
    /// When the view was last read from storage, on this device's clock (milliseconds).
    #[serde(default)]
    pub(super) view_ms: u64,
}

/// Since the last maintenance that reclaimed and left nothing to compact: metadata pages this
/// device's commits wrote, content versions it dropped, and blocks holding one file written on
/// its own, with their bytes. Heuristics for when to look, not
/// facts about storage; losing them only delays a run.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MaintainCounters {
    pub(super) pages: u64,
    pub(super) retired: u64,
    pub(super) solo_blocks: u64,
    pub(super) solo_bytes: u64,
}

/// A change set saved before the commit carrying it is published: under `writer`, as commit
/// `seq`, encrypted. Rebased and published again if that commit never lands.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SavedChanges {
    pub(super) writer: Id,
    pub(super) seq: u64,
    /// The maintenance generation the changes were made under: what they refer to was in
    /// storage then, and only later generations can have reclaimed it.
    #[serde(default)]
    pub(super) generation: u64,
    /// Any length: not a fixed-size encrypted page.
    #[serde(with = "crate::object::byte_string")]
    pub(super) sealed: Vec<u8>,
}

impl SavedChanges {
    pub(super) fn seal(
        context: &Context,
        writer: Id,
        seq: u64,
        generation: u64,
        changes: &view::ChangeSet,
    ) -> Result<Self> {
        let plaintext = Zeroizing::new(changes.encode()?);
        Ok(Self { writer, seq, generation, sealed: context.seal_local(writer, seq, &plaintext) })
    }
    pub(super) fn open(&self, context: &Context) -> Result<view::ChangeSet> {
        view::ChangeSet::decode(&context.open_local(self.writer, self.seq, &self.sealed)?)
    }
}

/// The layout of [`DeviceState`] this build writes.
pub(super) const DEVICE_STATE_SCHEMA: u16 = 1;

impl DeviceState {
    /// The state of a device that has not joined any vault yet, in this build's layout;
    /// [`Vault::unlock`] or [`PreparedVault::publish`] binds it to a vault on first use.
    pub fn new() -> Self {
        Self { schema: DEVICE_STATE_SCHEMA, ..Self::default() }
    }
    /// The device name a new writer identity joins with (at most 64 bytes are kept). An
    /// identity's name is written once, by its first commit.
    pub fn set_label(&mut self, label: &str) {
        self.label = label.to_owned();
    }
}

/// Persists [`DeviceState`] atomically. Implementations serialize use: one open vault per state.
pub trait StateFile: Send + Sync {
    /// Writes `state` whole, so that a crash leaves either the old or the new state. The
    /// vault calls it before every step that must survive a crash (anchors, a pending
    /// publication, retired content); an error fails the operation that needed it.
    fn save(&self, state: &DeviceState) -> Result<()>;
}

/// Device state in a local file, locked for the life of this value.
pub struct FileState {
    path: PathBuf,
    _lock: StateLock,
}

impl FileState {
    /// Takes the lock beside `path` for the life of the returned value and reads the state
    /// in the file, or starts a fresh [`DeviceState`] when there is none. Another process
    /// holding the lock is [`Error::StateInUse`]; a damaged file, one over 64 MiB, or one
    /// written by a newer build is [`Error::Corrupt`] (delete it, and the device joins the
    /// vault under a new identity; see docs/INTEGRATION.md).
    pub fn open(path: impl Into<PathBuf>) -> Result<(Arc<Self>, DeviceState)> {
        use std::io::Read;
        let path = path.into();
        let lock = lock_state(&path)?;
        let state = if path.exists() {
            let mut bytes = Vec::new();
            std::fs::File::open(&path)?.take(MAX_STATE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > MAX_STATE_BYTES {
                return Err(Error::Corrupt("device state size".into()));
            }
            // A damaged or unreadable file fails here with `Corrupt`; the remedy is to delete
            // it, after which the device joins the vault under a new identity (nothing in the
            // vault depends on it; docs/INTEGRATION.md).
            let state: DeviceState = crate::cbor::decode(&bytes)?;
            if state.schema > DEVICE_STATE_SCHEMA {
                return Err(Error::Corrupt("device state written by a newer version".into()));
            }
            state
        } else {
            DeviceState::new()
        };
        Ok((Arc::new(Self { path, _lock: lock }), state))
    }
    /// Where the state is kept.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl StateFile for FileState {
    fn save(&self, state: &DeviceState) -> Result<()> {
        let mut bytes = Vec::new();
        ciborium::into_writer(state, &mut bytes).map_err(|_| Error::Corrupt("device state".into()))?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(Error::RequestTooLarge);
        }
        crate::store::write_atomic(&self.path, &bytes)
    }
}

/// Device state in memory, for tests.
#[derive(Default)]
pub struct MemoryState(Mutex<Option<DeviceState>>);

impl MemoryState {
    /// A holder with nothing saved yet.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    /// The state saved last, or `None` before any save: what a test hands to the next
    /// [`Vault::unlock`] to continue as the same device.
    pub fn saved(&self) -> Option<DeviceState> {
        self.0.lock().expect("memory state").clone()
    }
}

impl StateFile for MemoryState {
    fn save(&self, state: &DeviceState) -> Result<()> {
        *self.0.lock().expect("memory state") = Some(state.clone());
        Ok(())
    }
}

/// The publisher's journal: saves the writer state as part of the whole device state.
pub(super) struct StateJournal {
    pub(super) file: Arc<dyn StateFile>,
    pub(super) device: Arc<Mutex<DeviceState>>,
}

impl Journal for StateJournal {
    fn save(&mut self, writer: &WriterState) -> Result<()> {
        let mut device = self.device.lock().expect("device state");
        let mut next = device.clone();
        next.writer = Some(writer.clone());
        self.file.save(&next)?;
        *device = next;
        Ok(())
    }
}

/// Tracks a mount's cache in the independently locked device state. Receipts are opaque.
pub struct MountCacheAnchor {
    file: Arc<dyn StateFile>,
    device: Arc<Mutex<DeviceState>>,
}

impl MountCacheAnchor {
    /// Verify a receipt before replay touches any cache files. A device that has never tracked
    /// a cache accepts one only when `allow_unenrolled` says so.
    pub fn verify(&self, receipt: [u8; 32], allow_unenrolled: bool) -> Result<()> {
        match self.device.lock().expect("device state").mount_receipts {
            Some(pair) if pair.contains(&receipt) => Ok(()),
            None if allow_unenrolled => Ok(()),
            _ => Err(Error::RollbackDetected),
        }
    }

    /// Before a cache replacement allow both crash outcomes. After publication pass the
    /// new receipt twice to retire the old one. A device state without receipts enrolls on
    /// first use.
    pub fn transition(&self, current: [u8; 32], next: [u8; 32]) -> Result<()> {
        let mut device = self.device.lock().expect("device state");
        if let Some(allowed) = device.mount_receipts {
            if !allowed.contains(&current) {
                return Err(Error::RollbackDetected);
            }
            if allowed == [current, next] {
                return Ok(());
            }
        }
        let mut updated = device.clone();
        updated.mount_receipts = Some([current, next]);
        self.file.save(&updated)?;
        *device = updated;
        Ok(())
    }
}

impl DeviceState {
    /// Forgets the mount cache this device tracked: the next mount expects an empty cache
    /// directory (the receipts of one) and cleans up whatever is left there. For
    /// `crymomount cache discard`, after the user chose to drop a damaged or restored cache. The
    /// caller saves the state.
    pub fn discard_mount_cache(&mut self) {
        self.mount_receipts = Some([[0; 32]; 2]);
    }
}

fn encoded_len(state: &DeviceState) -> Result<usize> {
    let mut bytes = Vec::new();
    ciborium::into_writer(state, &mut bytes).map_err(|_| Error::Corrupt("device state".into()))?;
    Ok(bytes.len())
}

pub(super) fn forget_blocks(set: &mut retired::Set, deleted: &[(Id, u64)]) {
    let ids: HashSet<Id> = deleted.iter().map(|(id, _)| *id).collect();
    for record in &mut set.records {
        record.blocks.retain(|block| !ids.contains(&block.id));
    }
    set.drop_empty();
}

impl Vault {
    /// Key for CrymoMount's local write cache, derived from the root key.
    /// The cache file is not part of the vault format. Losing it loses only
    /// changes that have not been committed into the vault yet.
    pub fn mount_cache_key(&self) -> crate::crypto::Key {
        crate::crypto::hkdf(self.keys.root().as_ref(), &self.body.vault_id.0, b"cmv/mount-cache")
    }

    /// Independent local witness for the cache associated with this device state.
    pub fn mount_cache_anchor(&self) -> MountCacheAnchor {
        MountCacheAnchor { file: self.file.clone(), device: self.device.clone() }
    }

    /// The latest maintenance generation this device knows (0: none).
    pub(super) fn generation(&self) -> u64 {
        self.device.lock().expect("device state").plan.as_ref().map_or(0, |plan| plan.generation)
    }

    pub(super) fn save_device(&self, change: impl FnOnce(&mut DeviceState)) -> Result<()> {
        let mut device = self.device.lock().expect("device state");
        let mut next = device.clone();
        change(&mut next);
        self.file.save(&next)?;
        *device = next;
        Ok(())
    }

    /// Saves the change set a commit carries, with the content versions it drops registered
    /// for [`Vault::reclaim_retired`]: one state save, before the commit is published, so a
    /// version leaves the published view only after its blocks are noted. Registrations that
    /// would take the state past its limit are only counted; if even the count does not fit,
    /// the change set is saved without them (the blocks are then never reclaimed by that path).
    pub(super) fn save_changes(&self, saved: SavedChanges, notes: Vec<retired::Note>) -> Result<()> {
        let mut device = self.device.lock().expect("device state");
        let mut next = device.clone();
        next.changes = Some(saved);
        if !notes.is_empty() {
            let current = retired::Set::open(&self.context, &next.retired)?;
            let mut with_records = current.clone();
            let mut added = 0;
            for note in notes {
                if with_records.upsert(note.entry, note.versions, note.blocks) {
                    added += 1;
                }
            }
            if added > 0 {
                let mut as_records = next.clone();
                as_records.retired = with_records.seal(&self.context)?;
                let mut counted = current;
                counted.unrecorded += added;
                let mut as_count = next.clone();
                as_count.retired = counted.seal(&self.context)?;
                match retired::admit(encoded_len(&as_records)?, || encoded_len(&as_count), self.state_limit)? {
                    retired::Admission::Records => next = as_records,
                    retired::Admission::CountOnly => next = as_count,
                    retired::Admission::Neither => {}
                }
            }
        }
        self.file.save(&next)?;
        *device = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, ManualClock, MemStore};

    const PW: &str = "pw";

    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(1_700_000_000_000))
    }
    fn config() -> VaultConfig {
        VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
    }
    fn create(file: Arc<dyn StateFile>, device: DeviceState) -> (Vault, Arc<MemStore>) {
        let store = Arc::new(MemStore::new(clock()));
        let (vault, _) =
            Vault::prepare_create(store.clone(), PW, config()).unwrap().publish(clock(), file, device).unwrap();
        (vault, store)
    }
    fn encoded(state: &DeviceState) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(state, &mut bytes).unwrap();
        bytes
    }
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    /// Counts saves, keeping the last state.
    #[derive(Default)]
    struct CountingState {
        saves: Mutex<usize>,
        last: MemoryState,
    }
    impl StateFile for CountingState {
        fn save(&self, state: &DeviceState) -> Result<()> {
            *self.saves.lock().unwrap() += 1;
            self.last.save(state)
        }
    }
    fn saves(file: &CountingState) -> usize {
        *file.saves.lock().unwrap()
    }

    /// Refuses every save.
    struct FailingState;
    impl StateFile for FailingState {
        fn save(&self, _: &DeviceState) -> Result<()> {
            Err(Error::Store("refused".into()))
        }
    }

    #[test]
    fn a_new_device_state_is_in_this_builds_layout_and_bound_to_nothing() {
        let state = DeviceState::new();
        assert_eq!(state.schema, DEVICE_STATE_SCHEMA);
        assert!(state.vault.is_none() && state.writer.is_none() && state.anchors.is_empty());
        assert_eq!((state.hlc, state.label.as_str(), state.header_epoch), (0, "", 0));
        assert!(state.changes.is_none() && state.plan.is_none() && state.retired.is_empty());
        assert_eq!(state.maintain, MaintainCounters::default());
        assert!(state.compacting.is_empty() && state.mount_receipts.is_none() && state.drafts.is_empty());
        assert_eq!(DeviceState::default().schema, 0, "a file without the field reads as the first layout");
    }

    #[test]
    fn the_label_is_kept_whole_in_the_state_and_survives_encoding() {
        let mut state = DeviceState::new();
        state.set_label("Laptop \u{e9}");
        state.set_label(&"x".repeat(100));
        state.hlc = 42;
        state.compacting = vec![Id([1; 16])];
        state.maintain = MaintainCounters { pages: 1, retired: 2, solo_blocks: 3, solo_bytes: 4 };
        let decoded: DeviceState = crate::cbor::decode(&encoded(&state)).unwrap();
        assert_eq!(decoded.label, "x".repeat(100));
        assert_eq!((decoded.hlc, decoded.schema), (42, DEVICE_STATE_SCHEMA));
        assert_eq!(decoded.compacting, state.compacting);
        assert_eq!(decoded.maintain, state.maintain);
        assert!(decoded.mount_receipts.is_none(), "absent receipts are not written");
        assert_eq!(encoded_len(&state).unwrap(), encoded(&state).len());
    }

    #[test]
    fn memory_state_holds_nothing_until_the_first_save() {
        let file = MemoryState::new();
        assert!(file.saved().is_none());
        let mut state = DeviceState::new();
        state.set_label("one");
        file.save(&state).unwrap();
        assert_eq!(file.saved().unwrap().label, "one");
        state.set_label("two");
        assert_eq!(file.saved().unwrap().label, "one", "a saved state is a copy");
        file.save(&state).unwrap();
        assert_eq!(file.saved().unwrap().label, "two");
    }

    #[test]
    fn file_state_starts_fresh_saves_whole_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.cbor");
        let (file, state) = FileState::open(&path).unwrap();
        assert_eq!(file.path(), path);
        assert_eq!(state.schema, DEVICE_STATE_SCHEMA);
        assert!(!path.exists(), "nothing written before the first save");
        let lock = {
            let mut name = path.clone().into_os_string();
            name.push(".lock");
            PathBuf::from(name)
        };
        assert!(lock.exists(), "the lock sidecar is created by opening");
        let mut saved = DeviceState::new();
        saved.set_label("mine");
        saved.hlc = 7;
        file.save(&saved).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), encoded(&saved));
        drop(file);
        let (_, reopened) = FileState::open(&path).unwrap();
        assert_eq!((reopened.label.as_str(), reopened.hlc), ("mine", 7));
    }

    #[test]
    fn a_state_file_held_by_another_opener_is_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.cbor");
        let (held, _) = FileState::open(&path).unwrap();
        assert!(matches!(FileState::open(&path), Err(Error::StateInUse)));
        assert!(crate::store::state_in_use(&path).unwrap());
        drop(held);
        assert!(!crate::store::state_in_use(&path).unwrap());
        let (_, state) = FileState::open(&path).unwrap();
        assert_eq!(state.schema, DEVICE_STATE_SCHEMA);
        let other = dir.path().join("other.cbor");
        assert!(FileState::open(&other).is_ok(), "another path is another lock");
    }

    #[test]
    fn a_damaged_or_newer_state_file_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.cbor");
        std::fs::write(&path, b"not cbor at all").unwrap();
        assert!(matches!(FileState::open(&path), Err(Error::Corrupt(_))));
        let mut newer = DeviceState::new();
        newer.schema = DEVICE_STATE_SCHEMA + 1;
        std::fs::write(&path, encoded(&newer)).unwrap();
        assert!(matches!(FileState::open(&path), Err(Error::Corrupt(_))));
        let mut unknown = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![(ciborium::Value::Text("extra".into()), ciborium::Value::Integer(1.into()))]),
            &mut unknown,
        )
        .unwrap();
        std::fs::write(&path, unknown).unwrap();
        assert!(matches!(FileState::open(&path), Err(Error::Corrupt(_))), "unknown fields are refused");
        std::fs::write(&path, encoded(&DeviceState::new())).unwrap();
        assert!(FileState::open(&path).is_ok());
    }

    #[test]
    fn the_saved_file_holds_no_key_and_no_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.cbor");
        let (file, device) = FileState::open(&path).unwrap();
        let (mut vault, _) = create(file, device);
        vault.put_file(Id::ROOT, "secret name", 3, &b"abc"[..]).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.is_empty());
        let root: &[u8] = vault.keys.root().as_ref();
        assert!(!contains(&bytes, root));
        assert!(!contains(&bytes, vault.mount_cache_key().as_ref()));
        assert!(!contains(&bytes, PW.as_bytes()));
        assert!(!contains(&bytes, b"secret name"));
    }

    #[test]
    fn the_state_journal_saves_the_writer_as_part_of_the_device_state() {
        let file = Arc::new(CountingState::default());
        let (vault, _) = create(file.clone(), DeviceState::new());
        let writer = vault.writer.as_ref().unwrap().state.clone();
        let mut device = DeviceState::new();
        device.set_label("journaled");
        let device = Arc::new(Mutex::new(device));
        let mut journal = StateJournal { file: file.clone(), device: device.clone() };
        let before = saves(&file);
        journal.save(&writer).unwrap();
        assert_eq!(saves(&file), before + 1);
        let saved = file.last.saved().unwrap();
        assert_eq!(saved.writer.as_ref().map(|state| state.writer()), Some(writer.writer()));
        assert_eq!(saved.label, "journaled");
        assert_eq!(device.lock().unwrap().writer.as_ref().map(|state| state.writer()), Some(writer.writer()));
    }

    #[test]
    fn a_failed_save_leaves_the_device_state_in_memory_as_it_was() {
        let (mut vault, _) = create(MemoryState::new(), DeviceState::new());
        vault.save_device(|device| device.label = "before".into()).unwrap();
        vault.file = Arc::new(FailingState);
        assert!(matches!(vault.save_device(|device| device.label = "after".into()), Err(Error::Store(_))));
        assert_eq!(vault.device.lock().unwrap().label, "before");
        let anchor = vault.mount_cache_anchor();
        assert!(matches!(anchor.transition([1; 32], [2; 32]), Err(Error::Store(_))));
        assert!(vault.device.lock().unwrap().mount_receipts.is_none());
        assert!(matches!(vault.mkdir(Id::ROOT, "d"), Err(Error::Store(_))), "a commit needs its state saved");
    }

    #[test]
    fn mount_cache_key_is_fixed_per_vault_and_differs_between_vaults() {
        let (vault, store) = create(MemoryState::new(), DeviceState::new());
        let key = vault.mount_cache_key();
        assert_eq!(*vault.mount_cache_key(), *key);
        let again = Vault::unlock(
            store,
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap();
        assert_eq!(*again.mount_cache_key(), *key, "the same on every device of the vault");
        let (other, _) = create(MemoryState::new(), DeviceState::new());
        assert_ne!(*other.mount_cache_key(), *key);
        assert_ne!(**vault.keys.root(), *key, "derived, not the root key");
    }

    #[test]
    fn a_device_that_never_tracked_a_cache_accepts_a_receipt_only_when_allowed() {
        let (vault, _) = create(MemoryState::new(), DeviceState::new());
        let anchor = vault.mount_cache_anchor();
        anchor.verify([1; 32], true).unwrap();
        assert!(matches!(anchor.verify([1; 32], false), Err(Error::RollbackDetected)));
    }

    #[test]
    fn a_transition_allows_both_outcomes_until_the_new_receipt_is_confirmed() {
        let file = Arc::new(CountingState::default());
        let (vault, _) = create(file.clone(), DeviceState::new());
        let anchor = vault.mount_cache_anchor();
        let (old, new, stranger) = ([1; 32], [2; 32], [3; 32]);
        let before = saves(&file);
        anchor.transition(old, new).unwrap();
        assert_eq!(saves(&file), before + 1);
        assert_eq!(file.last.saved().unwrap().mount_receipts, Some([old, new]));
        anchor.verify(old, false).unwrap();
        anchor.verify(new, false).unwrap();
        assert!(matches!(anchor.verify(stranger, true), Err(Error::RollbackDetected)), "enrolled: no longer open");
        anchor.transition(old, new).unwrap();
        assert_eq!(saves(&file), before + 1, "the same transition again saves nothing");
        assert!(matches!(anchor.transition(stranger, new), Err(Error::RollbackDetected)));
        assert_eq!(saves(&file), before + 1);
        anchor.transition(new, new).unwrap();
        assert_eq!(saves(&file), before + 2);
        assert!(matches!(anchor.verify(old, false), Err(Error::RollbackDetected)), "the old receipt is retired");
        anchor.verify(new, false).unwrap();
        assert!(matches!(anchor.transition(old, stranger), Err(Error::RollbackDetected)));
        anchor.transition(new, stranger).unwrap();
        anchor.verify(stranger, false).unwrap();
        assert_eq!(vault.device.lock().unwrap().mount_receipts, Some([new, stranger]));
    }

    #[test]
    fn discarding_the_mount_cache_expects_an_empty_one_next() {
        let (vault, _) = create(MemoryState::new(), DeviceState::new());
        let anchor = vault.mount_cache_anchor();
        anchor.transition([1; 32], [1; 32]).unwrap();
        vault.save_device(DeviceState::discard_mount_cache).unwrap();
        assert!(matches!(anchor.verify([1; 32], true), Err(Error::RollbackDetected)));
        anchor.verify([0; 32], false).unwrap();
        anchor.transition([0; 32], [5; 32]).unwrap();
        anchor.verify([5; 32], false).unwrap();
    }

    #[test]
    fn saved_changes_open_only_under_their_writer_and_sequence() {
        let (vault, _) = create(MemoryState::new(), DeviceState::new());
        let writer = vault.writer_id().unwrap();
        let changes = view::ChangeSet::default();
        let saved = SavedChanges::seal(&vault.context, writer, 3, 5, &changes).unwrap();
        assert_eq!((saved.writer, saved.seq, saved.generation), (writer, 3, 5));
        assert_eq!(saved.open(&vault.context).unwrap(), changes);
        let other = SavedChanges { seq: 4, ..saved.clone() };
        assert!(other.open(&vault.context).is_err());
        let other = SavedChanges { writer: Id([7; 16]), ..saved.clone() };
        assert!(other.open(&vault.context).is_err());
        let again = SavedChanges::seal(&vault.context, writer, 3, 5, &changes).unwrap();
        assert_ne!(again.sealed, saved.sealed, "a fresh nonce every time");
        let (other_vault, _) = create(MemoryState::new(), DeviceState::new());
        assert!(saved.open(&other_vault.context).is_err(), "another vault's key");
    }

    #[test]
    fn save_changes_registers_retired_versions_within_the_state_budget() {
        let (mut vault, _) = create(MemoryState::new(), DeviceState::new());
        let writer = vault.writer_id().unwrap();
        let saved =
            |vault: &Vault| SavedChanges::seal(&vault.context, writer, 2, 0, &view::ChangeSet::default()).unwrap();
        let note = |n: u8| retired::Note {
            entry: Id([n; 16]),
            versions: Versions::from([(writer, 1)]),
            blocks: vec![Id([n + 1; 16]), Id([n + 2; 16]), Id([n + 1; 16])],
        };
        vault.save_changes(saved(&vault), vec![]).unwrap();
        let state = vault.device.lock().unwrap().clone();
        assert!(state.changes.is_some());
        assert!(state.retired.is_empty());
        vault.save_changes(saved(&vault), vec![note(1), note(1)]).unwrap();
        let state = vault.device.lock().unwrap().clone();
        let set = retired::Set::open(&vault.context, &state.retired).unwrap();
        assert_eq!(set.unrecorded, 0);
        assert_eq!(set.records.len(), 1);
        assert_eq!(set.records[0].entry, Id([1; 16]));
        assert_eq!(set.records[0].blocks.iter().map(|block| block.id).collect::<Vec<_>>(), [Id([2; 16]), Id([3; 16])]);
        let with_records = encoded_len(&state).unwrap();
        // A second record no longer fits: it is only counted.
        vault.state_limit = with_records;
        vault.save_changes(saved(&vault), vec![note(10)]).unwrap();
        let state = vault.device.lock().unwrap().clone();
        let set = retired::Set::open(&vault.context, &state.retired).unwrap();
        assert_eq!((set.records.len(), set.unrecorded), (1, 1));
        // Not even the count fits: the change set is saved alone.
        vault.state_limit = 0;
        vault.save_changes(saved(&vault), vec![note(20)]).unwrap();
        let state = vault.device.lock().unwrap().clone();
        let set = retired::Set::open(&vault.context, &state.retired).unwrap();
        assert_eq!((set.records.len(), set.unrecorded), (1, 1));
        assert!(state.changes.is_some());
    }

    #[test]
    fn forget_blocks_drops_deleted_blocks_and_records_left_empty() {
        let block = |n: u8| retired::Block { id: Id([n; 16]), progress: retired::Progress::Pending };
        let mut set = retired::Set {
            unrecorded: 1,
            records: vec![
                retired::Record { entry: Id([1; 16]), versions: Versions::new(), blocks: vec![block(1), block(2)] },
                retired::Record { entry: Id([2; 16]), versions: Versions::new(), blocks: vec![block(2)] },
                retired::Record { entry: Id([3; 16]), versions: Versions::new(), blocks: vec![block(3)] },
            ],
        };
        forget_blocks(&mut set, &[(Id([2; 16]), 10), (Id([9; 16]), 0)]);
        assert_eq!(set.unrecorded, 1);
        assert_eq!(set.records.len(), 2);
        assert_eq!(set.records[0].blocks, vec![block(1)]);
        assert_eq!(set.records[1].blocks, vec![block(3)]);
        forget_blocks(&mut set, &[]);
        assert_eq!(set.records.len(), 2);
    }
}
