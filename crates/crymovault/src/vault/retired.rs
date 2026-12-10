use super::state::forget_blocks;
use super::*;
use crate::retired;

impl Vault {
    /// How many content versions this device has registered for reclaim, without discovering
    /// the vault or deleting anything.
    pub fn retired_report(&self) -> Result<RetiredReclaimReport> {
        let device = self.device.lock().expect("device state");
        let set = retired::Set::open(&self.context, &device.retired)?;
        Ok(RetiredReclaimReport {
            status: MaintenanceStatus::Audited,
            registered: set.records.len() as u64,
            unrecorded: set.unrecorded,
            unconfirmed: 0,
            protected_blocks: 0,
            absent_blocks: 0,
            reclaimable_blocks: 0,
            reclaimable_bytes: 0,
            deleted_blocks: 0,
            deleted_bytes: 0,
        })
    }

    /// Reclaims blocks of content versions this device itself removed, or only counts them
    /// ([`RetiredReclaim`]). For storage that cannot list completely, where [`Vault::maintain`]
    /// does nothing. Deletes only registered candidates that the published view no longer
    /// contains and that no current view references. Deleting needs the caller's declaration
    /// [`RetiredReclaim::DeleteAsOnlyWriter`]; the library cannot check it, and it still refuses
    /// an incomplete view. A view with writers besides this device makes it
    /// [`MaintenanceStatus::NeedsConsent`]: see
    /// [`Vault::reclaim_retired_with_consent`].
    pub fn reclaim_retired(&mut self, mode: RetiredReclaim) -> Result<RetiredReclaimReport> {
        self.reclaim_retired_run(mode, None)
    }

    /// [`Vault::reclaim_retired`] deleting in a vault other devices also write to, with the
    /// user's consent ([`Vault::reclaim_consent`] when shown [`Vault::activity`]) that they are
    /// done and synced; a writer that wrote since, or a new one, makes it
    /// [`MaintenanceStatus::NeedsConsent`] again.
    pub fn reclaim_retired_with_consent(&mut self, consent: &ReclaimConsent) -> Result<RetiredReclaimReport> {
        self.reclaim_retired_run(RetiredReclaim::DeleteAsOnlyWriter, Some(consent))
    }

    fn reclaim_retired_run(
        &mut self,
        mode: RetiredReclaim,
        consent: Option<&ReclaimConsent>,
    ) -> Result<RetiredReclaimReport> {
        let reclaim = mode == RetiredReclaim::DeleteAsOnlyWriter;
        if reclaim {
            self.begin_write()?;
        }
        self.refresh()?;
        let device = self.device.lock().expect("device state");
        let mut set = retired::Set::open(&self.context, &device.retired)?;
        let pending = device.changes.is_some();
        drop(device);
        let mut report = RetiredReclaimReport {
            status: MaintenanceStatus::Audited,
            registered: set.records.len() as u64,
            unrecorded: set.unrecorded,
            unconfirmed: 0,
            protected_blocks: 0,
            absent_blocks: 0,
            reclaimable_blocks: 0,
            reclaimable_bytes: 0,
            deleted_blocks: 0,
            deleted_bytes: 0,
        };
        if !self.is_complete() || pending {
            report.status = MaintenanceStatus::Incomplete;
            return Ok(report);
        }
        if reclaim && !self.consented(consent) {
            report.status = MaintenanceStatus::NeedsConsent;
            return Ok(report);
        }
        let Some(live) = self.live_blocks()? else {
            report.status = MaintenanceStatus::Incomplete;
            return Ok(report);
        };
        let sizes = self.block_sizes()?;
        let mut held = HashSet::new();
        for record in &set.records {
            if !self.version_gone(record.entry, &record.versions)? {
                report.unconfirmed += 1;
                held.extend(record.blocks.iter().map(|block| block.id));
            }
        }
        let planned = self.planned_deletions(&set)?;
        let mut protected = HashSet::new();
        let mut absent = HashSet::new();
        let mut finished = HashSet::new();
        let mut deleting: HashMap<Id, u64> = HashMap::new();
        for record in &set.records {
            if !self.version_gone(record.entry, &record.versions)? {
                continue;
            }
            for block in &record.blocks {
                if held.contains(&block.id) || live.contains(&block.id) {
                    protected.insert(block.id);
                    continue;
                }
                let path = block.id.object_path("b");
                let listed = sizes.get(&block.id).copied();
                let present = if listed.is_some() { true } else { self.store.present(&path)? };
                if !present {
                    if block.progress == retired::Progress::DeleteStarted || planned.contains(&block.id) {
                        finished.insert(block.id);
                    } else {
                        absent.insert(block.id);
                    }
                    continue;
                }
                deleting.insert(block.id, listed.unwrap_or(0));
            }
        }
        deleting.retain(|id, _| !protected.contains(id));
        finished.retain(|id| !protected.contains(id) && !deleting.contains_key(id));
        protected.extend(held);
        report.protected_blocks = protected.len() as u64;
        report.absent_blocks = absent.len() as u64;
        report.reclaimable_blocks = deleting.len() as u64;
        report.reclaimable_bytes = deleting.values().sum();
        if !reclaim {
            return Ok(report);
        }
        for record in &mut set.records {
            record.blocks.retain(|block| !finished.contains(&block.id));
            for block in &mut record.blocks {
                if protected.contains(&block.id) {
                    block.progress = retired::Progress::Pending;
                } else if deleting.contains_key(&block.id) {
                    block.progress = retired::Progress::DeleteStarted;
                }
            }
        }
        set.drop_empty();
        self.store_retired(&set)?;
        let mut deleted = Vec::new();
        for (id, size) in &deleting {
            match self.store.delete(&id.object_path("b")) {
                Ok(()) => deleted.push((*id, *size)),
                Err(error) => {
                    forget_blocks(&mut set, &deleted);
                    self.store_retired(&set)?;
                    return Err(error);
                }
            }
        }
        forget_blocks(&mut set, &deleted);
        self.store_retired(&set)?;
        report.status = MaintenanceStatus::Reclaimed;
        report.deleted_blocks = deleted.len() as u64;
        report.deleted_bytes = deleted.iter().map(|(_, size)| size).sum();
        report.registered = set.records.len() as u64;
        Ok(report)
    }

    /// Notes `content`, which this change drops, on the view being committed (saved with its
    /// change set, see [`Vault::save_changes`]). Only when [`VaultConfig::register_retired`] is
    /// on, and only on storage without complete listings:
    /// elsewhere [`Vault::maintain`] reclaims every unreferenced block, and records would only
    /// accumulate in the device state.
    pub(super) fn note_retired(&self, view: &mut View, entry: Id, content: &Content) -> Result<()> {
        // Counted in memory; the commit this belongs to saves the device state.
        self.device.lock().expect("device state").maintain.retired += 1;
        if !self.config.register_retired || self.store.consistent_listing() {
            return Ok(());
        }
        let mut blocks = Vec::new();
        let thumbnail = content.thumbnail.iter().flat_map(|t| t.segments.iter().copied());
        for segment in self.segments(view, entry, content)?.into_iter().chain(thumbnail) {
            if !blocks.contains(&segment.block.id) {
                blocks.push(segment.block.id);
            }
        }
        if !blocks.is_empty() {
            view.retiring.push(retired::Note { entry, versions: content.versions.clone(), blocks });
        }
        Ok(())
    }

    /// After maintenance on storage with complete listings: registered versions that have left
    /// the view are maintenance's to reclaim from now on (their blocks are deleted, or kept for
    /// a version that still uses them), so their records go.
    pub(super) fn prune_retired(&self) -> Result<()> {
        let sealed = self.device.lock().expect("device state").retired.clone();
        let mut set = retired::Set::open(&self.context, &sealed)?;
        let before = set.records.len();
        let mut kept = Vec::with_capacity(before);
        for record in std::mem::take(&mut set.records) {
            if !self.version_gone(record.entry, &record.versions)? {
                kept.push(record);
            }
        }
        set.records = kept;
        if set.records.len() == before {
            return Ok(());
        }
        self.store_retired(&set)
    }

    fn version_gone(&self, entry: Id, versions: &Versions) -> Result<bool> {
        let index = self.index();
        match view::record(&index, &self.view, entry)? {
            Some(record) => Ok(!record.entry.contents.iter().any(|content| &content.versions == versions)),
            None => Ok(true),
        }
    }

    /// Blocks referenced by a view a reader would merge, including uploads still in progress.
    /// `None` when a writer cannot be read completely.
    fn live_blocks(&self) -> Result<Option<HashSet<Id>>> {
        let anchors = self.device.lock().expect("device state").anchors.clone();
        let found = discover(&self.context, self.store.as_ref(), &anchors)?;
        let plan = self.device.lock().expect("device state").plan.clone();
        let protected_missing =
            plan.as_ref().is_some_and(|plan| plan.heads.iter().any(|head| !found.heads.contains_key(&head.writer)));
        if !found.is_complete() || protected_missing {
            return Ok(None);
        }
        let selected = maintenance::select(&self.context, self.store.as_ref(), &found.heads, plan.as_ref())?;
        let index = self.index();
        let Ok(published) = maintenance::published(&index, &selected, plan.as_ref()) else {
            return Ok(None);
        };
        let mut reach = Reach::default();
        for index_of in view::maximal(&published) {
            reach.view(&index, published[index_of].roots)?;
        }
        Ok(Some(reach.blocks().clone()))
    }

    fn block_sizes(&self) -> Result<HashMap<Id, u64>> {
        let mut sizes = HashMap::new();
        for info in self.store.list("b/")? {
            if let Some(maintenance::Object::Block(id)) = maintenance::Object::parse(&info.path) {
                sizes.insert(id, info.size);
            }
        }
        Ok(sizes)
    }

    fn planned_deletions(&self, set: &retired::Set) -> Result<HashSet<Id>> {
        let Some(plan) = self.device.lock().expect("device state").plan.clone() else {
            return Ok(HashSet::new());
        };
        let blocks: HashSet<Id> =
            set.records.iter().flat_map(|record| record.blocks.iter().map(|block| block.id)).collect();
        maintenance::deleted_among(&self.context, self.store.as_ref(), &plan, &blocks)
    }

    fn store_retired(&self, set: &retired::Set) -> Result<()> {
        let sealed = set.seal(&self.context)?;
        self.save_device(|device| device.retired = sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, LaggingStore, ManualClock, MemStore};

    const PW: &str = "pw";

    fn config() -> VaultConfig {
        VaultConfig { kdf: KdfParams::TEST, register_retired: true, ..VaultConfig::default() }
    }
    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(1_700_000_000_000))
    }
    /// A vault in a sync folder (no complete listings): the only storage that registers.
    fn create() -> (Arc<MemStore>, Arc<dyn ObjectStore>, Arc<MemoryState>, Vault) {
        let inner = Arc::new(MemStore::new(clock()));
        let store: Arc<dyn ObjectStore> = Arc::new(LaggingStore::new(inner.clone()));
        let state = MemoryState::new();
        let (vault, _) = Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock(), state.clone(), DeviceState::new())
            .unwrap();
        (inner, store, state, vault)
    }
    fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>, access: Access) -> Vault {
        let saved = state.saved().unwrap_or_default();
        Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, access).unwrap()
    }
    fn put(vault: &mut Vault, name: &str, body: &[u8]) -> Id {
        vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap()
    }
    fn blocks(store: &MemStore) -> usize {
        store.list("b/").unwrap().len()
    }
    fn empty(status: MaintenanceStatus) -> RetiredReclaimReport {
        RetiredReclaimReport {
            status,
            registered: 0,
            unrecorded: 0,
            unconfirmed: 0,
            protected_blocks: 0,
            absent_blocks: 0,
            reclaimable_blocks: 0,
            reclaimable_bytes: 0,
            deleted_blocks: 0,
            deleted_bytes: 0,
        }
    }

    #[test]
    fn the_report_reads_the_registry_and_a_reclaim_counts_before_it_deletes() {
        let (inner, _, state, mut vault) = create();
        assert_eq!(vault.retired_report().unwrap(), empty(MaintenanceStatus::Audited));
        let id = put(&mut vault, "doc", b"document");
        assert_eq!(vault.retired_report().unwrap().registered, 0, "a new file drops nothing");
        vault.remove(id).unwrap();
        assert_eq!(state.saved().unwrap().maintain.retired, 1);
        let report = vault.retired_report().unwrap();
        assert_eq!(report, RetiredReclaimReport { registered: 1, ..empty(MaintenanceStatus::Audited) });
        assert_eq!(blocks(&inner), 1);
        let audit = vault.reclaim_retired(RetiredReclaim::Audit).unwrap();
        assert_eq!((audit.status, audit.registered, audit.reclaimable_blocks), (MaintenanceStatus::Audited, 1, 1));
        assert!(audit.reclaimable_bytes > 0);
        assert_eq!((audit.deleted_blocks, audit.unconfirmed, audit.protected_blocks), (0, 0, 0));
        assert_eq!(blocks(&inner), 1, "an audit deletes nothing");
        let done = vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap();
        assert_eq!(
            (done.status, done.deleted_blocks, done.deleted_bytes),
            (MaintenanceStatus::Reclaimed, 1, audit.reclaimable_bytes)
        );
        assert_eq!(done.registered, 0, "the record goes with its last block");
        assert_eq!(blocks(&inner), 0);
        assert_eq!(vault.retired_report().unwrap(), empty(MaintenanceStatus::Audited));
    }

    #[test]
    fn a_registered_version_still_in_the_view_is_unconfirmed_and_its_blocks_protected() {
        let (inner, _, _, mut vault) = create();
        let id = put(&mut vault, "doc", b"document");
        let (record, content) = vault.file_content(&vault.view, id).unwrap();
        assert!(!vault.version_gone(id, &content.versions).unwrap());
        assert!(vault.version_gone(Id([9; 16]), &content.versions).unwrap(), "no such entry");
        assert!(vault.version_gone(id, &Versions::new()).unwrap(), "no such version");
        let segments = vault.segments(&vault.view, record.entry.id, &content).unwrap();
        let mut set = retired::Set::default();
        assert!(set.upsert(id, content.versions.clone(), segments.iter().map(|s| s.block.id).collect()));
        vault.store_retired(&set).unwrap();
        assert_eq!(vault.retired_report().unwrap().registered, 1);
        let report = vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap();
        assert_eq!(report.status, MaintenanceStatus::Reclaimed);
        assert_eq!((report.unconfirmed, report.protected_blocks, report.deleted_blocks), (1, 1, 0));
        assert_eq!(blocks(&inner), 1);
        vault.prune_retired().unwrap();
        assert_eq!(vault.retired_report().unwrap().registered, 1, "a version still shown is kept");
        vault.remove(id).unwrap();
        assert!(vault.version_gone(id, &content.versions).unwrap());
        let done = vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap();
        assert_eq!((done.unconfirmed, done.deleted_blocks), (0, 1));
        assert_eq!(blocks(&inner), 0);
    }

    #[test]
    fn pruning_drops_the_records_of_versions_that_left_the_view() {
        let (_, _, _, mut vault) = create();
        let kept = put(&mut vault, "kept", b"kept");
        let gone = put(&mut vault, "gone", b"gone");
        vault.remove(gone).unwrap();
        assert_eq!(vault.retired_report().unwrap().registered, 1);
        vault.prune_retired().unwrap();
        assert_eq!(vault.retired_report().unwrap().registered, 0);
        vault.remove(kept).unwrap();
        assert_eq!(vault.retired_report().unwrap().registered, 1);
    }

    #[test]
    fn block_sizes_and_planned_deletions_read_what_storage_and_the_plan_hold() {
        let (inner, _, _, mut vault) = create();
        assert!(vault.block_sizes().unwrap().is_empty());
        put(&mut vault, "a", b"aaaa");
        put(&mut vault, "b", b"bb");
        let sizes = vault.block_sizes().unwrap();
        assert_eq!(sizes.len(), blocks(&inner));
        for info in inner.list("b/").unwrap() {
            let id = match maintenance::Object::parse(&info.path) {
                Some(maintenance::Object::Block(id)) => id,
                other => panic!("not a block: {other:?}"),
            };
            assert_eq!(sizes.get(&id), Some(&info.size));
        }
        assert!(vault.planned_deletions(&retired::Set::default()).unwrap().is_empty(), "no plan known");
    }

    #[test]
    fn deleting_needs_the_writer_and_with_other_writers_the_users_consent() {
        let (inner, store, state, mut vault) = create();
        let id = put(&mut vault, "doc", b"document");
        vault.remove(id).unwrap();
        drop(vault);
        let mut reader = open(&store, &MemoryState::new(), Access::Read);
        assert!(matches!(reader.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter), Err(Error::ReadOnly)));
        assert!(matches!(reader.reclaim_retired_with_consent(&ReclaimConsent::default()), Err(Error::ReadOnly)));
        assert_eq!(reader.reclaim_retired(RetiredReclaim::Audit).unwrap().status, MaintenanceStatus::Audited);
        assert_eq!(reader.retired_report().unwrap().registered, 0, "a reader registered nothing");
        drop(reader);
        let mut phone = open(&store, &MemoryState::new(), Access::Write);
        put(&mut phone, "phone", b"p");
        let mut vault = open(&store, &state, Access::Write);
        assert_eq!(vault.retired_report().unwrap().registered, 1);
        let waiting = vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap();
        assert_eq!(
            (waiting.status, waiting.reclaimable_blocks, waiting.deleted_blocks),
            (MaintenanceStatus::NeedsConsent, 0, 0)
        );
        assert_eq!(
            vault.reclaim_retired_with_consent(&ReclaimConsent::default()).unwrap().status,
            MaintenanceStatus::NeedsConsent
        );
        assert_eq!(vault.reclaim_retired(RetiredReclaim::Audit).unwrap().reclaimable_blocks, 1);
        assert_eq!(blocks(&inner), 2);
        let consent = vault.reclaim_consent();
        put(&mut phone, "phone", b"q");
        assert_eq!(vault.reclaim_retired_with_consent(&consent).unwrap().status, MaintenanceStatus::NeedsConsent);
        let consent = vault.reclaim_consent();
        let done = vault.reclaim_retired_with_consent(&consent).unwrap();
        assert_eq!((done.status, done.deleted_blocks), (MaintenanceStatus::Reclaimed, 1));
        assert_eq!(blocks(&inner), 2, "the phone's current block stays");
    }
}
