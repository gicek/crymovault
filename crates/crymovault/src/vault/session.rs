use super::state::{DEVICE_STATE_SCHEMA, StateJournal};
use super::*;

impl PreparedVault {
    /// The ID of the vault about to be created; fixed by its header, which is already made.
    pub fn vault_id(&self) -> Id {
        self.body.vault_id
    }
    /// The recovery key to secure (show or store) before [`PreparedVault::publish`]; it is
    /// never available again afterwards.
    pub fn recovery_key(&self) -> &RecoveryKey {
        &self.recovery
    }

    /// Publish only after securing the recovery key and opening the new device state.
    pub fn publish(
        self,
        clock: Arc<dyn Clock>,
        file: Arc<dyn StateFile>,
        device: DeviceState,
    ) -> Result<(Vault, RecoveryKey)> {
        if device.vault.is_some() || device.writer.is_some() {
            return Err(Error::Corrupt("device state belongs to another vault".into()));
        }
        self.store.create_exclusive(HEADER, &self.bytes)?;
        self.store.barrier()?;
        let mut vault =
            Vault::open(self.store, clock, self.config, self.body, self.keys, self.bytes, file, device, Access::Write)?;
        // The empty view of a vault made just now is as new as a view gets.
        let made_ms = vault.clock.now_ms();
        vault.commit(View { read_ms: made_ms, ..View::default() })?;
        Ok((vault, self.recovery))
    }
}

impl Vault {
    /// Prepare a new identity without writing to storage. The exclusive header publication
    /// arbitrates concurrent initializers even if both of their preflight reads succeed.
    pub fn prepare_create(store: Arc<dyn ObjectStore>, password: &str, config: VaultConfig) -> Result<PreparedVault> {
        for name in [HEADER, header::BACKUP_NAME] {
            match header::read(store.as_ref(), name) {
                Ok(_) => return Err(Error::AlreadyExists(HEADER.into())),
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let (bytes, body, keys, recovery) = header::create(password, config.kdf)?;
        Ok(PreparedVault { store, config, bytes, body, keys, recovery })
    }

    /// Unlocks a vault and reads the current view: one listing of the control area, the
    /// newest commit and covers of each writer, and the index roots; views no other view covers
    /// are merged. A pending publication of this device is resumed first.
    pub fn unlock(
        store: Arc<dyn ObjectStore>,
        clock: Arc<dyn Clock>,
        secret: &Secret,
        config: VaultConfig,
        file: Arc<dyn StateFile>,
        device: DeviceState,
        access: Access,
    ) -> Result<Vault> {
        let (body, keys, bytes) = header::open(store.as_ref(), secret)?;
        let mut vault = Self::open(store, clock, config, body, keys, bytes, file, device, access)?;
        vault.refresh()?;
        Ok(vault)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn open(
        store: Arc<dyn ObjectStore>,
        clock: Arc<dyn Clock>,
        config: VaultConfig,
        body: HeaderBody,
        keys: VaultKeys,
        expected_header: Vec<u8>,
        file: Arc<dyn StateFile>,
        mut device: DeviceState,
        access: Access,
    ) -> Result<Vault> {
        if device.vault.is_some_and(|id| id != body.vault_id) {
            return Err(Error::Corrupt("device state belongs to another vault".into()));
        }
        device.vault = Some(body.vault_id);
        device.schema = DEVICE_STATE_SCHEMA;
        // A header older than one this device already unlocked is a replay: storage (or its
        // version history) brought back a password slot that has been replaced.
        if body.epoch() < device.header_epoch {
            return Err(Error::RollbackDetected);
        }
        if body.epoch() > device.header_epoch {
            device.header_epoch = body.epoch();
            file.save(&device)?;
        }
        let context = Context::of(&keys);
        let store = Arc::new(match &config.page_cache {
            Some(dir) => PageCache::with_disk(store, dir, crate::cache::DISK_CAPACITY),
            None => PageCache::new(store),
        });
        let device = Arc::new(Mutex::new(device));
        let writer = match access {
            Access::Read => None,
            Access::Write => {
                let journal: Box<dyn Journal> = Box::new(StateJournal { file: file.clone(), device: device.clone() });
                let saved = device.lock().expect("device state").writer.clone();
                Some(match saved {
                    Some(state) => {
                        let (journal, state, poisoned) =
                            Publisher::new(&context, store.as_ref(), journal, state)?.into_parts();
                        WriterSlot { journal, state, poisoned }
                    }
                    None => WriterSlot { journal, state: WriterState::new(&context), poisoned: false },
                })
            }
        };
        Ok(Vault {
            store,
            clock,
            config,
            body,
            keys,
            expected_header,
            context,
            nodes: crate::index::NodeCache::new(crate::index::NODE_CACHE),
            file,
            device,
            writer,
            view: View::default(),
            issues: Vec::new(),
            announced: 0,
            budget: COMMIT_BUDGET,
            reclaim_progress: None,
            behind: false,
            state_limit: MAX_STATE_BYTES,
        })
    }

    /// Commits covered by this view, including this device, in writer order.
    pub fn writer_heads(&self) -> Vec<(Id, PageRef)> {
        self.view.covers.iter().map(|(id, cover)| (*id, cover.commit)).collect()
    }

    /// A verifier under this vault's keys, for checking that a complete object at its
    /// canonical path is authentic before a local copy of the vault is retired.
    pub fn object_verifier(&self) -> crate::ObjectVerifier {
        crate::ObjectVerifier::new(self.keys.clone())
    }

    /// The current view's [`Revision`]. Every commit (this device's, or another writer's taken
    /// in by a refresh) gives a new one.
    pub fn revision(&self) -> Revision {
        let own = self.writer.as_ref().map(|slot| slot.state.writer());
        Revision {
            roots: self.view.roots,
            others: self
                .view
                .covers
                .iter()
                .filter(|(writer, _)| Some(**writer) != own)
                .map(|(w, c)| (*w, *c))
                .collect(),
        }
    }

    /// The vault's ID from its header; the same on every device.
    pub fn vault_id(&self) -> Id {
        self.body.vault_id
    }

    /// Whether mutating calls can go ahead: opened with [`Access::Write`], and saving the
    /// device state has not failed since (after such a failure they return
    /// [`Error::StateRequired`] until the vault is unlocked again).
    pub fn can_write(&self) -> bool {
        self.writer.as_ref().is_some_and(|slot| !slot.poisoned)
    }

    /// Whether the last refresh saw every writer intact. An incomplete view lists what the
    /// healthy writers published; it is never a reason to treat missing items as deleted.
    pub fn is_complete(&self) -> bool {
        self.issues.is_empty()
    }

    /// What the last refresh could not read completely, one per affected writer; empty when
    /// [`Vault::is_complete`].
    pub fn issues(&self) -> &[DiscoveryIssue] {
        &self.issues
    }

    pub(super) fn index(&self) -> Index<'_> {
        Index::with_nodes(&self.context, self.store.as_ref(), &self.nodes)
    }

    /// Re-reads the control area and moves to the newest view: the views no other covers,
    /// merged. Anchors advance once discovery succeeds; if merging fails, the previous view
    /// stays. A refresh that finds this identity continued elsewhere while it published part
    /// of a merge, or that had to write a maintenance plan itself, starts over from discovery
    /// (never nested: one refresh is in progress at a time).
    pub fn refresh(&mut self) -> Result<()> {
        for _ in 0..REFRESH_ATTEMPTS {
            if let Step::Done = self.refresh_once().map_err(stale)? {
                return Ok(());
            }
        }
        Err(Error::StaleVersion)
    }

    fn refresh_once(&mut self) -> Result<Step> {
        // A pending publication goes first. One that cannot go out because this identity was
        // continued elsewhere, or because what it builds on was reclaimed, is dropped (the
        // saved changes are published again below). Any other failure is decided after
        // discovery: if storage lost or damaged this identity's own slots, the identity is
        // replaced rather than every open failing; otherwise it is an error.
        // On storage without complete listings a commit prepared long ago is not published as
        // it is: a delayed reclaim may have deleted pages it builds on. Its changes are saved
        // and are published again below, on the view read now.
        if self.writer.as_ref().is_some_and(|slot| slot.state.has_pending())
            && self.view_stale(self.device.lock().expect("device state").view_ms)
        {
            self.with_publisher(|publisher| publisher.discard_pending())?;
        }
        let resume_error = match self.resume_pending() {
            Ok(()) => None,
            Err(_) if self.identity_taken()? => {
                self.replace_identity()?;
                None
            }
            Err(error) if maintenance::reclaimed(&error) => {
                self.with_publisher(|publisher| publisher.discard_pending())?;
                None
            }
            Err(error) => Some(error),
        };
        let anchors = self.device.lock().expect("device state").anchors.clone();
        let read_ms = self.clock.now_ms();
        let found = discover(&self.context, self.store.as_ref(), &anchors)?;
        let mut issues = found.issues().to_vec();
        let own_id = self.writer.as_ref().map(|slot| slot.state.writer());
        // This identity's own slots could not be read for a reason that may pass (an outage,
        // a slot a sync client is still delivering): the refresh fails and the identity stays.
        // Replacing it is only for slots that are gone or damaged: replacing it on every read
        // error would leave a dead member behind each outage.
        if let Some(id) = own_id
            && let Some(issue) = issues.iter().find(|issue| issue.writer == Some(id))
            && !issue.reason.is_permanent()
        {
            return Err(issue.reason.transient_error());
        }
        let own_issue = own_id.is_some_and(|id| issues.iter().any(|issue| issue.writer == Some(id)));
        if let Some(error) = resume_error
            && !own_issue
        {
            return Err(error);
        }
        // The latest maintenance plan. A commit names the generation its base respected, and
        // one names a generation only once its plan exists. While this device has changes not
        // yet confirmed, it also looks for a generation no commit names yet; if that
        // generation has no plan, a device whose storage lists completely writes one itself
        // (otherwise a planner that stopped after its marker would block uploads everywhere
        // for good), and others wait.
        let latest = found.heads.values().map(|(_, commit)| commit.maintenance_generation).max().unwrap_or(0);
        self.announced = latest;
        if latest > self.generation() {
            self.adopt_plan(latest)?;
        }
        let mut waiting = false;
        if self.device.lock().expect("device state").changes.is_some() {
            let newest = maintenance::newest_marker(self.store.as_ref())?;
            if newest > self.generation() {
                match maintenance::read_plan(&self.context, self.store.as_ref(), newest)? {
                    Some(plan) => self.save_device(|device| device.plan = Some(plan))?,
                    None if self.store.consistent_listing() && self.can_write() && issues.is_empty() => {
                        if let Some((heads, lineage, deletions)) = self.compute_plan(&found.anchors(), None)? {
                            let (context, store) = (&self.context, self.store.as_ref());
                            let plan = maintenance::write_plan(context, store, newest, heads, lineage, &deletions)?;
                            self.save_device(|device| device.plan = Some(plan))?;
                            self.save_device(|device| device.anchors = found.anchors())?;
                            return Ok(Step::Restart);
                        }
                        waiting = true;
                    }
                    None => waiting = true,
                }
            }
        }
        let plan = self.device.lock().expect("device state").plan.clone();
        let selected = maintenance::select(&self.context, self.store.as_ref(), &found.heads, plan.as_ref())?;
        // A head a plan's origin took in is not read: the origin, or the views made on it,
        // hold everything in it.
        let mut heads: Vec<(Id, PageRef, publish::Commit)> = selected
            .iter()
            .filter(|view| !view.absorbed)
            .map(|view| (view.writer, view.reference, view.commit.clone()))
            .collect();
        let mut observed_hlc = selected.iter().map(|view| view.commit.observed_hlc).max().unwrap_or(0);
        // This device's newest head, if storage does not show it yet (eventual consistency, or
        // its slots lost): what it published is still merged from this device's record of it.
        let own = self.writer.as_ref().and_then(|slot| slot.state.head().cloned());
        if let Some(own) = &own
            && found.heads.get(&own.writer).is_none_or(|(head, _)| head.seq < own.seq)
        {
            match publish::read_commit(&self.context, self.store.as_ref(), own) {
                Ok(commit) => {
                    let safe = plan.as_ref().is_none_or(|plan| {
                        commit.maintenance_generation >= plan.generation
                            || plan.head(own.writer).is_some_and(|kept| own.seq <= kept.seq)
                    });
                    if safe {
                        observed_hlc = observed_hlc.max(commit.observed_hlc);
                        self.announced = self.announced.max(commit.maintenance_generation);
                        heads.retain(|(writer, ..)| *writer != own.writer);
                        heads.push((own.writer, own.commit, commit));
                    }
                }
                // Gone with the slots: discovery reported the writer already.
                Err(Error::NotFound(_)) if own_issue => {}
                Err(error) => return Err(error),
            }
        }
        // Whether the saved changes landed safely is decided now, before merge commits use
        // sequence numbers: their commit is this identity's or an earlier one, the plan kept it,
        // and no newer generation is being planned.
        let saved = self.device.lock().expect("device state").changes.clone();
        let unpublished = match saved {
            Some(saved) => {
                let landed = self
                    .writer
                    .as_ref()
                    .filter(|slot| slot.state.writer() == saved.writer)
                    .and_then(|slot| slot.state.head())
                    .is_some_and(|head| head.seq >= saved.seq);
                let replaced = !selected.iter().any(|view| view.writer == saved.writer && view.newest);
                match (landed, replaced && found.heads.contains_key(&saved.writer), waiting) {
                    (true, false, false) => {
                        self.save_device(|device| device.changes = None)?;
                        None
                    }
                    // A plan is being made: whether it keeps that commit is not known yet.
                    (true, false, true) => None,
                    _ => Some((saved.open(&self.context)?, saved.generation)),
                }
            }
            None => None,
        };
        // Each view's writers index, read in parallel; a view that does not check out is left
        // out like a writer discovery rejected.
        let index = self.index();
        let reads =
            crate::io::map(&heads, |(writer, reference, commit)| Published::read(&index, *writer, *reference, commit));
        let mut published = Vec::with_capacity(heads.len());
        for ((writer, ..), read) in heads.iter().zip(reads) {
            match read {
                Ok(view) => published.push(view),
                Err(error) => issues.push(DiscoveryIssue {
                    writer: Some(*writer),
                    slot: None,
                    reason: DiscoveryFailure::ViewRejected(error.code()),
                }),
            }
        }
        // Discovery succeeded: its anchors are trusted from here on, whatever the merge does.
        // The bound is the selected commits' observed HLC. An unsafe newest head has been
        // replaced by the plan's earlier commit, and that earlier summary is what was merged.
        self.save_device(|device| {
            device.anchors = found.anchors();
            device.hlc = device.hlc.max(observed_hlc);
        })?;
        // This device's identity is never written under again once it was continued elsewhere
        // (storage holds a newer commit of it than this state: restored from a backup or copied
        // to another device), or could not be read as a whole (forked, its slots lost or
        // damaged); the next write joins anew.
        if let Some(slot) = &self.writer {
            let id = slot.state.writer();
            let seq = slot.state.head().map_or(0, |head| head.seq);
            let continued = found.heads.get(&id).is_some_and(|(head, _)| head.seq > seq);
            let unreadable = issues.iter().any(|issue| issue.writer == Some(id));
            if continued || unreadable {
                self.replace_identity()?;
            }
        }
        // The plan's origin: the view every commit of its generation was made on. Without it
        // nothing can be shown, so failing to read it fails the refresh.
        published.extend(maintenance::origin(&self.index(), plan.as_ref())?);
        let writable = self.can_write();
        self.issues = issues;
        let maximal = view::maximal(&published);
        // Base: a writer's own view whenever it is maximal. Its next commit replaces that view,
        // so it must hold all of it; parts of other views are merged on top, possibly over
        // several commits. Otherwise the maximal view that includes the most (the least left
        // to merge); ties by writer ID.
        let own_id = self.writer.as_ref().map(|slot| slot.state.writer());
        let base = maximal.iter().copied().max_by_key(|&i| {
            let view = &published[i];
            (
                Some(view.writer) == own_id,
                view.covers.values().map(|c| c.seq).sum::<u64>() + view.seq,
                std::cmp::Reverse(view.writer),
            )
        });
        let mut merged = base.map(|i| View::of(&published[i])).unwrap_or_default();
        self.behind = maximal.len() > 1 || base.is_some_and(|i| Some(published[i].writer) != own_id);
        merged.read_ms = read_ms;
        merged.generation = plan.as_ref().map_or(0, |plan| plan.generation);
        // A writer publishes a merge too large for one commit as it goes: each part is a join
        // of what both views hold, and the other view counts as covered only after the last.
        let budget = if writable { self.budget } else { usize::MAX };
        for &i in &maximal {
            if Some(i) == base {
                continue;
            }
            let other = &published[i];
            let ids = view::differing(&self.index(), &merged, other)?;
            let mut done = 0;
            loop {
                done += view::merge_entries(&self.index(), &mut merged, other, &ids[done..], budget)?;
                if done == ids.len() {
                    break;
                }
                if let Step::Restart = self.publish_or_restart(merged)? {
                    return Ok(Step::Restart);
                }
                merged = self.view.clone();
            }
            view::join_writers(&mut merged, other);
        }
        if let Some((changes, base)) = unpublished.filter(|_| self.can_write()) {
            // Evidence of reclaimed blocks, only when the changes carry versions made here. A
            // plan answers for its own generation: changes made under the generation before it
            // are checked against it. Changes further behind have no evidence left, so none
            // of the versions made here is published; they are kept as drafts, saved before
            // the change set that held them is replaced.
            let blocks = changes.blocks();
            let latest = plan.as_ref().map_or(0, |plan| plan.generation);
            let reclaimed = match &plan {
                Some(plan) if !blocks.is_empty() && latest <= base.saturating_add(1) => {
                    Some(maintenance::deleted_among(&self.context, self.store.as_ref(), plan, &blocks)?)
                }
                _ if latest > base.saturating_add(1) => None,
                _ => Some(HashSet::new()),
            };
            let evidence = reclaimed.as_ref().map_or(view::Evidence::Lost, view::Evidence::Reclaimed);
            // Deletion records removed since the changes were made: an entry they change that
            // is gone stays gone.
            let purged = plan.as_ref().is_some_and(|plan| plan.lineage.purged > base);
            let held_back = view::rebase(&self.index(), &mut merged, &changes, evidence, purged)?;
            self.keep_drafts(&changes.drafts(&held_back))?;
            merged.rebased = true;
            if !merged.local.is_empty() {
                return self.publish_or_restart(merged);
            }
            self.save_device(|device| device.changes = None)?;
        }
        self.view = merged;
        Ok(Step::Done)
    }

    /// Stops writing under the current identity on this device; the next write joins under a
    /// new one.
    pub(super) fn replace_identity(&mut self) -> Result<()> {
        if self.writer.is_none() {
            return Ok(());
        }
        self.save_device(|device| device.writer = None)?;
        let journal: Box<dyn Journal> = Box::new(StateJournal { file: self.file.clone(), device: self.device.clone() });
        self.writer = Some(WriterSlot { journal, state: WriterState::new(&self.context), poisoned: false });
        Ok(())
    }

    /// Whether this device's identity was continued by another copy of its state.
    pub(super) fn identity_taken(&mut self) -> Result<bool> {
        if self.writer.is_none() {
            return Ok(false);
        }
        self.with_publisher(|publisher| publisher.continued_elsewhere())
    }

    pub(super) fn writer_id(&self) -> Result<Id> {
        self.writer.as_ref().map(|slot| slot.state.writer()).ok_or(Error::ReadOnly)
    }

    /// A new hybrid-logical-clock stamp of this writer, persisted with the next state save.
    /// The clock in nanoseconds (the clock ticks in milliseconds; entries store nanoseconds).
    pub(super) fn now_ns(&self) -> u64 {
        self.clock.now_ms().saturating_mul(1_000_000)
    }

    pub(super) fn stamp(&self) -> Result<Stamp> {
        let device_id = self.writer_id()?;
        let mut device = self.device.lock().expect("device state");
        let now = self.clock.now_ms();
        device.hlc = meta::next_hlc(now, device.hlc)?;
        Ok(Stamp { hlc: device.hlc, device: device_id })
    }

    /// A new entry ID: this writer's next clock value (strictly increasing, whatever the wall
    /// clock does), then 64 random bits. Entries created together sit next to each other in the
    /// entries and layout indexes, so adding files rewrites a few leaves instead of leaves all
    /// over a large vault. IDs are only inside encrypted pages and block manifests; the storage
    /// never sees them.
    ///
    /// The stamp is returned with it: the place an entry is created with carries that same
    /// stamp, so a place still at its ID's clock value is where the entry was added and any
    /// later one is a move (`activity.rs`).
    pub(super) fn new_entry(&self) -> Result<(Id, Stamp)> {
        let stamp = self.stamp()?;
        let mut id = Id::random();
        id.0[..8].copy_from_slice(&stamp.hlc.to_be_bytes());
        Ok((id, stamp))
    }

    pub(super) fn new_entry_id(&self) -> Result<Id> {
        Ok(self.new_entry()?.0)
    }

    /// A content version written by this writer that replaces every version in `seen`.
    pub(super) fn new_content(
        &self,
        seen: &Versions,
        size: u64,
        mtime_ns: u64,
        segments: Vec<Segment>,
    ) -> Result<Content> {
        let mut versions = seen.clone();
        *versions.entry(self.writer_id()?).or_insert(0) += 1;
        Ok(Content {
            versions,
            stamp: self.stamp()?,
            size,
            mtime_ns,
            origin: None,
            preview: None,
            thumbnail: None,
            segments,
        })
    }

    /// Every member identity the current view knows, in ID order.
    pub fn members(&self) -> Vec<MemberInfo> {
        let own = self.writer.as_ref().map(|slot| slot.state.writer());
        self.view
            .members
            .iter()
            .map(|(writer, member)| MemberInfo {
                writer: *writer,
                label: member.label.clone(),
                seq: self.view.covers.get(writer).map_or(0, |cover| cover.seq),
                this_device: Some(*writer) == own,
                retired: member.is_retired(),
            })
            .collect()
    }

    /// Retires another device's writer identity: it stops counting as a writer for the
    /// reclamation consent ([`Vault::reclaim_consent`]), so a vault whose other identities
    /// are all retired is maintained automatically again. Nothing is deleted and nothing of
    /// the identity's changes is touched; if the device writes again, the identity is revived
    /// by the next refresh that merges its commit, and may be retired again after that.
    ///
    /// One commit. Refused for this device's own identity (`InvalidName`), an identity the
    /// view does not know (`NotFound`), a read-only session (`ReadOnly`), and an identity
    /// whose newest head seen on storage is newer than what the view has merged
    /// (`StaleVersion`: [`Vault::refresh`] and repeat, so nothing it wrote stays unmerged).
    /// Retiring an identity already retired at the same commit publishes nothing.
    pub fn retire_writer(&mut self, writer: Id) -> Result<()> {
        self.begin_write()?;
        if writer == self.writer_id()? {
            return Err(Error::InvalidName("this device's writer".into()));
        }
        let (Some(cover), Some(member)) = (self.view.covers.get(&writer).copied(), self.view.members.get(&writer))
        else {
            return Err(Error::NotFound("writer".into()));
        };
        let seen = self
            .device
            .lock()
            .expect("device state")
            .anchors
            .iter()
            .find(|anchor| anchor.head.writer == writer)
            .map_or(0, |anchor| anchor.head.seq);
        if seen > cover.seq {
            return Err(Error::StaleVersion);
        }
        if member.retired_at == cover.seq {
            return Ok(());
        }
        let mut view = self.view.clone();
        view.members.get_mut(&writer).expect("a known member").retired_at = cover.seq;
        self.commit(view)
    }

    /// Replaces the password slots; the root key and every object stay, and so does the
    /// recovery key. There is no key rotation: to retire a key that may be known,
    /// move the data into a new vault.
    pub fn change_password(&mut self, new_password: &str) -> Result<()> {
        if self.writer.is_none() {
            return Err(Error::ReadOnly);
        }
        let next = header::change_password(&self.body, &self.keys, new_password, self.config.kdf)?;
        let bytes = header::encode(&next, &self.keys);
        header::replace(self.store.inner().as_ref(), &self.expected_header, &bytes)?;
        let epoch = next.epoch();
        self.body = next;
        self.expected_header = bytes;
        self.save_device(|device| device.header_epoch = device.header_epoch.max(epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, ManualClock, MemStore};

    const PW: &str = "pw";

    fn config() -> VaultConfig {
        VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
    }
    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(1_700_000_000_000))
    }
    fn create() -> (Arc<MemStore>, Arc<MemoryState>, Vault, RecoveryKey) {
        let store = Arc::new(MemStore::new(clock()));
        let state = MemoryState::new();
        let mut device = DeviceState::new();
        device.set_label("creator");
        let (vault, recovery) = Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock(), state.clone(), device)
            .unwrap();
        (store, state, vault, recovery)
    }
    fn unlock(store: &Arc<MemStore>, secret: &Secret, state: &Arc<MemoryState>, access: Access) -> Result<Vault> {
        let saved = state.saved().unwrap_or_default();
        Vault::unlock(store.clone(), clock(), secret, config(), state.clone(), saved, access)
    }
    fn writer(store: &Arc<MemStore>, label: &str) -> Vault {
        let mut device = DeviceState::new();
        device.set_label(label);
        Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            device,
            Access::Write,
        )
        .unwrap()
    }
    fn head(vault: &Vault) -> u64 {
        vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
    }

    #[test]
    fn a_prepared_vault_fixes_its_id_and_hands_out_the_recovery_key_once() {
        let store = Arc::new(MemStore::new(clock()));
        let prepared = Vault::prepare_create(store.clone(), PW, config()).unwrap();
        let id = prepared.vault_id();
        let shown = prepared.recovery_key().display();
        assert!(!store.present(HEADER).unwrap(), "nothing written before publishing");
        let (vault, recovery) = prepared.publish(clock(), MemoryState::new(), DeviceState::new()).unwrap();
        assert_eq!(vault.vault_id(), id);
        assert_eq!(*recovery.display(), *shown);
        assert!(store.present(HEADER).unwrap());
        assert!(matches!(Vault::prepare_create(store.clone(), PW, config()), Err(Error::AlreadyExists(_))));
        let by_recovery = unlock(&store, &Secret::Recovery(&recovery), &MemoryState::new(), Access::Read).unwrap();
        assert_eq!(by_recovery.vault_id(), id);
    }

    #[test]
    fn a_device_state_of_another_vault_is_refused_at_publish_and_at_unlock() {
        let store = Arc::new(MemStore::new(clock()));
        let mut foreign = DeviceState::new();
        foreign.vault = Some(Id([9; 16]));
        let prepared = Vault::prepare_create(store.clone(), PW, config()).unwrap();
        assert!(matches!(prepared.publish(clock(), MemoryState::new(), foreign.clone()), Err(Error::Corrupt(_))));
        assert!(!store.present(HEADER).unwrap());
        let (store, ..) = create();
        assert!(matches!(
            Vault::unlock(
                store.clone(),
                clock(),
                &Secret::Password(PW),
                config(),
                MemoryState::new(),
                foreign,
                Access::Read
            ),
            Err(Error::Corrupt(_))
        ));
        let mut rolled_back = DeviceState::new();
        rolled_back.header_epoch = u64::MAX;
        assert!(matches!(
            Vault::unlock(
                store,
                clock(),
                &Secret::Password(PW),
                config(),
                MemoryState::new(),
                rolled_back,
                Access::Read
            ),
            Err(Error::RollbackDetected)
        ));
    }

    #[test]
    fn unlocking_needs_the_right_secret_and_binds_the_device_state() {
        let (store, _, vault, recovery) = create();
        let id = vault.vault_id();
        drop(vault);
        let state = MemoryState::new();
        assert!(matches!(unlock(&store, &Secret::Password("other"), &state, Access::Read), Err(Error::WrongPassword)));
        assert!(state.saved().is_none(), "a failed unlock saves nothing");
        let reader = unlock(&store, &Secret::Password(PW), &state, Access::Read).unwrap();
        assert_eq!(reader.vault_id(), id);
        let saved = state.saved().unwrap();
        assert_eq!(saved.vault, Some(id));
        assert_eq!(saved.header_epoch, reader.body.epoch());
        assert!(saved.writer.is_none(), "a reader keeps no identity");
        assert_eq!(unlock(&store, &Secret::Recovery(&recovery), &state, Access::Read).unwrap().vault_id(), id);
    }

    #[test]
    fn a_read_session_sees_the_vault_but_cannot_write() {
        let (store, _, mut vault, _) = create();
        vault.mkdir(Id::ROOT, "d").unwrap();
        let creator = vault.writer_id().unwrap();
        drop(vault);
        let mut reader = unlock(&store, &Secret::Password(PW), &MemoryState::new(), Access::Read).unwrap();
        assert!(!reader.can_write());
        assert!(reader.is_complete() && reader.issues().is_empty());
        assert_eq!(reader.list(Id::ROOT).unwrap().len(), 1);
        assert!(matches!(reader.writer_id(), Err(Error::ReadOnly)));
        assert!(matches!(reader.stamp(), Err(Error::ReadOnly)));
        assert!(matches!(reader.mkdir(Id::ROOT, "x"), Err(Error::ReadOnly)));
        assert!(matches!(reader.change_password("new"), Err(Error::ReadOnly)));
        assert!(matches!(reader.put_file(Id::ROOT, "f", 1, &b"x"[..]), Err(Error::ReadOnly)));
        let members = reader.members();
        assert_eq!(members.len(), 1);
        assert!(members.iter().all(|member| !member.this_device));
        assert_eq!(members[0].label, "creator");
        assert_eq!(reader.revision().others.iter().map(|(writer, _)| *writer).collect::<Vec<_>>(), [creator]);
        assert_eq!(reader.writer_heads().len(), 1);
    }

    #[test]
    fn a_refresh_takes_in_another_writers_commit_and_the_revision_tells() {
        let (store, _, mut vault, _) = create();
        let start = vault.revision();
        vault.mkdir(Id::ROOT, "mine").unwrap();
        let own = vault.revision();
        assert_ne!(own, start);
        assert!(own.same_others(&start), "only this device's commit");
        let mut other = writer(&store, "phone");
        other.mkdir(Id::ROOT, "theirs").unwrap();
        vault.refresh().unwrap();
        let merged = vault.revision();
        assert_ne!(merged, own);
        assert!(!merged.same_others(&own), "the phone's commit was taken in");
        assert_eq!(vault.list(Id::ROOT).unwrap().len(), 2);
        let heads = vault.writer_heads();
        assert_eq!(heads.len(), 2);
        assert_eq!(heads, vault.view.covers.iter().map(|(id, cover)| (*id, cover.commit)).collect::<Vec<_>>());
        let members = vault.members();
        let mut labels: Vec<&str> = members.iter().map(|m| m.label.as_str()).collect();
        labels.sort_unstable();
        assert_eq!(labels, ["creator", "phone"]);
        assert_eq!(members.iter().filter(|m| m.this_device).count(), 1);
        for member in &members {
            assert_eq!(member.seq, vault.view.covers[&member.writer].seq);
        }
    }

    #[test]
    fn changing_the_password_replaces_the_slots_and_bumps_the_epoch() {
        let (store, state, mut vault, recovery) = create();
        let before = state.saved().unwrap().header_epoch;
        vault.change_password("second").unwrap();
        assert!(state.saved().unwrap().header_epoch > before);
        assert!(!store.present(header::BACKUP_NAME).unwrap(), "no backup left behind");
        vault.change_password("third").unwrap();
        drop(vault);
        for old in [PW, "second"] {
            assert!(matches!(unlock(&store, &Secret::Password(old), &state, Access::Read), Err(Error::WrongPassword)));
        }
        unlock(&store, &Secret::Password("third"), &state, Access::Read).unwrap();
        unlock(&store, &Secret::Recovery(&recovery), &state, Access::Read).unwrap();
    }

    #[test]
    fn a_header_changed_underneath_the_session_is_not_replaced() {
        let (store, state, mut vault, _) = create();
        let original = store.get(HEADER).unwrap();
        store.tamper(HEADER, |bytes| {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        });
        assert!(matches!(vault.change_password("new"), Err(Error::HeaderChanged)));
        assert_ne!(store.get(HEADER).unwrap(), original, "the stranger's header stays");
        assert!(!store.present(header::BACKUP_NAME).unwrap());
        store.restore(std::iter::once((HEADER.to_string(), original)).collect());
        vault.change_password("new").unwrap();
        drop(vault);
        unlock(&store, &Secret::Password("new"), &state, Access::Read).unwrap();
    }

    #[test]
    fn stamps_and_entry_ids_increase_while_the_clock_stands_still() {
        let (_, _, vault, _) = create();
        assert_eq!(vault.now_ns(), 1_700_000_000_000 * 1_000_000);
        let first = vault.stamp().unwrap();
        let second = vault.stamp().unwrap();
        assert!(second.hlc > first.hlc);
        assert_eq!(first.device, vault.writer_id().unwrap());
        let (id, stamp) = vault.new_entry().unwrap();
        assert_eq!(id.0[..8], stamp.hlc.to_be_bytes());
        assert!(stamp.hlc > second.hlc);
        assert!(vault.new_entry_id().unwrap() > id, "later entries sort after earlier ones");
        let own = vault.writer_id().unwrap();
        let fresh = vault.new_content(&Versions::new(), 3, 7, Vec::new()).unwrap();
        assert_eq!(fresh.versions, Versions::from([(own, 1)]));
        assert_eq!((fresh.size, fresh.mtime_ns), (3, 7));
        let other = Id([5; 16]);
        let next = vault.new_content(&Versions::from([(other, 3), (own, 1)]), 0, 0, Vec::new()).unwrap();
        assert_eq!(next.versions, Versions::from([(other, 3), (own, 2)]));
        assert!(next.stamp > fresh.stamp);
    }

    #[test]
    fn a_replaced_identity_joins_anew_on_the_next_write() {
        let (_, state, mut vault, _) = create();
        let first = vault.writer_id().unwrap();
        assert!(!vault.identity_taken().unwrap());
        vault.replace_identity().unwrap();
        let second = vault.writer_id().unwrap();
        assert_ne!(second, first);
        assert!(state.saved().unwrap().writer.is_none());
        assert_eq!(head(&vault), 0);
        assert!(vault.can_write());
        vault.mkdir(Id::ROOT, "d").unwrap();
        assert_eq!(head(&vault), 1);
        let members = vault.members();
        assert_eq!(members.len(), 2);
        assert_eq!(members.iter().find(|m| m.this_device).map(|m| m.writer), Some(second));
        assert_eq!(state.saved().unwrap().writer.as_ref().map(|w| w.writer()), Some(second));
    }

    #[test]
    fn the_object_verifier_is_bound_to_this_vault() {
        let (store, _, vault, _) = create();
        let verifier = vault.object_verifier();
        assert_eq!(verifier.vault_id(), vault.vault_id());
        let bytes = store.get(HEADER).unwrap();
        verifier.verify(HEADER, &bytes).unwrap();
        let mut forged = bytes.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(verifier.verify(HEADER, &forged).is_err());
        assert!(matches!(verifier.verify("elsewhere.txt", &bytes), Err(Error::Unauthentic)));
    }
}
