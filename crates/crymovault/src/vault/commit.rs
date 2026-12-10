use super::state::SavedChanges;
use super::*;

impl Vault {
    /// Takes generation `generation`'s plan as the latest. A plan a later, finished generation
    /// has already forgotten is superseded by the newest plan on storage, so a device that only
    /// saw heads naming the forgotten generation can still open the vault.
    pub(super) fn adopt_plan(&mut self, generation: u64) -> Result<()> {
        let plan = match maintenance::read_plan(&self.context, self.store.as_ref(), generation)? {
            Some(plan) => plan,
            None => {
                let newest = maintenance::newest_marker(self.store.as_ref())?;
                let later = if newest > generation {
                    maintenance::read_plan(&self.context, self.store.as_ref(), newest)?
                } else {
                    None
                };
                later.ok_or_else(|| Error::Corrupt("the plan of a published maintenance generation".into()))?
            }
        };
        self.save_device(|device| device.plan = Some(plan))
    }

    /// Publishes this device's pending intent, if any. The caller refreshes to show it.
    pub(super) fn resume_pending(&mut self) -> Result<()> {
        if !self.writer.as_ref().is_some_and(|slot| slot.state.has_pending()) {
            return Ok(());
        }
        self.with_publisher(|publisher| publisher.publish())?;
        Ok(())
    }

    pub(super) fn with_publisher<T>(&mut self, operation: impl FnOnce(&mut Publisher<'_>) -> Result<T>) -> Result<T> {
        let slot = self.writer.take().ok_or(Error::ReadOnly)?;
        let mut publisher =
            Publisher::resume(&self.context, self.store.as_ref(), slot.journal, slot.state, slot.poisoned);
        let result = operation(&mut publisher);
        let (journal, state, poisoned) = publisher.into_parts();
        self.writer = Some(WriterSlot { journal, state, poisoned });
        result
    }

    /// Ready to write: a writer that is not waiting on a reload, its pending intent published
    /// (then the view refreshed to include it).
    pub(super) fn begin_write(&mut self) -> Result<()> {
        match &self.writer {
            None => Err(Error::ReadOnly),
            Some(slot) if slot.poisoned => Err(Error::StateRequired),
            Some(slot) if slot.state.has_pending() => self.refresh(),
            // A view read long ago is read again first where space is reclaimed with a delay.
            Some(_) if self.view_stale(self.view.read_ms) => self.refresh(),
            Some(_) => Ok(()),
        }
    }

    /// Seals `view` (merges it carries and this change) and publishes it as this writer's next
    /// commit; the vault then shows it. The change set it carries is saved first; if this
    /// identity turns out to have been continued elsewhere, the device writes under a new one
    /// and the saved changes are rebased onto the newest view and published.
    ///
    /// If a maintenance generation started after the commit's base, other devices read this
    /// writer's earlier view until the generation's plan keeps what the commit builds on: the
    /// changes are rebased onto the plan's view and published again at once, so a change
    /// finished during another device's maintenance does not stay invisible elsewhere until
    /// this device comes back. While the plan is still being made they stay saved and go out
    /// with the next refresh.
    pub(super) fn commit(&mut self, view: View) -> Result<()> {
        if let Step::Restart = self.publish_or_restart(view)? {
            return self.refresh();
        }
        if self.device.lock().expect("device state").changes.is_some() {
            self.refresh()?;
        }
        Ok(())
    }

    /// [`Vault::commit`] for a commit that blocks are written against (an upload's announce or
    /// allocation): it must be on storage, not only saved to publish again later, before any
    /// block refers to it (`StaleVersion` otherwise).
    pub(super) fn commit_confirmed(&mut self, view: View) -> Result<()> {
        self.commit(view)?;
        if self.device.lock().expect("device state").changes.is_some() {
            self.refresh()?;
            if self.device.lock().expect("device state").changes.is_some() {
                return Err(Error::StaleVersion);
            }
        }
        Ok(())
    }

    /// Publishes `view` when it holds as many drafted pages as one commit may
    /// ([`COMMIT_BUDGET`]) and goes on from the published view: what a loop changing many
    /// entries calls before each one, so a large change goes out in several whole commits.
    /// Returns whether it committed.
    pub(super) fn commit_if_full(&mut self, view: &mut View) -> Result<bool> {
        if view.batch.drafts() < self.budget {
            return Ok(false);
        }
        self.commit(std::mem::take(view))?;
        *view = self.view.clone();
        Ok(true)
    }

    /// [`Vault::publish_view`]; when it fails because this identity was continued elsewhere,
    /// the device moves to a new identity and asks for a fresh refresh (which publishes the
    /// saved changes under it) instead of nesting one.
    pub(super) fn publish_or_restart(&mut self, view: View) -> Result<Step> {
        match self.publish_view(view) {
            Ok(()) => Ok(Step::Done),
            Err(error) => {
                if !self.identity_taken()? {
                    return Err(error);
                }
                self.replace_identity()?;
                Ok(Step::Restart)
            }
        }
    }

    fn publish_view(&mut self, mut view: View) -> Result<()> {
        let own = self.writer_id()?;
        let generation = self.generation();
        // A commit names the generation its view was read under: a view older than the plan
        // this device knows is refreshed first.
        if view.generation != generation || self.view_stale(view.read_ms) {
            return Err(Error::StaleVersion);
        }
        let carries = !view.local.is_empty();
        let notes = std::mem::take(&mut view.retiring);
        if carries {
            let seq = self.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq) + 1;
            // Changes not confirmed yet ride along: one record of everything still uncertain,
            // as old as its oldest part. A rebased change set already is the saved one, as it
            // stands on the view of this generation: it replaces it.
            let earlier = self.device.lock().expect("device state").changes.clone().filter(|_| !view.rebased);
            let base = earlier.as_ref().map_or(generation, |earlier| earlier.generation.min(generation));
            let mut changes = match earlier {
                Some(earlier) => earlier.open(&self.context)?,
                None => view::ChangeSet::default(),
            };
            changes.absorb(&view.local);
            let saved = SavedChanges::seal(&self.context, own, seq, base, &changes)?;
            self.save_changes(saved, notes)?;
        }
        // An identity's first commit registers it, with this device's name.
        let label = self.device.lock().expect("device state").label.clone();
        let member = view.members.entry(own).or_insert_with(|| Member::new(&label));
        // Other devices reclaim with a delay while this identity's newest commit is one made
        // through storage without complete listings.
        if !self.store.consistent_listing() {
            member.eventual_at = self.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq) + 1;
        }
        let annex = member.to_annex();
        let index = self.index();
        view.roots.writers = view::writers_root(&index, &mut view, own)?;
        let roots = view.roots.seal(&index, &mut view.batch)?;
        let batch = std::mem::take(&mut view.batch);
        let pages_written = batch.pages().count() as u64;
        let observed_hlc = {
            let mut device = self.device.lock().expect("device state");
            // The journal saves this timestamp with the pending publication.
            device.view_ms = view.read_ms;
            device.hlc
        };
        let head = self.with_publisher(|publisher| {
            let fields = CommitFields { maintenance_generation: generation, observed_hlc, annex };
            publisher.prepare_with(roots.to_vec(), fields, batch)?;
            publisher.publish()
        })?;
        let head = head.ok_or_else(|| Error::Corrupt("published commit".into()))?;
        view.covers.insert(own, entry::Cover { seq: head.seq, commit: head.commit });
        self.view = View {
            roots,
            covers: view.covers,
            members: view.members,
            generation,
            read_ms: view.read_ms,
            ..View::default()
        };
        // The handshake with maintenance: a generation started after this commit's base may
        // not keep what it builds on. If one has, the changes stay saved and are published
        // again once its plan is known; otherwise they have landed.
        // A listing that fails here leaves the changes unconfirmed (kept and published again
        // if needed) rather than reporting a published commit as an error.
        let confirmed =
            carries && maintenance::newest_marker(self.store.as_ref()).is_ok_and(|newest| newest <= generation);
        let anchor = Anchor { vault: self.context.vault, head };
        self.save_device(|device| {
            device.anchors.retain(|old| old.head.writer != anchor.head.writer);
            device.anchors.push(anchor);
            if confirmed {
                device.changes = None;
            }
            device.maintain.pages += pages_written;
        })
    }

    /// Withdraws the hidden incomplete entries a run of compaction or [`Vault::set_thumbnails`]
    /// of this identity left when it stopped between announcing and finishing: their
    /// allocations would keep blocks for good.
    pub(super) fn withdraw_hidden(&mut self) -> Result<()> {
        let left = self.device.lock().expect("device state").compacting.clone();
        if !left.is_empty() {
            self.withdraw(&left)?;
            self.save_device(|device| device.compacting.clear())?;
        }
        Ok(())
    }

    pub(super) fn announce_tickets(
        &mut self,
        tickets: &[UploadTicket],
        allocation: entry::Allocation,
    ) -> Result<Vec<Id>> {
        let mut view = self.view.clone();
        let mut changes = Vec::new();
        for ticket in tickets {
            if self.uploaded(ticket)?.is_some() || view::record(&self.index(), &view, ticket.pending)?.is_some() {
                return Err(Error::StaleVersion);
            }
            if let Some(previous) = ticket.previous {
                let old = view::record(&self.index(), &view, previous)?.ok_or(Error::StaleVersion)?;
                if !ticket.owns_registration(&old) {
                    return Err(Error::StaleVersion);
                }
                let mut cancelled = old.clone();
                self.tombstone(&mut cancelled)?;
                changes.push((Some(old), cancelled));
            }
            let created = u64::from_be_bytes(ticket.pending.0[..8].try_into().expect("entry clock"));
            let stamp = Stamp { device: ticket.writer, hlc: created };
            let place = Place { parent: ticket.parent, name: ticket.name.clone(), stamp };
            let mut record = Record::new(Entry::new(ticket.pending, Kind::File, place, self.now_ns()));
            record.upload = Some(allocation);
            changes.push((None, record));
            let mut device = self.device.lock().expect("device state");
            device.hlc = device.hlc.max(ticket.stamp).max(created);
        }
        view::apply_local(&self.index(), &mut view, changes)?;
        self.commit_confirmed(view)?;
        for ticket in tickets {
            if self.uploaded(ticket)?.is_some()
                || view::record(&self.index(), &self.view, ticket.pending)?.and_then(|r| r.upload) != Some(allocation)
            {
                return Err(Error::StaleVersion);
            }
        }
        Ok(tickets.iter().map(|ticket| ticket.pending).collect())
    }

    /// Step one of an upload (or of an edit that writes new bytes): one incomplete entry per
    /// file, in its directory under its name, holding the block allocation, published together
    /// with `changes` (conflicts settled for it) before any block is written. Returns the
    /// incomplete entries.
    ///
    /// The allocation must be kept by maintenance before a block is written: if a generation
    /// started after this commit's base, the announcement is published again on the
    /// generation's plan first. While that plan is still being made, nothing is written, the
    /// incomplete entries stay visible, and the caller retries ([`Error::StaleVersion`]).
    /// Announces `files` as incomplete entries holding `allocation`, with the IDs `ids` (new
    /// ones when `None`; a caller that must remember them before they exist passes its own).
    pub(super) fn announce(
        &mut self,
        mut view: View,
        mut changes: Vec<view::Change>,
        files: &[(Id, String)],
        ids: Option<&[Id]>,
        allocation: entry::Allocation,
    ) -> Result<Vec<Id>> {
        let now = self.clock.now_ms();
        let mut incomplete = Vec::with_capacity(files.len());
        for (index, (parent, name)) in files.iter().enumerate() {
            // Compaction's hidden entries have IDs made before they are announced.
            let (id, created) = match ids {
                Some(ids) => (ids[index], self.stamp()?),
                None => self.new_entry()?,
            };
            let place = Place { parent: *parent, name: name.clone(), stamp: created };
            let entry = Entry::new(id, Kind::File, place, now.saturating_mul(1_000_000));
            incomplete.push(entry.id);
            changes.push((None, Record { upload: Some(allocation), ..Record::new(entry) }));
        }
        view::apply_local(&self.index(), &mut view, changes)?;
        self.commit_confirmed(view)?;
        Ok(incomplete)
    }

    /// Deletes the incomplete entries of an upload this device gave up (still incomplete ones;
    /// one deleted elsewhere stays as it is).
    pub(super) fn withdraw(&mut self, incomplete: &[Id]) -> Result<()> {
        let mut view = self.view.clone();
        let index = self.index();
        let mut changes = Vec::with_capacity(incomplete.len());
        for id in incomplete {
            if let Some(old) = view::record(&index, &view, *id)?
                && old.is_incomplete()
                && !old.entry.is_deleted()
            {
                let mut withdrawn = old.clone();
                self.tombstone(&mut withdrawn)?;
                changes.push((Some(old), withdrawn));
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        view::apply_local(&index, &mut view, changes)?;
        self.commit(view)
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
    fn create(label: &str) -> (Vault, Arc<MemStore>, Arc<MemoryState>) {
        let store = Arc::new(MemStore::new(clock()));
        let state = MemoryState::new();
        let mut device = DeviceState::new();
        device.set_label(label);
        let (vault, _) = Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock(), state.clone(), device)
            .unwrap();
        (vault, store, state)
    }
    fn reader(store: Arc<MemStore>) -> Vault {
        Vault::unlock(
            store,
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap()
    }
    fn head(vault: &Vault) -> u64 {
        vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
    }
    fn names(vault: &Vault, dir: Id) -> Vec<String> {
        vault.list(dir).unwrap().into_iter().map(|item| item.name).collect()
    }
    /// A view with one new directory drafted, not committed.
    fn drafted(vault: &Vault, name: &str) -> View {
        let mut view = vault.view.clone();
        let (id, stamp) = vault.new_entry().unwrap();
        let entry = Entry::new(id, Kind::Dir, Place { parent: Id::ROOT, name: name.into(), stamp }, vault.now_ns());
        view::apply_local(&vault.index(), &mut view, vec![(None, Record::new(entry))]).unwrap();
        view
    }

    #[test]
    fn a_read_only_session_cannot_begin_a_write() {
        let (_, store, _) = create("creator");
        let mut vault = reader(store);
        assert!(!vault.can_write());
        assert!(matches!(vault.begin_write(), Err(Error::ReadOnly)));
        assert!(matches!(vault.mkdir(Id::ROOT, "d"), Err(Error::ReadOnly)));
        assert!(matches!(vault.with_publisher(|_| Ok(())), Err(Error::ReadOnly)));
        assert!(matches!(vault.writer_id(), Err(Error::ReadOnly)));
    }

    #[test]
    fn a_poisoned_writer_needs_its_state_before_it_writes_again() {
        let (mut vault, _, _) = create("");
        vault.begin_write().unwrap();
        vault.writer.as_mut().unwrap().poisoned = true;
        assert!(matches!(vault.begin_write(), Err(Error::StateRequired)));
        assert!(matches!(vault.mkdir(Id::ROOT, "d"), Err(Error::StateRequired)));
        vault.writer.as_mut().unwrap().poisoned = false;
        vault.mkdir(Id::ROOT, "d").unwrap();
    }

    #[test]
    fn with_publisher_hands_the_writer_back_whatever_the_operation_returns() {
        let (mut vault, _, _) = create("");
        let writer = vault.writer_id().unwrap();
        assert!(matches!(vault.with_publisher(|_| Err::<(), _>(Error::Cancelled)), Err(Error::Cancelled)));
        assert_eq!(vault.writer_id().unwrap(), writer);
        assert_eq!(vault.with_publisher(|_| Ok(7)).unwrap(), 7);
        vault.mkdir(Id::ROOT, "still writing").unwrap();
    }

    #[test]
    fn commit_if_full_publishes_exactly_at_the_budget() {
        let (mut vault, _, _) = create("");
        let mut view = vault.view.clone();
        vault.budget = 1;
        assert!(!vault.commit_if_full(&mut view).unwrap(), "nothing drafted");
        let mut view = drafted(&vault, "d");
        let drafts = view.batch.drafts();
        assert!(drafts > 0);
        vault.budget = drafts + 1;
        let before = head(&vault);
        assert!(!vault.commit_if_full(&mut view).unwrap());
        assert_eq!((head(&vault), view.batch.drafts()), (before, drafts), "below the budget: untouched");
        vault.budget = drafts;
        assert!(vault.commit_if_full(&mut view).unwrap());
        assert_eq!(head(&vault), before + 1);
        assert_eq!(view.batch.drafts(), 0, "the caller goes on from the published view");
        assert!(view.local.is_empty());
        assert_eq!(names(&vault, Id::ROOT), ["d"]);
        assert!(!vault.commit_if_full(&mut view).unwrap());
        assert_eq!(head(&vault), before + 1);
    }

    #[test]
    fn a_commit_without_local_changes_still_publishes_and_saves_no_change_set() {
        let (mut vault, _, state) = create("");
        let before = head(&vault);
        vault.commit(vault.view.clone()).unwrap();
        assert_eq!(head(&vault), before + 1);
        assert!(state.saved().unwrap().changes.is_none());
        assert_eq!(state.saved().unwrap().anchors.len(), 1);
        assert_eq!(state.saved().unwrap().anchors[0].head.seq, before + 1);
    }

    #[test]
    fn a_commit_with_changes_lands_them_and_clears_the_saved_change_set() {
        let (mut vault, store, state) = create("");
        let own = vault.writer_id().unwrap();
        let view = drafted(&vault, "made");
        let before = head(&vault);
        vault.commit(view).unwrap();
        assert_eq!(head(&vault), before + 1);
        let saved = state.saved().unwrap();
        assert!(saved.changes.is_none(), "confirmed: no maintenance generation newer than the commit's base");
        assert!(saved.maintain.pages > 0, "the pages written are counted for maintenance");
        assert_eq!(vault.view.covers.get(&own).map(|cover| cover.seq), Some(before + 1));
        assert!(vault.view.batch.drafts() == 0 && vault.view.local.is_empty());
        assert_eq!(names(&reader(store), Id::ROOT), ["made"]);
    }

    #[test]
    fn the_first_commit_registers_the_identity_with_the_device_label() {
        let (vault, store, _) = create("Laptop");
        let own = vault.writer_id().unwrap();
        let members = reader(store.clone()).members();
        assert_eq!(members.len(), 1);
        assert_eq!((members[0].writer, members[0].label.as_str()), (own, "Laptop"));
        let long = "l".repeat(entry::MAX_LABEL + 10);
        let mut device = DeviceState::new();
        device.set_label(&long);
        let mut second = Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            device,
            Access::Write,
        )
        .unwrap();
        assert_eq!(reader(store.clone()).members().len(), 1, "opening registers nothing");
        second.mkdir(Id::ROOT, "d").unwrap();
        let members = reader(store).members();
        let joined = members.iter().find(|member| member.writer == second.writer_id().unwrap()).unwrap();
        assert_eq!(joined.label, "l".repeat(entry::MAX_LABEL), "cut to the member record's limit");
    }

    #[test]
    fn a_prepared_publication_is_published_by_resume_pending() {
        let (mut vault, store, state) = create("");
        let own = vault.writer_id().unwrap();
        let mut view = vault.view.clone();
        let index = Index::new(&vault.context, vault.store.as_ref());
        view.roots.writers = view::writers_root(&index, &mut view, own).unwrap();
        let roots = view.roots.seal(&index, &mut view.batch).unwrap();
        let batch = std::mem::take(&mut view.batch);
        let before = head(&vault);
        vault
            .with_publisher(|publisher| publisher.prepare_with(roots.to_vec(), CommitFields::default(), batch))
            .unwrap();
        assert!(state.saved().unwrap().writer.as_ref().unwrap().has_pending());
        assert_eq!(head(&vault), before, "prepared, not published");
        vault.resume_pending().unwrap();
        assert_eq!(head(&vault), before + 1);
        assert!(!state.saved().unwrap().writer.as_ref().unwrap().has_pending());
        vault.resume_pending().unwrap();
        assert_eq!(head(&vault), before + 1, "nothing pending: nothing published");
        assert_eq!(head(&reader(store)), 0);
    }

    #[test]
    fn begin_write_publishes_a_pending_intent_first() {
        let (mut vault, _, state) = create("");
        let own = vault.writer_id().unwrap();
        let mut view = vault.view.clone();
        let index = Index::new(&vault.context, vault.store.as_ref());
        view.roots.writers = view::writers_root(&index, &mut view, own).unwrap();
        let roots = view.roots.seal(&index, &mut view.batch).unwrap();
        let batch = std::mem::take(&mut view.batch);
        let before = head(&vault);
        let fields = CommitFields { annex: Member::new("").to_annex(), ..CommitFields::default() };
        vault.with_publisher(|publisher| publisher.prepare_with(roots.to_vec(), fields, batch)).unwrap();
        assert!(state.saved().unwrap().writer.as_ref().unwrap().has_pending());
        vault.begin_write().unwrap();
        assert_eq!(vault.writer_id().unwrap(), own, "the identity stays");
        assert_eq!(head(&vault), before + 1);
        assert!(!state.saved().unwrap().writer.as_ref().unwrap().has_pending());
    }

    #[test]
    fn announce_lists_incomplete_entries_and_withdraw_removes_only_those_still_incomplete() {
        let (mut vault, _, _) = create("");
        let allocation = entry::Allocation::for_upload(2, 10).unwrap();
        let before = head(&vault);
        let incomplete = vault
            .announce(
                vault.view.clone(),
                Vec::new(),
                &[(Id::ROOT, "a".into()), (Id::ROOT, "b".into())],
                None,
                allocation,
            )
            .unwrap();
        assert_eq!(incomplete.len(), 2);
        assert_eq!(head(&vault), before + 1);
        let listed = vault.list(Id::ROOT).unwrap();
        assert_eq!(
            listed.iter().map(|item| (item.name.as_str(), item.incomplete)).collect::<Vec<_>>(),
            [("a", true), ("b", true)]
        );
        for id in &incomplete {
            let record = view::record(&vault.index(), &vault.view, *id).unwrap().unwrap();
            assert_eq!(record.upload, Some(allocation));
            assert!(matches!(vault.open_file(*id), Err(Error::UploadIncomplete)));
        }
        let finished = vault.put_file(Id::ROOT, "f", 1, &b"x"[..]).unwrap();
        let before = head(&vault);
        vault.withdraw(&[]).unwrap();
        vault.withdraw(&[finished, Id([9; 16])]).unwrap();
        assert_eq!(head(&vault), before, "nothing incomplete among them: no commit");
        vault.withdraw(&[incomplete[0], finished]).unwrap();
        assert_eq!(head(&vault), before + 1);
        assert_eq!(names(&vault, Id::ROOT), ["b", "f"]);
        vault.withdraw(&incomplete).unwrap();
        assert_eq!(names(&vault, Id::ROOT), ["f"]);
        assert_eq!(head(&vault), before + 2);
        vault.withdraw(&incomplete).unwrap();
        assert_eq!(head(&vault), before + 2, "withdrawing again changes nothing");
    }

    #[test]
    fn announce_takes_the_ids_it_is_given() {
        let (mut vault, _, _) = create("");
        let ids = [vault.new_entry_id().unwrap(), vault.new_entry_id().unwrap()];
        let allocation = entry::Allocation::for_upload(2, 0).unwrap();
        let files = [(Id::ROOT, "x".to_string()), (Id::ROOT, "y".to_string())];
        let announced = vault.announce(vault.view.clone(), Vec::new(), &files, Some(&ids), allocation).unwrap();
        assert_eq!(announced, ids);
        assert_eq!(vault.resolve("x").unwrap(), ids[0]);
        assert_eq!(vault.resolve("y").unwrap(), ids[1]);
    }

    #[test]
    fn withdraw_hidden_withdraws_what_a_stopped_run_left_and_only_once() {
        let (mut vault, _, state) = create("");
        let before = head(&vault);
        vault.withdraw_hidden().unwrap();
        assert_eq!(head(&vault), before, "nothing left behind: no commit");
        let allocation = entry::Allocation::for_upload(1, 0).unwrap();
        let hidden = vault
            .announce(vault.view.clone(), Vec::new(), &[(COMPACTION_PARENT, "hidden".into())], None, allocation)
            .unwrap();
        assert!(names(&vault, Id::ROOT).is_empty(), "listed nowhere");
        vault.save_device(|device| device.compacting = hidden.clone()).unwrap();
        let before = head(&vault);
        vault.withdraw_hidden().unwrap();
        assert_eq!(head(&vault), before + 1);
        assert!(state.saved().unwrap().compacting.is_empty());
        let record = view::record(&vault.index(), &vault.view, hidden[0]).unwrap().unwrap();
        assert!(record.entry.is_deleted());
        vault.withdraw_hidden().unwrap();
        assert_eq!(head(&vault), before + 1);
    }

    #[test]
    fn adopting_a_generation_whose_plan_is_missing_is_corrupt() {
        let (mut vault, _, state) = create("");
        assert_eq!(vault.generation(), 0);
        assert!(matches!(vault.adopt_plan(3), Err(Error::Corrupt(_))));
        assert_eq!(vault.generation(), 0);
        assert!(state.saved().unwrap().plan.is_none());
    }

    #[test]
    fn commit_confirmed_lands_on_storage_at_once() {
        let (mut vault, store, state) = create("");
        let view = drafted(&vault, "confirmed");
        let before = head(&vault);
        vault.commit_confirmed(view).unwrap();
        assert_eq!(head(&vault), before + 1);
        assert!(state.saved().unwrap().changes.is_none());
        assert_eq!(names(&reader(store), Id::ROOT), ["confirmed"]);
    }

    #[test]
    fn publishing_keeps_one_anchor_per_writer() {
        let (mut vault, store, state) = create("");
        let own = vault.writer_id().unwrap();
        let mut other = Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Write,
        )
        .unwrap();
        other.mkdir(Id::ROOT, "theirs").unwrap();
        vault.refresh().unwrap();
        vault.mkdir(Id::ROOT, "mine").unwrap();
        vault.mkdir(Id::ROOT, "mine too").unwrap();
        let anchors = state.saved().unwrap().anchors;
        let mut writers: Vec<Id> = anchors.iter().map(|anchor| anchor.head.writer).collect();
        writers.sort();
        writers.dedup();
        assert_eq!(writers.len(), anchors.len(), "one anchor per writer");
        assert!(writers.contains(&own));
        assert!(writers.contains(&other.writer_id().unwrap()));
        let own_anchor = anchors.iter().find(|anchor| anchor.head.writer == own).unwrap();
        assert_eq!(own_anchor.head.seq, head(&vault));
        assert_eq!(own_anchor.vault, vault.vault_id());
    }
}
