use super::state::MaintainCounters;
use super::*;

/// What one compaction run moved.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Compaction {
    blocks: u64,
    bytes: u64,
}

/// The blocks a compaction run rewrites and every content version using them.
struct CompactionPlan {
    blocks: HashSet<Id>,
    /// Live bytes in those blocks: what the run reads and writes.
    bytes: u64,
    jobs: Vec<CompactionJob>,
}

/// One content version compaction rewrites: where its entry is shown, and its current layout.
struct CompactionJob {
    entry: Id,
    name: String,
    path: String,
    content: Content,
    segments: Vec<Segment>,
}

impl Vault {
    /// What deleting has left in the entries index: deleted entries, those already compact,
    /// and what compacting the rest now would save.
    pub fn deletions(&self) -> Result<Deletions> {
        let index = self.index();
        let mut out = Deletions { other_writers: self.other_writers(), ..Deletions::default() };
        for record in self.deleted_records(&index)? {
            out.deleted += 1;
            if record.is_compact() {
                out.compact += 1;
            } else if self.compactable(&index, &record)? {
                out.compactable += 1;
                out.compactable_bytes += entry::encode_stored(&Stored::Record(record.clone()))?.len() as u64;
                let tombstone = record.entry.tombstone.clone().expect("deleted");
                let compact = Record::compact(record.entry.id, record.entry.kind, tombstone);
                out.compacted_bytes += entry::encode_stored(&Stored::Record(compact))?.len() as u64;
            }
        }
        Ok(out)
    }

    /// Shrinks every deleted entry that is no longer shown to its compact form: kind and
    /// tombstone only, so the names, places, times and attributes of deleted files leave the
    /// vault. Only in a vault with no writer but this device
    /// ([`DeletionCompaction::OtherWriters`]). The old pages go with maintenance.
    pub fn compact_deletions(&mut self) -> Result<DeletionCompaction> {
        self.compact_deletions_inner().map_err(stale)
    }

    fn compact_deletions_inner(&mut self) -> Result<DeletionCompaction> {
        self.begin_write()?;
        self.refresh()?;
        if !self.is_complete() {
            return Ok(DeletionCompaction::Incomplete);
        }
        let writers = self.other_writers();
        if writers > 0 {
            return Ok(DeletionCompaction::OtherWriters { writers });
        }
        let index = self.index();
        let mut doomed = Vec::new();
        for record in self.deleted_records(&index)? {
            if !record.is_compact() && self.compactable(&index, &record)? {
                doomed.push(record);
            }
        }
        if doomed.is_empty() {
            return Ok(DeletionCompaction::Compacted { entries: 0, commits: 0 });
        }
        let (mut entries, mut commits) = (0u64, 0u32);
        let mut view = self.view.clone();
        for record in doomed {
            if self.commit_if_full(&mut view)? {
                commits += 1;
            }
            let tombstone = record.entry.tombstone.clone().expect("deleted");
            let compact = Record::compact(record.entry.id, record.entry.kind, tombstone);
            view::apply_local(&self.index(), &mut view, vec![(Some(record), compact)])?;
            entries += 1;
        }
        self.commit(view)?;
        commits += 1;
        Ok(DeletionCompaction::Compacted { entries, commits })
    }

    /// Writers the current view knows besides this device.
    /// Every active writer identity other than this device's: the retired ones do not count
    /// (consent in docs/FORMAT.md).
    fn active_others(&self) -> impl Iterator<Item = Id> + '_ {
        let own = self.writer.as_ref().map(|slot| slot.state.writer());
        self.view
            .members
            .iter()
            .filter(move |(writer, member)| Some(**writer) != own && !member.is_retired())
            .map(|(writer, _)| *writer)
    }

    pub(super) fn other_writers(&self) -> u64 {
        self.active_others().count() as u64
    }

    /// Every deleted entry record of the current view (compact or full), in key order.
    fn deleted_records(&self, index: &crate::index::Index<'_>) -> Result<Vec<Record>> {
        let mut out = Vec::new();
        self.for_each_record(index, |record| {
            if record.entry.is_deleted() {
                out.push(record);
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Whether a deleted full record can go to the compact form: shown nowhere (a deleted
    /// directory with children is still shown), and not an upload in progress (its blocks are
    /// found through the record until maintenance reclaims them).
    fn compactable(&self, index: &crate::index::Index<'_>, record: &Record) -> Result<bool> {
        Ok(record.shown.is_none()
            && record.upload.is_none()
            && (record.entry.kind != Kind::Dir || !view::has_children(index, &self.view, record.entry.id)?))
    }

    /// Reclaims what no current view needs (`reclaim`), or only counts it. Needs no other
    /// device's help: see `maintenance.rs` for the protocol. Runs only where listings are
    /// complete at once ([`ObjectStore::consistent_listing`]); the interface calls it when the
    /// app is idle. Sessions on other devices holding a reclaimed view get
    /// [`Error::StaleVersion`] and refresh.
    ///
    /// Reclaiming runs on its own only in a vault with no writer but this device; with other
    /// writers it returns [`MaintenanceStatus::NeedsConsent`] and leaves the decision to the
    /// user ([`Vault::maintain_with_consent`]). Counting (`reclaim` false) and
    /// finishing a generation already published need no consent.
    pub fn maintain(&mut self, reclaim: bool) -> Result<MaintenanceReport> {
        self.maintain_run(reclaim, false, None)
    }

    /// [`Vault::maintain`]`(true)`, and the deleted entries that are shown nowhere leave the
    /// vault for good: their records (names, places, times, the deletion itself) are taken
    /// out of the indexes, and the pages that held them are reclaimed in the same run.
    /// [`MaintenanceReport::purged`] counts them. Pass the consent as for
    /// [`Vault::maintain_with_consent`] when other devices write to the vault.
    ///
    /// The plan of such a generation carries the whole tidied view (its origin, see
    /// docs/FORMAT.md): every device starts from it, and no view from before it is read
    /// again. A device that changed an entry while it could not see the deletion keeps the
    /// deletion: its change is not applied, and content it wrote for that entry is kept as a
    /// draft ([`Vault::drafts`]).
    ///
    /// A run that only finished a generation another device had planned (or one this device
    /// had started without removing records) goes on to a generation of its own, under the
    /// same consent.
    pub fn purge_deletions(&mut self, consent: Option<&ReclaimConsent>) -> Result<MaintenanceReport> {
        let report = self.maintain_run(true, true, consent)?;
        if report.status != MaintenanceStatus::Reclaimed || report.purged > 0 || self.purgeable()?.is_empty() {
            return Ok(report);
        }
        self.maintain_run(true, true, consent)
    }

    /// The deleted entries whose records can leave the vault: shown nowhere (a deleted
    /// directory that still has children is shown). A deleted upload is one of them: its
    /// allocation keeps no block once it is deleted, and the plan that removes the record
    /// reclaims what the upload wrote.
    fn purgeable(&self) -> Result<Vec<Record>> {
        let index = self.index();
        let mut out = Vec::new();
        for record in self.deleted_records(&index)? {
            let empty = record.entry.kind != Kind::Dir || !view::has_children(&index, &self.view, record.entry.id)?;
            if record.shown.is_none() && empty {
                out.push(record);
            }
        }
        Ok(out)
    }

    /// [`Vault::maintain`]`(true)` in a vault other devices write to, with the user's consent:
    /// [`Vault::reclaim_consent`] taken when the user was shown [`Vault::activity`]. If a writer
    /// has written since, or a new one joined, nothing is done and the status is
    /// [`MaintenanceStatus::NeedsConsent`]: show the activity again. The reclaim protocol is
    /// the same as without other writers; the consent is the user's judgement that the other
    /// devices are done (reclaiming in docs/DESIGN.md).
    pub fn maintain_with_consent(&mut self, consent: &ReclaimConsent) -> Result<MaintenanceReport> {
        self.maintain_run(true, false, Some(consent))
    }

    /// What the user consents to when reclaiming now: every writer identity other than this
    /// device's, at the newest commit of it the current view includes. Empty when this device
    /// is the only writer.
    pub fn reclaim_consent(&self) -> ReclaimConsent {
        ReclaimConsent::new(self.other_writer_heads())
    }

    fn maintain_run(
        &mut self,
        reclaim: bool,
        purge: bool,
        consent: Option<&ReclaimConsent>,
    ) -> Result<MaintenanceReport> {
        let (report, fresh) = self.maintain_inner(reclaim, purge, consent)?;
        if report.status == MaintenanceStatus::Reclaimed {
            self.prune_retired()?;
            // Only a run that planned from this device's view covers what it counted; one that
            // finished an earlier generation leaves the counters for the next. Blocks still
            // worth compacting keep them too, so the next idle moment goes on (a run compacts
            // a few blocks at a time; cleared counters would leave the rest waiting).
            // The solo counters start from the solo blocks the view still has, so the ones
            // written after this run add up with them; solo blocks over the thresholds that
            // could not be packed (an entry that cannot be rewritten) do not make every later
            // check due.
            if fresh && let (None, (solo_blocks, solo_bytes)) = self.compaction_scan()? {
                let packable = solo_blocks < self.config.maintain_after_solo_blocks
                    && solo_bytes < self.config.maintain_after_solo_bytes;
                let counters = MaintainCounters {
                    solo_blocks: if packable { solo_blocks } else { 0 },
                    solo_bytes: if packable { solo_bytes } else { 0 },
                    ..MaintainCounters::default()
                };
                self.save_device(|device| device.maintain = counters)?;
            }
        }
        Ok(report)
    }

    /// [`Vault::maintain`]`(true)` when enough has piled up since the last run (the
    /// [`VaultConfig`] thresholds: pages this device's commits wrote, content versions it
    /// dropped, blocks holding one file written on its own and their bytes), on storage with
    /// complete listings; `None` otherwise, at no cost. The same policy for every integrator:
    /// the command line calls it after each writing command, the mount when its tree has been
    /// quiet for a while and after its final sync. A run that found a writer incomplete keeps
    /// the counters, so the next call tries again.
    ///
    /// With other writers, a due run is the user's decision: this returns a
    /// [`MaintenanceStatus::NeedsConsent`] report at no cost (no discovery, nothing changed),
    /// unless a generation already published is unfinished, which it finishes.
    pub fn maintain_if_due(&mut self) -> Result<Option<MaintenanceReport>> {
        if self.reclaims_with_delay() {
            return Ok(None);
        }
        let due = {
            let counters = self.device.lock().expect("device state").maintain;
            counters.pages >= self.config.maintain_after_pages
                || counters.retired >= self.config.maintain_after_retired
                || counters.solo_blocks >= self.config.maintain_after_solo_blocks
                || counters.solo_bytes >= self.config.maintain_after_solo_bytes
        };
        if !due {
            return Ok(None);
        }
        if !self.other_writer_heads().is_empty() {
            let known = self.generation();
            if known == 0 || maintenance::is_done(&self.context, self.store.as_ref(), known)? {
                return Ok(Some(MaintenanceReport::status(MaintenanceStatus::NeedsConsent, known)));
            }
        }
        self.maintain(true).map(Some)
    }

    /// Every writer identity other than this device's, at the newest commit of it the current
    /// view includes.
    fn other_writer_heads(&self) -> BTreeMap<Id, u64> {
        self.active_others()
            .map(|writer| (writer, self.view.covers.get(&writer).map_or(0, |cover| cover.seq)))
            .collect()
    }

    /// Whether space may be reclaimed now: always with no writer but this device; with other
    /// writers only under a consent to exactly the writers and commits the view has now.
    pub(super) fn consented(&self, consent: Option<&ReclaimConsent>) -> bool {
        let others = self.other_writer_heads();
        others.is_empty() || consent.is_some_and(|consent| consent.writers() == &others)
    }

    /// The report, and whether this run planned a new generation from the current view.
    fn maintain_inner(
        &mut self,
        reclaim: bool,
        purge: bool,
        consent: Option<&ReclaimConsent>,
    ) -> Result<(MaintenanceReport, bool)> {
        if !self.store.consistent_listing() {
            return Ok((MaintenanceReport::status(MaintenanceStatus::Unsupported, self.generation()), false));
        }
        self.begin_write()?;
        self.refresh()?;
        let known = self.generation();
        // A writer this device could not read as a whole may hold data only its view names.
        if !self.is_complete() {
            return Ok((MaintenanceReport::status(MaintenanceStatus::Incomplete, known), false));
        }
        // A member that writes through storage without complete listings may publish a commit
        // that is seen late: no plan can speak for it. Space is reclaimed with a delay instead
        // ([`Vault::sweep`]). A generation already planned is still finished.
        let finishing = known > 0 && !maintenance::is_done(&self.context, self.store.as_ref(), known)?;
        // This device itself, if it wrote that way before and reaches the vault through
        // complete listings now, says so with a commit first.
        let own = self.writer.as_ref().map(|slot| slot.state.writer());
        if reclaim && !finishing && !self.reclaims_with_delay() && self.late_writers().any(|writer| Some(writer) == own)
        {
            let view = self.view.clone();
            self.commit(view)?;
            self.refresh()?;
            if !self.is_complete() {
                return Ok((MaintenanceReport::status(MaintenanceStatus::Incomplete, self.generation()), false));
            }
        }
        if reclaim && self.reclaims_with_delay() && !finishing {
            return Ok((MaintenanceReport::status(MaintenanceStatus::Unsupported, known), false));
        }
        let anchors = self.device.lock().expect("device state").anchors.clone();
        if !reclaim {
            let Some((_, _, deletions)) = self.compute_plan(&anchors, None)? else {
                return Ok((MaintenanceReport::status(MaintenanceStatus::Incomplete, known), false));
            };
            let mut report = MaintenanceReport::status(MaintenanceStatus::Audited, known);
            report.objects = deletions.objects();
            report.bytes = deletions.bytes();
            if let Some(plan) = self.compaction_plan()? {
                report.compacted_blocks = plan.blocks.len() as u64;
                report.compacted_bytes = plan.bytes;
            }
            return Ok((report, false));
        }
        // A generation whose plan is published but whose deletions did not finish comes first.
        if known > 0 && !maintenance::is_done(&self.context, self.store.as_ref(), known)? {
            let plan = self.device.lock().expect("device state").plan.clone().expect("known generation");
            // A bounded reclaim going on from where it stopped is still this device's own
            // generation when it planned it.
            let fresh = matches!(self.reclaim_progress, Some((at, _, _, fresh)) if at == known && fresh);
            return Ok((self.execute(plan, Compaction::default(), fresh)?, fresh));
        }
        // Other devices write to this vault: whether they are done is the user's call, made
        // after seeing what they did lately. Checked on the view just refreshed,
        // so a writer that has written since the user looked asks again. Compaction waits too:
        // without a reclaim after it, it only adds blocks.
        if !self.consented(consent) {
            return Ok((MaintenanceReport::status(MaintenanceStatus::NeedsConsent, known), false));
        }
        // Compaction first: its new versions make the candidate blocks unreferenced, so the
        // plan made next deletes them in the same run.
        let compaction = self.compact()?;
        // The generation known before compacting, not after: two devices maintaining at once
        // race for the same marker, and the first plan written is the plan for both.
        let next = known + 1;
        maintenance::create_marker(&self.context, self.store.as_ref(), next)?;
        // The marker exists (this device's or another's): the first plan written is the plan.
        let mut purged = 0;
        let plan = match maintenance::read_plan(&self.context, self.store.as_ref(), next)? {
            Some(plan) => plan,
            None => {
                // Removing deletion records needs the view of everything published before
                // the marker: a commit after it is not confirmed to its writer, who
                // publishes its changes again on the plan's view. Read again now, and only
                // used when that view is whole and still under the generation known.
                let mut origin = None;
                if purge {
                    self.refresh()?;
                    let settled = self.device.lock().expect("device state").changes.is_none();
                    if self.is_complete() && settled && self.generation() == known {
                        origin = self.purged_origin(next)?;
                    }
                }
                let anchors = self.device.lock().expect("device state").anchors.clone();
                let proposed = origin.as_ref().map(|(lineage, count)| (lineage.origin, *count));
                let Some((heads, lineage, deletions)) =
                    self.compute_plan(&anchors, origin.map(|(origin, _)| origin))?
                else {
                    return Ok((MaintenanceReport::status(MaintenanceStatus::Incomplete, known), false));
                };
                let (context, store) = (&self.context, self.store.as_ref());
                let plan = maintenance::write_plan(context, store, next, heads, lineage, &deletions)?;
                // This device's plan won: its origin is what was purged.
                if let Some((roots, records)) = proposed
                    && plan.lineage.origin == roots
                {
                    purged = records;
                }
                plan
            }
        };
        let mut report = self.execute(plan, compaction, true)?;
        report.purged = purged;
        Ok((report, true))
    }

    /// The current view without the deleted entries that are shown nowhere, sealed and
    /// uploaded: the lineage of generation `generation`'s plan, and how many records it left
    /// out. `None` when there is nothing to remove. The pages are ordinary candidates until a
    /// plan names them, so a run that stops here leaves nothing behind for good.
    fn purged_origin(&self, generation: u64) -> Result<Option<(maintenance::Lineage, u64)>> {
        let index = self.index();
        let doomed = self.purgeable()?;
        if doomed.is_empty() {
            return Ok(None);
        }
        let store = self.store.as_ref();
        let mut view = self.view.clone();
        let upload = |view: &mut View| -> Result<()> {
            view.roots = view.roots.seal(&index, &mut view.batch)?;
            for page in view.batch.pages() {
                store.create_immutable(&page.reference.path(), &page.bytes)?;
            }
            view.batch = crate::object::Batch::new();
            Ok(())
        };
        for record in &doomed {
            view::purge(&index, &mut view, record)?;
            if view.batch.drafts() >= crate::object::MAX_BATCH_PAGES / 2 {
                upload(&mut view)?;
            }
        }
        // Every member, this device's among them, with the commit of it the origin holds.
        view.roots.writers = view::writers_root(&index, &mut view, Id::ROOT)?;
        upload(&mut view)?;
        let absorbed = view.covers.iter().map(|(writer, cover)| (*writer, cover.seq)).collect();
        let lineage = maintenance::Lineage { purged: generation, origin: Some(view.roots), absorbed };
        Ok(Some((lineage, doomed.len() as u64)))
    }

    /// What a plan made now keeps and deletes: candidates are listed first (after the marker,
    /// when reclaiming), then every writer is discovered afresh, against `anchors` (every
    /// writer this device has ever seen) and the writers the latest plan protects. `None` if
    /// any of them cannot be read completely: a writer storage does not show right now may
    /// hold data only its view names, and a plan made from a cold discovery would delete it.
    ///
    /// With `origin` (a view made after the marker, with its deletion records removed), the
    /// plan keeps that view and no head: every commit before the generation is either in it
    /// or set aside. Without, the plan keeps the views readers merge now, and carries on what
    /// the latest plan says of the writers an origin took in.
    pub(super) fn compute_plan(
        &self,
        anchors: &[Anchor],
        origin: Option<maintenance::Lineage>,
    ) -> Result<Option<(Vec<PlanHead>, maintenance::Lineage, maintenance::Unreached)>> {
        let store = self.store.as_ref();
        let candidates = maintenance::candidates(store)?;
        let found = discover(&self.context, store, anchors)?;
        let plan = self.device.lock().expect("device state").plan.clone();
        let protected_missing =
            plan.as_ref().is_some_and(|plan| plan.heads.iter().any(|head| !found.heads.contains_key(&head.writer)));
        if !found.is_complete() || protected_missing {
            return Ok(None);
        }
        let selected = maintenance::select(&self.context, store, &found.heads, plan.as_ref())?;
        let index = self.index();
        let Ok(published) = maintenance::published(&index, &selected, plan.as_ref()) else {
            return Ok(None);
        };
        let maximal = view::maximal(&published);
        let mut reach = Reach::default();
        if let Some(plan) = &plan {
            reach.history(&index, plan)?;
        }
        for (head, commit) in found.heads.values() {
            reach.head(&index, head, commit)?;
        }
        if let Some(lineage) = origin {
            reach.view(&index, lineage.origin.expect("an origin's lineage"))?;
            return Ok(Some((Vec::new(), lineage, maintenance::unreached(candidates, &reach))));
        }
        // An origin no commit has been made on yet is held by its plan alone: a plan without
        // one cannot follow it. (The generation's own run publishes that commit before it
        // deletes anything, so this is a run that stopped in between: finish it first.)
        if maximal.iter().any(|&i| published[i].origin) {
            return Ok(None);
        }
        let read: Vec<&maintenance::Selected> = selected.iter().filter(|view| !view.absorbed).collect();
        for view in &read {
            reach.commit(&index, view.reference, &view.commit)?;
        }
        for i in maximal {
            reach.view(&index, published[i].roots)?;
        }
        let heads: Vec<PlanHead> = read
            .iter()
            .map(|view| PlanHead { writer: view.writer, seq: view.commit.seq, commit: view.reference })
            .collect();
        let earlier = plan.map(|plan| plan.lineage).unwrap_or_default();
        let absorbed = earlier
            .absorbed
            .into_iter()
            .filter(|(writer, _)| !heads.iter().any(|head| head.writer == *writer))
            .collect();
        let lineage = maintenance::Lineage { purged: earlier.purged, origin: None, absorbed };
        Ok(Some((heads, lineage, maintenance::unreached(candidates, &reach))))
    }

    /// Publishes a commit naming the plan's generation (readers learn of it from commits),
    /// built on a view the plan keeps; then deletes what the plan lists and marks it done.
    /// Whether that commit exists is read off storage (`announced`), not off this device's
    /// knowledge of the plan: a device that planned the generation on refresh, or adopted a
    /// plan it found listed, knows the plan without any commit naming it yet.
    fn execute(&mut self, plan: maintenance::Plan, compaction: Compaction, fresh: bool) -> Result<MaintenanceReport> {
        let generation = plan.generation;
        let (objects, bytes) = (plan.objects, plan.bytes);
        if self.generation() < generation {
            self.save_device(|device| device.plan = Some(plan.clone()))?;
        }
        if self.announced < generation {
            self.refresh()?;
            if self.announced < generation {
                let view = self.view.clone();
                self.commit(view)?;
                self.refresh()?;
            }
            if self.announced < generation {
                return Err(Error::StaleVersion);
            }
        }
        let from = match self.reclaim_progress {
            Some((at, chunk, index, _)) if at == generation => (chunk, index),
            _ => (0, 0),
        };
        let (deleted, next) =
            maintenance::execute(&self.context, self.store.as_ref(), &plan, from, self.config.reclaim_batch_objects)?;
        let status = match next {
            Some((chunk, index)) => {
                self.reclaim_progress = Some((generation, chunk, index, fresh));
                MaintenanceStatus::Reclaiming
            }
            None => {
                self.reclaim_progress = None;
                maintenance::mark_done(&self.context, self.store.as_ref(), generation)?;
                maintenance::forget_before(self.store.as_ref(), generation)?;
                MaintenanceStatus::Reclaimed
            }
        };
        Ok(MaintenanceReport {
            status,
            generation,
            objects,
            bytes,
            deleted,
            compacted_blocks: compaction.blocks,
            compacted_bytes: compaction.bytes,
            purged: 0,
        })
    }

    /// Which blocks a compaction run would rewrite now, and the content versions using them.
    /// Two kinds of blocks that layouts of the current view reference qualify:
    /// - sparse ones: live bytes below [`VaultConfig::compact_below_percent`] of the block's
    ///   own capacity (what deletions, replacements and partial edits leave);
    /// - solo ones: shorter than full and holding one whole file alone (written on its own),
    ///   once there are [`VaultConfig::maintain_after_solo_blocks`] of them or
    ///   [`VaultConfig::maintain_after_solo_bytes`] in them, so a snapshot of the store shows
    ///   few blocks of one file each.
    ///
    /// Least live bytes first, as many as fit [`VaultConfig::compact_batch_blocks`] of output
    /// and [`COMPACT_VERSIONS`]. A block used by a version that cannot be rewritten (its entry
    /// hidden, deleted or not a file) is left alone. `None` when fewer than two blocks qualify:
    /// a single one would only move.
    fn compaction_plan(&self) -> Result<Option<CompactionPlan>> {
        Ok(self.compaction_scan()?.0)
    }

    /// [`Vault::compaction_plan`], and how many solo blocks the view has and their live bytes.
    fn compaction_scan(&self) -> Result<(Option<CompactionPlan>, (u64, u64))> {
        let percent = u64::from(self.config.compact_below_percent.min(100));
        if percent == 0 || self.view.batch.drafts() > 0 {
            return Ok((None, (0, 0)));
        }
        let view = &self.view;
        let index = self.index();
        let capacity = block::CAPACITY as u64;
        // Per block: live bytes, the block, live segments.
        let mut live: HashMap<Id, (u64, block::BlockRef, u64)> = HashMap::new();
        let mut users: HashMap<Id, Vec<(Id, Id)>> = HashMap::new();
        // The blocks each content version uses (a solo block's version uses only it).
        let mut spread: HashMap<(Id, Id), HashSet<Id>> = HashMap::new();
        // Layout records are decoded on the workers that read their leaves.
        let (_, leaves) = index.walk_map(view.roots.layout, |records| {
            records
                .into_iter()
                .map(|(key, value)| Ok((entry::layout_owner(&key)?, entry::decode_segments(&value)?)))
                .collect::<Result<Vec<_>>>()
        })?;
        let mut held_by = |owner: (Id, Id), segments: &[Segment]| {
            for segment in segments {
                let held = live.entry(segment.block.id).or_insert((0, segment.block, 0));
                held.0 += u64::from(segment.len);
                held.2 += 1;
                let using = users.entry(segment.block.id).or_default();
                if !using.contains(&owner) {
                    using.push(owner);
                }
                spread.entry(owner).or_default().insert(segment.block.id);
            }
        };
        for (owner, segments) in leaves.into_iter().flatten() {
            held_by(owner, &segments);
        }
        // Thumbnails are in the entries index, each with its content version: moved with it.
        self.for_each_record(&index, |record| {
            for content in &record.entry.contents {
                if let Some(thumbnail) = &content.thumbnail {
                    held_by((record.entry.id, meta::version_node(record.entry.id, content)), &thumbnail.segments);
                }
            }
            Ok(())
        })?;
        let solo = |id: &Id, block: &block::BlockRef| {
            block.len() < block::BLOCK_SIZE
                && users.get(id).is_some_and(|using| using.len() == 1 && spread[&using[0]].len() == 1)
        };
        let solos: Vec<(Id, u64)> =
            live.iter().filter(|(id, (_, block, _))| solo(id, block)).map(|(id, (bytes, ..))| (*id, *bytes)).collect();
        let solo_stats = (solos.len() as u64, solos.iter().map(|(_, bytes)| bytes).sum::<u64>());
        let pack_solos = solo_stats.0 >= self.config.maintain_after_solo_blocks
            || solo_stats.1 >= self.config.maintain_after_solo_bytes;
        let mut candidates: Vec<(Id, u64)> = live
            .iter()
            .filter(|(id, (bytes, block, segments))| {
                (bytes + segments * MANIFEST_ALLOWANCE) * 100 < block.capacity() as u64 * percent
                    || (pack_solos && solo(id, block))
            })
            .map(|(id, (bytes, ..))| (*id, *bytes))
            .collect();
        if candidates.len() < 2 {
            return Ok((None, solo_stats));
        }
        candidates.sort_by_key(|(id, bytes)| (*bytes, *id));
        let budget = u64::from(self.config.compact_batch_blocks.max(1)) * capacity;
        let mut blocks: HashSet<Id> = HashSet::new();
        let mut jobs: Vec<CompactionJob> = Vec::new();
        let mut known: HashSet<(Id, Id)> = HashSet::new();
        let mut bytes = 0u64;
        for (id, bytes_in_block) in candidates {
            let using = users.remove(&id).unwrap_or_default();
            let new: Vec<(Id, Id)> = using.iter().copied().filter(|owner| !known.contains(owner)).collect();
            if !blocks.is_empty() && bytes + bytes_in_block > budget {
                break;
            }
            if jobs.len() + new.len() > COMPACT_VERSIONS {
                continue;
            }
            let mut resolved = Vec::with_capacity(new.len());
            for (entry_id, version) in &new {
                let Some(job) = self.compaction_job(view, *entry_id, *version)? else { break };
                resolved.push(job);
            }
            if resolved.len() != new.len() {
                continue;
            }
            blocks.insert(id);
            bytes += bytes_in_block;
            known.extend(new);
            jobs.extend(resolved);
        }
        if blocks.len() < 2 {
            return Ok((None, solo_stats));
        }
        Ok((Some(CompactionPlan { blocks, bytes, jobs }), solo_stats))
    }

    /// One content version compaction rewrites, or `None` when it cannot be (see
    /// [`Vault::compaction_plan`]).
    fn compaction_job(&self, view: &View, entry_id: Id, version: Id) -> Result<Option<CompactionJob>> {
        let index = self.index();
        let Some(record) = view::record(&index, view, entry_id)? else {
            return Ok(None);
        };
        if record.shown.is_none() || record.entry.kind != Kind::File || record.is_incomplete() {
            return Ok(None);
        }
        let Some(content) = record.entry.contents.iter().find(|c| meta::version_node(entry_id, c) == version) else {
            return Ok(None);
        };
        let segments = self.segments(view, entry_id, content)?;
        let parent = record.shown.unwrap_or(Id::ROOT);
        let name = record.entry.place.name.clone();
        let path = format!("{}/{name}", self.path_of(view, parent)?.trim_end_matches('/'));
        Ok(Some(CompactionJob { entry: entry_id, name, path, content: content.clone(), segments }))
    }

    /// [`Vault::compact`] for a delayed reclaim: the blocks moved and their live bytes.
    pub(super) fn compact_now(&mut self) -> Result<(u64, u64)> {
        let compaction = self.compact()?;
        Ok((compaction.blocks, compaction.bytes))
    }

    /// Rewrites the live bytes of under-filled blocks into full ones:
    /// every affected content version gets a relayout version, the same bytes with the
    /// moved pieces in the new blocks and the rest where it was, through the upload protocol
    /// (announced, written, finished) like an edit. Returns what was moved; nothing when there
    /// is nothing worth moving.
    fn compact(&mut self) -> Result<Compaction> {
        // A run of this identity that stopped between announcing and finishing left hidden
        // incomplete entries whose allocation keeps blocks: withdrawn before anything else.
        self.withdraw_hidden()?;
        let Some(plan) = self.compaction_plan()? else {
            return Ok(Compaction::default());
        };
        let own = self.writer_id()?;
        let moved_runs: usize = plan
            .jobs
            .iter()
            .flat_map(|job| job.segments.iter().chain(job.content.thumbnail.iter().flat_map(|t| &t.segments)))
            .filter(|s| plan.blocks.contains(&s.block.id))
            .count();
        let allocation = entry::Allocation::for_upload(moved_runs + plan.jobs.len(), plan.bytes)?;
        let files: Vec<(Id, String)> = plan.jobs.iter().map(|job| (COMPACTION_PARENT, job.name.clone())).collect();
        // The entries' IDs are remembered before they are announced: a run that stops anywhere
        // after this is withdrawn by the next. Remembered only after the announce, a crash
        // between the two would leave the run's blocks held for good.
        let ids = (0..files.len()).map(|_| self.new_entry_id()).collect::<Result<Vec<Id>>>()?;
        self.save_device(|device| device.compacting = ids.clone())?;
        let view = self.view.clone();
        let incomplete = self.announce(view, Vec::new(), &files, Some(&ids), allocation)?;
        let now = self.clock.now_ms();
        let blocks = plan.blocks.clone();
        let written = self.write_blocks(allocation, &incomplete, now, |vault, writer| {
            let mut out = Vec::with_capacity(plan.jobs.len());
            for (job, pending) in plan.jobs.iter().zip(&incomplete) {
                let mut versions = job.content.versions.clone();
                *versions.entry(own).or_insert(0) += 1;
                let owner = Owner::File {
                    entry: job.entry,
                    path: job.path.clone(),
                    versions: versions.clone(),
                    size: job.content.size,
                };
                let staying = job.segments.iter().any(|s| !blocks.contains(&s.block.id));
                let last_moved = job.segments.iter().rposition(|s| blocks.contains(&s.block.id));
                // A version with pieces in other blocks gets its complete layout into the block
                // holding its last moved piece, so recovery can rebuild it (block manifest).
                let layout_room = if staying {
                    crate::manifest::layout_bound(job.entry, &job.path, &versions, job.segments.len() + moved_runs)
                } else {
                    0
                };
                let mut segments = Vec::with_capacity(job.segments.len());
                let mut at = 0u64;
                for (i, segment) in job.segments.iter().enumerate() {
                    if blocks.contains(&segment.block.id) {
                        let mut reader = FileReader::open(
                            vault.store.clone(),
                            &vault.keys,
                            std::slice::from_ref(segment),
                            u64::from(segment.len),
                        )?;
                        let bytes = reader.read_at(0, u64::from(segment.len))?;
                        if bytes.len() != segment.len as usize {
                            return Err(Error::ContentMismatch);
                        }
                        let room = if Some(i) == last_moved { layout_room } else { 0 };
                        segments.extend(writer.write_reserving(&bytes[..], bytes.len() as u64, &owner, at, room)?);
                    } else {
                        segments.push(*segment);
                    }
                    at += u64::from(segment.len);
                }
                let segments = block::join(segments);
                if block::total_len(&segments) != job.content.size {
                    return Err(Error::Corrupt("compacted layout does not add up".into()));
                }
                if staying {
                    writer.attach_layout(block::Layout {
                        entry: job.entry,
                        path: job.path.clone(),
                        versions: versions.clone(),
                        size: job.content.size,
                        segments: segments.iter().map(|s| (s.block.id, s.offset, s.len)).collect(),
                        written_ms: now,
                    })?;
                }
                // The thumbnail moves with the bytes when it is in a block being emptied.
                let thumbnail = match &job.content.thumbnail {
                    Some(thumbnail) if thumbnail.segments.iter().any(|s| blocks.contains(&s.block.id)) => {
                        let bytes = vault.read_thumbnail(thumbnail)?;
                        let owner = Owner::Thumbnail {
                            entry: job.entry,
                            versions: versions.clone(),
                            size: u64::from(thumbnail.size),
                        };
                        let segments = block::join(writer.write(&bytes[..], bytes.len() as u64, &owner, 0)?);
                        Some(crate::Thumbnail { segments, ..thumbnail.clone() })
                    }
                    other => other.clone(),
                };
                let content = Content {
                    versions,
                    stamp: Stamp { hlc: job.content.stamp.hlc, device: own },
                    size: job.content.size,
                    mtime_ns: job.content.mtime_ns,
                    origin: Some(job.content.origin.clone().unwrap_or_else(|| job.content.versions.clone())),
                    // The same bytes: the same preview.
                    preview: job.content.preview.clone(),
                    thumbnail,
                    segments,
                };
                out.push((Some(job.entry), *pending, content, UploadAttrs::default()));
            }
            Ok(out)
        })?;
        self.finish_upload(written)?;
        self.save_device(|device| device.compacting.clear())?;
        Ok(Compaction { blocks: plan.blocks.len() as u64, bytes: plan.bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, LaggingStore, ManualClock, MemStore};

    const PW: &str = "pw";

    fn config() -> VaultConfig {
        VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
    }
    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(1_700_000_000_000))
    }
    fn create_on(store: Arc<dyn ObjectStore>, config: VaultConfig) -> (Arc<MemoryState>, Vault) {
        let state = MemoryState::new();
        let (vault, _) = Vault::prepare_create(store, PW, config)
            .unwrap()
            .publish(clock(), state.clone(), DeviceState::new())
            .unwrap();
        (state, vault)
    }
    fn create() -> (Arc<MemStore>, Arc<MemoryState>, Vault) {
        let store = Arc::new(MemStore::new(clock()));
        let (state, vault) = create_on(store.clone(), config());
        (store, state, vault)
    }
    fn open(store: &Arc<MemStore>, state: &Arc<MemoryState>, config: VaultConfig, access: Access) -> Vault {
        let saved = state.saved().unwrap_or_default();
        Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config, state.clone(), saved, access).unwrap()
    }
    fn other(store: &Arc<MemStore>) -> Vault {
        open(store, &MemoryState::new(), config(), Access::Write)
    }
    fn put(vault: &mut Vault, name: &str, body: &[u8]) -> Id {
        vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap()
    }
    fn head(vault: &Vault) -> u64 {
        vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
    }
    fn counters(state: &MemoryState) -> MaintainCounters {
        state.saved().unwrap().maintain
    }
    fn objects(store: &MemStore) -> usize {
        store.snapshot().keys().filter(|path| path.starts_with("o/") || path.starts_with("b/")).count()
    }

    #[test]
    fn a_fresh_vault_has_nothing_to_compact_or_reclaim() {
        let (_, _, mut vault) = create();
        assert_eq!(vault.deletions().unwrap(), Deletions::default());
        assert_eq!(vault.compact_deletions().unwrap(), DeletionCompaction::Compacted { entries: 0, commits: 0 });
        let audit = vault.maintain(false).unwrap();
        assert_eq!(audit, MaintenanceReport::status(MaintenanceStatus::Audited, 0));
        assert!(vault.maintain_if_due().unwrap().is_none());
        let (plan, solo) = vault.compaction_scan().unwrap();
        assert!(plan.is_none());
        assert_eq!(solo, (0, 0));
        assert_eq!(vault.other_writers(), 0);
        assert!(vault.other_writer_heads().is_empty());
        assert_eq!(vault.reclaim_consent(), ReclaimConsent::default());
        assert!(vault.consented(None));
    }

    #[test]
    fn deleted_entries_are_counted_and_compacted_in_commits_of_the_budget() {
        let (_, _, mut vault) = create();
        let ids: Vec<Id> = ["a", "b", "c"].iter().map(|name| put(&mut vault, name, b"x")).collect();
        assert_eq!(vault.deletions().unwrap().deleted, 0);
        for id in ids {
            vault.remove(id).unwrap();
        }
        let before = vault.deletions().unwrap();
        assert_eq!((before.deleted, before.compact, before.compactable), (3, 0, 3));
        assert!(before.compactable_bytes > before.compacted_bytes && before.compacted_bytes > 0);
        vault.budget = 1;
        assert_eq!(vault.compact_deletions().unwrap(), DeletionCompaction::Compacted { entries: 3, commits: 3 });
        let after = vault.deletions().unwrap();
        assert_eq!((after.deleted, after.compact, after.compactable), (3, 3, 0));
        assert_eq!((after.compactable_bytes, after.compacted_bytes), (0, 0));
        assert_eq!(vault.compact_deletions().unwrap(), DeletionCompaction::Compacted { entries: 0, commits: 0 });
        assert!(vault.list(Id::ROOT).unwrap().is_empty());
    }

    #[test]
    fn with_another_writer_reclaiming_waits_for_a_consent_to_exactly_its_heads() {
        let (store, _, mut vault) = create();
        let id = put(&mut vault, "doc", b"one");
        vault.remove(id).unwrap();
        let mut phone = other(&store);
        put(&mut phone, "phone", b"p");
        let phone_id = phone.writer_id().unwrap();
        vault.refresh().unwrap();
        assert_eq!(vault.other_writers(), 1);
        assert_eq!(vault.other_writer_heads(), BTreeMap::from([(phone_id, head(&phone))]));
        assert_eq!(vault.deletions().unwrap().other_writers, 1);
        assert_eq!(vault.compact_deletions().unwrap(), DeletionCompaction::OtherWriters { writers: 1 });
        assert!(!vault.consented(None));
        assert!(!vault.consented(Some(&ReclaimConsent::default())));
        let consent = vault.reclaim_consent();
        assert!(vault.consented(Some(&consent)));
        let before = objects(&store);
        assert_eq!(vault.maintain(true).unwrap().status, MaintenanceStatus::NeedsConsent);
        assert_eq!(objects(&store), before, "nothing compacted or deleted");
        put(&mut phone, "phone", b"q");
        vault.refresh().unwrap();
        assert!(!vault.consented(Some(&consent)), "the phone wrote since");
        assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::NeedsConsent);
        let consent = vault.reclaim_consent();
        assert_eq!(vault.maintain_with_consent(&consent).unwrap().status, MaintenanceStatus::Reclaimed);
        assert!(objects(&store) < before);
    }

    #[test]
    fn a_read_only_session_can_only_count() {
        let (store, _, mut vault) = create();
        let id = put(&mut vault, "doc", b"one");
        vault.remove(id).unwrap();
        drop(vault);
        let mut reader = open(&store, &MemoryState::new(), config(), Access::Read);
        assert!(matches!(reader.maintain(true), Err(Error::ReadOnly)));
        assert!(matches!(reader.maintain(false), Err(Error::ReadOnly)));
        assert!(matches!(reader.maintain_with_consent(&ReclaimConsent::default()), Err(Error::ReadOnly)));
        assert!(matches!(reader.compact_deletions(), Err(Error::ReadOnly)));
        assert!(reader.maintain_if_due().unwrap().is_none());
        assert_eq!(reader.deletions().unwrap().deleted, 1);
        assert_eq!(reader.deletions().unwrap().other_writers, 1, "the writer is another device to a reader");
        assert_eq!(reader.reclaim_consent().writers().len(), 1);
    }

    #[test]
    fn an_audit_counts_what_a_reclaim_deletes_and_only_a_reclaim_resets_the_counters() {
        let (store, state, mut vault) = create();
        put(&mut vault, "doc", b"first");
        assert_eq!(counters(&state).retired, 0);
        put(&mut vault, "doc", b"second");
        let before = counters(&state);
        assert_eq!(before.retired, 1);
        assert!(before.pages > 0);
        let snapshot = store.snapshot();
        let audit = vault.maintain(false).unwrap();
        assert_eq!((audit.status, audit.generation), (MaintenanceStatus::Audited, 0));
        assert!(audit.objects > 0 && audit.bytes > 0);
        assert_eq!(audit.deleted, 0);
        assert_eq!(store.snapshot(), snapshot, "an audit changes nothing");
        assert_eq!(counters(&state), before);
        let report = vault.maintain(true).unwrap();
        assert_eq!((report.status, report.generation), (MaintenanceStatus::Reclaimed, 1));
        assert_eq!((report.objects, report.bytes), (audit.objects, audit.bytes));
        assert_eq!(report.deleted, audit.objects);
        let reset = counters(&state);
        assert_eq!((reset.pages, reset.retired), (0, 0));
        assert_eq!((reset.solo_blocks, reset.solo_bytes), (1, 6), "the surviving version's block, written alone");
        assert_eq!(vault.generation(), 1);
        let again = vault.maintain(false).unwrap();
        assert_eq!((again.status, again.generation), (MaintenanceStatus::Audited, 1));
        assert!(again.objects < audit.objects, "only what the run's own announcing commit superseded");
    }

    #[test]
    fn a_bounded_reclaim_remembers_where_it_stopped_until_the_generation_is_done() {
        let (store, state, _) = create();
        let mut vault = open(&store, &state, VaultConfig { reclaim_batch_objects: 1, ..config() }, Access::Write);
        put(&mut vault, "doc", b"first");
        put(&mut vault, "doc", b"second");
        let audit = vault.maintain(false).unwrap();
        assert!(audit.objects > 1);
        assert!(vault.reclaim_progress.is_none());
        let first = vault.maintain(true).unwrap();
        assert_eq!((first.status, first.deleted), (MaintenanceStatus::Reclaiming, 1));
        assert!(matches!(vault.reclaim_progress, Some((1, _, _, true))));
        assert_ne!(counters(&state), MaintainCounters::default(), "not reset while reclaiming");
        let mut deleted = first.deleted;
        let mut calls = 1;
        loop {
            let report = vault.maintain(true).unwrap();
            deleted += report.deleted;
            calls += 1;
            assert_eq!(report.generation, 1);
            if report.status == MaintenanceStatus::Reclaimed {
                break;
            }
            assert_eq!(report.status, MaintenanceStatus::Reclaiming);
            assert!(calls <= audit.objects, "every call deletes one object");
        }
        assert_eq!(deleted, audit.objects);
        assert!(vault.reclaim_progress.is_none());
        let reset = counters(&state);
        assert_eq!((reset.pages, reset.retired), (0, 0), "reset once the generation this device planned is done");
        assert_eq!(reset.solo_blocks, 1);
    }

    #[test]
    fn maintenance_is_unsupported_without_complete_listings() {
        let inner = Arc::new(MemStore::new(clock()));
        let (state, mut vault) = create_on(Arc::new(LaggingStore::new(inner.clone())), config());
        put(&mut vault, "doc", b"first");
        put(&mut vault, "doc", b"second");
        assert!(counters(&state).retired >= 1, "due, were the listing complete");
        let before = inner.snapshot();
        assert_eq!(vault.maintain(true).unwrap(), MaintenanceReport::status(MaintenanceStatus::Unsupported, 0));
        assert_eq!(vault.maintain(false).unwrap().status, MaintenanceStatus::Unsupported);
        assert!(vault.maintain_if_due().unwrap().is_none());
        assert_eq!(inner.snapshot(), before);
    }

    #[test]
    fn maintenance_is_due_when_any_counter_reaches_its_threshold() {
        let (store, state, mut vault) = create();
        let thresholds = [
            MaintainCounters { pages: 64, ..MaintainCounters::default() },
            MaintainCounters { retired: 1, ..MaintainCounters::default() },
            MaintainCounters { solo_blocks: 8, ..MaintainCounters::default() },
            MaintainCounters { solo_bytes: 1 << 20, ..MaintainCounters::default() },
        ];
        for due in thresholds {
            vault.save_device(|device| device.maintain = due).unwrap();
            let report = vault.maintain_if_due().unwrap().expect("due");
            assert_eq!(report.status, MaintenanceStatus::Reclaimed);
            assert_eq!(counters(&state), MaintainCounters::default());
            assert!(vault.maintain_if_due().unwrap().is_none());
        }
        let below = MaintainCounters { pages: 63, retired: 0, solo_blocks: 7, solo_bytes: (1 << 20) - 1 };
        vault.save_device(|device| device.maintain = below).unwrap();
        assert!(vault.maintain_if_due().unwrap().is_none());
        assert_eq!(counters(&state), below);
        // With another writer a due run costs nothing: no discovery, no commit, counters kept.
        put(&mut other(&store), "phone", b"p");
        vault.refresh().unwrap();
        vault.save_device(|device| device.maintain.retired = 1).unwrap();
        let before = head(&vault);
        let report = vault.maintain_if_due().unwrap().expect("due");
        assert_eq!(report.status, MaintenanceStatus::NeedsConsent);
        assert_eq!(report.generation, vault.generation());
        assert_eq!(head(&vault), before);
        assert_eq!(counters(&state).retired, 1);
    }

    #[test]
    fn the_compaction_scan_packs_solo_blocks_only_past_the_thresholds() {
        let (store, state, _) = create();
        let packing = VaultConfig { maintain_after_solo_blocks: 2, maintain_after_solo_bytes: u64::MAX, ..config() };
        let mut vault = open(&store, &state, packing, Access::Write);
        let body = vec![7u8; 3000];
        put(&mut vault, "a", &body);
        let (plan, solo) = vault.compaction_scan().unwrap();
        assert!(plan.is_none(), "a single block would only move");
        assert_eq!(solo, (1, 3000));
        put(&mut vault, "b", &body);
        let (plan, solo) = vault.compaction_scan().unwrap();
        assert_eq!(solo, (2, 6000));
        let plan = plan.expect("two solo blocks past the threshold");
        assert_eq!((plan.blocks.len(), plan.jobs.len(), plan.bytes), (2, 2, 6000));
        assert_eq!(vault.compaction_plan().unwrap().map(|plan| plan.blocks), Some(plan.blocks));
        vault.config.maintain_after_solo_blocks = 8;
        let (plan, solo) = vault.compaction_scan().unwrap();
        assert!(plan.is_none(), "below the threshold, a solo block is left where it is");
        assert_eq!(solo, (2, 6000));
        vault.config.maintain_after_solo_blocks = 2;
        vault.config.compact_below_percent = 0;
        assert_eq!(vault.compaction_scan().unwrap().1, (0, 0), "compaction off: nothing is scanned");
    }

    #[test]
    fn a_compaction_job_rewrites_only_shown_complete_files() {
        let (_, _, mut vault) = create();
        let file = put(&mut vault, "f", b"abc");
        let dir = vault.mkdir(Id::ROOT, "d").unwrap();
        let (record, content) = vault.file_content(&vault.view, file).unwrap();
        let version = meta::version_node(record.entry.id, &content);
        let job = vault.compaction_job(&vault.view, file, version).unwrap().expect("a shown file");
        assert_eq!((job.entry, job.name.as_str(), job.path.as_str()), (file, "f", "/f"));
        assert_eq!(job.content.size, 3);
        assert_eq!(block::total_len(&job.segments), 3);
        assert!(vault.compaction_job(&vault.view, dir, version).unwrap().is_none());
        assert!(vault.compaction_job(&vault.view, file, Id([9; 16])).unwrap().is_none(), "no such version");
        assert!(vault.compaction_job(&vault.view, Id([9; 16]), version).unwrap().is_none(), "no such entry");
        vault.remove(file).unwrap();
        assert!(vault.compaction_job(&vault.view, file, version).unwrap().is_none(), "deleted");
    }
}
