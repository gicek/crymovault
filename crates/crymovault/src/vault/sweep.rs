//! Reclaiming with a delay, for storage that cannot promise complete listings and for vaults
//! a device writes to through such storage (docs/FORMAT.md, delayed reclamation). No plan is
//! made and no view is replaced: what no view needs is remembered on this device, and deleted
//! only once it has stayed unneeded for the grace period.

use super::*;

/// Objects first seen unneeded at one time ([`Vault::sweep`]): pages and blocks by ID, 16
/// bytes each, ascending.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SweepMark {
    seen_ms: u64,
    #[serde(with = "crate::object::byte_string")]
    pages: Vec<u8>,
    #[serde(with = "crate::object::byte_string")]
    blocks: Vec<u8>,
}

/// The shortest grace period a delayed reclaim uses while other devices write to the vault,
/// whatever the configuration says: writers count on it ([`STALE_VIEW_MS`]).
pub(super) const MIN_SWEEP_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

/// On storage without complete listings, a view read longer ago than this is read again
/// before a commit is made on it, and a commit prepared longer ago is not published as it
/// is: half the shortest grace period, so the pages a commit builds on cannot have come due
/// between the reading and the publication.
pub(super) const STALE_VIEW_MS: u64 = MIN_SWEEP_GRACE_MS / 2;

/// Marks beyond this many objects wait for a later run: the device state stays small.
const MAX_MARKED: usize = 1_000_000;

/// What [`Vault::sweep`] found or did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SweepReport {
    /// `Incomplete` (a writer could not be read completely: nothing was marked or deleted),
    /// `Audited` (counted only), `Reclaiming` (this call deleted its share and more is due)
    /// or `Reclaimed`.
    pub status: MaintenanceStatus,
    /// Objects no view needs that are waiting out the grace period, after this call.
    pub waiting: u64,
    /// Bytes of those objects, as stored.
    pub waiting_bytes: u64,
    /// Objects whose grace period is over (for an audit: that a run would delete now).
    pub due: u64,
    /// Bytes of those objects.
    pub due_bytes: u64,
    /// Objects this call deleted.
    pub deleted: u64,
    /// Bytes of those objects.
    pub deleted_bytes: u64,
    /// When the next waiting object comes due, on this device's clock; `None` when nothing
    /// waits.
    pub next_due_ms: Option<u64>,
}

impl SweepReport {
    fn status(status: MaintenanceStatus) -> Self {
        Self {
            status,
            waiting: 0,
            waiting_bytes: 0,
            due: 0,
            due_bytes: 0,
            deleted: 0,
            deleted_bytes: 0,
            next_due_ms: None,
        }
    }
}

/// What [`Vault::optimize`] is asked to do beyond reclaiming.
#[derive(Clone, Debug, Default)]
pub struct OptimizeOptions {
    /// The user's agreement that the other devices are done, taken when they were shown
    /// [`Vault::activity`]. Needed to reclaim at once and to compact blocks in a vault other
    /// devices write to; without it only what needs no agreement is done.
    pub consent: Option<ReclaimConsent>,
    /// Also remove the records of deleted entries for good ([`Vault::purge_deletions`]).
    /// Done only where space is reclaimed at once.
    pub purge: bool,
}

/// What [`Vault::optimize`] did: one of the two is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptimizeReport {
    /// Space was reclaimed at once, under a maintenance plan ([`Vault::maintain`]).
    pub reclaim: Option<MaintenanceReport>,
    /// Space is reclaimed with a delay ([`Vault::sweep`]).
    pub sweep: Option<SweepReport>,
    /// Blocks compacted before a delayed reclaim, and their live bytes (a reclaim at once
    /// reports its own).
    pub compacted_blocks: u64,
    /// Live bytes moved by that.
    pub compacted_bytes: u64,
}

impl Vault {
    /// Whether space in this vault is reclaimed with a delay rather than at once: storage
    /// does not promise complete listings, or an active member has written through storage
    /// that does not. When only this writer switched to complete listings, immediate
    /// reclamation publishes its new storage status first.
    pub fn reclaims_with_delay(&self) -> bool {
        let own = self.writer.as_ref().map(|slot| slot.state.writer());
        !self.store.consistent_listing() || self.late_writers().any(|writer| Some(writer) != own)
    }

    /// Changes [`VaultConfig::sweep_grace_ms`] for this session. The next delayed reclaim
    /// uses it; objects already marked keep their first sighting, so a shorter period can
    /// make them due at once. The one-day minimum while another device writes still applies.
    pub fn set_sweep_grace_ms(&mut self, grace_ms: u64) {
        self.config.sweep_grace_ms = grace_ms;
    }

    /// Changes [`VaultConfig::sweep_automatically`] for this session: whether
    /// [`Vault::optimize_if_due`] runs where space is reclaimed with a delay.
    pub fn set_sweep_automatically(&mut self, automatically: bool) {
        self.config.sweep_automatically = automatically;
    }

    /// The grace period in force: the configured one, and never less than
    /// [`MIN_SWEEP_GRACE_MS`] while another device writes to the vault.
    fn sweep_grace(&self) -> u64 {
        let grace = self.config.sweep_grace_ms;
        if self.other_writers() > 0 { grace.max(MIN_SWEEP_GRACE_MS) } else { grace }
    }

    /// Whether the view is too old to publish a commit on: storage without complete
    /// listings, and the last refresh longer ago than [`STALE_VIEW_MS`] on this device's
    /// clock (or dated after it). A delayed reclaim on another device may have deleted pages
    /// the view refers to.
    pub(super) fn view_stale(&self, read: u64) -> bool {
        if self.store.consistent_listing() {
            return false;
        }
        let now = self.clock.now_ms();
        read > now || now - read > STALE_VIEW_MS
    }

    /// The active members whose newest commit known went through storage without complete
    /// listings.
    pub(super) fn late_writers(&self) -> impl Iterator<Item = Id> + '_ {
        let covered = |writer: &Id| self.view.covers.get(writer).map_or(0, |cover| cover.seq);
        self.view
            .members
            .iter()
            .filter(move |(writer, member)| member.writes_late(covered(writer)))
            .map(|(writer, _)| *writer)
    }

    /// The one entry point for tidying a vault's storage, whatever the storage is: what an
    /// "optimize" command calls, and what runs when the app is idle if the user chose
    /// automatic clean-up.
    ///
    /// Where space is reclaimed at once this is [`Vault::maintain`]`(true)` (with the consent
    /// given, and [`Vault::purge_deletions`] when asked). Elsewhere it publishes what this
    /// device has merged, compacts sparse blocks (alone in the vault, or with consent), and
    /// runs [`Vault::sweep`]: space comes back one grace period after it stopped being
    /// needed, so the call is worth repeating later ([`SweepReport::next_due_ms`]).
    pub fn optimize(&mut self, options: &OptimizeOptions) -> Result<OptimizeReport> {
        self.begin_write()?;
        self.refresh()?;
        if !self.reclaims_with_delay() {
            let report = match (&options.consent, options.purge) {
                (consent, true) => self.purge_deletions(consent.as_ref())?,
                (Some(consent), false) => self.maintain_with_consent(consent)?,
                (None, false) => self.maintain(true)?,
            };
            return Ok(OptimizeReport { reclaim: Some(report), sweep: None, compacted_blocks: 0, compacted_bytes: 0 });
        }
        let mut compacted = (0, 0);
        if self.is_complete() && self.consented(options.consent.as_ref()) {
            compacted = self.compact_now()?;
        }
        let sweep = self.sweep_inner(true)?;
        Ok(OptimizeReport {
            reclaim: None,
            sweep: Some(sweep),
            compacted_blocks: compacted.0,
            compacted_bytes: compacted.1,
        })
    }

    /// [`Vault::optimize`] when the user left clean-up to the app and enough has piled up
    /// since the last run; `None` otherwise, at no cost. Where space is reclaimed at once this
    /// is [`Vault::maintain_if_due`]. Elsewhere it runs only with
    /// [`VaultConfig::sweep_automatically`], when this device's writes reached the
    /// maintenance thresholds or objects it marked have come due.
    pub fn optimize_if_due(&mut self) -> Result<Option<OptimizeReport>> {
        if !self.reclaims_with_delay() {
            let report = self.maintain_if_due()?;
            return Ok(report.map(|report| OptimizeReport {
                reclaim: Some(report),
                sweep: None,
                compacted_blocks: 0,
                compacted_bytes: 0,
            }));
        }
        if !self.config.sweep_automatically || !self.can_write() {
            return Ok(None);
        }
        let now = self.clock.now_ms();
        let grace = self.sweep_grace();
        let due = {
            let device = self.device.lock().expect("device state");
            let counters = device.maintain;
            counters.pages >= self.config.maintain_after_pages
                || counters.retired >= self.config.maintain_after_retired
                || device.sweep.iter().any(|mark| mark.seen_ms > now || now - mark.seen_ms >= grace)
        };
        if !due {
            return Ok(None);
        }
        self.optimize(&OptimizeOptions::default()).map(Some)
    }

    /// Reclaims with a delay: lists what no view needs, remembers when each object was first
    /// seen so, and (`delete`) deletes those that have stayed unneeded for
    /// [`VaultConfig::sweep_grace_ms`] on this device's clock. Works on any storage and needs
    /// no other device's help; `delete` false only counts.
    ///
    /// Kept: every page and block of every view readers merge and of the newest view of every
    /// active member (a device builds its next commit on pages of the view it last read),
    /// the blocks of uploads in progress, and what discovery reads of every head. An object
    /// that is needed again at a later run is forgotten, and starts over if it ever becomes
    /// unneeded again.
    ///
    /// The grace period is what makes this safe without a plan: it must be longer than a
    /// commit of any device can take to reach storage after the view it was made on was read
    /// (a sync client that was paused, a publication resumed after an outage).
    pub fn sweep(&mut self, delete: bool) -> Result<SweepReport> {
        if delete {
            self.begin_write()?;
        }
        self.refresh()?;
        self.sweep_inner(delete).map_err(stale)
    }

    fn sweep_inner(&mut self, delete: bool) -> Result<SweepReport> {
        if !self.is_complete() {
            return Ok(SweepReport::status(MaintenanceStatus::Incomplete));
        }
        // What this device merged and never published is published first: its own newest
        // view then needs nothing of the views it replaces.
        if delete && self.behind && self.writer.as_ref().is_some_and(|slot| slot.state.head().is_some()) {
            let view = self.view.clone();
            self.commit(view)?;
            self.refresh()?;
            if !self.is_complete() {
                return Ok(SweepReport::status(MaintenanceStatus::Incomplete));
            }
        }
        // Candidates first, then the views: an object written after the listing is not a
        // candidate, whatever refers to it.
        let store = self.store.as_ref();
        let candidates = maintenance::candidates(store)?;
        let anchors = self.device.lock().expect("device state").anchors.clone();
        let found = discover(&self.context, store, &anchors)?;
        let plan = self.device.lock().expect("device state").plan.clone();
        if !found.is_complete() || found.anchors() != anchors {
            return Ok(SweepReport::status(MaintenanceStatus::Incomplete));
        }
        let selected = maintenance::select(&self.context, store, &found.heads, plan.as_ref())?;
        let index = self.index();
        let Ok(published) = maintenance::published(&index, &selected, plan.as_ref()) else {
            return Ok(SweepReport::status(MaintenanceStatus::Incomplete));
        };
        let mut reach = Reach::default();
        if let Some(plan) = &plan {
            reach.history(&index, plan)?;
        }
        for (head, commit) in found.heads.values() {
            reach.head(&index, head, commit)?;
        }
        for view in selected.iter().filter(|view| !view.absorbed) {
            reach.commit(&index, view.reference, &view.commit)?;
        }
        let maximal = view::maximal(&published);
        for (i, view) in published.iter().enumerate() {
            let active = self.view.members.get(&view.writer).is_some_and(|member| !member.is_retired());
            if view.origin || maximal.contains(&i) || active {
                reach.view(&index, view.roots)?;
            }
        }
        // An active writer may still build on a head the plan replaced. If we cannot
        // traverse it, this run has insufficient evidence to delete anything.
        for (writer, (_, commit)) in &found.heads {
            let active = self.view.members.get(writer).is_none_or(|member| !member.is_retired());
            let read = published.iter().any(|view| view.writer == *writer && view.seq == commit.seq);
            if active && !read && reach.view(&index, view::Roots::of(commit)?).is_err() {
                return Ok(SweepReport::status(MaintenanceStatus::Incomplete));
            }
        }
        let unneeded = maintenance::unreached(candidates, &reach).into_objects();
        let now = self.clock.now_ms();
        let grace = self.sweep_grace();
        // When each object was first seen unneeded: a mark from a clock that has since gone
        // back counts from now.
        let marks = self.device.lock().expect("device state").sweep.clone();
        let mut seen: HashMap<maintenance::Object, u64> = HashMap::new();
        for mark in &marks {
            for object in mark.objects() {
                seen.insert(object, mark.seen_ms.min(now));
            }
        }
        let mut due: Vec<(maintenance::Object, u64)> = Vec::new();
        let mut waiting: BTreeMap<u64, Vec<(maintenance::Object, u64)>> = BTreeMap::new();
        for (object, size) in unneeded {
            let first = seen.get(&object).copied().unwrap_or(now);
            if now - first >= grace {
                due.push((object, size));
            } else {
                waiting.entry(first).or_default().push((object, size));
            }
        }
        let bytes = |objects: &[(maintenance::Object, u64)]| objects.iter().map(|(_, size)| size).sum::<u64>();
        let mut report =
            SweepReport::status(if delete { MaintenanceStatus::Reclaimed } else { MaintenanceStatus::Audited });
        report.due = due.len() as u64;
        report.due_bytes = bytes(&due);
        report.waiting = waiting.values().map(|objects| objects.len() as u64).sum();
        report.waiting_bytes = waiting.values().map(|objects| bytes(objects)).sum();
        report.next_due_ms = waiting.keys().next().map(|first| first.saturating_add(grace));
        if !delete {
            return Ok(report);
        }
        // The marks are saved before anything is deleted: the oldest first, as many as fit.
        let limit = self.config.reclaim_batch_objects;
        let share = if limit == 0 { due.len() } else { due.len().min(limit as usize) };
        let (deleting, left) = due.split_at(share);
        let mut room = MAX_MARKED;
        let mut next = Vec::new();
        if !left.is_empty() {
            // Still due at the next run: kept as old as the grace period.
            let objects: Vec<maintenance::Object> = left.iter().take(room).map(|(object, _)| *object).collect();
            room -= objects.len();
            next.push(SweepMark::of(now.saturating_sub(grace), &objects));
        }
        for (first, objects) in &waiting {
            let objects: Vec<maintenance::Object> = objects.iter().take(room).map(|(object, _)| *object).collect();
            room -= objects.len();
            if !objects.is_empty() {
                next.push(SweepMark::of(*first, &objects));
            }
        }
        // What this device wrote up to now has been looked at: the counters that make a run
        // due start over.
        self.save_device(|device| {
            device.sweep = next;
            device.maintain.pages = 0;
            device.maintain.retired = 0;
        })?;
        for result in crate::io::map(deleting, |(object, _)| match store.delete(&object.path()) {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }) {
            result?;
        }
        report.deleted = deleting.len() as u64;
        report.deleted_bytes = bytes(deleting);
        report.due -= report.deleted;
        report.due_bytes -= report.deleted_bytes;
        if !left.is_empty() {
            report.status = MaintenanceStatus::Reclaiming;
        }
        Ok(report)
    }
}

impl SweepMark {
    fn of(seen_ms: u64, objects: &[maintenance::Object]) -> Self {
        let mut pages: Vec<Id> = Vec::new();
        let mut blocks: Vec<Id> = Vec::new();
        for object in objects {
            match object {
                maintenance::Object::Page(id) => pages.push(*id),
                maintenance::Object::Block(id) => blocks.push(*id),
            }
        }
        pages.sort();
        blocks.sort();
        let flat = |ids: Vec<Id>| ids.iter().flat_map(|id| id.0).collect();
        Self { seen_ms, pages: flat(pages), blocks: flat(blocks) }
    }
    fn objects(&self) -> impl Iterator<Item = maintenance::Object> + '_ {
        fn ids(bytes: &[u8]) -> impl Iterator<Item = Id> + '_ {
            bytes.as_chunks::<16>().0.iter().map(|id| Id(*id))
        }
        ids(&self.pages).map(maintenance::Object::Page).chain(ids(&self.blocks).map(maintenance::Object::Block))
    }
}
