//! What a vault shows, and how writers' views merge (the view, merge and display rules in
//! docs/FORMAT.md; the rationale in docs/DESIGN.md).
//!
//! Every commit holds its writer's materialized view: the merged entries, plus derived indexes
//! (children by effective parent, content layout, conflict-copy aliases) and the newest commit
//! of every other writer it includes (covers). A reader takes the views no other view covers;
//! usually one, read as it is. Several are merged: entries that differ between two views are
//! found by diffing their entries indexes (shared subtrees are skipped) and joined field by
//! field (`meta.rs`); derived state is then updated for the entries that changed. Readers merge
//! in memory (drafts never published); writers publish the result with their change.
//!
//! Display rules, all functions of the merged entries alone, so every device converges:
//! - A file is shown unless deleted (a deletion that did not see a content version does not
//!   delete it). A directory is shown unless deleted, or while it has a shown child: a deleted
//!   directory reappears holding what was added or changed in it concurrently.
//! - An entry is listed under its parent, except a move that closed a cycle: among the members
//!   of a cycle, the one with the newest place stamp falls back to the parent it had before
//!   that move (or the root, if that is inside its own subtree). An entry whose parent record
//!   is missing (never the case in a consistent vault: a parent is always written first) stays
//!   keyed under that ID, unreachable, until the parent arrives; placement therefore depends on
//!   the entry's own record, except for cycles.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::entry::{self, ChildValue, Cover, Member, Record, Stored, WriterRecord};
use crate::index::{Index, IndexRoot};
use crate::meta::{self, Content, Kind};
use crate::object::{Batch, PageRef};
use crate::publish::Commit;
use crate::{Error, Id, Result};

/// Reserved parent ID (like the root's all zeros, never an entry): the children index holds,
/// under it, every entry whose move is currently rejected for closing a cycle. Whether its
/// fallback place is valid depends on other entries' places, so these are re-placed whenever
/// any entry moves; there are rarely any.
const REJECTED: Id = Id([0xFF; 16]);
const REJECTED_NAME: &str = "rejected";
/// The reserved parent of the alias index: under it, keyed by the holder's encoded ID as the
/// name, every hard link that points at that holder.
pub(crate) const ALIASES: Id = Id([0xFD; 16]);

/// The four index roots of a commit, in commit order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Roots {
    pub entries: Option<IndexRoot>,
    pub children: Option<IndexRoot>,
    pub layout: Option<IndexRoot>,
    pub writers: Option<IndexRoot>,
}

impl Roots {
    pub fn of(commit: &Commit) -> Result<Self> {
        let [entries, children, layout, writers] = commit.roots[..] else {
            return Err(Error::Corrupt("commit roots".into()));
        };
        Ok(Self { entries, children, layout, writers })
    }
    pub fn to_vec(self) -> Vec<Option<IndexRoot>> {
        vec![self.entries, self.children, self.layout, self.writers]
    }
    /// Seals every draft the roots reach (see [`Index::seal`]) and returns the final roots.
    pub fn seal(self, index: &Index<'_>, batch: &mut Batch) -> Result<Self> {
        let present: Vec<IndexRoot> = self.to_vec().into_iter().flatten().collect();
        let mut sealed = index.seal(&present, batch)?.into_iter();
        let mut next = |root: Option<IndexRoot>| root.map(|_| sealed.next().expect("one sealed root per root"));
        Ok(Self {
            entries: next(self.entries),
            children: next(self.children),
            layout: next(self.layout),
            writers: next(self.writers),
        })
    }
}

/// One writer's published view.
pub(crate) struct Published {
    pub writer: Id,
    pub seq: u64,
    pub commit: PageRef,
    pub roots: Roots,
    /// The newest commit of every other writer the view includes.
    pub covers: BTreeMap<Id, Cover>,
    /// Every member the view knows, its own writer among them.
    pub members: BTreeMap<Id, Member>,
    /// The maintenance generation the view was published under.
    pub generation: u64,
    /// A maintenance plan's origin, not a writer's commit: `writer` is [`Id::ROOT`], and every
    /// member is covered.
    pub origin: bool,
}

impl Published {
    /// Reads a view's writers index: the writer's own member record is the commit's annex,
    /// every covered writer has one in the index.
    pub fn read(index: &Index<'_>, writer: Id, commit: PageRef, body: &crate::publish::Commit) -> Result<Self> {
        let roots = Roots::of(body)?;
        // The view's index roots must be readable (discovery checks the control chain only).
        for root in roots.to_vec().into_iter().flatten() {
            index.validate_root(root, &Batch::new())?;
        }
        let own = Member::from_annex(writer, &body.annex)?;
        let mut covers = BTreeMap::new();
        let mut members = BTreeMap::from([(writer, own)]);
        for (key, value) in scan_all(index, roots.writers, &Batch::new(), &[], None)? {
            let (id, record) = WriterRecord::decode(&key, &value)?;
            if id == writer {
                return Err(Error::Corrupt("a view covers its own writer".into()));
            }
            covers.insert(id, record.cover);
            members.insert(id, record.member);
        }
        settle_members(&mut members, &covers);
        let generation = body.maintenance_generation;
        Ok(Self { writer, seq: body.seq, commit, roots, covers, members, generation, origin: false })
    }
    /// The origin of generation `generation`'s plan: the three indexes of everything merged
    /// when the plan was made, and a writers index that names every member with the commit of
    /// it the origin holds.
    pub fn origin(index: &Index<'_>, generation: u64, roots: Roots) -> Result<Self> {
        for root in roots.to_vec().into_iter().flatten() {
            index.validate_root(root, &Batch::new())?;
        }
        let mut covers = BTreeMap::new();
        let mut members = BTreeMap::new();
        for (key, value) in scan_all(index, roots.writers, &Batch::new(), &[], None)? {
            let (id, record) = WriterRecord::decode(&key, &value)?;
            covers.insert(id, record.cover);
            members.insert(id, record.member);
        }
        settle_members(&mut members, &covers);
        let commit = PageRef { id: Id::ROOT, digest: [0; 32] };
        Ok(Self { writer: Id::ROOT, seq: 0, commit, roots, covers, members, generation, origin: true })
    }
    /// Whether this view includes `other` (the same writer at the same or a later commit, or
    /// a cover naming `other`'s commit).
    fn includes(&self, other: &Published) -> bool {
        // Every commit of an origin's generation or later was made on a view that began
        // with it.
        if other.origin {
            return !self.origin && self.generation >= other.generation;
        }
        if other.writer == self.writer {
            return self.seq >= other.seq;
        }
        self.covers.get(&other.writer).is_some_and(|cover| cover.seq >= other.seq)
    }
}

/// Indices of the views no other view includes. Two views of one writer cannot both be here
/// (the newer includes the older); a view covering another was published after it.
pub(crate) fn maximal(views: &[Published]) -> Vec<usize> {
    (0..views.len())
        .filter(|&i| !views.iter().enumerate().any(|(j, other)| j != i && other.includes(&views[i])))
        .collect()
}

/// What a vault shows: index roots (edits and merges not yet published are drafts in `batch`),
/// the newest commit of every writer it includes (its own base writer among them), and the
/// members it knows.
#[derive(Clone, Default)]
pub(crate) struct View {
    pub roots: Roots,
    pub batch: Batch,
    pub covers: BTreeMap<Id, Cover>,
    pub members: BTreeMap<Id, Member>,
    /// This device's own changes not yet published.
    pub local: ChangeSet,
    /// Content versions these changes drop, registered for [`crate::Vault::reclaim_retired`]
    /// in the same state save as the change set.
    pub retiring: Vec<crate::retired::Note>,
    /// `local` is a saved change set rebased onto this view: it replaces the saved one when
    /// published, instead of being added to it.
    pub rebased: bool,
    /// The maintenance generation whose plan the view was read under. A commit names the
    /// generation of the plan its view was built on, so a view from before the device's
    /// latest plan is not published (refresh first).
    pub generation: u64,
    /// When discovery began for this view, including any edits built on it.
    pub read_ms: u64,
}

/// This device's own changes since its last commit, kept apart from the pages they were made
/// on: each changed entry's full record, with the segments of the content versions made here.
/// Rebasing them onto any later view gives what making them there would have (each change is a
/// join), so they survive the pages of their base being reclaimed and the identity being
/// continued elsewhere.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct ChangeSet {
    records: BTreeMap<Id, Record>,
    /// Versions with a complete layout, including the empty layout of a zero-byte file.
    made: BTreeMap<Id, BTreeSet<Id>>,
    /// Records that finish an upload, with the incomplete entry they finish: if that entry is
    /// deleted in the view they are rebased onto (the user cancelled the upload elsewhere),
    /// they are left out.
    completions: BTreeMap<Id, Id>,
    /// Entries these changes created. Any other record changes an entry that was in the view
    /// already: when that entry's record has since been removed with its deletion
    /// ([`rebase`]), the change is not applied.
    created: BTreeSet<Id>,
}

impl ChangeSet {
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    /// Takes in later changes of this device: newer records replace earlier ones (keeping the
    /// segments of versions made earlier), completions accumulate.
    pub fn absorb(&mut self, later: &ChangeSet) {
        for record in later.records.values() {
            self.add(record);
        }
        self.completions.extend(later.completions.iter().map(|(a, b)| (*a, *b)));
        self.created.extend(&later.created);
    }
    /// Marks the change of `record` as finishing the upload of `incomplete`.
    pub fn completes(&mut self, record: Id, incomplete: Id) {
        self.completions.insert(record, incomplete);
    }
    /// Every block the versions made here refer to, their thumbnails' among them.
    pub fn blocks(&self) -> HashSet<Id> {
        self.records
            .values()
            .flat_map(|record| record.entry.contents.iter())
            .flat_map(|content| content.segments.iter().chain(content.thumbnail.iter().flat_map(|t| &t.segments)))
            .map(|segment| segment.block.id)
            .collect()
    }
    /// Those of `versions` that were made here and hold bytes, each in a copy of its entry's
    /// record with no other version: what a device keeps as drafts when it can no longer tell
    /// whether their blocks are still in storage.
    pub fn drafts(&self, versions: &HashSet<Id>) -> ChangeSet {
        let mut out = ChangeSet::default();
        for (id, record) in &self.records {
            let made = |content: &Content| {
                let version = meta::version_node(*id, content);
                !content.segments.is_empty()
                    && versions.contains(&version)
                    && self.made.get(id).is_some_and(|made| made.contains(&version))
            };
            let contents: Vec<Content> = record.entry.contents.iter().filter(|c| made(c)).cloned().collect();
            if contents.is_empty() {
                continue;
            }
            let mut draft = Record { shown: None, upload: None, prior: None, ..record.clone() };
            draft.entry.tombstone = None;
            draft.entry.contents = contents;
            out.made.insert(*id, draft.entry.contents.iter().map(|c| meta::version_node(*id, c)).collect());
            out.records.insert(*id, draft);
        }
        out
    }
    /// Takes in the drafts of `other`: an entry's versions add up, one copy of each.
    pub fn absorb_drafts(&mut self, other: &ChangeSet) {
        for (id, record) in &other.records {
            let made = self.made.entry(*id).or_default();
            match self.records.get_mut(id) {
                Some(known) => {
                    for content in &record.entry.contents {
                        if made.insert(meta::version_node(*id, content)) {
                            known.entry.contents.push(content.clone());
                        }
                    }
                }
                None => {
                    made.extend(record.entry.contents.iter().map(|c| meta::version_node(*id, c)));
                    self.records.insert(*id, record.clone());
                }
            }
        }
    }
    /// Every content version held with its layout: the entry's record, then the version.
    pub fn versions(&self) -> impl Iterator<Item = (&Record, &Content)> {
        self.records.values().flat_map(|record| record.entry.contents.iter().map(move |content| (record, content)))
    }
    /// Drops the versions named (by [`meta::version_node`]) and the records left without one.
    pub fn forget_versions(&mut self, versions: &HashSet<Id>) {
        for (id, record) in &mut self.records {
            record.entry.contents.retain(|content| !versions.contains(&meta::version_node(*id, content)));
            if let Some(made) = self.made.get_mut(id) {
                made.retain(|version| !versions.contains(version));
            }
        }
        self.records.retain(|_, record| !record.entry.contents.is_empty());
        self.made.retain(|id, made| !made.is_empty() && self.records.contains_key(id));
    }
    /// Records the newest state of a changed entry, keeping the segments of versions made here
    /// earlier that it still holds.
    fn add(&mut self, record: &Record) {
        let mut next = Record { shown: None, ..record.clone() };
        if let Some(earlier) = self.records.get(&record.entry.id) {
            for content in &mut next.entry.contents {
                if content.segments.is_empty()
                    && let Some(made) = earlier.entry.contents.iter().find(|c| c.versions == content.versions)
                {
                    content.segments = made.segments.clone();
                }
            }
        }
        self.made.remove(&record.entry.id);
        for content in &next.entry.contents {
            // A decoded empty version already has its complete layout: no blocks are needed.
            if content.size == 0 || !content.segments.is_empty() {
                self.made.entry(record.entry.id).or_default().insert(meta::version_node(record.entry.id, content));
            }
        }
        self.records.insert(record.entry.id, next);
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = (self.records.len() as u32).to_be_bytes().to_vec();
        for record in self.records.values() {
            let bytes = entry::encode_stored(&Stored::Record(record.clone()))?;
            out.extend_from_slice(&record.entry.id.0);
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&bytes);
            let made: Vec<(usize, &Content)> = record
                .entry
                .contents
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    self.made
                        .get(&record.entry.id)
                        .is_some_and(|made| made.contains(&meta::version_node(record.entry.id, c)))
                })
                .collect();
            out.push(made.len() as u8);
            for (i, content) in made {
                let segments = entry::encode_segments(&content.segments)?;
                out.push(i as u8);
                out.extend_from_slice(&(segments.len() as u32).to_be_bytes());
                out.extend_from_slice(&segments);
            }
        }
        out.extend_from_slice(&(self.completions.len() as u32).to_be_bytes());
        for (record, incomplete) in &self.completions {
            out.extend_from_slice(&record.0);
            out.extend_from_slice(&incomplete.0);
        }
        out.extend_from_slice(&(self.created.len() as u32).to_be_bytes());
        for id in &self.created {
            out.extend_from_slice(&id.0);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = crate::object::Input::new(bytes);
        let mut records = BTreeMap::new();
        let mut made: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for _ in 0..u32::from_be_bytes(input.array()?) {
            let id = Id(input.array()?);
            let len = u32::from_be_bytes(input.array()?) as usize;
            let Stored::Record(mut record) = entry::decode_stored(id, input.take(len)?)? else {
                return Err(Error::Corrupt("change set".into()));
            };
            for _ in 0..input.u8()? {
                let i = input.u8()? as usize;
                let len = u32::from_be_bytes(input.array()?) as usize;
                let content = record.entry.contents.get_mut(i).ok_or_else(|| Error::Corrupt("change set".into()))?;
                if !made.entry(id).or_default().insert(meta::version_node(id, content)) {
                    return Err(Error::Corrupt("duplicate change set layout".into()));
                }
                let bytes = input.take(len)?;
                content.segments = if bytes.is_empty() { Vec::new() } else { entry::decode_segments(bytes)? };
                if crate::block::total_len(&content.segments) != content.size {
                    return Err(Error::Corrupt("change set".into()));
                }
            }
            records.insert(record.entry.id, record);
        }
        let mut completions = BTreeMap::new();
        for _ in 0..u32::from_be_bytes(input.array()?) {
            completions.insert(Id(input.array()?), Id(input.array()?));
        }
        let mut created = BTreeSet::new();
        for _ in 0..u32::from_be_bytes(input.array()?) {
            let id = Id(input.array()?);
            if !records.contains_key(&id) || !created.insert(id) {
                return Err(Error::Corrupt("change set".into()));
            }
        }
        input.end()?;
        Ok(Self { records, made, completions, created })
    }
}

impl View {
    pub fn of(published: &Published) -> Self {
        let mut covers = published.covers.clone();
        if !published.origin {
            covers.insert(published.writer, Cover { seq: published.seq, commit: published.commit });
        }
        Self {
            roots: published.roots,
            batch: Batch::new(),
            covers,
            members: published.members.clone(),
            local: ChangeSet::default(),
            retiring: Vec::new(),
            rebased: false,
            generation: 0,
            read_ms: 0,
        }
    }
}

pub(crate) fn scan_all(
    index: &Index<'_>,
    root: Option<IndexRoot>,
    batch: &Batch,
    start: &[u8],
    end: Option<&[u8]>,
) -> Result<Vec<crate::index::Record>> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = index.scan_staged(root, start, end, cursor.as_ref(), 1000, batch)?;
        out.extend(page.records);
        match page.next {
            Some(next) => cursor = Some(next),
            None => return Ok(out),
        }
    }
}

/// An entry as the entries index `root` stores it (all its parts).
fn stored_in(index: &Index<'_>, root: Option<IndexRoot>, batch: &Batch, id: Id) -> Result<Option<Stored>> {
    let end = entry::successor(&id.0);
    let parts = index.scan_staged(root, &id.0, end.as_deref(), None, entry::MAX_PARTS + 1, batch)?;
    if parts.next.is_some() {
        return Err(Error::Corrupt("entry parts".into()));
    }
    entry::decode_parts(id, &parts.records)
}

pub(crate) fn stored(index: &Index<'_>, view: &View, id: Id) -> Result<Option<Stored>> {
    stored_in(index, view.roots.entries, &view.batch, id)
}

pub(crate) fn record(index: &Index<'_>, view: &View, id: Id) -> Result<Option<Record>> {
    match stored(index, view, id)? {
        Some(Stored::Record(record)) => Ok(Some(record)),
        Some(Stored::Alias(_)) => Err(Error::Corrupt("an entry ID names a conflict copy".into())),
        None => Ok(None),
    }
}

fn put_stored(index: &Index<'_>, view: &mut View, id: Id, value: &Stored) -> Result<()> {
    let parts = entry::encode_parts(id, value)?;
    remove_stored(index, view, id, parts.len())?;
    for (key, value) in parts {
        view.roots.entries = Some(index.insert(view.roots.entries, &key, &value, &mut view.batch)?);
    }
    Ok(())
}

/// Removes the parts of entry `id` from number `from` on.
fn remove_stored(index: &Index<'_>, view: &mut View, id: Id, from: usize) -> Result<()> {
    let Ok(from) = u8::try_from(from) else { return Ok(()) };
    let start = entry::entry_key(id, from);
    let end = entry::successor(&id.0);
    for (key, _) in scan_all(index, view.roots.entries, &view.batch, &start, end.as_deref())? {
        remove_key(index, &mut view.roots.entries, &key, &mut view.batch)?;
    }
    Ok(())
}

fn remove_key(index: &Index<'_>, root: &mut Option<IndexRoot>, key: &[u8], batch: &mut Batch) -> Result<()> {
    *root = index.remove(*root, key, batch)?;
    Ok(())
}

/// Children-index entries and conflict-copy aliases a record puts in the view.
fn listed(record: &Record) -> Vec<(Vec<u8>, ChildValue, Option<Id>)> {
    let Some(parent) = record.shown else {
        return Vec::new();
    };
    let entry = &record.entry;
    let mut out = vec![(entry::child_key(parent, &entry.place.name, entry.id), ChildValue::of(record), None)];
    if let Some(holder) = entry.alias_of {
        out.push((entry::child_key(ALIASES, &holder.encode(), entry.id), ChildValue::of(record), None));
    }
    if entry.kind == Kind::File {
        for content in entry.contents.iter().skip(1) {
            let copy = meta::version_node(entry.id, content);
            let name = entry::copy_name(&entry.place.name, content.stamp.device);
            out.push((entry::child_key(parent, &name, copy), ChildValue::copy(entry, content), Some(copy)));
        }
    }
    out
}

/// Replaces what `old` listed with what `new` lists, and stores `new`.
fn reindex(index: &Index<'_>, view: &mut View, old: Option<&Record>, new: &Record) -> Result<()> {
    let before = old.map(listed).unwrap_or_default();
    let after = listed(new);
    for (key, _, copy) in &before {
        if !after.iter().any(|(other, _, _)| other == key) {
            remove_key(index, &mut view.roots.children, key, &mut view.batch)?;
        }
        if let Some(copy) = copy
            && !after.iter().any(|(_, _, other)| other == &Some(*copy))
        {
            remove_stored(index, view, *copy, 0)?;
        }
    }
    for (key, value, copy) in &after {
        view.roots.children = Some(index.insert(view.roots.children, key, &value.encode(), &mut view.batch)?);
        if let Some(copy) = copy {
            put_stored(index, view, *copy, &Stored::Alias(new.entry.id))?;
        }
    }
    put_stored(index, view, new.entry.id, &Stored::Record(new.clone()))
}

pub(crate) fn has_children(index: &Index<'_>, view: &View, dir: Id) -> Result<bool> {
    let (start, end) = entry::children_range(dir);
    Ok(!index.scan_staged(view.roots.children, &start, end.as_deref(), None, 1, &view.batch)?.records.is_empty())
}

/// Walks raw parents from `from`. `Some(members)` when the walk comes back to `id` (a cycle
/// through `id`: `id` first, then its ancestors in order); `None` when it reaches the root, a
/// missing or non-directory parent, or a cycle that does not contain `id`.
fn cycle_through(index: &Index<'_>, view: &View, id: Id, from: Id) -> Result<Option<Vec<Id>>> {
    let mut members = vec![id];
    let mut current = from;
    loop {
        if current == Id::ROOT {
            return Ok(None);
        }
        if current == id {
            return Ok(Some(members));
        }
        if members.contains(&current) {
            return Ok(None);
        }
        members.push(current);
        match record(index, view, current)? {
            Some(record) if record.entry.kind == Kind::Dir => current = record.entry.place.parent,
            _ => return Ok(None),
        }
    }
}

/// The parent a shown record is listed under (see the module rules), and whether that is the
/// fallback of a rejected move.
fn effective_parent(index: &Index<'_>, view: &View, shown: &Record) -> Result<(Id, bool)> {
    let entry = &shown.entry;
    let parent = entry.place.parent;
    let Some(members) = cycle_through(index, view, entry.id, parent)? else {
        return Ok((parent, false));
    };
    let mut newest = (entry.place.stamp, entry.id);
    for member in &members[1..] {
        let stamp =
            record(index, view, *member)?.ok_or_else(|| Error::Corrupt("cycle member".into()))?.entry.place.stamp;
        newest = newest.max((stamp, *member));
    }
    if newest.1 != entry.id {
        return Ok((parent, false));
    }
    // This entry's move closed the cycle: it goes back to where it was before it.
    let fallback = shown.prior.as_ref().map_or(Id::ROOT, |(previous, _)| *previous);
    let mut seen = vec![entry.id];
    let mut current = fallback;
    while current != Id::ROOT {
        if seen.contains(&current) {
            return Ok((Id::ROOT, true));
        }
        seen.push(current);
        match record(index, view, current)? {
            Some(record) if record.entry.kind == Kind::Dir => current = record.entry.place.parent,
            _ => break,
        }
    }
    Ok((fallback, true))
}

/// Where `record` is listed in the merged state (`None` when hidden), and whether its move is
/// rejected.
fn placement(index: &Index<'_>, view: &View, record: &Record) -> Result<(Option<Id>, bool)> {
    let entry = &record.entry;
    let shown = !entry.is_deleted() || (entry.kind == Kind::Dir && has_children(index, view, entry.id)?);
    if !shown {
        return Ok((None, false));
    }
    let (parent, rejected) = effective_parent(index, view, record)?;
    Ok((Some(parent), rejected))
}

fn rejected_key(id: Id) -> Vec<u8> {
    entry::child_key(REJECTED, REJECTED_NAME, id)
}

/// Every entry registered as having a rejected move.
fn rejected(index: &Index<'_>, view: &View) -> Result<Vec<Id>> {
    let (start, end) = entry::children_range(REJECTED);
    scan_all(index, view.roots.children, &view.batch, &start, end.as_deref())?
        .into_iter()
        .map(|(key, _)| Ok(entry::split_child_key(&key)?.2))
        .collect()
}

/// A record as the view holds it now (`None` for a new entry) and as it is to become.
pub(crate) type Change = (Option<Record>, Record);

/// Applies changed records: stores each (`old` is what the view held when the change was
/// decided, `None` for a new entry), then recomputes where every affected record is listed
/// until nothing moves. Listings are taken from the record the view holds now, which may
/// already differ from `old` when an earlier change in the same merge moved this entry as a
/// side effect. Affected: the changed records, the members of any cycle a place change formed
/// or broke, and the directories whose shown children changed (a deleted directory appears or
/// disappears).
pub(crate) fn apply(index: &Index<'_>, view: &mut View, changes: Vec<Change>) -> Result<()> {
    let mut indexed: HashMap<Id, Option<Record>> = HashMap::new();
    let mut queue: VecDeque<Id> = VecDeque::new();
    let mut moved = Vec::new();
    for (old, mut new) in changes {
        let live = record(index, view, new.entry.id)?.or(old);
        new.shown = live.as_ref().and_then(|record| record.shown);
        let id = new.entry.id;
        if live.as_ref().map(|record| record.entry.place.parent) != Some(new.entry.place.parent) {
            moved.push((id, live.as_ref().map(|record| record.entry.place.parent), new.entry.place.parent));
        }
        indexed.entry(id).or_insert(live);
        put_stored(index, view, id, &Stored::Record(new))?;
        queue.push_back(id);
    }
    let any_moved = !moved.is_empty();
    for (id, before, after) in moved {
        for from in before.into_iter().chain([after]) {
            if let Some(members) = cycle_through(index, view, id, from)? {
                queue.extend(members);
            }
        }
    }
    if any_moved {
        queue.extend(rejected(index, view)?);
    }
    // Each pass of an entry can only reveal or hide its ancestors, so this converges within
    // depth × changes steps; the bound guards against a malformed tree.
    let mut budget = (queue.len() + 1) * 65_536;
    while let Some(id) = queue.pop_front() {
        budget = budget.checked_sub(1).ok_or_else(|| Error::Corrupt("directory placement does not settle".into()))?;
        let Some(current) = record(index, view, id)? else { continue };
        let before = indexed.remove(&id).unwrap_or_else(|| Some(current.clone()));
        let mut next = current;
        let (shown, is_rejected) = placement(index, view, &next)?;
        next.shown = shown;
        if before.as_ref() != Some(&next) {
            reindex(index, view, before.as_ref(), &next)?;
        }
        let key = rejected_key(id);
        let registered = index.get_staged(view.roots.children, &key, &view.batch)?.is_some();
        if is_rejected && !registered {
            let value = ChildValue::of(&next).encode();
            view.roots.children = Some(index.insert(view.roots.children, &key, &value, &mut view.batch)?);
        } else if !is_rejected && registered {
            remove_key(index, &mut view.roots.children, &key, &mut view.batch)?;
        }
        let was = before.and_then(|record| record.shown);
        if was != next.shown {
            queue.extend([was, next.shown].into_iter().flatten().filter(|dir| *dir != Id::ROOT));
        }
    }
    Ok(())
}

/// Applies this device's own changes (see [`apply`]) and records them in the view's change set.
pub(crate) fn apply_local(index: &Index<'_>, view: &mut View, changes: Vec<Change>) -> Result<()> {
    for (old, new) in &changes {
        view.local.add(new);
        if old.is_none() {
            view.local.created.insert(new.entry.id);
        }
    }
    apply(index, view, changes)
}

/// Rebases a change set onto `view`: each record is joined with what the view holds, the
/// layouts of the versions the view gains are staged from the set, and those of versions the
/// join drops are removed.
///
/// Storage is never asked whether a version's blocks still exist: a missing object is not a
/// deletion. A version made here is left out only on evidence that
/// maintenance reclaimed one of its blocks ([`Evidence::Reclaimed`], from the latest plan's
/// block deletion index): no view referenced the block then, so the version was never published,
/// or its deletion was — the deletion came first. Likewise a completion whose upload this view
/// shows cancelled (its incomplete entry deleted). Any other version made here is kept whatever
/// storage shows; one whose blocks are gone without evidence (damaged storage) is listed,
/// fails to open, and can be deleted. A version the set holds without a complete layout
/// came from another writer's view; if this view does not have it
/// (that commit was rolled back or set aside by a maintenance plan), it is left out — its
/// writer publishes it again — rather than failing the rebase.
///
/// Changes more than one generation behind the latest plan have no evidence left
/// ([`Evidence::Lost`]): no version made here that refers to blocks is published, and neither
/// is a thumbnail set here. The versions left out for that reason alone are returned; the
/// caller keeps them as drafts.
///
/// `purged`: deletion records were removed from the vault after the changes were made, so an
/// entry the view does not hold was deleted, unless the changes created it. A change to such
/// an entry is not applied (the deletion stands), and an entry created here under a directory
/// that is gone is not added (nothing would list it). The versions made here that go with
/// them are returned with the others.
pub(crate) fn rebase(
    index: &Index<'_>,
    view: &mut View,
    changes: &ChangeSet,
    evidence: Evidence<'_>,
    purged: bool,
) -> Result<HashSet<Id>> {
    let mut held_back = HashSet::new();
    let gone_entries = if purged { changes.gone(index, view)? } else { BTreeSet::new() };
    let gone = |block: &Id| match evidence {
        Evidence::Reclaimed(reclaimed) => reclaimed.contains(block),
        Evidence::Lost => true,
    };
    // Uploads cancelled elsewhere: their incomplete entry is deleted in the view as it was.
    let mut cancelled = BTreeSet::new();
    for incomplete in changes.completions.values() {
        if record(index, view, *incomplete)?.is_some_and(|base| base.entry.is_deleted()) {
            cancelled.insert(*incomplete);
        }
    }
    for record in changes.records.values() {
        let id = record.entry.id;
        if changes.completions.get(&id).is_some_and(|incomplete| cancelled.contains(incomplete)) {
            continue;
        }
        if gone_entries.contains(&id) {
            let made = changes.made.get(&id);
            // Not those whose blocks are known to be reclaimed: nothing of them can be read.
            let kept = |c: &&Content| {
                !c.segments.is_empty()
                    && made.is_some_and(|made| made.contains(&version_of(id, c)))
                    && (matches!(evidence, Evidence::Lost) || !c.segments.iter().any(|s| gone(&s.block.id)))
            };
            held_back.extend(record.entry.contents.iter().filter(kept).map(|c| version_of(id, c)));
            continue;
        }
        let mine = match stored(index, view, id)? {
            Some(Stored::Record(mine)) => Some(mine),
            Some(Stored::Alias(_)) => return Err(Error::Corrupt("an ID is an entry and a conflict copy".into())),
            None => None,
        };
        let mut merged = mine.clone().unwrap_or_else(|| Record { shown: None, ..record.clone() });
        merged.merge(record);
        let version = |content: &Content| meta::version_node(id, content);
        let before: Vec<&Content> = mine.as_ref().map(|mine| mine.entry.contents.iter().collect()).unwrap_or_default();
        let made = |content: &Content| {
            record.entry.contents.iter().find(|c| version(c) == version(content)).filter(|c| {
                changes.made.get(&id).is_some_and(|made| made.contains(&version(c)))
                    && !c.segments.iter().any(|s| gone(&s.block.id))
            })
        };
        if let Evidence::Lost = evidence {
            let unpublished = |c: &&Content| !c.segments.is_empty() && !before.iter().any(|b| version(b) == version(c));
            held_back.extend(record.entry.contents.iter().filter(unpublished).map(version));
        }
        // Kept: the versions this view has, and those made here whose blocks were not reclaimed.
        merged
            .entry
            .contents
            .retain(|content| before.iter().any(|c| version(c) == version(content)) || made(content).is_some());
        // Decoded records never carry segments; keep the stored form canonical. A thumbnail
        // whose block maintenance reclaimed was never published: it is left out (made again).
        for content in &mut merged.entry.contents {
            content.segments.clear();
            if content.thumbnail.as_ref().is_some_and(|t| t.segments.iter().any(|s| gone(&s.block.id))) {
                // Without evidence the view's own thumbnail of the version stays as it is.
                let known = before.iter().find(|c| version(c) == version(content)).and_then(|c| c.thumbnail.clone());
                content.thumbnail = known.filter(|_| matches!(evidence, Evidence::Lost));
            }
        }
        if merged.entry.kind == Kind::File
            && merged.entry.contents.is_empty()
            && !merged.is_incomplete()
            && !merged.entry.is_deleted()
        {
            // A live file with none of its versions here (reclaimed, or only another writer's):
            // nothing to show, so it is left out and returns with its writer's view. A deletion
            // (a tombstone, no contents) is not this: it applies.
            continue;
        }
        if mine.as_ref().is_some_and(|mine| merged.same_state(mine)) {
            // Already there (published before, or made again elsewhere): nothing to publish.
            continue;
        }
        for content in &before {
            if !merged.entry.contents.iter().any(|c| version(c) == version(content)) {
                unstage_layout(index, view, id, content)?;
            }
        }
        for content in &merged.entry.contents {
            if before.iter().any(|c| version(c) == version(content)) {
                continue;
            }
            stage_layout(index, view, id, made(content).expect("kept versions are in the view or made here"))?;
        }
        apply_local(index, view, vec![(mine, merged)])?;
        // Created by these changes, not by this rebase finding the entry missing.
        if !changes.created.contains(&id) {
            view.local.created.remove(&id);
        }
        if let Some(incomplete) = changes.completions.get(&id) {
            view.local.completes(id, *incomplete);
        }
        // The change set keeps the segments for a later rebase.
        if let Some(kept) = view.local.records.get_mut(&id) {
            for content in &mut kept.entry.contents {
                if let Some(made) = record.entry.contents.iter().find(|c| c.versions == content.versions) {
                    content.segments = made.segments.clone();
                    if changes.made.get(&id).is_some_and(|made| made.contains(&meta::version_node(id, content))) {
                        view.local.made.entry(id).or_default().insert(meta::version_node(id, content));
                    }
                }
            }
        }
    }
    Ok(held_back)
}

fn version_of(entry: Id, content: &Content) -> Id {
    meta::version_node(entry, content)
}

impl ChangeSet {
    /// The changed entries that are gone from `view`, for changes made before the vault's
    /// deletion records were last removed: those the view does not hold that the changes did
    /// not create, and those created here whose directory (or one above it) is such an entry.
    /// A parent ID that never names an entry (the hidden parents of work in progress) counts
    /// as there.
    fn gone(&self, index: &Index<'_>, view: &View) -> Result<BTreeSet<Id>> {
        let mut state: BTreeMap<Id, bool> = BTreeMap::new();
        for id in self.records.keys() {
            let mut chain = Vec::new();
            let mut current = *id;
            // Walks up through entries these changes created until one settles the answer.
            let gone = loop {
                if let Some(known) = state.get(&current) {
                    break *known;
                }
                if current == Id::ROOT || reserved(current) {
                    break false;
                }
                if stored(index, view, current)?.is_some() {
                    break false;
                }
                let Some(record) = self.records.get(&current).filter(|_| self.created.contains(&current)) else {
                    break true;
                };
                if chain.contains(&current) || chain.len() > 4096 {
                    break true;
                }
                chain.push(current);
                current = record.entry.place.parent;
            };
            for member in chain {
                state.insert(member, gone);
            }
            state.entry(*id).or_insert(gone);
        }
        Ok(self.records.keys().copied().filter(|id| state.get(id) == Some(&true)).collect())
    }
}

/// IDs that name no entry: the fixed parents of hidden work and of derived listings.
fn reserved(id: Id) -> bool {
    id.0[0] >= 0xFD && id.0.iter().all(|byte| *byte == id.0[0])
}

/// What a rebase knows of the blocks maintenance deleted since the changes were made.
#[derive(Clone, Copy)]
pub(crate) enum Evidence<'a> {
    /// Exactly these blocks, of those the changes refer to, were reclaimed.
    Reclaimed(&'a HashSet<Id>),
    /// Nothing is known: any block may be gone.
    Lost,
}

/// Takes a deleted entry that is shown nowhere out of the view: its record and the layouts of
/// the versions it still held. Nothing lists it, so no listing changes.
pub(crate) fn purge(index: &Index<'_>, view: &mut View, record: &Record) -> Result<()> {
    if record.shown.is_some() || !record.entry.is_deleted() {
        return Err(Error::Corrupt("purging an entry that is shown".into()));
    }
    for content in &record.entry.contents {
        unstage_layout(index, view, record.entry.id, content)?;
    }
    let key = rejected_key(record.entry.id);
    if index.get_staged(view.roots.children, &key, &view.batch)?.is_some() {
        remove_key(index, &mut view.roots.children, &key, &mut view.batch)?;
    }
    remove_stored(index, view, record.entry.id, 0)
}

/// Removes the layout records of one content version.
pub(crate) fn unstage_layout(index: &Index<'_>, view: &mut View, entry: Id, content: &Content) -> Result<()> {
    let version = meta::version_node(entry, content);
    let prefix = entry::layout_prefix(entry, version);
    let end = entry::successor(&prefix);
    for (key, _) in scan_all(index, view.roots.layout, &view.batch, &prefix, end.as_deref())? {
        remove_key(index, &mut view.roots.layout, &key, &mut view.batch)?;
    }
    Ok(())
}

/// Adds the layout records of one content version from its segments.
pub(crate) fn stage_layout(index: &Index<'_>, view: &mut View, entry: Id, content: &Content) -> Result<()> {
    let version = meta::version_node(entry, content);
    for (chunk, segments) in content.segments.chunks(entry::SEGMENTS_PER_CHUNK).enumerate() {
        let key = entry::layout_key(entry, version, chunk as u32);
        view.roots.layout =
            Some(index.insert(view.roots.layout, &key, &entry::encode_segments(segments)?, &mut view.batch)?);
    }
    Ok(())
}

/// Copies the layout records of one content version from another published view.
fn copy_layout(index: &Index<'_>, view: &mut View, from: &Published, entry: Id, content: &Content) -> Result<()> {
    let version = meta::version_node(entry, content);
    let prefix = entry::layout_prefix(entry, version);
    let end = entry::successor(&prefix);
    let records = scan_all(index, from.roots.layout, &Batch::new(), &prefix, end.as_deref())?;
    let mut size = 0u64;
    for (key, value) in records {
        size += entry::decode_segments(&value)?.iter().map(|segment| u64::from(segment.len)).sum::<u64>();
        view.roots.layout = Some(index.insert(view.roots.layout, &key, &value, &mut view.batch)?);
    }
    if size != content.size {
        return Err(Error::Corrupt("content layout of a merged version".into()));
    }
    Ok(())
}

/// The entries that differ between `view` and `other`, in ID order. The diff reads the
/// differing leaves of both entries indexes, so the records are then in the page cache.
pub(crate) fn differing(index: &Index<'_>, view: &View, other: &Published) -> Result<Vec<Id>> {
    let keys = index.diff(view.roots.entries, &view.batch, other.roots.entries, &Batch::new())?;
    let mut ids: Vec<Id> = keys.iter().map(|key| entry::entry_of(key)).collect::<Result<_>>()?;
    ids.dedup();
    Ok(ids)
}

/// Entries merged per prefetch: the pages they need are read in one parallel round per level.
const MERGE_WINDOW: usize = 512;

/// Joins the entries `ids` (from [`differing`]) of `other` into `view`, field by field, with
/// their layouts and listings, in order; stops once the view's unsealed pages reach `budget`
/// and returns how many it merged (a writer publishes them, then continues). Merging is a
/// join, so merging part of the entries and the rest later gives the same result.
pub(crate) fn merge_entries(
    index: &Index<'_>,
    view: &mut View,
    other: &Published,
    ids: &[Id],
    budget: usize,
) -> Result<usize> {
    let mut done = 0;
    for window in ids.chunks(MERGE_WINDOW) {
        let mut merges = Vec::with_capacity(window.len());
        for &id in window {
            // Only records are merged; aliases are derived, and an entry the other view lacks
            // has nothing to add.
            let theirs = match stored_in(index, other.roots.entries, &Batch::new(), id)? {
                Some(Stored::Record(record)) => Some(record),
                Some(Stored::Alias(_)) | None => None,
            };
            let mine = match stored(index, view, id)? {
                Some(Stored::Alias(_)) if theirs.is_some() => {
                    return Err(Error::Corrupt("an ID is an entry and a conflict copy".into()));
                }
                Some(Stored::Record(record)) => Some(record),
                Some(Stored::Alias(_)) | None => None,
            };
            merges.push((id, mine, theirs));
        }
        prefetch_merge(index, view, other, &merges)?;
        for (id, mine, theirs) in merges {
            done += 1;
            let Some(theirs) = theirs else { continue };
            let mut merged = mine.clone().unwrap_or_else(|| Record { shown: None, ..theirs.clone() });
            merged.merge(&theirs);
            if mine.as_ref().is_some_and(|mine| merged.same_state(mine)) {
                continue;
            }
            let version = |content: &Content| meta::version_node(id, content);
            let before: Vec<&Content> =
                mine.as_ref().map(|mine| mine.entry.contents.iter().collect()).unwrap_or_default();
            for content in &before {
                if !merged.entry.contents.iter().any(|c| version(c) == version(content)) {
                    unstage_layout(index, view, id, content)?;
                }
            }
            for content in &merged.entry.contents {
                if !before.iter().any(|c| version(c) == version(content)) {
                    copy_layout(index, view, other, id, content)?;
                }
            }
            apply(index, view, vec![(mine, merged)])?;
            if view.batch.drafts() >= budget {
                return Ok(done);
            }
        }
    }
    Ok(done)
}

/// Reads, in parallel rounds, the pages merging these entries touches: layouts to copy and to
/// replace, listings to replace and insert, parents to check.
fn prefetch_merge(
    index: &Index<'_>,
    view: &View,
    other: &Published,
    merges: &[(Id, Option<Record>, Option<Record>)],
) -> Result<()> {
    let version_prefix = |id: Id, content: &Content| entry::layout_prefix(id, meta::version_node(id, content));
    let mut theirs_layout = Vec::new();
    let mut mine_layout = Vec::new();
    let mut children = Vec::new();
    let mut parents = Vec::new();
    for (id, mine, theirs) in merges {
        let Some(theirs) = theirs else { continue };
        let prefixes: Vec<Vec<u8>> = theirs.entry.contents.iter().map(|content| version_prefix(*id, content)).collect();
        theirs_layout.extend(prefixes.iter().cloned());
        mine_layout.extend(prefixes);
        if let Some(mine) = mine {
            mine_layout.extend(mine.entry.contents.iter().map(|content| version_prefix(*id, content)));
            children.extend(listed(mine).into_iter().map(|(key, ..)| key));
        }
        children.push(entry::child_key(theirs.entry.place.parent, &theirs.entry.place.name, *id));
        children.push(entry::children_range(*id).0);
        parents.push(entry::entry_key(theirs.entry.place.parent, 0));
    }
    index.prefetch(&[
        (other.roots.layout, &Batch::new(), theirs_layout),
        (view.roots.layout, &view.batch, mine_layout),
        (view.roots.children, &view.batch, children),
        (view.roots.entries, &view.batch, parents),
    ])
}

/// After every differing entry of `other` is merged: the view includes `other` and what it
/// covers, and knows its members.
pub(crate) fn join_writers(view: &mut View, other: &Published) {
    let own = (!other.origin).then_some((other.writer, Cover { seq: other.seq, commit: other.commit }));
    for (writer, cover) in other.covers.iter().map(|(w, c)| (*w, *c)).chain(own) {
        if view.covers.get(&writer).is_none_or(|known| known.seq < cover.seq) {
            view.covers.insert(writer, cover);
        }
    }
    join_members(&mut view.members, &other.members);
    settle_members(&mut view.members, &view.covers);
}

pub(crate) fn join_members(into: &mut BTreeMap<Id, Member>, from: &BTreeMap<Id, Member>) {
    for (writer, member) in from {
        let joined = into.get(writer).map_or_else(|| member.clone(), |known| known.join(member));
        into.insert(*writer, joined);
    }
}

/// Revives every retired member the coverage set shows writing past its retirement, so that
/// every device settles the same members from the same coverage, in any merge order.
pub(crate) fn settle_members(members: &mut BTreeMap<Id, Member>, covers: &BTreeMap<Id, Cover>) {
    for (writer, member) in members.iter_mut() {
        if let Some(cover) = covers.get(writer) {
            member.settle(cover.seq);
        }
    }
}

/// The writers index `own` publishes: every other member, with the newest commit of it the
/// view includes. `own`'s record goes in the commit's annex.
pub(crate) fn writers_root(index: &Index<'_>, view: &mut View, own: Id) -> Result<Option<IndexRoot>> {
    let View { covers, members, batch, .. } = view;
    if covers.keys().any(|writer| *writer != own && !members.contains_key(writer)) {
        return Err(Error::Corrupt("a covered writer that is not a member".into()));
    }
    let mut root = None;
    for (writer, member) in members.iter().filter(|(writer, _)| **writer != own) {
        let cover = *covers.get(writer).ok_or_else(|| Error::Corrupt("a member the view does not cover".into()))?;
        let record = WriterRecord { cover, member: member.clone() };
        root = Some(index.insert(root, &writer.0, &record.encode(), batch)?);
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::{Entry, Place, Stamp, Tombstone};
    use crate::object::Context;
    use crate::{ManualClock, MemStore, crypto};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    /// The display rules computed directly from the whole record set, independently of the
    /// incremental upkeep: effective parents by walking the map, shown directories as the least
    /// fixed point from the shown files and live directories.
    fn reference(records: &BTreeMap<Id, Record>) -> BTreeMap<Vec<u8>, ChildValue> {
        let parent_of = |id: Id| records.get(&id).filter(|r| r.entry.kind == Kind::Dir).map(|r| r.entry.place.parent);
        let effective = |record: &Record| -> Id {
            let entry = &record.entry;
            let mut members = vec![entry.id];
            let mut current = entry.place.parent;
            let cycle = loop {
                if current == Id::ROOT {
                    break None;
                }
                if current == entry.id {
                    break Some(members.clone());
                }
                if members.contains(&current) {
                    break None;
                }
                members.push(current);
                match parent_of(current) {
                    Some(parent) => current = parent,
                    None => break None,
                }
            };
            let Some(cycle) = cycle else {
                return entry.place.parent;
            };
            let newest = cycle.iter().map(|id| (records[id].entry.place.stamp, *id)).max().unwrap().1;
            if newest != entry.id {
                return entry.place.parent;
            }
            let fallback = record.prior.as_ref().map_or(Id::ROOT, |(p, _)| *p);
            let mut seen = vec![entry.id];
            let mut current = fallback;
            while current != Id::ROOT {
                if seen.contains(&current) {
                    return Id::ROOT;
                }
                seen.push(current);
                match parent_of(current) {
                    Some(parent) => current = parent,
                    None => break,
                }
            }
            fallback
        };
        let parents: BTreeMap<Id, Id> = records.iter().map(|(id, r)| (*id, effective(r))).collect();
        let mut shown: BTreeSet<Id> = records.values().filter(|r| !r.entry.is_deleted()).map(|r| r.entry.id).collect();
        loop {
            let revived: Vec<Id> = records
                .values()
                .filter(|r| r.entry.kind == Kind::Dir && !shown.contains(&r.entry.id))
                .filter(|r| shown.iter().any(|child| parents[child] == r.entry.id))
                .map(|r| r.entry.id)
                .collect();
            if revived.is_empty() {
                break;
            }
            shown.extend(revived);
        }
        let mut out = BTreeMap::new();
        for id in shown {
            let mut record = records[&id].clone();
            record.shown = Some(parents[&id]);
            for (key, value, _) in listed(&record) {
                out.insert(key, value);
            }
        }
        out
    }

    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn random_record(random: &mut Random, id: Id, kind: Kind, ids: &[Id], tick: &mut u64) -> Record {
        fn stamp(random: &mut Random, tick: &mut u64) -> Stamp {
            *tick += 1;
            Stamp { hlc: *tick, device: Id([(random.next() % 3) as u8 + 1; 16]) }
        }
        let parent = if random.below(4) == 0 { Id::ROOT } else { ids[random.below(ids.len())] };
        let place = Place { parent, name: format!("n{}", random.below(5)), stamp: stamp(random, tick) };
        let contents = if kind == Kind::File {
            (0..1 + random.below(3))
                .map(|v| Content {
                    versions: BTreeMap::from([(Id([v as u8 + 1; 16]), 1 + random.below(3) as u64)]),
                    stamp: stamp(random, tick),
                    size: random.below(100) as u64,
                    mtime_ns: 1,
                    origin: None,
                    preview: None,
                    thumbnail: None,
                    segments: Vec::new(),
                })
                .collect()
        } else {
            Vec::new()
        };
        let tombstone = (random.below(4) == 0).then(|| Tombstone {
            stamp: stamp(random, tick),
            seen: if random.below(2) == 0 {
                contents.iter().fold(BTreeMap::new(), |acc, c: &Content| meta::versions_join(&acc, &c.versions))
            } else {
                BTreeMap::new()
            },
        });
        let prior = (random.below(2) == 0)
            .then(|| (if random.below(3) == 0 { Id::ROOT } else { ids[random.below(ids.len())] }, "p".to_string()));
        let mode = (random.below(3) == 0).then(|| meta::Set {
            value: random.below(0o777) as u16,
            stamp: Stamp { hlc: random.below(50) as u64, device: Id([random.below(3) as u8 + 1; 16]) },
        });
        let mut entry = Entry {
            id,
            kind,
            place,
            created_ns: 1,
            contents,
            tombstone,
            link: None,
            mode,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        };
        // Some files are still uploading: no content yet, an allocation.
        let upload = (kind == Kind::File && random.below(5) == 0).then(|| {
            entry.contents.clear();
            crate::entry::Allocation { seed: [random.below(200) as u8; 16], blocks: 1 + random.below(4) as u32 }
        });
        entry.prune();
        Record { entry, prior, shown: None, upload }
    }

    #[test]
    fn renaming_a_cycle_member_in_place_re_places_the_member_it_unrejects() {
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"cycle"));
        let store = MemStore::new(Arc::new(ManualClock::new(0)));
        let index = Index::new(&context, &store);
        let mut view = View::default();
        let (a, b) = (Id([10; 16]), Id([11; 16]));
        let dir = |id: Id, parent: Id, hlc: u64, prior: Id| Record {
            entry: Entry {
                id,
                kind: Kind::Dir,
                place: Place { parent, name: format!("d{}", id.0[0]), stamp: Stamp { hlc, device: Id([1; 16]) } },
                created_ns: 1,
                contents: Vec::new(),
                link: None,
                mode: None,
                mtime: None,
                tombstone: None,
                atime: None,
                owner: None,
                rdev: None,
                alias_of: None,
            },
            prior: Some((prior, "p".to_string())),
            shown: None,
            upload: None,
        };
        // A↔B form a cycle; B is newest, so B falls back to its prior place (the root) and A
        // lists under B. Apply them together.
        let mut truth = BTreeMap::new();
        for record in [dir(a, b, 1, Id::ROOT), dir(b, a, 2, Id::ROOT)] {
            truth.insert(record.entry.id, record.clone());
            apply(&index, &mut view, vec![(None, record)]).unwrap();
        }
        let listed = |view: &View| -> BTreeMap<Vec<u8>, ChildValue> {
            scan_all(&index, view.roots.children, &view.batch, &[], None)
                .unwrap()
                .into_iter()
                .filter(|(key, _)| key[..16] != REJECTED.0)
                .map(|(key, value)| (key, ChildValue::decode(&value).unwrap()))
                .collect()
        };
        assert_eq!(listed(&view), reference(&truth));
        // A is renamed in place (same parent B) with a newer stamp: now A is newest, so A
        // falls back and B must be re-placed under A. Only A is in the change.
        let old = record(&index, &view, a).unwrap();
        let renamed = dir(a, b, 3, Id::ROOT);
        truth.insert(a, renamed.clone());
        apply(&index, &mut view, vec![(old, renamed)]).unwrap();
        assert_eq!(listed(&view), reference(&truth), "B must be re-placed when A's rename unrejects it");
    }

    #[test]
    fn settling_members_revives_only_those_the_coverage_shows_writing_past_their_retirement() {
        let (a, b, c) = (Id([1; 16]), Id([2; 16]), Id([3; 16]));
        let cover = |seq| Cover { seq, commit: PageRef { id: Id([9; 16]), digest: [9; 32] } };
        let mut members = BTreeMap::from([
            (a, Member { label: "a".into(), retired_at: 5, eventual_at: 0 }),
            (b, Member { label: "b".into(), retired_at: 5, eventual_at: 0 }),
            (c, Member { label: "c".into(), retired_at: 5, eventual_at: 0 }),
        ]);
        let covers = BTreeMap::from([(a, cover(5)), (b, cover(6))]);
        settle_members(&mut members, &covers);
        assert_eq!(members[&a].retired_at, 5, "covered exactly at its retirement");
        assert_eq!(members[&b].retired_at, 0, "covered past it");
        assert_eq!(members[&c].retired_at, 5, "not covered at all: left as recorded");
    }

    #[test]
    fn incremental_upkeep_matches_the_rules_computed_directly() {
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"view"));
        let store = MemStore::new(Arc::new(ManualClock::new(0)));
        let index = Index::new(&context, &store);
        for seed in 1..=300u64 {
            let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let dirs: Vec<Id> = (0..8u8).map(|n| Id([10 + n; 16])).collect();
            let files: Vec<Id> = (0..10u8).map(|n| Id([40 + n; 16])).collect();
            let mut tick = 0;
            let mut view = View::default();
            let mut truth: BTreeMap<Id, Record> = BTreeMap::new();
            for round in 0..6 {
                // Random batches of new or replaced records, as merges and local changes bring them.
                let mut changes = Vec::new();
                let mut touched = BTreeSet::new();
                for _ in 0..1 + random.below(8) {
                    let (id, kind) = if random.below(2) == 0 {
                        (dirs[random.below(dirs.len())], Kind::Dir)
                    } else {
                        (files[random.below(files.len())], Kind::File)
                    };
                    if !touched.insert(id) {
                        continue;
                    }
                    let mut new = random_record(&mut random, id, kind, &dirs, &mut tick);
                    let old = record(&index, &view, id).unwrap();
                    // Sometimes a rename in place: keep the parent, only the stamp (and prior)
                    // change. This exercises cycle members whose fallback shifts without a
                    // reparent (the renamed member's own shown changes, requeueing the others).
                    if let Some(old) = &old
                        && random.below(3) == 0
                    {
                        new.entry.place.parent = old.entry.place.parent;
                    }
                    changes.push((old, new.clone()));
                    truth.insert(id, new);
                }
                apply(&index, &mut view, changes).unwrap();
                let actual: BTreeMap<Vec<u8>, ChildValue> =
                    scan_all(&index, view.roots.children, &view.batch, &[], None)
                        .unwrap()
                        .into_iter()
                        .filter(|(key, _)| key[..16] != REJECTED.0)
                        .map(|(key, value)| (key, ChildValue::decode(&value).unwrap()))
                        .collect();
                let expected = reference(&truth);
                if actual != expected {
                    let show = |key: &Vec<u8>| {
                        let (parent, name, node) = entry::split_child_key(key).unwrap();
                        format!("{}/{name}#{}", parent.0[0], node.0[0])
                    };
                    let extra: Vec<_> = actual.keys().filter(|k| !expected.contains_key(*k)).map(show).collect();
                    let missing: Vec<_> = expected.keys().filter(|k| !actual.contains_key(*k)).map(show).collect();
                    let records: Vec<_> = truth
                        .values()
                        .map(|r| {
                            format!(
                                "{}:{:?} parent {} stamp {} prior {:?} deleted {}",
                                r.entry.id.0[0],
                                r.entry.kind,
                                r.entry.place.parent.0[0],
                                r.entry.place.stamp.hlc,
                                r.prior.as_ref().map(|p| p.0.0[0]),
                                r.entry.is_deleted()
                            )
                        })
                        .collect();
                    panic!("seed {seed} round {round}: extra {extra:?} missing {missing:?}\n{}", records.join("\n"));
                }
                // Aliases exist exactly for the listed conflict copies.
                for key in actual.keys() {
                    let (_, _, node) = entry::split_child_key(key).unwrap();
                    assert!(stored(&index, &view, node).unwrap().is_some());
                }
            }
        }
    }
}
