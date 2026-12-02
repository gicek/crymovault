//! Maintenance: reclaiming the objects no current view needs, with no other device's help
//! (the maintenance contract in docs/FORMAT.md; the rationale in docs/DESIGN.md).
//!
//! A generation `G` is a sequence of control objects under `g/`, each created once
//! (`create_immutable`: the first creator wins, so generations are serial):
//! - `g/<G>` the marker. Created before anything else is looked at, so a writer that publishes
//!   after it sees it when it checks (see [`marker_path`]).
//! - `g/<G>.<plan>.d<i>` the deletion chunks of plan `<plan>` (a random ID), then `g/<G>.plan`:
//!   the plan's ID, the heads it protects and how many chunks it has. Any device that finds a
//!   marker without a plan may compute one; the first plan created is the plan, and it reads
//!   only its own chunks (two devices planning at once never mix their lists).
//! - `g/<G>.done` once every object of the plan is deleted.
//!
//! What is kept: for every writer's newest head, its commit, index roots and writers index
//! (discovery and coverage read them); for every view a reader would merge (the
//! maximal ones, see [`select`]), every page of its indexes, every block its layouts reference,
//! and the allocated blocks of every upload still in progress. Everything else under `o/` and
//! `b/` that existed when the plan was made is deleted. Objects that are not exactly a
//! metadata page or content block path are never touched.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::entry::{self, Stored};
use crate::index::{Index, IndexRoot, Record};
use crate::object::{Batch, Context, Input, MAX_BATCH_PAGES, PageRef, corrupt};
use crate::publish::{self, Commit, Head};
use crate::view::{Published, Roots};
use crate::{Error, Id, ObjectStore, Result};

/// Deletions per chunk object (17 bytes each).
const CHUNK: usize = 50_000;
const MAX_CHUNKS: u32 = 1024;
const MAX_CONTROL_OBJECTS: usize = 16_384;
const MAX_RECLAIMED_BLOCKS: u64 = 1 << 24;
const SEAL_OVERHEAD: usize = 24 + 16;
const MAX_PLAN_BYTES: usize = 106 + publish::MAX_SLOTS * 72;

fn control_limit(path: &str) -> usize {
    let plaintext = if path.ends_with(".plan") {
        MAX_PLAN_BYTES
    } else if path.contains(".d") && !path.ends_with(".done") {
        4 + CHUNK * 17
    } else {
        8
    };
    plaintext + SEAL_OVERHEAD
}

fn controls(store: &dyn ObjectStore) -> Result<Vec<crate::store::ObjectInfo>> {
    let infos = store.list_bounded("g/", MAX_CONTROL_OBJECTS)?;
    if infos.len() > MAX_CONTROL_OBJECTS {
        return Err(Error::RequestTooLarge);
    }
    Ok(infos)
}

pub(crate) fn marker_path(generation: u64) -> String {
    format!("g/{generation:016x}")
}
fn plan_path(generation: u64) -> String {
    format!("g/{generation:016x}.plan")
}
fn chunk_path(generation: u64, plan: Id, chunk: u32) -> String {
    format!("g/{generation:016x}.{}.d{chunk:08x}", plan.encode())
}
fn done_path(generation: u64) -> String {
    format!("g/{generation:016x}.done")
}

/// One writer's head a plan protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanHead {
    pub writer: Id,
    pub seq: u64,
    pub commit: PageRef,
}

/// A generation's plan: the heads it protects, and how many objects it deletes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Plan {
    pub generation: u64,
    /// Names this plan's deletion chunks.
    pub id: Id,
    pub heads: Vec<PlanHead>,
    pub chunks: u32,
    pub objects: u64,
    pub bytes: u64,
    /// Exact cumulative evidence: every block authorized for deletion, across all generations.
    pub reclaimed: Option<IndexRoot>,
}

impl Plan {
    pub fn head(&self, writer: Id) -> Option<&PlanHead> {
        self.heads.iter().find(|head| head.writer == writer)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = self.generation.to_be_bytes().to_vec();
        out.extend_from_slice(&self.id.0);
        out.extend_from_slice(&(self.heads.len() as u32).to_be_bytes());
        for head in &self.heads {
            out.extend_from_slice(&head.writer.0);
            out.extend_from_slice(&head.seq.to_be_bytes());
            head.commit.encode(&mut out);
        }
        out.extend_from_slice(&self.chunks.to_be_bytes());
        out.extend_from_slice(&self.objects.to_be_bytes());
        out.extend_from_slice(&self.bytes.to_be_bytes());
        out.push(u8::from(self.reclaimed.is_some()));
        if let Some(root) = self.reclaimed {
            root.encode(&mut out);
        }
        out
    }
    fn decode(generation: u64, bytes: &[u8]) -> Result<Self> {
        let mut input = Input::new(bytes);
        if input.u64()? != generation {
            return Err(corrupt());
        }
        let id = Id(input.array()?);
        let mut heads: Vec<PlanHead> = Vec::new();
        let count = u32::from_be_bytes(input.array()?) as usize;
        if count > publish::MAX_SLOTS {
            return Err(Error::RequestTooLarge);
        }
        for _ in 0..count {
            let head = PlanHead { writer: Id(input.array()?), seq: input.u64()?, commit: PageRef::decode(&mut input)? };
            if heads.last().is_some_and(|last| last.writer >= head.writer) || head.seq == 0 {
                return Err(corrupt());
            }
            heads.push(head);
        }
        let plan = Self {
            generation,
            id,
            heads,
            chunks: u32::from_be_bytes(input.array()?),
            objects: input.u64()?,
            bytes: input.u64()?,
            reclaimed: match input.u8()? {
                0 => None,
                1 => Some(IndexRoot::decode(&mut input)?),
                _ => return Err(corrupt()),
            },
        };
        if plan.chunks > MAX_CHUNKS
            || plan.objects.div_ceil(CHUNK as u64) != u64::from(plan.chunks)
            || plan.reclaimed.is_some_and(|root| root.records > MAX_RECLAIMED_BLOCKS)
        {
            return Err(Error::RequestTooLarge);
        }
        input.end()?;
        Ok(plan)
    }
}

fn read_control(context: &Context, store: &dyn ObjectStore, path: &str) -> Result<Option<Vec<u8>>> {
    let limit = control_limit(path);
    match store.get_range(path, 0, limit as u64 + 1) {
        Ok(sealed) if sealed.len() > limit => Err(Error::RequestTooLarge),
        Ok(sealed) => Ok(Some(context.open_maintenance(path, &sealed)?)),
        Err(Error::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Creates a control object once. `false`: another device created it first.
fn create_control(context: &Context, store: &dyn ObjectStore, path: &str, plaintext: &[u8]) -> Result<bool> {
    match store.create_immutable(path, &context.seal_maintenance(path, plaintext)) {
        Ok(()) => Ok(true),
        // Different bytes already there: someone else's (authenticity is checked on reading).
        Err(Error::Unauthentic) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The newest generation started (a marker exists), from one listing of `g/`. Older
/// generations' control objects are removed once a newer one finishes, so a single marker
/// would not do: this is what a writer checks after publishing (its handshake), and what a
/// device with unconfirmed changes looks for.
pub(crate) fn newest_marker(store: &dyn ObjectStore) -> Result<u64> {
    let mut newest = 0;
    for info in controls(store)? {
        let Some(name) = info.path.strip_prefix("g/") else { continue };
        if name.len() == 16
            && let Ok(generation) = u64::from_str_radix(name, 16)
        {
            newest = newest.max(generation);
        }
    }
    Ok(newest)
}

/// Starts generation `generation`; `false` if another device already did.
pub(crate) fn create_marker(context: &Context, store: &dyn ObjectStore, generation: u64) -> Result<bool> {
    create_control(context, store, &marker_path(generation), &generation.to_be_bytes())
}

pub(crate) fn read_plan(context: &Context, store: &dyn ObjectStore, generation: u64) -> Result<Option<Plan>> {
    read_control(context, store, &plan_path(generation))?.map(|bytes| Plan::decode(generation, &bytes)).transpose()
}

pub(crate) fn is_done(context: &Context, store: &dyn ObjectStore, generation: u64) -> Result<bool> {
    Ok(read_control(context, store, &done_path(generation))?.is_some_and(|bytes| bytes == generation.to_be_bytes()))
}

pub(crate) fn mark_done(context: &Context, store: &dyn ObjectStore, generation: u64) -> Result<()> {
    store.barrier()?;
    create_control(context, store, &done_path(generation), &generation.to_be_bytes()).map(|_| ())
}

/// One view a reader merges: a writer's newest head, or the head the latest plan recorded for
/// it when the newest is unsafe.
pub(crate) struct Selected {
    pub writer: Id,
    pub reference: PageRef,
    pub commit: Commit,
    /// The writer's newest head (not a plan's earlier one).
    pub newest: bool,
}

/// The views readers and maintenance use, given the latest plan. A commit made on a base
/// older than the plan's generation and not among the heads the plan protects may reference
/// what the plan deleted: it is unsafe, and its writer publishes its changes again. In its
/// place the writer's head recorded in the plan is used (or none, for a writer the plan does
/// not know).
pub(crate) fn select(
    context: &Context,
    store: &dyn ObjectStore,
    heads: &BTreeMap<Id, (Head, Commit)>,
    plan: Option<&Plan>,
) -> Result<Vec<Selected>> {
    let mut out = Vec::with_capacity(heads.len());
    for (writer, (head, commit)) in heads {
        let unsafe_head = plan.is_some_and(|plan| {
            commit.maintenance_generation < plan.generation && plan.head(*writer).is_none_or(|kept| head.seq > kept.seq)
        });
        if !unsafe_head {
            out.push(Selected { writer: *writer, reference: head.commit, commit: commit.clone(), newest: true });
            continue;
        }
        if let Some(kept) = plan.and_then(|plan| plan.head(*writer)) {
            let commit = publish::read_commit_at(context, store, *writer, kept.seq, kept.commit)?;
            out.push(Selected { writer: *writer, reference: kept.commit, commit, newest: false });
        }
    }
    Ok(out)
}

/// What a plan keeps.
#[derive(Default)]
pub(crate) struct Reach {
    pages: HashSet<Id>,
    blocks: HashSet<Id>,
}

impl Reach {
    /// Cumulative deletion evidence is live metadata, independently of writer views.
    pub fn history(&mut self, index: &Index<'_>, plan: &Plan) -> Result<()> {
        self.pages.extend(index.walk_map(plan.reclaimed, |_| Ok(()))?.0.iter().map(|page| page.id));
        Ok(())
    }
    fn root_pages(&mut self, roots: &Roots) {
        for root in roots.to_vec().into_iter().flatten() {
            self.pages.insert(root.page.id);
        }
    }
    /// A newest head: what discovery and coverage read of it.
    pub fn head(&mut self, index: &Index<'_>, head: &Head, commit: &Commit) -> Result<()> {
        self.commit(index, head.commit, commit)
    }
    /// A selected commit: the commit page, its index roots and its writers index.
    pub fn commit(&mut self, index: &Index<'_>, reference: PageRef, commit: &Commit) -> Result<()> {
        self.pages.insert(reference.id);
        let roots = Roots::of(commit)?;
        self.root_pages(&roots);
        self.pages.extend(index.walk_map(roots.writers, |_| Ok(()))?.0.iter().map(|page| page.id));
        Ok(())
    }
    /// A view readers merge: every page, every block its layouts reference, the blocks of
    /// every upload still in progress, and those its content versions' thumbnails are in.
    /// Records are decoded on the workers that read their leaves.
    pub fn view(&mut self, index: &Index<'_>, roots: Roots) -> Result<()> {
        let (pages, blocks) = index.walk_map(roots.layout, |records| {
            let mut blocks = Vec::new();
            for (_, value) in records {
                blocks.extend(entry::decode_segments(&value)?.into_iter().map(|segment| segment.block.id));
            }
            Ok(blocks)
        })?;
        self.pages.extend(pages.iter().map(|page| page.id));
        self.blocks.extend(blocks.into_iter().flatten());
        // Entries are stored in parts, in key order, and an entry's parts can span leaves: a
        // worker decodes the entries wholly inside its leaf and hands back the first and last,
        // which are joined with their neighbours here.
        let (pages, leaves) = index.walk_map(roots.entries, Leaf::of)?;
        self.pages.extend(pages.iter().map(|page| page.id));
        self.blocks.extend(Leaf::blocks(leaves)?);
        for root in [roots.children, roots.writers] {
            self.pages.extend(index.walk_map(root, |_| Ok(()))?.0.iter().map(|page| page.id));
        }
        Ok(())
    }

    /// Block ids this reach keeps.
    pub(crate) fn blocks(&self) -> &HashSet<Id> {
        &self.blocks
    }
}

/// One leaf of the entries index, as a walk's worker leaves it: the parts of its first entry
/// (which may begin in the leaf before), the blocks the entries wholly inside it keep (see
/// [`kept_by`]), and the parts of its last entry (which may go on in the next), if it has two
/// entries or more.
struct Leaf {
    head: Vec<Record>,
    blocks: Vec<Id>,
    tail: Option<Vec<Record>>,
}

impl Leaf {
    /// On a worker: decodes the entries wholly inside the leaf.
    fn of(records: Vec<Record>) -> Result<Leaf> {
        let mut groups = by_entry(records)?;
        if groups.len() <= 1 {
            return Ok(Leaf { head: groups.pop().unwrap_or_default(), blocks: Vec::new(), tail: None });
        }
        let tail = groups.pop();
        let head = groups.remove(0);
        let mut blocks = Vec::new();
        for parts in &groups {
            blocks.extend(kept_by(parts)?);
        }
        Ok(Leaf { head, blocks, tail })
    }

    /// The blocks every entry keeps, joining each leaf's first and last entry with the parts
    /// in its neighbours (leaves in key order).
    fn blocks(leaves: Vec<Leaf>) -> Result<Vec<Id>> {
        let mut blocks = Vec::new();
        let mut carry: Vec<Record> = Vec::new();
        for leaf in leaves {
            if !leaf.head.is_empty() {
                if same_entry(&carry, &leaf.head) {
                    carry.extend(leaf.head);
                } else {
                    blocks.extend(kept_by(&carry)?);
                    carry = leaf.head;
                }
            }
            if let Some(tail) = leaf.tail {
                blocks.extend(kept_by(&carry)?);
                blocks.extend(leaf.blocks);
                carry = tail;
            }
        }
        blocks.extend(kept_by(&carry)?);
        Ok(blocks)
    }
}

/// A leaf's records split by entry, in order.
fn by_entry(records: Vec<Record>) -> Result<Vec<Vec<Record>>> {
    let mut groups: Vec<Vec<Record>> = Vec::new();
    for (key, value) in records {
        let id = entry::entry_of(&key)?;
        match groups.last_mut() {
            Some(group) if entry::entry_of(&group[0].0)? == id => group.push((key, value)),
            _ => groups.push(vec![(key, value)]),
        }
    }
    Ok(groups)
}

fn same_entry(a: &[Record], b: &[Record]) -> bool {
    match (a.first(), b.first()) {
        (Some((x, _)), Some((y, _))) => entry::entry_of(x).ok() == entry::entry_of(y).ok(),
        _ => false,
    }
}

/// The blocks an entry (all its parts) keeps beyond its layouts: its allocation while it is
/// an upload in progress, not deleted; the blocks its content versions' thumbnails are in.
fn kept_by(parts: &[Record]) -> Result<Vec<Id>> {
    let Some((key, _)) = parts.first() else { return Ok(Vec::new()) };
    let id = entry::entry_of(key)?;
    let Some(Stored::Record(record)) = entry::decode_parts(id, parts)? else { return Ok(Vec::new()) };
    let mut blocks = Vec::new();
    if record.is_incomplete() && !record.entry.is_deleted() {
        blocks.extend(record.upload.expect("incomplete").block_ids());
    }
    for content in &record.entry.contents {
        blocks.extend(content.thumbnail.iter().flat_map(|t| t.segments.iter().map(|s| s.block.id)));
    }
    Ok(blocks)
}

/// A metadata page or content block, by the only paths the format writes them at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Object {
    Page(Id),
    Block(Id),
}

impl Object {
    pub fn parse(path: &str) -> Option<Object> {
        let (prefix, rest) = path.split_once('/')?;
        let (_, name) = rest.split_once('/')?;
        let id = Id::decode(name)?;
        let object = match prefix {
            "o" => Object::Page(id),
            "b" => Object::Block(id),
            _ => return None,
        };
        (object.path() == path).then_some(object)
    }
    fn path(self) -> String {
        match self {
            Object::Page(id) => id.object_path("o"),
            Object::Block(id) => id.object_path("b"),
        }
    }
}

/// Every metadata page and content block in storage, with sizes (the candidates of a plan).
pub(crate) fn candidates(store: &dyn ObjectStore) -> Result<Vec<(Object, u64)>> {
    let mut out = Vec::new();
    for prefix in ["o/", "b/"] {
        for info in store.list(prefix)? {
            if let Some(object) = Object::parse(&info.path) {
                out.push((object, info.size));
            }
        }
    }
    Ok(out)
}

/// What a plan deletes, with sizes.
pub(crate) struct Unreached(Vec<(Object, u64)>);

impl Unreached {
    pub fn objects(&self) -> u64 {
        self.0.len() as u64
    }
    pub fn bytes(&self) -> u64 {
        self.0.iter().map(|(_, size)| size).sum()
    }
}

/// The candidates `reach` does not keep.
pub(crate) fn unreached(candidates: Vec<(Object, u64)>, reach: &Reach) -> Unreached {
    Unreached(
        candidates
            .into_iter()
            .filter(|(object, _)| match object {
                Object::Page(id) => !reach.pages.contains(id),
                Object::Block(id) => !reach.blocks.contains(id),
            })
            .collect(),
    )
}

/// Writes the deletion chunks, then the plan (so a plan's chunks always exist). Returns the
/// plan that holds: this one, or another device's created first.
pub(crate) fn write_plan(
    context: &Context,
    store: &dyn ObjectStore,
    generation: u64,
    heads: Vec<PlanHead>,
    deletions: &Unreached,
) -> Result<Plan> {
    if generation == 0
        || heads.len() > publish::MAX_SLOTS
        || deletions.objects().div_ceil(CHUNK as u64) > u64::from(MAX_CHUNKS)
    {
        return Err(Error::RequestTooLarge);
    }
    // The previous plan cannot be forgotten until this generation finishes. Missing or
    // unauthentic history fails closed; starting an empty history would resurrect old blocks.
    let previous = if generation == 1 {
        None
    } else {
        Some(read_plan(context, store, generation - 1)?.ok_or_else(|| Error::Corrupt("maintenance history".into()))?)
    };
    let index = Index::new(context, store);
    let mut reclaimed = previous.and_then(|plan| plan.reclaimed);
    let mut batch = Batch::new();
    for (object, _) in &deletions.0 {
        if let Object::Block(id) = object {
            reclaimed = Some(index.insert(reclaimed, &id.0, &[], &mut batch)?);
            if reclaimed.is_some_and(|root| root.records > MAX_RECLAIMED_BLOCKS) {
                return Err(Error::RequestTooLarge);
            }
            if batch.drafts() >= MAX_BATCH_PAGES / 2 {
                reclaimed = seal_history(&index, store, reclaimed, &mut batch)?;
            }
        }
    }
    let reclaimed = seal_history(&index, store, reclaimed, &mut batch)?;
    let id = Id::random();
    let chunks: Vec<&[(Object, u64)]> = deletions.0.chunks(CHUNK).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let mut bytes = (chunk.len() as u32).to_be_bytes().to_vec();
        for (object, _) in chunk.iter() {
            let (kind, id) = match object {
                Object::Page(id) => (0u8, id),
                Object::Block(id) => (1u8, id),
            };
            bytes.push(kind);
            bytes.extend_from_slice(&id.0);
        }
        if !create_control(context, store, &chunk_path(generation, id, i as u32), &bytes)? {
            return Err(Error::Corrupt("a new plan's chunk already exists".into()));
        }
    }
    // Chunks and history pages are durable before the plan that names them.
    store.barrier()?;
    let plan = Plan {
        generation,
        id,
        heads,
        chunks: u32::try_from(chunks.len()).map_err(|_| Error::RequestTooLarge)?,
        objects: deletions.objects(),
        bytes: deletions.bytes(),
        reclaimed,
    };
    create_control(context, store, &plan_path(generation), &plan.encode())?;
    read_plan(context, store, generation)?.ok_or_else(|| Error::Corrupt("maintenance plan".into()))
}

/// Publish bounded COW batches before a plan can reference their root. A failed attempt's
/// unreachable pages are ordinary candidates next time; no block is deleted before the plan.
fn seal_history(
    index: &Index<'_>,
    store: &dyn ObjectStore,
    root: Option<IndexRoot>,
    batch: &mut Batch,
) -> Result<Option<IndexRoot>> {
    let Some(root) = root else {
        return Ok(None);
    };
    let root = index.seal(&[root], batch)?[0];
    for page in batch.pages() {
        store.create_immutable(&page.reference.path(), &page.bytes)?;
    }
    *batch = Batch::new();
    Ok(Some(root))
}

fn decode_chunk(bytes: &[u8]) -> Result<Vec<Object>> {
    let mut input = Input::new(bytes);
    let count = u32::from_be_bytes(input.array()?) as usize;
    if count == 0 || count > CHUNK {
        return Err(Error::RequestTooLarge);
    }
    let mut objects = Vec::new();
    for _ in 0..count {
        objects.push(match input.u8()? {
            0 => Object::Page(Id(input.array()?)),
            1 => Object::Block(Id(input.array()?)),
            _ => return Err(corrupt()),
        });
    }
    input.end()?;
    Ok(objects)
}

/// Deletes everything the plan lists. Idempotent: objects already gone are skipped.
/// Deletes the plan's objects from chunk `from.0`, object `from.1` on, at most `limit` of them
/// (0: all). Returns how many it deleted and, when it stopped short, where to go on.
pub(crate) fn execute(
    context: &Context,
    store: &dyn ObjectStore,
    plan: &Plan,
    from: (u32, usize),
    limit: u64,
) -> Result<(u64, Option<(u32, usize)>)> {
    let mut deleted = 0u64;
    let mut start = from.1;
    for chunk in from.0..plan.chunks {
        let path = chunk_path(plan.generation, plan.id, chunk);
        let bytes = read_control(context, store, &path)?.ok_or_else(|| Error::Corrupt("maintenance chunk".into()))?;
        let objects = decode_chunk(&bytes)?;
        let start_at = start.min(objects.len());
        start = 0;
        let room = if limit == 0 { objects.len() } else { (limit - deleted) as usize };
        let end = (start_at + room).min(objects.len());
        for result in crate::io::map(&objects[start_at..end], |object| match store.delete(&object.path()) {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }) {
            result?;
            deleted += 1;
        }
        if end < objects.len() {
            return Ok((deleted, Some((chunk, end))));
        }
        if limit != 0 && deleted >= limit && chunk + 1 < plan.chunks {
            return Ok((deleted, Some((chunk + 1, 0))));
        }
    }
    Ok((deleted, None))
}

/// Exact deletion evidence remains queryable even after old plans/chunks are reclaimed.
/// Missing or damaged index pages are errors, never interpreted as absence of a deletion.
pub(crate) fn deleted_among(
    context: &Context,
    store: &dyn ObjectStore,
    plan: &Plan,
    blocks: &HashSet<Id>,
) -> Result<HashSet<Id>> {
    let index = Index::new(context, store);
    let mut out = HashSet::new();
    for id in blocks {
        if let Some(value) = index.get(plan.reclaimed, &id.0)? {
            if !value.is_empty() {
                return Err(corrupt());
            }
            out.insert(*id);
        }
    }
    Ok(out)
}

/// Removes the control objects of generations before `keep` (they are never read again: only
/// the latest plan selects views).
pub(crate) fn forget_before(store: &dyn ObjectStore, keep: u64) -> Result<()> {
    for info in controls(store)? {
        let Some(name) = info.path.strip_prefix("g/") else { continue };
        let Some(generation) = name.get(..16).and_then(|hex| u64::from_str_radix(hex, 16).ok()) else { continue };
        if generation < keep {
            match store.delete(&info.path) {
                Ok(()) | Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// The selected views' writers indexes, read for maximal views and coverage.
pub(crate) fn published(index: &Index<'_>, selected: &[Selected]) -> Result<Vec<Published>> {
    selected.iter().map(|view| Published::read(index, view.writer, view.reference, &view.commit)).collect()
}

/// Whether `error` is a metadata page or block that is no longer in storage: a view this session
/// holds was reclaimed by maintenance (refresh and retry), not a missing name.
pub(crate) fn reclaimed(error: &Error) -> bool {
    matches!(error, Error::NotFound(path) if Object::parse(path).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ManualClock, MemStore};
    use std::sync::Arc;

    #[test]
    fn blocks_found_leaf_by_leaf_are_those_found_in_one_pass() {
        use crate::entry::{Allocation, Record, encode_parts};
        use crate::meta::{Content, Entry, Kind, Place, Stamp};
        // Entries of one part and of several (a long link target), some of them uploads in
        // progress, some with a thumbnail, cut into leaves at every kind of point, including
        // inside an entry.
        let mut records = Vec::new();
        let mut expected = Vec::new();
        for n in 1..=60u8 {
            let place = Place { parent: Id::ROOT, name: format!("e{n}"), stamp: Stamp { hlc: 1, device: Id([1; 16]) } };
            let kind = if n % 4 == 0 { Kind::Symlink } else { Kind::File };
            let mut entry = Entry::new(Id([n; 16]), kind, place, 0);
            if kind == Kind::Symlink {
                entry.link = Some("t".repeat(960 + usize::from(n)));
            }
            if n % 5 == 0 && kind == Kind::File {
                let block = crate::block::BlockRef { id: Id([n; 16]), alg: crate::ContentAlg::Aes256Gcm, units: 1 };
                entry.contents.push(Content {
                    versions: crate::Versions::from([(Id([1; 16]), 1)]),
                    stamp: Stamp { hlc: 1, device: Id([1; 16]) },
                    size: 10,
                    mtime_ns: 0,
                    origin: None,
                    preview: None,
                    thumbnail: Some(crate::Thumbnail {
                        format: crate::Format::Png,
                        width: 1,
                        height: 1,
                        size: 9,
                        segments: vec![crate::block::Segment { block, offset: 0, len: 9 }],
                    }),
                    segments: Vec::new(),
                });
                expected.push(block.id);
            }
            let mut record = Record::new(entry);
            if n % 3 == 0 && kind == Kind::File && record.entry.contents.is_empty() {
                let allocation = Allocation { seed: [n; 16], blocks: 2 };
                record.upload = Some(allocation);
                expected.extend(allocation.block_ids());
            }
            records.extend(encode_parts(Id([n; 16]), &Stored::Record(record)).unwrap());
        }
        records.sort();
        assert!(records.len() >= 70, "the links take two parts: {}", records.len());
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for round in 0..300 {
            let mut leaves = Vec::new();
            let mut rest = records.clone();
            while !rest.is_empty() {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let take = (rng % 9) as usize + usize::from(round % 2 == 0);
                let leaf: Vec<_> = rest.drain(..take.min(rest.len()).max(1)).collect();
                leaves.push(Leaf::of(leaf).unwrap());
            }
            assert_eq!(Leaf::blocks(leaves).unwrap(), expected, "round {round}");
        }
    }

    #[test]
    fn control_objects_reject_oversize_before_authentication() {
        let context = Context::new(Id([1; 16]), zeroize::Zeroizing::new([2; 32]));
        let store = crate::CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), std::time::Duration::ZERO);
        for path in [plan_path(1), done_path(1), chunk_path(1, Id([3; 16]), 0)] {
            store.put(&path, &vec![0; 1 << 20]).unwrap();
            store.reset();
            let result = read_control(&context, &store, &path);
            assert!(matches!(result, Err(Error::RequestTooLarge)), "{path}: {result:?}");
            assert_eq!(store.counts().gets, 0);
            assert_eq!(store.counts().ranges, 1);
            assert_eq!(store.counts().bytes_read, control_limit(&path) as u64 + 1);
        }
    }

    #[test]
    fn control_listing_rejects_oversize_instead_of_truncating() {
        let store = MemStore::new(Arc::new(ManualClock::new(0)));
        for i in 0..=16_384 {
            store.put(&format!("g/junk{i}"), &[]).unwrap();
        }
        assert!(matches!(newest_marker(&store), Err(Error::RequestTooLarge)));
    }

    #[test]
    fn deletion_history_survives_generations_and_missing_evidence_is_an_error() {
        let context = Context::new(Id([1; 16]), zeroize::Zeroizing::new([2; 32]));
        let store = MemStore::new(Arc::new(ManualClock::new(0)));
        let block = Id([4; 16]);
        let blocks = HashSet::from([block]);
        let first = write_plan(&context, &store, 1, vec![], &Unreached(vec![(Object::Block(block), 8 << 20)])).unwrap();
        let second = write_plan(&context, &store, 2, vec![], &Unreached(vec![])).unwrap();
        forget_before(&store, 2).unwrap();
        assert_eq!(deleted_among(&context, &store, &second, &blocks).unwrap(), blocks);
        assert!(read_plan(&context, &store, 1).unwrap().is_none());
        assert_eq!(first.reclaimed, second.reclaimed, "unchanged history shares its pages");
        let root = second.reclaimed.unwrap();
        store.delete(&root.page.path()).unwrap();
        assert!(deleted_among(&context, &store, &second, &blocks).is_err(), "missing evidence must fail closed");
        assert!(
            write_plan(&context, &store, 3, vec![], &Unreached(vec![(Object::Block(Id([5; 16])), 8 << 20)])).is_err()
        );
    }

    #[test]
    fn authenticated_control_payloads_validate_counts_kinds_and_trailing_bytes() {
        assert!(decode_chunk(&((CHUNK as u32 + 1).to_be_bytes())).is_err());
        assert!(decode_chunk(&[0, 0, 0, 1, 2]).is_err());
        let mut bytes = 1u32.to_be_bytes().to_vec();
        bytes.push(1);
        bytes.extend_from_slice(&[4; 16]);
        assert_eq!(decode_chunk(&bytes).unwrap(), [Object::Block(Id([4; 16]))]);
        bytes.push(0);
        assert!(decode_chunk(&bytes).is_err());
        let plan =
            Plan { generation: 1, id: Id([1; 16]), heads: vec![], chunks: 0, objects: 0, bytes: 0, reclaimed: None };
        assert_eq!(Plan::decode(1, &plan.encode()).unwrap(), plan);
        let mut bad = plan.clone();
        bad.chunks = MAX_CHUNKS + 1;
        assert!(Plan::decode(1, &bad.encode()).is_err());
        let mut bad = plan;
        bad.objects = 1;
        assert!(Plan::decode(1, &bad.encode()).is_err());
    }
}
