use serde::{Deserialize, Serialize};

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use crate::object::{Batch, Context, Input, PAYLOAD_SIZE, PageRef, SealedPage, corrupt};
use crate::{Error, Id, ObjectStore, Result, crypto};

const MAX_LEAF_ITEMS: usize = (PAYLOAD_SIZE - 2) / 5;
const MAX_BRANCH_ITEMS: usize = (PAYLOAD_SIZE - 3) / 59;
const MAX_HEIGHT: u8 = 32;
/// Longest key: a children key is parent (16) + name (≤ 255) + separator + entry ID (16).
const MAX_KEY: usize = 288;
const MAX_VALUE: usize = 1024;

/// A key and its value, both raw bytes. Keys are 1 to 288 bytes and order the index
/// bytewise; values are at most 1024 bytes.
pub type Record = (Vec<u8>, Vec<u8>);

/// A reference to one index tree: its root page, its height and its record count. Every
/// read takes one and every update returns a new one; an index without records has no
/// root (`None`). Treat it as opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexRoot {
    /// The root node's page.
    pub page: PageRef,
    /// Height of the tree: 0 when the root is a leaf, at most 32.
    pub level: u8,
    /// Records in the whole tree; never 0.
    pub records: u64,
}
impl IndexRoot {
    pub(crate) fn encode(self, out: &mut Vec<u8>) {
        self.page.encode(out);
        out.push(self.level);
        out.extend_from_slice(&self.records.to_be_bytes());
    }
    pub(crate) fn decode(input: &mut Input<'_>) -> Result<Self> {
        let page = PageRef::decode(input)?;
        let level = input.u8()?;
        let records = input.u64()?;
        if level > MAX_HEIGHT || records == 0 {
            return Err(corrupt());
        }
        Ok(Self { page, level, records })
    }
}

/// Opaque continuation bound to an immutable root and the exact half-open query range.
#[derive(Clone)]
pub struct Cursor {
    root: Option<IndexRoot>,
    start: Vec<u8>,
    end: Option<Vec<u8>>,
    after: Vec<u8>,
}
/// One page of results of [`Index::scan`].
pub struct ScanPage {
    /// The records found, in key order, at most the `limit` asked for.
    pub records: Vec<Record>,
    /// The cursor to pass for the records after these; `None` when the range is exhausted.
    pub next: Option<Cursor>,
}

#[derive(Clone)]
pub(crate) struct Child {
    max: Vec<u8>,
    page: PageRef,
    records: u64,
}
/// An index node; edited in place as a draft ([`Batch`]) until sealed.
#[derive(Clone)]
pub(crate) enum Node {
    Leaf(Vec<Record>),
    Branch(u8, Vec<Child>),
}
impl Node {
    fn len(&self) -> usize {
        match self {
            Self::Leaf(items) => items.len(),
            Self::Branch(_, items) => items.len(),
        }
    }
    fn records(&self) -> Result<u64> {
        match self {
            Self::Leaf(items) => Ok(items.len() as u64),
            Self::Branch(_, children) => {
                children.iter().try_fold(0u64, |count, child| count.checked_add(child.records).ok_or_else(corrupt))
            }
        }
    }
    fn max(&self) -> &[u8] {
        match self {
            Self::Leaf(items) => items.last().map_or(&[], |item| item.0.as_slice()),
            Self::Branch(_, items) => items.last().map_or(&[], |item| item.max.as_slice()),
        }
    }
    fn level(&self) -> u8 {
        match self {
            Self::Leaf(_) => 0,
            Self::Branch(level, _) => *level,
        }
    }
    fn encode(&self) -> (u8, Vec<u8>) {
        let mut out = Vec::new();
        match self {
            Self::Leaf(items) => {
                out.extend_from_slice(&(items.len() as u16).to_be_bytes());
                for (key, value) in items {
                    field(&mut out, key);
                    field(&mut out, value);
                }
                (1, out)
            }
            Self::Branch(level, children) => {
                out.push(*level);
                out.extend_from_slice(&(children.len() as u16).to_be_bytes());
                for child in children {
                    field(&mut out, &child.max);
                    child.page.encode(&mut out);
                    out.extend_from_slice(&child.records.to_be_bytes());
                }
                (2, out)
            }
        }
    }
    /// Bytes [`Node::encode`] produces, without encoding: the fixed part plus each item's.
    fn encoded_len(&self) -> usize {
        Self::OVERHEAD[self.is_branch() as usize] + self.item_lens().iter().sum::<usize>()
    }
    const OVERHEAD: [usize; 2] = [2, 3];
    fn is_branch(&self) -> bool {
        matches!(self, Self::Branch(..))
    }
    fn item_lens(&self) -> Vec<usize> {
        match self {
            Self::Leaf(items) => items.iter().map(|(key, value)| 4 + key.len() + value.len()).collect(),
            Self::Branch(_, children) => children.iter().map(|child| 2 + child.max.len() + PageRef::LEN + 8).collect(),
        }
    }
    /// Splits a node that outgrew its page in two, from item sizes alone (encoding both halves
    /// at every candidate cut would cost items × page bytes). When the overflow came from adding at the end (`append`: names arriving in order, the
    /// common case of an upload), the left part is filled as far as it fits and the right takes
    /// the rest, so pages written in order end up full rather than half empty. Otherwise the
    /// halves are balanced by size (a count midpoint can leave a side too large when values
    /// have uneven lengths).
    fn split(&mut self, append: bool) -> Node {
        let overhead = Self::OVERHEAD[self.is_branch() as usize];
        let lens = self.item_lens();
        assert!(lens.len() >= 2, "overflowing node has at least two records");
        let total: usize = lens.iter().sum();
        let mut cut = 0;
        if append {
            let mut left = overhead;
            while cut + 1 < lens.len() && left + lens[cut] <= PAYLOAD_SIZE {
                left += lens[cut];
                cut += 1;
            }
            if cut == 0 || overhead + total - (left - overhead) > PAYLOAD_SIZE {
                cut = 0;
            }
        }
        if cut == 0 {
            let (mut left, mut best) = (overhead, usize::MAX);
            for at in 1..lens.len() {
                left += lens[at - 1];
                let worst = left.max(overhead + total - (left - overhead));
                if worst < best {
                    (best, cut) = (worst, at);
                }
            }
        }
        match self {
            Self::Leaf(items) => Self::Leaf(items.split_off(cut)),
            Self::Branch(level, children) => Self::Branch(*level, children.split_off(cut)),
        }
    }
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn valid_record(key: &[u8], value: &[u8]) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY || value.len() > MAX_VALUE { Err(Error::RequestTooLarge) } else { Ok(()) }
}

/// A subtree with the key bounds its parent gives it (exclusive low, inclusive high).
type Bounded = (IndexRoot, Option<Vec<u8>>, Option<Vec<u8>>);

/// One tree to prefetch: its root, the batch holding its drafts, and the keys to reach.
pub type Prefetch<'b> = (Option<IndexRoot>, &'b Batch, Vec<Vec<u8>>);

/// How many decoded nodes [`NodeCache`] keeps (a node is at most a 32 KiB page's worth of
/// records; the entries of a 50,000-entry vault are about 250 leaves).
pub const NODE_CACHE: usize = 1024;

/// Decoded nodes by page reference (ID and digest, so a hit is for the very bytes a reference
/// names, as a read checks). Pages are immutable: a node decoded from one never goes stale.
pub struct NodeCache {
    capacity: usize,
    inner: Mutex<NodeCacheInner>,
}
#[derive(Default)]
struct NodeCacheInner {
    tick: u64,
    by_id: HashMap<PageRef, (Arc<Node>, u64)>,
    by_use: BTreeMap<u64, PageRef>,
}
impl NodeCache {
    /// A cache of at most `capacity` decoded nodes ([`NODE_CACHE`] is the usual choice); 0
    /// caches nothing.
    pub fn new(capacity: usize) -> Self {
        Self { capacity, inner: Mutex::new(NodeCacheInner::default()) }
    }
    fn get(&self, id: PageRef) -> Option<Arc<Node>> {
        let mut inner = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.tick += 1;
        let tick = inner.tick;
        let (node, used) = inner.by_id.get_mut(&id)?;
        let node = node.clone();
        let previous = std::mem::replace(used, tick);
        inner.by_use.remove(&previous);
        inner.by_use.insert(tick, id);
        Some(node)
    }
    fn put(&self, id: PageRef, node: Arc<Node>) {
        if self.capacity == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.tick += 1;
        let tick = inner.tick;
        if let Some((_, used)) = inner.by_id.insert(id, (node, tick)) {
            inner.by_use.remove(&used);
        }
        inner.by_use.insert(tick, id);
        while inner.by_id.len() > self.capacity {
            let Some((&oldest, _)) = inner.by_use.iter().next() else { break };
            let id = inner.by_use.remove(&oldest).expect("present");
            inner.by_id.remove(&id);
        }
    }
    /// How many nodes are cached (tests).
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).by_id.len()
    }
    /// Whether no node is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A node as [`Index::load_ref`] hands it out: a draft of the batch, a cached node, or one
/// decoded for this call alone.
pub(crate) enum Loaded<'b> {
    Draft(&'b Node),
    Shared(Arc<Node>),
    Owned(Node),
}
impl std::ops::Deref for Loaded<'_> {
    type Target = Node;
    fn deref(&self) -> &Node {
        match self {
            Loaded::Draft(node) => node,
            Loaded::Shared(node) => node,
            Loaded::Owned(node) => node,
        }
    }
}
impl Loaded<'_> {
    fn into_owned(self) -> Node {
        match self {
            Loaded::Draft(node) => node.clone(),
            Loaded::Shared(node) => Arc::try_unwrap(node).unwrap_or_else(|node| (*node).clone()),
            Loaded::Owned(node) => node,
        }
    }
}

/// Reads and copy-on-write updates of the B+ tree indexes of a vault, over a [`Context`]
/// and a store. It keeps no state of its own: every call takes a root ([`IndexRoot`] or
/// `None` for an empty index) and an update returns the new root while leaving the old one
/// valid. Updates become drafts in a [`Batch`]; [`Index::seal`] encrypts them, and the
/// publisher uploads the batch. Nothing here writes to storage.
pub struct Index<'a> {
    context: &'a Context,
    store: &'a dyn ObjectStore,
    nodes: Option<&'a NodeCache>,
}
impl<'a> Index<'a> {
    /// An index without a node cache: each call decodes every page it visits.
    pub fn new(context: &'a Context, store: &'a dyn ObjectStore) -> Self {
        Self { context, store, nodes: None }
    }
    /// An index that keeps decoded nodes in `nodes` across calls.
    pub fn with_nodes(context: &'a Context, store: &'a dyn ObjectStore, nodes: &'a NodeCache) -> Self {
        Self { context, store, nodes: Some(nodes) }
    }
    fn load(&self, root: IndexRoot, batch: &Batch, low: Option<&[u8]>, high: Option<&[u8]>) -> Result<Node> {
        self.load_ref(root, batch, low, high).map(Loaded::into_owned)
    }
    /// The node `root` names: a draft of `batch` is borrowed as it is (drafts are kept decoded:
    /// decoding and re-encoding a 32 KiB leaf on every edit would dominate large uploads); a
    /// sealed page is read, authenticated and decoded.
    fn load_ref<'b>(
        &self,
        root: IndexRoot,
        batch: &'b Batch,
        low: Option<&[u8]>,
        high: Option<&[u8]>,
    ) -> Result<Loaded<'b>> {
        if root.level > MAX_HEIGHT {
            return Err(corrupt());
        }
        if let Some(node) = batch.draft(root.page.id) {
            return Ok(Loaded::Draft(node));
        }
        // A cached node was decoded (and its page's digest checked) once, under the bounds of
        // the path that first reached it.
        if let Some(nodes) = self.nodes
            && let Some(node) = nodes.get(root.page)
        {
            return Ok(Loaded::Shared(node));
        }
        let (kind, bytes) = batch.read(self.context, self.store, root.page)?;
        let node = Self::decode(root, kind, &bytes, low, high)?;
        match self.nodes {
            Some(nodes) => {
                let node = Arc::new(node);
                nodes.put(root.page, node.clone());
                Ok(Loaded::Shared(node))
            }
            None => Ok(Loaded::Owned(node)),
        }
    }
    /// The node `root` names, to edit: a draft is taken out of `batch` (the caller stages it
    /// again, or puts it back unchanged); a sealed page is loaded.
    fn take(&self, root: IndexRoot, batch: &mut Batch, low: Option<&[u8]>, high: Option<&[u8]>) -> Result<Node> {
        match batch.take_draft(root.page.id) {
            Some(node) => Ok(node),
            None => self.load(root, batch, low, high),
        }
    }
    fn decode(root: IndexRoot, kind: u8, bytes: &[u8], low: Option<&[u8]>, high: Option<&[u8]>) -> Result<Node> {
        if root.level > MAX_HEIGHT {
            return Err(corrupt());
        }
        let mut input = Input::new(bytes);
        let node = match kind {
            1 if root.level == 0 => {
                let count = input.u16()? as usize;
                if count > MAX_LEAF_ITEMS || (high.is_some() && count == 0) {
                    return Err(corrupt());
                }
                let mut records: Vec<Record> = Vec::with_capacity(count);
                for _ in 0..count {
                    let key = input.field(MAX_KEY, true)?;
                    let value = input.field(MAX_VALUE, false)?;
                    if records.last().is_some_and(|r| r.0 >= key) || low.is_some_and(|l| key.as_slice() <= l) {
                        return Err(corrupt());
                    }
                    records.push((key, value));
                }
                Node::Leaf(records)
            }
            2 if root.level > 0 => {
                let level = input.u8()?;
                let count = input.u16()? as usize;
                if level != root.level || count == 0 || count > MAX_BRANCH_ITEMS {
                    return Err(corrupt());
                }
                let mut children: Vec<Child> = Vec::with_capacity(count);
                for _ in 0..count {
                    let max = input.field(MAX_KEY, true)?;
                    let page = PageRef::decode(&mut input)?;
                    let records = input.u64()?;
                    if records == 0 {
                        return Err(corrupt());
                    }
                    if children.last().is_some_and(|r| r.max >= max) || low.is_some_and(|l| max.as_slice() <= l) {
                        return Err(corrupt());
                    }
                    children.push(Child { max, page, records });
                }
                Node::Branch(level, children)
            }
            _ => return Err(corrupt()),
        };
        input.end()?;
        if node.records()? != root.records {
            return Err(corrupt());
        }
        if high.is_some_and(|h| h != node.max()) {
            return Err(corrupt());
        }
        Ok(node)
    }
    /// Encrypts the drafts the roots reach, children before parents, and returns the roots
    /// with their final page references; drafts no root reaches are discarded, never encrypted.
    /// Call once per batch before publishing, with every root edited in it.
    pub fn seal(&self, roots: &[IndexRoot], batch: &mut Batch) -> Result<Vec<IndexRoot>> {
        let sealed = roots
            .iter()
            .map(|root| Ok(IndexRoot { page: self.seal_node(*root, batch)?, ..*root }))
            .collect::<Result<Vec<_>>>()?;
        batch.clear_drafts();
        Ok(sealed)
    }
    fn seal_node(&self, root: IndexRoot, batch: &mut Batch) -> Result<PageRef> {
        let Some(mut node) = batch.take_draft(root.page.id) else {
            // A draft reference (no digest yet) whose draft is not in this batch: the roots
            // and the batch are not from the same edit; sealing it would publish a dangling
            // reference.
            if root.page.digest == [0; 32] {
                return Err(corrupt());
            }
            return Ok(root.page);
        };
        if let Node::Branch(level, children) = &mut node {
            for child in children.iter_mut() {
                let draft = IndexRoot { page: child.page, level: *level - 1, records: child.records };
                child.page = self.seal_node(draft, batch)?;
            }
        }
        let (kind, bytes) = node.encode();
        batch.push(self.context.seal_at(root.page.id, crypto::random_array(), kind, &bytes, false)?)
    }
    /// The draft a root names, if it is one: an edit updates it in place.
    fn draft_id(root: Option<IndexRoot>, batch: &Batch) -> Option<Id> {
        root.map(|root| root.page.id).filter(|id| batch.is_draft(*id))
    }
    fn discard(root: IndexRoot, batch: &mut Batch) {
        batch.take_draft(root.page.id);
    }
    pub(crate) fn validate_root(&self, root: IndexRoot, batch: &Batch) -> Result<()> {
        self.load(root, batch, None, None).map(|_| ())
    }

    /// The value stored under `key` in the tree `root` names; `None` when the key is absent or
    /// `root` is `None`. Errors: [`Error::RequestTooLarge`] for an empty key or one over 288
    /// bytes; [`Error::Corrupt`], [`Error::Unauthentic`], [`Error::NotFound`] or
    /// [`Error::Store`] from reading the pages on the path.
    pub fn get(&self, root: Option<IndexRoot>, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get_staged(root, key, &Batch::new())
    }
    /// [`Index::get`] through `batch`, seeing its drafts and staged pages.
    pub fn get_staged(&self, root: Option<IndexRoot>, key: &[u8], batch: &Batch) -> Result<Option<Vec<u8>>> {
        valid_record(key, &[])?;
        let Some(mut root) = root else {
            return Ok(None);
        };
        let mut low: Option<Vec<u8>> = None;
        let mut high: Option<Vec<u8>> = None;
        loop {
            match &*self.load_ref(root, batch, low.as_deref(), high.as_deref())? {
                Node::Leaf(records) => {
                    return Ok(records
                        .binary_search_by(|r| r.0.as_slice().cmp(key))
                        .ok()
                        .map(|i| records[i].1.clone()));
                }
                Node::Branch(level, children) => {
                    let index = children.partition_point(|c| c.max.as_slice() < key);
                    let Some(child) = children.get(index) else {
                        return Ok(None);
                    };
                    if index > 0 {
                        low = Some(children[index - 1].max.clone());
                    }
                    high = Some(child.max.clone());
                    root = IndexRoot { page: child.page, level: level - 1, records: child.records };
                }
            }
        }
    }

    /// A COW upsert into drafts; [`Index::seal`] before publishing. On failure the caller must
    /// discard this batch; the old root remains valid.
    pub fn insert(&self, root: Option<IndexRoot>, key: &[u8], value: &[u8], batch: &mut Batch) -> Result<IndexRoot> {
        valid_record(key, value)?;
        let (mut children, shrunk) = self.insert_node(root, key, value, batch, None, None)?;
        let level = root.map_or(0, |r| r.level);
        if children.len() == 1 {
            let child = children.remove(0);
            let mut next = IndexRoot { page: child.page, level, records: child.records };
            // A shrinking update may have merged a branch down to one child: drop the levels
            // that only forward, as a deletion does.
            while shrunk && next.level > 0 {
                let Node::Branch(level, children) = self.load(next, batch, None, None)? else {
                    return Err(corrupt());
                };
                if children.len() != 1 {
                    break;
                }
                Self::discard(next, batch);
                next = IndexRoot { page: children[0].page, level: level - 1, records: children[0].records };
            }
            return Ok(next);
        }
        if level >= MAX_HEIGHT {
            return Err(Error::RequestTooLarge);
        }
        let branch = Node::Branch(level + 1, children);
        let child = self.stage(branch, batch, None, false)?.remove(0);
        Ok(IndexRoot { page: child.page, level: level + 1, records: child.records })
    }
    /// The node's new children, and whether the update made it smaller (an existing key's value
    /// replaced by a shorter one): the caller then merges it with a sibling if it fell below
    /// half a page, as a deletion does. Without this, an update that rewrites every record
    /// shorter (compaction of deleted entries) would leave the page count unchanged.
    fn insert_node(
        &self,
        root: Option<IndexRoot>,
        key: &[u8],
        value: &[u8],
        batch: &mut Batch,
        low: Option<&[u8]>,
        high: Option<&[u8]>,
    ) -> Result<(Vec<Child>, bool)> {
        let reuse = Self::draft_id(root, batch);
        let mut node = if let Some(root) = root { self.take(root, batch, low, high)? } else { Node::Leaf(Vec::new()) };
        let append;
        let mut shrunk = false;
        match &mut node {
            Node::Leaf(records) => match records.binary_search_by(|r| r.0.as_slice().cmp(key)) {
                Ok(i) => {
                    shrunk = value.len() < records[i].1.len();
                    records[i].1 = value.to_vec();
                    append = false;
                }
                Err(i) => {
                    append = i == records.len();
                    records.insert(i, (key.to_vec(), value.to_vec()));
                }
            },
            Node::Branch(level, children) => {
                let i = children.partition_point(|c| c.max.as_slice() < key).min(children.len() - 1);
                append = i + 1 == children.len();
                let child = children[i].clone();
                let lower = if i == 0 { low } else { Some(children[i - 1].max.as_slice()) };
                let (updated, child_shrunk) = self.insert_node(
                    Some(IndexRoot { page: child.page, level: *level - 1, records: child.records }),
                    key,
                    value,
                    batch,
                    lower,
                    Some(&child.max),
                )?;
                let split = updated.len() > 1;
                children.splice(i..=i, updated);
                if child_shrunk && !split && children.len() > 1 {
                    self.rebalance(children, *level - 1, i, batch, low)?;
                }
                shrunk = child_shrunk;
            }
        }
        Ok((self.stage(node, batch, reuse, append)?, shrunk))
    }
    /// Stores `node` (split if it outgrew a page) as drafts; the first part keeps `reuse`,
    /// the draft it replaces, so editing a draft never leaves an orphan behind.
    fn stage(&self, mut node: Node, batch: &mut Batch, reuse: Option<Id>, append: bool) -> Result<Vec<Child>> {
        let mut nodes = Vec::new();
        if node.encoded_len() > PAYLOAD_SIZE {
            let right = node.split(append);
            nodes.push(node);
            nodes.push(right);
        } else {
            nodes.push(node);
        }
        let mut out = Vec::new();
        for (part, node) in nodes.into_iter().enumerate() {
            if node.encoded_len() > PAYLOAD_SIZE {
                return Err(corrupt());
            }
            let id = reuse.filter(|_| part == 0).unwrap_or_else(Id::random);
            out.push(Child {
                max: node.max().to_vec(),
                page: PageRef { id, digest: [0; 32] },
                records: node.records()?,
            });
            batch.put_draft(id, node);
        }
        Ok(out)
    }

    /// COW deletion with byte-based sibling rebalancing. No remote objects are deleted.
    /// On failure discard the batch. Absent keys preserve the original root and allocate nothing.
    pub fn remove(&self, root: Option<IndexRoot>, key: &[u8], batch: &mut Batch) -> Result<Option<IndexRoot>> {
        valid_record(key, &[])?;
        let Some(root) = root else {
            return Ok(None);
        };
        let (mut children, changed) = self.remove_node(root, key, batch, None, None)?;
        if !changed {
            return Ok(Some(root));
        }
        if children.is_empty() {
            return Ok(None);
        }
        let level = if children.len() == 1 {
            root.level
        } else {
            if root.level >= MAX_HEIGHT {
                return Err(Error::RequestTooLarge);
            }
            children = self.stage(Node::Branch(root.level + 1, children), batch, None, false)?;
            root.level + 1
        };
        let child = children.remove(0);
        let mut next = IndexRoot { page: child.page, level, records: child.records };
        while next.level > 0 {
            let Node::Branch(level, children) = self.load(next, batch, None, None)? else {
                return Err(corrupt());
            };
            if children.len() != 1 {
                break;
            }
            Self::discard(next, batch);
            next = IndexRoot { page: children[0].page, level: level - 1, records: children[0].records };
        }
        Ok(Some(next))
    }
    fn remove_node(
        &self,
        root: IndexRoot,
        key: &[u8],
        batch: &mut Batch,
        low: Option<&[u8]>,
        high: Option<&[u8]>,
    ) -> Result<(Vec<Child>, bool)> {
        let mut node = self.load(root, batch, low, high)?;
        let unchanged = Child { max: node.max().to_vec(), page: root.page, records: root.records };
        let reuse = Self::draft_id(Some(root), batch);
        match &mut node {
            Node::Leaf(records) => {
                let Ok(index) = records.binary_search_by(|record| record.0.as_slice().cmp(key)) else {
                    return Ok((vec![unchanged], false));
                };
                records.remove(index);
                if records.is_empty() {
                    Self::discard(root, batch);
                    return Ok((Vec::new(), true));
                }
            }
            Node::Branch(level, children) => {
                let index = children.partition_point(|child| child.max.as_slice() < key);
                let Some(child) = children.get(index).cloned() else {
                    return Ok((vec![unchanged], false));
                };
                let lower = if index == 0 { low } else { Some(children[index - 1].max.as_slice()) };
                let (updated, changed) = self.remove_node(
                    IndexRoot { page: child.page, level: *level - 1, records: child.records },
                    key,
                    batch,
                    lower,
                    Some(&child.max),
                )?;
                if !changed {
                    return Ok((vec![unchanged], false));
                }
                children.splice(index..=index, updated);
                if children.is_empty() {
                    Self::discard(root, batch);
                    return Ok((Vec::new(), true));
                }
                if children.len() > 1 {
                    self.rebalance(children, *level - 1, index.min(children.len() - 1), batch, low)?;
                }
            }
        }
        Ok((self.stage(node, batch, reuse, false)?, true))
    }
    fn rebalance(
        &self,
        children: &mut Vec<Child>,
        level: u8,
        index: usize,
        batch: &mut Batch,
        low: Option<&[u8]>,
    ) -> Result<()> {
        let lower = if index == 0 { low } else { Some(children[index - 1].max.as_slice()) };
        let size = self
            .load_ref(
                IndexRoot { page: children[index].page, level, records: children[index].records },
                batch,
                lower,
                Some(&children[index].max),
            )?
            .encoded_len();
        if size >= PAYLOAD_SIZE / 2 {
            return Ok(());
        }
        let left = if index == 0 { 0 } else { index - 1 };
        let lower = if left == 0 { low } else { Some(children[left - 1].max.as_slice()) };
        let left_root = IndexRoot { page: children[left].page, level, records: children[left].records };
        let right_root = IndexRoot { page: children[left + 1].page, level, records: children[left + 1].records };
        let a = self.load(left_root, batch, lower, Some(&children[left].max))?;
        let b = self.load(right_root, batch, Some(&children[left].max), Some(&children[left + 1].max))?;
        let reuse = Self::draft_id(Some(left_root), batch);
        Self::discard(right_root, batch);
        let joined = match (a, b) {
            (Node::Leaf(mut a), Node::Leaf(b)) => {
                a.extend(b);
                Node::Leaf(a)
            }
            (Node::Branch(level, mut a), Node::Branch(other, b)) if level == other => {
                a.extend(b);
                Node::Branch(level, a)
            }
            _ => return Err(corrupt()),
        };
        children.splice(left..=left + 1, self.stage(joined, batch, reuse, false)?);
        Ok(())
    }

    /// The records whose keys lie in `start..end` (`end` `None`: to the last key), in key
    /// order, at most `limit` per call with `limit` in `1..=1000`. Pass [`ScanPage::next`] as
    /// `cursor` with the same `root`, `start` and `end` to continue. Errors:
    /// [`Error::RequestTooLarge`] for a `limit` outside its range, a bound over 288 bytes or
    /// `end <= start`; [`Error::StaleVersion`] when `cursor` was produced for another root or
    /// range; the read errors of [`Index::get`].
    pub fn scan(
        &self,
        root: Option<IndexRoot>,
        start: &[u8],
        end: Option<&[u8]>,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<ScanPage> {
        self.scan_staged(root, start, end, cursor, limit, &Batch::new())
    }

    /// [`Index::scan`] through `batch`: pages staged by earlier updates of the same batch are
    /// read from it, so a long operation can query the roots it is building.
    pub fn scan_staged(
        &self,
        root: Option<IndexRoot>,
        start: &[u8],
        end: Option<&[u8]>,
        cursor: Option<&Cursor>,
        limit: usize,
        batch: &Batch,
    ) -> Result<ScanPage> {
        if limit == 0 || limit > 1000 || start.len() > MAX_KEY || end.is_some_and(|e| e.len() > MAX_KEY || e <= start) {
            return Err(Error::RequestTooLarge);
        }
        if let Some(cursor) = cursor
            && (cursor.root != root || cursor.start != start || cursor.end.as_deref() != end)
        {
            return Err(Error::StaleVersion);
        }
        let mut records = Vec::with_capacity(limit + 1);
        if let Some(root) = root {
            self.scan_node(
                root,
                None,
                None,
                &Query { start, end, after: cursor.map(|c| c.after.as_slice()), limit: limit + 1 },
                &mut records,
                batch,
            )?;
        }
        let next = if records.len() > limit {
            records.truncate(limit);
            Some(Cursor {
                root,
                start: start.to_vec(),
                end: end.map(<[u8]>::to_vec),
                after: records.last().expect("nonempty").0.clone(),
            })
        } else {
            None
        };
        Ok(ScanPage { records, next })
    }
    fn scan_node(
        &self,
        root: IndexRoot,
        low: Option<&[u8]>,
        high: Option<&[u8]>,
        query: &Query<'_>,
        records: &mut Vec<Record>,
        batch: &Batch,
    ) -> Result<()> {
        match self.load(root, batch, low, high)? {
            Node::Leaf(items) => {
                for item in items {
                    if item.0.as_slice() < query.start || query.after.is_some_and(|a| item.0.as_slice() <= a) {
                        continue;
                    }
                    if query.end.is_some_and(|e| item.0.as_slice() >= e) {
                        break;
                    }
                    records.push(item);
                    if records.len() == query.limit {
                        break;
                    }
                }
            }
            Node::Branch(level, children) => {
                let mut lower = low;
                let mut selected = Vec::new();
                for child in &children {
                    if query.end.is_some_and(|end| lower.is_some_and(|bound| bound >= end)) {
                        break;
                    }
                    if child.max.as_slice() >= query.start
                        && !query.after.is_some_and(|after| child.max.as_slice() <= after)
                    {
                        selected.push((child, lower));
                    }
                    lower = Some(&child.max);
                }
                if level == 1 {
                    let mut offset = 0;
                    while offset < selected.len() && records.len() < query.limit {
                        // Authenticated subtree counts avoid unbounded speculative reads.
                        // A seek may filter part of the first leaf: read it before sizing the rest.
                        let first_is_partial = offset == 0 && (!query.start.is_empty() || query.after.is_some());
                        let mut count = 0;
                        let mut capacity = 0u64;
                        let needed = (query.limit - records.len()) as u64;
                        for (child, _) in &selected[offset..] {
                            count += 1;
                            capacity = capacity.saturating_add(child.records);
                            if first_is_partial || capacity >= needed || count == crate::io::PARALLELISM {
                                break;
                            }
                        }
                        let window = &selected[offset..offset + count];
                        let fetched = crate::io::map(window, |(child, lower)| {
                            let root = IndexRoot { page: child.page, level: 0, records: child.records };
                            self.load(root, batch, *lower, Some(&child.max))
                        });
                        for result in fetched {
                            // Speculative failures outside the returned page must not poison an
                            // already completed query; fetched pages in the query are never skipped.
                            if records.len() == query.limit {
                                break;
                            }
                            let Node::Leaf(items) = result? else {
                                return Err(corrupt());
                            };
                            for item in items {
                                if item.0.as_slice() < query.start
                                    || query.after.is_some_and(|after| item.0.as_slice() <= after)
                                {
                                    continue;
                                }
                                if query.end.is_some_and(|end| item.0.as_slice() >= end) {
                                    break;
                                }
                                records.push(item);
                                if records.len() == query.limit {
                                    break;
                                }
                            }
                        }
                        offset += count;
                    }
                } else {
                    for (child, lower) in selected {
                        self.scan_node(
                            IndexRoot { page: child.page, level: level - 1, records: child.records },
                            lower,
                            Some(&child.max),
                            query,
                            records,
                            batch,
                        )?;
                        if records.len() == query.limit {
                            break;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Keys whose values differ between two trees (present in one only, or with different
    /// values), in key order. Each tree is a set of records, and the changed keys are those of
    /// their symmetric difference. The trees are expanded level by level, highest first; at
    /// each level a page both sides reach holds the same records on both, so it is dropped from
    /// both without being read. The pages left at a level are read in parallel: comparing two
    /// trees that share pages (views derived from a common ancestor) costs reads in proportion
    /// to what changed and round trips in proportion to the height, not to their size.
    /// Each side is read through its own batch (drafts of an unpublished view).
    pub fn diff(
        &self,
        a: Option<IndexRoot>,
        a_batch: &Batch,
        b: Option<IndexRoot>,
        b_batch: &Batch,
    ) -> Result<Vec<Vec<u8>>> {
        type Item = (IndexRoot, Option<Vec<u8>>, Option<Vec<u8>>);
        let batches = [a_batch, b_batch];
        let mut sides: [Vec<Item>; 2] = [
            a.map(|root| (root, None, None)).into_iter().collect(),
            b.map(|root| (root, None, None)).into_iter().collect(),
        ];
        let mut found: [BTreeMap<Vec<u8>, Vec<u8>>; 2] = [BTreeMap::new(), BTreeMap::new()];
        while let Some(level) = sides.iter().flatten().map(|item| item.0.level).max() {
            // Pages both sides reach at this level: identical records, dropped from both.
            let mut shared: HashMap<PageRef, usize> = HashMap::new();
            for item in sides[1].iter().filter(|item| item.0.level == level) {
                *shared.entry(item.0.page).or_default() += 1;
            }
            let mut dropped: HashMap<PageRef, usize> = HashMap::new();
            sides[0].retain(|item| match shared.get_mut(&item.0.page) {
                Some(count) if item.0.level == level && *count > 0 => {
                    *count -= 1;
                    *dropped.entry(item.0.page).or_default() += 1;
                    false
                }
                _ => true,
            });
            sides[1].retain(|item| match dropped.get_mut(&item.0.page) {
                Some(count) if item.0.level == level && *count > 0 => {
                    *count -= 1;
                    false
                }
                _ => true,
            });
            // Both sides' pages at this level in one parallel round.
            let mut now: Vec<(usize, Item)> = Vec::new();
            for (side, items) in sides.iter_mut().enumerate() {
                let (current, later): (Vec<Item>, Vec<Item>) = items.drain(..).partition(|item| item.0.level == level);
                *items = later;
                now.extend(current.into_iter().map(|item| (side, item)));
            }
            let nodes = crate::io::map(&now, |(side, (root, low, high))| {
                self.load(*root, batches[*side], low.as_deref(), high.as_deref())
            });
            for ((side, (_, low, _)), node) in now.into_iter().zip(nodes) {
                match node? {
                    Node::Leaf(leaf) => found[side].extend(leaf),
                    Node::Branch(level, children) => {
                        let mut lower = low;
                        for child in children {
                            let root = IndexRoot { page: child.page, level: level - 1, records: child.records };
                            sides[side].push((root, lower.replace(child.max.clone()), Some(child.max)));
                        }
                    }
                }
            }
        }
        let [left, right] = found;
        let mut keys: Vec<Vec<u8>> = left
            .iter()
            .filter(|(key, value)| right.get(*key) != Some(value))
            .map(|(key, _)| key.clone())
            .chain(right.keys().filter(|key| !left.contains_key(*key)).cloned())
            .collect();
        keys.sort();
        Ok(keys)
    }

    /// Every page of the tree at `root`, read level by level (each level in one parallel
    /// round); the leaves' records go to `leaves` in key order. For maintenance, which must
    /// know every page a view reaches. See [`Index::walk_map`].
    pub fn walk(&self, root: Option<IndexRoot>, leaves: impl FnMut(Vec<Record>) -> Result<()>) -> Result<Vec<PageRef>> {
        self.walk_in(root, &Batch::new(), leaves)
    }

    /// [`Index::walk`] through `batch`, whose drafts it reads as they are.
    pub fn walk_in(
        &self,
        root: Option<IndexRoot>,
        batch: &Batch,
        mut leaves: impl FnMut(Vec<Record>) -> Result<()>,
    ) -> Result<Vec<PageRef>> {
        let (pages, records) = self.walk_map_in(root, batch, Ok)?;
        for records in records {
            leaves(records)?;
        }
        Ok(pages)
    }

    /// [`Index::walk`] with `map` applied to each leaf's records on the worker that read the
    /// leaf (decoding in parallel what the caller needs), results in key order. A full walk
    /// reads pages without filling the page or node caches, so it does not push out what a
    /// session uses (the page cache in docs/FORMAT.md).
    pub fn walk_map<T: Send>(
        &self,
        root: Option<IndexRoot>,
        map: impl Fn(Vec<Record>) -> Result<T> + Sync,
    ) -> Result<(Vec<PageRef>, Vec<T>)> {
        self.walk_map_in(root, &Batch::new(), map)
    }

    /// [`Index::walk_map`] through `batch`: a view whose merge is not published yet keeps
    /// part of its tree as drafts there, and walking its roots without them fails with
    /// `Corrupt`.
    pub fn walk_map_in<T: Send>(
        &self,
        root: Option<IndexRoot>,
        batch: &Batch,
        map: impl Fn(Vec<Record>) -> Result<T> + Sync,
    ) -> Result<(Vec<PageRef>, Vec<T>)> {
        enum Visit<T> {
            Leaf(T),
            Branch(u8, Vec<Child>),
        }
        let mut pages = Vec::new();
        let mut out = Vec::new();
        let mut level: Vec<Bounded> = root.map(|root| (root, None, None)).into_iter().collect();
        while !level.is_empty() {
            let nodes = crate::io::map(&level, |(root, low, high)| -> Result<Visit<T>> {
                match self.walk_node(*root, batch, low.as_deref(), high.as_deref())? {
                    Node::Leaf(records) => Ok(Visit::Leaf(map(records)?)),
                    Node::Branch(level, children) => Ok(Visit::Branch(level, children)),
                }
            });
            let mut next = Vec::new();
            for ((root, low, _), node) in level.into_iter().zip(nodes) {
                pages.push(root.page);
                match node? {
                    Visit::Leaf(mapped) => out.push(mapped),
                    Visit::Branch(level, children) => {
                        let mut lower = low;
                        for child in children {
                            let root = IndexRoot { page: child.page, level: level - 1, records: child.records };
                            next.push((root, lower.replace(child.max.clone()), Some(child.max)));
                        }
                    }
                }
            }
            level = next;
        }
        Ok((pages, out))
    }

    /// The node `root` names, for a full walk: a cached decoded node is used, a page is read
    /// without filling the caches ([`crate::ObjectStore::scan_page`]) and its node not kept.
    fn walk_node(&self, root: IndexRoot, batch: &Batch, low: Option<&[u8]>, high: Option<&[u8]>) -> Result<Node> {
        if root.level > MAX_HEIGHT {
            return Err(corrupt());
        }
        if let Some(node) = batch.draft(root.page.id) {
            return Ok(node.clone());
        }
        if let Some(nodes) = self.nodes
            && let Some(node) = nodes.get(root.page)
        {
            return Ok((*node).clone());
        }
        let (kind, bytes) = batch.read_with(self.context, self.store, root.page, true)?;
        Self::decode(root, kind, &bytes, low, high)
    }

    /// Reads, level by level and in parallel across all `trees`, every page on the paths from
    /// each root to its keys, so the lookups and scans that follow find them in the page cache
    /// instead of making one round trip per page. A scan of a range is prefetched with its
    /// start key (the leaf it starts in); a key past the end of a tree, with the path an
    /// insertion of it takes. Draft pages need no reading.
    pub fn prefetch(&self, trees: &[Prefetch<'_>]) -> Result<()> {
        type Item = (usize, IndexRoot, Option<Vec<u8>>, Option<Vec<u8>>, std::ops::Range<usize>);
        let keys: Vec<Vec<Vec<u8>>> = trees
            .iter()
            .map(|(_, _, keys)| {
                let mut keys = keys.clone();
                keys.sort();
                keys.dedup();
                keys
            })
            .collect();
        let mut frontier: Vec<Item> = trees
            .iter()
            .enumerate()
            .filter_map(|(tree, (root, ..))| root.map(|root| (tree, root, None, None, 0..keys[tree].len())))
            .filter(|item| !item.4.is_empty())
            .collect();
        while !frontier.is_empty() {
            let nodes = crate::io::map(&frontier, |(tree, root, low, high, _)| {
                self.load(*root, trees[*tree].1, low.as_deref(), high.as_deref())
            });
            let mut next = Vec::new();
            for ((tree, _, low, _, range), node) in frontier.into_iter().zip(nodes) {
                let Node::Branch(level, children) = node? else { continue };
                let keys = &keys[tree];
                let mut lower = low;
                let mut start = range.start;
                let last = children.len() - 1;
                for (i, child) in children.into_iter().enumerate() {
                    if start == range.end {
                        break;
                    }
                    // Keys past every child's maximum belong to the last child (where an
                    // insertion goes).
                    let end = if i == last {
                        range.end
                    } else {
                        start + keys[start..range.end].partition_point(|key| key.as_slice() <= child.max.as_slice())
                    };
                    let root = IndexRoot { page: child.page, level: level - 1, records: child.records };
                    if end > start {
                        next.push((tree, root, lower.clone(), Some(child.max.clone()), start..end));
                    }
                    lower = Some(child.max);
                    start = end;
                }
            }
            frontier = next;
        }
        Ok(())
    }

    /// Streaming sorted construction. The sink must journal each allocation before uploading it.
    /// This does not publish a commit; callers must not expose an unfinished root.
    pub fn build_sorted(
        &self,
        records: impl IntoIterator<Item = Record>,
        mut sink: impl FnMut(SealedPage) -> Result<()>,
    ) -> Result<Option<IndexRoot>> {
        let mut leaf = Node::Leaf(Vec::new());
        let mut levels: Vec<Vec<Child>> = Vec::new();
        let mut previous: Option<Vec<u8>> = None;
        for (key, value) in records {
            valid_record(&key, &value)?;
            if previous.as_ref().is_some_and(|p| p >= &key) {
                return Err(corrupt());
            }
            previous = Some(key.clone());
            let Node::Leaf(items) = &mut leaf else { unreachable!() };
            items.push((key, value));
            if leaf.encoded_len() > PAYLOAD_SIZE {
                let Node::Leaf(items) = &mut leaf else { unreachable!() };
                let last = items.pop().expect("just pushed");
                let full = std::mem::replace(&mut leaf, Node::Leaf(vec![last]));
                let child = self.emit(full, &mut sink)?;
                self.add_level(&mut levels, 0, child, &mut sink)?;
            }
        }
        if leaf.len() == 0 {
            return Ok(None);
        }
        let child = self.emit(leaf, &mut sink)?;
        self.add_level(&mut levels, 0, child, &mut sink)?;
        for level in 0..=MAX_HEIGHT as usize {
            if level >= levels.len() {
                return Err(corrupt());
            }
            if levels[level].is_empty() {
                continue;
            }
            let upper_empty = levels[level + 1..].iter().all(Vec::is_empty);
            if upper_empty && levels[level].len() == 1 {
                return Ok(Some(IndexRoot {
                    page: levels[level][0].page,
                    level: level as u8,
                    records: levels[level][0].records,
                }));
            }
            let children = std::mem::take(&mut levels[level]);
            let child = self.emit(Node::Branch(level as u8 + 1, children), &mut sink)?;
            self.add_level(&mut levels, level + 1, child, &mut sink)?;
        }
        Err(Error::RequestTooLarge)
    }
    fn emit(&self, node: Node, sink: &mut impl FnMut(SealedPage) -> Result<()>) -> Result<Child> {
        if node.level() > MAX_HEIGHT {
            return Err(Error::RequestTooLarge);
        }
        let (kind, bytes) = node.encode();
        let page = self.context.seal(kind, &bytes)?;
        let child = Child { max: node.max().to_vec(), page: page.reference, records: node.records()? };
        sink(page)?;
        Ok(child)
    }
    fn add_level(
        &self,
        levels: &mut Vec<Vec<Child>>,
        level: usize,
        child: Child,
        sink: &mut impl FnMut(SealedPage) -> Result<()>,
    ) -> Result<()> {
        if level > MAX_HEIGHT as usize {
            return Err(Error::RequestTooLarge);
        }
        if levels.len() <= level {
            levels.resize_with(level + 1, Vec::new);
        }
        levels[level].push(child);
        let node = Node::Branch(level as u8 + 1, levels[level].clone());
        if node.encoded_len() > PAYLOAD_SIZE {
            let last = levels[level].pop().expect("just pushed");
            let full = Node::Branch(level as u8 + 1, std::mem::replace(&mut levels[level], vec![last]));
            let child = self.emit(full, sink)?;
            self.add_level(levels, level + 1, child, sink)?;
        }
        Ok(())
    }
}
struct Query<'a> {
    start: &'a [u8],
    end: Option<&'a [u8]>,
    after: Option<&'a [u8]>,
    limit: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_a_draft_root_with_another_batch_is_an_error_not_a_dangling_reference() {
        use crate::{ManualClock, MemStore};
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"seal"));
        let store = MemStore::new(std::sync::Arc::new(ManualClock::new(0)));
        let index = Index::new(&context, &store);
        let mut batch = Batch::new();
        let root = index.insert(None, b"k", b"v", &mut batch).unwrap();
        assert_eq!(root.page.digest, [0; 32], "an edited root is a draft");
        assert!(index.seal(&[root], &mut Batch::new()).is_err(), "the draft is not in this batch");
        let sealed = index.seal(&[root], &mut batch).unwrap()[0];
        assert_ne!(sealed.page.digest, [0; 32]);
        assert_eq!(index.seal(&[sealed], &mut Batch::new()).unwrap()[0], sealed, "sealed roots pass through");
    }

    /// Leaves of a sealed root (pages reachable from it), counted from the batch.
    fn leaves(batch: &Batch) -> usize {
        batch.pages().count()
    }

    #[test]
    fn keys_added_in_order_fill_their_pages_and_keys_in_any_order_still_fit() {
        use crate::{ManualClock, MemStore};
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"fill"));
        let store = MemStore::new(std::sync::Arc::new(ManualClock::new(0)));
        let index = Index::new(&context, &store);
        // Children-like records: about 100 bytes each.
        let record = |n: u32| (format!("parent-{n:08}-name-of-a-photo.jpg").into_bytes(), vec![7u8; 60]);
        let count = 6_000u32;
        let bytes: usize = (0..count)
            .map(|n| {
                let (k, v) = record(n);
                4 + k.len() + v.len()
            })
            .sum();
        let minimum = bytes.div_ceil(PAYLOAD_SIZE);

        let mut batch = Batch::new();
        let mut root = None;
        for n in 0..count {
            let (key, value) = record(n);
            root = Some(index.insert(root, &key, &value, &mut batch).unwrap());
        }
        index.seal(&[root.unwrap()], &mut batch).unwrap();
        let in_order = leaves(&batch);
        // Full leaves plus a branch: at most one page more than the minimum and the branch.
        assert!(in_order <= minimum + 2, "in order: {in_order} pages for at least {minimum}");

        // Any order: halves stay balanced, so pages are at least half full.
        let mut batch = Batch::new();
        let mut root = None;
        for n in (0..count).map(|n| n * 7_919 % count) {
            let (key, value) = record(n);
            root = Some(index.insert(root, &key, &value, &mut batch).unwrap());
        }
        let root = index.seal(&[root.unwrap()], &mut batch).unwrap()[0];
        let shuffled = leaves(&batch);
        assert!(shuffled <= minimum * 2 + 2, "any order: {shuffled} pages for at least {minimum}");
        assert_eq!(root.records, count as u64);
    }

    #[test]
    fn values_made_shorter_merge_their_pages_back_to_at_least_half_full() {
        // Compacting deleted entries rewrites each record shorter; underfull pages must merge
        // on shrinking updates, not only on deletions.
        use crate::{ManualClock, MemStore};
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"shrink"));
        let store = MemStore::new(std::sync::Arc::new(ManualClock::new(0)));
        let index = Index::new(&context, &store);
        let key = |n: u32| format!("entry-{n:08}-part-00").into_bytes();
        let count = 6_000u32;
        let mut batch = Batch::new();
        let mut root = None;
        for n in 0..count {
            root = Some(index.insert(root, &key(n), &[1u8; 300], &mut batch).unwrap());
        }
        let small: usize = (0..count).map(|n| 4 + key(n).len() + 20).sum();
        let minimum = small.div_ceil(PAYLOAD_SIZE);
        for n in (0..count).map(|n| n * 7_919 % count) {
            root = Some(index.insert(root, &key(n), &[2u8; 20], &mut batch).unwrap());
        }
        let sealed = index.seal(&[root.unwrap()], &mut batch).unwrap()[0];
        let pages = leaves(&batch);
        assert!(pages <= minimum * 2 + 2, "{pages} pages for at least {minimum}");
        assert_eq!(sealed.records, count as u64);
        // Every record is still there, in order, with its new value.
        let mut seen = 0u32;
        let mut cursor = None;
        loop {
            let page = index.scan_staged(Some(sealed), b"", None, cursor.as_ref(), 1000, &batch).unwrap();
            for (k, v) in &page.records {
                assert_eq!(k, &key(seen));
                assert_eq!(v, &vec![2u8; 20]);
                seen += 1;
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, count);
    }

    #[test]
    fn diff_finds_exactly_the_changed_keys_and_skips_shared_subtrees() {
        use crate::{CountingStore, ManualClock, MemStore};
        use std::collections::BTreeMap;
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"diff"));
        let store =
            CountingStore::new(MemStore::new(std::sync::Arc::new(ManualClock::new(0))), std::time::Duration::ZERO);
        let index = Index::new(&context, &store);
        let upload = |batch: &Batch| {
            for page in batch.pages() {
                store.put(&page.reference.path(), &page.bytes).unwrap();
            }
        };
        let base = index
            .build_sorted((0..20_000u64).map(|n| (n.to_be_bytes().to_vec(), vec![1; 24])), |page| {
                store.put(&page.reference.path(), &page.bytes)
            })
            .unwrap();
        // Two lineages from the same base, each with a few changes.
        let mut expected = BTreeMap::new();
        let edit = |changes: &[(u64, Option<u8>)]| {
            let mut batch = Batch::new();
            let mut root = base;
            for (key, value) in changes {
                let key = key.to_be_bytes();
                root = match value {
                    Some(value) => Some(index.insert(root, &key, &[*value; 24], &mut batch).unwrap()),
                    None => index.remove(root, &key, &mut batch).unwrap(),
                };
            }
            let root = root.map(|root| index.seal(&[root], &mut batch).unwrap()[0]);
            upload(&batch);
            root
        };
        let left = edit(&[(5, Some(9)), (19_000, None), (30_000, Some(3))]);
        let right = edit(&[(5, Some(9)), (7_777, Some(4))]);
        for key in [19_000u64, 30_000, 7_777] {
            expected.insert(key.to_be_bytes().to_vec(), ());
        }
        store.reset();
        let changed = index.diff(left, &Batch::new(), right, &Batch::new()).unwrap();
        assert_eq!(changed, expected.into_keys().collect::<Vec<_>>(), "key 5 changed identically on both sides");
        assert!(store.counts().ranges < 40, "shared subtrees skipped: {:?}", store.counts());
        assert_eq!(index.diff(left, &Batch::new(), left, &Batch::new()).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(index.diff(None, &Batch::new(), None, &Batch::new()).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(index.diff(right, &Batch::new(), None, &Batch::new()).unwrap().len(), 20_000);
    }
    #[test]
    fn prefetch_reads_every_page_later_lookups_and_insertions_need() {
        use crate::{CountingStore, ManualClock, MemStore};
        use std::sync::Arc;
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"prefetch"));
        let counting =
            Arc::new(CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), std::time::Duration::ZERO));
        let cache = crate::cache::PageCache::new(counting.clone());
        let index = Index::new(&context, &cache);
        let root = index
            .build_sorted((0..20_000u64).map(|n| (n.to_be_bytes().to_vec(), vec![1; 24])), |page| {
                counting.put(&page.reference.path(), &page.bytes)
            })
            .unwrap();
        let key = |n: u64| n.to_be_bytes().to_vec();
        // A key in the middle, the first, and two past the end (appends take the last path).
        index.prefetch(&[(root, &Batch::new(), vec![key(12_345), key(0), key(50_000), key(20_000)])]).unwrap();
        let fetched = counting.counts();
        assert!(fetched.ranges + fetched.gets > 0);
        counting.reset();
        assert!(index.get(root, &key(12_345)).unwrap().is_some());
        assert!(index.get(root, &key(0)).unwrap().is_some());
        let mut batch = Batch::new();
        index.insert(root, &key(50_000), &[2; 24], &mut batch).unwrap();
        let counts = counting.counts();
        assert_eq!(counts.ranges + counts.gets, 0, "lookups after a prefetch read nothing: {counts:?}");
        // Nothing beyond the paths: a tree of this size has far more pages than were read.
        assert!(fetched.ranges + fetched.gets < 12, "{fetched:?}");
    }
    use crate::{Id, ManualClock, MemStore, crypto};
    use std::sync::Arc;
    #[test]
    fn authenticated_unsorted_overfull_wrong_level_and_cross_boundary_nodes_are_rejected() {
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"index"));
        let store = MemStore::new(Arc::new(ManualClock::new(0)));
        let index = Index::new(&context, &store);
        let put = |node: Node| {
            let (kind, bytes) = node.encode();
            let page = context.seal(kind, &bytes).unwrap();
            store.put(&page.reference.path(), &page.bytes).unwrap();
            IndexRoot { page: page.reference, level: node.level(), records: node.records().unwrap() }
        };
        let invalid = put(Node::Leaf(vec![(vec![2], vec![]), (vec![1], vec![])]));
        assert!(index.get(Some(invalid), &[1]).is_err());
        let bytes = ((MAX_LEAF_ITEMS + 1) as u16).to_be_bytes();
        let page = context.seal(1, &bytes).unwrap();
        store.put(&page.reference.path(), &page.bytes).unwrap();
        let invalid = IndexRoot { page: page.reference, level: 0, records: 1 };
        assert!(index.get(Some(invalid), &[1]).is_err());
        let leaf = put(Node::Leaf(vec![(vec![10], vec![])]));
        let invalid = put(Node::Branch(1, vec![Child { max: vec![20], page: leaf.page, records: leaf.records }]));
        assert!(index.get(Some(invalid), &[10]).is_err());
        let invalid = put(Node::Branch(2, vec![Child { max: vec![10], page: leaf.page, records: leaf.records }]));
        assert!(index.get(Some(invalid), &[10]).is_err());
        let left = put(Node::Leaf(vec![(vec![10], vec![])]));
        let right = put(Node::Leaf(vec![(vec![5], vec![]), (vec![20], vec![])]));
        let invalid = put(Node::Branch(
            1,
            vec![
                Child { max: vec![10], page: left.page, records: left.records },
                Child { max: vec![20], page: right.page, records: right.records },
            ],
        ));
        assert!(index.scan(Some(invalid), &[], None, None, 100).is_err());
    }
}
