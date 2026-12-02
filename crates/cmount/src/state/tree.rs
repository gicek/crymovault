//! The mounted POSIX tree ([`Tree`]): nodes, attributes, hard links, `._` sidecar pairing, and
//! the operations the NFS procedures map to.

#[cfg(test)]
use super::ATTR_CALLS;
use super::COMMIT_BYTES;
use super::data::{COMPACT_PIECE, DataFile, INLINE_SIDECAR_MAX, InlinePool};
use super::dirty::{Body, Dirty, Span};
use super::journal::{Journal, JournalSeal, Op};
use crate::{Fail, name, parent};
use crymovault::crypto::Key;
use crymovault::{Id, Kind, Vault};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::Ordering;

use std::time::{SystemTime, UNIX_EPOCH};

/// A file that is neither regular, directory nor symlink: a fifo, a socket or a device node,
/// stored in the vault as an entry of that kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Special {
    /// A named pipe.
    Fifo,
    /// A Unix domain socket.
    Socket,
    /// A block device node.
    Block,
    /// A character device node.
    Char,
}

/// The POSIX attributes of an entry in this mount: its stable file id here, owner, the three
/// times in nanoseconds, device number, and the bookkeeping for exclusive creation and idle
/// commits. The vault stores the attributes; the file id and bookkeeping are the
/// mount's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Posix {
    pub fileid: u64,
    pub uid: u32,
    pub gid: u32,
    pub atime_ns: i64,
    /// Nanoseconds; the millisecond part is what `mtime` holds for the vault.
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub rdev: u64,
    /// The verifier of an exclusive create, so a retransmitted CREATE answers the same.
    pub create_verf: Option<u64>,
    /// When content last changed (milliseconds); idle commit looks at it.
    pub last_write_ms: i64,
}

impl Posix {
    fn at(mtime_ms: i64) -> Posix {
        let ns = mtime_ms.saturating_mul(1_000_000);
        Posix {
            fileid: 0,
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
            atime_ns: ns,
            mtime_ns: ns,
            ctime_ns: ns,
            rdev: 0,
            create_verf: None,
            last_write_ms: mtime_ms,
        }
    }
}

#[derive(Clone)]
pub(super) struct Node {
    pub(super) is_dir: bool,
    pub(super) vault_id: Option<Id>,
    pub(super) incomplete: bool,
    /// Milliseconds since the epoch (the vault's unit; `posix.mtime_ns` carries the rest).
    pub(super) mtime: i64,
    pub(super) body: Body,
    /// Permission bits shown: the vault's, or what chmod set.
    pub(super) mode: Option<u16>,
    /// Bits set by chmod in this mount, pushed on the next sync.
    pub(super) set_mode: Option<u16>,
    /// A time set by utimes (milliseconds), pushed on the next sync.
    pub(super) set_mtime: Option<u64>,
    /// An access time set by utimes (nanoseconds) and an owner set by chown, pushed on the
    /// next sync.
    pub(super) set_atime: Option<u64>,
    pub(super) set_owner: Option<(u32, u32)>,
    pub(super) posix: Posix,
}

impl Node {
    /// Attributes set through the mount that the vault does not have yet.
    pub(super) fn has_pending_attrs(&self) -> bool {
        self.set_mode.is_some() || self.set_mtime.is_some() || self.set_atime.is_some() || self.set_owner.is_some()
    }

    pub(super) fn clear_pending_attrs(&mut self) {
        self.set_mode = None;
        self.set_mtime = None;
        self.set_atime = None;
        self.set_owner = None;
    }

    fn dir(vault_id: Option<Id>, mtime: i64) -> Node {
        Node {
            is_dir: true,
            vault_id,
            incomplete: false,
            mtime,
            body: Body::Dir,
            mode: None,
            set_mode: None,
            set_mtime: None,
            set_atime: None,
            set_owner: None,
            posix: Posix::at(mtime),
        }
    }

    fn file(vault_id: Option<Id>, incomplete: bool, mtime: i64, body: Body) -> Node {
        Node {
            is_dir: false,
            vault_id,
            incomplete,
            mtime,
            body,
            mode: None,
            set_mode: None,
            set_mtime: None,
            set_atime: None,
            set_owner: None,
            posix: Posix::at(mtime),
        }
    }

    /// The content changed now: a time set by utimes before this no longer applies, so the
    /// write time is what the vault shows after the sync.
    pub(super) fn touch(&mut self) {
        let ns = now_ns();
        self.mtime = ns / 1_000_000;
        self.set_mtime = None;
        self.posix.mtime_ns = ns;
        self.posix.ctime_ns = ns;
        self.posix.last_write_ms = self.mtime;
    }

    /// Metadata changed now.
    fn touch_ctime(&mut self) {
        self.posix.ctime_ns = now_ns();
    }

    fn special(&self) -> Option<Special> {
        match self.body {
            Body::Special(kind) => Some(kind),
            _ => None,
        }
    }

    pub(super) fn size(&self) -> u64 {
        match &self.body {
            Body::Dir => 0,
            Body::Clean { size } => *size,
            Body::Dirty(dirty) => dirty.len,
            Body::Link(target) => target.len() as u64,
            Body::Special(_) => 0,
        }
    }

    pub(super) fn kind(&self) -> Kind {
        match self.body {
            Body::Dir => Kind::Dir,
            Body::Link(_) => Kind::Symlink,
            _ => Kind::File,
        }
    }
}

/// What `getattr` reports for one path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    /// The vault's kind; a special file reports `File` here and its kind in `special`.
    pub kind: Kind,
    /// The kind of a fifo, socket or device node; `None` for a regular file, directory or
    /// symlink.
    pub special: Option<Special>,
    /// Bytes: the content length of a file, the target's length for a symlink, 0 for a
    /// directory or special file.
    pub size: u64,
    /// Milliseconds since the epoch.
    pub mtime_ms: i64,
    /// `None`: the kind's default.
    pub mode: Option<u16>,
    /// The file id, stable for the life of this mount and carried in the NFS file handle;
    /// 1 for the root.
    pub fileid: u64,
    /// Names of this entry (hard links).
    pub nlink: u32,
    /// Owner user id.
    pub uid: u32,
    /// Owner group id.
    pub gid: u32,
    /// Access time, nanoseconds since the epoch.
    pub atime_ns: i64,
    /// Modification time, nanoseconds since the epoch.
    pub mtime_ns: i64,
    /// Change time, nanoseconds since the epoch.
    pub ctime_ns: i64,
    /// Device number of a device node; 0 for anything else.
    pub rdev: u64,
}

/// What a `setattr` may change at once; `None` leaves that one alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAttrs {
    /// The new size in bytes (a truncation, or an extension with zeros).
    pub size: Option<u64>,
    /// The new permission bits.
    pub mode: Option<u16>,
    /// The new owner user id.
    pub uid: Option<u32>,
    /// The new owner group id.
    pub gid: Option<u32>,
    /// The new access time.
    pub atime: Option<TimeSet>,
    /// The new modification time.
    pub mtime: Option<TimeSet>,
}

/// A time a `setattr` sets: the server's clock, or an instant the client gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeSet {
    /// The server's current time.
    Now,
    /// Nanoseconds since the epoch.
    At(i64),
}

#[derive(Default)]
pub struct Tree {
    /// Paths with a recorded upload that must settle before another mutation.
    pub(super) pending_batch: Vec<String>,
    pub(super) stranded_streams: Vec<String>,
    pub(super) nodes: BTreeMap<String, Node>,
    /// When the root's entries last changed (milliseconds); the vault keeps no time for the root.
    pub(super) root_mtime: i64,
    /// Vault entries unlinked, rmdir'd or renamed over in this mount: the only entries the
    /// sync deletes. Anything else in the vault that the tree does not show is left alone.
    pub(super) removed: Vec<Id>,
    /// Hard links: an alias path → the path in `nodes` that holds the entry; made in the vault
    /// as alias entries at the next sync.
    pub(super) links: BTreeMap<String, String>,
    /// The hard links the vault already has, by alias path: renamed and deleted
    /// with their entry; the others are created at the next sync.
    pub(super) link_ids: BTreeMap<String, Id>,
    /// `fileid` → the path in `nodes`.
    pub(super) by_id: HashMap<u64, String>,
    pub(super) next_fileid: u64,
    /// When any file was last written (milliseconds): the idle checkpoint waits for writes to
    /// stop without scanning the nodes ([`Session::checkpoint_idle`]).
    pub(super) latest_write_ms: i64,
    /// Inline sidecar contents, by content ([`Dirty::inline`]).
    pub(super) inline: InlinePool,
    /// Where the pending bytes are; `None` until [`Tree::ensure_data_file`] (a tree loaded from
    /// the vault alone cannot take writes).
    pub(super) cache: Option<DataFile>,
    /// The random identifier the data file's key is derived from ([`DataFile`]); a new one
    /// for every tree and every rewritten data file.
    pub(super) data_scope: Id,
    /// The nonce of the last snapshot written or loaded (`None` before the first), from which
    /// the journal's key is derived.
    pub(super) journal_nonce: Option<[u8; 24]>,
    /// The operation journal since the last snapshot ([`Journal`]); opened on the first
    /// change after a snapshot, once [`Tree::attach_journal`] told the tree where.
    pub(super) journal: Option<Journal>,
    pub(super) journal_seal: Option<JournalSeal>,
    pub(super) anchor: Option<crymovault::MountCacheAnchor>,
    pub(super) receipt: [u8; 32],
    pub(super) directory_sync_pending: bool,
    pub(super) confirmed_end: u64,
    /// The generation the next journal gets (the snapshot that starts it names it).
    pub(super) journal_generation: u64,
    pub(super) journal_at: Option<(PathBuf, Key, Id)>,
}

impl Tree {
    pub fn load(vault: &Vault) -> Result<Tree, Fail> {
        let mut tree = Tree { data_scope: Id::random(), anchor: Some(vault.mount_cache_anchor()), ..Tree::default() };
        let mut aliases = Vec::new();
        load_dir(vault, Id::ROOT, "", &mut tree, &mut aliases)?;
        // Hard links become names of the holder's node; one whose holder is gone (deleted
        // elsewhere) is an empty file of its own until written.
        for (alias, holder, id) in aliases {
            match tree.nodes.iter().find(|(_, node)| node.vault_id == Some(holder)).map(|(path, _)| path.clone()) {
                Some(target) => {
                    tree.links.insert(alias.clone(), target);
                    tree.link_ids.insert(alias, id);
                }
                None => {
                    tree.insert_node(alias, Node::file(Some(id), false, now(), Body::Clean { size: 0 }));
                }
            }
        }
        tree.root_mtime =
            tree.nodes.iter().filter(|(path, _)| !path.contains('/')).map(|(_, n)| n.mtime).max().unwrap_or(0);
        tree.reindex();
        Ok(tree)
    }

    /// Adds `node` at `path`, giving it a fileid when it has none.
    fn insert_node(&mut self, path: String, mut node: Node) {
        if node.posix.fileid == 0 || self.by_id.contains_key(&node.posix.fileid) {
            node.posix.fileid = self.fresh_fileid();
        }
        self.by_id.insert(node.posix.fileid, path.clone());
        self.nodes.insert(path, node);
    }

    fn remove_node(&mut self, path: &str) -> Option<Node> {
        let node = self.nodes.remove(path)?;
        self.by_id.remove(&node.posix.fileid);
        Some(node)
    }

    fn fresh_fileid(&mut self) -> u64 {
        // 1 is the root.
        self.next_fileid = self.next_fileid.max(3);
        let id = self.next_fileid;
        self.next_fileid += 1;
        id
    }

    /// Rebuilds the fileid index; entries without an id (or with a clashing one) get fresh ids.
    pub(super) fn reindex(&mut self) {
        self.by_id.clear();
        let mut taken = HashSet::new();
        let mut assign = Vec::new();
        for (path, node) in &self.nodes {
            let id = node.posix.fileid;
            if id <= 1 || !taken.insert(id) {
                assign.push(path.clone());
            } else {
                self.by_id.insert(id, path.clone());
                self.next_fileid = self.next_fileid.max(id + 1);
            }
        }
        for path in assign {
            let id = self.fresh_fileid();
            if let Some(node) = self.nodes.get_mut(&path) {
                node.posix.fileid = id;
            }
            self.by_id.insert(id, path);
        }
        let nodes = &self.nodes;
        self.links.retain(|_, target| nodes.contains_key(target));
        let links = &self.links;
        self.link_ids.retain(|alias, _| links.contains_key(alias));
    }

    /// Drops a hard link's name; one the vault has is recorded for deletion at the next sync.
    fn drop_link(&mut self, alias: &str) {
        self.links.remove(alias);
        if let Some(id) = self.link_ids.remove(alias) {
            self.removed.push(id);
        }
    }

    /// The path that holds the entry `path` names: itself, or the target of a hard link.
    pub fn canonical(&self, path: &str) -> String {
        self.links.get(path).cloned().unwrap_or_else(|| path.to_string())
    }

    /// The path a hard link at `path` is another name of, if it is one.
    pub fn link_target(&self, path: &str) -> Option<String> {
        self.links.get(path).cloned()
    }

    /// The path of the entry with this fileid (1 is the root).
    pub fn path_of(&self, fileid: u64) -> Option<String> {
        if fileid == 1 {
            return Some(String::new());
        }
        self.by_id.get(&fileid).cloned()
    }

    fn nlink(&self, canonical: &str) -> u32 {
        1 + self.links.values().filter(|target| target.as_str() == canonical).count() as u32
    }

    /// The AppleDouble file macOS keeps beside `path` for its extended attributes.
    fn sidecar(path: &str) -> Option<String> {
        let name = name(path);
        if name.starts_with("._") || path.is_empty() {
            return None;
        }
        let dir = parent(path);
        Some(if dir.is_empty() { format!("._{name}") } else { format!("{dir}/._{name}") })
    }

    /// An entry of the root came or went.
    fn root_changed(&mut self, path: &str) {
        if !path.contains('/') {
            self.root_mtime = now();
        }
    }

    #[cfg(test)]
    pub fn lookup(&self, path: &str) -> Result<(bool, u64, i64), Fail> {
        if path.is_empty() {
            return Ok((true, 0, 0));
        }
        let node = self.nodes.get(&self.canonical(path)).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        Ok((node.is_dir, node.size(), node.mtime))
    }

    pub fn attr(&self, path: &str) -> Result<Attr, Fail> {
        #[cfg(test)]
        ATTR_CALLS.fetch_add(1, Ordering::Relaxed);
        if path.is_empty() {
            let ns = self.root_mtime.saturating_mul(1_000_000);
            return Ok(Attr {
                kind: Kind::Dir,
                special: None,
                size: 0,
                mtime_ms: self.root_mtime,
                mode: None,
                fileid: 1,
                nlink: 2,
                uid: rustix::process::getuid().as_raw(),
                gid: rustix::process::getgid().as_raw(),
                atime_ns: ns,
                mtime_ns: ns,
                ctime_ns: ns,
                rdev: 0,
            });
        }
        let canonical = self.canonical(path);
        let node = self.nodes.get(&canonical).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        Ok(Attr {
            kind: node.kind(),
            special: node.special(),
            size: node.size(),
            mtime_ms: node.mtime,
            mode: node.mode,
            fileid: node.posix.fileid,
            nlink: if node.is_dir { 2 } else { self.nlink(&canonical) },
            uid: node.posix.uid,
            gid: node.posix.gid,
            atime_ns: node.posix.atime_ns,
            mtime_ns: node.posix.mtime_ns,
            ctime_ns: node.posix.ctime_ns,
            rdev: node.posix.rdev,
        })
    }

    pub fn symlink(&mut self, path: &str, target: &str) -> Result<(), Fail> {
        if path.is_empty() || self.nodes.contains_key(path) || self.links.contains_key(path) {
            return Err(Fail::Os(rustix::io::Errno::EXIST));
        }
        if target.is_empty() || target.contains('\0') {
            return Err(Fail::Os(rustix::io::Errno::INVAL));
        }
        if target.len() > crymovault::MAX_LINK {
            return Err(Fail::Os(rustix::io::Errno::NAMETOOLONG));
        }
        self.require_dir(parent(path))?;
        self.insert_node(path.to_string(), Node::file(None, false, now(), Body::Link(target.to_string())));
        self.root_changed(path);
        self.log(&Op::Symlink { path: path.to_string(), target: target.to_string() })
    }

    /// A fifo, socket or device node; created in the vault at the next sync.
    pub fn mknod(&mut self, path: &str, kind: Special, mode: u16, rdev: u64) -> Result<(), Fail> {
        if path.is_empty() || self.nodes.contains_key(path) || self.links.contains_key(path) {
            return Err(Fail::Os(rustix::io::Errno::EXIST));
        }
        self.require_dir(parent(path))?;
        let mut node = Node::file(None, false, now(), Body::Special(kind));
        node.mode = Some(mode & crymovault::MAX_MODE);
        node.set_mode = node.mode;
        node.posix.rdev = rdev;
        self.insert_node(path.to_string(), node);
        self.root_changed(path);
        self.log(&Op::Mknod { path: path.to_string(), kind, mode, rdev })
    }

    /// Another name for the file at `existing`. Directories cannot be linked.
    pub fn link(&mut self, existing: &str, path: &str) -> Result<(), Fail> {
        if path.is_empty() || existing.is_empty() {
            return Err(Fail::Os(rustix::io::Errno::INVAL));
        }
        if self.nodes.contains_key(path) || self.links.contains_key(path) {
            return Err(Fail::Os(rustix::io::Errno::EXIST));
        }
        let canonical = self.canonical(existing);
        let node = self.nodes.get(&canonical).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if node.is_dir {
            return Err(Fail::Os(rustix::io::Errno::PERM));
        }
        self.require_dir(parent(path))?;
        self.links.insert(path.to_string(), canonical.clone());
        if let Some(node) = self.nodes.get_mut(&canonical) {
            node.touch_ctime();
        }
        self.root_changed(path);
        self.log(&Op::Link { existing: existing.to_string(), path: path.to_string() })
    }

    /// `O_EXCL` creation: a retransmission with the same verifier is the same request.
    pub fn create_exclusive(&mut self, path: &str, verf: u64) -> Result<(), Fail> {
        if let Some(node) = self.nodes.get(&self.canonical(path)) {
            return if node.posix.create_verf == Some(verf) { Ok(()) } else { Err(Fail::Os(rustix::io::Errno::EXIST)) };
        }
        self.create_node(path)?;
        if let Some(node) = self.nodes.get_mut(path) {
            node.posix.create_verf = Some(verf);
        }
        self.log(&Op::CreateExclusive { path: path.to_string(), verf })
    }

    /// Owner and the two times, as `setattr` sets them; size and mode go through `truncate`
    /// and `chmod`.
    pub fn set_owner_and_times(&mut self, path: &str, attrs: &SetAttrs) -> Result<(), Fail> {
        if path.is_empty() {
            return Ok(());
        }
        let now = now_ns();
        // "Now" becomes an absolute time first, so the journal replays the same value.
        let resolve = |time: Option<TimeSet>| match time {
            Some(TimeSet::Now) => Some(TimeSet::At(now)),
            other => other,
        };
        let attrs = &SetAttrs { atime: resolve(attrs.atime), mtime: resolve(attrs.mtime), ..*attrs };
        let canonical = self.canonical(path);
        let node = self.nodes.get_mut(&canonical).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if let Some(uid) = attrs.uid {
            node.posix.uid = uid;
        }
        if let Some(gid) = attrs.gid {
            node.posix.gid = gid;
        }
        if attrs.uid.is_some() || attrs.gid.is_some() {
            node.set_owner = Some((node.posix.uid, node.posix.gid));
        }
        if let Some(atime) = attrs.atime {
            node.posix.atime_ns = match atime {
                TimeSet::Now => now,
                TimeSet::At(ns) => ns,
            };
            node.set_atime = Some(node.posix.atime_ns.max(0) as u64);
        }
        if let Some(mtime) = attrs.mtime {
            let ns = match mtime {
                TimeSet::Now => now,
                TimeSet::At(ns) => ns,
            };
            node.posix.mtime_ns = ns;
            node.mtime = ns.div_euclid(1_000_000);
            node.set_mtime = Some(node.mtime.max(0) as u64);
        }
        if attrs.uid.is_some() || attrs.gid.is_some() || attrs.atime.is_some() || attrs.mtime.is_some() {
            node.posix.ctime_ns = now;
        }
        self.log(&Op::SetOwnerAndTimes { path: path.to_string(), attrs: *attrs })
    }

    /// What idle commit commits: once the whole tree has been quiet for `quiet_ms`, every
    /// changed file without a hole; before that, only files nobody wrote to for
    /// [`IDLE_MAX_WAIT_MS`]. One batch for a whole folder copy, instead of a batch per tick.
    pub fn idle_files(&self, now_ms: i64, quiet_ms: i64, max_wait_ms: i64) -> Vec<String> {
        let changed =
            |node: &Node| matches!(&node.body, Body::Dirty(dirty) if dirty.differs_from_base() && !dirty.has_hole());
        let latest = self
            .nodes
            .iter()
            .filter(|(path, node)| !local_only(path, node) && changed(node))
            .map(|(_, node)| node.posix.last_write_ms)
            .max();
        let Some(latest) = latest else { return Vec::new() };
        let quiet = latest + quiet_ms <= now_ms;
        self.nodes
            .iter()
            .filter(|(path, node)| !local_only(path, node) && changed(node))
            .filter(|(_, node)| quiet || node.posix.last_write_ms + max_wait_ms <= now_ms)
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// Nothing waits to be committed (no changed file, no file with a hole) and no file was
    /// written for `quiet_ms`: maintenance may run without stalling a copy in progress.
    pub fn quiet(&self, now_ms: i64, quiet_ms: i64) -> bool {
        let mut latest = i64::MIN;
        for (path, node) in &self.nodes {
            if local_only(path, node) {
                continue;
            }
            if let Body::Dirty(dirty) = &node.body
                && (dirty.differs_from_base() || dirty.has_hole())
            {
                return false;
            }
            latest = latest.max(node.posix.last_write_ms);
        }
        latest.saturating_add(quiet_ms) <= now_ms
    }

    pub fn readlink(&self, path: &str) -> Result<String, Fail> {
        // A hard link to a symlink reads the holder's target.
        match self.nodes.get(&self.canonical(path)).map(|node| &node.body) {
            Some(Body::Link(target)) => Ok(target.clone()),
            Some(_) => Err(Fail::Os(rustix::io::Errno::INVAL)),
            None => Err(Fail::Os(rustix::io::Errno::NOENT)),
        }
    }

    /// The mount root's mode is not stored.
    pub fn chmod(&mut self, path: &str, mode: u16) -> Result<(), Fail> {
        if path.is_empty() {
            return Ok(());
        }
        let canonical = self.canonical(path);
        let node = self.nodes.get_mut(&canonical).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        node.mode = Some(mode & crymovault::MAX_MODE);
        node.set_mode = node.mode;
        node.touch_ctime();
        self.log(&Op::Chmod { path: path.to_string(), mode })
    }

    pub fn set_times(&mut self, path: &str, mtime_ms: u64) -> Result<(), Fail> {
        if path.is_empty() {
            return Ok(());
        }
        let canonical = self.canonical(path);
        let node = self.nodes.get_mut(&canonical).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        node.mtime = mtime_ms as i64;
        node.set_mtime = Some(mtime_ms);
        node.posix.mtime_ns = node.mtime.saturating_mul(1_000_000);
        node.touch_ctime();
        self.log(&Op::SetTimes { path: path.to_string(), mtime_ms })
    }

    /// The entries of `dir` whose fileid is above `after`, the `want` lowest, in fileid
    /// order, with the fileid: one page of a READDIR. One pass over the directory's names and
    /// a heap of `want` (not a listing, lookup and sort of the whole directory per page).
    pub fn list_from(&self, dir: &str, after: u64, want: usize) -> Result<Vec<(u64, String)>, Fail> {
        use std::collections::BinaryHeap;
        self.require_listable(dir)?;
        let mut heap: BinaryHeap<(u64, String)> = BinaryHeap::with_capacity(want + 1);
        for path in below(&self.nodes, dir).chain(below(&self.links, dir)) {
            let rest = child_name(dir, path).expect("below dir");
            if rest.contains('/') {
                continue;
            }
            let Some(node) = self.nodes.get(&self.canonical(path)) else { continue };
            let fileid = node.posix.fileid;
            if fileid <= after || want == 0 {
                continue;
            }
            if heap.len() < want {
                heap.push((fileid, rest.to_string()));
            } else if heap.peek().is_some_and(|(top, _)| *top > fileid) {
                heap.pop();
                heap.push((fileid, rest.to_string()));
            }
        }
        Ok(heap.into_sorted_vec())
    }

    fn require_listable(&self, dir: &str) -> Result<(), Fail> {
        if !dir.is_empty() {
            let node = self.nodes.get(dir).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
            if !node.is_dir {
                return Err(Fail::Os(rustix::io::Errno::NOTDIR));
            }
        }
        Ok(())
    }

    pub fn list(&self, dir: &str) -> Result<Vec<String>, Fail> {
        self.require_listable(dir)?;
        let mut names = Vec::new();
        for path in below(&self.nodes, dir).chain(below(&self.links, dir)) {
            let rest = child_name(dir, path).expect("below dir");
            if !rest.contains('/') {
                names.push(rest.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), Fail> {
        if path.is_empty() || self.nodes.contains_key(path) || self.links.contains_key(path) {
            return Err(Fail::Os(rustix::io::Errno::EXIST));
        }
        self.require_dir(parent(path))?;
        self.insert_node(path.to_string(), Node::dir(None, now()));
        self.root_changed(path);
        self.log(&Op::Mkdir { path: path.to_string() })
    }

    pub fn create(&mut self, path: &str) -> Result<(), Fail> {
        self.create_node(path)?;
        self.log(&Op::Create { path: path.to_string() })
    }

    fn create_node(&mut self, path: &str) -> Result<(), Fail> {
        if self.nodes.contains_key(path) || self.links.contains_key(path) {
            return Err(Fail::Os(rustix::io::Errno::EXIST));
        }
        self.require_dir(parent(path))?;
        self.insert_node(path.to_string(), Node::file(None, false, now(), Body::Dirty(Dirty::new_file())));
        self.root_changed(path);
        Ok(())
    }

    pub fn read(&self, vault: &Vault, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, Fail> {
        let node = self.nodes.get(&self.canonical(path)).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if node.is_dir {
            return Err(Fail::Os(rustix::io::Errno::ISDIR));
        }
        if node.incomplete {
            return Err(Fail::Os(rustix::io::Errno::IO));
        }
        match &node.body {
            Body::Dirty(dirty) => read_dirty(vault, self.cache(), node.vault_id, dirty, offset, len),
            Body::Clean { .. } => {
                let id = node.vault_id.ok_or(Fail::Bad("clean file has no vault id"))?;
                Ok(vault.open_file(id)?.read_at(offset, len)?)
            }
            Body::Dir => Err(Fail::Os(rustix::io::Errno::ISDIR)),
            Body::Link(_) | Body::Special(_) => Err(Fail::Os(rustix::io::Errno::INVAL)),
        }
    }

    /// Whether growing the file at `canonical` to `size` is allowed: a `._` sidecar this mount
    /// keeps in memory stays under [`INLINE_SIDECAR_MAX`] (`FBIG`); any other file may not grow
    /// by more than the cache volume has free (`NOSPC`). Sizes come from the client; a single
    /// allocation of that size would abort the daemon.
    fn check_growth(&self, canonical: &str, node: &Node, size: u64, free: u64) -> Result<(), Fail> {
        let current = node.size();
        if size <= current {
            return Ok(());
        }
        if local_only(canonical, node) && !transient(canonical) {
            if size > INLINE_SIDECAR_MAX {
                return Err(Fail::Os(rustix::io::Errno::FBIG));
            }
        } else if size - current > free {
            return Err(Fail::Os(rustix::io::Errno::NOSPC));
        }
        Ok(())
    }

    /// Nothing is read from the vault: the bytes are a span over its content, in the cache's
    /// data file. `free`: bytes the cache volume has free ([`Tree::check_growth`]).
    pub fn write(&mut self, vault: &Vault, path: &str, offset: u64, data: &[u8], free: u64) -> Result<(), Fail> {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return Err(Fail::Os(rustix::io::Errno::FBIG));
        };
        let canonical = self.canonical(path);
        if let Some(node) = self.nodes.get(&canonical) {
            self.check_growth(&canonical, node, end, free)?;
        }
        let inline_room = self.inline.room();
        let cache = self.cache.as_mut().ok_or(Fail::Bad("the write cache is not open"))?;
        let node = dirty_node(&mut self.nodes, vault, &canonical)?;
        let mut records = Vec::new();
        let sidecar = local_only(&canonical, node) && !transient(&canonical);
        if let Body::Dirty(dirty) = &mut node.body {
            if sidecar && (dirty.inline.is_some() || (dirty.spans.is_empty() && dirty.base.is_none() && inline_room)) {
                // In memory, shared by content ([`Dirty::inline`]); nothing to journal but the
                // call itself, as the content is not kept past a load. A sidecar with no bytes
                // yet (only a size) is that many zeros.
                let mut bytes = dirty
                    .inline
                    .as_ref()
                    .map_or_else(|| vec![0u8; dirty.len as usize], |inline| inline.as_ref().clone());
                let end = offset as usize + data.len();
                if bytes.len() < end {
                    bytes.resize(end, 0);
                }
                bytes[offset as usize..end].copy_from_slice(data);
                dirty.len = dirty.len.max(end as u64);
                dirty.inline = Some(self.inline.intern(bytes));
            } else {
                records = dirty.write(cache, offset, data)?;
            }
        }
        node.touch();
        let written_ms = node.posix.last_write_ms;
        self.latest_write_ms = self.latest_write_ms.max(written_ms);
        self.log(&Op::Write { path: path.to_string(), offset, records })
    }

    /// `free`: bytes the cache volume has free ([`Tree::check_growth`]); a replay passes
    /// `u64::MAX`, the size was accepted when it was journaled.
    pub fn truncate(&mut self, vault: &Vault, path: &str, size: u64, free: u64) -> Result<(), Fail> {
        let canonical = self.canonical(path);
        if let Some(node) = self.nodes.get(&canonical) {
            if let Body::Clean { size: current } = node.body
                && size == current
            {
                return Ok(());
            }
            self.check_growth(&canonical, node, size, free)?;
        }
        let node = self.dirty(vault, path)?;
        if let Body::Dirty(dirty) = &mut node.body {
            dirty.truncate(size);
        }
        node.touch();
        let written_ms = node.posix.last_write_ms;
        self.latest_write_ms = self.latest_write_ms.max(written_ms);
        self.log(&Op::Truncate { path: path.to_string(), size })
    }

    /// The file at `path` as a dirty file, made so from its vault content if it was clean.
    fn dirty(&mut self, vault: &Vault, path: &str) -> Result<&mut Node, Fail> {
        let canonical = self.canonical(path);
        dirty_node(&mut self.nodes, vault, &canonical)
    }

    /// The cache's data file, for reading pending bytes; `None` before the first write (a
    /// file with no pending bytes, dirty only by truncation, needs none).
    pub(super) fn cache(&self) -> Option<&DataFile> {
        self.cache.as_ref()
    }

    /// Opens the cache's data file if this tree has none yet (a tree loaded from the vault, or
    /// one whose snapshot had no pending bytes): generation 1, after removing data files no
    /// snapshot points into.
    pub fn ensure_data_file(&mut self, dir: &Path, key: &Key, vault_id: Id) -> Result<(), Fail> {
        if self.cache.is_some() {
            return Ok(());
        }
        DataFile::remove_others(dir, None)?;
        self.cache = Some(DataFile::create(dir, key, vault_id, 1, self.data_scope)?);
        Ok(())
    }

    /// Bytes of the data file still referenced by spans (what a rewrite copies).
    fn live_bytes(&self) -> u64 {
        self.nodes
            .values()
            .map(|node| match &node.body {
                Body::Dirty(dirty) => dirty.pending(),
                _ => 0,
            })
            .sum()
    }

    /// Rewrites the data file into a new generation holding only the live bytes, when the
    /// dead ones exceed `min_dead` and four times the live ones; then writes the snapshot
    /// pointing into it and removes the old file. `false` when there was no need.
    pub fn rewrite_data_file(&mut self, dir: &Path, key: &Key, vault_id: Id, min_dead: u64) -> Result<bool, Fail> {
        let Some(old) = &self.cache else { return Ok(false) };
        let live = self.live_bytes();
        let dead = old.end.saturating_sub(live);
        // At least four dead bytes per live byte copied: a lower ratio would make a large
        // copy, whose commits lag behind with much pending, re-encrypt that backlog at every
        // rewrite.
        if dead < min_dead || dead < live.saturating_mul(4) {
            return Ok(false);
        }
        self.copy_live_data(dir, key, vault_id)?;
        Ok(true)
    }

    /// Copy to a fresh key and generation before switching the durable snapshot.
    pub(super) fn copy_live_data(&mut self, dir: &Path, key: &Key, vault_id: Id) -> Result<(), Fail> {
        let old = self.cache.as_ref().expect("data file to rewrite");
        let scope = Id::random();
        let mut fresh = DataFile::create(dir, key, vault_id, old.generation + 1, scope)?;
        let mut moved: BTreeMap<String, Vec<Span>> = BTreeMap::new();
        // The `._` sidecars this mount made are in memory ([`Dirty::inline`]) and have no
        // spans; the few past the inline budget are copied like any file (emptying them would
        // make the client's `listxattr` fail with ENOATTR).
        for (path, node) in &self.nodes {
            let Body::Dirty(dirty) = &node.body else { continue };
            let mut spans = Vec::with_capacity(dirty.spans.len());
            for span in &dirty.spans {
                // Copied a piece at a time (a span can be a whole large file); the pieces'
                // records are consecutive, so the span stays one.
                let (mut done, mut moved_to) = (0, None);
                while done < span.len {
                    let piece = (span.len - done).min(COMPACT_PIECE);
                    let bytes = old.read(span.at, span.skip + done, piece)?;
                    let records = fresh.append(&bytes)?;
                    let (last_at, last_len) = records[records.len() - 1];
                    let tail = DataFile::record_end(last_at, last_len);
                    moved_to = Some((moved_to.map_or(records[0].0, |(at, _)| at), tail));
                    done += piece;
                }
                let (at, tail) = moved_to.expect("a span is never empty");
                spans.push(Span { start: span.start, len: span.len, at, skip: 0, tail });
            }
            moved.insert(path.clone(), spans);
        }
        let previous = old.generation;
        let swap_spans = |tree: &mut Self, moved: &mut BTreeMap<String, Vec<Span>>| {
            for (path, spans) in moved {
                if let Some(node) = tree.nodes.get_mut(path)
                    && let Body::Dirty(dirty) = &mut node.body
                {
                    std::mem::swap(&mut dirty.spans, spans);
                }
            }
        };
        swap_spans(self, &mut moved);
        let previous_cache = self.cache.replace(fresh);
        let previous_scope = std::mem::replace(&mut self.data_scope, scope);
        let generation = self.journal_generation;
        if let Err(error) = self.save(dir, key, vault_id) {
            if self.journal_generation == generation {
                self.cache = previous_cache;
                self.data_scope = previous_scope;
                swap_spans(self, &mut moved);
            }
            return Err(error);
        }
        // Removed off the session: unlinking a file of many GB takes seconds. The snapshot no
        // longer points into it; a crash before the removal
        // leaves it for the next load, which removes every other generation.
        let old = dir.join(DataFile::name(previous));
        let dead = dir.join(format!("{}.dead", DataFile::name(previous)));
        if std::fs::rename(&old, &dead).is_ok() {
            let _ = std::thread::Builder::new().name("cache-remove".into()).spawn(move || std::fs::remove_file(dead));
        } else {
            let _ = std::fs::remove_file(old);
        }
        Ok(())
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), Fail> {
        if self.links.contains_key(path) {
            // One name of several: the entry stays under the others.
            self.drop_link(path);
            self.root_changed(path);
            return self.log(&Op::Unlink { path: path.to_string() });
        }
        let node = self.nodes.get(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if node.is_dir {
            return Err(Fail::Os(rustix::io::Errno::PERM));
        }
        // The `._` sidecar is left to the client: macOS removes it right after the file.
        // Removing it here first would leave the client a handle to a file it did not know
        // was gone, and `rm -rf` would fail on every sidecar with "Stale NFS file handle".
        self.forget(path);
        self.log(&Op::Unlink { path: path.to_string() })
    }

    /// Drops the name at `path`. An entry with other names moves under one of them; otherwise
    /// a vault entry is recorded for deletion at the next sync.
    fn forget(&mut self, path: &str) {
        // The heir is what the vault will choose when the holder is deleted: the link with
        // the smallest entry ID (entry merge rules in docs/FORMAT.md); links not in the vault yet only if
        // none is, in which case the holder itself is renamed rather than deleted.
        let mut candidates: Vec<(Option<Id>, String)> = self
            .links
            .iter()
            .filter(|(_, target)| target.as_str() == path)
            .map(|(alias, _)| (self.link_ids.get(alias).copied(), alias.clone()))
            .collect();
        candidates.sort_by(|a, b| match (a.0, b.0) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.1.cmp(&b.1),
        });
        if let Some((heir_id, heir)) = candidates.into_iter().next() {
            self.links.remove(&heir);
            self.link_ids.remove(&heir);
            for target in self.links.values_mut() {
                if target.as_str() == path {
                    *target = heir.clone();
                }
            }
            if let Some(mut node) = self.remove_node(path) {
                if let Some(heir_id) = heir_id {
                    // The vault deletes the holder and hands its content to this link.
                    if let Some(old) = node.vault_id {
                        self.removed.push(old);
                    }
                    node.vault_id = Some(heir_id);
                }
                node.touch_ctime();
                self.insert_node(heir, node);
            }
        } else if let Some(node) = self.remove_node(path)
            && let Some(id) = node.vault_id
        {
            self.removed.push(id);
        }
        self.root_changed(path);
    }

    /// Removes the AppleDouble file of `path`, if any (extended attributes and `._` sidecars in
    /// docs/MOUNT.md).
    fn drop_sidecar(&mut self, path: &str) {
        if let Some(sidecar) = Tree::sidecar(path) {
            if self.links.contains_key(&sidecar) {
                self.drop_link(&sidecar);
            } else if self.nodes.get(&sidecar).is_some_and(|node| !node.is_dir) {
                self.forget(&sidecar);
            }
        }
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), Fail> {
        if path.is_empty() {
            return Err(Fail::Os(rustix::io::Errno::INVAL));
        }
        let node = self.nodes.get(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        if !node.is_dir {
            return Err(Fail::Os(rustix::io::Errno::NOTDIR));
        }
        if self.has_children(path) {
            return Err(Fail::Os(rustix::io::Errno::NOTEMPTY));
        }
        self.forget(path);
        self.log(&Op::Rmdir { path: path.to_string() })
    }

    /// Moves the in-memory content of the file at `path` into the data file when the file is
    /// no longer a sidecar of this mount ([`Dirty::inline`]).
    fn materialize_inline(&mut self, path: &str) -> Result<(), Fail> {
        let Some(node) = self.nodes.get_mut(path) else { return Ok(()) };
        if local_only(path, node) && !transient(path) {
            return Ok(());
        }
        let Body::Dirty(dirty) = &mut node.body else { return Ok(()) };
        let Some(inline) = dirty.inline.take() else { return Ok(()) };
        let len = dirty.len;
        dirty.len = 0;
        let cache = self.cache.as_mut().ok_or(Fail::Bad("the write cache is not open"))?;
        let records = dirty.write(cache, 0, &inline)?;
        dirty.truncate(len);
        self.log(&Op::Write { path: path.to_string(), offset: 0, records })?;
        self.log(&Op::Truncate { path: path.to_string(), size: len })
    }

    /// Removes the `._` sidecars this mount made ([`local_only`]) from a tree loaded from the
    /// snapshot: their content was in memory ([`Dirty::inline`]) and is gone, and extended
    /// attributes are not kept across a remount anyway. A sidecar left as zeros would make the
    /// client's `listxattr` on its file fail.
    pub(super) fn drop_mount_sidecars(&mut self) {
        let gone: Vec<String> = self
            .nodes
            .iter()
            .filter(|(path, node)| local_only(path, node) && !transient(path))
            .map(|(path, _)| path.clone())
            .collect();
        for path in gone {
            self.remove_node(&path);
        }
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Fail> {
        if from.is_empty() || to.is_empty() {
            return Err(Fail::Os(rustix::io::Errno::INVAL));
        }
        if from == to {
            return Ok(());
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(Fail::Os(rustix::io::Errno::INVAL));
        }
        let from_alias = self.links.contains_key(from);
        if !from_alias && !self.nodes.contains_key(from) {
            return Err(Fail::Os(rustix::io::Errno::NOENT));
        }
        self.require_dir(parent(to))?;
        let from_dir = !from_alias && self.nodes[from].is_dir;
        if self.links.contains_key(to) {
            if from_dir {
                return Err(Fail::Os(rustix::io::Errno::NOTDIR));
            }
            if self.links.get(to) == Some(&self.canonical(from)) {
                // Two names of one entry: POSIX leaves both in place.
                return Ok(());
            }
            self.drop_link(to);
        } else if let Some(dest) = self.nodes.get(to) {
            if from_dir && !dest.is_dir {
                return Err(Fail::Os(rustix::io::Errno::NOTDIR));
            }
            if !from_dir && dest.is_dir {
                return Err(Fail::Os(rustix::io::Errno::ISDIR));
            }
            if dest.is_dir && self.has_children(to) {
                return Err(Fail::Os(rustix::io::Errno::NOTEMPTY));
            }
            self.forget(to);
        }
        if from_alias {
            let target = self.links.remove(from).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
            self.links.insert(to.to_string(), target);
            if let Some(id) = self.link_ids.remove(from) {
                self.link_ids.insert(to.to_string(), id);
            }
        } else {
            let prefix = format!("{from}/");
            let moved: Vec<String> = below(&self.nodes, from).cloned().collect();
            let node = self.remove_node(from).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
            for old in moved {
                let node = self.remove_node(&old).expect("listed");
                let new = format!("{to}/{}", &old[prefix.len()..]);
                self.insert_node(new, node);
            }
            self.insert_node(to.to_string(), node);
            // Hard links under a moved directory, and links to what moved, follow.
            let rewrite = |path: &str| -> String {
                if path == from {
                    to.to_string()
                } else if let Some(rest) = path.strip_prefix(&prefix) {
                    format!("{to}/{rest}")
                } else {
                    path.to_string()
                }
            };
            self.links = self.links.iter().map(|(alias, target)| (rewrite(alias), rewrite(target))).collect();
            self.link_ids = self.link_ids.iter().map(|(alias, id)| (rewrite(alias), *id)).collect();
        }
        self.move_sidecar(from, to);
        self.root_changed(from);
        self.root_changed(to);
        self.log(&Op::Rename { from: from.to_string(), to: to.to_string() })?;
        // A sidecar renamed to an ordinary name becomes an ordinary file: its content moves
        // from memory into the data file (and the journal), so it is committed and kept.
        self.materialize_inline(to)
    }

    /// `._from` becomes `._to` (over any `._to`); without one, a stale `._to` goes away.
    fn move_sidecar(&mut self, from: &str, to: &str) {
        let (Some(old), Some(new)) = (Tree::sidecar(from), Tree::sidecar(to)) else { return };
        if self.nodes.get(&old).is_some_and(|node| !node.is_dir) || self.links.contains_key(&old) {
            if self.links.contains_key(&new) {
                self.drop_link(&new);
            } else if self.nodes.get(&new).is_some_and(|node| !node.is_dir) {
                self.forget(&new);
            }
            if let Some(target) = self.links.remove(&old) {
                if let Some(id) = self.link_ids.remove(&old) {
                    self.link_ids.insert(new.clone(), id);
                }
                self.links.insert(new, target);
            } else if let Some(node) = self.remove_node(&old) {
                self.insert_node(new, node);
            }
        } else {
            self.drop_sidecar(to);
        }
    }

    /// Whether a full block of new bytes is waiting below the first hole.
    pub fn ready_to_commit(&self, path: &str) -> bool {
        match self.nodes.get(path).map(|node| &node.body) {
            Some(Body::Dirty(dirty)) => dirty.cut_for(COMMIT_BYTES, false).is_some(),
            _ => false,
        }
    }

    /// A size set before the bytes arrived (Finder sets the final size first): the missing
    /// bytes are a hole. A hole is committed as zeros, but only on unmount.
    #[cfg(test)]
    pub fn has_hole(&self, path: &str) -> bool {
        match self.nodes.get(path).map(|node| &node.body) {
            Some(Body::Dirty(dirty)) => dirty.has_hole(),
            _ => false,
        }
    }

    fn require_dir(&self, path: &str) -> Result<(), Fail> {
        if path.is_empty() {
            return Ok(());
        }
        match self.nodes.get(path) {
            Some(node) if node.is_dir => Ok(()),
            Some(_) => Err(Fail::Os(rustix::io::Errno::NOTDIR)),
            None => Err(Fail::Os(rustix::io::Errno::NOENT)),
        }
    }

    pub(super) fn has_children(&self, dir: &str) -> bool {
        below(&self.nodes, dir).next().is_some()
    }
}

/// Loads `dir` into `tree`. Hard links are collected (alias path, holder entry) and resolved
/// to the holder's path once the whole tree is known; special files keep their kind and
/// device number; set owners and access times come along.
fn load_dir(
    vault: &Vault,
    id: Id,
    path: &str,
    tree: &mut Tree,
    aliases: &mut Vec<(String, Id, Id)>,
) -> Result<(), Fail> {
    for item in vault.list(id)? {
        let child = if path.is_empty() { item.name.clone() } else { format!("{path}/{}", item.name) };
        let mtime = item.mtime_ms as i64;
        if let Some(holder) = item.alias_of {
            aliases.push((child, holder, item.id));
            continue;
        }
        let mut node = match item.kind {
            Kind::Dir => Node::dir(Some(item.id), mtime),
            Kind::Symlink => Node::file(Some(item.id), false, mtime, Body::Link(vault.read_link(item.id)?)),
            Kind::File => Node::file(Some(item.id), item.incomplete, mtime, Body::Clean { size: item.size }),
            Kind::Fifo => Node::file(Some(item.id), false, mtime, Body::Special(Special::Fifo)),
            Kind::Socket => Node::file(Some(item.id), false, mtime, Body::Special(Special::Socket)),
            Kind::Block => Node::file(Some(item.id), false, mtime, Body::Special(Special::Block)),
            Kind::Char => Node::file(Some(item.id), false, mtime, Body::Special(Special::Char)),
        };
        node.mode = item.mode;
        node.posix.rdev = item.rdev;
        node.posix.mtime_ns = item.mtime_ns as i64;
        node.posix.atime_ns = item.atime_ns as i64;
        node.posix.ctime_ns = item.ctime_ns.max(item.mtime_ns) as i64;
        if let Some((uid, gid)) = item.owner {
            node.posix.uid = uid;
            node.posix.gid = gid;
        }
        tree.insert_node(child.clone(), node);
        if item.kind == Kind::Dir {
            load_dir(vault, item.id, &child, tree, aliases)?;
        }
    }
    Ok(())
}

/// The file at `canonical` as a dirty file, made so from its vault content if it was clean.
pub(super) fn dirty_node<'a>(
    nodes: &'a mut BTreeMap<String, Node>,
    vault: &Vault,
    canonical: &str,
) -> Result<&'a mut Node, Fail> {
    let node = nodes.get_mut(canonical).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
    if node.is_dir {
        return Err(Fail::Os(rustix::io::Errno::ISDIR));
    }
    if node.incomplete {
        return Err(Fail::Os(rustix::io::Errno::IO));
    }
    if let Body::Clean { size } = node.body {
        let id = node.vault_id.ok_or(Fail::Bad("clean file has no vault id"))?;
        node.body = Body::Dirty(Dirty::of_clean(vault.content_version(id)?, size));
    }
    match &node.body {
        Body::Dirty(_) => Ok(node),
        Body::Dir => Err(Fail::Os(rustix::io::Errno::ISDIR)),
        Body::Link(_) | Body::Special(_) => Err(Fail::Os(rustix::io::Errno::INVAL)),
        Body::Clean { .. } => Err(Fail::Bad("file was not made dirty")),
    }
}

/// Bytes `[start, end)` of inline content; past its end, zeros.
pub(super) fn inline_range(inline: &[u8], start: u64, end: u64) -> Vec<u8> {
    let mut out = vec![0u8; (end - start) as usize];
    let have = (inline.len() as u64).min(end);
    if start < have {
        out[..(have - start) as usize].copy_from_slice(&inline[start as usize..have as usize]);
    }
    out
}

/// `[from, to)` of `span`'s bytes, from the data file.
pub(super) fn span_bytes(cache: Option<&DataFile>, span: &Span, from: u64, to: u64) -> Result<Vec<u8>, Fail> {
    let cache = cache.ok_or(Fail::Bad("the write cache is not open"))?;
    cache.read(span.at, span.skip + (from - span.start), to - from)
}

pub(super) fn read_dirty(
    vault: &Vault,
    cache: Option<&DataFile>,
    id: Option<Id>,
    dirty: &Dirty,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, Fail> {
    if offset >= dirty.len || len == 0 {
        return Ok(Vec::new());
    }
    let end = offset.saturating_add(len).min(dirty.len);
    if let Some(inline) = &dirty.inline {
        return Ok(inline_range(inline, offset, end));
    }
    let mut out = Vec::with_capacity((end - offset) as usize);
    let mut at = offset;
    for span in &dirty.spans {
        if span.end() <= at {
            continue;
        }
        if span.start >= end {
            break;
        }
        if span.start > at {
            fill(vault, id, dirty, at, span.start, &mut out)?;
            at = span.start;
        }
        let to = end.min(span.end());
        out.extend_from_slice(&span_bytes(cache, span, at, to)?);
        at = to;
        if at >= end {
            break;
        }
    }
    if at < end {
        fill(vault, id, dirty, at, end, &mut out)?;
    }
    Ok(out)
}

/// Bytes of `[from, to)` that no span covers: the base below `keep`, zeros above.
fn fill(vault: &Vault, id: Option<Id>, dirty: &Dirty, mut from: u64, to: u64, out: &mut Vec<u8>) -> Result<(), Fail> {
    if from < dirty.keep {
        let stop = to.min(dirty.keep);
        let id = id.ok_or(Fail::Bad("dirty file has no vault id"))?;
        let bytes = vault.open_file(id)?.read_at(from, stop - from)?;
        if bytes.len() as u64 != stop - from {
            return Err(Fail::Bad("the vault file is shorter than the cached base"));
        }
        out.extend_from_slice(&bytes);
        from = stop;
    }
    if to > from {
        out.resize(out.len() + (to - from) as usize, 0);
    }
    Ok(())
}

/// The paths below `dir` (every descendant, not only its children), in path order: the keys
/// are paths, so they are one contiguous range of the map, not a scan of every key of the
/// tree (listing and `rmdir` would otherwise cost time in proportion to the whole tree).
fn below<'a, V>(map: &'a BTreeMap<String, V>, dir: &str) -> impl Iterator<Item = &'a String> {
    let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
    use std::ops::Bound;
    map.range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
        .map(|(path, _)| path)
        .take_while(move |path| path.starts_with(&prefix))
}

fn child_name<'a>(dir: &str, path: &'a str) -> Option<&'a str> {
    if dir.is_empty() { Some(path) } else { path.strip_prefix(dir)?.strip_prefix('/') }
}

/// A name that lives in the mount only: Finder's `.DS_Store` is accepted (refusing it makes
/// Finder abort a folder copy) but never committed, and is gone after a remount.
pub fn transient(path: &str) -> bool {
    matches!(name(path), ".DS_Store" | "._.DS_Store")
}

/// What lives in the mount only and is never committed: [`transient`] names, and the `._name`
/// AppleDouble files the macOS NFS client writes for extended attributes (NFSv3 has none) that
/// this mount created. Extended attributes are not kept (Finder tags, colours and the
/// download quarantine flag included): every file of a `cp -R` carries
/// `com.apple.provenance`, so its sidecar doubled the vault's entries and commits. The client
/// still reads and writes them during the mount; they are gone after a remount. Refusing them
/// instead makes `cp` fail every file and leaves files with extended attributes empty
/// (extended attributes and `._` sidecars in docs/MOUNT.md). A `._name` entry already in the
/// vault (for instance imported by protect as an ordinary file) stays an ordinary file.
pub(super) fn local_only(path: &str, node: &Node) -> bool {
    transient(path) || (!node.is_dir && node.vault_id.is_none() && name(path).starts_with("._"))
}

thread_local! {
    /// While a journal record is replayed: the time of the call it records, so a replayed
    /// change keeps its times (not the time of the remount).
    pub(super) static REPLAY_AT_NS: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

/// Nanoseconds since the epoch (the recorded time while a journal record is replayed).
pub(super) fn now_ns() -> i64 {
    REPLAY_AT_NS.with(|at| at.get()).unwrap_or_else(|| {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_nanos() as i64).unwrap_or(0)
    })
}

/// Milliseconds since the epoch (as [`now_ns`]).
fn now() -> i64 {
    now_ns().div_euclid(1_000_000)
}
