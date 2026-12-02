//! How the tree is kept on disk between mounts: the snapshot ([`Snap`]) and, on top of it, the
//! journal (writing, replaying, confirming) and the device receipts.

use super::anchor_error;
use super::data::{DataFile, InlinePool};
use super::dirty::Body;
use super::journal::{Journal, JournalSeal, Op, has_cache_remnants};
use super::tree::{Node, Posix, REPLAY_AT_NS, Tree, dirty_node, now_ns};
use crate::{Fail, remove_if_present, sync_directory, write_atomic};
use crymovault::crypto::{self, Key};
use crymovault::{Id, Vault};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// The tree's snapshot (checkpoint of the write cache).
pub(super) const SNAP_NAME: &str = "cache.snap";

const MAGIC: &[u8] = b"CMVMOUNT1";

/// The snapshot layout version: the one written and the only one [`Tree::load_snapshot`]
/// accepts.
const SNAP_VERSION: u8 = 1;

#[derive(Clone, Serialize, Deserialize)]
struct SnapNode {
    pub(super) path: String,
    pub(super) is_dir: bool,
    pub(super) vault_id: Option<Id>,
    pub(super) incomplete: bool,
    pub(super) mtime: i64,
    pub(super) body: Body,
    pub(super) mode: Option<u16>,
    pub(super) set_mode: Option<u16>,
    pub(super) set_mtime: Option<u64>,
    pub(super) set_atime: Option<u64>,
    pub(super) set_owner: Option<(u32, u32)>,
    pub(super) posix: Posix,
}

#[derive(Serialize, Deserialize)]
struct Snap {
    pub(super) nodes: Vec<SnapNode>,
    pub(super) removed: Vec<Id>,
    /// Hard links: alias path → the path that holds the node.
    pub(super) links: Vec<(String, String)>,
    /// Hard links the vault already has: alias path → its entry.
    pub(super) link_ids: Vec<(String, Id)>,
    pub(super) next_fileid: u64,
    /// The data file the spans point into (`cache.<generation>.data`).
    data_generation: u64,
    /// The random identifier the data file's key is derived from.
    pub(super) data_scope: Id,
    pub(super) append_ranges: Vec<(u64, Id)>,
    /// The journal that continues this snapshot (`cache.<generation>.journal`).
    pub(super) journal_generation: u64,
}

impl Tree {
    pub fn save(&mut self, dir: &Path, key: &Key, vault_id: Id) -> Result<(), Fail> {
        // A snapshot holds everything: the journal before it is done with once it is written;
        // the next one starts a new generation (opened on the first change). Nothing changes
        // until the write succeeded, so a failed one leaves the snapshot and journal on disk
        // as they were (moving the generation first would lose what was journaled since on a
        // crash after a failed write).
        let journal_generation = self.journal_generation + 1;
        let snap: Vec<SnapNode> = self
            .nodes
            .iter()
            .map(|(path, node)| SnapNode {
                path: path.clone(),
                is_dir: node.is_dir,
                vault_id: node.vault_id,
                incomplete: node.incomplete,
                mtime: node.mtime,
                body: node.body.clone(),
                mode: node.mode,
                set_mode: node.set_mode,
                set_mtime: node.set_mtime,
                set_atime: node.set_atime,
                set_owner: node.set_owner,
                posix: node.posix,
            })
            .collect();
        // The bytes the spans point at are durable before the snapshot that points at them.
        let data_generation = match &self.cache {
            Some(cache) => {
                cache.sync()?;
                cache.generation
            }
            None => 0,
        };
        let snap = Snap {
            nodes: snap,
            removed: self.removed.clone(),
            links: self.links.iter().map(|(alias, target)| (alias.clone(), target.clone())).collect(),
            link_ids: self.link_ids.iter().map(|(alias, id)| (alias.clone(), *id)).collect(),
            next_fileid: self.next_fileid,
            data_generation,
            append_ranges: self.cache.as_ref().map_or_else(Vec::new, |cache| cache.append_ranges.clone()),
            data_scope: self.data_scope,
            journal_generation,
        };
        let mut plain = Vec::new();
        ciborium::into_writer(&snap, &mut plain).map_err(|_| Fail::Bad("write cache could not be encoded"))?;
        let nonce: [u8; 24] = crypto::random_array();
        // The whole header is authenticated: magic, version, vault id and nonce.
        let mut bytes = Vec::with_capacity(MAGIC.len() + 1 + 16 + 24 + plain.len() + 16);
        bytes.extend_from_slice(MAGIC);
        bytes.push(SNAP_VERSION);
        bytes.extend_from_slice(&vault_id.0);
        bytes.extend_from_slice(&nonce);
        let sealed = crypto::xc20p_seal(key, &nonce, &plain, &bytes);
        bytes.extend_from_slice(&sealed);
        let seal = JournalSeal::new(dir, key, &nonce, journal_generation);
        self.finish_receipt(dir)?;
        // A retired or interrupted cache can have left a journal with the next
        // generation number. No record belongs to this newly generated snapshot yet.
        remove_if_present(&dir.join(Journal::name(journal_generation)))?;
        let record = seal.encode(0);
        write_atomic(&dir.join(&seal.name), &record)?;
        sync_directory(dir)?;
        let next = crypto::sha256(&record);
        self.prepare_receipt(next)?;
        write_atomic(&dir.join(SNAP_NAME), &bytes)?;
        let previous = self.journal_generation;
        self.journal = None;
        self.journal_seal = Some(seal);
        self.journal_nonce = Some(nonce);
        self.journal_generation = journal_generation;
        self.receipt = next;
        self.confirmed_end = 0;
        self.directory_sync_pending = true;
        self.finish_receipt(dir)?;
        if previous != 0 {
            let _ = std::fs::remove_file(dir.join(Journal::name(previous)));
            let _ = std::fs::remove_file(dir.join(format!("cache.{previous}.seal")));
        }
        Ok(())
    }

    /// Tells the tree where its journal lives; changes from now on are journaled.
    pub fn attach_journal(&mut self, dir: &Path, key: &Key, vault_id: Id) {
        self.journal_at = Some((dir.to_path_buf(), key.clone(), vault_id));
    }

    /// Appends one change to the journal (opening this generation's file on the first).
    pub(super) fn log(&mut self, op: &Op) -> Result<(), Fail> {
        let Some((dir, key, vault_id)) = self.journal_at.clone() else { return Ok(()) };
        if self.journal.is_none() {
            // A journal always continues a snapshot: the first change after a load writes one,
            // so a replay never runs over the vault's tree, which another device may have
            // changed meanwhile.
            // `op` has been applied already, so the snapshot holds it and it is not journaled.
            let first = self.journal_generation == 0;
            if first {
                self.save(&dir, &key, vault_id)?;
            }
            self.journal = Some(Journal::open(&dir, &key, vault_id, self.journal_generation, self.snapshot_nonce()?)?);
            if first {
                return Ok(());
            }
        }
        let mut plain = Vec::new();
        ciborium::into_writer(&(now_ns(), op), &mut plain)
            .map_err(|_| Fail::Bad("journal record could not be encoded"))?;
        self.journal.as_mut().expect("opened").append(&plain)
    }

    /// The nonce of the snapshot the journal continues; a journal is only ever opened after
    /// one was written or loaded.
    fn snapshot_nonce(&self) -> Result<&[u8; 24], Fail> {
        self.journal_nonce.as_ref().ok_or(Fail::Bad("write cache journal has no snapshot"))
    }

    /// The data file a tree without one creates on its first write, if it exists.
    fn data_file_after_snapshot(dir: &Path, key: &Key, vault_id: Id, scope: Id) -> Result<Option<DataFile>, Fail> {
        if dir.join(DataFile::name(1)).try_exists()? {
            Ok(Some(DataFile::open(dir, key, vault_id, 1, scope)?))
        } else {
            Ok(None)
        }
    }

    /// Bytes and records the current journal holds beyond the last snapshot.
    pub(super) fn journal_load(&self) -> (u64, u64) {
        self.journal.as_ref().map_or((0, 0), |journal| (journal.end, journal.records))
    }

    pub(super) fn prepare_receipt(&self, next: [u8; 32]) -> Result<(), Fail> {
        self.anchor.as_ref().expect("tree with cache").transition(self.receipt, next).map_err(anchor_error)?;
        Ok(())
    }

    /// A successful rename is visible even if the subsequent directory sync fails.
    /// Keep both receipts eligible until this barrier and the device state save succeed.
    pub(super) fn finish_receipt(&mut self, dir: &Path) -> Result<(), Fail> {
        if self.directory_sync_pending {
            sync_directory(dir)?;
            self.prepare_receipt(self.receipt)?;
            self.directory_sync_pending = false;
        }
        Ok(())
    }

    /// Makes the data file and the journal file durable (one `fsync` each, only when they
    /// have unsynced bytes) without rewriting the confirmation: what a directory operation
    /// needs before its reply (durability in docs/MOUNT.md). A crash
    /// after this replays the operation; the confirmed end is not moved, so a damaged tail
    /// past it still ends the journal instead of refusing the mount.
    pub fn sync_journal_file(&self) -> Result<(), Fail> {
        if let Some(cache) = &self.cache {
            cache.sync()?;
        }
        if let Some(journal) = &self.journal {
            journal.sync()?;
        }
        Ok(())
    }

    /// Makes the data, journal, and its independent confirmation durable before replying.
    pub fn sync_journal(&mut self) -> Result<(), Fail> {
        if let Some(cache) = &self.cache {
            cache.sync()?;
        }
        let Some(seal) = &self.journal_seal else { return Ok(()) };
        let dir = seal.dir.clone();
        self.finish_receipt(&dir)?;
        if let Some(journal) = &self.journal {
            journal.sync()?;
            if self.confirmed_end != journal.end {
                let seal = self.journal_seal.as_ref().expect("snapshot seal");
                let record = seal.encode(journal.end);
                let next = crypto::sha256(&record);
                self.prepare_receipt(next)?;
                write_atomic(&dir.join(&seal.name), &record)?;
                self.receipt = next;
                self.confirmed_end = journal.end;
                self.directory_sync_pending = true;
                self.finish_receipt(&dir)?;
            }
        }
        Ok(())
    }

    /// Applies the journal that continues the loaded snapshot, then keeps appending to it.
    /// Past the confirmed end, a record that is short, fails authentication, does not decode
    /// or names data the data file does not hold ends the journal there ([`Journal::read_all`];
    /// neither file is synced before a confirmation, so after a power loss either can be
    /// torn); up to the confirmed end any of those refuses the mount. A complete record that
    /// cannot be applied keeps the journal intact.
    pub fn replay_journal(&mut self, vault: &Vault, dir: &Path, key: &Key, vault_id: Id) -> Result<usize, Fail> {
        let confirmed = self.confirmed_end;
        if !dir.join(Journal::name(self.journal_generation)).try_exists()? {
            if confirmed != 0 {
                return Err(Fail::Bad("confirmed write cache journal is missing"));
            }
            self.attach_journal(dir, key, vault_id);
            return Ok(0);
        }
        let mut journal = Journal::open(dir, key, vault_id, self.journal_generation, self.snapshot_nonce()?)?;
        let records = journal.read_all(confirmed)?;
        // Replay goes through the same methods as the mount's calls; with no journal attached
        // they do not log themselves a second time.
        self.journal_at = None;
        self.journal = None;
        let mut applied = 0;
        let mut valid_end = 0;
        for (end, plain) in &records {
            let beyond = *end > confirmed;
            let (at_ns, op) = match ciborium::from_reader::<(i64, Op), _>(plain.as_slice()) {
                Ok(decoded) => decoded,
                Err(_) if beyond => break,
                Err(_) => return Err(Fail::Bad("invalid write cache journal operation")),
            };
            // A write's bytes must be in the data file, whole and authentic: after a power
            // loss the journal record can be there while its data is not.
            if let Op::Write { records, .. } = &op {
                let cache = self.cache.as_ref().ok_or(Fail::Bad("journal data file is missing"))?;
                let mut whole = Ok(());
                for (at, len) in records {
                    whole = match cache.record(*at) {
                        Ok(plain) if plain.len() as u64 == *len => continue,
                        Ok(_) => Err(Fail::Bad("journal data record length differs")),
                        Err(error) => Err(error),
                    };
                    break;
                }
                match whole {
                    Ok(()) => {}
                    Err(_) if beyond => break,
                    Err(error) => return Err(error),
                }
            }
            REPLAY_AT_NS.with(|at| at.set(Some(at_ns)));
            let result = self.apply(vault, op);
            REPLAY_AT_NS.with(|at| at.set(None));
            result?;
            applied += 1;
            valid_end = *end;
        }
        // Only a short final append remains. Remove it before appending new records.
        journal.truncate_to(valid_end)?;
        self.attach_journal(dir, key, vault_id);
        self.journal = Some(journal);
        Ok(applied)
    }

    fn apply(&mut self, vault: &Vault, op: Op) -> Result<(), Fail> {
        match op {
            Op::Create { path } => self.create(&path),
            Op::CreateExclusive { path, verf } => self.create_exclusive(&path, verf),
            Op::Mkdir { path } => self.mkdir(&path),
            Op::Symlink { path, target } => self.symlink(&path, &target),
            Op::Link { existing, path } => self.link(&existing, &path),
            Op::Mknod { path, kind, mode, rdev } => self.mknod(&path, kind, mode, rdev),
            Op::Write { path, offset, records } => self.write_records(vault, &path, offset, &records),
            Op::Truncate { path, size } => self.truncate(vault, &path, size, u64::MAX),
            Op::Unlink { path } => self.unlink(&path),
            Op::Rmdir { path } => self.rmdir(&path),
            Op::Rename { from, to } => self.rename(&from, &to),
            Op::Chmod { path, mode } => self.chmod(&path, mode),
            Op::SetTimes { path, mtime_ms } => self.set_times(&path, mtime_ms),
            Op::SetOwnerAndTimes { path, attrs } => self.set_owner_and_times(&path, &attrs),
            Op::Commit { path, vault_id, body } => {
                let node = self.nodes.get_mut(&path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
                if matches!(&node.body, Body::Dirty(dirty) if dirty.batch.is_some())
                    && matches!(body, Body::Clean { .. })
                {
                    node.clear_pending_attrs();
                }
                node.vault_id = vault_id;
                node.body = body;
                Ok(())
            }
            Op::LinkId { alias, id } => {
                self.link_ids.insert(alias, id);
                Ok(())
            }
        }
    }

    /// Journals the state a commit step left `path` in ([`Op::Commit`]).
    pub(super) fn log_commit(&mut self, path: &str) -> Result<(), Fail> {
        let node = self.nodes.get(path).ok_or(Fail::Os(rustix::io::Errno::NOENT))?;
        let op = Op::Commit { path: path.to_string(), vault_id: node.vault_id, body: node.body.clone() };
        self.log(&op)
    }

    /// A replayed write: the data records are already in the data file.
    pub(super) fn write_records(
        &mut self,
        vault: &Vault,
        path: &str,
        offset: u64,
        records: &[(u64, u64)],
    ) -> Result<(), Fail> {
        let canonical = self.canonical(path);
        let node = dirty_node(&mut self.nodes, vault, &canonical)?;
        if let Body::Dirty(dirty) = &mut node.body {
            dirty.write_records(offset, records);
        }
        node.touch();
        let written_ms = node.posix.last_write_ms;
        self.latest_write_ms = self.latest_write_ms.max(written_ms);
        Ok(())
    }

    pub(super) fn load_snapshot(dir: &Path, key: &Key, vault: &Vault) -> Result<Option<Tree>, Fail> {
        let path = dir.join(SNAP_NAME);
        let vault_id = vault.vault_id();
        let anchor = vault.mount_cache_anchor();
        let missing = match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => false,
            Ok(_) => return Err(Fail::Bad("write cache snapshot must be a regular file")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => return Err(error.into()),
        };
        if missing {
            // An unenrolled device can adopt an empty directory. Leftover generations
            // require a trusted empty receipt before anything can be discarded.
            anchor.verify([0; 32], !has_cache_remnants(dir)?).map_err(anchor_error)?;
            sync_directory(dir)?;
            anchor.transition([0; 32], [0; 32]).map_err(anchor_error)?;
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        let header = MAGIC.len() + 1 + 16 + 24;
        if bytes.len() < header || &bytes[..MAGIC.len()] != MAGIC {
            return Err(Fail::Bad("write cache is not a CrymoMount snapshot"));
        }
        if bytes[MAGIC.len()] != SNAP_VERSION {
            return Err(Fail::Bad("write cache is from another version of CrymoMount"));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&bytes[MAGIC.len() + 1..MAGIC.len() + 17]);
        if Id(id) != vault_id {
            return Err(Fail::Bad("write cache belongs to another vault"));
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[MAGIC.len() + 17..header]);
        let plain = crypto::xc20p_open(key, &nonce, &bytes[header..], &bytes[..header])?;
        let snap: Snap =
            ciborium::from_reader(plain.as_slice()).map_err(|_| Fail::Bad("write cache could not be decoded"))?;
        let journal_seal = JournalSeal::new(dir, key, &nonce, snap.journal_generation);
        let (confirmed_end, receipt) = journal_seal.read()?;
        // The device must hold the receipt of this cache: no snapshot is accepted without one.
        anchor.verify(receipt, false).map_err(anchor_error)?;
        let data_scope = snap.data_scope;
        let spans = snap.nodes.iter().any(|node| matches!(&node.body, Body::Dirty(dirty) if !dirty.spans.is_empty()));
        let mut cache = if spans || snap.data_generation > 0 {
            let cache = DataFile::open(dir, key, vault_id, snap.data_generation, data_scope)?;
            for node in &snap.nodes {
                if let Body::Dirty(dirty) = &node.body
                    && dirty.spans.iter().any(|span| !cache.holds(span))
                {
                    return Err(Fail::Bad("the write cache's data file is damaged"));
                }
            }
            Some(cache)
        } else {
            // No bytes when the snapshot was written; the journal's writes after it went into
            // the data file [`Tree::ensure_data_file`] creates, which replay needs.
            Self::data_file_after_snapshot(dir, key, vault_id, data_scope)?
        };

        if !snap.append_ranges.is_empty() {
            let data = cache.as_mut().ok_or(Fail::Bad("missing write cache data for append ranges"))?;
            if snap.append_ranges.windows(2).any(|w| w[0].0 >= w[1].0)
                || snap.append_ranges.last().is_some_and(|(start, _)| *start > data.end)
            {
                return Err(Fail::Bad("invalid write cache append ranges"));
            }
            data.append_ranges = snap.append_ranges;
        }

        let mut tree = Tree {
            pending_batch: Vec::new(),
            stranded_streams: Vec::new(),
            nodes: BTreeMap::new(),
            removed: snap.removed,
            root_mtime: 0,
            links: snap.links.into_iter().collect(),
            link_ids: snap.link_ids.into_iter().collect(),
            by_id: HashMap::new(),
            next_fileid: snap.next_fileid,
            latest_write_ms: 0,
            inline: InlinePool::default(),
            cache,
            journal: None,
            journal_seal: Some(journal_seal),
            journal_nonce: Some(nonce),
            data_scope,
            receipt,
            directory_sync_pending: false,
            confirmed_end,
            anchor: Some(anchor),
            journal_generation: snap.journal_generation,
            journal_at: None,
        };
        for node in snap.nodes {
            tree.nodes.insert(
                node.path,
                Node {
                    is_dir: node.is_dir,
                    vault_id: node.vault_id,
                    incomplete: node.incomplete,
                    mtime: node.mtime,
                    body: node.body,
                    mode: node.mode,
                    set_mode: node.set_mode,
                    set_mtime: node.set_mtime,
                    set_atime: node.set_atime,
                    set_owner: node.set_owner,
                    posix: node.posix,
                },
            );
        }
        tree.reindex();
        tree.root_mtime =
            tree.nodes.iter().filter(|(path, _)| !path.contains('/')).map(|(_, n)| n.mtime).max().unwrap_or(0);
        Ok(Some(tree))
    }
}
