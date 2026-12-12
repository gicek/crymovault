//! The mounted tree and its write cache, which survives a killed mount process.
//!
//! A file's uncommitted changes are byte spans over the vault content they were made against
//! ([`Dirty`]); the bytes are in an encrypted data file ([`DataFile`]), every change is a
//! record in an encrypted journal ([`Journal`]), and the whole tree is a snapshot the idle
//! thread writes as a checkpoint. A client's `fsync` / `COMMIT` syncs the data file and the
//! journal. The idle thread commits ([`Session::IDLE_STEPS`]); the unmount commits the rest,
//! holes as zeros. See the write cache in `docs/MOUNT.md`.
//!
//! Modules: `journal` and `data` are the encrypted cache files, `snapshot` how the tree is kept and
//! replayed between mounts, `dirty` a file's pending spans, `tree` the POSIX tree, `commit` the
//! uploads and edits into the vault, `settle` the renames and deletions, `merge` the overlay at
//! mount time; this file holds [`Session`] and the idle policy.

mod commit;
mod data;
mod dirty;
mod journal;
mod merge;
mod settle;
mod snapshot;
#[cfg(test)]
mod span_tests;
mod tree;

#[cfg(test)]
pub(crate) use commit::CUT_BEFORE_BATCH_SYNC;
#[cfg(test)]
pub(crate) use data::INLINE_SIDECAR_MAX;
pub use journal::{cache_files, remove_cache_files};
pub use tree::{Attr, SetAttrs, Special, TimeSet};

use crate::{Fail, remove_if_present, sync_directory};
use commit::{BATCH_FILES, align_file, ensure_dirs, finish_batch, recover, recover_stream, upload_new_files};
use crymovault::crypto::Key;
use crymovault::{Error, Id, MaintenanceReport, MaintenanceStatus, UploadSession, Vault};
use data::DataFile;
use dirty::Body;
use journal::Journal;
use merge::merge;
use settle::{Places, push_attrs, settle_tree, sync};
use snapshot::SNAP_NAME;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::sync::atomic::Ordering;
use tree::Tree;

/// Plaintext of one vault commit. A block object is 8 MiB and holds [`crymovault::block::CAPACITY`]
/// bytes; the manifest needs room in that same object, so a commit stays 64 KiB under the ceiling
/// and lands in one block.
pub(super) const COMMIT_BYTES: u64 = crymovault::block::CAPACITY as u64 - (64 << 10);

/// A data file whose dead bytes (overwritten, truncated, committed) exceed this and four times
/// its live bytes is rewritten ([`Session::rewrite_data_file`], called by the idle thread).
const DATA_REWRITE_MIN: u64 = 64 << 20;

/// Once nothing in the tree has been written for this long, every idle file is committed in
/// one batch (the idle thread and commits in docs/MOUNT.md).
const IDLE_COMMIT_MS: i64 = 3_000;

/// A file nobody wrote to for this long is committed even while others keep being written.
pub(super) const IDLE_MAX_WAIT_MS: i64 = 30_000;

/// Deletions one idle tick pushes at most ([`Session::settle_idle`]): a bound on how long one
/// tick holds the session (about a second).
const IDLE_REMOVALS: usize = 2_000;

/// Entries whose attributes one idle tick pushes at most ([`Session::push_idle_attrs`]): a
/// bound on how long one tick holds the session.
const IDLE_ATTRS: usize = 1_000;

/// The idle thread writes the snapshot of the whole tree once the journal beyond the last one
/// holds this many bytes or records (the bound on a replay after a crash: a record replays in
/// microseconds), or once the tree has been quiet this long ([`Session::checkpoint_idle`]).
/// A macOS `cp -R` sends about 19 SETATTR, 3 CREATE and 1 REMOVE per file (its `._` sidecar
/// is made and removed again), each a record, so 20,000 records are only about a thousand files.
const SNAPSHOT_JOURNAL_BYTES: u64 = 16 << 20;

pub(crate) const SNAPSHOT_JOURNAL_RECORDS: u64 = 200_000;

const SNAPSHOT_QUIET_MS: i64 = 10_000;

/// Objects one maintenance round deletes at most ([`crymovault::VaultConfig::reclaim_batch_objects`]): a
/// bound on how long one round holds the session; the next round goes on.
pub const RECLAIM_BATCH_OBJECTS: u64 = 4_000;

/// How long the whole tree must have been quiet (no write, nothing waiting to be committed)
/// before maintenance may run (the idle thread in docs/MOUNT.md): longer than [`IDLE_COMMIT_MS`], so a
/// folder copy is not stalled by a maintenance run between its batches.
const MAINTAIN_QUIET_MS: i64 = 10_000;

/// After a failed maintenance run, the next attempt waits this long.
const MAINTAIN_RETRY_MS: i64 = 60_000;

/// A changed file up to this size is rewritten whole in the packed batch instead of edited
/// on its own (an edit makes a block per file).
pub(super) const SMALL_REWRITE: u64 = 1 << 20;

/// How often a commit re-reads a file that keeps changing under it before giving up.
pub(super) const REBASE_ATTEMPTS: usize = 3;

#[cfg(test)]
pub(crate) static CRASH_AFTER_EDIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Calls of [`Tree::attr`] so far (tests: a READDIR page looks up only what it returns).
#[cfg(test)]
pub(crate) static ATTR_CALLS: AtomicU64 = AtomicU64::new(0);

/// A device-state receipt that does not match the cache: the cache directory or the device
/// state was restored from a backup, or the cache is damaged. The vault's own
/// `RollbackDetected` is about writer state; this one names the way out.
fn anchor_error(error: Error) -> Fail {
    match error {
        Error::RollbackDetected => Fail::CacheMismatch,
        other => other.into(),
    }
}

/// A mounted vault with its write cache: the vault, the mounted tree, and the cache directory
/// with the data file, the journal and the snapshot. The NFS procedures call the path-based
/// methods under one lock; the idle thread takes the same lock for each of
/// [`Session::IDLE_STEPS`] in turn. Paths are vault-relative as [`crate::clean`] makes them;
/// `""` is the root. Errors of the path-based methods are [`Fail::Os`] with the POSIX number
/// the client gets, unless the vault or the cache fails underneath.
pub struct Session {
    verifying: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub(super) vault: Vault,
    pub(super) tree: Tree,
    cache_dir: PathBuf,
    pub(super) key: Key,
    /// No maintenance attempt before this time (after a failed one).
    maintain_after_ms: i64,
    /// New files being streamed into the vault, by path (commits in docs/MOUNT.md).
    pub(super) streams: HashMap<String, UploadSession>,
    /// The tree changed since the snapshot was last written: the idle thread writes it at its
    /// next tick. Until then the journal has the changes.
    snapshot_dirty: bool,
    /// When the idle checkpoint last wrote the snapshot ([`Session::checkpoint_idle`]).
    last_snapshot_ms: i64,
    /// Some node may have attributes the vault does not have yet (set on any metadata call;
    /// cleared when [`Session::push_idle_attrs`] finds none left).
    attrs_pending: bool,
    /// The last attribute push filled its batch and more wait ([`Session::push_idle_attrs`]):
    /// maintenance waits for the rest, as it waits for pending deletions.
    attrs_backlog: bool,
    /// When the last metadata call came (wall clock, ms): deletions are pushed only after
    /// a pause, not between the calls of an `rm -rf` still running.
    last_change_ms: i64,
    /// The tree changed since it was loaded or last published (any call that changes it, or
    /// changes recovered from a previous mount): the unmount syncs. Judging from the tree
    /// alone would miss hard links made to committed files.
    unpublished: bool,
    /// The vault's entry places, kept between idle steps that push deletions ([`Places`]).
    pub(crate) places: Places,
}

/// One step of the idle thread: each runs under the session lock on its own, so their bounds
/// (about a second each) never add up in one hold. Returns `true` when it did a full batch
/// and more waits, so the next round should follow at once ([`IDLE_YIELD_MS`]) instead of
/// after [`IDLE_TICK_MS`].
pub type IdleStep = fn(&mut Session, i64) -> bool;

/// How often the idle thread runs [`Session::IDLE_STEPS`] when the last round found nothing
/// more to do.
pub const IDLE_TICK_MS: u64 = 500;

/// The shortest pause between rounds while a backlog remains ([`idle_pause`]).
pub const IDLE_YIELD_MS: u64 = 5;

/// How long the idle thread pauses after a round that took `took`: [`IDLE_TICK_MS`] when the
/// round found nothing more to do; while a backlog remains, as long as the round itself (at
/// least [`IDLE_YIELD_MS`], at most [`IDLE_TICK_MS`]), so the client gets the session half of
/// the time and the backlog still drains at the commit rate (a fixed tick would cap the commit
/// rate; the shortest pause alone would drain the backlog but slow the client's copy; the idle
/// thread in docs/MOUNT.md).
pub fn idle_pause(busy: bool, took: std::time::Duration) -> std::time::Duration {
    let tick = std::time::Duration::from_millis(IDLE_TICK_MS);
    if busy { took.clamp(std::time::Duration::from_millis(IDLE_YIELD_MS), tick) } else { tick }
}

impl Session {
    pub(crate) fn migration_in_progress(&self) -> bool {
        self.verifying.as_ref().is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Refuse NFS mutations while the initial protect comparison is running.
    /// Store false only after the protected registry entry is durable.
    pub fn guard_migration(&mut self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        self.verifying = Some(flag.clone());
        flag
    }

    fn resume_batch(&mut self) -> Result<(), Fail> {
        if !self.tree.pending_batch.is_empty() || !self.tree.stranded_streams.is_empty() {
            self.vault.refresh()?;
            while let Some(path) = self.tree.stranded_streams.last().cloned() {
                recover_stream(&mut self.vault, &mut self.tree, &path)?;
                self.tree.stranded_streams.pop();
            }
            finish_batch(&mut self.vault, &mut self.tree)?;
        }
        Ok(())
    }

    fn stop_streams_under(&mut self, path: &str) -> Result<(), Fail> {
        let prefix = format!("{path}/");
        let paths: Vec<_> =
            self.streams.keys().filter(|p| p.as_str() == path || p.starts_with(&prefix)).cloned().collect();
        for path in paths {
            self.streams.remove(&path);
            self.tree.stranded_streams.push(path);
        }
        self.resume_batch()
    }

    /// What the idle thread does every tick, in order; both backends run this list. An error
    /// is retried at the next tick: nothing leaves the cache.
    pub const IDLE_STEPS: [IdleStep; 6] = [
        |session, now| {
            let _ = session.checkpoint_idle(now);
            false
        },
        |session, now| session.commit_idle(now, IDLE_COMMIT_MS, IDLE_MAX_WAIT_MS).is_ok_and(|n| n >= BATCH_FILES),
        |session, now| session.push_idle_attrs(now, IDLE_COMMIT_MS, IDLE_ATTRS).is_ok_and(|n| n >= IDLE_ATTRS),
        |session, now| {
            session.settle_idle(now, IDLE_COMMIT_MS, IDLE_REMOVALS).is_ok_and(|did| did)
                && !session.tree.removed.is_empty()
        },
        |session, _| {
            let _ = session.rewrite_data_file(DATA_REWRITE_MIN);
            false
        },
        |session, now| {
            let result = session.maintain_if_due(now, MAINTAIN_QUIET_MS);
            let more = matches!(&result, Ok(Some(report)) if report.status == MaintenanceStatus::Reclaiming);
            crate::report_maintenance(result);
            more
        },
    ];

    /// The vault's object verifier, which authenticates every object of a local vault
    /// before unprotect retires it ([`crate::validate_vault_for_discard`]).
    pub fn object_verifier(&self) -> crymovault::ObjectVerifier {
        self.vault.object_verifier()
    }

    /// The commits this session's view covers, one per writer including this device, in
    /// writer order. Unprotect records them with the export and refuses to install the export
    /// when they change.
    pub fn writer_heads(&self) -> Vec<(Id, crymovault::PageRef)> {
        self.vault.writer_heads()
    }

    /// Refresh after settling the local journal, and pin the complete view for export.
    pub fn refresh_export(&mut self) -> Result<(crymovault::Revision, Vec<crymovault::MemberInfo>), Fail> {
        self.resume_batch()?;
        self.vault.refresh()?;
        if !self.vault.is_complete() {
            return Err(Fail::Bad("the vault view is incomplete; retry after all writers are available"));
        }
        self.tree = Tree::load(&self.vault)?;
        if self.tree.nodes.values().any(|node| node.incomplete) {
            return Err(Fail::Bad("the vault has unfinished uploads; resolve them before exporting"));
        }
        Ok((self.vault.revision(), self.vault.members()))
    }

    /// Opens the session: creates `cache_dir` as needed, then loads the tree from the
    /// snapshot and journal a previous mount left there (replaying its journaled changes,
    /// adopting its uploads that reached the vault, removing stale cache files) or, with no
    /// cache, from the vault alone. [`Fail::CacheMismatch`] when the cache and this device's
    /// record of it disagree; vault and I/O errors as they come. The vault is left open until
    /// the session is dropped.
    pub fn new(vault: Vault, cache_dir: PathBuf) -> Result<Session, Fail> {
        std::fs::create_dir_all(&cache_dir)?;
        let key = vault.mount_cache_key();
        let id = vault.vault_id();

        let (tree, recovered) = match Tree::load_snapshot(&cache_dir, &key, &vault)? {
            Some(mut snap) => {
                // Changes after the snapshot, from the journal (a mount that died mid-tick).
                snap.replay_journal(&vault, &cache_dir, &key, id)?;
                sync_directory(&cache_dir)?;
                snap.prepare_receipt(snap.receipt)?;
                Journal::remove_others(&cache_dir, Some(snap.journal_generation))?;
                DataFile::remove_others(&cache_dir, snap.cache.as_ref().map(|cache| cache.generation))?;
                snap.drop_mount_sidecars();
                let mut current = Tree::load(&vault)?;
                let mut registrations = HashSet::new();
                for node in snap.nodes.values_mut() {
                    let Body::Dirty(dirty) = &node.body else { continue };
                    let Some(ticket) = dirty.batch.as_ref().or(dirty.stream_ticket.as_ref()) else { continue };
                    registrations.extend(ticket.registrations());
                    if (dirty.batch.is_some() || dirty.finish_cut.is_some())
                        && let Some(owner) = vault.uploaded(ticket)?
                    {
                        node.vault_id.get_or_insert(owner);
                        node.body = if dirty.batch.is_some() {
                            let size = dirty.len;
                            node.clear_pending_attrs();
                            Body::Clean { size }
                        } else {
                            let cut = dirty.finish_cut.ok_or(Fail::Bad("stream completion boundary missing"))?;
                            dirty.after(cut, vault.content_version(owner)?, cut)
                        };
                    }
                }
                current
                    .nodes
                    .retain(|_, n| !(n.incomplete && n.vault_id.is_some_and(|id| registrations.contains(&id))));
                let mut tree = merge(snap, current);
                recover(&vault, &mut tree)?;
                for (path, node) in &tree.nodes {
                    if let Body::Dirty(dirty) = &node.body {
                        if dirty.batch.is_some() {
                            tree.pending_batch.push(path.clone());
                        }
                        if dirty.stream_ticket.is_some() {
                            tree.stranded_streams.push(path.clone());
                        }
                    }
                }
                // Merging renamed or added what the journal does not know: the journal must
                // continue this tree, not the snapshot it was replayed over.
                // A restored copy can share every inherited byte and receipt.
                // Persist independent authentication for future appends before serving.
                if let Some(data) = &mut tree.cache {
                    data.begin_append_range();
                } else {
                    tree.data_scope = Id::random();
                }
                tree.save(&cache_dir, &key, id)?;
                (tree, true)
            }
            None => {
                Journal::remove_others(&cache_dir, None)?;
                DataFile::remove_others(&cache_dir, None)?;
                let mut tree = Tree::load(&vault)?;
                tree.attach_journal(&cache_dir, &key, id);
                (tree, false)
            }
        };
        Ok(Session {
            verifying: None,
            vault,
            tree,
            cache_dir,
            key,
            maintain_after_ms: i64::MIN,
            streams: HashMap::new(),
            snapshot_dirty: false,
            last_snapshot_ms: 0,
            attrs_pending: true,
            attrs_backlog: false,
            last_change_ms: 0,
            unpublished: recovered,
            places: Places::default(),
        })
    }

    /// Whether `path` is a directory, its size and mtime (tests).
    #[cfg(test)]
    pub(crate) fn lookup(&self, path: &str) -> Result<(bool, u64, i64), Fail> {
        self.tree.lookup(path)
    }
    /// The names in the directory at `path` (`""` for the root), sorted, hard links
    /// included. `ENOENT` when there is no such entry, `ENOTDIR` when it is not a directory.
    pub fn list(&self, path: &str) -> Result<Vec<String>, Fail> {
        self.tree.list(path)
    }
    /// `Tree::list_from`: one page of a directory listing in fileid order.
    pub fn list_from(&self, dir: &str, after: u64, want: usize) -> Result<Vec<(u64, String)>, Fail> {
        self.tree.list_from(dir, after, want)
    }
    /// The attributes of the entry at `path`; the root has file id 1. `ENOENT` when there is
    /// none.
    pub fn attr(&self, path: &str) -> Result<Attr, Fail> {
        self.tree.attr(path)
    }
    /// Creates a symlink to `target` at `path`, stable on return (see [`Session::mkdir`]).
    /// `EEXIST` when the name is taken, `EINVAL` for an empty target, `ENAMETOOLONG` for one
    /// past the vault's limit, `ENOENT` or `ENOTDIR` for the parent.
    pub fn symlink(&mut self, path: &str, target: &str) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.symlink(path, target)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// The target of the symlink at `path`. `ENOENT` when there is no entry, `EINVAL` when it
    /// is not a symlink.
    pub fn readlink(&self, path: &str) -> Result<String, Fail> {
        self.tree.readlink(path)
    }
    /// The path a hard link is another name of, if `path` is one.
    pub fn link_target(&self, path: &str) -> Option<String> {
        self.tree.link_target(path)
    }
    /// The path of the entry with this fileid; `None` when no entry has it.
    pub fn path_of(&self, fileid: u64) -> Option<String> {
        self.tree.path_of(fileid)
    }
    /// Makes `path` another name of the file at `existing`, stable on return; the vault gets
    /// the alias at the next sync. `EEXIST` when the name is taken, `ENOENT` when `existing`
    /// is missing, `EPERM` when it is a directory, `ENOENT` or `ENOTDIR` for the parent.
    pub fn link(&mut self, existing: &str, path: &str) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.link(existing, path)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// Creates a fifo, socket or device node at `path` with the given permission bits and
    /// device number, stable on return. `EEXIST` when the name is taken, `ENOENT` or
    /// `ENOTDIR` for the parent.
    pub fn mknod(&mut self, path: &str, kind: Special, mode: u16, rdev: u64) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.mknod(path, kind, mode, rdev)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// `O_EXCL` creation; a retransmission with the same verifier succeeds again.
    pub fn create_exclusive(&mut self, path: &str, verf: u64) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.create_exclusive(path, verf)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// One `setattr`: size, mode, owner and times, in that order.
    pub fn set_attrs(&mut self, path: &str, attrs: &SetAttrs) -> Result<(), Fail> {
        self.resume_batch()?;
        if let Some(size) = attrs.size {
            let free = self.free_space();
            self.tree.truncate(&self.vault, path, size, free)?;
        }
        if let Some(mode) = attrs.mode {
            self.tree.chmod(path, mode)?;
        }
        self.tree.set_owner_and_times(path, attrs)?;
        self.note_changed();
        Ok(())
    }
    /// Commits the files nobody wrote to for `quiet_ms` once the tree is quiet, or for
    /// `max_wait_ms` regardless, at most `BATCH_FILES` a call; returns how many. New and small
    /// changed files go up together, packed into shared blocks; the others one at a time.
    pub fn commit_idle(&mut self, now_ms: i64, quiet_ms: i64, max_wait_ms: i64) -> Result<usize, Fail> {
        self.resume_batch()?;
        let mut paths = self.tree.idle_files(now_ms, quiet_ms, max_wait_ms);
        if paths.is_empty() {
            return Ok(0);
        }
        paths.truncate(BATCH_FILES);
        let timing = timing();
        let started = std::time::Instant::now();
        // The pending bytes and every change so far are durable in the data file and the
        // journal before anything goes to the vault: a crash replays them and this commit is
        // made again. Each step that lands is journaled in turn.
        self.tree.sync_journal()?;
        let t_snapshot = started.elapsed();
        ensure_dirs(&mut self.vault, &mut self.tree, Some(&paths))?;
        let t_dirs = started.elapsed();
        upload_new_files(&mut self.vault, &mut self.tree, &paths)?;
        let t_batch = started.elapsed();
        let mut singles = 0;
        for path in &paths {
            if matches!(self.tree.nodes.get(path).map(|node| &node.body), Some(Body::Dirty(_))) {
                self.commit_file(path, true)?;
                singles += 1;
            }
        }
        let t_singles = started.elapsed();
        // Their attributes go now, not all at the unmount.
        let attrs = push_attrs(&mut self.vault, &mut self.tree, &paths)?;
        let t_attrs = started.elapsed();
        // Every step is in the journal; the checkpoint is the idle thread's.
        self.snapshot_dirty = true;
        if timing {
            eprintln!(
                "timing: commit_idle files={} total={}ms (journal sync {}ms, dirs {}ms, batch {}ms, {} single files {}ms, {} attrs {}ms)",
                paths.len(),
                started.elapsed().as_millis(),
                t_snapshot.as_millis(),
                (t_dirs - t_snapshot).as_millis(),
                (t_batch - t_dirs).as_millis(),
                singles,
                (t_singles - t_batch).as_millis(),
                attrs,
                (t_attrs - t_singles).as_millis()
            );
        }
        Ok(paths.len())
    }
    /// Whether a new file at `path` is being streamed into the vault (tests).
    #[cfg(test)]
    pub(crate) fn streaming(&self, path: &str) -> bool {
        self.streams.contains_key(path)
    }
    #[cfg(test)]
    pub(crate) fn streams_open(&self) -> usize {
        self.streams.len()
    }
    /// [`Session::quiet`] (tests).
    #[cfg(test)]
    pub(crate) fn quiet_for_tests(&self, now_ms: i64, quiet_ms: i64) -> bool {
        self.quiet(now_ms, quiet_ms)
    }
    /// Deletions not yet pushed to the vault (tests).
    #[cfg(test)]
    pub(crate) fn pending_removals(&self) -> usize {
        self.tree.removed.len()
    }

    /// `Tree::rewrite_data_file`; the idle thread calls it with `DATA_REWRITE_MIN`.
    pub fn rewrite_data_file(&mut self, min_dead: u64) -> Result<bool, Fail> {
        let started = std::time::Instant::now();
        let rewritten = self.tree.rewrite_data_file(&self.cache_dir, &self.key, self.vault.vault_id(), min_dead)?;
        if rewritten && timing() {
            eprintln!("timing: rewrite_data_file total={}ms", started.elapsed().as_millis());
        }
        Ok(rewritten)
    }

    /// Maintenance (compaction and reclaim, [`Vault::maintain_if_due`]) once the tree has been
    /// quiet for `quiet_ms` (the idle thread in docs/MOUNT.md); `None` when it is not quiet, not due, or
    /// the vault is on storage without complete listings. Holds the session for the run, like
    /// a commit. After a failure the next attempt waits `MAINTAIN_RETRY_MS`.
    pub fn maintain_if_due(&mut self, now_ms: i64, quiet_ms: i64) -> Result<Option<MaintenanceReport>, Fail> {
        self.resume_batch()?;
        if now_ms < self.maintain_after_ms || !self.quiet(now_ms, quiet_ms) {
            return Ok(None);
        }
        // Not between the batches of a push: every batch of deletions retires versions and
        // makes maintenance due, and a run between batches walks the whole vault for the
        // few blocks that batch freed, then makes the next batch rebuild its places (the idle
        // thread in docs/MOUNT.md). The last batch's round leaves nothing pending, and the
        // next round maintains. The same for attribute pushes: each batch commits pages that
        // make maintenance due again, so pushes and maintenance runs would take turns, each
        // run reclaiming the pages the previous push replaced.
        if !self.tree.removed.is_empty() || self.attrs_backlog {
            return Ok(None);
        }
        let started = std::time::Instant::now();
        match self.vault.maintain_if_due() {
            Ok(report) => {
                if report.is_some() && timing() {
                    eprintln!("timing: maintain total={}ms", started.elapsed().as_millis());
                }
                // Due but unable to run (a writer not completely readable, storage without
                // complete listings, other writers whose devices only the user can vouch for):
                // it stays due, so wait as after a failure instead of trying again every tick.
                if report.as_ref().is_some_and(|report| {
                    matches!(
                        report.status,
                        MaintenanceStatus::Incomplete
                            | MaintenanceStatus::Unsupported
                            | MaintenanceStatus::NeedsConsent
                    )
                }) {
                    self.maintain_after_ms = now_ms.saturating_add(MAINTAIN_RETRY_MS);
                }
                Ok(report)
            }
            Err(error) => {
                self.maintain_after_ms = now_ms.saturating_add(MAINTAIN_RETRY_MS);
                Err(error.into())
            }
        }
    }

    /// Sets the permission bits of the entry at `path` (masked to what the vault stores);
    /// journaled, not synced. `ENOENT` when there is none; the root is left as it is.
    pub fn chmod(&mut self, path: &str, mode: u16) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.chmod(path, mode)?;
        self.note_changed();
        Ok(())
    }
    /// Sets the modification time of the entry at `path`, in milliseconds since the epoch;
    /// journaled, not synced. `ENOENT` when there is none; the root is left as it is.
    pub fn set_times(&mut self, path: &str, mtime_ms: u64) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.set_times(path, mtime_ms)?;
        self.note_changed();
        Ok(())
    }
    /// Journaled and the journal file synced before the call returns: the NFS client does
    /// not deliver a directory fsync, and RFC 1813 has the directory operations stable on
    /// reply (durability in docs/MOUNT.md). An unchecked
    /// CREATE ([`Session::create`]) is the one exception: the client's COMMIT of the file's
    /// bytes syncs it, and a `cp -R` makes three per file.
    pub fn mkdir(&mut self, path: &str) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.mkdir(path)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// An unchecked create: journaled, not synced (see [`Session::mkdir`]).
    pub fn create(&mut self, path: &str) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.create(path)?;
        self.note_changed();
        Ok(())
    }
    /// A guarded create (`EXIST` when the name is taken), stable on return.
    pub fn create_guarded(&mut self, path: &str) -> Result<(), Fail> {
        self.create(path)?;
        self.tree.sync_journal_file()
    }
    /// Up to `len` bytes of the file at `path` from `offset`, from the write cache and the
    /// vault: fewer at the end of the file, none past it. `ENOENT` when there is no entry,
    /// `EISDIR` for a directory, `EINVAL` for a symlink or special file, `EIO` while an
    /// upload of the file is still incomplete.
    pub fn read(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, Fail> {
        self.tree.read(&self.vault, path, offset, len)
    }
    /// Removes the name `path`, stable on return: one name of a hard-linked file leaves the
    /// file under its other names; the last name removes the file from the vault at the next
    /// sync. A stream into the file is abandoned. `ENOENT` when there is no entry, `EPERM`
    /// for a directory.
    pub fn unlink(&mut self, path: &str) -> Result<(), Fail> {
        self.stop_streams_under(path)?;
        self.tree.unlink(path)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// Removes the empty directory at `path`, stable on return. `EINVAL` for the root,
    /// `ENOENT` when there is no entry, `ENOTDIR` when it is not a directory, `ENOTEMPTY`
    /// when it has entries.
    pub fn rmdir(&mut self, path: &str) -> Result<(), Fail> {
        self.resume_batch()?;
        self.tree.rmdir(path)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }
    /// Moves `from` to `to`, stable on return, with everything under it and the hard links
    /// that point into it. A file replaces a file, a directory replaces an empty directory;
    /// renaming a file onto another name of itself leaves both in place. Streams under either
    /// path are abandoned. `ENOENT` when `from` is missing, `EINVAL` when `to` is inside
    /// `from`, `ENOTDIR` or `EISDIR` when the kinds differ, `ENOTEMPTY` when the directory in
    /// the way has entries, `ENOENT` or `ENOTDIR` for the destination's parent.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Fail> {
        self.stop_streams_under(from)?;
        self.stop_streams_under(to)?;
        self.tree.rename(from, to)?;
        self.note_changed();
        self.tree.sync_journal_file()
    }

    /// Writes `data` at `offset` into the file at `path`, into the write cache: journaled,
    /// not synced (the client's COMMIT syncs). A file the vault holds becomes dirty on its
    /// first write. Once a full commit's worth of new bytes lies below the first hole, the
    /// file is committed to the vault before the call returns. `ENOENT` when there is no
    /// entry, `EISDIR` for a directory, `EINVAL` for a symlink or special file, `EIO` while an
    /// upload of the file is still incomplete, `ENOSPC` when the cache volume lacks the room
    /// the file grows by, `EFBIG` when the end overflows or an in-memory `._` sidecar grows
    /// past its limit.
    pub fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<(), Fail> {
        self.resume_batch()?;
        // The data file exists from the first write on; a mount that only reads leaves none.
        self.tree.ensure_data_file(&self.cache_dir, &self.key, self.vault.vault_id())?;
        let free = self.free_space();
        self.tree.write(&self.vault, path, offset, data, free)?;
        self.unpublished = true;
        if self.tree.ready_to_commit(path) {
            self.commit_file(path, false)?;
        }
        Ok(())
    }

    /// Sets the size of the file at `path` to `size` bytes, cutting or extending with zeros;
    /// journaled, not synced. Nothing happens when a file the vault holds already has that
    /// size. Errors as for [`Session::write`].
    pub fn truncate(&mut self, path: &str, size: u64) -> Result<(), Fail> {
        self.resume_batch()?;
        let free = self.free_space();
        self.tree.truncate(&self.vault, path, size, free)?;
        self.note_changed();
        Ok(())
    }

    /// Bytes free on the cache volume, for [`Tree::check_growth`]; unlimited when the volume
    /// cannot be asked (the write itself then fails with the real error).
    fn free_space(&self) -> u64 {
        self.space().map_or(u64::MAX, |(frsize, _, bavail)| bavail.saturating_mul(frsize))
    }

    /// Whether the journal has records not yet synced to disk (tests).
    #[cfg(test)]
    pub(crate) fn journal_unsynced(&self) -> bool {
        self.tree.journal.as_ref().is_some_and(|journal| journal.unsynced.load(Ordering::Relaxed))
    }

    /// Takes in what other writers committed meanwhile (tests; a mount refreshes when an
    /// upload resumes or a commit lands).
    #[cfg(test)]
    pub(crate) fn refresh_vault(&mut self) -> Result<(), Fail> {
        Ok(self.vault.refresh()?)
    }

    /// Tests only (no backend commits on close; the idle thread does): commits the file's
    /// pending bytes now unless it has a hole, as an idle commit of this one file would.
    #[cfg(test)]
    pub(crate) fn close_file(&mut self, path: &str) -> Result<(), Fail> {
        let kind = self.tree.nodes.get(path).map(|node| (node.is_dir, !matches!(node.body, Body::Dirty(_))));
        let Some((is_dir, clean)) = kind else {
            return Ok(());
        };
        if is_dir || clean {
            return Ok(());
        }
        if self.tree.has_hole(path) {
            self.note_changed();
            return Ok(());
        }
        self.commit_file(path, true)?;
        if push_attrs(&mut self.vault, &mut self.tree, &[path.to_string()])? > 0 {
            self.note_changed();
        }
        Ok(())
    }

    /// One file's pending bytes into the vault ([`align_file`], which journals every step).
    fn commit_file(&mut self, path: &str, finish: bool) -> Result<(), Fail> {
        self.resume_batch()?;
        let timing = timing();
        let started = std::time::Instant::now();
        ensure_dirs(&mut self.vault, &mut self.tree, Some(std::slice::from_ref(&path.to_string())))?;
        let progress = align_file(&mut self.vault, &mut self.tree, &mut self.streams, path, finish)?;
        if progress {
            // The journal has every step; the idle thread writes the snapshot.
            self.snapshot_dirty = true;
        }
        if timing {
            eprintln!("timing: commit_file finish={finish} total={}ms", started.elapsed().as_millis());
        }
        Ok(())
    }

    /// What `statfs` reports: the cache directory's volume (fragment size, blocks, blocks
    /// available), so programs see real free space rather than a made-up number.
    pub fn space(&self) -> Result<(u64, u64, u64), Fail> {
        let stat = rustix::fs::statvfs(&self.cache_dir).map_err(std::io::Error::from)?;
        Ok((stat.f_frsize, stat.f_blocks, stat.f_bavail))
    }

    /// Writes the snapshot now: the checkpoint after which the journal starts anew. Does not
    /// commit into the vault.
    pub fn save_snapshot(&mut self) -> Result<(), Fail> {
        self.tree.save(&self.cache_dir, &self.key, self.vault.vault_id())?;
        self.snapshot_dirty = false;
        Ok(())
    }

    /// Every call that changes the tree comes through here (the journal has the change
    /// already): the unmount must sync, the
    /// snapshot is due, attributes may be pending, and the tree is not quiet.
    fn note_changed(&mut self) {
        self.unpublished = true;
        self.snapshot_dirty = true;
        self.attrs_pending = true;
        self.last_change_ms = crate::now_ms();
    }

    /// Nothing written, changed or waiting to be committed for `quiet_ms`: background work
    /// that holds the session long (attributes, deletions, maintenance) may run without
    /// stalling a copy or an `rm -rf` in progress.
    fn quiet(&self, now_ms: i64, quiet_ms: i64) -> bool {
        now_ms >= self.last_change_ms.saturating_add(quiet_ms) && self.tree.quiet(now_ms, quiet_ms)
    }

    /// Once nothing was written or changed for `quiet_ms`, pushes up to `limit` deletions (and
    /// the renames around them) to the vault instead of leaving them all for the unmount (an
    /// `rm -rf` of a large tree would otherwise make the next unmount take minutes).
    pub fn settle_idle(&mut self, now_ms: i64, quiet_ms: i64, limit: usize) -> Result<bool, Fail> {
        self.resume_batch()?;
        if self.tree.removed.is_empty() || !self.quiet(now_ms, quiet_ms) {
            return Ok(false);
        }
        let timing = timing();
        let started = std::time::Instant::now();
        let removed = self.tree.removed.len();
        ensure_dirs(&mut self.vault, &mut self.tree, None)?;
        let paths: Vec<String> = self.tree.nodes.keys().cloned().collect();
        // Deletions and renames that went are made again after a crash, harmlessly: the
        // checkpoint can wait for the idle thread.
        settle_tree(&mut self.vault, &mut self.tree, &paths, Some(limit), &mut self.places)?;
        self.snapshot_dirty = true;
        if timing {
            eprintln!("timing: settle_idle removed={removed} total={}ms", started.elapsed().as_millis());
        }
        Ok(true)
    }

    /// Once the tree is quiet, pushes the pending attributes of entries the vault already has
    /// (directories included: `cp` and Finder set a directory's mode and times after its
    /// contents, long after it was created), at most `limit` per call so the session is not
    /// held for long. Otherwise they would all wait for the unmount.
    pub fn push_idle_attrs(&mut self, now_ms: i64, quiet_ms: i64, limit: usize) -> Result<usize, Fail> {
        self.resume_batch()?;
        if !self.attrs_pending || !self.quiet(now_ms, quiet_ms) {
            return Ok(0);
        }
        let paths: Vec<String> = self
            .tree
            .nodes
            .iter()
            .filter(|(_, node)| {
                !matches!(node.body, Body::Dirty(_)) && node.vault_id.is_some() && node.has_pending_attrs()
            })
            .map(|(path, _)| path.clone())
            .take(limit + 1)
            .collect();
        if paths.len() <= limit {
            self.attrs_pending = false;
        }
        self.attrs_backlog = paths.len() > limit;
        let paths = &paths[..paths.len().min(limit)];
        let started = std::time::Instant::now();
        let pushed = push_attrs(&mut self.vault, &mut self.tree, paths)?;
        if pushed > 0 {
            self.snapshot_dirty = true;
            if timing() {
                eprintln!("timing: push_idle_attrs pushed={pushed} total={}ms", started.elapsed().as_millis());
            }
        }
        Ok(pushed)
    }

    /// What a client's `fsync` / `COMMIT` asks for: everything written so far is durable. The
    /// data file and the journal are synced; the snapshot can wait for the idle thread.
    pub fn make_durable(&mut self) -> Result<(), Fail> {
        self.tree.sync_journal()
    }

    /// How many spans a dirty file's pending bytes are in (tests).
    #[cfg(test)]
    pub(crate) fn span_count(&self, path: &str) -> usize {
        match self.tree.nodes.get(path).map(|node| &node.body) {
            Some(Body::Dirty(dirty)) => dirty.spans.len(),
            _ => 0,
        }
    }

    /// The idle thread's checkpoint step, each tick: writes the snapshot if the tree changed
    /// since the last one. While the tree changes, each round only makes the journal and the
    /// data file durable; the snapshot of the whole tree (its cost grows with the tree, so
    /// writing it every round would hold the session for a large part of a folder copy; the
    /// write cache in docs/MOUNT.md) is written once the journal has grown past `SNAPSHOT_JOURNAL_BYTES` or
    /// `SNAPSHOT_JOURNAL_RECORDS` (what a replay after a crash works through), or once the
    /// tree has been quiet for `SNAPSHOT_QUIET_MS`.
    pub fn checkpoint_idle(&mut self, now_ms: i64) -> Result<(), Fail> {
        if !self.snapshot_dirty {
            return Ok(());
        }
        self.tree.sync_journal()?;
        let (bytes, records) = self.tree.journal_load();
        // Quiet here means no call changed or wrote anything for a while; files waiting to be
        // committed do not keep the checkpoint from being written (they are journaled). The
        // idle thread's own steps (commits, pushed deletions) dirty the tree too: while they
        // work through a backlog on a quiet tree, one snapshot per quiet period, not per round.
        let quiet = now_ms >= self.last_change_ms.saturating_add(SNAPSHOT_QUIET_MS)
            && now_ms >= self.tree.latest_write_ms.saturating_add(SNAPSHOT_QUIET_MS)
            && now_ms >= self.last_snapshot_ms.saturating_add(SNAPSHOT_QUIET_MS);
        if bytes < SNAPSHOT_JOURNAL_BYTES && records < SNAPSHOT_JOURNAL_RECORDS && !quiet {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let nodes = self.tree.nodes.len();
        self.save_snapshot()?;
        self.last_snapshot_ms = now_ms;
        if timing() {
            eprintln!("timing: snapshot nodes={nodes} total={}ms", started.elapsed().as_millis());
        }
        Ok(())
    }

    /// Writes the snapshot now if the tree changed since the last one (tests and callers that
    /// want a checkpoint regardless of the idle policy).
    pub fn save_snapshot_if_dirty(&mut self) -> Result<(), Fail> {
        if self.snapshot_dirty { self.save_snapshot() } else { Ok(()) }
    }

    /// The journal generation the snapshot on disk names (tests): one more after each snapshot.
    #[cfg(test)]
    pub(crate) fn snapshot_generation(&self) -> u64 {
        self.tree.journal_generation
    }

    /// Commits the write cache into the vault, removes it, and loads the tree again.
    pub fn publish(&mut self) -> Result<(), Fail> {
        self.sync_unpublished(true)
    }

    fn sync_unpublished(&mut self, reload: bool) -> Result<(), Fail> {
        self.tree.finish_receipt(&self.cache_dir)?;
        self.resume_batch()?;
        if !self.unpublished {
            return Ok(());
        }
        self.tree.sync_journal()?;
        sync(&mut self.vault, &mut self.tree, &mut self.streams)?;
        // Load while the cache can still be retried. After unlink, no caller may
        // continue appending to the retired journal, even if final confirmation fails.
        let fresh = if reload { Some(Tree::load(&self.vault)?) } else { None };
        self.tree.prepare_receipt([0; 32])?;
        remove_if_present(&self.cache_dir.join(SNAP_NAME))?;
        if let Some(mut tree) = fresh {
            tree.attach_journal(&self.cache_dir, &self.key, self.vault.vault_id());
            self.tree = tree;
        }
        self.tree.receipt = [0; 32];
        self.tree.directory_sync_pending = true;
        self.unpublished = false;
        self.snapshot_dirty = false;
        self.tree.finish_receipt(&self.cache_dir)?;
        DataFile::remove_others(&self.cache_dir, None)?;
        Journal::remove_others(&self.cache_dir, None)
    }

    /// Maintenance after [`Session::finish`], with nothing left to wait for.
    pub fn maintain_finished(vault: &mut Vault) -> Result<Option<MaintenanceReport>, Fail> {
        let started = std::time::Instant::now();
        let mut report = vault.maintain_if_due()?;
        // Nobody waits for the session at the unmount: finish a bounded reclaim here.
        while let Some(partial) = &report
            && partial.status == MaintenanceStatus::Reclaiming
        {
            let deleted = partial.deleted;
            report = vault.maintain_if_due()?.map(|next| MaintenanceReport { deleted: deleted + next.deleted, ..next });
        }
        if report.is_some() && timing() {
            eprintln!("timing: maintain total={}ms", started.elapsed().as_millis());
        }
        Ok(report)
    }

    /// [`Session::publish`] at the unmount: the session ends, so the tree is not loaded again
    /// from the vault afterwards.
    pub fn finish(mut self) -> Result<Vault, Fail> {
        self.sync_unpublished(false)?;
        Ok(self.vault)
    }
}

/// `CRYMOMOUNT_TIMING` set: the commit steps print how long they took (stderr), read once.
pub(super) fn timing() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("CRYMOMOUNT_TIMING").is_some())
}
