//! The vault (format in docs/FORMAT.md, design in docs/DESIGN.md).
//!
//! A vault is its header (`main.crymovault`), immutable content blocks `b/` and on-demand
//! metadata: every writer publishes commits whose roots are four COW indexes — entries,
//! children, content layout and covers — and opening reads only the control area, the newest
//! commit of each writer and the pages a query touches.
//!
//! Several devices write as separate writers; what a vault shows is the merge of their views
//! (see `view.rs` for the merge and display rules).

mod commit;
mod drafts;
mod edit;
mod listing;
mod maintain;
mod retired;
mod session;
mod state;
mod sweep;
#[cfg(test)]
mod tests;
mod tree;
mod upload;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::activity::{self, Activity, ActivityReport, ReclaimConsent, WriterActivity};
use crate::block::{self, BlockWriter, FileReader, Owner, Segment};
use crate::cache::PageCache;
use crate::clock::Clock;
use crate::crypto::{ContentAlg, KdfParams};
use crate::entry::{self, ChildValue, Member, Record, Stored};
use crate::header::{self, HeaderBody, RecoveryKey, Secret, VaultKeys};
use crate::index::Index;
use crate::maintenance::{self, PlanHead, Reach};
use crate::meta::{self, Content, Entry, Kind, Place, Stamp, Tombstone, Versions};
use crate::object::Context;
use crate::object::PageRef;
use crate::preview;
use crate::publish::discover;
use crate::publish::{self, Anchor, CommitFields, DiscoveryFailure, DiscoveryIssue, Journal, Publisher, WriterState};
use crate::store::{StateLock, lock_state};
use crate::view::{self, Published, View};
use crate::{Error, Id, ObjectStore, Result};

use state::MAX_STATE_BYTES;

pub use drafts::{Draft, SaveStatus};
pub use state::{DeviceState, FileState, MemoryState, MountCacheAnchor, StateFile};
pub use sweep::{OptimizeOptions, OptimizeReport, SweepReport};
pub use upload::UploadSession;

const HEADER: &str = header::FILE_NAME;
/// Files uploaded per group: a group's blocks are all written before its metadata, so an
/// interrupted upload leaves at most one group's blocks unreferenced.
const ENTRIES_PER_COMMIT: usize = 1000;
/// Directories a group's files may be in: each one's children are edited in the commit that
/// announces the group, possibly a page apiece, and the announce is one step that must fit the
/// batch.
const PARENTS_PER_COMMIT: usize = 128;
/// Index pages a commit may draft before it is published, half the batch limit (16 MiB of
/// pages): the other half is room for the one entry step that crossed it (an entry spans at
/// most 255 KiB, a few leaves, plus its paths). Counted from bytes, so it follows the page size.
const COMMIT_BUDGET: usize = crate::object::MAX_BATCH_PAGES / 2;
// A pending publication (the pages of one commit) stays within a quarter of the state limit
// at any page size.
const _: () = assert!(crate::object::MAX_BATCH_PAGES * crate::object::PAGE_SIZE <= MAX_STATE_BYTES / 4);
/// Content versions one compaction run rewrites at most: each is an incomplete entry of the
/// one announcing commit, like the files of one upload group ([`ENTRIES_PER_COMMIT`]). A block
/// used by more versions than fit next to the others waits for a later run.
const COMPACT_VERSIONS: usize = ENTRIES_PER_COMMIT;
/// Manifest bytes counted per live segment when judging whether a block is sparse: a block's
/// manifest names every run in it, and rewriting the run writes its record again, so a block of
/// many tiny files is full of manifest, not empty, and rewriting it would gain nothing. About
/// one record with a 100-byte path and two devices; too high only makes compaction less eager.
const MANIFEST_ALLOWANCE: u64 = 256;
/// The parent under which compaction announces its incomplete entries: no entry has this ID,
/// so they are listed nowhere (a user never sees a maintenance run as "incomplete" copies of
/// files) while maintenance keeps their allocation.
const COMPACTION_PARENT: Id = Id([0xFE; 16]);
/// An edit leaving more pieces than this, averaging at most [`FRAGMENTED_MEAN_PIECE`] bytes,
/// rewrites the file whole instead of adding pieces.
const FRAGMENTED_PIECES: usize = 16;
const FRAGMENTED_MEAN_PIECE: u64 = 1 << 20;
/// Bytes of an unchanged range copied per read when an edit rewrites a file.
const REWRITE_READ: u64 = 4 << 20;
/// Times a refresh starts over (this identity continued elsewhere while it merged, or a plan
/// it had to make itself landed) before it gives up.
const REFRESH_ATTEMPTS: usize = 4;

/// Where a directory of [`Vault::mkdirs`] goes: under an existing directory, or under one the
/// same call makes earlier (by its position in the list), so a whole tree of new directories
/// is one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirParent {
    /// Under the directory that already has this ID (`Id::ROOT` for the vault root); a
    /// non-directory fails the call with [`Error::NotFound`].
    Existing(Id),
    /// Under the directory at this 0-based position in the same `mkdirs` list, which must
    /// come before the one placed under it; a later or missing position is
    /// [`Error::NotFound`].
    Made(usize),
}

/// Per-device settings that are not part of the vault.
#[derive(Clone, Debug)]
pub struct VaultConfig {
    /// Argon2id parameters for new password slots.
    pub kdf: KdfParams,
    /// Content algorithm of new blocks.
    pub alg: ContentAlg,
    /// Blocks uploaded at the same time; tune per store (a local disk, a WebDAV server).
    pub upload_parallelism: usize,
    /// Register content versions this device drops, for [`Vault::reclaim_retired`] (only on
    /// storage without complete listings). Off by default: an integrator that never offers
    /// that reclaim would only grow its device state (`cmvlt` turns it on).
    pub register_retired: bool,
    /// A directory of this device that keeps metadata pages across sessions, at most
    /// `DISK_CAPACITY` of them, so unlocking again does not download pages it
    /// already has. One directory per vault; `None` keeps them in memory only. Deleting it at
    /// any time only means pages are downloaded again.
    pub page_cache: Option<PathBuf>,
    /// When [`Vault::maintain_if_due`] runs maintenance (with the defaults): after this many
    /// metadata pages written by this device's commits since the last maintenance (about 2 MiB
    /// of superseded pages), …
    pub maintain_after_pages: u64,
    /// … after this many content versions this device dropped (their blocks may be free), …
    pub maintain_after_retired: u64,
    /// … or after this many blocks holding one file written on its own (shorter than full),
    /// which compaction packs together, …
    pub maintain_after_solo_blocks: u64,
    /// … or this many content bytes in such blocks. The same two thresholds decide, from the
    /// view, when compaction packs them.
    pub maintain_after_solo_bytes: u64,
    /// Compaction rewrites the live bytes of blocks filled below this
    /// percentage into full blocks; at 50 a run frees at least twice what it writes. 0 turns
    /// compaction off.
    pub compact_below_percent: u8,
    /// At most this many blocks of output per maintenance run (bounds how long one run holds
    /// the vault).
    pub compact_batch_blocks: u32,
    /// At most this many objects one [`Vault::maintain`] call deletes; the call returns
    /// [`MaintenanceStatus::Reclaiming`] with more to do, and the next call goes on with the
    /// same generation's plan. 0 deletes everything in one call. For an integrator that holds a
    /// lock while it maintains (CrymoMount: its NFS client tolerates only a bounded pause).
    pub reclaim_batch_objects: u64,
    /// How long an object must stay unneeded before [`Vault::sweep`] deletes it, in
    /// milliseconds on this device's clock; 7 days by default. Longer than any device's
    /// commit can take to reach storage after the view it was made on was read.
    pub sweep_grace_ms: u64,
    /// Whether [`Vault::optimize_if_due`] runs where space is reclaimed with a delay (off by
    /// default: there, tidying is the user's command).
    pub sweep_automatically: bool,
}

impl Default for VaultConfig {
    fn default() -> Self {
        VaultConfig {
            kdf: KdfParams::DEFAULT,
            alg: ContentAlg::Aes256Gcm,
            upload_parallelism: block::UPLOADERS,
            register_retired: false,
            page_cache: None,
            maintain_after_pages: 64,
            maintain_after_retired: 1,
            maintain_after_solo_blocks: 8,
            maintain_after_solo_bytes: 1 << 20,
            compact_below_percent: 50,
            compact_batch_blocks: 4,
            reclaim_batch_objects: 0,
            sweep_grace_ms: 7 * 24 * 60 * 60 * 1000,
            sweep_automatically: false,
        }
    }
}

/// One listed item. `id` addresses it in every other call; for a conflict copy it is derived
/// from the entry and the version (see [`meta::version_node`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    /// Addresses the item in every other call ([`Vault::stat`], [`Vault::open_file`], …).
    pub id: Id,
    /// The name the item is listed under in its directory; a conflict copy, or an item that
    /// lost its name to a newer same-named one, carries a tag.
    pub name: String,
    /// What the item is; a hard link is listed as [`Kind::File`].
    pub kind: Kind,
    /// Bytes of the shown content version; a symbolic link's target length; 0 for
    /// directories and other entries without content, and for a hard link whose file is gone.
    pub size: u64,
    /// Shown modification time, milliseconds (`mtime_ns / 1_000_000`).
    pub mtime_ms: u64,
    /// When the entry was created, milliseconds.
    pub created_ms: Option<u64>,
    /// A file whose upload has not finished: listed so the user sees it and can delete it, not
    /// readable.
    pub incomplete: bool,
    /// Permission bits set with [`Vault::set_attrs`]; `None` means the kind's default.
    pub mode: Option<u16>,
    /// The shown modification time in nanoseconds.
    pub mtime_ns: u64,
    /// The access time in nanoseconds: the one set with [`Vault::set_attrs`] or at upload,
    /// else the modification time.
    pub atime_ns: u64,
    /// The change time in nanoseconds: the time of the entry's newest stamp, never earlier
    /// than the older of the modification and creation times.
    pub ctime_ns: u64,
    /// When the entry was created, in nanoseconds; `None` when none is recorded (the root).
    pub created_ns: Option<u64>,
    /// `(uid, gid)` set with chown; `None` is the reader's own user.
    pub owner: Option<(u32, u32)>,
    /// Devices: the device number; 0 otherwise.
    pub rdev: u64,
    /// A hard link: the file whose content this name shows (size and attributes above are
    /// already the holder's).
    pub alias_of: Option<Id>,
    /// Names of the file: 1 plus the hard links to it (directories: 2).
    pub nlink: u32,
}

/// Attributes to set on one entry ([`Vault::set_attrs`]); `None` leaves that one as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attrs {
    /// The entry to change; for a hard link, the file it points at.
    pub node: Id,
    /// Permission bits, at most `0o7777`; a larger value fails the whole call with
    /// [`Error::InvalidRange`] before anything is written.
    pub mode: Option<u16>,
    /// Modification time in nanoseconds.
    pub mtime_ns: Option<u64>,
    /// Access time in nanoseconds.
    pub atime_ns: Option<u64>,
    /// `(uid, gid)` as set by chown.
    pub owner: Option<(u32, u32)>,
}

/// Attributes a file is uploaded with ([`Upload::attrs`]): written into its entry by the
/// commit that gives it its content, so an integrator that knows them (CrymoMount: the mode
/// and times its client set) needs no [`Vault::set_attrs`] commit afterwards. `None` leaves the
/// default, as [`Attrs`] does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UploadAttrs {
    /// Permission bits, at most `0o7777`; a larger value fails the whole upload with
    /// [`Error::InvalidRange`] before anything is written.
    pub mode: Option<u16>,
    /// Modification time in nanoseconds.
    pub mtime_ns: Option<u64>,
    /// Access time in nanoseconds.
    pub atime_ns: Option<u64>,
    /// `(uid, gid)` as set by chown.
    pub owner: Option<(u32, u32)>,
}

impl UploadAttrs {
    fn apply(&self, entry: &mut Entry, stamp: Stamp) {
        if let Some(mode) = self.mode {
            entry.mode = Some(meta::Set { value: mode, stamp });
        }
        if let Some(mtime_ns) = self.mtime_ns {
            entry.mtime = Some(meta::Set { value: mtime_ns, stamp });
        }
        if let Some(atime_ns) = self.atime_ns {
            entry.atime = Some(meta::Set { value: atime_ns, stamp });
        }
        if let Some(owner) = self.owner {
            entry.owner = Some(meta::Set { value: owner, stamp });
        }
    }
}

/// Identity and preconditions of one retryable packed upload. Persist in authenticated
/// caller state before publishing. The content stamp distinguishes another write of the same base.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadTicket {
    vault: Id,
    writer: Id,
    pending: Id,
    previous: Option<Id>,
    parent: Id,
    name: String,
    target: Option<Id>,
    base: Versions,
    directory: String,
    addressed: Option<Id>,
    stamp: u64,
}

impl UploadTicket {
    fn owns_registration(&self, record: &Record) -> bool {
        record.is_incomplete()
            && !record.entry.is_deleted()
            && record.entry.place.parent == self.parent
            && record.entry.place.name == self.name
            && record.entry.place.stamp.device == self.writer
    }

    /// The validated file name the ticket was planned with; the [`Upload`] submitted with it
    /// must carry the same name, or [`Vault::put_planned`] refuses the batch.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The entry IDs this ticket has registered as incomplete uploads: the current one and,
    /// once [`Vault::retry_upload`] has chosen a fresh one, the previous one. A caller that
    /// lists incomplete entries uses them to tell its own retries apart.
    pub fn registrations(&self) -> impl Iterator<Item = Id> {
        Some(self.pending).into_iter().chain(self.previous)
    }
    /// The ID the finished file has: the entry being replaced for a replacement, else the new
    /// entry. [`Vault::put_planned`] returns it for every ticket, done before or not.
    pub fn owner(&self) -> Id {
        self.target.unwrap_or(self.pending)
    }
}

/// One file to upload in a batch.
pub struct Upload<'a> {
    /// The file's name in its directory; an invalid one is [`Error::InvalidName`], and two
    /// uploads of one call with the same parent and name are [`Error::AlreadyExists`].
    pub name: String,
    /// Exactly how many bytes `reader` yields: the upload reads this many and no more, and
    /// fails with [`Error::Store`] if the reader ends sooner.
    pub size: u64,
    /// The content, read once from the start.
    pub reader: Box<dyn std::io::Read + Send + 'a>,
    /// Attributes written into the entry with the content; the default leaves every one at
    /// the kind's default.
    pub attrs: UploadAttrs,
    /// A JPEG or PNG of the file the application made: cleaned of
    /// its metadata and kept with the content version; `InvalidRange` before anything is
    /// written when it is not a small clean image.
    pub thumbnail: Option<Vec<u8>>,
}

/// One change for [`Vault::edit`]: bytes `[start, end)` of the file **as it was before the edit**
/// are replaced by `len` bytes read from `data`. Append: `start = end = size`; insert:
/// `start = end`; delete: `len = 0`; overwrite: `end - start = len`.
pub struct Splice<'a> {
    /// Where the replaced range begins in the file as it was before the edit; at most `end`,
    /// and not before the previous splice's `end`, else [`Error::InvalidRange`].
    pub start: u64,
    /// Where the replaced range ends (exclusive); at most the file's size before the edit,
    /// else [`Error::InvalidRange`].
    pub end: u64,
    /// Bytes `data` yields in place of the range; 0 deletes the range. A splice with an empty
    /// range and `len` 0 is ignored.
    pub len: u64,
    /// The new bytes, read once; exactly `len` of them.
    pub data: Box<dyn std::io::Read + Send + 'a>,
}

impl<'a> Splice<'a> {
    /// A splice replacing `[start, end)` with `bytes`.
    pub fn bytes(start: u64, end: u64, bytes: &'a [u8]) -> Splice<'a> {
        Splice { start, end, len: bytes.len() as u64, data: Box::new(bytes) }
    }
}

/// Whether the vault is opened to read only, or to read and write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read only: no writer identity is loaded, [`Vault::can_write`] is false and every
    /// mutating call fails with [`Error::ReadOnly`]. The device state still records the header
    /// epoch it unlocked.
    Read,
    /// Read and write under the writer identity kept in the [`DeviceState`] (a new one when
    /// the state has none); a publication the state left pending is resumed first.
    Write,
}

/// Where an entry is shown ([`Vault::places`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPlace {
    /// Addresses the entry in every other call.
    pub id: Id,
    /// The directory it is listed in; `Id::ROOT` at the top level.
    pub parent: Id,
    /// The name it is listed under ([`Vault::list`]: a conflict copy's name carries its tag).
    pub name: String,
    /// `parent's path/name`, without a leading slash.
    pub path: String,
    /// What the entry is; a hard link is listed as [`Kind::File`].
    pub kind: Kind,
}

/// What a vault's view holds, for a caller that keeps something it derived from the view
/// between calls (CrymoMount keeps the place of every entry between idle steps): two equal
/// revisions are the same view. [`Revision::same_others`] tells whether, in between, the view
/// took in no other writer's commit, so that only this device's own calls changed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision {
    roots: view::Roots,
    others: Vec<(Id, entry::Cover)>,
}

impl Revision {
    /// Whether both revisions include the same commits of every other writer.
    pub fn same_others(&self, other: &Revision) -> bool {
        self.others == other.others
    }
}

/// What deleting has left in the entries index ([`Vault::deletions`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Deletions {
    /// Entries the current view holds as deleted.
    pub deleted: u64,
    /// Of those, already in the compact form.
    pub compact: u64,
    /// Of those, full records that [`Vault::compact_deletions`] would shrink now.
    pub compactable: u64,
    /// Encoded bytes of the compactable records as they are now.
    pub compactable_bytes: u64,
    /// Encoded bytes the same records take in the compact form.
    pub compacted_bytes: u64,
    /// Writers in the vault other than this device; compaction needs none.
    pub other_writers: u64,
}

/// What [`Vault::compact_deletions`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeletionCompaction {
    /// This many deleted entries went to the compact form, in this many commits.
    Compacted {
        /// Deleted entries this call moved to the compact form.
        entries: u64,
        /// Commits this call published to do it.
        commits: u32,
    },
    /// The vault has writers besides this device: nothing is compacted. Another writer could
    /// still hold a deleted entry's full record and bring back a change it made concurrently;
    /// which name and place the entry then shows would depend on whether a device had dropped
    /// them.
    OtherWriters {
        /// Writers in the vault other than this device.
        writers: u64,
    },
    /// Discovery could not read every writer completely: nothing is compacted.
    Incomplete,
}

/// What [`Vault::maintain`] found or did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceReport {
    /// What the call did, or why it stopped; the counts below are 0 for a status under which
    /// nothing was planned.
    pub status: MaintenanceStatus,
    /// The generation planned or reclaimed (the current one for an audit).
    pub generation: u64,
    /// Objects the plan reclaims (or would, for an audit).
    pub objects: u64,
    /// Bytes of those objects, as stored.
    pub bytes: u64,
    /// Objects deleted by this call.
    pub deleted: u64,
    /// Blocks filled below [`VaultConfig::compact_below_percent`] whose live bytes this call
    /// rewrote into full blocks (for an audit: would rewrite).
    pub compacted_blocks: u64,
    /// Live bytes moved by that.
    pub compacted_bytes: u64,
    /// Deleted entries whose records this call's plan removed from the vault
    /// ([`Vault::purge_deletions`]).
    pub purged: u64,
}

/// The outcome of a maintenance or retired-content reclaim call: the `status` of a
/// [`MaintenanceReport`] or a [`RetiredReclaimReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceStatus {
    /// Immediate reclamation is unavailable because the store or another active writer uses incomplete listings.
    Unsupported,
    /// A writer could not be read completely: no plan is made rather than risk its data.
    Incomplete,
    /// Counted what reclaiming now would remove; nothing changed.
    Audited,
    /// A generation was reclaimed (or another device's unfinished one completed).
    Reclaimed,
    /// This call deleted its share ([`VaultConfig::reclaim_batch_objects`]) of a generation's
    /// objects and more remain: call again to go on. Counters are not reset.
    Reclaiming,
    /// Other devices write to this vault: reclaiming is the user's decision, made after seeing
    /// what they did lately ([`Vault::activity`], [`Vault::maintain_with_consent`]). Also
    /// returned when the consent given no longer matches: a writer has written since, or a
    /// new one joined. Nothing was compacted or deleted.
    NeedsConsent,
}

impl MaintenanceReport {
    fn status(status: MaintenanceStatus, generation: u64) -> Self {
        Self {
            status,
            generation,
            objects: 0,
            bytes: 0,
            deleted: 0,
            compacted_blocks: 0,
            compacted_bytes: 0,
            purged: 0,
        }
    }
}

/// What [`Vault::reclaim_retired`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredReclaim {
    /// Count what could be reclaimed; deletes nothing.
    Audit,
    /// Delete. The caller declares that this device is the only one writing to the vault and
    /// that every other device has finished syncing: a version another device edited offline
    /// may still use these blocks, and nothing on storage can show that.
    DeleteAsOnlyWriter,
}

/// What [`Vault::reclaim_retired`] found or deleted. Counts are for this call. Bytes are the
/// local object sizes, not a cloud quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredReclaimReport {
    /// [`MaintenanceStatus::Audited`] after counting, [`MaintenanceStatus::Reclaimed`] after
    /// deleting, [`MaintenanceStatus::Incomplete`] when a writer could not be read completely
    /// or this device has a publication pending (nothing counted beyond `registered` and
    /// `unrecorded`), [`MaintenanceStatus::NeedsConsent`] when deleting needs the user's
    /// consent ([`Vault::reclaim_retired_with_consent`]).
    pub status: MaintenanceStatus,
    /// Versions this device has registered.
    pub registered: u64,
    /// Versions that did not fit in the device-state budget.
    pub unrecorded: u64,
    /// Registered versions still present in the published view.
    pub unconfirmed: u64,
    /// Candidate blocks some current view still references.
    pub protected_blocks: u64,
    /// Candidate blocks not on this machine yet (not treated as already deleted).
    pub absent_blocks: u64,
    /// Unreferenced blocks this call could delete.
    pub reclaimable_blocks: u64,
    /// Bytes of those blocks, as stored.
    pub reclaimable_bytes: u64,
    /// Blocks this call deleted.
    pub deleted_blocks: u64,
    /// Bytes of those blocks, as stored.
    pub deleted_bytes: u64,
}

/// One member as [`Vault::members`] lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    /// The writer identity, as its commits and [`Vault::activity`] name it.
    pub writer: Id,
    /// The device name the identity joined with ([`DeviceState::set_label`]); may be empty.
    pub label: String,
    /// The newest commit of this identity the current view includes.
    pub seq: u64,
    /// The identity this device writes under now.
    pub this_device: bool,
    /// Retired by the user ([`Vault::retire_writer`]): it no longer takes part in the
    /// reclamation consent until it writes again.
    pub retired: bool,
}

/// A writer between operations (see [`Publisher::resume`]).
struct WriterSlot {
    journal: Box<dyn Journal>,
    state: WriterState,
    poisoned: bool,
}

/// Whether a refresh step finished, or the refresh is to start over from discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Done,
    Restart,
}

/// A page or block missing from storage: this session's view was reclaimed by maintenance on
/// another device. The caller refreshes ([`Vault::refresh`]) and retries.
fn stale(error: Error) -> Error {
    if maintenance::reclaimed(&error) { Error::StaleVersion } else { error }
}

/// One page of a directory listing; pass `next` back to continue.
pub struct ListPage {
    /// This page's children, sorted by name; at most the `limit` asked for.
    pub items: Vec<Listing>,
    /// Continues with the next page of the same directory; `None` on the last page.
    pub next: Option<ListCursor>,
}

/// Continues a listing of the same directory in the same view.
#[derive(Clone)]
pub struct ListCursor {
    dir: Id,
    cursor: crate::index::Cursor,
}

/// An unlocked vault: one device's session on it, holding the keys, the current view and,
/// when opened with [`Access::Write`], the device's writer identity. Made by [`Vault::unlock`]
/// or [`PreparedVault::publish`]; every operation is a method of it. Reads see the view of
/// the last [`Vault::refresh`] or of this device's last commit. A page or block that
/// maintenance on another device reclaimed meanwhile surfaces as [`Error::StaleVersion`]:
/// refresh and retry.
pub struct Vault {
    store: Arc<PageCache>,
    clock: Arc<dyn Clock>,
    config: VaultConfig,
    body: HeaderBody,
    keys: VaultKeys,
    expected_header: Vec<u8>,
    context: Context,
    /// Decoded metadata nodes by page ([`crate::index::NodeCache`]).
    nodes: crate::index::NodeCache,
    file: Arc<dyn StateFile>,
    device: Arc<Mutex<DeviceState>>,
    writer: Option<WriterSlot>,
    view: View,
    issues: Vec<DiscoveryIssue>,
    /// The newest maintenance generation some commit on storage names (0: none): what readers
    /// can learn of. A fact of storage, not of this device's state: a device that learned of a
    /// plan without publishing under it must still announce it before deleting.
    announced: u64,
    /// [`COMMIT_BUDGET`]; smaller in unit tests, to split changes of a few entries.
    budget: usize,
    /// Where a bounded reclaim ([`VaultConfig::reclaim_batch_objects`]) stopped: the
    /// generation, the chunk and object it goes on from, and whether this device planned the
    /// generation from its own view (the counters reset when such a generation finishes). In
    /// memory only: after a crash the deletions start over, and deleting what is gone costs
    /// little.
    reclaim_progress: Option<(u64, u32, usize, bool)>,
    /// The view holds more than this device's newest commit does: other writers' views it
    /// merged, or it is another writer's view. Publishing it makes this device's head current.
    behind: bool,
    /// [`MAX_STATE_BYTES`]; smaller in unit tests, so a retired-content record can miss the budget.
    state_limit: usize,
}

/// Initialization held in memory until the caller has delivered the recovery key.
pub struct PreparedVault {
    store: Arc<dyn ObjectStore>,
    config: VaultConfig,
    bytes: Vec<u8>,
    body: HeaderBody,
    keys: VaultKeys,
    recovery: RecoveryKey,
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn stamp(hlc: u64, device: u8) -> Stamp {
        Stamp { hlc, device: Id([device; 16]) }
    }
    fn registration(parent: Id, name: &str, device: u8) -> Record {
        let place = Place { parent, name: name.into(), stamp: stamp(5, device) };
        let mut record = Record::new(Entry::new(Id([1; 16]), Kind::File, place, 1));
        record.upload = Some(entry::Allocation { seed: [0; 16], blocks: 2 });
        record
    }
    fn ticket(target: Option<Id>, previous: Option<Id>) -> UploadTicket {
        UploadTicket {
            vault: Id([9; 16]),
            writer: Id([7; 16]),
            pending: Id([1; 16]),
            previous,
            parent: Id::ROOT,
            name: "f".into(),
            target,
            base: Versions::new(),
            directory: "/".into(),
            addressed: target,
            stamp: 5,
        }
    }

    #[test]
    fn the_default_configuration_is_the_documented_one() {
        let config = VaultConfig::default();
        assert_eq!(config.alg, ContentAlg::Aes256Gcm);
        assert_eq!(config.upload_parallelism, block::UPLOADERS);
        assert!(!config.register_retired);
        assert!(config.page_cache.is_none());
        assert_eq!(config.maintain_after_pages, 64);
        assert_eq!(config.maintain_after_retired, 1);
        assert_eq!(config.maintain_after_solo_blocks, 8);
        assert_eq!(config.maintain_after_solo_bytes, 1 << 20);
        assert_eq!(config.compact_below_percent, 50);
        assert_eq!(config.compact_batch_blocks, 4);
        assert_eq!(config.reclaim_batch_objects, 0);
    }

    // The constants relate as documented; checked when the tests are built.
    const _: () = assert!(COMPACT_VERSIONS == ENTRIES_PER_COMMIT);
    const _: () = assert!(PARENTS_PER_COMMIT <= ENTRIES_PER_COMMIT);
    const _: () = assert!(COMMIT_BUDGET == crate::object::MAX_BATCH_PAGES / 2 && COMMIT_BUDGET > 0);
    const _: () = assert!(REWRITE_READ >= FRAGMENTED_MEAN_PIECE);
    const _: () = assert!(FRAGMENTED_PIECES > 1 && REFRESH_ATTEMPTS > 1);

    #[test]
    fn the_compaction_parent_sorts_after_any_entry_id_made_this_millennium() {
        assert_ne!(COMPACTION_PARENT, Id::ROOT);
        let year_3000_ms = 32_503_680_000_000;
        let hlc = meta::next_hlc(year_3000_ms, 0).unwrap();
        let prefix = u64::from_be_bytes(COMPACTION_PARENT.0[..8].try_into().unwrap());
        assert!(prefix > hlc, "an entry ID starts with its clock value");
    }

    #[test]
    fn upload_attrs_apply_only_what_is_set() {
        let place = Place { parent: Id::ROOT, name: "f".into(), stamp: stamp(1, 1) };
        let mut entry = Entry::new(Id([1; 16]), Kind::File, place, 1);
        UploadAttrs::default().apply(&mut entry, stamp(2, 1));
        assert!(entry.mode.is_none() && entry.mtime.is_none() && entry.atime.is_none() && entry.owner.is_none());
        let attrs = UploadAttrs { mode: Some(0o640), mtime_ns: Some(7), atime_ns: None, owner: Some((1, 2)) };
        attrs.apply(&mut entry, stamp(3, 1));
        assert_eq!(entry.mode, Some(meta::Set { value: 0o640, stamp: stamp(3, 1) }));
        assert_eq!(entry.mtime, Some(meta::Set { value: 7, stamp: stamp(3, 1) }));
        assert!(entry.atime.is_none());
        assert_eq!(entry.owner, Some(meta::Set { value: (1, 2), stamp: stamp(3, 1) }));
    }

    #[test]
    fn a_ticket_owns_only_its_live_registration_in_its_place() {
        let ticket = ticket(None, None);
        assert!(ticket.owns_registration(&registration(Id::ROOT, "f", 7)));
        assert!(!ticket.owns_registration(&registration(Id::ROOT, "g", 7)), "another name");
        assert!(!ticket.owns_registration(&registration(Id([2; 16]), "f", 7)), "another directory");
        assert!(!ticket.owns_registration(&registration(Id::ROOT, "f", 8)), "another writer");
        let mut finished = registration(Id::ROOT, "f", 7);
        finished.upload = None;
        assert!(!ticket.owns_registration(&finished), "no longer incomplete");
        let mut deleted = registration(Id::ROOT, "f", 7);
        deleted.entry.tombstone = Some(Tombstone { stamp: stamp(9, 7), seen: Versions::new() });
        assert!(!ticket.owns_registration(&deleted), "withdrawn");
    }

    #[test]
    fn a_ticket_names_its_registrations_and_the_finished_files_id() {
        let fresh = ticket(None, None);
        assert_eq!(fresh.name(), "f");
        assert_eq!(fresh.registrations().collect::<Vec<_>>(), [Id([1; 16])]);
        assert_eq!(fresh.owner(), Id([1; 16]), "a new file keeps its registration's ID");
        let retried = ticket(Some(Id([3; 16])), Some(Id([2; 16])));
        assert_eq!(retried.registrations().collect::<Vec<_>>(), [Id([1; 16]), Id([2; 16])]);
        assert_eq!(retried.owner(), Id([3; 16]), "a replacement keeps the replaced file's ID");
    }

    #[test]
    fn a_splice_from_bytes_declares_their_length() {
        let splice = Splice::bytes(3, 5, b"abcd");
        assert_eq!((splice.start, splice.end, splice.len), (3, 5, 4));
        let empty = Splice::bytes(0, 0, b"");
        assert_eq!(empty.len, 0);
    }

    #[test]
    fn a_revision_compares_only_the_other_writers_commits() {
        let cover = |seq: u64| entry::Cover { seq, commit: PageRef { id: Id([8; 16]), digest: [0; 32] } };
        let a = Revision { roots: view::Roots::default(), others: vec![(Id([1; 16]), cover(1))] };
        let b = Revision { roots: view::Roots::default(), others: vec![(Id([1; 16]), cover(2))] };
        assert!(!a.same_others(&b));
        assert!(a.same_others(&a.clone()));
        assert!(!a.same_others(&Revision { roots: view::Roots::default(), others: Vec::new() }));
    }

    #[test]
    fn a_missing_object_is_stale_but_a_missing_name_is_not() {
        let block = Id([4; 16]).object_path("b");
        assert!(matches!(stale(Error::NotFound(block)), Error::StaleVersion));
        assert!(matches!(stale(Error::NotFound("photo".into())), Error::NotFound(_)));
        assert!(matches!(stale(Error::ReadOnly), Error::ReadOnly));
    }

    #[test]
    fn a_status_report_counts_nothing() {
        let report = MaintenanceReport::status(MaintenanceStatus::NeedsConsent, 3);
        assert_eq!(report.status, MaintenanceStatus::NeedsConsent);
        assert_eq!(report.generation, 3);
        assert_eq!((report.objects, report.bytes, report.deleted), (0, 0, 0));
        assert_eq!((report.compacted_blocks, report.compacted_bytes), (0, 0));
        assert_eq!(Deletions::default(), Deletions { deleted: 0, ..Deletions::default() });
    }
}
