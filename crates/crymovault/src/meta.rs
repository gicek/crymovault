//! The entry model: hybrid logical clock stamps, version vectors, and the deterministic,
//! field-wise merge of an entry's place, content versions and deletion (the entry and merge
//! rules in docs/FORMAT.md). How entries are stored is `entry.rs`.

use std::collections::BTreeMap;

use unicode_normalization::UnicodeNormalization;

use crate::block::Segment;
use crate::crypto;
use crate::error::{Error, Result};
use crate::id::Id;
use crate::preview::Preview;
use crate::thumbnail::Thumbnail;

/// When and by whom something was written: a hybrid logical clock value and the writer's
/// device ID. Stamps order by `hlc`, then by the device bytes, so no two writers produce
/// equal stamps and the newest stamp wins a merge deterministically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp {
    /// Hybrid logical clock: wall-clock milliseconds since the Unix epoch shifted left 16
    /// bits, with a 16-bit logical counter in the low bits ([`next_hlc`]).
    pub hlc: u64,
    /// ID of the writer device that produced the stamp.
    pub device: Id,
}

impl Stamp {
    /// Wall-clock milliseconds encoded in the stamp.
    pub fn physical_ms(&self) -> u64 {
        self.hlc >> 16
    }
}

/// Hybrid logical clock: never goes backwards, even if the wall clock does. The physical part
/// has 48 bits (about 8,900 years of milliseconds); a clock past that or an exhausted logical
/// part is an error, not a wrapped stamp.
pub fn next_hlc(now_ms: u64, last_seen: u64) -> Result<u64> {
    if now_ms > (u64::MAX >> 16) || last_seen == u64::MAX {
        return Err(Error::RequestTooLarge);
    }
    Ok((now_ms << 16).max(last_seen + 1))
}

/// What an entry is; fixed at creation. Only files hold content versions; every other kind
/// is deleted as soon as it has a tombstone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file: holds content versions.
    File,
    /// A directory; no content.
    Dir,
    /// A symbolic link: its target is part of the entry, fixed at creation; no content.
    Symlink,
    /// A named pipe; no content.
    Fifo,
    /// A Unix domain socket; no content.
    Socket,
    /// A block device; no content, the device number is the entry's `rdev`.
    Block,
    /// A character device; no content, the device number is the entry's `rdev`.
    Char,
}

impl Kind {
    /// Whether entries of this kind can hold content versions.
    pub fn has_content(self) -> bool {
        self == Kind::File
    }
    /// Whether entries of this kind carry a device number (`rdev`): block and character devices.
    pub fn is_device(self) -> bool {
        matches!(self, Kind::Block | Kind::Char)
    }
}

/// A value an operation sets on its own (chmod, utimes), merged by newest stamp like the place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Set<T> {
    /// The value set.
    pub value: T,
    /// When it was set; the newer stamp wins a merge.
    pub stamp: Stamp,
}

impl<T: Copy> Set<T> {
    fn newest(a: Option<Set<T>>, b: Option<Set<T>>) -> Option<Set<T>> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if b.stamp > a.stamp { b } else { a }),
            (a, b) => a.or(b),
        }
    }
}

/// Per entry, how many content versions each device has written. A version whose vector is
/// pointwise ≤ another's was seen (and replaced) by the writer of the other; otherwise the
/// two were written concurrently.
pub type Versions = BTreeMap<Id, u64>;

/// `a` ≤ `b` pointwise.
pub fn versions_le(a: &Versions, b: &Versions) -> bool {
    a.iter().all(|(device, n)| b.get(device).copied().unwrap_or(0) >= *n)
}

/// Pointwise maximum.
pub fn versions_join(a: &Versions, b: &Versions) -> Versions {
    let mut out = a.clone();
    for (device, n) in b {
        let slot = out.entry(*device).or_insert(0);
        *slot = (*slot).max(*n);
    }
    out
}

/// Where an entry is. Merged last-writer-wins: a lost rename keeps the data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// ID of the directory holding the entry; [`Id::ROOT`] for a child of the root.
    pub parent: Id,
    /// The entry's name in that directory: one NFC-normalized path component
    /// ([`normalize_name`]).
    pub name: String,
    /// Stamp of the latest change of place (creation, rename or move).
    pub stamp: Stamp,
}

/// One version of a file's content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    /// The version vector: how many content versions each device had written to the entry
    /// once this one was, this write included. Decides which versions supersede which.
    pub versions: Versions,
    /// Stamp of the write that produced the version; orders versions, newest first, and
    /// breaks ties between copies with equal vectors.
    pub stamp: Stamp,
    /// Length of the version's content in bytes.
    pub size: u64,
    /// Modification time the writer recorded for these bytes, in nanoseconds since the Unix
    /// epoch.
    pub mtime_ns: u64,
    /// Set on a version written by compaction (maintenance in docs/FORMAT.md): the version whose
    /// bytes it carries unchanged, in other blocks (the origin; a compaction of a relayout
    /// keeps the same origin). `stamp` is the origin's `hlc` with the compactor as device, so
    /// the file's shown time and its order among versions do not change. A relayout counts
    /// as its origin for deletion, and never stays next to a version that covers its origin
    /// (see [`merge_contents`]).
    pub origin: Option<Versions>,
    /// What the probe found in these bytes when they were written (`preview.rs`); a relayout
    /// carries its origin's. Copies of one version (same vector and stamp) may differ only here
    /// and in the thumbnail: merging joins them, field by field, the larger kept, something
    /// over nothing.
    pub preview: Option<Preview>,
    /// A picture of these bytes an application made and handed in (`thumbnail.rs`), kept like
    /// the preview: a relayout carries its origin's, copies of one version join.
    pub thumbnail: Option<Thumbnail>,
    /// In order; empty for empty files.
    pub segments: Vec<Segment>,
}

impl Content {
    /// `self` replaces `other`: it saw it, or it is the same version written later.
    fn supersedes(&self, other: &Content) -> bool {
        if self.versions == other.versions {
            self.stamp >= other.stamp
        } else {
            versions_le(&other.versions, &self.versions)
        }
    }

    /// Joins another copy of the same version (same vector and stamp): the preview and the
    /// thumbnail each keep the larger, something over nothing. Commutative, associative and
    /// idempotent.
    fn join_copy(&mut self, other: &Content) {
        let preview = |c: &Content| c.preview.as_ref().map(Preview::order_key);
        if preview(other) > preview(self) {
            self.preview = other.preview.clone();
        }
        let thumbnail = |c: &Content| c.thumbnail.as_ref().map(Thumbnail::order_key);
        if thumbnail(other) > thumbnail(self) {
            self.thumbnail = other.thumbnail.clone();
        }
    }

    /// Whether a write that saw `seen` (a tombstone, a replacing version) covers this version:
    /// it, or for a relayout the origin it has the bytes of.
    pub fn covered_by(&self, seen: &Versions) -> bool {
        versions_le(&self.versions, seen) || self.origin.as_ref().is_some_and(|origin| versions_le(origin, seen))
    }

    /// A relayout concurrent with `other` is redundant when `other` covers its origin: `other`
    /// saw the same bytes and went on from them (or is another relayout of them: then the
    /// newer stamp stays).
    fn yields_to(&self, other: &Content) -> bool {
        let Some(origin) = &self.origin else {
            return false;
        };
        if !versions_le(origin, &other.versions) {
            return false;
        }
        other.origin.as_ref() != Some(origin) || other.stamp > self.stamp
    }
}

/// A deletion and the content versions it saw. Content it did not see survives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tombstone {
    /// When the deletion was written.
    pub stamp: Stamp,
    /// The content versions the deleter saw, joined. A version not pointwise ≤ this
    /// survives the deletion.
    pub seen: Versions,
}

/// One node of the vault as every writer's records merge into it (the entry and merge rules
/// in docs/FORMAT.md): where it is, what it holds, and whether it is deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The entry's ID. [`Id::ROOT`] names the root directory, which is never stored as an
    /// entry.
    pub id: Id,
    /// What the entry is; fixed at creation.
    pub kind: Kind,
    /// Where the entry is: its parent directory and name as of the newest change of place.
    pub place: Place,
    /// Creation time of the entry in nanoseconds (0 only while a deleted entry has no content
    /// left). Replacing, editing, renaming and moving keep it; each content version has its own
    /// `mtime_ns`.
    pub created_ns: u64,
    /// Files: the versions no other version supersedes, newest stamp first. More than one means
    /// devices changed the content concurrently; the others are shown as conflict copies.
    /// Empty for directories.
    pub contents: Vec<Content>,
    /// The deletion record, if the entry was ever deleted. Whether it takes effect is
    /// [`Entry::is_deleted`]: a content version it did not see keeps a file alive.
    pub tombstone: Option<Tombstone>,
    /// Symlinks only: the target, written once at creation.
    pub link: Option<String>,
    /// Permission bits (at most `0o7777`) set by chmod; `None` shows the kind's default.
    pub mode: Option<Set<u16>>,
    /// A modification time (nanoseconds) set by utimes. Shown while it is newer than the
    /// current content version; writing content after it shows the content's time again.
    pub mtime: Option<Set<u64>>,
    /// An access time (nanoseconds) set by utimes; reading never sets it (`noatime`).
    /// `None` shows the modification time.
    pub atime: Option<Set<u64>>,
    /// `(uid, gid)` set by chown; `None` is the reader's own user.
    pub owner: Option<Set<(u32, u32)>>,
    /// Block and character devices: the device number, written once at creation.
    pub rdev: Option<u64>,
    /// A hard link: this entry is another name of the file `alias_of`, which holds the content
    /// and attributes. Written once at creation; a file only. When the
    /// holder is removed, one alias inherits its content and the others point to it.
    pub alias_of: Option<Id>,
}

impl Entry {
    /// A new entry with nothing set beyond what every entry has: no content, tombstone,
    /// link, attributes, device number or holder. Callers add what their kind needs.
    pub fn new(id: Id, kind: Kind, place: Place, created_ns: u64) -> Entry {
        Entry {
            id,
            kind,
            place,
            created_ns,
            contents: Vec::new(),
            tombstone: None,
            link: None,
            mode: None,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        }
    }

    /// Deleted if a tombstone saw every content version (always, for directories); a relayout
    /// counts as the version it has the bytes of.
    pub fn is_deleted(&self) -> bool {
        self.tombstone.as_ref().is_some_and(|t| self.contents.iter().all(|c| c.covered_by(&t.seen)))
    }

    /// The version shown under the entry's own name.
    pub fn current(&self) -> Option<&Content> {
        self.contents.first()
    }

    /// Content size; for a symlink the target's length, as `lstat` reports it.
    pub fn size(&self) -> u64 {
        if let Some(target) = &self.link {
            return target.len() as u64;
        }
        self.current().map_or(0, |c| c.size)
    }

    /// The modification time shown, in nanoseconds: a time set by utimes when its stamp is
    /// newer than the current content version, else the current version's `mtime_ns`, else
    /// the set time, else `created_ns`.
    pub fn mtime_ns(&self) -> u64 {
        match (self.mtime, self.current()) {
            (Some(set), Some(content)) if set.stamp > content.stamp => set.value,
            (_, Some(content)) => content.mtime_ns,
            (Some(set), None) => set.value,
            (None, None) => self.created_ns,
        }
    }

    /// The access time shown: set by utimes, else the modification time.
    pub fn atime_ns(&self) -> u64 {
        self.atime.map_or_else(|| self.mtime_ns(), |set| set.value)
    }

    /// When the entry's metadata last changed: the newest of its stamps, as nanoseconds.
    pub fn ctime_ns(&self) -> u64 {
        let stamps = [
            Some(self.place.stamp),
            self.mode.map(|set| set.stamp),
            self.mtime.map(|set| set.stamp),
            self.atime.map(|set| set.stamp),
            self.owner.map(|set| set.stamp),
            self.current().map(|content| content.stamp),
        ];
        let newest = stamps.into_iter().flatten().max().map_or(0, |stamp| stamp.physical_ms());
        newest.saturating_mul(1_000_000).max(self.created_ns)
    }

    /// Every content version's vector joined: what a write replacing all of them must cover.
    pub fn seen_versions(&self) -> Versions {
        self.contents.iter().fold(Versions::new(), |acc, c| versions_join(&acc, &c.versions))
    }

    /// Joins `other` into `self`: place by newest stamp, content versions by version vector,
    /// tombstones by union. Commutative, associative and idempotent.
    pub fn merge(&mut self, other: &Entry) {
        if other.place.stamp > self.place.stamp {
            self.place = other.place.clone();
        }
        self.created_ns = self.created_ns.max(other.created_ns);
        // Written once by the creator; copies agree, and the larger is kept should they not.
        self.link = self.link.take().max(other.link.clone());
        self.rdev = self.rdev.max(other.rdev);
        self.alias_of = self.alias_of.max(other.alias_of);
        self.mode = Set::newest(self.mode, other.mode);
        self.mtime = Set::newest(self.mtime, other.mtime);
        self.atime = Set::newest(self.atime, other.atime);
        self.owner = Set::newest(self.owner, other.owner);
        self.contents = merge_contents(self.contents.iter().chain(&other.contents));
        self.tombstone = match (self.tombstone.take(), &other.tombstone) {
            (Some(a), Some(b)) => {
                Some(Tombstone { stamp: a.stamp.max(b.stamp), seen: versions_join(&a.seen, &b.seen) })
            }
            (a, b) => a.or_else(|| b.clone()),
        };
        self.prune();
    }

    /// Drops content versions the tombstone saw: they can never be shown again, and keeping
    /// them would keep a deleted file's layout and blocks alive.
    pub fn prune(&mut self) {
        if let Some(t) = &self.tombstone {
            self.contents.retain(|c| !c.covered_by(&t.seen));
            // Nothing left to show: the creation time is not written again (merging takes the
            // largest, so an unseen version that survives elsewhere keeps it).
            if self.contents.is_empty() {
                self.created_ns = 0;
            }
        }
    }
}

/// The versions no other one supersedes, newest stamp first; among those, a relayout next to a
/// version that covers its base goes (the merge rules in docs/FORMAT.md). Both steps are functions
/// of the whole set, so the result does not depend on the order or grouping of the inputs.
pub fn merge_contents<'a>(all: impl Iterator<Item = &'a Content>) -> Vec<Content> {
    let mut out: Vec<Content> = Vec::new();
    for content in all {
        // Another copy of a version kept: the two join (what was added to either stays).
        if let Some(copy) = out.iter_mut().find(|kept| kept.versions == content.versions && kept.stamp == content.stamp)
        {
            copy.join_copy(content);
            continue;
        }
        if out.iter().any(|kept| kept.supersedes(content)) {
            continue;
        }
        out.retain(|kept| !content.supersedes(kept));
        out.push(content.clone());
    }
    if out.len() > 1 && out.iter().any(|c| c.origin.is_some()) {
        let antichain = out.clone();
        out.retain(|c| !antichain.iter().any(|other| other != c && c.yields_to(other)));
    }
    out.sort_by_key(|c| std::cmp::Reverse(c.stamp));
    out
}

/// ID under which a conflict copy (a non-current content version) is addressed: derived from
/// the entry and the version, so every device computes the same one.
pub fn version_node(entry: Id, content: &Content) -> Id {
    let mut data = Vec::with_capacity(16 + content.versions.len() * 24);
    data.extend_from_slice(&entry.0);
    for (device, n) in &content.versions {
        data.extend_from_slice(&device.0);
        data.extend_from_slice(&n.to_be_bytes());
    }
    let digest = crypto::sha256(&[&b"cmv/version"[..], &data].concat());
    Id(digest[..16].try_into().expect("16 bytes"))
}

/// NFC-normalizes and validates a single path component.
pub fn normalize_name(name: &str) -> Result<String> {
    let name: String = name.nfc().collect();
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(Error::InvalidName(name));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(n: u8) -> Id {
        Id([n; 16])
    }

    fn stamp(hlc: u64, device: u8) -> Stamp {
        Stamp { hlc, device: dev(device) }
    }

    fn entry(id: u8, parent: Id, name: &str, kind: Kind, hlc: u64, device: u8) -> Entry {
        let contents = match kind {
            Kind::File => vec![content(&[(device, 1)], hlc, device, 0)],
            _ => vec![],
        };
        Entry {
            id: Id([id; 16]),
            kind,
            place: Place { parent, name: name.into(), stamp: stamp(hlc, device) },
            created_ns: 0,
            contents,
            tombstone: None,
            link: (kind == Kind::Symlink).then(|| "target".into()),
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
            mode: None,
            mtime: None,
        }
    }

    fn content(versions: &[(u8, u64)], hlc: u64, device: u8, size: u64) -> Content {
        Content {
            versions: versions.iter().map(|(d, n)| (dev(*d), *n)).collect(),
            stamp: stamp(hlc, device),
            size,
            mtime_ns: hlc,
            origin: None,
            preview: None,
            thumbnail: None,
            segments: vec![],
        }
    }

    /// Merges `updates` in several orders (forward, reversed, doubled, rotated); all must agree.
    fn merged(updates: &[Entry]) -> Entry {
        let mut orders = vec![updates.to_vec()];
        orders.push(updates.iter().rev().cloned().collect());
        let mut doubled = updates.to_vec();
        doubled.extend(updates.iter().cloned());
        orders.push(doubled);
        if updates.len() >= 3 {
            let mut rotated = updates.to_vec();
            rotated.rotate_left(1);
            orders.push(rotated);
        }
        let results: Vec<Entry> = orders
            .iter()
            .map(|order| {
                let mut out = order[0].clone();
                order[1..].iter().for_each(|e| out.merge(e));
                out
            })
            .collect();
        assert!(results.windows(2).all(|w| w[0] == w[1]), "merge depends on order");
        results[0].clone()
    }

    #[test]
    fn copies_of_a_version_differing_only_in_preview_merge_to_one_in_any_order() {
        use crate::preview::{Format, KeyRange, Role};
        let plain = content(&[(1, 1)], 10, 1, 100);
        let with = |offset: u64| Content {
            preview: Some(Preview {
                format: Format::Pdf,
                duration_ms: None,
                pixels: None,
                ranges: vec![KeyRange { role: Role::CrossReference, offset, len: 100 - offset }],
            }),
            ..plain.clone()
        };
        let mut updates = Vec::new();
        for version in [plain.clone(), with(40), with(60)] {
            let mut update = entry(1, Id::ROOT, "a.pdf", Kind::File, 10, 1);
            update.contents = vec![version];
            updates.push(update);
        }
        let result = merged(&updates);
        assert_eq!(result.contents.len(), 1, "one version, not a conflict");
        assert!(result.contents[0].preview.is_some(), "a preview wins over none");
        // A newer copy of the version wins whatever its preview.
        let mut newer = updates[0].clone();
        newer.contents[0].stamp = stamp(11, 1);
        assert_eq!(merged(&[updates[1].clone(), newer.clone()]).contents, newer.contents);
    }

    #[test]
    fn places_merge_by_newest_stamp_in_any_order() {
        let a = entry(1, Id::ROOT, "a", Kind::File, 10, 1);
        let mut a2 = a.clone();
        a2.place = Place { name: "a2".into(), stamp: stamp(11, 2), ..a.place.clone() };
        let mut a3 = a.clone();
        a3.place = Place { name: "a3".into(), stamp: stamp(11, 3), ..a.place.clone() };
        assert_eq!(merged(&[a, a2, a3]).place.name, "a3");
    }

    #[test]
    fn rename_and_new_content_on_two_devices_both_survive() {
        let base = entry(1, Id::ROOT, "a.txt", Kind::File, 10, 1);
        let mut renamed = base.clone();
        renamed.place = Place { name: "b.txt".into(), stamp: stamp(20, 1), ..base.place.clone() };
        let mut edited = base.clone();
        edited.contents = vec![content(&[(1, 1), (2, 1)], 15, 2, 99)];
        let result = merged(&[base, renamed, edited]);
        assert_eq!(result.place.name, "b.txt");
        assert_eq!((result.contents.len(), result.size()), (1, 99), "the edit replaced what it saw");
    }

    #[test]
    fn concurrent_edits_keep_both_versions_and_a_later_write_settles_them() {
        let base = entry(1, Id::ROOT, "a.txt", Kind::File, 10, 1);
        let mut by_1 = base.clone();
        by_1.contents = vec![content(&[(1, 2)], 20, 1, 1)];
        let mut by_2 = base.clone();
        by_2.contents = vec![content(&[(1, 1), (2, 1)], 15, 2, 2)];
        let result = merged(&[base.clone(), by_1.clone(), by_2.clone()]);
        assert_eq!(result.contents.iter().map(|c| c.size).collect::<Vec<_>>(), vec![1, 2], "newest first");
        assert_ne!(version_node(result.id, &result.contents[0]), version_node(result.id, &result.contents[1]));

        let mut settled = base.clone();
        settled.contents = vec![content(&[(1, 3), (2, 1)], 30, 1, 3)];
        assert_eq!(merged(&[by_1, by_2, settled]).contents.len(), 1);
    }

    #[test]
    fn delete_loses_to_a_concurrent_edit_but_not_to_an_edit_it_saw() {
        let base = entry(1, Id::ROOT, "a.txt", Kind::File, 10, 1);
        let mut deleted = base.clone();
        deleted.tombstone = Some(Tombstone { stamp: stamp(30, 1), seen: base.seen_versions() });
        let mut edited = base.clone();
        edited.contents = vec![content(&[(1, 1), (2, 1)], 20, 2, 5)];
        let result = merged(&[base.clone(), deleted.clone(), edited.clone()]);
        assert!(!result.is_deleted(), "the deletion did not see the edit");
        assert_eq!(result.size(), 5);
        assert_eq!(result.contents.len(), 1, "the version the deletion saw is dropped");
        let gone = merged(&[base.clone(), deleted.clone()]);
        assert!(gone.is_deleted() && gone.contents.is_empty(), "a deleted file keeps no content");

        let mut after = result.clone();
        after.tombstone = Some(Tombstone { stamp: stamp(40, 1), seen: result.seen_versions() });
        assert!(merged(&[deleted, edited, after]).is_deleted());

        let dir = entry(2, Id::ROOT, "d", Kind::Dir, 10, 1);
        let mut gone = dir.clone();
        gone.tombstone = Some(Tombstone { stamp: stamp(20, 1), seen: Versions::new() });
        assert!(merged(&[dir, gone]).is_deleted());
    }

    #[test]
    fn the_same_version_written_later_never_conflicts_with_an_edit() {
        let base = entry(1, Id::ROOT, "a.txt", Kind::File, 10, 1);
        let mut rewritten = base.clone();
        rewritten.contents[0].stamp = stamp(50, 3);
        rewritten.contents[0].size = 7;
        let mut edited = base.clone();
        edited.contents = vec![content(&[(1, 1), (2, 1)], 20, 2, 5)];
        let result = merged(&[base.clone(), rewritten.clone(), edited]);
        assert_eq!((result.contents.len(), result.size()), (1, 5));
        assert_eq!(merged(&[base, rewritten]).size(), 7, "same version, newer stamp wins");
    }

    #[test]
    fn mode_and_mtime_merge_by_newest_stamp_and_a_later_write_shows_its_time() {
        let base = entry(1, Id::ROOT, "a.sh", Kind::File, 10, 1);
        let mut chmod_1 = base.clone();
        chmod_1.mode = Some(Set { value: 0o755, stamp: stamp(20, 1) });
        let mut chmod_2 = base.clone();
        chmod_2.mode = Some(Set { value: 0o700, stamp: stamp(21, 2) });
        let mut touched = base.clone();
        touched.mtime = Some(Set { value: 1234, stamp: stamp(22, 3) });
        let result = merged(&[base.clone(), chmod_1, chmod_2, touched.clone()]);
        assert_eq!(result.mode.map(|m| m.value), Some(0o700));
        assert_eq!(result.mtime_ns(), 1234, "utimes after the content shows its time");

        let mut written = base.clone();
        written.contents = vec![content(&[(1, 2)], 30, 1, 3)];
        assert_eq!(merged(&[touched, written]).mtime_ns(), 30, "content written after utimes");

        let link = entry(2, Id::ROOT, "l", Kind::Symlink, 10, 1);
        let mut gone = link.clone();
        gone.tombstone = Some(Tombstone { stamp: stamp(20, 1), seen: Versions::new() });
        let result = merged(&[link, gone]);
        assert!(result.is_deleted());
        assert_eq!(result.link.as_deref(), Some("target"));
    }

    /// A compaction's version of `base`: the same bytes, the compactor's count raised, the
    /// origin's hlc with the compactor as device.
    fn relayout(base: &Content, compactor: u8) -> Content {
        let mut versions = base.versions.clone();
        *versions.entry(dev(compactor)).or_insert(0) += 1;
        Content {
            versions,
            stamp: stamp(base.stamp.hlc, compactor),
            size: base.size,
            mtime_ns: base.mtime_ns,
            origin: Some(base.origin.clone().unwrap_or_else(|| base.versions.clone())),
            preview: base.preview.clone(),
            thumbnail: base.thumbnail.clone(),
            segments: vec![],
        }
    }

    #[test]
    fn a_relayout_yields_to_any_version_that_covers_its_origin_and_stands_in_for_it_otherwise() {
        let base = entry(1, Id::ROOT, "a.txt", Kind::File, 10, 1);
        let origin = base.contents[0].clone();
        let mut compacted = base.clone();
        compacted.contents = vec![relayout(&origin, 9)];
        // Alone, the relayout is the current version, shown at the origin's time.
        let alone = merged(&[base.clone(), compacted.clone()]);
        assert_eq!(alone.contents.len(), 1);
        assert!(alone.contents[0].origin.is_some());
        assert_eq!(alone.mtime_ns(), 10);
        // An edit made from the origin on a device that never saw the relayout wins alone.
        let mut edited = base.clone();
        edited.contents = vec![content(&[(1, 1), (2, 1)], 20, 2, 7)];
        let result = merged(&[base.clone(), compacted.clone(), edited.clone()]);
        assert_eq!((result.contents.len(), result.size()), (1, 7), "no conflict copy of the same bytes");
        assert!(result.contents[0].origin.is_none());
        // A second compaction of the relayout keeps the origin: the edit still wins over it.
        let mut again = base.clone();
        again.contents = vec![relayout(&compacted.contents[0], 8)];
        let result = merged(&[base.clone(), compacted.clone(), again.clone(), edited.clone()]);
        assert_eq!((result.contents.len(), result.size()), (1, 7));
        // Two devices compacting the same origin: the newer stamp stays, once.
        let mut other = base.clone();
        other.contents = vec![relayout(&origin, 11)];
        let result = merged(&[base.clone(), compacted.clone(), other.clone()]);
        assert_eq!(result.contents.len(), 1);
        assert_eq!(result.contents[0].stamp.device, dev(11));
        // A version concurrent with the origin itself is a real conflict: the relayout stands
        // in for the origin next to it.
        let mut concurrent = base.clone();
        concurrent.contents = vec![content(&[(3, 1)], 12, 3, 5)];
        let result = merged(&[base.clone(), compacted.clone(), concurrent.clone()]);
        assert_eq!(result.contents.len(), 2);
        // An edit that saw the relayout supersedes it like any version.
        let mut on_top = base.clone();
        on_top.contents = vec![content(&[(1, 1), (9, 1), (2, 1)], 30, 2, 8)];
        let result = merged(&[compacted.clone(), on_top]);
        assert_eq!((result.contents.len(), result.size()), (1, 8));
    }

    #[test]
    fn a_deletion_that_saw_the_origin_covers_its_relayouts() {
        let base = entry(1, Id::ROOT, "a.txt", Kind::File, 10, 1);
        let mut deleted = base.clone();
        deleted.tombstone = Some(Tombstone { stamp: stamp(30, 1), seen: base.seen_versions() });
        let mut compacted = base.clone();
        compacted.contents = vec![relayout(&base.contents[0], 9)];
        let mut twice = base.clone();
        twice.contents = vec![relayout(&compacted.contents[0], 8)];
        let result = merged(&[base.clone(), deleted.clone(), compacted, twice]);
        assert!(result.is_deleted() && result.contents.is_empty(), "compaction never brings a deleted file back");
        // A deletion that saw the relayout itself covers it too.
        let mut compacted = base.clone();
        compacted.contents = vec![relayout(&base.contents[0], 9)];
        let mut deleted_after = compacted.clone();
        deleted_after.tombstone = Some(Tombstone { stamp: stamp(40, 1), seen: compacted.seen_versions() });
        assert!(merged(&[base, compacted, deleted_after]).is_deleted());
    }

    #[test]
    fn hlc_is_monotonic() {
        assert_eq!(next_hlc(5, 0).unwrap(), 5 << 16);
        assert_eq!(next_hlc(5, (5 << 16) + 3).unwrap(), (5 << 16) + 4);
        assert_eq!(next_hlc(4, 5 << 16).unwrap(), (5 << 16) + 1);
        assert_eq!(next_hlc(5, u64::MAX), Err(Error::RequestTooLarge));
        assert_eq!(next_hlc((u64::MAX >> 16) + 1, 0), Err(Error::RequestTooLarge));
    }

    #[test]
    fn names_are_normalized_and_validated() {
        assert_eq!(normalize_name("Cafe\u{301}").unwrap(), "Caf\u{e9}");
        for bad in ["", ".", "..", "a/b"] {
            assert!(normalize_name(bad).is_err());
        }
    }
}
