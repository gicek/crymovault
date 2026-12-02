//! What the devices writing to a vault did lately, and the user's consent to reclaim space
//! while other devices write to it (space reclamation in docs/DESIGN.md).
//!
//! Activity is read off the stamps the entries already carry; nothing is logged for it. Each
//! entry contributes its latest change: deleted, written (added or modified), placed (added
//! or moved) or attributes set. An entry's ID begins with the clock value of its creation, and
//! the place an entry is created with carries that same stamp, so a place still at that stamp
//! is where the entry was added and any later one is a move.

use std::collections::BTreeMap;

use crate::entry::Record;
use crate::error::{Error, Result};
use crate::id::Id;
use crate::meta::{Entry, Kind, Stamp, Versions};

/// What happened to an entry last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Change {
    /// Created: a folder, link or special file made, or a file's first content written.
    Added,
    /// A file's content replaced or edited.
    Modified,
    /// Renamed or moved.
    Moved,
    /// Permission bits, times or owner set.
    Attributes,
    /// Removed; its name and folder may already have left the vault ([`Activity::name`]).
    Deleted,
}

/// One entry's latest change ([`crate::Vault::activity`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    /// The entry's ID.
    pub entry: Id,
    /// What the entry is: file, folder, link or special file.
    pub kind: Kind,
    /// The entry's latest change.
    pub change: Change,
    /// Wall-clock milliseconds of the writer that made the change (its hybrid clock).
    pub time_ms: u64,
    /// The writer identity that made it. `None` for a file whose latest content was moved to
    /// other blocks by maintenance: that keeps the original time, not who wrote it.
    pub writer: Option<Id>,
    /// The entry's name; `None` for a deleted entry whose name has left the vault (compacted).
    pub name: Option<String>,
    /// The folder the entry is in (or was in, when deleted), as a path without a leading
    /// slash (`""` is the vault root); `None` when that folder is no longer listed.
    pub folder: Option<String>,
}

/// One writer identity and its latest change still in the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterActivity {
    /// The writer identity's ID.
    pub writer: Id,
    /// The device name the identity joined with.
    pub label: String,
    /// The identity this device writes under now.
    pub this_device: bool,
    /// Retired by the user; not part of the reclamation consent until it writes again.
    pub retired: bool,
    /// The newest commit of this identity the current view includes.
    pub seq: u64,
    /// The newest change this identity made that the vault still shows a trace of (a place,
    /// content version, attribute or deletion), in wall-clock milliseconds. `None` when
    /// everything it did has been superseded by later changes.
    pub last_change_ms: Option<u64>,
    /// Entries whose latest change is this identity's.
    pub latest_changes: u64,
}

/// [`crate::Vault::activity`]: every writer identity, and the most recent changes, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityReport {
    /// Every writer identity in the vault, this device's included.
    pub writers: Vec<WriterActivity>,
    /// The latest change of each entry, newest first, at most the `limit` passed to
    /// [`crate::Vault::activity`].
    pub recent: Vec<Activity>,
    /// Whether every writer was read completely; an incomplete report may miss changes.
    pub complete: bool,
}

/// The user's consent to reclaim space in a vault other devices write to: the other writer
/// identities and the newest commit of each, as the user saw them ([`crate::Vault::activity`]).
/// Valid only while nothing changes: if one of them has written since, or a new one joined,
/// reclaiming asks again ([`crate::vault::MaintenanceStatus::NeedsConsent`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimConsent {
    writers: BTreeMap<Id, u64>,
}

impl ReclaimConsent {
    pub(crate) fn new(writers: BTreeMap<Id, u64>) -> Self {
        Self { writers }
    }

    /// The other writer identities and the newest commit seen of each.
    pub fn writers(&self) -> &BTreeMap<Id, u64> {
        &self.writers
    }

    /// A short text form for a caller that hands the consent over a command line:
    /// `<writer>:<seq>` pairs joined by commas, or `none` when there is no other writer.
    pub fn to_token(&self) -> String {
        if self.writers.is_empty() {
            return "none".to_string();
        }
        self.writers.iter().map(|(writer, seq)| format!("{}:{seq}", writer.encode())).collect::<Vec<_>>().join(",")
    }

    /// Parses what [`ReclaimConsent::to_token`] produced; surrounding whitespace is ignored.
    /// Returns [`Error::InvalidName`] when a pair lacks its colon, a writer ID does not decode,
    /// a sequence number is not an unsigned integer or a writer appears twice.
    pub fn from_token(token: &str) -> Result<Self> {
        let token = token.trim();
        let mut writers = BTreeMap::new();
        if token == "none" {
            return Ok(Self { writers });
        }
        for pair in token.split(',') {
            let invalid = || Error::InvalidName("consent token".into());
            let (writer, seq) = pair.split_once(':').ok_or_else(invalid)?;
            let writer = Id::decode(writer).ok_or_else(invalid)?;
            let seq = seq.parse::<u64>().map_err(|_| invalid())?;
            if writers.insert(writer, seq).is_some() {
                return Err(invalid());
            }
        }
        Ok(Self { writers })
    }
}

/// The clock value an entry was created at: the first eight bytes of its ID.
fn created_hlc(id: Id) -> u64 {
    u64::from_be_bytes(id.0[..8].try_into().expect("eight bytes"))
}

fn total(versions: &Versions) -> u64 {
    versions.values().sum()
}

/// The latest change to `record`, its stamp, and whether the stamp's device made it. `None`
/// for an entry no listing shows (a hidden entry, one in a removed folder) unless deleted, and
/// for a deleted file that never had content and is not a hard link: an upload's entry,
/// removed when the upload replaced an existing file or was withdrawn, is bookkeeping rather
/// than something the user deleted.
pub(crate) fn latest(record: &Record) -> Option<(Change, Stamp, bool)> {
    let entry = &record.entry;
    if entry.is_deleted() {
        let tombstone = entry.tombstone.as_ref().expect("deleted");
        if entry.kind == Kind::File && entry.alias_of.is_none() && tombstone.seen.is_empty() {
            return None;
        }
        return Some((Change::Deleted, tombstone.stamp, true));
    }
    record.shown?;
    // Candidates with a rank that breaks ties within one stamp: an upload's attributes share
    // its content's stamp, and the content is what the user did.
    let mut best: Option<(Stamp, u8, Change, bool)> = None;
    let mut consider = |stamp: Stamp, rank: u8, change: Change, attributed: bool| {
        if best.as_ref().is_none_or(|(s, r, ..)| (stamp, rank) > (*s, *r)) {
            best = Some((stamp, rank, change, attributed));
        }
    };
    let place = if entry.place.stamp.hlc == created_hlc(entry.id) { Change::Added } else { Change::Moved };
    consider(entry.place.stamp, 1, place, true);
    if let Some(content) = entry.contents.iter().max_by_key(|content| content.stamp) {
        // A relayout carries its origin's time with the compactor as device; it is classified
        // by the bytes it carries, and not attributed.
        let (versions, attributed) = match &content.origin {
            Some(origin) => (origin, false),
            None => (&content.versions, true),
        };
        let change = if total(versions) <= 1 { Change::Added } else { Change::Modified };
        consider(content.stamp, 2, change, attributed);
    }
    for stamp in attribute_stamps(entry) {
        consider(stamp, 0, Change::Attributes, true);
    }
    best.map(|(stamp, _, change, attributed)| (change, stamp, attributed))
}

fn attribute_stamps(entry: &Entry) -> impl Iterator<Item = Stamp> + '_ {
    [entry.mode.as_ref().map(|s| s.stamp), entry.mtime.as_ref().map(|s| s.stamp)]
        .into_iter()
        .chain([entry.atime.as_ref().map(|s| s.stamp), entry.owner.as_ref().map(|s| s.stamp)])
        .flatten()
}

/// Every stamp in `record` and whether its device made that change (not a relayout's), for
/// each writer's latest change.
pub(crate) fn stamps(record: &Record) -> impl Iterator<Item = Stamp> + '_ {
    let entry = &record.entry;
    let place = (!record.is_compact()).then_some(entry.place.stamp);
    let contents = entry.contents.iter().filter(|content| content.origin.is_none()).map(|content| content.stamp);
    place.into_iter().chain(contents).chain(entry.tombstone.as_ref().map(|t| t.stamp)).chain(attribute_stamps(entry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::{Content, Place, Set, Tombstone};

    fn stamp(hlc: u64, device: u8) -> Stamp {
        Stamp { hlc, device: Id([device; 16]) }
    }

    /// A shown file created at clock 100 by device 1, placed with the creation stamp.
    fn file() -> Record {
        let mut id = Id([7; 16]);
        id.0[..8].copy_from_slice(&100u64.to_be_bytes());
        let place = Place { parent: Id::ROOT, name: "a".into(), stamp: stamp(100, 1) };
        let mut record = Record::new(Entry::new(id, Kind::File, place, 0));
        record.shown = Some(Id::ROOT);
        record
    }

    fn content(versions: &[(u8, u64)], hlc: u64, device: u8) -> Content {
        Content {
            versions: versions.iter().map(|(d, n)| (Id([*d; 16]), *n)).collect(),
            stamp: stamp(hlc, device),
            size: 1,
            mtime_ns: 0,
            origin: None,
            preview: None,
            thumbnail: None,
            segments: Vec::new(),
        }
    }

    #[test]
    fn a_placed_entry_is_added_until_it_moves() {
        let mut record = file();
        record.entry.kind = Kind::Dir;
        assert_eq!(latest(&record), Some((Change::Added, stamp(100, 1), true)));
        record.entry.place.stamp = stamp(150, 2);
        assert_eq!(latest(&record), Some((Change::Moved, stamp(150, 2), true)));
    }

    #[test]
    fn the_first_content_adds_a_file_and_later_ones_modify_it() {
        let mut record = file();
        record.entry.contents = vec![content(&[(1, 1)], 110, 1)];
        assert_eq!(latest(&record), Some((Change::Added, stamp(110, 1), true)));
        record.entry.contents = vec![content(&[(1, 1), (2, 1)], 120, 2)];
        assert_eq!(latest(&record), Some((Change::Modified, stamp(120, 2), true)));
        // A rename after the write is the latest change.
        record.entry.place.stamp = stamp(130, 1);
        assert_eq!(latest(&record), Some((Change::Moved, stamp(130, 1), true)));
    }

    #[test]
    fn concurrent_versions_report_the_newest() {
        let mut record = file();
        record.entry.contents = vec![content(&[(1, 2)], 120, 1), content(&[(1, 1), (2, 1)], 125, 2)];
        assert_eq!(latest(&record), Some((Change::Modified, stamp(125, 2), true)));
    }

    #[test]
    fn a_relayout_keeps_its_origins_change_without_a_writer() {
        let mut record = file();
        let mut moved = content(&[(1, 1), (3, 1)], 110, 3);
        moved.origin = Some([(Id([1; 16]), 1)].into_iter().collect());
        record.entry.contents = vec![moved];
        assert_eq!(latest(&record), Some((Change::Added, stamp(110, 3), false)));
        assert_eq!(stamps(&record).collect::<Vec<_>>(), vec![stamp(100, 1)]);
    }

    #[test]
    fn attributes_are_the_latest_change_only_when_newer() {
        let mut record = file();
        record.entry.contents = vec![content(&[(1, 1)], 110, 1)];
        // An upload's attributes share its content's stamp: the write is reported.
        record.entry.mode = Some(Set { value: 0o600, stamp: stamp(110, 1) });
        assert_eq!(latest(&record).map(|l| l.0), Some(Change::Added));
        record.entry.mtime = Some(Set { value: 5, stamp: stamp(140, 2) });
        assert_eq!(latest(&record), Some((Change::Attributes, stamp(140, 2), true)));
    }

    #[test]
    fn deletion_wins_and_a_later_write_brings_the_entry_back() {
        let mut record = file();
        record.entry.contents = vec![content(&[(1, 1)], 110, 1)];
        record.shown = None;
        let seen: Versions = [(Id([1; 16]), 1)].into_iter().collect();
        record.entry.tombstone = Some(Tombstone { stamp: stamp(120, 2), seen });
        record.entry.contents.clear();
        assert_eq!(latest(&record), Some((Change::Deleted, stamp(120, 2), true)));
        // Modification wins over deletion: a version the tombstone did not see revives it.
        record.entry.contents = vec![content(&[(1, 2)], 130, 1)];
        record.shown = Some(Id::ROOT);
        assert_eq!(latest(&record), Some((Change::Modified, stamp(130, 1), true)));
    }

    #[test]
    fn a_deleted_upload_that_never_had_content_is_not_reported() {
        let mut record = file();
        record.shown = None;
        record.entry.tombstone = Some(Tombstone { stamp: stamp(120, 1), seen: Versions::new() });
        assert_eq!(latest(&record), None);
        // A hard link has no content of its own, nor a folder: their deletions are reported.
        record.entry.alias_of = Some(Id([9; 16]));
        assert_eq!(latest(&record), Some((Change::Deleted, stamp(120, 1), true)));
        record.entry.alias_of = None;
        record.entry.kind = Kind::Dir;
        assert_eq!(latest(&record), Some((Change::Deleted, stamp(120, 1), true)));
    }

    #[test]
    fn hidden_entries_are_not_reported() {
        let mut record = file();
        record.shown = None;
        assert_eq!(latest(&record), None);
    }

    #[test]
    fn consent_tokens_round_trip_and_reject_garbage() {
        let consent = ReclaimConsent::new([(Id([1; 16]), 3), (Id([2; 16]), 40)].into_iter().collect());
        assert_eq!(ReclaimConsent::from_token(&consent.to_token()).unwrap(), consent);
        assert_eq!(ReclaimConsent::from_token("none").unwrap(), ReclaimConsent::default());
        assert_eq!(ReclaimConsent::default().to_token(), "none");
        for bad in
            ["", "x", "abc:1", &format!("{}:x", Id([1; 16]).encode()), &format!("{0}:1,{0}:2", Id([1; 16]).encode())]
        {
            assert!(ReclaimConsent::from_token(bad).is_err(), "{bad}");
        }
    }
}
