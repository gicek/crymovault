//! Records of the vault's indexes (the record encoding in docs/FORMAT.md). All integers big-endian,
//! no optional encodings beyond explicit presence bytes, no trailing data.
//!
//! - Entries: entry ID → [`Record`] (an [`Entry`] without content segments, field-wise
//!   mergeable field by field, plus its previous place and where this view shows it), or conflict
//!   copy ID → alias of the entry it belongs to.
//! - Children: parent ID ‖ name ‖ 0x00 ‖ entry ID → [`ChildValue`]; names never contain 0x00,
//!   so a directory's children are one key range sorted by name.
//! - Layout: entry ID ‖ version ID ‖ chunk (u32) → up to [`SEGMENTS_PER_CHUNK`] segments of one
//!   content version, in file order.
//! - Covers: writer ID → [`Cover`], the newest commit of each other writer the view includes.

use std::collections::BTreeMap;

use crate::block::{BlockRef, Segment};
use crate::crypto::ContentAlg;
use crate::meta::{self, Content, Entry, Kind, Place, Set, Stamp, Tombstone, Versions};
use crate::object::{Input, corrupt};
use crate::preview::Preview;
use crate::thumbnail::Thumbnail;
use crate::{Error, Id, Result};

/// Longest name, in bytes after NFC normalization (as on common file systems).
pub const MAX_NAME: usize = 255;
/// Longest symlink target in bytes (`PATH_MAX` on macOS).
pub const MAX_LINK: usize = 1024;
/// Permission bits a mode may hold.
pub const MAX_MODE: u16 = 0o7777;
/// [`ChildValue`]'s mode when none was set.
const NO_MODE: u16 = 0xFFFF;
/// Encoded size of one layout segment: block ID, algorithm, block length in units, offset,
/// length.
pub(crate) const SEGMENT_LEN: usize = 16 + 1 + 2 + 4 + 4;
/// Segments per layout record (the value limit is 1,024 bytes).
pub const SEGMENTS_PER_CHUNK: usize = 1024 / SEGMENT_LEN;

/// Forms of an entries-index value.
const RECORD: u8 = 0;
const ALIAS: u8 = 1;
/// A deleted entry kept only as what deciding the deletion needs: its kind and tombstone.
/// Name, place, times, attributes and history are gone. Decoded as a [`Record`] with no name and the oldest possible place stamp, so merging
/// it with any full record keeps that record's fields and adds the tombstone.
const COMPACT: u8 = 2;
/// An entry's stored form is split into parts of at most this many bytes (the index value
/// limit), keyed `entry ‖ part`: a record grows with the writers in its version vectors and
/// its concurrent versions, so no fixed size fits every vault.
pub const PART_SIZE: usize = 1024;
/// Parts per entry at most (255 KiB): room for version vectors of thousands of writers.
pub const MAX_PARTS: usize = 255;

/// A symlink target: 1–[`MAX_LINK`] bytes, no NUL. Stored as given (not normalized).
pub(crate) fn validate_link(target: &str) -> Result<()> {
    if target.is_empty() || target.len() > MAX_LINK || target.contains('\0') {
        return Err(Error::InvalidName("invalid symlink target".into()));
    }
    Ok(())
}

pub(crate) fn validate_name(name: &str) -> Result<String> {
    let name = meta::normalize_name(name)?;
    if name.len() > MAX_NAME {
        return Err(Error::InvalidName(name));
    }
    Ok(name)
}

fn put_stamp(out: &mut Vec<u8>, stamp: Stamp) {
    out.extend_from_slice(&stamp.hlc.to_be_bytes());
    out.extend_from_slice(&stamp.device.0);
}
fn stamp(input: &mut Input<'_>) -> Result<Stamp> {
    Ok(Stamp { hlc: input.u64()?, device: Id(input.array()?) })
}
fn put_versions(out: &mut Vec<u8>, versions: &Versions) -> Result<()> {
    out.extend_from_slice(&u16::try_from(versions.len()).map_err(|_| Error::RequestTooLarge)?.to_be_bytes());
    for (device, count) in versions {
        out.extend_from_slice(&device.0);
        out.extend_from_slice(&count.to_be_bytes());
    }
    Ok(())
}
fn versions(input: &mut Input<'_>) -> Result<Versions> {
    let mut out = BTreeMap::new();
    let mut previous: Option<Id> = None;
    for _ in 0..u16::from_be_bytes(input.array()?) {
        let device = Id(input.array()?);
        let count = input.u64()?;
        // Strictly ascending devices and positive counts: one encoding per vector.
        if previous.is_some_and(|p| p >= device) || count == 0 {
            return Err(corrupt());
        }
        previous = Some(device);
        out.insert(device, count);
    }
    Ok(out)
}

/// An entry as one view holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The mergeable state (`meta.rs`: place by newest stamp, contents by version vector,
    /// tombstones by union).
    pub entry: Entry,
    /// Parent and name before the latest move, travelling with the place: a move that would
    /// close a cycle is rejected by falling back to it.
    pub prior: Option<(Id, String)>,
    /// Where this view lists the entry (its effective parent), `None` when hidden. Derived from
    /// the merged state, never merged itself.
    pub shown: Option<Id>,
    /// An upload in progress: the file is listed as incomplete, and the blocks of the
    /// allocation are kept by maintenance while it is not deleted. Cleared once the file has
    /// content.
    pub upload: Option<Allocation>,
}

impl Record {
    /// A record of `entry` with no history, placement or upload.
    pub(crate) fn new(entry: Entry) -> Self {
        Self { entry, prior: None, shown: None, upload: None }
    }
    /// The compact form of a deleted entry ([`COMPACT`]): its kind and tombstone only.
    pub(crate) fn compact(id: Id, kind: Kind, tombstone: Tombstone) -> Self {
        let place = Place { parent: Id::ROOT, name: String::new(), stamp: Stamp { hlc: 0, device: Id([0; 16]) } };
        let mut entry = Entry::new(id, kind, place, 0);
        entry.tombstone = Some(tombstone);
        Self::new(entry)
    }
    /// Whether this is the compact form of a deleted entry: no name (a full record always has
    /// one).
    pub fn is_compact(&self) -> bool {
        self.entry.place.name.is_empty()
    }
    /// Joins `other`'s mergeable state into `self`; `shown` is left to be recomputed.
    pub(crate) fn merge(&mut self, other: &Record) {
        if other.entry.place.stamp > self.entry.place.stamp {
            self.prior = other.prior.clone();
        }
        self.entry.merge(&other.entry);
        // An allocation is written by the uploading writer and only ever grows (a streaming
        // upload extends it under the same seed); content ends it.
        self.upload = if self.entry.contents.is_empty() {
            match (self.upload, other.upload) {
                (Some(mine), Some(theirs)) if mine.seed == theirs.seed => {
                    Some(Allocation { seed: mine.seed, blocks: mine.blocks.max(theirs.blocks) })
                }
                (mine, theirs) => mine.or(theirs),
            }
        } else {
            None
        };
    }
    /// Whether the mergeable parts (not `shown`) equal.
    pub(crate) fn same_state(&self, other: &Record) -> bool {
        self.entry == other.entry && self.prior == other.prior && self.upload == other.upload
    }
    /// A file whose upload has not finished (shown as incomplete, not readable).
    pub fn is_incomplete(&self) -> bool {
        self.upload.is_some() && self.entry.contents.is_empty()
    }
}

/// The blocks an upload writes: their IDs derive from `seed` (secret, inside encrypted
/// metadata; to storage they look random), numbered from 0, fewer than `blocks`. Recorded and
/// published before the first block is written, so maintenance can keep them while the
/// upload runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub seed: [u8; 16],
    pub blocks: u32,
}

impl Allocation {
    /// A fresh allocation for an upload of `files` files totalling `bytes` bytes. The bound
    /// holds whatever the packing: a block is closed only when its data and manifest fill it,
    /// so data closes at most one block per half capacity and manifest records (one per file
    /// run, bounded by the path limit) at most one per file.
    pub fn for_upload(files: usize, bytes: u64) -> Result<Self> {
        let half = (crate::block::CAPACITY / 2) as u64;
        let blocks = bytes.div_ceil(half) + files as u64 + 1;
        Ok(Self {
            seed: crate::crypto::random_array(),
            blocks: u32::try_from(blocks).map_err(|_| Error::RequestTooLarge)?,
        })
    }
    /// The ID of block `index` and the salt of its key: the two halves of one HMAC, so a
    /// resumed upload seals the same bytes again.
    pub fn block(&self, index: u32) -> (Id, crate::block::Salt) {
        let mac = crate::crypto::hmac_sha256(&self.seed, &[&b"cmv/allocation"[..], &index.to_be_bytes()].concat());
        (Id(mac[..16].try_into().expect("16 bytes")), mac[16..].try_into().expect("16 bytes"))
    }
    /// Every block ID of the allocation.
    pub fn block_ids(self) -> impl Iterator<Item = Id> {
        self.blocks_with_salts().map(|(id, _)| id)
    }
    /// Every block ID of the allocation with its key salt, for the packer.
    pub fn blocks_with_salts(self) -> impl Iterator<Item = (Id, crate::block::Salt)> {
        (0..self.blocks).map(move |index| self.block(index))
    }
    /// Block IDs and salts from the seed without end, for a streaming upload that extends the
    /// published allocation before it writes beyond it ([`crate::UploadSession`]).
    pub fn blocks_with_salts_unbounded(self) -> impl Iterator<Item = (Id, crate::block::Salt)> {
        (0..u32::MAX).map(move |index| self.block(index))
    }
}

/// What the entries index holds under an ID.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "values are short-lived reads and aliases are rare; boxing would allocate for every record"
)]
pub enum Stored {
    Record(Record),
    /// A conflict copy's ID: the entry whose non-current content version it shows.
    Alias(Id),
}

fn put_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::InvalidName(name.to_owned()));
    }
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    Ok(())
}
fn name(input: &mut Input<'_>) -> Result<String> {
    let len = input.u8()? as usize;
    let name = std::str::from_utf8(input.take(len)?).map_err(|_| corrupt())?.to_owned();
    if validate_name(&name).ok().as_deref() != Some(name.as_str()) {
        return Err(corrupt());
    }
    Ok(name)
}

fn kind_code(kind: Kind) -> u8 {
    match kind {
        Kind::File => 0,
        Kind::Dir => 1,
        Kind::Symlink => 2,
        Kind::Fifo => 3,
        Kind::Socket => 4,
        Kind::Block => 5,
        Kind::Char => 6,
    }
}

fn kind_of(code: u8) -> Result<Kind> {
    Ok(match code {
        0 => Kind::File,
        1 => Kind::Dir,
        2 => Kind::Symlink,
        3 => Kind::Fifo,
        4 => Kind::Socket,
        5 => Kind::Block,
        6 => Kind::Char,
        _ => return Err(corrupt()),
    })
}

/// The shape rules a record must satisfy, checked before encoding and after decoding: content
/// only on files, a symlink target exactly on symlinks, a device number exactly on devices, an
/// alias only on a file without content, upload or attributes of its own.
fn well_formed(entry: &Entry, upload: Option<&Allocation>) -> bool {
    let alias_ok = entry.alias_of.is_none()
        || (entry.kind == Kind::File
            && entry.contents.is_empty()
            && upload.is_none()
            && entry.mode.is_none()
            && entry.mtime.is_none()
            && entry.atime.is_none()
            && entry.owner.is_none()
            && entry.alias_of != Some(entry.id)
            && entry.alias_of != Some(Id::ROOT));
    (entry.kind.has_content() || entry.contents.is_empty())
        && entry.link.is_some() == (entry.kind == Kind::Symlink)
        && entry.rdev.is_some() == entry.kind.is_device()
        && alias_ok
}

pub(crate) fn encode_stored(stored: &Stored) -> Result<Vec<u8>> {
    let record = match stored {
        Stored::Alias(entry) => return Ok([&[ALIAS][..], &entry.0].concat()),
        Stored::Record(record) => record,
    };
    let entry = &record.entry;
    if record.is_compact() {
        // Only what decoding a compact form gives back can be written as one.
        let tombstone =
            entry.tombstone.as_ref().ok_or_else(|| Error::Corrupt("compact entry without tombstone".into()))?;
        if record != &Record::compact(entry.id, entry.kind, tombstone.clone()) {
            return Err(Error::Corrupt("compact entry with fields of a full one".into()));
        }
        let mut out = vec![COMPACT, kind_code(entry.kind)];
        put_stamp(&mut out, tombstone.stamp);
        put_versions(&mut out, &tombstone.seen)?;
        return Ok(out);
    }
    // What decoding refuses is never written.
    if !well_formed(entry, record.upload.as_ref()) {
        return Err(Error::Corrupt("entry kind does not match its fields".into()));
    }
    let mut out = vec![RECORD, kind_code(entry.kind)];
    out.extend_from_slice(&entry.place.parent.0);
    put_name(&mut out, &entry.place.name)?;
    put_stamp(&mut out, entry.place.stamp);
    out.extend_from_slice(&entry.created_ns.to_be_bytes());
    match &entry.link {
        None => out.push(0),
        Some(target) => {
            validate_link(target)?;
            out.push(1);
            out.extend_from_slice(&(target.len() as u16).to_be_bytes());
            out.extend_from_slice(target.as_bytes());
        }
    }
    match entry.rdev {
        None => out.push(0),
        Some(rdev) => {
            out.push(1);
            out.extend_from_slice(&rdev.to_be_bytes());
        }
    }
    match entry.mode {
        None => out.push(0),
        Some(set) => {
            if set.value > MAX_MODE {
                return Err(Error::InvalidRange("mode".into()));
            }
            out.push(1);
            out.extend_from_slice(&set.value.to_be_bytes());
            put_stamp(&mut out, set.stamp);
        }
    }
    for time in [entry.mtime, entry.atime] {
        match time {
            None => out.push(0),
            Some(set) => {
                out.push(1);
                out.extend_from_slice(&set.value.to_be_bytes());
                put_stamp(&mut out, set.stamp);
            }
        }
    }
    match entry.owner {
        None => out.push(0),
        Some(set) => {
            out.push(1);
            out.extend_from_slice(&set.value.0.to_be_bytes());
            out.extend_from_slice(&set.value.1.to_be_bytes());
            put_stamp(&mut out, set.stamp);
        }
    }
    out.push(u8::try_from(entry.contents.len()).map_err(|_| Error::RequestTooLarge)?);
    for content in &entry.contents {
        put_versions(&mut out, &content.versions)?;
        put_stamp(&mut out, content.stamp);
        out.extend_from_slice(&content.size.to_be_bytes());
        out.extend_from_slice(&content.mtime_ns.to_be_bytes());
        match &content.origin {
            None => out.push(0),
            Some(origin) => {
                out.push(1);
                put_versions(&mut out, origin)?;
            }
        }
        match &content.preview {
            None => out.push(0),
            Some(preview) => {
                out.push(1);
                preview.encode(content.size, &mut out)?;
            }
        }
        match &content.thumbnail {
            None => out.push(0),
            Some(thumbnail) => {
                out.push(1);
                thumbnail.encode(&mut out)?;
            }
        }
    }
    match &entry.tombstone {
        None => out.push(0),
        Some(tombstone) => {
            out.push(1);
            put_stamp(&mut out, tombstone.stamp);
            put_versions(&mut out, &tombstone.seen)?;
        }
    }
    match &record.prior {
        None => out.push(0),
        Some((parent, name)) => {
            out.push(1);
            out.extend_from_slice(&parent.0);
            put_name(&mut out, name)?;
        }
    }
    match record.shown {
        None => out.push(0),
        Some(parent) => {
            out.push(1);
            out.extend_from_slice(&parent.0);
        }
    }
    match record.upload {
        None => out.push(0),
        Some(allocation) => {
            out.push(1);
            out.extend_from_slice(&allocation.seed);
            out.extend_from_slice(&allocation.blocks.to_be_bytes());
        }
    }
    match entry.alias_of {
        None => out.push(0),
        Some(target) => {
            out.push(1);
            out.extend_from_slice(&target.0);
        }
    }
    if out.len() > PART_SIZE * MAX_PARTS {
        return Err(Error::RequestTooLarge);
    }
    Ok(out)
}

/// The entries-index key of part `part` of an entry.
pub(crate) fn entry_key(id: Id, part: u8) -> Vec<u8> {
    [&id.0[..], &[part]].concat()
}

/// The entry an entries-index key belongs to.
pub(crate) fn entry_of(key: &[u8]) -> Result<Id> {
    match key {
        [id @ .., _] if id.len() == 16 => Ok(Id(id.try_into().expect("16 bytes"))),
        _ => Err(corrupt()),
    }
}

/// The index records (key, value) that store `stored`.
pub(crate) fn encode_parts(id: Id, stored: &Stored) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let bytes = encode_stored(stored)?;
    Ok(bytes.chunks(PART_SIZE).enumerate().map(|(part, chunk)| (entry_key(id, part as u8), chunk.to_vec())).collect())
}

/// Reassembles an entry from its index records, in key order. Canonical: parts numbered from
/// 0 without gaps, every part but the last exactly [`PART_SIZE`] bytes.
pub(crate) fn decode_parts(id: Id, records: &[(Vec<u8>, Vec<u8>)]) -> Result<Option<Stored>> {
    if records.is_empty() {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(records.len() * PART_SIZE);
    for (part, (key, value)) in records.iter().enumerate() {
        let last = part + 1 == records.len();
        if part >= MAX_PARTS
            || *key != entry_key(id, part as u8)
            || value.is_empty()
            || value.len() > PART_SIZE
            || (!last && value.len() != PART_SIZE)
        {
            return Err(corrupt());
        }
        bytes.extend_from_slice(value);
    }
    decode_stored(id, &bytes).map(Some)
}

pub(crate) fn decode_stored(id: Id, bytes: &[u8]) -> Result<Stored> {
    let mut input = Input::new(bytes);
    let form = input.u8()?;
    if form == ALIAS {
        let entry = Id(input.array()?);
        input.end()?;
        if entry == Id::ROOT || entry == id {
            return Err(corrupt());
        }
        return Ok(Stored::Alias(entry));
    }
    if form == COMPACT {
        let kind = kind_of(input.u8()?)?;
        let tombstone = Tombstone { stamp: stamp(&mut input)?, seen: versions(&mut input)? };
        input.end()?;
        if id == Id::ROOT {
            return Err(corrupt());
        }
        return Ok(Stored::Record(Record::compact(id, kind, tombstone)));
    }
    if form != RECORD {
        return Err(corrupt());
    }
    let kind = kind_of(input.u8()?)?;
    let parent = Id(input.array()?);
    let place = Place { parent, name: name(&mut input)?, stamp: stamp(&mut input)? };
    let created_ns = input.u64()?;
    let link = match input.u8()? {
        0 => None,
        1 => {
            let len = u16::from_be_bytes(input.array()?) as usize;
            let target = std::str::from_utf8(input.take(len)?).map_err(|_| corrupt())?.to_owned();
            validate_link(&target).map_err(|_| corrupt())?;
            Some(target)
        }
        _ => return Err(corrupt()),
    };
    let rdev = match input.u8()? {
        0 => None,
        1 => Some(input.u64()?),
        _ => return Err(corrupt()),
    };
    let mode = match input.u8()? {
        0 => None,
        1 => {
            let value = u16::from_be_bytes(input.array()?);
            if value > MAX_MODE {
                return Err(corrupt());
            }
            Some(Set { value, stamp: stamp(&mut input)? })
        }
        _ => return Err(corrupt()),
    };
    let mut times = [None, None];
    for time in &mut times {
        *time = match input.u8()? {
            0 => None,
            1 => Some(Set { value: input.u64()?, stamp: stamp(&mut input)? }),
            _ => return Err(corrupt()),
        };
    }
    let [mtime, atime] = times;
    let owner = match input.u8()? {
        0 => None,
        1 => {
            let uid = u32::from_be_bytes(input.array()?);
            let gid = u32::from_be_bytes(input.array()?);
            Some(Set { value: (uid, gid), stamp: stamp(&mut input)? })
        }
        _ => return Err(corrupt()),
    };
    let mut contents = Vec::new();
    for _ in 0..input.u8()? {
        let (vector, written, size, mtime_ns) = (versions(&mut input)?, stamp(&mut input)?, input.u64()?, input.u64()?);
        let origin = match input.u8()? {
            0 => None,
            1 => Some(versions(&mut input)?),
            _ => return Err(corrupt()),
        };
        let preview = match input.u8()? {
            0 => None,
            1 => Some(Preview::decode(&mut input, size)?),
            _ => return Err(corrupt()),
        };
        let thumbnail = match input.u8()? {
            0 => None,
            1 => Some(Thumbnail::decode(&mut input)?),
            _ => return Err(corrupt()),
        };
        contents.push(Content {
            versions: vector,
            stamp: written,
            size,
            mtime_ns,
            origin,
            preview,
            thumbnail,
            segments: Vec::new(),
        });
    }
    let tombstone = match input.u8()? {
        0 => None,
        1 => Some(Tombstone { stamp: stamp(&mut input)?, seen: versions(&mut input)? }),
        _ => return Err(corrupt()),
    };
    let prior = match input.u8()? {
        0 => None,
        1 => Some((Id(input.array()?), name(&mut input)?)),
        _ => return Err(corrupt()),
    };
    let shown = match input.u8()? {
        0 => None,
        1 => Some(Id(input.array()?)),
        _ => return Err(corrupt()),
    };
    let upload = match input.u8()? {
        0 => None,
        1 => Some(Allocation { seed: input.array()?, blocks: u32::from_be_bytes(input.array()?) }),
        _ => return Err(corrupt()),
    };
    let alias_of = match input.u8()? {
        0 => None,
        1 => Some(Id(input.array()?)),
        _ => return Err(corrupt()),
    };
    input.end()?;
    // Only a file without content is uploading; an allocation always has room for a block.
    if upload.is_some_and(|allocation| allocation.blocks == 0 || kind != Kind::File || !contents.is_empty()) {
        return Err(corrupt());
    }
    let entry =
        Entry { id, kind, place, created_ns, contents, tombstone, link, mode, mtime, atime, owner, rdev, alias_of };
    if id == Id::ROOT || entry.contents.iter().any(|c| c.versions.is_empty()) || !well_formed(&entry, upload.as_ref()) {
        return Err(corrupt());
    }
    Ok(Stored::Record(Record { entry, prior, shown, upload }))
}

/// The name a conflict copy is listed under: the entry's name tagged with the device that
/// wrote the version, the stem shortened on a character boundary so the result stays
/// within [`MAX_NAME`]; the extension is kept when it fits.
pub(crate) fn copy_name(name: &str, device: Id) -> String {
    let tag = format!(" (conflict {})", device.short());
    let (stem, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 && tag.len() + (name.len() - dot) < MAX_NAME => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    };
    let mut cut = stem.len().min(MAX_NAME - tag.len() - ext.len());
    while !stem.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{tag}{ext}", &stem[..cut])
}

/// What a directory listing shows without opening the entry. `stamp` orders same-named
/// entries (the newest keeps the name) and names the device of a renamed duplicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildValue {
    pub kind: Kind,
    pub size: u64,
    pub mtime_ns: u64,
    pub created_ns: u64,
    pub stamp: Stamp,
    /// An upload not finished yet (see [`Record::upload`]).
    pub incomplete: bool,
    /// Permission bits set on the entry, if any.
    pub mode: Option<u16>,
    /// An access time set on the entry, if any (else the modification time is shown).
    pub atime_ns: Option<u64>,
    pub owner: Option<(u32, u32)>,
    /// Devices: the device number.
    pub rdev: u64,
    /// A hard link: the file whose content and attributes this name shows (its own values
    /// above are placeholders; readers look the holder up).
    pub alias_of: Option<Id>,
}
impl ChildValue {
    pub(crate) fn of(record: &Record) -> Self {
        let entry = &record.entry;
        Self {
            kind: entry.kind,
            size: entry.size(),
            mtime_ns: entry.mtime_ns(),
            created_ns: entry.created_ns,
            stamp: entry.place.stamp,
            incomplete: record.is_incomplete(),
            mode: entry.mode.map(|set| set.value),
            atime_ns: entry.atime.map(|set| set.value),
            owner: entry.owner.map(|set| set.value),
            rdev: entry.rdev.unwrap_or(0),
            alias_of: entry.alias_of,
        }
    }
    /// A conflict copy: one non-current content version of `entry`.
    pub(crate) fn copy(entry: &Entry, content: &Content) -> Self {
        Self {
            kind: Kind::File,
            size: content.size,
            mtime_ns: content.mtime_ns,
            created_ns: entry.created_ns,
            stamp: content.stamp,
            incomplete: false,
            mode: entry.mode.map(|set| set.value),
            atime_ns: entry.atime.map(|set| set.value),
            owner: entry.owner.map(|set| set.value),
            rdev: 0,
            alias_of: None,
        }
    }
    pub(crate) fn encode(self) -> Vec<u8> {
        let mut out = vec![match (self.kind, self.incomplete, self.alias_of) {
            (Kind::File, false, None) => 0,
            (Kind::Dir, _, _) => 1,
            (Kind::File, true, _) => 2,
            (Kind::Symlink, _, _) => 3,
            (Kind::Fifo, _, _) => 4,
            (Kind::Socket, _, _) => 5,
            (Kind::Block, _, _) => 6,
            (Kind::Char, _, _) => 7,
            (Kind::File, false, Some(_)) => 8,
        }];
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.mtime_ns.to_be_bytes());
        out.extend_from_slice(&self.created_ns.to_be_bytes());
        put_stamp(&mut out, self.stamp);
        out.extend_from_slice(&self.mode.unwrap_or(NO_MODE).to_be_bytes());
        match self.atime_ns {
            None => out.push(0),
            Some(atime) => {
                out.push(1);
                out.extend_from_slice(&atime.to_be_bytes());
            }
        }
        match self.owner {
            None => out.push(0),
            Some((uid, gid)) => {
                out.push(1);
                out.extend_from_slice(&uid.to_be_bytes());
                out.extend_from_slice(&gid.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.rdev.to_be_bytes());
        if let Some(target) = self.alias_of {
            out.extend_from_slice(&target.0);
        }
        out
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = Input::new(bytes);
        let (kind, incomplete, alias) = match input.u8()? {
            0 => (Kind::File, false, false),
            1 => (Kind::Dir, false, false),
            2 => (Kind::File, true, false),
            3 => (Kind::Symlink, false, false),
            4 => (Kind::Fifo, false, false),
            5 => (Kind::Socket, false, false),
            6 => (Kind::Block, false, false),
            7 => (Kind::Char, false, false),
            8 => (Kind::File, false, true),
            _ => return Err(corrupt()),
        };
        let size = input.u64()?;
        let mtime_ns = input.u64()?;
        let created_ns = input.u64()?;
        let stamp = stamp(&mut input)?;
        let mode = match u16::from_be_bytes(input.array()?) {
            NO_MODE => None,
            mode if mode <= MAX_MODE => Some(mode),
            _ => return Err(corrupt()),
        };
        let atime_ns = match input.u8()? {
            0 => None,
            1 => Some(input.u64()?),
            _ => return Err(corrupt()),
        };
        let owner = match input.u8()? {
            0 => None,
            1 => Some((u32::from_be_bytes(input.array()?), u32::from_be_bytes(input.array()?))),
            _ => return Err(corrupt()),
        };
        let rdev = input.u64()?;
        let alias_of = if alias { Some(Id(input.array()?)) } else { None };
        input.end()?;
        if (kind == Kind::Dir && size != 0)
            || (kind == Kind::Symlink && size as usize > MAX_LINK)
            || (!kind.is_device() && rdev != 0)
            || alias_of == Some(Id::ROOT)
        {
            return Err(corrupt());
        }
        Ok(Self { kind, size, mtime_ns, created_ns, stamp, incomplete, mode, atime_ns, owner, rdev, alias_of })
    }
}

/// The newest commit of one writer that a view includes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cover {
    pub seq: u64,
    pub commit: crate::object::PageRef,
}

/// Label bytes at most (UTF-8, cut on a character boundary).
pub const MAX_LABEL: usize = 64;

/// One member of the vault: a writer identity, the device name it joined with, and whether
/// the user retired it. An identity is a member while a view covers it, retired or not, and
/// what it published is merged like any other's; retiring only takes it out of the
/// reclamation consent (members in docs/FORMAT.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub label: String,
    /// 0 for an active identity; otherwise the sequence number of its newest commit when it
    /// was retired. A commit of it with a larger number revives it.
    pub retired_at: u64,
    /// The sequence number of the identity's newest commit made through storage whose
    /// listings are not complete at once ([`crate::ObjectStore::consistent_listing`]); 0 when
    /// it has made none. While that is its newest commit known, its next one may show up
    /// late, so space is reclaimed with a delay ([`Member::writes_late`]).
    pub eventual_at: u64,
}

impl Member {
    pub(crate) fn new(label: &str) -> Self {
        let mut cut = label.len().min(MAX_LABEL);
        while !label.is_char_boundary(cut) {
            cut -= 1;
        }
        Self { label: label[..cut].to_owned(), retired_at: 0, eventual_at: 0 }
    }
    pub(crate) fn is_retired(&self) -> bool {
        self.retired_at != 0
    }
    /// Whether the identity's newest commit known (`covered_seq`) went through storage
    /// without complete listings: an active member that still writes that way.
    pub(crate) fn writes_late(&self, covered_seq: u64) -> bool {
        !self.is_retired() && self.eventual_at != 0 && self.eventual_at >= covered_seq
    }
    /// The label is written once, by the identity's first commit; copies agree, and the larger
    /// one is kept should they not. The later retirement wins; whether it still stands is
    /// settled against the coverage set afterwards ([`Member::settle`]).
    pub(crate) fn join(&self, other: &Member) -> Member {
        Member {
            label: self.label.clone().max(other.label.clone()),
            retired_at: self.retired_at.max(other.retired_at),
            eventual_at: self.eventual_at.max(other.eventual_at),
        }
    }
    /// A retirement stands only while the identity has not written past it: a coverage at a
    /// larger sequence number revives the member.
    pub(crate) fn settle(&mut self, covered_seq: u64) {
        if covered_seq > self.retired_at {
            self.retired_at = 0;
        }
    }
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.label.len() as u8);
        out.extend_from_slice(self.label.as_bytes());
        out.extend_from_slice(&self.retired_at.to_be_bytes());
        out.extend_from_slice(&self.eventual_at.to_be_bytes());
    }
    /// The member record of `writer`.
    pub(crate) fn decode(writer: Id, input: &mut Input<'_>) -> Result<Self> {
        let len = input.u8()? as usize;
        if len > MAX_LABEL || writer == Id::ROOT {
            return Err(corrupt());
        }
        let label = std::str::from_utf8(input.take(len)?).map_err(|_| corrupt())?.to_owned();
        let retired_at = input.u64()?;
        let eventual_at = input.u64()?;
        Ok(Self { label, retired_at, eventual_at })
    }
    /// The committing writer's own record, as a commit's annex holds it: never retired.
    pub(crate) fn to_annex(&self) -> Vec<u8> {
        let mut out = Vec::new();
        Member { retired_at: 0, ..self.clone() }.encode(&mut out);
        out
    }
    pub(crate) fn from_annex(writer: Id, annex: &[u8]) -> Result<Self> {
        let mut input = Input::new(annex);
        let member = Self::decode(writer, &mut input)?;
        input.end()?;
        if member.is_retired() {
            return Err(corrupt());
        }
        Ok(member)
    }
}

/// What a view's writers index holds for one other writer: the newest commit of it the view
/// includes, and its member record. (The committing writer's own record is in the commit.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterRecord {
    pub cover: Cover,
    pub member: Member,
}

impl WriterRecord {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = self.cover.seq.to_be_bytes().to_vec();
        self.cover.commit.encode(&mut out);
        self.member.encode(&mut out);
        out
    }
    pub(crate) fn decode(key: &[u8], value: &[u8]) -> Result<(Id, Self)> {
        let writer = Id(key.try_into().map_err(|_| corrupt())?);
        let mut input = Input::new(value);
        let cover = Cover { seq: input.u64()?, commit: crate::object::PageRef::decode(&mut input)? };
        let member = Member::decode(writer, &mut input)?;
        input.end()?;
        if cover.seq == 0 {
            return Err(corrupt());
        }
        Ok((writer, Self { cover, member }))
    }
}

pub(crate) fn child_key(parent: Id, name: &str, entry: Id) -> Vec<u8> {
    [&parent.0[..], name.as_bytes(), &[0], &entry.0].concat()
}
/// Keys of every child of `parent` named `name`: `[start, end)`.
pub(crate) fn name_range(parent: Id, name: &str) -> (Vec<u8>, Vec<u8>) {
    let start = [&parent.0[..], name.as_bytes(), &[0]].concat();
    let end = [&parent.0[..], name.as_bytes(), &[1]].concat();
    (start, end)
}
/// Keys of every child of `parent`: `[start, end)`, `end` absent past the last parent ID.
pub(crate) fn children_range(parent: Id) -> (Vec<u8>, Option<Vec<u8>>) {
    (parent.0.to_vec(), successor(&parent.0))
}
pub(crate) fn split_child_key(key: &[u8]) -> Result<(Id, String, Id)> {
    if key.len() < 16 + 1 + 1 + 16 || key[key.len() - 17] != 0 {
        return Err(corrupt());
    }
    let parent = Id(key[..16].try_into().expect("checked length"));
    let entry = Id(key[key.len() - 16..].try_into().expect("checked length"));
    let name = std::str::from_utf8(&key[16..key.len() - 17]).map_err(|_| corrupt())?.to_owned();
    if validate_name(&name).ok().as_deref() != Some(name.as_str()) || entry == Id::ROOT {
        return Err(corrupt());
    }
    Ok((parent, name, entry))
}

/// The smallest byte string greater than every string starting with `prefix`.
pub(crate) fn successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.pop() {
        if last != u8::MAX {
            out.push(last + 1);
            return Some(out);
        }
    }
    None
}

/// The entry and version node a layout key belongs to.
pub(crate) fn layout_owner(key: &[u8]) -> Result<(Id, Id)> {
    if key.len() != 36 {
        return Err(corrupt());
    }
    Ok((Id(key[..16].try_into().expect("checked length")), Id(key[16..32].try_into().expect("checked length"))))
}

pub(crate) fn layout_prefix(entry: Id, version: Id) -> Vec<u8> {
    [&entry.0[..], &version.0].concat()
}
pub(crate) fn layout_key(entry: Id, version: Id, chunk: u32) -> Vec<u8> {
    [&entry.0[..], &version.0, &chunk.to_be_bytes()].concat()
}
/// Encodes segments for a layout record. A segment whose block has no valid length (one still
/// being packed, [`crate::block::Closed::place`] not applied) is an error, never written.
pub(crate) fn encode_segments(segments: &[Segment]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(segments.len() * SEGMENT_LEN);
    for segment in segments {
        if !segment.block.has_valid_len() {
            return Err(Error::Corrupt("segment without its block length".into()));
        }
        out.extend_from_slice(&segment.block.id.0);
        out.push(segment.block.alg as u8);
        out.extend_from_slice(&segment.block.units.to_be_bytes());
        out.extend_from_slice(&segment.offset.to_be_bytes());
        out.extend_from_slice(&segment.len.to_be_bytes());
    }
    Ok(out)
}
pub(crate) fn decode_segments(bytes: &[u8]) -> Result<Vec<Segment>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(SEGMENT_LEN) {
        return Err(corrupt());
    }
    let mut input = Input::new(bytes);
    let mut out = Vec::new();
    while out.len() * SEGMENT_LEN < bytes.len() {
        let id = Id(input.array()?);
        let alg = ContentAlg::from_byte(input.u8()?)?;
        let units = u16::from_be_bytes(input.array()?);
        let offset = u32::from_be_bytes(input.array()?);
        let len = u32::from_be_bytes(input.array()?);
        let block = BlockRef { id, alg, units };
        if !block.has_valid_len()
            || len == 0
            || offset.checked_add(len).is_none_or(|end| end as usize > block.capacity())
        {
            return Err(corrupt());
        }
        out.push(Segment { block, offset, len });
    }
    input.end()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(n: u8) -> Stamp {
        Stamp { hlc: u64::from(n) << 16, device: Id([n; 16]) }
    }

    fn deleted_file(id: u8, place_stamp: u8, name: &str, seen: u64) -> Record {
        let mut entry = Entry::new(
            Id([id; 16]),
            Kind::File,
            Place { parent: Id([9; 16]), name: name.into(), stamp: stamp(place_stamp) },
            5,
        );
        entry.mode = Some(Set { value: 0o600, stamp: stamp(place_stamp) });
        entry.tombstone = Some(Tombstone { stamp: stamp(30), seen: Versions::from([(Id([3; 16]), seen)]) });
        Record::new(entry)
    }

    #[test]
    fn the_compact_form_round_trips_and_holds_nothing_but_kind_and_tombstone() {
        let full = deleted_file(1, 2, "quarterly-salaries.xlsx", 4);
        let tombstone = full.entry.tombstone.clone().unwrap();
        let compact = Record::compact(full.entry.id, Kind::File, tombstone);
        assert!(compact.is_compact() && compact.entry.is_deleted());
        let bytes = encode_stored(&Stored::Record(compact.clone())).unwrap();
        assert_eq!(bytes[0], COMPACT);
        assert!(!bytes.windows(9).any(|w| w == b"quarterly"), "no name");
        assert_eq!(decode_stored(full.entry.id, &bytes).unwrap(), Stored::Record(compact.clone()));
        let full_bytes = encode_stored(&Stored::Record(full)).unwrap();
        assert!(bytes.len() * 2 < full_bytes.len(), "{} vs {}", bytes.len(), full_bytes.len());
        // A compact form with anything else set is refused, never written half full.
        let mut wrong = compact.clone();
        wrong.entry.mode = Some(Set { value: 0o644, stamp: stamp(1) });
        assert!(encode_stored(&Stored::Record(wrong)).is_err());
        let mut no_tombstone = compact;
        no_tombstone.entry.tombstone = None;
        assert!(encode_stored(&Stored::Record(no_tombstone)).is_err());
        // The root is never stored.
        assert!(decode_stored(Id::ROOT, &bytes).is_err());
    }

    #[test]
    fn a_compact_form_adds_only_its_tombstone_in_any_merge_order() {
        // Merging is a join: a compact form changes nothing but the tombstone, so the order
        // of merging never matters.
        let compact = Record::compact(
            Id([1; 16]),
            Kind::File,
            Tombstone { stamp: stamp(40), seen: Versions::from([(Id([3; 16]), 6)]) },
        );
        let full = deleted_file(1, 2, "a.txt", 4);
        let renamed = deleted_file(1, 7, "b.txt", 5);
        let merge = |records: &[&Record]| {
            let mut out = records[0].clone();
            for other in &records[1..] {
                out.merge(other);
            }
            out
        };
        let orders: [[&Record; 3]; 6] = [
            [&compact, &full, &renamed],
            [&compact, &renamed, &full],
            [&full, &compact, &renamed],
            [&full, &renamed, &compact],
            [&renamed, &compact, &full],
            [&renamed, &full, &compact],
        ];
        let first = merge(&orders[0]);
        for order in &orders[1..] {
            assert_eq!(merge(order), first);
        }
        assert_eq!(first.entry.place.name, "b.txt", "the full records' newest place");
        assert_eq!(first.entry.tombstone.as_ref().unwrap().seen, Versions::from([(Id([3; 16]), 6)]));
        assert!(!first.is_compact());
        // Two compact forms stay compact.
        let other = Record::compact(
            Id([1; 16]),
            Kind::File,
            Tombstone { stamp: stamp(41), seen: Versions::from([(Id([4; 16]), 1)]) },
        );
        let both = merge(&[&compact, &other]);
        assert!(both.is_compact());
        assert_eq!(both, merge(&[&other, &compact]));
        assert!(encode_stored(&Stored::Record(both)).is_ok());
    }

    #[test]
    fn allocations_under_one_seed_merge_to_the_larger_in_any_order() {
        let base = Record::new(Entry {
            id: Id([1; 16]),
            kind: Kind::File,
            place: Place { parent: Id::ROOT, name: "f".into(), stamp: Stamp { hlc: 1, device: Id([2; 16]) } },
            created_ns: 1,
            contents: Vec::new(),
            tombstone: None,
            link: None,
            mode: None,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        });
        let mut small = base.clone();
        small.upload = Some(Allocation { seed: [7; 16], blocks: 4 });
        let mut large = base.clone();
        large.upload = Some(Allocation { seed: [7; 16], blocks: 9 });
        let mut a = small.clone();
        a.merge(&large);
        let mut b = large.clone();
        b.merge(&small);
        assert_eq!(a.upload.unwrap().blocks, 9);
        assert_eq!(b.upload.unwrap().blocks, 9);
        let mut other = base.clone();
        other.upload = Some(Allocation { seed: [8; 16], blocks: 99 });
        let mut c = small.clone();
        c.merge(&other);
        assert_eq!(c.upload.unwrap().seed, [7; 16], "a different seed never replaces this writer's");
    }

    #[test]
    fn records_and_aliases_round_trip_and_refuse_noncanonical_bytes() {
        let file = Entry {
            id: Id([1; 16]),
            kind: Kind::File,
            place: Place { parent: Id([2; 16]), name: "café.mkv".into(), stamp: stamp(3) },
            created_ns: 7,
            contents: vec![Content {
                versions: BTreeMap::from([(Id([4; 16]), 2), (Id([5; 16]), 1)]),
                stamp: stamp(6),
                size: 1 << 40,
                mtime_ns: 9,
                origin: None,
                preview: None,
                thumbnail: None,
                segments: Vec::new(),
            }],
            tombstone: Some(Tombstone { stamp: stamp(8), seen: BTreeMap::from([(Id([4; 16]), 1)]) }),
            link: None,
            mode: Some(Set { value: 0o755, stamp: stamp(10) }),
            mtime: Some(Set { value: 11, stamp: stamp(11) }),
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        };
        let record = Record {
            entry: file.clone(),
            prior: Some((Id([6; 16]), "old.mkv".into())),
            shown: Some(Id([2; 16])),
            upload: None,
        };
        let bytes = encode_stored(&Stored::Record(record.clone())).unwrap();
        assert_eq!(decode_stored(file.id, &bytes).unwrap(), Stored::Record(record.clone()));
        for cut in 0..bytes.len() {
            assert!(decode_stored(file.id, &bytes[..cut]).is_err());
        }
        assert!(decode_stored(file.id, &[bytes.as_slice(), &[0]].concat()).is_err());
        let alias = encode_stored(&Stored::Alias(file.id)).unwrap();
        assert_eq!(decode_stored(Id([9; 16]), &alias).unwrap(), Stored::Alias(file.id));
        assert!(decode_stored(file.id, &alias).is_err(), "an alias never names itself");
        let mut single = record.clone();
        single.entry.contents[0].versions = BTreeMap::from([(Id([4; 16]), 2)]);
        let mut raw = encode_stored(&Stored::Record(single)).unwrap();
        // Zero counts are not a canonical vector.
        let at = raw.windows(8).position(|w| w == 2u64.to_be_bytes()).unwrap();
        raw[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
        assert!(decode_stored(file.id, &raw).is_err());
        let mut long = record.clone();
        long.entry.place.name = "x".repeat(MAX_NAME + 1);
        assert!(encode_stored(&Stored::Record(long)).is_err());
        let mut wide = record.clone();
        wide.entry.mode = Some(Set { value: 0o10000, stamp: stamp(10) });
        assert!(encode_stored(&Stored::Record(wide)).is_err(), "only permission bits");
        let mut linked = record.clone();
        linked.entry.link = Some("target".into());
        assert!(encode_stored(&Stored::Record(linked.clone())).is_err(), "only a symlink has a target");
        let mut raw = encode_stored(&Stored::Record(record.clone())).unwrap();
        // The same refusal on decoding: a file record whose link byte says present.
        let at = 1 + 1 + 16 + 1 + "café.mkv".len() + 8 + 16 + 8;
        assert_eq!(raw[at], 0);
        raw[at] = 1;
        raw.splice(at + 1..at + 1, [0, 1, b'x']);
        assert!(decode_stored(file.id, &raw).is_err());

        let link = Record::new(Entry {
            id: Id([3; 16]),
            kind: Kind::Symlink,
            place: Place { parent: Id::ROOT, name: "l".into(), stamp: stamp(3) },
            created_ns: 1,
            contents: Vec::new(),
            tombstone: None,
            link: Some("a/b".into()),
            mode: None,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        });
        let bytes = encode_stored(&Stored::Record(link.clone())).unwrap();
        assert_eq!(decode_stored(link.entry.id, &bytes).unwrap(), Stored::Record(link.clone()));
        let mut bare = link.clone();
        bare.entry.link = None;
        assert!(encode_stored(&Stored::Record(bare)).is_err(), "a symlink has a target");
        let mut filled = link.clone();
        filled.entry.contents = file.contents.clone();
        assert!(encode_stored(&Stored::Record(filled)).is_err(), "a symlink has no content");
        let mut huge = link.clone();
        huge.entry.link = Some("x".repeat(MAX_LINK + 1));
        assert!(encode_stored(&Stored::Record(huge)).is_err());
        let value = ChildValue::of(&Record { shown: Some(Id::ROOT), ..link });
        assert_eq!((value.kind, value.size), (Kind::Symlink, 3));
        assert_eq!(ChildValue::decode(&value.encode()).unwrap(), value);
        // Merging takes the newer place together with the place it replaced.
        let mut older = record.clone();
        older.prior = None;
        older.entry.place.stamp = stamp(1);
        older.merge(&record);
        assert_eq!(older.prior, record.prior);
    }

    #[test]
    fn large_records_split_into_canonical_parts() {
        let id = Id([1; 16]);
        // A file many writers wrote, with several concurrent versions: far past one value.
        let versions: BTreeMap<Id, u64> = (1..=200u8).map(|n| (Id([n; 16]), u64::from(n))).collect();
        let contents = (0..3u8)
            .map(|v| Content {
                versions: versions.clone(),
                stamp: stamp(v + 1),
                size: 1,
                mtime_ns: 1,
                origin: None,
                preview: None,
                thumbnail: None,
                segments: Vec::new(),
            })
            .collect();
        let entry = Entry {
            id,
            kind: Kind::File,
            place: Place { parent: Id([2; 16]), name: "big".into(), stamp: stamp(9) },
            created_ns: 1,
            contents,
            tombstone: None,
            link: None,
            mode: None,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        };
        let record = Stored::Record(Record::new(entry));
        let parts = encode_parts(id, &record).unwrap();
        assert!(parts.len() > 10);
        assert_eq!(decode_parts(id, &parts).unwrap(), Some(record));
        assert!(decode_parts(id, &parts[..parts.len() - 1]).is_err(), "a missing last part is detected");
        assert!(decode_parts(id, &parts[1..]).is_err(), "a missing first part is detected");
        let mut short = parts.clone();
        short[0].1.pop();
        assert!(decode_parts(id, &short).is_err(), "only the last part may be short");
        assert_eq!(decode_parts(id, &[]).unwrap(), None);
    }

    #[test]
    fn member_records_round_trip_and_labels_are_bounded() {
        let writer = Id([1; 16]);
        let cover = Cover { seq: 9, commit: crate::object::PageRef { id: Id([5; 16]), digest: [6; 32] } };
        let member = Member::new("iPhone");
        let record = WriterRecord { cover, member: member.clone() };
        assert_eq!(WriterRecord::decode(&writer.0, &record.encode()).unwrap(), (writer, record));
        assert_eq!(Member::from_annex(writer, &member.to_annex()).unwrap(), member);
        assert!(Member::from_annex(Id::ROOT, &member.to_annex()).is_err());
        assert_eq!(Member::new(&"é".repeat(40)).label.len(), 64, "labels are cut on a character boundary");
        assert_eq!(Member::new("a").join(&Member::new("b")), Member::new("b"));
    }

    #[test]
    fn a_retired_member_round_trips_and_an_annex_is_never_retired() {
        let writer = Id([1; 16]);
        let cover = Cover { seq: 9, commit: crate::object::PageRef { id: Id([5; 16]), digest: [6; 32] } };
        let retired = Member { label: "Old laptop".into(), retired_at: 9, eventual_at: 4 };
        assert!(retired.is_retired() && !Member::new("x").is_retired());
        let record = WriterRecord { cover, member: retired.clone() };
        assert_eq!(WriterRecord::decode(&writer.0, &record.encode()).unwrap(), (writer, record));
        // The committer's own record carries no retirement, whatever the member holds.
        let annexed = Member::from_annex(writer, &retired.to_annex()).unwrap();
        assert_eq!(annexed, Member { eventual_at: 4, ..Member::new("Old laptop") }, "the storage mark stays");
        let mut annex = Vec::new();
        retired.encode(&mut annex);
        assert!(matches!(Member::from_annex(writer, &annex), Err(Error::Corrupt(_))));
        // Joining keeps the later retirement; settling against the coverage decides.
        let member = |retired_at, eventual_at| Member { label: "a".into(), retired_at, eventual_at };
        let joined = member(3, 5).join(&member(7, 2));
        assert_eq!((joined.retired_at, joined.eventual_at), (7, 5));
        // A member writes late while its newest commit known is one made through such storage.
        assert!(member(0, 5).writes_late(5) && member(0, 5).writes_late(4));
        assert!(!member(0, 5).writes_late(6), "a later commit through complete listings clears it");
        assert!(!member(0, 0).writes_late(1) && !member(9, 5).writes_late(5));
        let mut settled = joined.clone();
        settled.settle(7);
        assert_eq!(settled.retired_at, 7, "writing up to the retirement keeps it");
        settled.settle(8);
        assert_eq!(settled.retired_at, 0, "writing past it revives the member");
        let mut active = Member::new("a");
        active.settle(100);
        assert!(!active.is_retired());
    }

    #[test]
    fn conflict_copy_names_fit_the_name_limit() {
        let device = Id([7; 16]);
        assert_eq!(copy_name("a.mkv", device), format!("a (conflict {}).mkv", device.short()));
        for name in ["x".repeat(MAX_NAME), format!("{}.mkv", "é".repeat(120)), format!("a.{}", "e".repeat(250))] {
            let copy = copy_name(&name, device);
            assert!(copy.len() <= MAX_NAME, "{}", copy.len());
            assert_eq!(validate_name(&copy).unwrap(), copy);
            assert!(copy.contains(&device.short()));
        }
        assert!(copy_name(&format!("{}.mkv", "é".repeat(120)), device).ends_with(".mkv"));
    }

    #[test]
    fn child_keys_sort_by_name_within_a_parent_and_split_back() {
        let parent = Id([9; 16]);
        let mut keys = [
            child_key(parent, "b", Id([1; 16])),
            child_key(parent, "a b", Id([2; 16])),
            child_key(parent, "a", Id([3; 16])),
        ];
        keys.sort();
        let names: Vec<_> = keys.iter().map(|k| split_child_key(k).unwrap().1).collect();
        assert_eq!(names, ["a", "a b", "b"]);
        let (start, end) = children_range(parent);
        assert!(keys.iter().all(|k| k.as_slice() >= start.as_slice() && Some(k.as_slice()) < end.as_deref()));
        let (start, end) = name_range(parent, "a");
        assert!(keys[0] >= start && keys[0] < end && keys[1] >= end);
        assert_eq!(successor(&[1, 255]), Some(vec![2]));
        assert_eq!(successor(&[255, 255]), None);
        assert!(child_key(parent, &"n".repeat(MAX_NAME), Id([1; 16])).len() <= 288);
    }

    #[test]
    fn segments_round_trip_and_stay_within_a_block() {
        let full = crate::block::MAX_UNITS;
        let segment = |units, offset, len| Segment {
            block: BlockRef { id: Id([3; 16]), alg: ContentAlg::ChaCha20Poly1305, units },
            offset,
            len,
        };
        let segments: Vec<_> = (0..SEGMENTS_PER_CHUNK as u32).map(|n| segment(full, n * 10, 10)).collect();
        let bytes = encode_segments(&segments).unwrap();
        assert!(bytes.len() <= 1024);
        assert_eq!(decode_segments(&bytes).unwrap(), segments);
        assert!(decode_segments(&encode_segments(&[segment(full, 0, 0)]).unwrap()).is_err());
        assert!(
            decode_segments(&encode_segments(&[segment(full, crate::block::CAPACITY as u32, 1)]).unwrap()).is_err()
        );
        assert!(decode_segments(&bytes[..bytes.len() - 1]).is_err());
        // A short block holds less: a segment past its capacity is refused.
        let small = segment(3, 0, 1);
        let capacity = small.block.capacity() as u32;
        assert!(decode_segments(&encode_segments(&[segment(3, 0, capacity)]).unwrap()).is_ok());
        assert!(decode_segments(&encode_segments(&[segment(3, 1, capacity)]).unwrap()).is_err());
        // A block still being packed, or of a length off the grid, is never encoded.
        assert!(encode_segments(&[segment(0, 0, 1)]).is_err());
        let mut raw = encode_segments(&[small]).unwrap();
        raw[17..19].copy_from_slice(&65u16.to_be_bytes());
        assert!(decode_segments(&raw).is_err(), "260 KiB is a multiple of 4 KiB but not on the Padmé grid");
    }
}
