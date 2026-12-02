//! Content blocks `b/…` (docs/FORMAT.md). A block object is at most [`BLOCK_SIZE`]
//! bytes long, and its length is one of a fixed set: a multiple of [`UNIT`] on the Padmé grid
//! ([`is_valid_len`]). Files are packed into blocks as segments; small files and the tails of
//! large files share blocks within one write, so a snapshot of the store shows neither how
//! many files there are nor how large each one is (the threat model in docs/DESIGN.md).
//! Every block but the last of a write is full; the last takes the shortest valid length its
//! bytes fit in.

mod codec;
mod reader;
#[cfg(test)]
mod tests;
mod writer;

use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::crypto::{self, ContentAlg, ContentCipher, Key};
use crate::error::{Error, Result};
use crate::header::VaultKeys;
use crate::id::Id;
use crate::meta::Versions;
use crate::store::ObjectStore;

pub(crate) use codec::verify_object;
pub use codec::{parallel_map, read_chunks, read_header, read_range, seal};
pub use reader::{FileReader, decode_manifest, read_manifest};
pub use writer::{BlockWriter, Closed, UPLOADERS};

/// Length of a full block object, the longest a block can be.
pub const BLOCK_SIZE: usize = 8 << 20;
/// Block lengths are multiples of this.
pub const UNIT: usize = 4096;
/// [`BLOCK_SIZE`] in [`UNIT`]s.
pub const MAX_UNITS: u16 = (BLOCK_SIZE / UNIT) as u16;
/// Fixed header at the start of a block (zero-padded).
pub const HEADER_LEN: usize = 128;
/// Sub-chunks of a full block; each is sealed separately so blocks can be read by range.
pub const CHUNKS: usize = 128;
/// Ciphertext bytes per sub-chunk: (8 MiB − 128) / 128. Only a block's last sub-chunk may be
/// shorter.
pub const CHUNK_CT: usize = (BLOCK_SIZE - HEADER_LEN) / CHUNKS;
/// Plaintext bytes per (whole) sub-chunk.
pub const CHUNK_PT: usize = CHUNK_CT - 16;
/// Plaintext bytes a full block holds.
pub const CAPACITY: usize = CHUNKS * CHUNK_PT;
/// Authentication tag per sub-chunk.
const TAG: usize = 16;

const MAGIC: &[u8; 4] = b"CMVK";
/// Block header version 1: bytes `[6,8)` give the block's length in [`UNIT`]s and bytes
/// `[8,24)` the salt of the block's key.
const VERSION: u8 = 1;
/// Bytes of the key salt in a block header.
pub const SALT_LEN: usize = 16;
/// Where the key salt sits in a block header.
const SALT_AT: usize = 8;
/// The salt of a block's key, carried in its header.
pub type Salt = [u8; SALT_LEN];

const _: () = assert!(HEADER_LEN + CHUNKS * CHUNK_CT == BLOCK_SIZE);
const _: () = assert!(BLOCK_SIZE.is_multiple_of(UNIT));

/// Padmé (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication
/// with PURBs", PETS 2019): `len` rounded up so that, below its highest set bit, only the top
/// ⌊log₂ E⌋ + 1 bits may be set (E = ⌊log₂ len⌋). Rounding costs at most about 1 / 2^S of
/// the length and leaves O(log log len) bits of it. A length whose rounded value would not
/// fit in a `u64` saturates.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = u64::from(63 - len.leading_zeros());
    let s = u64::from(63 - e.leading_zeros()) + 1;
    let mask = (1u64 << (e - s)) - 1;
    len.checked_add(mask).map_or(u64::MAX, |sum| sum & !mask)
}

/// Sub-chunks of a block object `len` bytes long.
pub fn chunks(len: usize) -> usize {
    (len - HEADER_LEN).div_ceil(CHUNK_CT)
}

/// Ciphertext bytes of sub-chunk `index` of a block `len` bytes long.
fn chunk_ct(len: usize, index: usize) -> usize {
    let n = chunks(len);
    if index + 1 < n { CHUNK_CT } else { len - HEADER_LEN - (n - 1) * CHUNK_CT }
}

/// Where sub-chunk `index` of a block `len` bytes long lies in the object: start and length.
pub fn chunk_range(len: usize, index: usize) -> (usize, usize) {
    (HEADER_LEN + index * CHUNK_CT, chunk_ct(len, index))
}

/// Plaintext bytes a block `len` bytes long holds.
pub fn capacity(len: usize) -> usize {
    len - HEADER_LEN - TAG * chunks(len)
}

/// Whether a block may be `len` bytes long: a multiple of [`UNIT`] from one unit to
/// [`BLOCK_SIZE`], on the Padmé grid, with at least one byte of plaintext in its last
/// sub-chunk. Writers use no other length and readers accept no other, so a length carries no
/// more than its Padmé class.
pub fn is_valid_len(len: usize) -> bool {
    (UNIT..=BLOCK_SIZE).contains(&len)
        && len.is_multiple_of(UNIT)
        && padme(len as u64) == len as u64
        && chunk_ct(len, chunks(len) - 1) > TAG
}

/// The shortest valid block length holding `plaintext` bytes (at most [`CAPACITY`]).
pub fn len_for(plaintext: usize) -> usize {
    assert!(plaintext <= CAPACITY, "plaintext exceeds block capacity");
    let mut len = HEADER_LEN + plaintext + TAG * plaintext.div_ceil(CHUNK_PT).max(1);
    loop {
        len = (padme(len.next_multiple_of(UNIT) as u64) as usize).next_multiple_of(UNIT);
        if is_valid_len(len) && capacity(len) >= plaintext {
            return len;
        }
        len += UNIT;
    }
}

/// Where a block is, how long it is and how to decrypt it. Its key is derived from the vault's
/// content key and the block ID, so nothing secret is stored per block. The length is in the
/// metadata so a read plan knows every object range without fetching headers first; it must
/// match the block's header and the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef {
    /// The block's random ID: it names the object (`b/…`) and enters the block key
    /// derivation together with the salt in the block's header.
    pub id: Id,
    /// The AEAD every sub-chunk of the block is sealed with.
    pub alg: ContentAlg,
    /// Length in [`UNIT`]s; 0 only while the block is still being packed ([`Closed::place`]).
    pub units: u16,
}

impl BlockRef {
    /// The object path of the block under the vault root (`b/<first two characters>/<ID>`).
    pub fn path(&self) -> String {
        self.id.object_path("b")
    }

    /// Length of the block object in bytes.
    pub fn len(&self) -> usize {
        usize::from(self.units) * UNIT
    }

    /// Whether the block's length is not known yet (it is still being packed).
    pub fn is_empty(&self) -> bool {
        self.units == 0
    }

    /// Plaintext bytes the block holds.
    pub fn capacity(&self) -> usize {
        capacity(self.len())
    }

    /// Whether the length is one a block may have ([`is_valid_len`]).
    pub fn has_valid_len(&self) -> bool {
        self.units > 0 && is_valid_len(self.len())
    }
}

/// `HKDF(K_content, salt, "cmv/block" ‖ block ID)`. Unique per block because block IDs
/// are random and every block object is written once; the salt from the block's header keeps
/// the keys apart even if an ID were ever used twice, so a counter nonce can never meet the
/// same key twice.
fn block_key(content: &Key, id: Id, salt: &Salt) -> Key {
    crypto::hkdf(content.as_ref(), salt, &[&b"cmv/block"[..], &id.0].concat())
}

/// Whose bytes a run inside a block is. Every block ends with a manifest of these, so files can
/// be rebuilt without the metadata (the block manifest in docs/FORMAT.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// File content: the entry, its path when written, the content version's vector and the
    /// file's size.
    File {
        /// The entry whose content the bytes are.
        entry: Id,
        /// The entry's full path when the bytes were written; recovery shows the file there,
        /// so it may be stale after a rename or move.
        path: String,
        /// The version vector of the content version the bytes belong to.
        versions: Versions,
        /// The whole file's size in bytes, not just this run's.
        size: u64,
    },
    /// A thumbnail of the entry's content version `versions`, `size` bytes.
    /// Recovery leaves it out: it is not file content, and is made again from the file.
    Thumbnail {
        /// The entry whose content the thumbnail pictures.
        entry: Id,
        /// The version vector of the content version the thumbnail was made from.
        versions: Versions,
        /// The whole thumbnail's size in bytes.
        size: u64,
    },
}

impl Owner {
    /// The size of what the run is part of.
    pub fn size(&self) -> u64 {
        match self {
            Owner::File { size, .. } | Owner::Thumbnail { size, .. } => *size,
        }
    }
}

/// One run of a block's plaintext, as listed in the block's manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Whose bytes the run is.
    pub owner: Owner,
    /// Where the run starts in the file or metadata body.
    pub offset: u64,
    /// Where the run starts in the block's plaintext, in bytes.
    pub block_offset: u32,
    /// Length of the run in bytes; never 0.
    pub len: u32,
    /// Writer's clock when the block was packed, in milliseconds since the Unix epoch.
    pub written_ms: u64,
}

/// The complete layout of one content version, written into the manifest of the block holding
/// the last bytes a partial write (or a repack) produced for it. Runs alone cannot describe such
/// a version: its unchanged parts sit in older blocks whose runs name older versions and older
/// offsets. Rebuilding prefers the newest valid layout (partial writes in docs/FORMAT.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The entry whose content version this lays out.
    pub entry: Id,
    /// The entry's full path when the layout was written; may be stale after a rename or move.
    pub path: String,
    /// The version vector of the content version laid out.
    pub versions: Versions,
    /// The version's size in bytes; the segment lengths sum to it.
    pub size: u64,
    /// `(block ID, offset in block, length)` in file order.
    pub segments: Vec<(Id, u32, u32)>,
    /// Writer's clock when the layout was written, in milliseconds since the Unix epoch.
    pub written_ms: u64,
}

/// What a block's manifest lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    /// Every run of the block's plaintext, in the order they were packed (ascending block
    /// offset).
    pub runs: Vec<Record>,
    /// The layouts attached to the block, if any ([`BlockWriter::attach_layout`]).
    pub layouts: Vec<Layout>,
}

/// Bytes at the end of the payload holding the manifest length.
const MANIFEST_LEN: usize = 4;

/// A contiguous run of plaintext inside one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// The block holding the run. Its `units` is 0 while the block is still being packed,
    /// until [`Closed::place`] fills it in.
    pub block: BlockRef,
    /// Where the run starts in the block's plaintext, in bytes.
    pub offset: u32,
    /// Length of the run in bytes.
    pub len: u32,
}

/// The nonce of sub-chunk `index` of a block with `count` sub-chunks: its index, and whether
/// it is the last (so a block cut at a sub-chunk boundary does not authenticate as whole).
fn chunk_nonce(index: usize, count: usize) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&(index as u64).to_be_bytes());
    nonce[8] = (index + 1 == count) as u8;
    nonce
}

/// The 128-byte header of `block`: magic, version, algorithm, length in units, key salt, zeros.
fn header(block: &BlockRef, salt: &Salt) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, block.alg as u8]);
    out.extend_from_slice(&block.units.to_be_bytes());
    debug_assert_eq!(out.len(), SALT_AT);
    out.extend_from_slice(salt);
    out.resize(HEADER_LEN, 0);
    out
}

/// The block reference and key salt a 128-byte header names. Not authenticated until a
/// sub-chunk is read with the header as associated data.
fn parse_header(id: Id, bytes: &[u8]) -> Result<(BlockRef, Salt)> {
    if bytes.len() != HEADER_LEN {
        return Err(Error::Truncated);
    }
    if &bytes[..4] != MAGIC || bytes[4] != VERSION || bytes[SALT_AT + SALT_LEN..].iter().any(|b| *b != 0) {
        return Err(Error::Corrupt("block header".into()));
    }
    let block = BlockRef { id, alg: ContentAlg::from_byte(bytes[5])?, units: u16::from_be_bytes([bytes[6], bytes[7]]) };
    if !block.has_valid_len() {
        return Err(Error::Corrupt("block length".into()));
    }
    let salt: Salt = bytes[SALT_AT..SALT_AT + SALT_LEN].try_into().expect("16 bytes");
    Ok((block, salt))
}

/// Plaintext length of a segment list.
pub fn total_len(segments: &[Segment]) -> u64 {
    segments.iter().map(|s| s.len as u64).sum()
}

/// The segments covering plaintext `[from, to)` of the file made of `segments` (cut at the ends).
fn slice(segments: &[Segment], from: u64, to: u64) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut position = 0u64;
    for segment in segments {
        let (start, end) = (position, position + segment.len as u64);
        position = end;
        let (lo, hi) = (start.max(from), end.min(to));
        if lo < hi {
            out.push(Segment {
                block: segment.block,
                offset: segment.offset + (lo - start) as u32,
                len: (hi - lo) as u32,
            });
        }
    }
    out
}

/// Replaces plaintext `[start, end)` of the file made of `segments` with the bytes of `insert`:
/// append (`start = end = len`), overwrite, insert (`start = end`) and delete (`insert` empty)
/// are all this one operation. Untouched parts keep pointing at their blocks; adjacent pieces of
/// the same block are joined again, and empty pieces dropped.
pub fn splice(segments: &[Segment], start: u64, end: u64, insert: &[Segment]) -> Result<Vec<Segment>> {
    let len = total_len(segments);
    if start > end || end > len {
        return Err(Error::InvalidRange(format!("[{start}, {end}) of a {len}-byte file")));
    }
    Ok(join(slice(segments, 0, start).into_iter().chain(insert.iter().copied()).chain(slice(segments, end, len))))
}

/// Segments in file order with adjacent pieces of the same block joined and empty ones dropped.
pub fn join(pieces: impl IntoIterator<Item = Segment>) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    for piece in pieces.into_iter().filter(|s| s.len > 0) {
        if let Some(last) = out.last_mut()
            && last.block.id == piece.block.id
            && last.offset as u64 + last.len as u64 == piece.offset as u64
            && last.len as u64 + piece.len as u64 <= CAPACITY as u64
        {
            last.len += piece.len;
            continue;
        }
        out.push(piece);
    }
    out
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn valid_lengths() -> Vec<usize> {
        (UNIT..=BLOCK_SIZE).step_by(UNIT).filter(|len| is_valid_len(*len)).collect()
    }

    fn block(tag: u8, units: u16) -> BlockRef {
        BlockRef { id: Id([tag; 16]), alg: ContentAlg::Aes256Gcm, units }
    }

    fn segment(tag: u8, offset: u32, len: u32) -> Segment {
        Segment { block: block(tag, MAX_UNITS), offset, len }
    }

    #[test]
    fn the_shortest_block_holds_3952_bytes_in_one_sub_chunk() {
        assert_eq!(chunks(UNIT), 1);
        assert_eq!(chunk_range(UNIT, 0), (HEADER_LEN, 3968));
        assert_eq!(capacity(UNIT), 3952);
    }

    #[test]
    fn sub_chunks_tile_every_valid_length_after_the_header() {
        for len in valid_lengths() {
            let n = chunks(len);
            assert!((1..=CHUNKS).contains(&n), "{len}");
            let mut at = HEADER_LEN;
            for index in 0..n {
                let (start, ct) = chunk_range(len, index);
                assert_eq!(start, at, "{len} sub-chunk {index}");
                assert_eq!(ct, if index + 1 < n { CHUNK_CT } else { len - at }, "{len} sub-chunk {index}");
                assert!(ct > TAG);
                at += ct;
            }
            assert_eq!(at, len);
        }
        assert_eq!(chunk_range(BLOCK_SIZE, CHUNKS - 1), (BLOCK_SIZE - CHUNK_CT, CHUNK_CT));
    }

    #[test]
    fn a_longer_valid_block_always_holds_more_and_no_last_sub_chunk_is_shorter_than_3968_bytes() {
        let valid = valid_lengths();
        for pair in valid.windows(2) {
            assert!(capacity(pair[0]) < capacity(pair[1]), "{} and {}", pair[0], pair[1]);
        }
        assert_eq!(valid.iter().map(|len| chunk_ct(*len, chunks(*len) - 1)).min(), Some(3968));
        assert_eq!(valid.iter().map(|len| chunk_ct(*len, 0)).max(), Some(CHUNK_CT));
    }

    #[test]
    fn a_block_reference_converts_units_to_bytes() {
        let placed = block(1, 17);
        assert_eq!(placed.len(), 17 * UNIT);
        assert_eq!(placed.capacity(), capacity(17 * UNIT));
        assert!(!placed.is_empty() && placed.has_valid_len());
        let open = BlockRef { units: 0, ..placed };
        assert_eq!(open.len(), 0);
        assert!(open.is_empty() && !open.has_valid_len());
        assert!(!BlockRef { units: 65, ..placed }.has_valid_len());
        let full = BlockRef { units: MAX_UNITS, ..placed };
        assert!(full.has_valid_len());
        assert_eq!((full.len(), full.capacity()), (BLOCK_SIZE, CAPACITY));
        assert_eq!(placed.path(), placed.id.object_path("b"));
        assert!(placed.path().starts_with("b/"));
        assert_ne!(placed.path(), block(2, 17).path());
    }

    #[test]
    fn owners_report_the_size_of_what_they_own() {
        let versions = Versions::from([(Id([200; 16]), 1)]);
        let file = Owner::File { entry: Id([1; 16]), path: "/f".into(), versions: versions.clone(), size: 10 };
        let thumbnail = Owner::Thumbnail { entry: Id([1; 16]), versions, size: 3 };
        assert_eq!((file.size(), thumbnail.size()), (10, 3));
    }

    #[test]
    fn total_len_sums_the_segment_lengths() {
        assert_eq!(total_len(&[]), 0);
        assert_eq!(total_len(&[segment(1, 0, 3), segment(2, 50, 4)]), 7);
        assert_eq!(total_len(&[segment(1, 0, u32::MAX), segment(1, 0, u32::MAX)]), 2 * u64::from(u32::MAX));
    }

    #[test]
    fn slice_cuts_segments_at_both_ends_of_the_range() {
        let file = [segment(1, 0, 10), segment(2, 100, 20)];
        assert_eq!(slice(&file, 0, 30), file);
        assert!(slice(&file, 5, 5).is_empty());
        assert!(slice(&file, 10, 10).is_empty());
        assert!(slice(&file, 30, 40).is_empty());
        assert_eq!(slice(&file, 0, 10), [segment(1, 0, 10)]);
        assert_eq!(slice(&file, 10, 30), [segment(2, 100, 20)]);
        assert_eq!(slice(&file, 5, 15), [segment(1, 5, 5), segment(2, 100, 5)]);
        assert_eq!(slice(&file, 12, 18), [segment(2, 102, 6)]);
        assert_eq!(slice(&file, 25, 100), [segment(2, 115, 5)]);
        assert!(slice(&[], 0, 10).is_empty());
    }

    #[test]
    fn join_merges_adjacent_runs_of_one_block_and_drops_empty_ones() {
        assert!(join([]).is_empty());
        assert_eq!(join([segment(1, 0, 10), segment(1, 10, 5)]), [segment(1, 0, 15)]);
        assert_eq!(join([segment(1, 0, 10), segment(1, 10, 5), segment(1, 15, 1)]), [segment(1, 0, 16)]);
        assert_eq!(join([segment(1, 0, 10), segment(2, 10, 5)]), [segment(1, 0, 10), segment(2, 10, 5)]);
        assert_eq!(join([segment(1, 0, 10), segment(1, 11, 5)]), [segment(1, 0, 10), segment(1, 11, 5)]);
        assert_eq!(join([segment(1, 5, 10), segment(1, 0, 5)]), [segment(1, 5, 10), segment(1, 0, 5)]);
        assert_eq!(
            join([segment(1, 0, 0), segment(1, 0, 10), segment(1, 10, 0), segment(2, 0, 0)]),
            [segment(1, 0, 10)]
        );
    }

    #[test]
    fn join_never_grows_a_segment_past_a_block_capacity() {
        let half = CAPACITY as u32 / 2;
        let whole = [segment(1, 0, half), segment(1, half, CAPACITY as u32 - half)];
        assert_eq!(join(whole), [segment(1, 0, CAPACITY as u32)]);
        let over = [segment(1, 0, half + 1), segment(1, half + 1, half)];
        assert_eq!(join(over), over);
    }
}
