//! A file opened for reading by an application: random access within a fixed version,
//! authenticated metadata about it, and the plan of ciphertext a full download needs.
//!
//! Call blocking storage callbacks on a worker thread. Dropping the vault does not revoke
//! independent file handles: drop those (and the plaintext they returned) when locking.

use std::collections::BTreeMap;

use crate::block::{CHUNK_PT, FileReader, HEADER_LEN, Segment, chunk_range};
use crate::crypto::{self, ContentAlg};
use crate::error::{Error, Result};
use crate::id::Id;
use crate::preview::Preview;

/// Maximum plaintext bytes requested in a single application read (8 MiB).
pub const MAX_READ_SIZE: u64 = 8 << 20;

/// Random-access plaintext reader pinned to its opening version.
/// Calls authenticate requested ranges, not bytes elsewhere in a physical object.
/// Plaintext is kept only in memory by the core; the caller owns returned buffers.
pub struct ReadOnlyFile {
    inner: FileReader,
    info: FileInfo,
    plan: FileReadPlan,
    preview: Option<Preview>,
}

impl ReadOnlyFile {
    pub(crate) fn new(
        inner: FileReader,
        vault_id: Id,
        node: Id,
        mtime_ms: u64,
        created_ms: Option<u64>,
        preview: Option<Preview>,
    ) -> Self {
        let plan = FileReadPlan::from_segments(inner.segments());
        let mut fingerprint = b"cmv/read-plan\0".to_vec();
        fingerprint.extend_from_slice(&vault_id.0);
        fingerprint.extend_from_slice(&node.0);
        fingerprint.extend_from_slice(&inner.size().to_be_bytes());
        fingerprint.extend_from_slice(&(inner.segments().len() as u64).to_be_bytes());
        let mut algorithms = Vec::new();
        for segment in inner.segments() {
            fingerprint.extend_from_slice(&segment.block.id.0);
            fingerprint.push(segment.block.alg as u8);
            fingerprint.extend_from_slice(&segment.block.units.to_be_bytes());
            fingerprint.extend_from_slice(&segment.offset.to_be_bytes());
            fingerprint.extend_from_slice(&segment.len.to_be_bytes());
            if !algorithms.contains(&segment.block.alg) {
                algorithms.push(segment.block.alg);
            }
        }
        algorithms.sort_by_key(|alg| *alg as u8);
        let info = FileInfo {
            node,
            size: inner.size(),
            mtime_ms,
            created_ms,
            version: crypto::sha256(&fingerprint),
            algorithms,
            object_count: plan.objects.len() as u64,
            ciphertext_bytes: plan.objects.iter().flat_map(|o| &o.ranges).map(|r| r.len).sum(),
        };
        Self { inner, info, plan, preview }
    }

    /// Authenticated metadata for this opening version, with no content IO or keys.
    pub fn info(&self) -> &FileInfo {
        &self.info
    }

    /// The opening version's preview: key byte ranges to read first, duration, pixel size.
    /// The ranges are of this version's bytes.
    pub fn preview(&self) -> Option<&Preview> {
        self.preview.as_ref()
    }

    /// Required ciphertext ranges for this opening version. No storage IO is performed.
    pub fn read_plan(&self) -> &FileReadPlan {
        &self.plan
    }

    /// Length of the file in bytes, as of the opening version.
    pub fn size(&self) -> u64 {
        self.inner.size()
    }

    /// Read up to len bytes; at or beyond EOF return an empty buffer.
    /// Requests above MAX_READ_SIZE fail before storage access, even when near EOF.
    pub fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len > MAX_READ_SIZE {
            return Err(Error::RequestTooLarge);
        }
        self.inner.read_at(offset, len)
    }

    /// Authenticate every segment in the logical file (not unused physical padding).
    pub fn verify(&mut self) -> Result<()> {
        self.inner.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_unions_reused_segments_and_projects_partial_chunks() {
        use crate::block::{BlockRef, CHUNK_CT, MAX_UNITS};
        let block = BlockRef { id: Id([7; 16]), alg: ContentAlg::Aes256Gcm, units: MAX_UNITS };
        let segments = [Segment { block, offset: 10, len: 20 }, Segment { block, offset: 10, len: 20 }];
        let plan = FileReadPlan::from_segments(&segments);
        assert_eq!(plan.objects.len(), 1);
        assert_eq!(plan.objects[0].size, crate::block::BLOCK_SIZE as u64);
        assert_eq!(plan.objects[0].ranges, vec![ByteRange { start: 0, len: (HEADER_LEN + CHUNK_CT) as u64 }]);
        assert_eq!(plan.cached_plaintext_ranges(|_, _| true), vec![ByteRange { start: 0, len: 40 }]);
    }

    #[test]
    fn the_ciphertext_of_a_logical_range_is_its_headers_and_the_sub_chunks_it_touches() {
        use crate::block::{BlockRef, CHUNK_CT, MAX_UNITS};
        let a = BlockRef { id: Id([1; 16]), alg: ContentAlg::Aes256Gcm, units: MAX_UNITS };
        let b = BlockRef { id: Id([2; 16]), alg: ContentAlg::Aes256Gcm, units: MAX_UNITS };
        // 200,000 bytes at the end of block a, then 100,000 at the start of block b.
        let a_offset = (crate::block::CAPACITY - 200_000) as u32;
        let segments =
            [Segment { block: a, offset: a_offset, len: 200_000 }, Segment { block: b, offset: 0, len: 100_000 }];
        let plan = FileReadPlan::from_segments(&segments);
        let header = ByteRange { start: 0, len: HEADER_LEN as u64 };
        let sub_chunk = |i: u64| ByteRange { start: (HEADER_LEN + i as usize * CHUNK_CT) as u64, len: CHUNK_CT as u64 };
        // The last 10 bytes of the file: one sub-chunk of b.
        let tail = plan.objects_for(299_990, 10);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].path, b.path());
        assert_eq!(tail[0].ranges, vec![header, sub_chunk(1)]);
        // Across the boundary: the end of a and the start of b.
        let across = plan.objects_for(199_000, 2_000);
        assert_eq!(across.iter().map(|o| o.path.clone()).collect::<Vec<_>>(), vec![a.path(), b.path()]);
        let last_of_a = (a_offset as usize + 199_999) / CHUNK_PT;
        assert_eq!(across[0].ranges, vec![header, sub_chunk(last_of_a as u64)]);
        // The header and the first sub-chunk touch: one range.
        assert_eq!(across[1].ranges, vec![ByteRange { start: 0, len: (HEADER_LEN + CHUNK_CT) as u64 }]);
        // Every range a read needs is inside the whole file's plan.
        for object in plan.objects_for(0, 300_000) {
            let whole = plan.objects.iter().find(|o| o.path == object.path).unwrap();
            assert_eq!(object.ranges, whole.ranges);
        }
        assert!(plan.objects_for(300_000, 5).is_empty());
        assert!(plan.objects_for(10, 0).is_empty());
    }

    #[test]
    fn plan_of_a_short_block_ends_at_the_object() {
        use crate::block::BlockRef;
        // 12 KiB: one sub-chunk, shorter than a whole one.
        let block = BlockRef { id: Id([8; 16]), alg: ContentAlg::Aes256Gcm, units: 3 };
        let plan = FileReadPlan::from_segments(&[Segment { block, offset: 0, len: 100 }]);
        assert_eq!(plan.objects[0].size, 12_288);
        assert_eq!(plan.objects[0].ranges, vec![ByteRange { start: 0, len: 12_288 }]);
        let mut asked = Vec::new();
        let cached = plan.cached_plaintext_ranges(|_, range| {
            asked.push(range);
            true
        });
        assert_eq!(cached, vec![ByteRange { start: 0, len: 100 }]);
        assert!(asked.contains(&ByteRange { start: 128, len: 12_160 }), "the sub-chunk as long as it is");
    }
}

/// File metadata captured from the authenticated opening view. Contains no names or keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// The node the file was opened as: the entry's ID, or the derived ID of a conflict
    /// copy ([`crate::meta::version_node`]).
    pub node: Id,
    /// Length of the file in bytes.
    pub size: u64,
    /// The modification time shown for the node, in milliseconds since the Unix epoch.
    pub mtime_ms: u64,
    /// When the file was created; `None` when the version records no creation time.
    pub created_ms: Option<u64>,
    /// Stable content-layout fingerprint, scoped to vault and node. Not a plaintext hash.
    pub version: [u8; 32],
    /// Every content algorithm the file's blocks use, without repeats, sorted by algorithm
    /// byte; empty for an empty file.
    pub algorithms: Vec<ContentAlg>,
    /// Number of distinct ciphertext objects the file's bytes live in (the length of
    /// [`FileReadPlan::objects`]).
    pub object_count: u64,
    /// Sum of the union of required ranges, including object headers.
    pub ciphertext_bytes: u64,
}

/// Half-open byte range represented as start and length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// Offset of the first byte.
    pub start: u64,
    /// Number of bytes; the range ends at `start + len`, exclusive.
    pub len: u64,
}

/// An immutable ciphertext object and the union of ranges required by this file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRange {
    /// The object's path under the vault root (`b/…`).
    pub path: String,
    /// Length of the whole object in bytes (the block length from the reference).
    pub size: u64,
    /// The byte ranges of the object this file needs, sorted by start, overlapping and
    /// adjacent ones merged. The 128-byte block header is always among them.
    pub ranges: Vec<ByteRange>,
}

/// One logical segment's position in an immutable object's plaintext layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalRangeMapping {
    /// Offset in the file's plaintext where the segment starts.
    pub logical_start: u64,
    /// Length of the segment in bytes; never 0.
    pub len: u64,
    /// Path of the object (block) holding the segment.
    pub path: String,
    /// Length of the object (blocks are not all the same length; the last sub-chunk of a block
    /// is shorter than the others).
    pub object_size: u64,
    /// Where the segment starts in the block's plaintext (not in the ciphertext object).
    pub block_offset: u32,
}

/// Download requirements, sorted by object path, and logical coverage mappings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileReadPlan {
    /// Every object the file's bytes live in, sorted by path, with the ranges a full read
    /// needs; empty for an empty file.
    pub objects: Vec<ObjectRange>,
    /// One item per segment, in file order.
    pub mappings: Vec<LogicalRangeMapping>,
}

impl FileReadPlan {
    fn from_segments(segments: &[Segment]) -> Self {
        let mut objects: BTreeMap<String, (u64, Vec<ByteRange>)> = BTreeMap::new();
        let mut mappings = Vec::with_capacity(segments.len());
        let mut logical_start = 0;
        for segment in segments {
            if segment.len == 0 {
                continue;
            }
            let path = segment.block.path();
            let size = segment.block.len();
            let first = segment.offset as usize / CHUNK_PT;
            let last = (segment.offset as usize + segment.len as usize - 1) / CHUNK_PT;
            let (start, _) = chunk_range(size, first);
            let (last_start, last_len) = chunk_range(size, last);
            let (_, ranges) = objects.entry(path.clone()).or_insert_with(|| (size as u64, Vec::new()));
            ranges.push(ByteRange { start: 0, len: HEADER_LEN as u64 });
            ranges.push(ByteRange { start: start as u64, len: (last_start + last_len - start) as u64 });
            mappings.push(LogicalRangeMapping {
                logical_start,
                len: segment.len as u64,
                path,
                object_size: size as u64,
                block_offset: segment.offset,
            });
            logical_start += segment.len as u64;
        }
        Self {
            objects: objects
                .into_iter()
                .map(|(path, (size, ranges))| ObjectRange { path, size, ranges: union_ranges(ranges) })
                .collect(),
            mappings,
        }
    }

    /// The ciphertext that reading the logical bytes `[start, start + len)` needs: per object,
    /// the 128-byte block header and the whole sub-chunks the range touches (merged). Empty
    /// for an empty range or one past the end. For fetching a few known ranges ahead of a
    /// parser (a file's preview ranges) in one parallel round.
    pub fn objects_for(&self, start: u64, len: u64) -> Vec<ObjectRange> {
        let end = start.saturating_add(len);
        let mut objects: BTreeMap<String, (u64, Vec<ByteRange>)> = BTreeMap::new();
        for mapping in &self.mappings {
            let from = start.max(mapping.logical_start);
            let to = end.min(mapping.logical_start + mapping.len);
            if from >= to {
                continue;
            }
            let lo = u64::from(mapping.block_offset) + (from - mapping.logical_start);
            let hi = u64::from(mapping.block_offset) + (to - mapping.logical_start);
            let size = mapping.object_size as usize;
            let (first, _) = chunk_range(size, (lo / CHUNK_PT as u64) as usize);
            let (last_start, last_len) = chunk_range(size, ((hi - 1) / CHUNK_PT as u64) as usize);
            let (_, ranges) = objects.entry(mapping.path.clone()).or_insert_with(|| (mapping.object_size, Vec::new()));
            ranges.push(ByteRange { start: 0, len: HEADER_LEN as u64 });
            ranges.push(ByteRange { start: first as u64, len: (last_start + last_len - first) as u64 });
        }
        objects
            .into_iter()
            .map(|(path, (size, ranges))| ObjectRange { path, size, ranges: union_ranges(ranges) })
            .collect()
    }

    /// Projects complete cached headers and AEAD sub-chunks onto logical file ranges. The
    /// callback must return true only when the entire ciphertext range is present. Presence
    /// does not prove authentication; `read_at` / `verify` must still authenticate it.
    pub fn cached_plaintext_ranges(&self, mut contains: impl FnMut(&str, ByteRange) -> bool) -> Vec<ByteRange> {
        let mut result = Vec::new();
        for mapping in &self.mappings {
            if !contains(&mapping.path, ByteRange { start: 0, len: HEADER_LEN as u64 }) {
                continue;
            }
            let lo = mapping.block_offset as u64;
            let hi = lo + mapping.len;
            for chunk in lo / CHUNK_PT as u64..=(hi - 1) / CHUNK_PT as u64 {
                let (start, len) = chunk_range(mapping.object_size as usize, chunk as usize);
                if contains(&mapping.path, ByteRange { start: start as u64, len: len as u64 }) {
                    let start = lo.max(chunk * CHUNK_PT as u64);
                    let end = hi.min((chunk + 1) * CHUNK_PT as u64);
                    result.push(ByteRange { start: mapping.logical_start + start - lo, len: end - start });
                }
            }
        }
        union_ranges(result)
    }
}

fn union_ranges(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.sort_unstable_by_key(|r| r.start);
    let mut out: Vec<ByteRange> = Vec::new();
    for range in ranges {
        if let Some(last) = out.last_mut()
            && range.start <= last.start + last.len
        {
            last.len = (range.start + range.len).max(last.start + last.len) - last.start;
        } else {
            out.push(range);
        }
    }
    out
}
