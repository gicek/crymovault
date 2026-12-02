use super::*;

/// Decodes a manifest (the CBOR array a block's plaintext ends with).
pub fn decode_manifest(cbor: &[u8]) -> Result<Manifest> {
    crate::manifest::decode_manifest(cbor)
}

/// Reads a block's manifest from the end of its payload. The last sub-chunk's plaintext is at
/// least 3,952 bytes for every valid length, so the length field never starts before it.
pub fn read_manifest(store: &dyn ObjectStore, block: &BlockRef, keys: &VaultKeys) -> Result<Manifest> {
    if !block.has_valid_len() {
        return Err(Error::Corrupt("block length".into()));
    }
    let count = chunks(block.len());
    let capacity = block.capacity();
    let last = read_chunks(store, block, keys, count - 1, count - 1)?.pop().expect("one chunk");
    let base = (count - 1) * CHUNK_PT;
    let tail_at = last.len().checked_sub(MANIFEST_LEN).ok_or_else(|| Error::Corrupt("block manifest length".into()))?;
    let len = u32::from_be_bytes(last[tail_at..].try_into().expect("4 bytes")) as usize;
    if len + MANIFEST_LEN > capacity {
        return Err(Error::Corrupt("block manifest length".into()));
    }
    let start = capacity - MANIFEST_LEN - len;
    if start >= base {
        crate::manifest::decode_manifest(&last[start - base..tail_at])
    } else {
        crate::manifest::decode_manifest(&read_range(store, block, keys, start, len)?)
    }
}

/// Random-access reader over a file's segments.
pub struct FileReader {
    store: Arc<dyn ObjectStore>,
    segments: Vec<Segment>,
    /// Plaintext offset where each segment starts.
    starts: Vec<u64>,
    keys: VaultKeys,
    size: u64,
    /// Decrypted sub-chunks by (block, chunk), evicted oldest first.
    cache: HashMap<(Id, usize), Vec<u8>>,
    order: std::collections::VecDeque<(Id, usize)>,
    position: u64,
}

/// Decrypted sub-chunks kept in memory (~8 MiB).
const CACHED_CHUNKS: usize = 128;
/// Sequential reads fetch this much ahead in one request (within a block).
const READ_AHEAD: usize = 4 << 20;

impl FileReader {
    /// Opens the file made of `segments`, `size` bytes long, over `store`. Touches no storage:
    /// every segment must be non-empty, name a block of valid length and lie within that
    /// block's capacity (`Error::Corrupt` otherwise), and the segment lengths must sum to
    /// `size` (`Error::ContentMismatch` otherwise). Later reads fail with
    /// `Error::StaleVersion` when a block the segments name has been reclaimed.
    pub fn open(store: Arc<dyn ObjectStore>, vault: &VaultKeys, segments: &[Segment], size: u64) -> Result<FileReader> {
        let mut starts = Vec::with_capacity(segments.len());
        let mut total = 0u64;
        for segment in segments {
            // An empty segment has no bytes to read and would put `copy` before the block's
            // first sub-chunk (decoded layouts never carry one; callers may).
            if segment.len == 0
                || !segment.block.has_valid_len()
                || segment.offset as usize + segment.len as usize > segment.block.capacity()
            {
                return Err(Error::Corrupt("segment outside its block".into()));
            }
            starts.push(total);
            total += segment.len as u64;
        }
        if total != size {
            return Err(Error::ContentMismatch);
        }
        Ok(FileReader {
            store,
            segments: segments.to_vec(),
            starts,
            keys: vault.clone(),
            size,
            cache: HashMap::new(),
            order: std::collections::VecDeque::new(),
            position: 0,
        })
    }

    /// Length of the file in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn segments(&self) -> &[Segment] {
        &self.segments
    }

    fn cached(&self, block: Id, chunk: usize) -> Option<&Vec<u8>> {
        self.cache.get(&(block, chunk))
    }

    /// Makes sure sub-chunks `first..=last` of `segment`'s block are cached.
    fn load(&mut self, segment: usize, first: usize, last: usize) -> Result<()> {
        let block = self.segments[segment].block;
        let mut index = first;
        while index <= last {
            if self.cached(block.id, index).is_some() {
                // Needed by this call: most recently used now, so the chunks loaded after it
                // in the same call cannot evict it (a block named again after a full block's
                // worth of others would otherwise lose its chunk before it is copied).
                if let Some(at) = self.order.iter().position(|key| *key == (block.id, index)) {
                    let key = self.order.remove(at).expect("found");
                    self.order.push_back(key);
                }
                index += 1;
                continue;
            }
            let run_start = index;
            while index <= last && self.cached(block.id, index).is_none() {
                index += 1;
            }
            // A block the authenticated layout names that storage no longer has was reclaimed
            // under this reader's view: the caller refreshes and opens the file again.
            let chunks = read_chunks(self.store.as_ref(), &block, &self.keys, run_start, index - 1)
                .map_err(|error| if crate::maintenance::reclaimed(&error) { Error::StaleVersion } else { error })?;
            for (i, chunk) in chunks.into_iter().enumerate() {
                if self.order.len() == CACHED_CHUNKS
                    && let Some(oldest) = self.order.pop_front()
                {
                    self.cache.remove(&oldest);
                }
                self.order.push_back((block.id, run_start + i));
                self.cache.insert((block.id, run_start + i), chunk);
            }
        }
        Ok(())
    }

    /// Copies `[offset, end)` (plaintext) into `out`, prefetching up to `ahead` bytes beyond.
    fn copy(&mut self, offset: u64, end: u64, ahead: u64, out: &mut Vec<u8>) -> Result<()> {
        let mut position = offset;
        let mut segment = self.starts.partition_point(|s| *s <= offset).saturating_sub(1);
        while position < end {
            let seg_start = self.starts[segment];
            let (seg_offset, seg_len, id) = {
                let seg = &self.segments[segment];
                (seg.offset as usize, seg.len as usize, seg.block.id)
            };
            let within = (position - seg_start) as usize;
            let take = ((seg_len - within) as u64).min(end - position) as usize;
            let block_offset = seg_offset + within;
            let fetch_end = (block_offset + take + ahead as usize).min(seg_offset + seg_len);
            let (first, last) = (block_offset / CHUNK_PT, (fetch_end - 1) / CHUNK_PT);
            // Fetch in slices that fit the cache.
            let mut from = first;
            while from <= last {
                let to = (from + CACHED_CHUNKS / 2 - 1).min(last);
                self.load(segment, from, to)?;
                for chunk in from..=to {
                    let base = chunk * CHUNK_PT;
                    let lo = block_offset.max(base);
                    let hi = (block_offset + take).min(base + CHUNK_PT);
                    if lo < hi {
                        let data = self.cached(id, chunk).expect("just loaded");
                        out.extend_from_slice(&data[lo - base..hi - base]);
                    }
                }
                from = to + 1;
            }
            position += take as u64;
            segment += 1;
        }
        Ok(())
    }

    fn is_cached(&self, offset: u64) -> bool {
        let segment = self.starts.partition_point(|s| *s <= offset).saturating_sub(1);
        let Some(seg) = self.segments.get(segment) else { return false };
        let in_block = seg.offset as usize + (offset - self.starts[segment]) as usize;
        self.cached(seg.block.id, in_block / CHUNK_PT).is_some()
    }

    /// Up to `len` plaintext bytes at `offset` (shorter at the end of the file).
    pub fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let end = offset.saturating_add(len).min(self.size);
        let mut out = Vec::with_capacity(end.saturating_sub(offset) as usize);
        if offset < end {
            self.copy(offset, end, 0, &mut out)?;
        }
        Ok(out)
    }

    /// Reads every byte of every segment (full integrity check).
    pub fn verify(&mut self) -> Result<()> {
        // Re-authenticate storage instead of trusting previously decrypted chunks.
        self.cache.clear();
        self.order.clear();
        let mut offset = 0;
        while offset < self.size {
            let len = (READ_AHEAD as u64).min(self.size - offset);
            self.read_at(offset, len)?;
            offset += len;
        }
        Ok(())
    }
}

impl Read for FileReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.position >= self.size || out.is_empty() {
            return Ok(0);
        }
        let end = (self.position + out.len() as u64).min(self.size);
        let mut data = Vec::with_capacity((end - self.position) as usize);
        // Read ahead only when the next byte is not cached yet; otherwise serve from memory.
        let ahead = if self.is_cached(self.position) { 0 } else { READ_AHEAD as u64 };
        self.copy(self.position, end, ahead, &mut data).map_err(std::io::Error::other)?;
        out[..data.len()].copy_from_slice(&data);
        self.position += data.len() as u64;
        Ok(data.len())
    }
}

impl std::io::Seek for FileReader {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let target = match to {
            std::io::SeekFrom::Start(n) => n as i128,
            std::io::SeekFrom::End(n) => self.size as i128 + n as i128,
            std::io::SeekFrom::Current(n) => self.position as i128 + n as i128,
        };
        if target < 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.position = target as u64;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::crypto::KdfParams;
    use crate::store::{CountingStore, MemStore};
    use std::io::{Seek, SeekFrom};
    use std::time::Duration;

    const SALT: Salt = [0x5A; 16];

    fn setup() -> (Arc<MemStore>, VaultKeys) {
        let keys = crate::header::create("pw", KdfParams::TEST).unwrap().2;
        (Arc::new(MemStore::new(Arc::new(ManualClock::new(0)))), keys)
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed)).collect()
    }

    /// Seals `payload` into a block `units` long under `Id([tag; 16])` and stores it.
    fn stored(store: &MemStore, keys: &VaultKeys, tag: u8, units: u16, payload: &[u8]) -> BlockRef {
        let block = BlockRef { id: Id([tag; 16]), alg: ContentAlg::Aes256Gcm, units };
        store.put(&block.path(), &seal(&block, &SALT, keys, payload)).unwrap();
        block
    }

    fn record(tag: u8, path: &str, block_offset: u32, len: u32) -> Record {
        let owner = Owner::File {
            entry: Id([tag; 16]),
            path: path.into(),
            versions: Versions::from([(Id([200; 16]), 3)]),
            size: u64::from(len),
        };
        Record { owner, offset: 0, block_offset, len, written_ms: 1234 }
    }

    /// A payload of `capacity` bytes ending with `manifest` and its length field.
    fn with_manifest(capacity: usize, manifest: &[u8]) -> Vec<u8> {
        let mut payload = vec![0; capacity];
        let tail = capacity - MANIFEST_LEN;
        payload[tail - manifest.len()..tail].copy_from_slice(manifest);
        payload[tail..].copy_from_slice(&(manifest.len() as u32).to_be_bytes());
        payload
    }

    /// Two blocks read as one file: 90,000 bytes from the middle of a three-sub-chunk block,
    /// then 2,000 bytes from the middle of a one-sub-chunk block.
    fn two_block_file(store: &MemStore, keys: &VaultKeys) -> (Vec<Segment>, Vec<u8>) {
        let (a, b) = (pattern(100_000, 1), pattern(3000, 2));
        let first = stored(store, keys, 1, 33, &a);
        let second = stored(store, keys, 2, 1, &b);
        let segments =
            vec![Segment { block: first, offset: 10, len: 90_000 }, Segment { block: second, offset: 100, len: 2000 }];
        let mut expected = a[10..90_010].to_vec();
        expected.extend_from_slice(&b[100..2100]);
        (segments, expected)
    }

    #[test]
    fn open_checks_every_segment_without_touching_storage() {
        let (store, keys) = setup();
        let counting = Arc::new(CountingStore::new(store, Duration::ZERO));
        let block = BlockRef { id: Id([1; 16]), alg: ContentAlg::Aes256Gcm, units: 1 };
        let open = |segments: &[Segment], size| FileReader::open(counting.clone(), &keys, segments, size);
        let capacity = block.capacity() as u32;
        assert!(matches!(open(&[Segment { block, offset: 0, len: 0 }], 0), Err(Error::Corrupt(_))));
        let unplaced = BlockRef { units: 0, ..block };
        assert!(matches!(open(&[Segment { block: unplaced, offset: 0, len: 1 }], 1), Err(Error::Corrupt(_))));
        let off_grid = BlockRef { units: 65, ..block };
        assert!(matches!(open(&[Segment { block: off_grid, offset: 0, len: 1 }], 1), Err(Error::Corrupt(_))));
        assert!(matches!(open(&[Segment { block, offset: capacity, len: 1 }], 1), Err(Error::Corrupt(_))));
        assert!(matches!(
            open(&[Segment { block, offset: 1, len: capacity }], capacity as u64),
            Err(Error::Corrupt(_))
        ));
        let fits = [Segment { block, offset: capacity - 1, len: 1 }, Segment { block, offset: 0, len: capacity }];
        assert!(matches!(open(&fits, capacity as u64), Err(Error::ContentMismatch)));
        let reader = open(&fits, capacity as u64 + 1).unwrap();
        assert_eq!(reader.size(), capacity as u64 + 1);
        assert_eq!(reader.segments(), &fits);
        assert_eq!(counting.counts().total(), 0);
    }

    #[test]
    fn read_at_maps_file_offsets_to_sub_chunks_and_fetches_only_those() {
        let (store, keys) = setup();
        let (segments, expected) = two_block_file(&store, &keys);
        let counting = Arc::new(CountingStore::new(store, Duration::ZERO));
        let mut reader = FileReader::open(counting.clone(), &keys, &segments, expected.len() as u64).unwrap();
        let size = expected.len() as u64;
        let mut read = |offset: u64, len: u64| {
            counting.reset();
            let out = reader.read_at(offset, len).unwrap();
            let counts = counting.counts();
            (out, counts.ranges, counts.bytes_read as usize)
        };
        let chunk_boundary = (CHUNK_PT - 10) as u64;

        assert_eq!(read(0, 1), (expected[..1].to_vec(), 2, HEADER_LEN + CHUNK_CT));
        assert_eq!(read(0, 1), (expected[..1].to_vec(), 0, 0), "served from the cache");
        assert_eq!(read(chunk_boundary, 1), (expected[CHUNK_PT - 10..CHUNK_PT - 9].to_vec(), 2, HEADER_LEN + CHUNK_CT));
        assert_eq!(read(chunk_boundary - 1, 2), (expected[CHUNK_PT - 11..CHUNK_PT - 9].to_vec(), 0, 0));
        let short_ct = chunk_range(UNIT, 0).1;
        assert_eq!(read(89_999, 2), (expected[89_999..90_001].to_vec(), 2, HEADER_LEN + short_ct));
        assert_eq!(read(size - 1, 1), (expected[expected.len() - 1..].to_vec(), 0, 0));
        assert_eq!(read(size - 1, 100), (expected[expected.len() - 1..].to_vec(), 0, 0), "clipped at the end");
        assert_eq!(read(size, 1), (Vec::new(), 0, 0));
        assert_eq!(read(size + 1, 5), (Vec::new(), 0, 0));
        assert_eq!(read(u64::MAX, u64::MAX), (Vec::new(), 0, 0));
        assert_eq!(read(0, 0), (Vec::new(), 0, 0));
        assert_eq!(read(1, 0), (Vec::new(), 0, 0));
        assert_eq!(read(0, size).0, expected);
    }

    #[test]
    fn read_and_seek_follow_the_position() {
        let (store, keys) = setup();
        let (segments, expected) = two_block_file(&store, &keys);
        let size = expected.len() as u64;
        let mut reader = FileReader::open(store, &keys, &segments, size).unwrap();
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let mut buffer = [0u8; 10];
        assert_eq!(reader.read(&mut buffer).unwrap(), 10);
        assert_eq!(buffer, expected[..10]);
        assert_eq!(reader.read(&mut buffer).unwrap(), 10);
        assert_eq!(buffer, expected[10..20]);
        assert_eq!(reader.seek(SeekFrom::End(-5)).unwrap(), size - 5);
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, expected[expected.len() - 5..]);
        assert_eq!(reader.read(&mut buffer).unwrap(), 0, "at the end");
        assert_eq!(reader.seek(SeekFrom::Start(size + 10)).unwrap(), size + 10);
        assert_eq!(reader.read(&mut buffer).unwrap(), 0, "past the end");
        assert_eq!(reader.seek(SeekFrom::Current(-20)).unwrap(), size - 10);
        assert_eq!(reader.read(&mut buffer).unwrap(), 10);
        assert_eq!(buffer, expected[expected.len() - 10..]);
        let before_start = reader.seek(SeekFrom::Current(-(size as i64) - 20)).unwrap_err();
        assert_eq!(before_start.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(reader.stream_position().unwrap(), size, "a refused seek moves nothing");
    }

    #[test]
    fn a_block_cut_inside_its_header_is_truncated() {
        let (store, keys) = setup();
        let block = stored(&store, &keys, 1, 1, b"data");
        store.tamper(&block.path(), |bytes| bytes.truncate(HEADER_LEN - 1));
        let mut reader = FileReader::open(store, &keys, &[Segment { block, offset: 0, len: 4 }], 4).unwrap();
        assert!(matches!(reader.read_at(0, 4), Err(Error::Truncated)));
    }

    #[test]
    fn a_reclaimed_block_reads_as_a_stale_version() {
        let (store, keys) = setup();
        let block = stored(&store, &keys, 1, 1, b"data");
        let mut reader = FileReader::open(store.clone(), &keys, &[Segment { block, offset: 0, len: 4 }], 4).unwrap();
        assert_eq!(reader.read_at(0, 2).unwrap(), b"da");
        store.delete(&block.path()).unwrap();
        assert_eq!(reader.read_at(0, 2).unwrap(), b"da", "still cached");
        let mut reader = FileReader::open(store, &keys, &[Segment { block, offset: 0, len: 4 }], 4).unwrap();
        assert!(matches!(reader.read_at(0, 2), Err(Error::StaleVersion)));
        let mut buffer = [0u8; 2];
        assert!(reader.read(&mut buffer).is_err());
    }

    #[test]
    fn verify_reads_storage_again_instead_of_the_cache() {
        let (store, keys) = setup();
        let (segments, expected) = two_block_file(&store, &keys);
        let size = expected.len() as u64;
        let counting = Arc::new(CountingStore::new(store.clone(), Duration::ZERO));
        let mut reader = FileReader::open(counting.clone(), &keys, &segments, size).unwrap();
        assert_eq!(reader.read_at(0, size).unwrap(), expected);
        counting.reset();
        reader.verify().unwrap();
        assert_eq!(
            counting.counts().bytes_read as usize,
            HEADER_LEN + 2 * CHUNK_CT + HEADER_LEN + chunk_range(UNIT, 0).1
        );
        store.tamper(&segments[1].block.path(), |bytes| bytes[HEADER_LEN + 10] ^= 1);
        assert_eq!(reader.read_at(size - 10, 10).unwrap(), expected[expected.len() - 10..], "still cached");
        assert!(matches!(reader.verify(), Err(Error::Unauthentic)));
    }

    #[test]
    fn read_manifest_refuses_an_invalid_block_length_before_touching_storage() {
        let (store, keys) = setup();
        let counting = CountingStore::new(store, Duration::ZERO);
        for units in [0, 65] {
            let block = BlockRef { id: Id([1; 16]), alg: ContentAlg::Aes256Gcm, units };
            assert!(matches!(read_manifest(&counting, &block, &keys), Err(Error::Corrupt(_))), "{units} units");
        }
        assert_eq!(counting.counts().total(), 0);
    }

    #[test]
    fn a_manifest_length_the_block_cannot_hold_is_refused() {
        let (store, keys) = setup();
        let capacity = capacity(UNIT);
        let mut payload = vec![0; capacity];
        payload[capacity - MANIFEST_LEN..].copy_from_slice(&((capacity - MANIFEST_LEN + 1) as u32).to_be_bytes());
        let block = stored(&store, &keys, 1, 1, &payload);
        assert!(matches!(read_manifest(store.as_ref(), &block, &keys), Err(Error::Corrupt(_))));
        payload[capacity - MANIFEST_LEN..].copy_from_slice(&u32::MAX.to_be_bytes());
        let block = stored(&store, &keys, 2, 1, &payload);
        assert!(matches!(read_manifest(store.as_ref(), &block, &keys), Err(Error::Corrupt(_))));
    }

    #[test]
    fn a_manifest_that_is_not_a_cbor_array_is_corrupt() {
        let (store, keys) = setup();
        let capacity = capacity(UNIT);
        let block = stored(&store, &keys, 1, 1, &with_manifest(capacity, &[]));
        assert!(matches!(read_manifest(store.as_ref(), &block, &keys), Err(Error::Corrupt(_))));
        let block = stored(&store, &keys, 2, 1, &with_manifest(capacity, &[0x00]));
        assert!(matches!(read_manifest(store.as_ref(), &block, &keys), Err(Error::Corrupt(_))));
        let block = stored(&store, &keys, 3, 1, &with_manifest(capacity, &[0x80]));
        assert_eq!(read_manifest(store.as_ref(), &block, &keys).unwrap(), Manifest::default());
    }

    #[test]
    fn a_manifest_inside_the_last_sub_chunk_is_read_from_it_alone() {
        let (store, keys) = setup();
        let records = vec![record(1, "/a", 0, 10), record(2, "/b", 10, 20)];
        let manifest = crate::manifest::encode_manifest(&records, &[]);
        let block = stored(&store, &keys, 1, 1, &with_manifest(capacity(UNIT), &manifest));
        let counting = CountingStore::new(store, Duration::ZERO);
        assert_eq!(read_manifest(&counting, &block, &keys).unwrap(), Manifest { runs: records, layouts: vec![] });
        assert_eq!(counting.counts().ranges, 2);
    }

    #[test]
    fn a_manifest_longer_than_the_last_sub_chunk_is_read_across_sub_chunks() {
        let (store, keys) = setup();
        let block_len = 17 * UNIT;
        let last_pt = chunk_range(block_len, 1).1 - 16;
        let records: Vec<Record> =
            (0..200).map(|i| record(i as u8, &format!("/some/directory/file-{i}"), i * 100, 100)).collect();
        let manifest = crate::manifest::encode_manifest(&records, &[]);
        assert!(manifest.len() > last_pt);
        let block = stored(&store, &keys, 1, 17, &with_manifest(capacity(block_len), &manifest));
        let counting = CountingStore::new(store, Duration::ZERO);
        assert_eq!(read_manifest(&counting, &block, &keys).unwrap().runs, records);
        assert_eq!(counting.counts().ranges, 4, "the last sub-chunk, then the sub-chunks the manifest spans");
    }

    #[test]
    fn decode_manifest_decodes_a_block_manifest_from_its_bytes() {
        let records = vec![record(1, "/a", 0, 10)];
        let bytes = crate::manifest::encode_manifest(&records, &[]);
        assert_eq!(decode_manifest(&bytes).unwrap().runs, records);
        assert!(matches!(decode_manifest(&bytes[1..]), Err(Error::Corrupt(_))));
    }
}
