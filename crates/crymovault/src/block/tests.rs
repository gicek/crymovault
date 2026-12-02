use super::*;
use crate::clock::ManualClock;
use crate::crypto::KdfParams;
use crate::header;
use crate::store::MemStore;

fn setup() -> (Arc<MemStore>, VaultKeys) {
    let (_, _, keyring, _) = header::create("pw", KdfParams::TEST).unwrap();
    (Arc::new(MemStore::new(Arc::new(ManualClock::new(0)))), keyring)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn owner(i: usize, size: usize) -> Owner {
    let versions = Versions::from([(Id([200; 16]), 1)]);
    Owner::File { entry: Id([i as u8; 16]), path: format!("/f{i}"), versions, size: size as u64 }
}

fn write_files(store: &Arc<MemStore>, keyring: &VaultKeys, files: &[&[u8]], alg: ContentAlg) -> Vec<Vec<Segment>> {
    let mut writer = BlockWriter::new(store.clone(), keyring, alg, 0);
    let mut segments: Vec<Vec<Segment>> =
        files.iter().enumerate().map(|(i, f)| writer.write_bytes(f, &owner(i, f.len()), 0).unwrap()).collect();
    let closed = writer.finish().unwrap();
    for file in &mut segments {
        closed.place(file).unwrap();
    }
    segments
}

#[test]
fn layout_constants() {
    assert_eq!(CHUNK_CT, 65_535);
    assert_eq!(CAPACITY, 8_386_432);
    assert_eq!(capacity(BLOCK_SIZE), CAPACITY);
    assert_eq!(chunks(BLOCK_SIZE), CHUNKS);
    assert_eq!(MAX_UNITS, 2048);
}

#[test]
fn padme_keeps_few_bits_and_costs_little() {
    assert_eq!(padme(0), 0);
    assert_eq!(padme(1), 1);
    assert_eq!(padme(9), 10, "E = 3, S = 2: one bit below the top kept, so 9 rounds to 10");
    for len in [100u64, 4097, 65_537, 1_000_001, 3_094_528, 5_563_416, 8 << 20] {
        let padded = padme(len);
        assert!(padded >= len && padme(padded) == padded, "{len}");
        assert!((padded - len) * 8 <= len, "at most 12.5% (Padmé's worst case is about 11.1%): {len}");
    }
}

#[test]
fn valid_lengths_are_the_padme_grid_in_units() {
    let valid: Vec<usize> = (1..=MAX_UNITS as usize).map(|u| u * UNIT).filter(|len| is_valid_len(*len)).collect();
    assert_eq!(valid.len(), 224);
    assert_eq!(valid.first(), Some(&UNIT));
    assert_eq!(valid.last(), Some(&BLOCK_SIZE));
    assert!(!is_valid_len(0) && !is_valid_len(UNIT - 1) && !is_valid_len(UNIT + 1) && !is_valid_len(BLOCK_SIZE + UNIT));
    assert!(!is_valid_len(65 * UNIT), "260 KiB: between 256 and 512 KiB the grid is 8 KiB");
    assert!(is_valid_len(64 * UNIT) && is_valid_len(66 * UNIT));
    // Below 1 MiB at most 6.25% over a length that just fits, at most 3.2% above.
    for pair in valid.windows(2) {
        let step = (pair[1] - pair[0]) as f64 / pair[0] as f64;
        assert!(
            step <= if pair[0] < 128 << 10 {
                1.0
            } else if pair[0] < 1 << 20 {
                0.0625
            } else {
                0.032
            }
        );
    }
}

#[test]
fn a_block_takes_the_shortest_valid_length_its_bytes_fit_in() {
    for plaintext in [0usize, 1, 3000, 3952, 3953, 65_519, 65_520, 1_000_000, 3_094_528, CAPACITY - 1, CAPACITY] {
        let len = len_for(plaintext);
        assert!(is_valid_len(len) && capacity(len) >= plaintext, "{plaintext}");
        let shorter = (UNIT..len).step_by(UNIT).rev().find(|l| is_valid_len(*l));
        assert!(shorter.is_none_or(|l| capacity(l) < plaintext), "{plaintext}: {len} is not the shortest");
    }
    assert_eq!(len_for(10_400), 12_288, "a 10 KB file with its manifest: 12 KiB");
    assert_eq!(len_for(CAPACITY), BLOCK_SIZE);
}

#[test]
fn blocks_of_every_length_round_trip() {
    let (store, keyring) = setup();
    let store: Arc<MemStore> = store;
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..60 {
        let size = match round {
            0 => 1,
            1 => CAPACITY - 300,
            _ => rng.below(if round % 3 == 0 { CAPACITY as u64 } else { 300_000 }) as usize + 1,
        };
        let data = pattern(size, round as u8);
        let alg = if round % 2 == 0 { ContentAlg::Aes256Gcm } else { ContentAlg::ChaCha20Poly1305 };
        let segments = write_files(&store, &keyring, &[&data], alg).remove(0);
        for segment in &segments {
            let object = store.get(&segment.block.path()).unwrap();
            assert_eq!(object.len(), segment.block.len(), "round {round}");
            assert!(is_valid_len(object.len()));
            assert_eq!(read_header(store.as_ref(), segment.block.id).unwrap(), segment.block);
            read_manifest(store.as_ref(), &segment.block, &keyring).unwrap();
        }
        let last = segments.last().unwrap().block;
        let used = segments.last().unwrap().offset as usize + segments.last().unwrap().len as usize;
        assert!(last.len() <= len_for(used + 200), "round {round}: the last block is not padded beyond its class");
        let mut reader = FileReader::open(store.clone(), &keyring, &segments, size as u64).unwrap();
        assert!(reader.read_at(0, size as u64).unwrap() == data, "round {round}");
        reader.verify().unwrap();
    }
}

#[test]
fn a_length_the_header_metadata_or_object_disagree_on_is_refused() {
    let (store, keyring) = setup();
    let data = pattern(100_000, 6);
    let segments = write_files(&store, &keyring, &[&data], ContentAlg::Aes256Gcm).remove(0);
    let block = segments[0].block;
    assert!(block.len() < BLOCK_SIZE);
    let open = |segments: &[Segment]| {
        FileReader::open(store.clone(), &keyring, segments, data.len() as u64).and_then(|mut r| r.read_at(0, 10))
    };
    // Metadata naming another valid length than the header.
    let other = valid_neighbour(block.units);
    let wrong = [Segment { block: BlockRef { units: other, ..block }, ..segments[0] }];
    assert_eq!(open(&wrong), Err(Error::Unauthentic));
    // A header rewritten to another length fails every sub-chunk (it is their associated data).
    let path = block.path();
    let original = store.get(&path).unwrap();
    store.tamper(&path, |bytes| bytes[6..8].copy_from_slice(&other.to_be_bytes()));
    assert_eq!(open(&wrong), Err(Error::Unauthentic));
    store.put(&path, &original).unwrap();
    // The object cut short, or a length off the grid.
    store.tamper(&path, |bytes| bytes.truncate(bytes.len() - UNIT));
    let mut reader = FileReader::open(store.clone(), &keyring, &segments, data.len() as u64).unwrap();
    assert_eq!(reader.read_at(99_000, 10), Err(Error::Truncated));
    let off_grid = [Segment { block: BlockRef { units: 65, ..block }, ..segments[0] }];
    assert!(matches!(open(&off_grid), Err(Error::Corrupt(_))));
    assert!(read_header(store.as_ref(), Id::random()).is_err());
}

/// The next valid length above `units` (it holds whatever the block holds).
fn valid_neighbour(units: u16) -> u16 {
    (units + 1..=MAX_UNITS).find(|u| is_valid_len(*u as usize * UNIT)).unwrap()
}

#[test]
fn publishing_a_block_preserves_a_different_object_at_its_address() {
    let (store, keyring) = setup();
    let mut writer = BlockWriter::new(store.clone(), &keyring, ContentAlg::Aes256Gcm, 0);
    writer.write_bytes(b"content", &owner(0, 7), 0).unwrap();
    let path = writer.blocks()[0].path();
    store.put(&path, b"existing object").unwrap();
    assert!(matches!(writer.finish(), Err(Error::Unauthentic)));
    assert_eq!(store.get(&path).unwrap(), b"existing object");
}

#[test]
fn writers_count_blocks_holding_one_file_alone() {
    let (store, keyring) = setup();
    let mut writer = BlockWriter::new(store.clone(), &keyring, ContentAlg::Aes256Gcm, 0);
    writer.write_bytes(&pattern(5000, 1), &owner(0, 5000), 0).unwrap();
    let closed = writer.finish().unwrap();
    assert_eq!((closed.solo_blocks, closed.solo_bytes), (1, 5000));
    let mut writer = BlockWriter::new(store.clone(), &keyring, ContentAlg::Aes256Gcm, 0);
    writer.write_bytes(&pattern(5000, 1), &owner(0, 5000), 0).unwrap();
    writer.write_bytes(&pattern(5000, 2), &owner(1, 5000), 0).unwrap();
    assert_eq!(writer.finish().unwrap().solo_blocks, 0, "two files share the block");
    let mut writer = BlockWriter::new(store.clone(), &keyring, ContentAlg::Aes256Gcm, 0);
    writer.write_bytes(&pattern(CAPACITY + 5000, 3), &owner(0, CAPACITY + 5000), 0).unwrap();
    assert_eq!(writer.finish().unwrap().solo_blocks, 0, "the tail of a larger file is not the whole file");
}

#[test]
fn every_block_ends_with_a_manifest_of_its_runs() {
    let (store, keyring) = setup();
    let small = pattern(3000, 1);
    let big = pattern(CAPACITY + 5000, 2);
    let segments = write_files(&store, &keyring, &[&small, &big], ContentAlg::Aes256Gcm);
    let first = segments[0][0].block;
    let manifest = read_manifest(store.as_ref(), &first, &keyring).unwrap().runs;
    assert_eq!(manifest.iter().map(|r| r.owner.clone()).collect::<Vec<_>>(), vec![owner(0, 3000), owner(1, big.len())]);
    assert_eq!((manifest[1].offset, manifest[1].block_offset), (0, 3000));

    // The second block is found from its ID alone, and its run continues the big file.
    let second = segments[1][1].block;
    assert_eq!(read_header(store.as_ref(), second.id).unwrap(), second);
    let manifest = read_manifest(store.as_ref(), &second, &keyring).unwrap().runs;
    assert_eq!(manifest.len(), 1);
    assert_eq!((manifest[0].offset, manifest[0].len), (segments[1][0].len as u64, segments[1][1].len));
    let mut reader = FileReader::open(store.clone(), &keyring, &segments[1], big.len() as u64).unwrap();
    assert_eq!(reader.read_at(0, big.len() as u64).unwrap(), big, "the manifest never overlaps data");
}

#[test]
fn a_block_named_again_after_a_full_block_is_read_whole() {
    // The layout an overwrite of 8 MiB leaves in a large file: a small block named before
    // and after a full one. The chunk cached for the first part must not be the oldest in
    // the cache when the second part needs it, or loading the next chunk evicts it.
    let (store, keyring) = setup();
    let small = pattern(231_543, 1);
    let full = pattern(8_320_896, 2);
    let p = write_files(&store, &keyring, &[&small], ContentAlg::Aes256Gcm)[0][0];
    let n = write_files(&store, &keyring, &[&full], ContentAlg::Aes256Gcm)[0][0];
    let layout = [Segment { len: 163_831, ..p }, n, Segment { offset: p.offset + 163_831, len: 67_712, ..p }];
    let mut expected = small[..163_831].to_vec();
    expected.extend_from_slice(&full);
    expected.extend_from_slice(&small[163_831..]);
    let store: Arc<dyn ObjectStore> = store;
    let mut reader = FileReader::open(store.clone(), &keyring, &layout, expected.len() as u64).unwrap();
    let mut got = Vec::new();
    let mut buffer = vec![0u8; 4 << 20];
    loop {
        let read = reader.read(&mut buffer).unwrap();
        if read == 0 {
            break;
        }
        got.extend_from_slice(&buffer[..read]);
    }
    assert!(got == expected);
    let mut reader = FileReader::open(store, &keyring, &layout, expected.len() as u64).unwrap();
    assert!(reader.read_at(0, expected.len() as u64).unwrap() == expected, "in one read");
}

/// Deterministic xorshift for reproducible random tests.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

fn fake_block(tag: u8) -> BlockRef {
    BlockRef { id: Id([tag; 16]), alg: ContentAlg::Aes256Gcm, units: MAX_UNITS }
}

fn random_segments(rng: &mut Rng, max: u64) -> Vec<Segment> {
    (0..rng.below(max))
        .map(|_| Segment {
            block: fake_block(rng.below(4) as u8),
            offset: rng.below(200) as u32,
            len: rng.below(40) as u32 + 1,
        })
        .collect()
}

/// Every byte as (block, offset in block): the model the segment list must match.
fn expand(segments: &[Segment]) -> Vec<(u8, u32)> {
    segments.iter().flat_map(|s| (0..s.len).map(move |i| (s.block.id.0[0], s.offset + i))).collect()
}

#[test]
fn splice_matches_a_byte_model() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..50_000 {
        let file = random_segments(&mut rng, 8);
        let insert = random_segments(&mut rng, 4);
        let len = total_len(&file);
        let start = rng.below(len + 1);
        let end = start + rng.below(len - start + 1);
        let out = splice(&file, start, end, &insert).unwrap();

        let mut model = expand(&file);
        model.splice(start as usize..end as usize, expand(&insert));
        assert_eq!(expand(&out), model, "round {round}: [{start}, {end}) of {file:?} with {insert:?}");
        assert_eq!(total_len(&out), model.len() as u64);
        assert!(out.iter().all(|s| s.len > 0), "no empty segments");
        assert!(
            out.windows(2).all(|w| !(w[0].block.id == w[1].block.id && w[0].offset + w[0].len == w[1].offset)),
            "round {round}: adjacent pieces of one block are joined"
        );
    }
}

#[test]
fn splice_rejects_ranges_outside_the_file() {
    let file = vec![Segment { block: fake_block(1), offset: 0, len: 10 }];
    assert!(matches!(splice(&file, 5, 4, &[]), Err(Error::InvalidRange(_))));
    assert!(matches!(splice(&file, 5, 11, &[]), Err(Error::InvalidRange(_))));
    assert!(matches!(splice(&file, 11, 11, &[]), Err(Error::InvalidRange(_))));
    assert_eq!(splice(&file, 10, 10, &[]).unwrap(), file, "appending nothing changes nothing");
    assert!(splice(&file, 0, 10, &[]).unwrap().is_empty());
}

#[test]
fn a_layout_always_fits_the_block_holding_the_last_run() {
    let (store, keyring) = setup();
    let mut writer = BlockWriter::new(store.clone(), &keyring, ContentAlg::Aes256Gcm, 0);
    let versions = Versions::from([(Id([7; 16]), 2)]);
    let owner =
        Owner::File { entry: Id([1; 16]), path: "/f".into(), versions: versions.clone(), size: (2 * CAPACITY) as u64 };
    let room = crate::manifest::layout_bound(Id([1; 16]), "/f", &versions, 4000);
    // Fill a block to the brim around the reserved room, then spill into a second block.
    let first = pattern(CAPACITY - room - 10_000, 1);
    let second = pattern(CAPACITY, 2);
    let mut segments = writer.write_reserving(first.as_slice(), first.len() as u64, &owner, 0, room).unwrap();
    segments.extend(writer.write_reserving(second.as_slice(), second.len() as u64, &owner, 0, room).unwrap());
    let layout = Layout {
        entry: Id([1; 16]),
        path: "/f".into(),
        versions,
        size: total_len(&segments),
        segments: {
            let total = total_len(&segments);
            let mut parts = vec![(Id([9; 16]), 0, (total / 4000) as u32); 4000];
            parts.last_mut().unwrap().2 += (total % 4000) as u32;
            parts
        },
        written_ms: u64::MAX,
    };
    writer.attach_layout(layout.clone()).unwrap();
    let last = *writer.blocks().last().unwrap();
    let closed = writer.finish().unwrap();
    let last = BlockRef { units: closed.units(last.id).unwrap(), ..last };
    closed.place(&mut segments).unwrap();
    let manifest = read_manifest(store.as_ref(), &last, &keyring).unwrap();
    assert_eq!(manifest.layouts, vec![layout]);
    assert_eq!(manifest.runs.last().unwrap().block_offset as usize + manifest.runs.last().unwrap().len as usize, {
        let tail = segments.last().unwrap();
        tail.offset as usize + tail.len as usize
    });
    let mut reader = FileReader::open(store.clone(), &keyring, &segments, total_len(&segments)).unwrap();
    let all = reader.read_at(0, total_len(&segments)).unwrap();
    assert_eq!(&all[..first.len()], first.as_slice());
    assert_eq!(&all[first.len()..], second.as_slice());
}

#[test]
fn small_files_share_one_block_of_the_shortest_valid_length() {
    let (store, keyring) = setup();
    let files: Vec<Vec<u8>> = (0..50).map(|i| pattern(1000 + i * 37, i as u8)).collect();
    let refs: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let segments = write_files(&store, &keyring, &refs, ContentAlg::Aes256Gcm);
    let objects = store.list("b/").unwrap();
    assert_eq!(objects.len(), 1);
    let data: usize = files.iter().map(Vec::len).sum();
    assert_eq!(objects[0].size, segments[0][0].block.len() as u64);
    assert!(objects[0].size < (data as u64) * 11 / 10, "{} bytes for {data}", objects[0].size);
    for (data, segs) in files.iter().zip(&segments) {
        let mut reader = FileReader::open(store.clone(), &keyring, segs, data.len() as u64).unwrap();
        assert_eq!(&reader.read_at(0, data.len() as u64).unwrap(), data);
    }
}

#[test]
fn large_file_spans_blocks_and_reads_randomly() {
    let (store, keyring) = setup();
    let small = pattern(3000, 9);
    let big = pattern(CAPACITY * 2 + 12_345, 3);
    for alg in [ContentAlg::Aes256Gcm, ContentAlg::ChaCha20Poly1305] {
        let segments = write_files(&store, &keyring, &[&small, &big], alg);
        assert_eq!(segments[1].len(), 3, "big file crosses into a third block");
        let mut reader = FileReader::open(store.clone(), &keyring, &segments[1], big.len() as u64).unwrap();
        for (offset, len) in [(0, 10), (CAPACITY - 3000 - 5, 20), (CAPACITY * 2 - 3000, 70_000), (big.len() - 7, 100)] {
            let got = reader.read_at(offset as u64, len as u64).unwrap();
            let end = (offset + len).min(big.len());
            assert_eq!(got, &big[offset..end], "{alg:?} at {offset}+{len}");
        }
        let mut all = Vec::new();
        std::io::Seek::seek(&mut reader, std::io::SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, big);
    }
}

#[test]
fn tampering_truncation_and_swaps_are_detected() {
    let (store, keyring) = setup();
    let a = pattern(100_000, 1);
    let b = pattern(100_000, 2);
    let sa = write_files(&store, &keyring, &[&a], ContentAlg::Aes256Gcm).remove(0);
    let sb = write_files(&store, &keyring, &[&b], ContentAlg::Aes256Gcm).remove(0);
    let (pa, pb) = (sa[0].block.path(), sb[0].block.path());

    store.tamper(&pa, |bytes| bytes[HEADER_LEN + 10] ^= 1);
    let mut reader = FileReader::open(store.clone(), &keyring, &sa, a.len() as u64).unwrap();
    assert_eq!(reader.read_at(0, 10), Err(Error::Unauthentic));

    // Another block's bytes under this block's name: wrong key and wrong block ID.
    let b_bytes = store.get(&pb).unwrap();
    store.put(&pa, &b_bytes).unwrap();
    let mut reader = FileReader::open(store.clone(), &keyring, &sa, a.len() as u64).unwrap();
    assert_eq!(reader.read_at(0, 10), Err(Error::Unauthentic));

    store.tamper(&pb, |bytes| bytes.truncate(HEADER_LEN + CHUNK_CT));
    let mut reader = FileReader::open(store.clone(), &keyring, &sb, b.len() as u64).unwrap();
    assert_eq!(reader.read_at(0, 10).unwrap(), &b[..10]);
    assert_eq!(reader.read_at(90_000, 10), Err(Error::Truncated));
}

#[test]
fn wrong_size_or_another_vault_is_rejected() {
    let (store, keyring) = setup();
    let data = pattern(500, 4);
    let segments = write_files(&store, &keyring, &[&data], ContentAlg::Aes256Gcm).remove(0);
    assert!(matches!(FileReader::open(store.clone(), &keyring, &segments, 499), Err(Error::ContentMismatch)));
    let (_, _, other, _) = header::create("pw", KdfParams::TEST).unwrap();
    let mut foreign = FileReader::open(store, &other, &segments, 500).unwrap();
    assert_eq!(foreign.read_at(0, 10), Err(Error::Unauthentic), "another vault derives another key");
}

#[test]
fn block_keys_depend_on_the_block() {
    let (store, keyring) = setup();
    let data = pattern(70_000, 5);
    let segments = write_files(&store, &keyring, &[&data, &data], ContentAlg::Aes256Gcm);
    let block = segments[0][0].block;
    assert_eq!(segments[1][0].block, block, "one write shares a block");
    let other = write_files(&store, &keyring, &[&data], ContentAlg::Aes256Gcm).remove(0)[0].block;
    let salt_of = |block: &BlockRef| store.get(&block.path()).unwrap()[SALT_AT..SALT_AT + SALT_LEN].to_vec();
    assert_ne!(salt_of(&block), salt_of(&other), "every block gets its own key salt");
    assert_ne!(*block_key(&keyring.content, block.id, &[0; 16]), *block_key(&keyring.content, other.id, &[0; 16]));
    assert_ne!(
        *block_key(&keyring.content, block.id, &[0; 16]),
        *block_key(&keyring.content, block.id, &[1; 16]),
        "the salt alone separates keys of one ID"
    );
    // The header carries no key material: magic, version, alg, length, salt, then zeros.
    let bytes = store.get(&block.path()).unwrap();
    assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), block.units);
    assert!(bytes[SALT_AT + SALT_LEN..HEADER_LEN].iter().all(|b| *b == 0));
}

#[test]
fn reading_a_small_file_fetches_only_its_chunks_not_the_whole_block() {
    use crate::store::CountingStore;
    let (store, keyring) = setup();
    let files: Vec<Vec<u8>> = (0..100).map(|i| pattern(20_000, i as u8)).collect();
    let refs: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let segments = write_files(&store, &keyring, &refs, ContentAlg::Aes256Gcm);
    assert_eq!(store.list("b/").unwrap().len(), 1, "2 MB of small files share one block");

    let counting = Arc::new(CountingStore::new(store.clone(), std::time::Duration::ZERO));
    // A file in the middle of the shared block, read whole through `Read` (with read-ahead).
    let mut reader = FileReader::open(counting.clone(), &keyring, &segments[57], 20_000).unwrap();
    let mut all = Vec::new();
    reader.read_to_end(&mut all).unwrap();
    assert_eq!(all, files[57]);
    let counts = counting.counts();
    assert_eq!(counts.ranges, 2);
    // 20 KB spans at most two 64 KiB sub-chunks; the other 8 MiB of the block are not fetched.
    assert!(counts.bytes_read <= (HEADER_LEN + 2 * CHUNK_CT) as u64, "{counts:?}");
}

#[test]
fn empty_writes_create_no_blocks() {
    let (store, keyring) = setup();
    let segments = write_files(&store, &keyring, &[&[]], ContentAlg::Aes256Gcm);
    assert!(segments[0].is_empty());
    assert!(store.list("b/").unwrap().is_empty());
    let mut reader = FileReader::open(store, &keyring, &[], 0).unwrap();
    assert!(reader.read_at(0, 10).unwrap().is_empty());
}
#[test]
fn chunk_positions_and_final_marker_are_authenticated() {
    let nonces: std::collections::HashSet<_> = (0..CHUNKS).map(|i| chunk_nonce(i, CHUNKS)).collect();
    assert_eq!(nonces.len(), CHUNKS);
    let key = crypto::random_key();
    let id = Id::random();
    for alg in [ContentAlg::Aes256Gcm, ContentAlg::ChaCha20Poly1305] {
        let cipher = ContentCipher::new(alg, &key);
        let normal = cipher.seal(&chunk_nonce(0, CHUNKS), b"data", &id.0);
        assert_eq!(cipher.open(&chunk_nonce(0, CHUNKS), &normal, &id.0).unwrap(), b"data");
        assert_eq!(cipher.open(&chunk_nonce(1, CHUNKS), &normal, &id.0), Err(Error::Unauthentic));
        // A block cut after sub-chunk 0 does not pass as a one-chunk block.
        assert_eq!(cipher.open(&chunk_nonce(0, 1), &normal, &id.0), Err(Error::Unauthentic));
        let final_nonce = chunk_nonce(CHUNKS - 1, CHUNKS);
        let sealed = cipher.seal(&final_nonce, b"last", &id.0);
        assert_eq!(cipher.open(&final_nonce, &sealed, &id.0).unwrap(), b"last");
        let mut nonfinal = final_nonce;
        nonfinal[8] = 0;
        assert_eq!(cipher.open(&nonfinal, &sealed, &id.0), Err(Error::Unauthentic));
    }
}
