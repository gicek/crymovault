use super::*;

/// Runs `f(0..n)` on all cores and returns the results in order.
pub fn parallel_map<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism().map(|t| t.get()).unwrap_or(1).min(n.max(1));
    if threads <= 1 {
        return (0..n).map(&f).collect();
    }
    let per = n.div_ceil(threads);
    let f = &f;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|t| scope.spawn(move || (t * per..((t + 1) * per).min(n)).map(f).collect::<Vec<_>>()))
            .collect();
        workers.into_iter().flat_map(|w| w.join().expect("worker thread")).collect()
    })
}

/// Seals `payload` (at most the block's capacity, zero-filled to it) into a block object of
/// the length `block` names, under the key `salt` and the content key derive.
pub fn seal(block: &BlockRef, salt: &Salt, keys: &VaultKeys, payload: &[u8]) -> Vec<u8> {
    assert!(block.has_valid_len(), "block length");
    let len = block.len();
    let capacity = capacity(len);
    assert!(payload.len() <= capacity, "payload exceeds block capacity");
    let count = chunks(len);
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&header(block, salt));
    let aad = [&out[..], &block.id.0].concat();
    let cipher = ContentCipher::new(block.alg, &block_key(&keys.content, block.id, salt));
    let sealed = parallel_map(count, |i| {
        let size = chunk_ct(len, i) - TAG;
        let start = (i * CHUNK_PT).min(payload.len());
        let end = (i * CHUNK_PT + size).min(payload.len());
        let piece = &payload[start..end];
        if piece.len() == size {
            cipher.seal(&chunk_nonce(i, count), piece, &aad)
        } else {
            let mut full = vec![0u8; size];
            full[..piece.len()].copy_from_slice(piece);
            cipher.seal(&chunk_nonce(i, count), &full, &aad)
        }
    });
    for chunk in sealed {
        out.extend_from_slice(&chunk);
    }
    debug_assert_eq!(out.len(), len);
    out
}

/// Fetches and decrypts sub-chunks `first..=last` of a block (one range request after the
/// header, which carries the key salt).
pub fn read_chunks(
    store: &dyn ObjectStore,
    block: &BlockRef,
    keys: &VaultKeys,
    first: usize,
    last: usize,
) -> Result<Vec<Vec<u8>>> {
    if !block.has_valid_len() {
        return Err(Error::Corrupt("block length".into()));
    }
    let count = chunks(block.len());
    if first > last || last >= count {
        return Err(Error::Corrupt("chunk range".into()));
    }
    let head = store.get_range(&block.path(), 0, HEADER_LEN as u64)?;
    // The header names the length the metadata does (both are authenticated: the header is
    // every sub-chunk's associated data).
    let (named, salt) = parse_header(block.id, &head)?;
    if named != *block {
        return Err(Error::Unauthentic);
    }
    let key = block_key(&keys.content, block.id, &salt);
    let aad = [&head[..], &block.id.0].concat();
    let offset = HEADER_LEN + first * CHUNK_CT;
    let end = HEADER_LEN + last * CHUNK_CT + chunk_ct(block.len(), last);
    let bytes = store.get_range(&block.path(), offset as u64, (end - offset) as u64)?;
    if bytes.len() != end - offset {
        return Err(Error::Truncated);
    }
    let cipher = ContentCipher::new(block.alg, &key);
    parallel_map(last - first + 1, |i| {
        let from = i * CHUNK_CT;
        let to = (from + CHUNK_CT).min(bytes.len());
        cipher.open(&chunk_nonce(first + i, count), &bytes[from..to], &aad)
    })
    .into_iter()
    .collect()
}

/// Reads a block's header: its algorithm and length (all that is needed besides its ID). Not
/// authenticated until a sub-chunk is read with it.
pub fn read_header(store: &dyn ObjectStore, id: Id) -> Result<BlockRef> {
    let bytes = store.get_range(&id.object_path("b"), 0, HEADER_LEN as u64)?;
    Ok(parse_header(id, &bytes)?.0)
}

/// Authenticate one complete stored block without retaining its plaintext.
pub(crate) fn verify_object(id: Id, bytes: &[u8], keys: &VaultKeys) -> Result<()> {
    let head = bytes.get(..HEADER_LEN).ok_or(Error::Truncated)?;
    let (block, salt) = parse_header(id, head)?;
    if block.len() != bytes.len() {
        return Err(Error::Truncated);
    }
    let aad = [head, &id.0].concat();
    let cipher = ContentCipher::new(block.alg, &block_key(&keys.content, id, &salt));
    for (i, chunk) in bytes[HEADER_LEN..].chunks(CHUNK_CT).enumerate() {
        cipher.open(&chunk_nonce(i, chunks(bytes.len())), chunk, &aad)?;
    }
    Ok(())
}

/// Reads `len` plaintext bytes at `offset` inside one block.
pub fn read_range(
    store: &dyn ObjectStore,
    block: &BlockRef,
    keys: &VaultKeys,
    offset: usize,
    len: usize,
) -> Result<Vec<u8>> {
    if !block.has_valid_len() {
        return Err(Error::Corrupt("block length".into()));
    }
    let capacity = block.capacity();
    if offset > capacity || len > capacity - offset {
        return Err(Error::Corrupt("block range".into()));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let (first, last) = (offset / CHUNK_PT, (offset + len - 1) / CHUNK_PT);
    let chunks = read_chunks(store, block, keys, first, last)?;
    let mut out = Vec::with_capacity(len);
    for (i, chunk) in chunks.iter().enumerate() {
        let base = (first + i) * CHUNK_PT;
        let from = offset.max(base) - base;
        let to = (offset + len).min(base + CHUNK_PT) - base;
        out.extend_from_slice(&chunk[from..to]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::crypto::KdfParams;
    use crate::store::{CountingStore, MemStore};
    use std::time::Duration;

    const SALT: Salt = [0xA5; 16];
    const ID: Id = Id([7; 16]);

    fn keys() -> VaultKeys {
        crate::header::create("pw", KdfParams::TEST).unwrap().2
    }

    fn store() -> Arc<MemStore> {
        Arc::new(MemStore::new(Arc::new(ManualClock::new(0))))
    }

    fn block(units: u16) -> BlockRef {
        BlockRef { id: ID, alg: ContentAlg::Aes256Gcm, units }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Seals `payload` into a block `units` long and stores it under its path.
    fn stored(store: &MemStore, keys: &VaultKeys, units: u16, payload: &[u8]) -> BlockRef {
        let block = block(units);
        store.put(&block.path(), &seal(&block, &SALT, keys, payload)).unwrap();
        block
    }

    /// Seventeen units: two sub-chunks, the second one short.
    const TWO_CHUNKS: u16 = 17;
    /// Thirty-three units: three sub-chunks.
    const THREE_CHUNKS: u16 = 33;

    #[test]
    fn parallel_map_keeps_the_order_of_its_inputs() {
        assert!(parallel_map(0, |i| i).is_empty());
        assert_eq!(parallel_map(1, |i| i + 1), vec![1]);
        assert_eq!(parallel_map(1000, |i| i * 3), (0..1000).map(|i| i * 3).collect::<Vec<_>>());
    }

    #[test]
    fn a_header_round_trips_through_parse() {
        for alg in [ContentAlg::Aes256Gcm, ContentAlg::ChaCha20Poly1305] {
            let block = BlockRef { alg, ..block(TWO_CHUNKS) };
            let bytes = header(&block, &SALT);
            assert_eq!(bytes.len(), HEADER_LEN);
            assert_eq!(&bytes[..4], MAGIC);
            assert_eq!((bytes[4], bytes[5]), (VERSION, alg as u8));
            assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), TWO_CHUNKS);
            assert_eq!(&bytes[SALT_AT..SALT_AT + SALT_LEN], &SALT);
            assert!(bytes[SALT_AT + SALT_LEN..].iter().all(|b| *b == 0));
            assert_eq!(parse_header(ID, &bytes).unwrap(), (block, SALT));
        }
    }

    #[test]
    fn a_header_of_the_wrong_length_is_truncated() {
        let bytes = header(&block(1), &SALT);
        assert!(matches!(parse_header(ID, &[]), Err(Error::Truncated)));
        assert!(matches!(parse_header(ID, &bytes[..HEADER_LEN - 1]), Err(Error::Truncated)));
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(matches!(parse_header(ID, &longer), Err(Error::Truncated)));
    }

    #[test]
    fn a_header_with_the_wrong_magic_is_refused() {
        for at in 0..4 {
            let mut bytes = header(&block(1), &SALT);
            bytes[at] ^= 0x20;
            assert!(matches!(parse_header(ID, &bytes), Err(Error::Corrupt(_))), "byte {at}");
        }
    }

    #[test]
    fn a_header_with_another_version_is_refused() {
        for version in [0, VERSION + 1, u8::MAX] {
            let mut bytes = header(&block(1), &SALT);
            bytes[4] = version;
            assert!(matches!(parse_header(ID, &bytes), Err(Error::Corrupt(_))), "version {version}");
        }
    }

    #[test]
    fn a_header_with_nonzero_padding_is_refused() {
        for at in [SALT_AT + SALT_LEN, HEADER_LEN / 2, HEADER_LEN - 1] {
            let mut bytes = header(&block(1), &SALT);
            bytes[at] = 1;
            assert!(matches!(parse_header(ID, &bytes), Err(Error::Corrupt(_))), "byte {at}");
        }
    }

    #[test]
    fn a_header_with_an_unknown_algorithm_is_refused() {
        for alg in [0, 3, u8::MAX] {
            let mut bytes = header(&block(1), &SALT);
            bytes[5] = alg;
            assert!(matches!(parse_header(ID, &bytes), Err(Error::Corrupt(_))), "alg {alg}");
        }
    }

    #[test]
    fn a_header_naming_an_invalid_length_is_refused() {
        for units in [0, 65, MAX_UNITS + 1, u16::MAX] {
            let mut bytes = header(&block(1), &SALT);
            bytes[6..8].copy_from_slice(&units.to_be_bytes());
            assert!(matches!(parse_header(ID, &bytes), Err(Error::Corrupt(_))), "{units} units");
        }
        let mut bytes = header(&block(1), &SALT);
        bytes[6..8].copy_from_slice(&MAX_UNITS.to_be_bytes());
        assert_eq!(parse_header(ID, &bytes).unwrap().0.units, MAX_UNITS);
    }

    #[test]
    fn chunk_nonces_carry_the_index_and_the_last_flag() {
        assert_eq!(chunk_nonce(0, 1), [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(chunk_nonce(0, 2), [0; 12]);
        assert_eq!(chunk_nonce(1, 2), [0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0]);
        assert_eq!(chunk_nonce(0x0102, 0x0200), [0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0]);
        let last = chunk_nonce(CHUNKS - 1, CHUNKS);
        assert_eq!(&last[..8], &(CHUNKS as u64 - 1).to_be_bytes());
        assert_eq!(&last[8..], &[1, 0, 0, 0]);
    }

    #[test]
    fn padme_leaves_powers_of_two_and_short_lengths_alone() {
        for len in [0u64, 1, 2, 3, 4, 5, 7, 8, 16, 1 << 20, 1 << 23, 1 << 40] {
            assert_eq!(padme(len), len, "{len}");
        }
        assert_eq!(padme(17), 18);
        assert_eq!(padme(65_535), 65_536);
        assert_eq!(padme((1 << 20) + 1), (1 << 20) + (1 << 15));
        assert_eq!(padme((1 << 20) + (1 << 15)), (1 << 20) + (1 << 15));
        assert_eq!(padme((8 << 20) - (128 << 10)), (8 << 20) - (128 << 10));
        assert_eq!(padme((8 << 20) - (128 << 10) + 1), 8 << 20);
        assert_eq!(padme(u64::MAX), u64::MAX);
        assert_eq!(padme(u64::MAX - 1), u64::MAX);
        assert_eq!(padme(1 << 63), 1 << 63);
    }

    #[test]
    fn len_for_steps_to_the_next_length_exactly_when_the_capacity_is_exceeded() {
        let valid: Vec<usize> = (UNIT..=BLOCK_SIZE).step_by(UNIT).filter(|l| is_valid_len(*l)).collect();
        assert_eq!(len_for(0), UNIT);
        for pair in valid.windows(2) {
            assert_eq!(len_for(capacity(pair[0])), pair[0]);
            assert_eq!(len_for(capacity(pair[0]) + 1), pair[1]);
        }
        assert_eq!(len_for(CAPACITY), BLOCK_SIZE);
    }

    #[test]
    #[should_panic(expected = "plaintext exceeds block capacity")]
    fn len_for_refuses_more_than_a_full_block() {
        len_for(CAPACITY + 1);
    }

    #[test]
    fn block_keys_are_deterministic_and_bound_to_the_content_key_id_and_salt() {
        let (a, b) = (keys(), keys());
        let key = block_key(&a.content, ID, &SALT);
        assert_eq!(*key, *block_key(&a.content, ID, &SALT));
        assert_ne!(*key, *block_key(&b.content, ID, &SALT));
        assert_ne!(*key, *block_key(&a.content, Id([8; 16]), &SALT));
        assert_ne!(*key, *block_key(&a.content, ID, &[0xA4; 16]));
    }

    #[test]
    fn a_sealed_block_has_the_named_length_and_opens_to_its_zero_filled_payload() {
        let (store, keys) = (store(), keys());
        let payload = pattern(CHUNK_PT + 500);
        for alg in [ContentAlg::Aes256Gcm, ContentAlg::ChaCha20Poly1305] {
            let block = BlockRef { alg, ..block(TWO_CHUNKS) };
            let bytes = seal(&block, &SALT, &keys, &payload);
            assert_eq!(bytes.len(), block.len());
            assert_eq!(parse_header(ID, &bytes[..HEADER_LEN]).unwrap(), (block, SALT));
            store.put(&block.path(), &bytes).unwrap();
            assert_eq!(read_header(store.as_ref(), ID).unwrap(), block);
            let chunks = read_chunks(store.as_ref(), &block, &keys, 0, 1).unwrap();
            assert_eq!(chunks.iter().map(Vec::len).collect::<Vec<_>>(), [CHUNK_PT, block.capacity() - CHUNK_PT]);
            let plain = chunks.concat();
            assert_eq!(&plain[..payload.len()], &payload[..]);
            assert!(plain[payload.len()..].iter().all(|b| *b == 0));
            assert_eq!(read_chunks(store.as_ref(), &block, &keys, 1, 1).unwrap()[0], plain[CHUNK_PT..]);
            verify_object(ID, &bytes, &keys).unwrap();
        }
    }

    #[test]
    #[should_panic(expected = "block length")]
    fn sealing_a_block_of_invalid_length_panics() {
        seal(&block(0), &SALT, &keys(), &[]);
    }

    #[test]
    #[should_panic(expected = "payload exceeds block capacity")]
    fn sealing_more_than_the_capacity_panics() {
        seal(&block(1), &SALT, &keys(), &vec![0; capacity(UNIT) + 1]);
    }

    #[test]
    fn read_chunks_refuses_an_invalid_length_or_chunk_range_before_touching_storage() {
        let counting = CountingStore::new(store(), Duration::ZERO);
        let keys = keys();
        assert!(matches!(read_chunks(&counting, &block(0), &keys, 0, 0), Err(Error::Corrupt(_))));
        assert!(matches!(read_chunks(&counting, &block(65), &keys, 0, 0), Err(Error::Corrupt(_))));
        assert!(matches!(read_chunks(&counting, &block(TWO_CHUNKS), &keys, 1, 0), Err(Error::Corrupt(_))));
        assert!(matches!(read_chunks(&counting, &block(TWO_CHUNKS), &keys, 0, 2), Err(Error::Corrupt(_))));
        assert!(matches!(read_chunks(&counting, &block(TWO_CHUNKS), &keys, 2, 2), Err(Error::Corrupt(_))));
        assert_eq!(counting.counts().total(), 0);
    }

    #[test]
    fn a_missing_block_is_not_found_under_its_path() {
        let (store, keys) = (store(), keys());
        let block = block(1);
        assert!(
            matches!(read_chunks(store.as_ref(), &block, &keys, 0, 0), Err(Error::NotFound(p)) if p == block.path())
        );
        assert!(matches!(read_header(store.as_ref(), ID), Err(Error::NotFound(p)) if p == block.path()));
    }

    #[test]
    fn a_short_object_is_truncated_only_where_the_bytes_are_missing() {
        let (store, keys) = (store(), keys());
        let block = stored(&store, &keys, TWO_CHUNKS, &pattern(CHUNK_PT + 500));
        let path = block.path();
        store.tamper(&path, |bytes| bytes.truncate(HEADER_LEN + CHUNK_CT + 100));
        assert_eq!(read_chunks(store.as_ref(), &block, &keys, 0, 0).unwrap().len(), 1);
        assert!(matches!(read_chunks(store.as_ref(), &block, &keys, 1, 1), Err(Error::Truncated)));
        assert!(matches!(read_chunks(store.as_ref(), &block, &keys, 0, 1), Err(Error::Truncated)));
        store.tamper(&path, |bytes| bytes.truncate(HEADER_LEN - 1));
        assert!(matches!(read_chunks(store.as_ref(), &block, &keys, 0, 0), Err(Error::Truncated)));
        assert!(matches!(read_header(store.as_ref(), ID), Err(Error::Truncated)));
    }

    #[test]
    fn a_header_naming_another_algorithm_than_the_reference_is_unauthentic() {
        let (store, keys) = (store(), keys());
        let block = stored(&store, &keys, 1, b"data");
        let other = BlockRef { alg: ContentAlg::ChaCha20Poly1305, ..block };
        assert!(matches!(read_chunks(store.as_ref(), &other, &keys, 0, 0), Err(Error::Unauthentic)));
        assert_eq!(read_chunks(store.as_ref(), &block, &keys, 0, 0).unwrap()[0][..4], b"data"[..]);
    }

    #[test]
    fn verify_object_checks_the_header_the_length_and_every_sub_chunk() {
        let (store, keys) = (store(), keys());
        let block = stored(&store, &keys, TWO_CHUNKS, &pattern(CHUNK_PT + 500));
        let bytes = store.get(&block.path()).unwrap();
        verify_object(ID, &bytes, &keys).unwrap();
        assert!(matches!(verify_object(ID, &bytes[..HEADER_LEN - 1], &keys), Err(Error::Truncated)));
        assert!(matches!(verify_object(ID, &bytes[..bytes.len() - 1], &keys), Err(Error::Truncated)));
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(matches!(verify_object(ID, &longer, &keys), Err(Error::Truncated)));
        let mut magic = bytes.clone();
        magic[0] ^= 1;
        assert!(matches!(verify_object(ID, &magic, &keys), Err(Error::Corrupt(_))));
        for at in [HEADER_LEN, bytes.len() - 1] {
            let mut flipped = bytes.clone();
            flipped[at] ^= 1;
            assert!(matches!(verify_object(ID, &flipped, &keys), Err(Error::Unauthentic)), "byte {at}");
        }
        assert!(matches!(verify_object(Id([8; 16]), &bytes, &keys), Err(Error::Unauthentic)));
    }

    #[test]
    fn read_range_fetches_only_the_sub_chunks_the_range_touches() {
        let (store, keys) = (store(), keys());
        let payload = pattern(100_000);
        let block = stored(&store, &keys, THREE_CHUNKS, &payload);
        let capacity = block.capacity();
        assert!(payload.len() < 2 * CHUNK_PT && 2 * CHUNK_PT < capacity);
        let counting = CountingStore::new(store.clone(), Duration::ZERO);
        let read = |offset: usize, len: usize| {
            counting.reset();
            let out = read_range(&counting, &block, &keys, offset, len).unwrap();
            let counts = counting.counts();
            (out, counts.ranges, counts.bytes_read as usize)
        };
        let last_ct = chunk_range(block.len(), 2).1;

        assert_eq!(read(0, 1), (payload[..1].to_vec(), 2, HEADER_LEN + CHUNK_CT));
        assert_eq!(read(CHUNK_PT - 1, 2), (payload[CHUNK_PT - 1..CHUNK_PT + 1].to_vec(), 2, HEADER_LEN + 2 * CHUNK_CT));
        assert_eq!(read(CHUNK_PT, 1), (payload[CHUNK_PT..CHUNK_PT + 1].to_vec(), 2, HEADER_LEN + CHUNK_CT));
        let mut tail = payload[payload.len() - 5..].to_vec();
        tail.extend_from_slice(&[0; 5]);
        assert_eq!(read(payload.len() - 5, 10), (tail, 2, HEADER_LEN + CHUNK_CT));
        assert_eq!(read(2 * CHUNK_PT, 10), (vec![0; 10], 2, HEADER_LEN + last_ct));
        assert_eq!(read(capacity - 1, 1), (vec![0], 2, HEADER_LEN + last_ct));
        assert_eq!(read(0, capacity).0.len(), capacity);
        assert_eq!(read(0, 0), (Vec::new(), 0, 0));
        assert_eq!(read(capacity, 0), (Vec::new(), 0, 0));
    }

    #[test]
    fn read_range_refuses_ranges_outside_the_block_before_touching_storage() {
        let counting = CountingStore::new(store(), Duration::ZERO);
        let keys = keys();
        let block = block(THREE_CHUNKS);
        let capacity = block.capacity();
        assert!(matches!(read_range(&counting, &block, &keys, capacity + 1, 0), Err(Error::Corrupt(_))));
        assert!(matches!(read_range(&counting, &block, &keys, capacity, 1), Err(Error::Corrupt(_))));
        assert!(matches!(read_range(&counting, &block, &keys, 0, capacity + 1), Err(Error::Corrupt(_))));
        assert!(matches!(read_range(&counting, &block, &keys, 1, capacity), Err(Error::Corrupt(_))));
        assert!(matches!(read_range(&counting, &BlockRef { units: 0, ..block }, &keys, 0, 1), Err(Error::Corrupt(_))));
        assert_eq!(counting.counts().total(), 0);
    }
}
