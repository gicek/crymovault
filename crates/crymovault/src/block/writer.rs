use super::*;

struct Pending {
    block: BlockRef,
    salt: Salt,
    data: Vec<u8>,
    records: Vec<Record>,
    layouts: Vec<Layout>,
    /// Upper bound of the manifest and its length field, as records are added.
    reserved: usize,
}

impl Pending {
    /// Chooses the block's length (the shortest valid one the data and manifest fit in) and
    /// writes the manifest at the end of the payload; the gap before it stays zero.
    fn finalize(&mut self) {
        let manifest = crate::manifest::encode_manifest(&self.records, &self.layouts);
        let used = self.data.len() + manifest.len() + MANIFEST_LEN;
        assert!(used <= CAPACITY, "manifest exceeds its reservation");
        let len = len_for(used);
        self.block.units = (len / UNIT) as u16;
        self.data.resize(capacity(len) - MANIFEST_LEN - manifest.len(), 0);
        self.data.extend_from_slice(&manifest);
        self.data.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
    }

    /// A block shorter than full holding one whole file and nothing else: a file written on
    /// its own, which maintenance packs together with others.
    fn solo(&self) -> bool {
        let Some(first) = self.records.first() else { return false };
        let Owner::File { entry, size, .. } = &first.owner else { return false };
        self.block.len() < BLOCK_SIZE
            && self.layouts.is_empty()
            && self.records.iter().all(|r| matches!(&r.owner, Owner::File { entry: e, .. } if e == entry))
            && self.records.iter().map(|r| u64::from(r.len)).sum::<u64>() == *size
    }
}

/// What a finished [`BlockWriter`] wrote: the length of every block, which the segments it
/// returned do not know yet ([`Closed::place`]), and the blocks holding one file on its own.
#[derive(Debug, Default)]
pub struct Closed {
    units: HashMap<Id, u16>,
    /// Blocks shorter than full holding one whole file alone, and their content bytes.
    pub solo_blocks: u64,
    /// Content bytes those blocks hold (manifests and padding excluded).
    pub solo_bytes: u64,
}

impl Closed {
    /// Fills in the length of every segment's block this writer wrote. Segments returned while
    /// a block was open name it with length 0; segments of other blocks are left alone.
    pub fn place(&self, segments: &mut [Segment]) -> Result<()> {
        for segment in segments.iter_mut().filter(|s| s.block.units == 0) {
            segment.block.units = *self
                .units
                .get(&segment.block.id)
                .ok_or_else(|| Error::Corrupt("segment of a block not written".into()))?;
        }
        Ok(())
    }

    /// Length of a block this writer wrote, in units.
    pub fn units(&self, id: Id) -> Option<u16> {
        self.units.get(&id).copied()
    }
}

/// A failed read of the caller's data; cancellation keeps its own code.
fn source_error(error: std::io::Error) -> Error {
    match Error::from(error) {
        Error::Cancelled => Error::Cancelled,
        _ => Error::Store("reading source".into()),
    }
}

/// Default number of blocks sealed and uploaded concurrently. Several uploads in flight hide
/// per-object latency (a file-system sync, or a network round trip on remote stores).
pub const UPLOADERS: usize = 4;

struct Uploads {
    sender: SyncSender<Pending>,
    workers: Vec<JoinHandle<Result<()>>>,
    failed: Arc<AtomicBool>,
    /// Set when the writer is dropped unfinished: queued blocks are not uploaded.
    stopped: Arc<AtomicBool>,
}

impl Uploads {
    fn start(store: Arc<dyn ObjectStore>, keys: &VaultKeys, uploaders: usize) -> Uploads {
        let uploaders = uploaders.max(1);
        let (sender, receiver): (SyncSender<Pending>, Receiver<Pending>) = sync_channel(uploaders);
        let receiver = Arc::new(Mutex::new(receiver));
        let failed = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let workers = (0..uploaders)
            .map(|_| {
                let (store, receiver, failed, stopped) =
                    (store.clone(), receiver.clone(), failed.clone(), stopped.clone());
                let keys = keys.clone();
                std::thread::spawn(move || -> Result<()> {
                    loop {
                        let next = receiver.lock().expect("upload queue").recv();
                        let Ok(pending) = next else { return Ok(()) };
                        if stopped.load(Ordering::SeqCst) {
                            continue;
                        }
                        let bytes = seal(&pending.block, &pending.salt, &keys, &pending.data);
                        if let Err(e) = store.create_immutable(&pending.block.path(), &bytes) {
                            failed.store(true, Ordering::SeqCst);
                            return Err(e);
                        }
                    }
                })
            })
            .collect();
        Uploads { sender, workers, failed, stopped }
    }

    /// Waits for every upload; the first error wins.
    fn join(self) -> Result<()> {
        drop(self.sender);
        let mut result = Ok(());
        for worker in self.workers {
            let outcome = worker.join().map_err(|_| Error::Store("block uploader panicked".into())).and_then(|r| r);
            if result.is_ok() {
                result = outcome;
            }
        }
        result
    }
}

/// Packs data from one write operation into blocks. Full blocks are sealed and uploaded in the
/// background while the next one fills; [`BlockWriter::finish`] uploads the last block at the
/// shortest valid length and waits for every upload. Metadata that refers to the segments must
/// be written only after `finish` succeeds, with the block lengths it returns filled in
/// ([`Closed::place`]).
pub struct BlockWriter {
    store: Arc<dyn ObjectStore>,
    alg: ContentAlg,
    keys: VaultKeys,
    /// Recorded in every manifest record.
    now_ms: u64,
    current: Option<Pending>,
    uploads: Option<Uploads>,
    written: Vec<BlockRef>,
    /// Lengths and counts of the blocks closed so far.
    closed: Closed,
    /// Content bytes taken so far (manifests and padding excluded).
    data_written: u64,
    uploaders: usize,
    /// Block IDs and key salts to use in order instead of random ones (an upload's allocation).
    ids: Option<Box<dyn Iterator<Item = (Id, Salt)> + Send>>,
}

impl BlockWriter {
    /// A writer uploading to `store` under the vault's `keys`, sealing every block with `alg`
    /// and recording `now_ms` (milliseconds since the Unix epoch) as the write time of every
    /// manifest record. Block IDs and key salts are random unless
    /// [`BlockWriter::with_block_ids`] supplies them; [`UPLOADERS`] blocks are uploaded at a
    /// time unless [`BlockWriter::with_uploaders`] changes it.
    pub fn new(store: Arc<dyn ObjectStore>, keys: &VaultKeys, alg: ContentAlg, now_ms: u64) -> BlockWriter {
        BlockWriter {
            store,
            alg,
            keys: keys.clone(),
            now_ms,
            current: None,
            uploads: None,
            written: Vec::new(),
            closed: Closed::default(),
            data_written: 0,
            uploaders: UPLOADERS,
            ids: None,
        }
    }

    /// Takes block IDs and key salts from `ids`, in order, instead of random ones; running out
    /// fails the write. The caller publishes the IDs before writing, so maintenance keeps the
    /// blocks; a resumed upload derives the same IDs and salts and so reproduces the same
    /// bytes, which lets storage complete an interrupted object.
    pub fn with_block_ids(mut self, ids: impl Iterator<Item = (Id, Salt)> + Send + 'static) -> BlockWriter {
        self.ids = Some(Box::new(ids));
        self
    }

    /// Blocks uploaded at the same time (at least 1).
    pub fn with_uploaders(mut self, uploaders: usize) -> BlockWriter {
        self.uploaders = uploaders.max(1);
        self
    }

    /// Blocks this writer has produced (or is producing); the open one with length 0.
    pub fn blocks(&self) -> &[BlockRef] {
        &self.written
    }

    /// Content bytes written so far (manifests and padding excluded).
    pub fn data_written(&self) -> u64 {
        self.data_written
    }

    fn current(&mut self) -> Result<&mut Pending> {
        if self.current.is_none() {
            let (id, salt) = match &mut self.ids {
                None => (Id::random(), crypto::random_array()),
                Some(ids) => ids.next().ok_or_else(|| Error::Corrupt("upload exceeds its block allocation".into()))?,
            };
            let block = BlockRef { id, alg: self.alg, units: 0 };
            self.written.push(block);
            let reserved = MANIFEST_LEN + crate::manifest::MANIFEST_HEADER_BOUND;
            self.current = Some(Pending {
                block,
                salt,
                data: Vec::with_capacity(CAPACITY),
                records: Vec::new(),
                layouts: Vec::new(),
                reserved,
            });
        }
        Ok(self.current.as_mut().expect("just set"))
    }

    fn submit(&mut self) -> Result<()> {
        let Some(mut pending) = self.current.take() else { return Ok(()) };
        pending.finalize();
        self.closed.units.insert(pending.block.id, pending.block.units);
        if pending.solo() {
            self.closed.solo_blocks += 1;
            self.closed.solo_bytes += pending.records.iter().map(|r| u64::from(r.len)).sum::<u64>();
        }
        if let Some(written) = self.written.iter_mut().rev().find(|b| b.id == pending.block.id) {
            *written = pending.block;
        }
        let uploads =
            self.uploads.get_or_insert_with(|| Uploads::start(self.store.clone(), &self.keys, self.uploaders));
        if uploads.failed.load(Ordering::SeqCst) || uploads.sender.send(pending).is_err() {
            // An upload failed: stop early and report it.
            let uploads = self.uploads.take().expect("set above");
            return uploads.join().and(Err(Error::Store("block upload stopped".into())));
        }
        Ok(())
    }

    /// Appends `size` bytes from `reader`, which are `owner`'s bytes from offset `base` on;
    /// returns where they landed.
    pub fn write(&mut self, reader: impl Read, size: u64, owner: &Owner, base: u64) -> Result<Vec<Segment>> {
        self.write_reserving(reader, size, owner, base, 0)
    }

    /// Like [`BlockWriter::write`], but every block that takes these bytes keeps `layout_room`
    /// more bytes of manifest space free, and the block holding the last run stays open, so a
    /// [`Layout`] of at most that size can be attached to it afterwards.
    pub fn write_reserving(
        &mut self,
        mut reader: impl Read,
        size: u64,
        owner: &Owner,
        base: u64,
        layout_room: usize,
    ) -> Result<Vec<Segment>> {
        let bound = crate::manifest::record_bound(owner) + layout_room;
        let now_ms = self.now_ms;
        let mut segments = Vec::new();
        let mut remaining = size;
        while remaining > 0 {
            let pending = self.current()?;
            let start = pending.data.len();
            // Blocks fill to the full capacity; only the last of a write is shortened when closed.
            let room = CAPACITY.saturating_sub(start + pending.reserved + bound);
            if room == 0 {
                if start == 0 {
                    return Err(Error::InvalidName("path too long for a block manifest".into()));
                }
                self.submit()?;
                continue;
            }
            let take = (room as u64).min(remaining) as usize;
            let full = take == room;
            pending.data.resize(start + take, 0);
            reader.read_exact(&mut pending.data[start..]).map_err(source_error)?;
            pending.records.push(Record {
                owner: owner.clone(),
                offset: base + size - remaining,
                block_offset: start as u32,
                len: take as u32,
                written_ms: now_ms,
            });
            pending.reserved += bound - layout_room;
            segments.push(Segment { block: pending.block, offset: start as u32, len: take as u32 });
            remaining -= take as u64;
            self.data_written += take as u64;
            // A full block is sealed at once, unless it may still have to take a layout.
            if full && (layout_room == 0 || remaining > 0) {
                self.submit()?;
            }
        }
        Ok(segments)
    }

    /// Attaches a layout to the open block (the one holding the last run of the preceding
    /// [`BlockWriter::write_reserving`] call, which kept room for it).
    pub fn attach_layout(&mut self, layout: Layout) -> Result<()> {
        let size = crate::manifest::layout_len(&layout);
        let Some(pending) = self.current.as_mut() else {
            return Err(Error::Corrupt("no open block for the layout".into()));
        };
        if pending.data.len() + pending.reserved + size > CAPACITY {
            return Err(Error::Corrupt("layout exceeds the room kept for it".into()));
        }
        pending.reserved += size;
        pending.layouts.push(layout);
        Ok(())
    }

    /// [`BlockWriter::write`] for bytes already in memory: appends `bytes`, which are
    /// `owner`'s bytes from offset `base` on, and returns where they landed.
    pub fn write_bytes(&mut self, bytes: &[u8], owner: &Owner, base: u64) -> Result<Vec<Segment>> {
        self.write(bytes, bytes.len() as u64, owner, base)
    }

    /// Uploads the last block (at the shortest valid length) and waits for all uploads.
    /// Returns the blocks' lengths, which the segments handed out still lack.
    pub fn finish(mut self) -> Result<Closed> {
        self.submit()?;
        self.uploads.take().map_or(Ok(()), Uploads::join)?;
        Ok(std::mem::take(&mut self.closed))
    }
}

impl Drop for BlockWriter {
    /// A writer dropped unfinished (the write failed or was cancelled) leaves no upload running
    /// after its caller returns: queued blocks are dropped, the one being uploaded completes.
    fn drop(&mut self) {
        if let Some(uploads) = self.uploads.take() {
            uploads.stopped.store(true, Ordering::SeqCst);
            let _ = uploads.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::crypto::KdfParams;
    use crate::error::Cancelled;
    use crate::store::{FaultStore, MemStore};

    const NOW_MS: u64 = 1234;

    fn setup() -> (Arc<MemStore>, VaultKeys) {
        let keys = crate::header::create("pw", KdfParams::TEST).unwrap().2;
        (Arc::new(MemStore::new(Arc::new(ManualClock::new(0)))), keys)
    }

    fn writer(store: &Arc<MemStore>, keys: &VaultKeys) -> BlockWriter {
        BlockWriter::new(store.clone(), keys, ContentAlg::Aes256Gcm, NOW_MS)
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed)).collect()
    }

    fn file(tag: u8, size: u64) -> Owner {
        Owner::File {
            entry: Id([tag; 16]),
            path: format!("/f{tag}"),
            versions: Versions::from([(Id([200; 16]), 1)]),
            size,
        }
    }

    fn thumbnail(tag: u8, size: u64) -> Owner {
        Owner::Thumbnail { entry: Id([tag; 16]), versions: Versions::from([(Id([200; 16]), 1)]), size }
    }

    fn run(owner: Owner, offset: u64, block_offset: u32, len: u32) -> Record {
        Record { owner, offset, block_offset, len, written_ms: NOW_MS }
    }

    fn pending(units: u16, data: Vec<u8>, records: Vec<Record>, layouts: Vec<Layout>) -> Pending {
        let block = BlockRef { id: Id([1; 16]), alg: ContentAlg::Aes256Gcm, units };
        Pending { block, salt: [0; 16], data, records, layouts, reserved: 0 }
    }

    fn layout(segments: usize) -> Layout {
        Layout {
            entry: Id([1; 16]),
            path: "/f1".into(),
            versions: Versions::from([(Id([200; 16]), 1)]),
            size: segments as u64,
            segments: (0..segments).map(|i| (Id([9; 16]), i as u32, 1)).collect(),
            written_ms: NOW_MS,
        }
    }

    #[test]
    fn finalize_places_the_manifest_at_the_end_of_the_shortest_block() {
        let records = vec![run(file(1, 500), 0, 0, 500)];
        let mut pending = pending(0, vec![1; 500], records.clone(), vec![]);
        pending.finalize();
        let manifest = crate::manifest::encode_manifest(&records, &[]);
        let len = len_for(500 + manifest.len() + MANIFEST_LEN);
        assert_eq!(pending.block.len(), len);
        assert_eq!(pending.data.len(), capacity(len));
        let tail = pending.data.len() - MANIFEST_LEN;
        assert!(pending.data[..500].iter().all(|b| *b == 1));
        assert!(pending.data[500..tail - manifest.len()].iter().all(|b| *b == 0));
        assert_eq!(&pending.data[tail - manifest.len()..tail], &manifest[..]);
        assert_eq!(&pending.data[tail..], &(manifest.len() as u32).to_be_bytes());
        assert_eq!(decode_manifest(&pending.data[tail - manifest.len()..tail]).unwrap().runs, records);
    }

    #[test]
    fn finalize_of_an_empty_block_writes_an_empty_manifest_into_the_shortest_length() {
        let mut pending = pending(0, Vec::new(), vec![], vec![]);
        pending.finalize();
        assert_eq!(pending.block.len(), UNIT);
        assert_eq!(pending.data.len(), capacity(UNIT));
        assert_eq!(&pending.data[pending.data.len() - MANIFEST_LEN..], &1u32.to_be_bytes());
        assert_eq!(pending.data[pending.data.len() - MANIFEST_LEN - 1], 0x80);
    }

    #[test]
    fn a_solo_block_holds_one_whole_file_alone_below_full_length() {
        let solo = |units, records, layouts| pending(units, Vec::new(), records, layouts).solo();
        assert!(solo(1, vec![run(file(1, 500), 0, 0, 500)], vec![]));
        assert!(solo(1, vec![run(file(1, 500), 0, 0, 300), run(file(1, 500), 300, 300, 200)], vec![]));
        assert!(!solo(1, vec![], vec![]), "no file at all");
        assert!(!solo(MAX_UNITS, vec![run(file(1, 500), 0, 0, 500)], vec![]), "a full block");
        assert!(!solo(1, vec![run(file(1, 500), 0, 0, 300)], vec![]), "part of a file");
        assert!(!solo(1, vec![run(file(1, 300), 0, 0, 300), run(file(2, 200), 0, 300, 200)], vec![]), "two files");
        assert!(!solo(1, vec![run(file(1, 500), 0, 0, 500)], vec![layout(1)]), "a layout");
        assert!(!solo(1, vec![run(thumbnail(1, 500), 0, 0, 500)], vec![]), "a thumbnail");
        assert!(!solo(1, vec![run(file(1, 300), 0, 0, 300), run(thumbnail(1, 200), 0, 300, 200)], vec![]));
    }

    #[test]
    fn place_fills_in_only_the_lengths_of_blocks_the_writer_wrote() {
        let mut closed = Closed::default();
        closed.units.insert(Id([1; 16]), 17);
        let block = |tag, units| BlockRef { id: Id([tag; 16]), alg: ContentAlg::Aes256Gcm, units };
        let mut segments = [
            Segment { block: block(1, 0), offset: 0, len: 10 },
            Segment { block: block(2, 5), offset: 0, len: 10 },
            Segment { block: block(1, 0), offset: 10, len: 10 },
        ];
        closed.place(&mut segments).unwrap();
        assert_eq!(segments.map(|s| s.block.units), [17, 5, 17]);
        let mut unknown = [Segment { block: block(3, 0), offset: 0, len: 1 }];
        assert!(matches!(closed.place(&mut unknown), Err(Error::Corrupt(_))));
        assert_eq!(closed.units(Id([1; 16])), Some(17));
        assert_eq!(closed.units(Id([3; 16])), None);
        closed.place(&mut []).unwrap();
    }

    #[test]
    fn a_source_error_keeps_cancellation_apart_from_other_failures() {
        assert!(matches!(source_error(std::io::Error::other(Cancelled)), Error::Cancelled));
        assert!(matches!(source_error(std::io::Error::other("disk")), Error::Store(_)));
        assert!(matches!(source_error(std::io::ErrorKind::UnexpectedEof.into()), Error::Store(_)));
    }

    #[test]
    fn uploaders_are_at_least_one() {
        let (store, keys) = setup();
        assert_eq!(writer(&store, &keys).uploaders, UPLOADERS);
        assert_eq!(writer(&store, &keys).with_uploaders(0).uploaders, 1);
        assert_eq!(writer(&store, &keys).with_uploaders(7).uploaders, 7);
    }

    #[test]
    fn an_empty_write_opens_no_block() {
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        assert!(writer.write_bytes(&[], &file(1, 0), 0).unwrap().is_empty());
        assert!(writer.blocks().is_empty());
        assert_eq!(writer.data_written(), 0);
        let closed = writer.finish().unwrap();
        assert_eq!((closed.solo_blocks, closed.solo_bytes), (0, 0));
        assert!(store.list("b/").unwrap().is_empty());
    }

    #[test]
    fn small_writes_share_the_open_block_and_get_its_length_at_finish() {
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        let a = writer.write_bytes(&pattern(1000, 1), &file(1, 1000), 0).unwrap();
        let b = writer.write_bytes(&pattern(2000, 2), &file(2, 7000), 5000).unwrap();
        let t = writer.write_bytes(&pattern(300, 3), &thumbnail(2, 300), 0).unwrap();
        let open = writer.blocks()[0];
        assert!(open.is_empty(), "the block has no length while it is open");
        assert_eq!(a, [Segment { block: open, offset: 0, len: 1000 }]);
        assert_eq!(b, [Segment { block: open, offset: 1000, len: 2000 }]);
        assert_eq!(t, [Segment { block: open, offset: 3000, len: 300 }]);
        assert_eq!(writer.data_written(), 3300);
        let closed = writer.finish().unwrap();
        let units = closed.units(open.id).unwrap();
        let block = BlockRef { units, ..open };
        assert!(block.has_valid_len());
        assert_eq!(store.get(&block.path()).unwrap().len(), block.len());
        let mut segments = [a[0], b[0], t[0]];
        closed.place(&mut segments).unwrap();
        assert!(segments.iter().all(|s| s.block == block));
        assert_eq!(
            read_manifest(store.as_ref(), &block, &keys).unwrap().runs,
            [
                run(file(1, 1000), 0, 0, 1000),
                run(file(2, 7000), 5000, 1000, 2000),
                run(thumbnail(2, 300), 0, 3000, 300)
            ]
        );
        assert_eq!((closed.solo_blocks, closed.solo_bytes), (0, 0));
    }

    #[test]
    fn a_full_block_is_sealed_and_the_rest_spills_into_a_new_one() {
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        let owner = file(1, CAPACITY as u64);
        let data = pattern(CAPACITY, 3);
        let mut segments = writer.write_bytes(&data, &owner, 0).unwrap();
        let cut =
            CAPACITY - MANIFEST_LEN - crate::manifest::MANIFEST_HEADER_BOUND - crate::manifest::record_bound(&owner);
        assert_eq!(
            segments.iter().map(|s| (s.offset as usize, s.len as usize)).collect::<Vec<_>>(),
            [(0, cut), (0, CAPACITY - cut)]
        );
        assert_ne!(segments[0].block.id, segments[1].block.id);
        assert!(segments.iter().all(|s| s.block.is_empty()), "handed out without lengths");
        let blocks = writer.blocks().to_vec();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].units, MAX_UNITS, "closed full");
        assert!(blocks[1].is_empty(), "still open");
        assert_eq!(writer.data_written(), CAPACITY as u64);
        let closed = writer.finish().unwrap();
        closed.place(&mut segments).unwrap();
        assert_eq!(segments[0].block.len(), BLOCK_SIZE);
        assert!(segments[1].block.len() < BLOCK_SIZE);
        for segment in &segments {
            assert_eq!(store.get(&segment.block.path()).unwrap().len(), segment.block.len());
        }
        let runs = read_manifest(store.as_ref(), &segments[1].block, &keys).unwrap().runs;
        assert_eq!(runs, [run(owner.clone(), cut as u64, 0, (CAPACITY - cut) as u32)]);
        let mut reader = FileReader::open(store.clone(), &keys, &segments, CAPACITY as u64).unwrap();
        assert_eq!(reader.read_at(cut as u64 - 5, 10).unwrap(), data[cut - 5..cut + 5]);
        assert_eq!((closed.solo_blocks, closed.solo_bytes), (0, 0), "the tail is not the whole file");
    }

    #[test]
    fn a_reservation_no_block_can_hold_is_refused() {
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        let result = writer.write_reserving(&b"x"[..], 1, &file(1, 1), 0, CAPACITY);
        assert!(matches!(result, Err(Error::InvalidName(_))));
        assert_eq!(writer.data_written(), 0);
    }

    #[test]
    fn attaching_a_layout_needs_an_open_block_with_room_for_it() {
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        let layout = layout(3);
        assert!(matches!(writer.attach_layout(layout.clone()), Err(Error::Corrupt(_))));
        let room = crate::manifest::layout_len(&layout);
        let mut segments = writer.write_reserving(&pattern(100, 1)[..], 100, &file(1, 100), 0, room).unwrap();
        writer.attach_layout(layout.clone()).unwrap();
        let open = writer.blocks()[0];
        assert!(open.is_empty());
        let closed = writer.finish().unwrap();
        closed.place(&mut segments).unwrap();
        let manifest = read_manifest(store.as_ref(), &segments[0].block, &keys).unwrap();
        assert_eq!(manifest.layouts, [layout]);
        assert_eq!(manifest.runs, [run(file(1, 100), 0, 0, 100)]);
        assert_eq!(closed.solo_blocks, 0, "a block with a layout is not solo");
    }

    #[test]
    fn a_cancelled_source_stops_the_write_with_cancelled() {
        struct Cancelling(usize);
        impl Read for Cancelling {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::Error::other(Cancelled));
                }
                let n = out.len().min(self.0);
                self.0 -= n;
                out[..n].fill(7);
                Ok(n)
            }
        }
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        assert!(matches!(writer.write(Cancelling(100), 1000, &file(1, 1000), 0), Err(Error::Cancelled)));
        drop(writer);
        assert!(store.list("b/").unwrap().is_empty());
    }

    #[test]
    fn a_short_or_failing_source_is_a_store_error() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk"))
            }
        }
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys);
        assert!(matches!(writer.write(&b"abc"[..], 10, &file(1, 10), 0), Err(Error::Store(_))));
        assert!(matches!(writer.write(Failing, 10, &file(2, 10), 0), Err(Error::Store(_))));
    }

    #[test]
    fn a_failed_upload_fails_finish() {
        let keys = setup().1;
        let store = Arc::new(FaultStore::new(MemStore::new(Arc::new(ManualClock::new(0))), 0));
        let mut writer = BlockWriter::new(store.clone(), &keys, ContentAlg::Aes256Gcm, NOW_MS);
        writer.write_bytes(b"data", &file(1, 4), 0).unwrap();
        assert!(matches!(writer.finish(), Err(Error::Store(_))));
        assert!(store.list("b/").unwrap().is_empty());
    }

    #[test]
    fn allocated_ids_and_salts_are_used_in_order_and_reproduce_the_same_bytes() {
        let (store, keys) = setup();
        let ids = [(Id([1; 16]), [11u8; 16]), (Id([2; 16]), [22u8; 16])];
        let data = pattern(5000, 4);
        let write = || {
            let mut writer = writer(&store, &keys).with_block_ids(ids.into_iter());
            let mut segments = writer.write_bytes(&data, &file(1, 5000), 0).unwrap();
            writer.finish().unwrap().place(&mut segments).unwrap();
            segments
        };
        let segments = write();
        assert_eq!(segments[0].block.id, Id([1; 16]));
        let bytes = store.get(&segments[0].block.path()).unwrap();
        assert_eq!(&bytes[SALT_AT..SALT_AT + SALT_LEN], &[11u8; 16]);
        assert_eq!(store.list("b/").unwrap().len(), 1);
        assert_eq!(write(), segments, "a resumed write lands in the same place");
        assert_eq!(store.get(&segments[0].block.path()).unwrap(), bytes, "and produces the same bytes");
    }

    #[test]
    fn running_out_of_allocated_ids_fails_the_write() {
        let (store, keys) = setup();
        let mut writer = writer(&store, &keys).with_block_ids(std::iter::empty());
        assert!(matches!(writer.write_bytes(b"x", &file(1, 1), 0), Err(Error::Corrupt(_))));
        assert!(writer.blocks().is_empty());
        assert!(store.list("b/").unwrap().is_empty());
    }
}
