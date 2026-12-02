//! Recovery from blocks alone (docs/FORMAT.md, recovery from blocks): every block ends with
//! a manifest naming whose bytes it holds (entry, path when written, version, offsets) and,
//! after a partial write, the version's complete layout. With the header and a password or the
//! recovery key, files are rebuilt without reading any metadata page.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::block::{self, FileReader, Owner, Segment};
use crate::error::{Error, Result};
use crate::header::{self, Secret, VaultKeys};
use crate::id::Id;
use crate::meta;
use crate::store::ObjectStore;

/// The ID in an object path `b/xx/<id>`; `None` for anything else (`.DS_Store`).
fn object_id(path: &str) -> Option<Id> {
    path.rsplit('/').next().and_then(Id::decode)
}

/// A file version rebuilt from block manifests.
#[derive(Clone, Debug)]
pub struct Recovered {
    /// The entry's ID, as the block manifests name it.
    pub entry: Id,
    /// Path when this version was written (later renames and moves are not in blocks).
    pub path: String,
    /// Length of this version in bytes.
    pub size: u64,
    /// When the newest bytes of this version were written, in wall-clock milliseconds of the
    /// device that wrote them.
    pub written_ms: u64,
    /// The version vector the writer stamped the content with; two versions of one entry
    /// that neither precedes the other are concurrent edits.
    pub versions: meta::Versions,
    /// Where the bytes are, in file order; covers the whole file when `missing` is zero and
    /// skips the gaps otherwise.
    pub segments: Vec<Segment>,
    /// Bytes of the file no remaining block holds.
    pub missing: u64,
}

/// Files rebuilt from the blocks alone, without any metadata page (docs/FORMAT.md, recovery
/// from blocks). Blocks maintenance has not reclaimed yet are included, so deleted files can
/// come back too.
pub struct Recovery {
    store: Arc<dyn ObjectStore>,
    keys: VaultKeys,
    /// Per file, every newest complete version (more than one when devices changed the file
    /// concurrently), newest first; or, if no version is complete, the newest incomplete one.
    pub files: Vec<Recovered>,
    /// Blocks whose header or manifest could not be read.
    pub unreadable: Vec<Id>,
}

impl Recovery {
    /// Opens the header with `secret` and reads the header and manifest of every block under
    /// `b/`. Fails as [`crate::header::open`] does (wrong secret, unsupported format, tampered
    /// header) or when the store cannot list; a block that cannot be read goes to
    /// [`Recovery::unreadable`] instead of failing the scan. [`Recovery::files`] comes out
    /// sorted by path, then entry, newest version first.
    pub fn scan(store: Arc<dyn ObjectStore>, secret: &Secret) -> Result<Recovery> {
        let (_, keys, _) = header::open(store.as_ref(), secret)?;
        let mut blocks: HashMap<Id, block::BlockRef> = HashMap::new();
        let mut runs: HashMap<Id, Vec<(block::Record, block::BlockRef)>> = HashMap::new();
        let mut layouts: HashMap<Id, Vec<block::Layout>> = HashMap::new();
        let mut unreadable = Vec::new();
        for info in store.list("b/")? {
            let Some(id) = object_id(&info.path) else { continue };
            // The header names the block's length; an object of another length was cut or
            // extended (the length is authenticated with the manifest's sub-chunk).
            let manifest = block::read_header(store.as_ref(), id).and_then(|b| {
                if b.len() as u64 != info.size {
                    return Err(Error::Truncated);
                }
                Ok((b, block::read_manifest(store.as_ref(), &b, &keys)?))
            });
            match manifest {
                Ok((block, manifest)) => {
                    blocks.insert(id, block);
                    for record in manifest.runs {
                        // Thumbnails are not file content: made again from the file.
                        let Owner::File { entry, .. } = record.owner else { continue };
                        runs.entry(entry).or_default().push((record, block));
                    }
                    for layout in manifest.layouts {
                        layouts.entry(layout.entry).or_default().push(layout);
                    }
                }
                Err(_) => unreadable.push(id),
            }
        }
        let entries: HashSet<Id> = runs.keys().chain(layouts.keys()).copied().collect();
        let mut files: Vec<Recovered> = entries
            .into_iter()
            .flat_map(|entry| {
                let runs = runs.get(&entry).map(Vec::as_slice).unwrap_or_default();
                let layouts = layouts.get(&entry).map(Vec::as_slice).unwrap_or_default();
                rebuild(entry, runs, layouts, &blocks)
            })
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path).then(a.entry.cmp(&b.entry)).then(b.written_ms.cmp(&a.written_ms)));
        Ok(Recovery { store, keys, files, unreadable })
    }

    /// Reads a recovered file; one with missing bytes cannot be opened.
    pub fn open(&self, file: &Recovered) -> Result<FileReader> {
        if file.missing > 0 {
            return Err(Error::ContentMismatch);
        }
        FileReader::open(self.store.clone(), &self.keys, &file.segments, file.size)
    }
}

/// Every candidate version of one file: each layout whose blocks all exist, and each version
/// whose runs (newest copy of each range) cover the file. Returns the complete versions that no
/// other complete version supersedes, newest first; if none is complete, the newest incomplete
/// one, so the caller can report what is missing. A version written by a partial write has runs
/// for its new bytes only, so it is complete only through its layout; without the layout the
/// previous, intact version wins instead of a mix of the two.
fn rebuild(
    entry: Id,
    runs: &[(block::Record, block::BlockRef)],
    layouts: &[block::Layout],
    blocks: &HashMap<Id, block::BlockRef>,
) -> Vec<Recovered> {
    let mut candidates: Vec<Recovered> = Vec::new();
    for layout in layouts {
        let segments: Option<Vec<Segment>> = layout
            .segments
            .iter()
            .map(|(id, offset, len)| {
                let block = *blocks.get(id)?;
                (*offset as usize + *len as usize <= block.capacity()).then_some(Segment {
                    block,
                    offset: *offset,
                    len: *len,
                })
            })
            .collect();
        if let Some(segments) = segments.filter(|s| block::total_len(s) == layout.size) {
            candidates.push(Recovered {
                entry,
                path: layout.path.clone(),
                size: layout.size,
                written_ms: layout.written_ms,
                versions: layout.versions.clone(),
                segments,
                missing: 0,
            });
        }
    }
    let mut by_version: BTreeMap<meta::Versions, Vec<&(block::Record, block::BlockRef)>> = BTreeMap::new();
    for run in runs {
        let Owner::File { versions, .. } = &run.0.owner else { continue };
        by_version.entry(versions.clone()).or_default().push(run);
    }
    for (versions, mut chosen) in by_version {
        let newest = chosen.iter().max_by_key(|(r, _)| r.written_ms).map(|(r, _)| r.clone()).expect("non-empty group");
        let Owner::File { path, size, .. } = newest.owner.clone() else { continue };
        chosen.sort_by_key(|(r, _)| (r.offset, std::cmp::Reverse(r.written_ms)));
        let (mut segments, mut position, mut missing) = (Vec::new(), 0u64, 0u64);
        while position < size {
            let covering = chosen
                .iter()
                .filter(|(r, _)| r.offset <= position && position < r.offset + r.len as u64)
                .max_by_key(|(r, _)| r.written_ms);
            match covering {
                Some((record, block)) => {
                    let skip = position - record.offset;
                    let len = (record.offset + record.len as u64).min(size) - position;
                    segments.push(Segment {
                        block: *block,
                        offset: record.block_offset + skip as u32,
                        len: len as u32,
                    });
                    position += len;
                }
                None => {
                    let next =
                        chosen.iter().map(|(r, _)| r.offset).filter(|o| *o > position).min().unwrap_or(size).min(size);
                    missing += next - position;
                    position = next;
                }
            }
        }
        candidates.push(Recovered { entry, path, size, written_ms: newest.written_ms, versions, segments, missing });
    }
    let complete: Vec<&Recovered> = candidates.iter().filter(|c| c.missing == 0).collect();
    if complete.is_empty() {
        return candidates.into_iter().max_by_key(|c| c.written_ms).into_iter().collect();
    }
    let superseded = |c: &Recovered| {
        complete.iter().any(|o| o.versions != c.versions && meta::versions_le(&c.versions, &o.versions))
    };
    let mut newest: BTreeMap<meta::Versions, Recovered> = BTreeMap::new();
    for candidate in complete.iter().filter(|c| !superseded(c)) {
        let slot = newest.entry(candidate.versions.clone()).or_insert_with(|| (*candidate).clone());
        if candidate.written_ms > slot.written_ms {
            *slot = (*candidate).clone();
        }
    }
    let mut out: Vec<Recovered> = newest.into_values().collect();
    out.sort_by_key(|c| std::cmp::Reverse(c.written_ms));
    out
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::block::{BLOCK_SIZE, CAPACITY, UNIT};
    use crate::crypto::ContentAlg;
    use crate::{
        DeviceState, KdfParams, ManualClock, MemStore, MemoryState, Splice, Upload, UploadAttrs, Vault, VaultConfig,
    };

    const PW: &str = "recovery test password";
    const START_MS: u64 = 1_700_000_000_000;

    fn config() -> VaultConfig {
        VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
    }
    fn clock() -> Arc<ManualClock> {
        Arc::new(ManualClock::new(START_MS))
    }
    fn create(store: Arc<dyn ObjectStore>, clock: Arc<ManualClock>) -> Vault {
        let (vault, _) = Vault::prepare_create(store, PW, config())
            .unwrap()
            .publish(clock, MemoryState::new(), DeviceState::new())
            .unwrap();
        vault
    }
    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
    }
    fn edit_now(vault: &mut Vault, node: Id, splices: Vec<Splice>) {
        let base = vault.content_version(node).unwrap();
        vault.edit(node, &base, splices).unwrap();
    }
    /// Deletes every metadata object, leaving the header and the blocks.
    fn strip_metadata(store: &MemStore) {
        for object in store.list("").unwrap() {
            if object.path.starts_with("o/") || object.path.starts_with("c/") {
                store.delete(&object.path).unwrap();
            }
        }
        assert!(store.list("o/").unwrap().is_empty() && store.list("c/").unwrap().is_empty());
    }
    fn scan(store: &Arc<MemStore>) -> Recovery {
        Recovery::scan(store.clone(), &Secret::Password(PW)).unwrap()
    }
    fn read(recovery: &Recovery, file: &Recovered) -> Vec<u8> {
        let mut out = Vec::new();
        recovery.open(file).unwrap().read_to_end(&mut out).unwrap();
        out
    }
    fn block_ids(store: &MemStore) -> Vec<Id> {
        store.list("b/").unwrap().iter().filter_map(|info| object_id(&info.path)).collect()
    }
    fn jpeg(fill: u8) -> Vec<u8> {
        let segment = |marker: u8, body: &[u8]| {
            let mut out = vec![0xFF, marker];
            out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(body);
            out
        };
        let mut frame = vec![8];
        frame.extend_from_slice(&16u16.to_be_bytes());
        frame.extend_from_slice(&16u16.to_be_bytes());
        frame.extend_from_slice(&[1, 1, 0x11, 0]);
        [
            vec![0xFF, 0xD8],
            segment(0xC0, &frame),
            segment(0xDA, &[1, 1, 0, 0, 63, 0]),
            vec![fill; 2_000],
            vec![0xFF, 0xD9],
        ]
        .concat()
    }

    #[test]
    fn a_small_file_is_rebuilt_from_its_block_alone() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let node = vault.put_file(Id::ROOT, "a.txt", 5, &b"hello"[..]).unwrap();
        drop(vault);
        strip_metadata(&store);
        let recovery = scan(&store);
        assert!(recovery.unreadable.is_empty());
        assert_eq!(recovery.files.len(), 1);
        let file = &recovery.files[0];
        assert_eq!((file.entry, file.path.as_str(), file.size, file.missing), (node, "/a.txt", 5, 0));
        assert_eq!(file.written_ms, START_MS);
        assert_eq!(read(&recovery, file), b"hello");
    }

    #[test]
    fn a_file_spanning_several_blocks_is_joined_in_file_order() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let body = pattern(CAPACITY + 12_345, 7);
        vault.put_file(Id::ROOT, "big.bin", body.len() as u64, body.as_slice()).unwrap();
        drop(vault);
        assert!(block_ids(&store).len() >= 2);
        strip_metadata(&store);
        let recovery = scan(&store);
        assert_eq!(recovery.files.len(), 1);
        let file = &recovery.files[0];
        assert!(file.segments.len() >= 2);
        assert_eq!(file.size, body.len() as u64);
        assert_eq!(read(&recovery, file), body);
    }

    #[test]
    fn the_newest_valid_layout_wins_after_partial_edits() {
        let clock = clock();
        let store = Arc::new(MemStore::new(clock.clone()));
        let mut vault = create(store.clone(), clock.clone());
        let mut model = pattern(6_000, 1);
        let node = vault.put_file(Id::ROOT, "doc", model.len() as u64, model.as_slice()).unwrap();
        clock.advance(1_000);
        edit_now(&mut vault, node, vec![Splice::bytes(100, 200, b"first edit")]);
        model.splice(100..200, b"first edit".iter().copied());
        clock.advance(1_000);
        let end = model.len() as u64;
        edit_now(&mut vault, node, vec![Splice::bytes(0, 0, b"head"), Splice::bytes(end, end, b"tail")]);
        model.splice(0..0, b"head".iter().copied());
        model.extend_from_slice(b"tail");
        drop(vault);
        strip_metadata(&store);
        let recovery = scan(&store);
        assert_eq!(recovery.files.len(), 1, "one version, not one per edit");
        let file = &recovery.files[0];
        assert_eq!((file.size, file.missing, file.written_ms), (model.len() as u64, 0, START_MS + 2_000));
        assert_eq!(read(&recovery, file), model);
    }

    #[test]
    fn losing_the_block_with_the_newest_layout_falls_back_to_the_previous_complete_version() {
        let clock = clock();
        let store = Arc::new(MemStore::new(clock.clone()));
        let mut vault = create(store.clone(), clock.clone());
        let mut model = pattern(6_000, 2);
        let node = vault.put_file(Id::ROOT, "doc", model.len() as u64, model.as_slice()).unwrap();
        clock.advance(1_000);
        edit_now(&mut vault, node, vec![Splice::bytes(10, 20, b"first")]);
        model.splice(10..20, b"first".iter().copied());
        let after_first = model.clone();
        let before_second = block_ids(&store);
        clock.advance(1_000);
        edit_now(&mut vault, node, vec![Splice::bytes(0, 0, b"second")]);
        model.splice(0..0, b"second".iter().copied());
        drop(vault);
        let newest: Vec<Id> = block_ids(&store).into_iter().filter(|id| !before_second.contains(id)).collect();
        assert_eq!(newest.len(), 1, "the second edit wrote one block");
        strip_metadata(&store);
        assert_eq!(read(&scan(&store), &scan(&store).files[0]), model);
        store.delete(&newest[0].object_path("b")).unwrap();
        let recovery = scan(&store);
        assert_eq!(recovery.files.len(), 1);
        let file = &recovery.files[0];
        assert_eq!((file.missing, file.written_ms), (0, START_MS + 1_000));
        assert_eq!(read(&recovery, file), after_first, "never a mix of two versions");
    }

    #[test]
    fn a_block_with_a_damaged_manifest_is_skipped_and_reported() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let kept = vault.put_file(Id::ROOT, "kept", 4, &b"kept"[..]).unwrap();
        let before = block_ids(&store);
        vault.put_file(Id::ROOT, "damaged", 7, &b"damaged"[..]).unwrap();
        drop(vault);
        let damaged: Vec<Id> = block_ids(&store).into_iter().filter(|id| !before.contains(id)).collect();
        assert_eq!(damaged.len(), 1);
        store.tamper(&damaged[0].object_path("b"), |bytes| {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        });
        strip_metadata(&store);
        let recovery = scan(&store);
        assert_eq!(recovery.unreadable, damaged);
        assert_eq!(recovery.files.len(), 1);
        assert_eq!(recovery.files[0].entry, kept);
        assert_eq!(read(&recovery, &recovery.files[0]), b"kept");
    }

    #[test]
    fn a_block_whose_length_disagrees_with_its_header_is_unreadable() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        vault.put_file(Id::ROOT, "cut", 3, &b"cut"[..]).unwrap();
        drop(vault);
        let blocks = block_ids(&store);
        assert_eq!(blocks.len(), 1);
        strip_metadata(&store);
        for edit in [
            (|bytes: &mut Vec<u8>| bytes.truncate(bytes.len() - 1)) as fn(&mut Vec<u8>),
            |bytes| bytes.push(0),
            |bytes| bytes.truncate(UNIT / 2),
        ] {
            let snapshot = store.snapshot();
            store.tamper(&blocks[0].object_path("b"), edit);
            let recovery = scan(&store);
            assert_eq!(recovery.unreadable, blocks);
            assert!(recovery.files.is_empty());
            store.restore(snapshot);
        }
        assert_eq!(scan(&store).files.len(), 1);
    }

    #[test]
    fn a_block_of_another_vault_is_reported_and_yields_no_file() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let mine = vault.put_file(Id::ROOT, "mine", 4, &b"mine"[..]).unwrap();
        drop(vault);
        let other = Arc::new(MemStore::new(clock()));
        let mut other_vault = create(other.clone(), clock());
        other_vault.put_file(Id::ROOT, "theirs", 6, &b"theirs"[..]).unwrap();
        drop(other_vault);
        let foreign = block_ids(&other);
        assert_eq!(foreign.len(), 1);
        let path = foreign[0].object_path("b");
        store.put(&path, &other.get(&path).unwrap()).unwrap();
        strip_metadata(&store);
        let recovery = scan(&store);
        assert_eq!(recovery.unreadable, foreign);
        assert_eq!(recovery.files.len(), 1);
        assert_eq!(recovery.files[0].entry, mine);
        assert!(recovery.files.iter().all(|f| f.path != "/theirs"));
    }

    #[test]
    fn a_thumbnail_run_is_not_recovered_as_a_file() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let body = pattern(3_000, 9);
        let upload = Upload {
            name: "photo.jpg".into(),
            size: body.len() as u64,
            reader: Box::new(body.as_slice()),
            attrs: UploadAttrs::default(),
            thumbnail: Some(jpeg(5)),
        };
        let node = vault.put_files(Id::ROOT, vec![upload]).unwrap()[0];
        let thumbnail_size = u64::from(vault.thumbnail(node).unwrap().expect("a thumbnail").0.size);
        drop(vault);
        strip_metadata(&store);
        let recovery = scan(&store);
        let mut owners = Vec::new();
        for id in block_ids(&store) {
            let block = block::read_header(store.as_ref(), id).unwrap();
            let manifest = block::read_manifest(store.as_ref(), &block, &recovery.keys).unwrap();
            owners.extend(manifest.runs.into_iter().map(|r| r.owner));
        }
        assert!(
            owners.iter().any(
                |o| matches!(o, Owner::Thumbnail { entry, size, .. } if *entry == node && *size == thumbnail_size)
            )
        );
        assert!(owners.iter().any(|o| matches!(o, Owner::File { entry, .. } if *entry == node)));
        assert_eq!(recovery.files.len(), 1);
        let file = &recovery.files[0];
        assert_eq!((file.entry, file.size), (node, body.len() as u64));
        assert_eq!(read(&recovery, file), body);
    }

    #[test]
    fn an_empty_vault_recovers_nothing() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        vault.mkdir(Id::ROOT, "empty").unwrap();
        drop(vault);
        strip_metadata(&store);
        let recovery = scan(&store);
        assert!(recovery.files.is_empty());
        assert!(recovery.unreadable.is_empty());
    }

    #[test]
    fn a_deleted_and_rewritten_file_yields_two_files_at_one_path_ordered_by_entry() {
        let clock = clock();
        let store = Arc::new(MemStore::new(clock.clone()));
        let mut vault = create(store.clone(), clock.clone());
        let first = vault.put_file(Id::ROOT, "f", 5, &b"first"[..]).unwrap();
        vault.remove(first).unwrap();
        clock.advance(1);
        let second = vault.put_file(Id::ROOT, "f", 6, &b"second"[..]).unwrap();
        assert_ne!(first, second);
        drop(vault);
        strip_metadata(&store);
        let recovery = scan(&store);
        assert_eq!(recovery.files.len(), 2);
        assert!(recovery.files.iter().all(|f| f.path == "/f" && f.missing == 0));
        let mut expected = vec![(first, b"first".to_vec()), (second, b"second".to_vec())];
        expected.sort();
        let got: Vec<(Id, Vec<u8>)> = recovery.files.iter().map(|f| (f.entry, read(&recovery, f))).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn files_come_out_sorted_by_path() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let dir = vault.mkdir(Id::ROOT, "dir").unwrap();
        vault.put_file(Id::ROOT, "zeta", 1, &b"z"[..]).unwrap();
        vault.put_file(dir, "inner", 1, &b"i"[..]).unwrap();
        vault.put_file(Id::ROOT, "alpha", 1, &b"a"[..]).unwrap();
        drop(vault);
        strip_metadata(&store);
        let paths: Vec<String> = scan(&store).files.into_iter().map(|f| f.path).collect();
        assert_eq!(paths, ["/alpha", "/dir/inner", "/zeta"]);
    }

    #[test]
    fn a_file_missing_a_block_reports_the_missing_bytes_and_cannot_be_opened() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        let body = pattern(CAPACITY + 10_000, 3);
        let node = vault.put_file(Id::ROOT, "big", body.len() as u64, body.as_slice()).unwrap();
        drop(vault);
        strip_metadata(&store);
        let complete = scan(&store);
        let first_block = complete.files[0].segments[0].block.id;
        store.delete(&first_block.object_path("b")).unwrap();
        let recovery = scan(&store);
        assert!(recovery.unreadable.is_empty(), "a missing block is not an unreadable one");
        assert_eq!(recovery.files.len(), 1);
        let file = &recovery.files[0];
        assert_eq!(file.entry, node);
        assert!(file.missing > 0 && file.missing < body.len() as u64);
        assert!(file.segments.iter().all(|s| s.block.id != first_block));
        assert!(matches!(recovery.open(file), Err(Error::ContentMismatch)));
    }

    #[test]
    fn scanning_with_the_wrong_secret_fails_before_reading_any_block() {
        let store = Arc::new(MemStore::new(clock()));
        let mut vault = create(store.clone(), clock());
        vault.put_file(Id::ROOT, "f", 1, &b"f"[..]).unwrap();
        drop(vault);
        let store: Arc<dyn ObjectStore> = store;
        assert!(matches!(Recovery::scan(store, &Secret::Password("not it")), Err(Error::WrongPassword)));
    }

    #[test]
    fn object_id_reads_the_block_id_from_its_path_and_nothing_else() {
        let id = Id([0x5A; 16]);
        assert_eq!(object_id(&id.object_path("b")), Some(id));
        assert_eq!(object_id(&id.encode()), Some(id));
        assert_eq!(object_id("b/xx/.DS_Store"), None);
        assert_eq!(object_id("b/xx/"), None);
        assert_eq!(object_id(""), None);
        assert_eq!(object_id("b/xx/notbase32!"), None);
    }

    fn entry() -> Id {
        Id([0xE1; 16])
    }
    fn device(n: u8) -> Id {
        Id([n; 16])
    }
    fn versions(pairs: &[(u8, u64)]) -> meta::Versions {
        pairs.iter().map(|(d, n)| (device(*d), *n)).collect()
    }
    fn block_ref(n: u8) -> block::BlockRef {
        block::BlockRef { id: Id([n; 16]), alg: ContentAlg::Aes256Gcm, units: (BLOCK_SIZE / UNIT) as u16 }
    }
    fn blocks(refs: &[block::BlockRef]) -> HashMap<Id, block::BlockRef> {
        refs.iter().map(|b| (b.id, *b)).collect()
    }
    fn run(
        versions: meta::Versions,
        size: u64,
        offset: u64,
        len: u32,
        block: block::BlockRef,
        block_offset: u32,
        written_ms: u64,
    ) -> (block::Record, block::BlockRef) {
        let owner = Owner::File { entry: entry(), path: "/f".into(), versions, size };
        (block::Record { owner, offset, block_offset, len, written_ms }, block)
    }
    fn layout(versions: meta::Versions, size: u64, segments: Vec<(Id, u32, u32)>, written_ms: u64) -> block::Layout {
        block::Layout { entry: entry(), path: "/f".into(), versions, size, segments, written_ms }
    }
    fn shape(file: &Recovered) -> Vec<(Id, u32, u32)> {
        file.segments.iter().map(|s| (s.block.id, s.offset, s.len)).collect()
    }

    #[test]
    fn rebuild_returns_nothing_for_an_entry_without_runs_or_layouts() {
        assert!(rebuild(entry(), &[], &[], &HashMap::new()).is_empty());
    }

    #[test]
    fn rebuild_joins_runs_by_file_offset_and_the_newest_copy_of_a_range_wins() {
        let (a, b, c) = (block_ref(1), block_ref(2), block_ref(3));
        let v = versions(&[(1, 1)]);
        let runs = vec![
            run(v.clone(), 30, 20, 10, c, 0, 10),
            run(v.clone(), 30, 0, 20, a, 100, 10),
            run(v.clone(), 30, 0, 20, b, 7, 20),
        ];
        let out = rebuild(entry(), &runs, &[], &blocks(&[a, b, c]));
        assert_eq!(out.len(), 1);
        let file = &out[0];
        assert_eq!((file.size, file.missing, file.written_ms, &file.versions), (30, 0, 20, &v));
        assert_eq!(shape(file), [(b.id, 7, 20), (c.id, 0, 10)]);
        assert_eq!(block::total_len(&file.segments), 30);
    }

    #[test]
    fn rebuild_cuts_a_run_that_reaches_past_the_file_size() {
        let a = block_ref(1);
        let v = versions(&[(1, 1)]);
        let out = rebuild(entry(), &[run(v, 12, 0, 20, a, 3, 1)], &[], &blocks(&[a]));
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].size, out[0].missing), (12, 0));
        assert_eq!(shape(&out[0]), [(a.id, 3, 12)]);
    }

    #[test]
    fn rebuild_counts_bytes_no_run_covers_as_missing_when_nothing_is_complete() {
        let a = block_ref(1);
        let v = versions(&[(1, 1)]);
        let runs = vec![run(v.clone(), 40, 0, 10, a, 0, 5), run(v.clone(), 40, 20, 10, a, 10, 5)];
        let out = rebuild(entry(), &runs, &[], &blocks(&[a]));
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].missing, out[0].size), (20, 40));
        assert_eq!(shape(&out[0]), [(a.id, 0, 10), (a.id, 10, 10)]);
    }

    #[test]
    fn rebuild_reports_only_the_newest_incomplete_version_when_none_is_complete() {
        let a = block_ref(1);
        let old = run(versions(&[(1, 1)]), 100, 0, 10, a, 0, 5);
        let new = run(versions(&[(1, 2)]), 100, 0, 50, a, 10, 9);
        let out = rebuild(entry(), &[old, new], &[], &blocks(&[a]));
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].written_ms, out[0].missing), (9, 50));
    }

    #[test]
    fn rebuild_assembles_a_partial_edit_from_its_layout_and_drops_the_superseded_version() {
        let (a, b) = (block_ref(1), block_ref(2));
        let (v1, v2) = (versions(&[(1, 1)]), versions(&[(1, 2)]));
        let runs = vec![run(v1.clone(), 100, 0, 100, a, 0, 1), run(v2.clone(), 110, 50, 10, b, 0, 2)];
        let layouts = vec![layout(v2.clone(), 110, vec![(a.id, 0, 50), (b.id, 0, 10), (a.id, 50, 50)], 2)];
        let out = rebuild(entry(), &runs, &layouts, &blocks(&[a, b]));
        assert_eq!(out.len(), 1);
        assert_eq!((&out[0].versions, out[0].size, out[0].missing), (&v2, 110, 0));
        assert_eq!(shape(&out[0]), [(a.id, 0, 50), (b.id, 0, 10), (a.id, 50, 50)]);
    }

    #[test]
    fn rebuild_returns_to_the_previous_complete_version_without_the_layout() {
        let (a, b) = (block_ref(1), block_ref(2));
        let (v1, v2) = (versions(&[(1, 1)]), versions(&[(1, 2)]));
        let runs = vec![run(v1.clone(), 100, 0, 100, a, 0, 1), run(v2, 110, 50, 10, b, 0, 2)];
        let out = rebuild(entry(), &runs, &[], &blocks(&[a, b]));
        assert_eq!(out.len(), 1);
        assert_eq!((&out[0].versions, out[0].missing), (&v1, 0));
        assert_eq!(shape(&out[0]), [(a.id, 0, 100)]);
    }

    #[test]
    fn rebuild_ignores_a_layout_naming_a_missing_block_a_wrong_size_or_a_range_past_capacity() {
        let a = block_ref(1);
        let v = versions(&[(1, 1)]);
        let layouts = vec![
            layout(v.clone(), 10, vec![(block_ref(9).id, 0, 10)], 1),
            layout(v.clone(), 10, vec![(a.id, 0, 5)], 2),
            layout(v.clone(), 10, vec![(a.id, CAPACITY as u32 - 5, 10)], 3),
        ];
        assert!(rebuild(entry(), &[], &layouts, &blocks(&[a])).is_empty());
        let valid = layout(v, 10, vec![(a.id, CAPACITY as u32 - 10, 10)], 4);
        let out = rebuild(entry(), &[], &[valid], &blocks(&[a]));
        assert_eq!(out.len(), 1);
        assert_eq!(shape(&out[0]), [(a.id, CAPACITY as u32 - 10, 10)]);
    }

    #[test]
    fn rebuild_keeps_concurrent_versions_newest_first() {
        let a = block_ref(1);
        let (va, vb) = (versions(&[(1, 2), (2, 1)]), versions(&[(1, 1), (2, 2)]));
        let runs = vec![run(va.clone(), 4, 0, 4, a, 0, 10), run(vb.clone(), 4, 0, 4, a, 4, 20)];
        let out = rebuild(entry(), &runs, &[], &blocks(&[a]));
        assert_eq!(out.len(), 2);
        assert_eq!((&out[0].versions, out[0].written_ms), (&vb, 20));
        assert_eq!((&out[1].versions, out[1].written_ms), (&va, 10));
    }

    #[test]
    fn rebuild_takes_the_newest_copy_of_one_version() {
        let (a, b) = (block_ref(1), block_ref(2));
        let v = versions(&[(1, 1)]);
        let runs = vec![run(v.clone(), 4, 0, 4, a, 0, 10)];
        let layouts = vec![layout(v.clone(), 4, vec![(b.id, 0, 4)], 30), layout(v.clone(), 4, vec![(a.id, 0, 4)], 20)];
        let out = rebuild(entry(), &runs, &layouts, &blocks(&[a, b]));
        assert_eq!(out.len(), 1);
        assert_eq!((&out[0].versions, out[0].written_ms), (&v, 30));
        assert_eq!(shape(&out[0]), [(b.id, 0, 4)]);
    }

    #[test]
    fn rebuild_drops_a_version_that_a_newer_complete_one_dominates_but_keeps_a_concurrent_one() {
        let a = block_ref(1);
        let (old, newer, concurrent) = (versions(&[(1, 1)]), versions(&[(1, 2)]), versions(&[(1, 1), (2, 1)]));
        let runs = vec![
            run(old, 1, 0, 1, a, 0, 1),
            run(newer.clone(), 1, 0, 1, a, 1, 2),
            run(concurrent.clone(), 1, 0, 1, a, 2, 3),
        ];
        let out = rebuild(entry(), &runs, &[], &blocks(&[a]));
        let got: Vec<&meta::Versions> = out.iter().map(|f| &f.versions).collect();
        assert_eq!(got, [&concurrent, &newer]);
    }

    #[test]
    fn rebuild_skips_thumbnail_runs_handed_to_it() {
        let a = block_ref(1);
        let owner = Owner::Thumbnail { entry: entry(), versions: versions(&[(1, 1)]), size: 4 };
        let thumbnail = (block::Record { owner, offset: 0, block_offset: 0, len: 4, written_ms: 1 }, a);
        assert!(rebuild(entry(), &[thumbnail], &[], &blocks(&[a])).is_empty());
    }
}
