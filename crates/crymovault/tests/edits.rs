//! Partial writes (docs/FORMAT.md, partial writes): splices against a byte model, every
//! boundary, atomicity at each crash point, conflicts, stale versions, fragmented files
//! rewritten whole, recovery from blocks, and the upload protocol the new bytes go through
//! (announced, protected from maintenance, withdrawn when cancelled).

use std::io::Read;
use std::sync::{Arc, Mutex};

use crymovault::block::CAPACITY;
use crymovault::{
    Access, DeviceState, Error, FaultStore, Id, KdfParams, ManualClock, MemStore, MemoryState, ObjectStore, Recovery,
    Secret, Splice, StateFile, Vault, VaultConfig,
};

const PW: &str = "edit test password";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}
fn new_vault(store: Arc<dyn ObjectStore>) -> (Vault, Arc<MemoryState>) {
    let state = MemoryState::new();
    let (vault, _) = Vault::prepare_create(store, PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (vault, state)
}
/// Another device (a fresh state each time).
fn device(store: Arc<dyn ObjectStore>) -> Vault {
    Vault::unlock(
        store,
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Write,
    )
    .unwrap()
}
fn reopen(store: Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    let saved = state.saved().unwrap();
    Vault::unlock(store, clock(), &Secret::Password(PW), config(), state.clone(), saved, Access::Write).unwrap()
}
fn read_all(vault: &Vault, id: Id) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
    out
}
/// Edits what the vault currently has (the tests read and edit in one go).
fn edit_now(vault: &mut Vault, node: Id, splices: Vec<Splice>) -> Result<(), Error> {
    let base = vault.content_version(node)?;
    vault.edit(node, &base, splices)
}
/// Pieces the file's current version is made of.
fn pieces(vault: &Vault, node: Id) -> usize {
    vault.open_read_only_file(node).unwrap().read_plan().mappings.len()
}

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

/// A random edit of a file of `size` bytes: 1–3 ascending, non-overlapping splices, as
/// `(start, end, new bytes)` in the old file's coordinates.
fn random_edit(rng: &mut Rng, size: u64) -> Vec<(u64, u64, Vec<u8>)> {
    let count = rng.below(3) + 1;
    let mut cuts: Vec<u64> = (0..count * 2).map(|_| rng.below(size + 1)).collect();
    cuts.sort();
    cuts.chunks(2)
        .map(|pair| {
            let (start, mut end) = (pair[0], pair[1]);
            let kind = rng.below(5);
            let len = match kind {
                0 => 0,               // delete
                1 => end - start,     // overwrite in place
                _ => rng.below(5000), // replace / insert
            };
            if kind == 4 {
                end = start; // pure insert
            }
            let fill = rng.next() as u8;
            (start, end, (0..len).map(|i| fill.wrapping_add(i as u8)).collect())
        })
        .collect()
}
fn apply_model(model: &mut Vec<u8>, edit: &[(u64, u64, Vec<u8>)]) {
    for (start, end, bytes) in edit.iter().rev() {
        model.splice(*start as usize..*end as usize, bytes.iter().copied());
    }
}
fn to_splices(edit: &[(u64, u64, Vec<u8>)]) -> Vec<Splice<'_>> {
    edit.iter().map(|(start, end, bytes)| Splice::bytes(*start, *end, bytes)).collect()
}

/// Every version recovery rebuilds for `path` from the blocks alone.
fn recovered(store: Arc<dyn ObjectStore>, path: &str) -> Vec<Vec<u8>> {
    let recovery = Recovery::scan(store, &Secret::Password(PW)).unwrap();
    recovery
        .files
        .iter()
        .filter(|f| f.path == path && f.missing == 0)
        .map(|f| {
            let mut out = Vec::new();
            recovery.open(f).unwrap().read_to_end(&mut out).unwrap();
            out
        })
        .collect()
}
/// Recovery on a copy of the store with all metadata deleted (the original is untouched).
fn recovered_without_metadata(store: &MemStore, path: &str) -> Vec<Vec<u8>> {
    let copy = Arc::new(MemStore::new(clock()));
    copy.restore(store.snapshot());
    for object in copy.list("").unwrap() {
        if object.path.starts_with("o/") || object.path.starts_with("c/") {
            copy.delete(&object.path).unwrap();
        }
    }
    recovered(copy, path)
}

#[test]
fn random_partial_edits_match_a_byte_model() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    let mut model = pattern(20_000, 3);
    let f = vault.put_file(Id::ROOT, "doc.txt", model.len() as u64, model.as_slice()).unwrap();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..40 {
        let edit = random_edit(&mut rng, model.len() as u64);
        edit_now(&mut vault, f, to_splices(&edit)).unwrap();
        apply_model(&mut model, &edit);
        let shape: Vec<_> = edit.iter().map(|e| (e.0, e.1, e.2.len())).collect();
        assert_eq!(read_all(&vault, f), model, "round {round}: {shape:?}");
        assert_eq!(vault.stat(f).unwrap().size, model.len() as u64);
        if round % 10 == 4 {
            assert_eq!(recovered_without_metadata(&store, "/doc.txt"), vec![model.clone()], "recovery, round {round}");
        }
        if round % 10 == 9 {
            assert_eq!(read_all(&device(store.clone()), f), model, "another device, round {round}");
            vault.maintain(true).unwrap();
            assert_eq!(read_all(&vault, f), model, "after maintenance, round {round}");
        }
    }
    assert_eq!(recovered_without_metadata(&store, "/doc.txt"), vec![model]);
}

#[test]
fn the_four_kinds_of_change_at_every_boundary() {
    const END: u64 = u64::MAX; // "the current end of the file"
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    // Two writes, so the file starts as two segments in two blocks.
    let mut model = pattern(3000, 1);
    let f = vault.put_file(Id::ROOT, "f", model.len() as u64, model.as_slice()).unwrap();
    edit_now(&mut vault, f, vec![Splice::bytes(3000, 3000, &[9; 1000])]).unwrap();
    model.extend([9; 1000]);
    let edits: Vec<Vec<(u64, u64, Vec<u8>)>> = vec![
        vec![(4000, 4000, b"tail".to_vec())],               // append
        vec![(0, 0, b"head".to_vec())],                     // insert at the start
        vec![(3004, 3004, b"seam".to_vec())],               // insert exactly at a segment seam
        vec![(10, 20, b"0123456789".to_vec())],             // overwrite in place
        vec![(100, 2000, Vec::new())],                      // delete across a seam
        vec![(0, 1, Vec::new()), (5, 5, b"x".to_vec())],    // two splices in one edit
        vec![(7, 7, b"A".to_vec()), (7, 7, b"B".to_vec())], // same position: given order
        vec![(0, END, b"whole".to_vec())],                  // replace everything
        vec![(0, END, Vec::new())],                         // delete to empty
        vec![(0, 0, b"again".to_vec())],                    // grow from empty
    ];
    for (i, edit) in edits.iter().enumerate() {
        let size = model.len() as u64;
        let edit: Vec<(u64, u64, Vec<u8>)> = edit
            .iter()
            .map(|(start, end, bytes)| (*start, if *end == END { size } else { *end }, bytes.clone()))
            .collect();
        assert!(edit.iter().all(|(_, end, _)| *end <= size), "step {i} is written for a {size}-byte file");
        edit_now(&mut vault, f, to_splices(&edit)).unwrap();
        apply_model(&mut model, &edit);
        assert_eq!(read_all(&vault, f), model, "step {i}");
    }
    assert_eq!(model, b"again");
    assert_eq!(recovered_without_metadata(&store, "/f"), vec![model.clone()]);
    assert_eq!(device(store).stat(f).unwrap().size, 5);
}

#[test]
fn an_insert_larger_than_a_block_spans_blocks_and_recovers() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    let mut model = pattern(10_000, 4);
    let f = vault.put_file(Id::ROOT, "big.bin", model.len() as u64, model.as_slice()).unwrap();
    let insert = pattern(CAPACITY + 12_345, 5);
    edit_now(&mut vault, f, vec![Splice::bytes(5000, 6000, &insert)]).unwrap();
    model.splice(5000..6000, insert.iter().copied());
    assert_eq!(read_all(&vault, f), model);
    assert_eq!(recovered_without_metadata(&store, "/big.bin"), vec![model]);
}

#[test]
fn invalid_or_empty_edits_write_nothing() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    let dir = vault.mkdir(Id::ROOT, "d").unwrap();
    let f = vault.put_file(Id::ROOT, "f", 10, &b"0123456789"[..]).unwrap();
    let before = store.snapshot();
    for bad in [
        vec![Splice::bytes(5, 4, b"")],                           // start after end
        vec![Splice::bytes(5, 11, b"")],                          // past the end
        vec![Splice::bytes(11, 11, b"x")],                        // gap after the end
        vec![Splice::bytes(4, 6, b""), Splice::bytes(5, 7, b"")], // overlap
        vec![Splice::bytes(6, 7, b""), Splice::bytes(1, 2, b"")], // out of order
    ] {
        assert!(matches!(edit_now(&mut vault, f, bad), Err(Error::InvalidRange(_))));
    }
    assert!(edit_now(&mut vault, dir, vec![Splice::bytes(0, 0, b"x")]).is_err());
    edit_now(&mut vault, f, vec![Splice::bytes(3, 3, b""), Splice::bytes(10, 10, b"")]).unwrap();
    assert_eq!(store.snapshot(), before, "no object for any rejected or empty edit");
    assert_eq!(read_all(&vault, f), b"0123456789");
}

#[test]
fn a_short_source_leaves_the_file_unchanged_and_the_unfinished_edit_visible() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = new_vault(store.clone());
    let f = vault.put_file(Id::ROOT, "f", 10, &b"0123456789"[..]).unwrap();
    let short = Splice { start: 0, end: 0, len: 100, data: Box::new(&b"only ten b"[..]) };
    assert!(edit_now(&mut vault, f, vec![short]).is_err());
    assert_eq!(read_all(&vault, f), b"0123456789");
    // The edit stopped after announcing its new bytes: listed as an incomplete file, deletable.
    let listed = reopen(store.clone(), &state).list(Id::ROOT).unwrap();
    let unfinished: Vec<_> = listed.iter().filter(|item| item.incomplete).collect();
    assert_eq!(unfinished.len(), 1);
    assert!(unfinished[0].name.starts_with("f (conflict "), "{}", unfinished[0].name);
    let mut vault = reopen(store.clone(), &state);
    vault.remove(unfinished[0].id).unwrap();
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1);
    // Retrying works.
    edit_now(&mut vault, f, vec![Splice::bytes(0, 0, b"!")]).unwrap();
    assert_eq!(read_all(&vault, f), b"!0123456789");
}

/// A source the caller cancels after `good` bytes.
struct CancelledAfter {
    good: usize,
}
impl Read for CancelledAfter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.good == 0 {
            return Err(std::io::Error::other(crymovault::Cancelled));
        }
        let n = buf.len().min(self.good);
        buf[..n].fill(1);
        self.good -= n;
        Ok(n)
    }
}

#[test]
fn a_cancelled_edit_leaves_nothing_listed() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    let f = vault.put_file(Id::ROOT, "f", 3, &b"abc"[..]).unwrap();
    let len = 2 * CAPACITY as u64;
    let cancelled = Splice { start: 1, end: 1, len, data: Box::new(CancelledAfter { good: CAPACITY + 10 }) };
    assert_eq!(edit_now(&mut vault, f, vec![cancelled]), Err(Error::Cancelled));
    for vault in [&vault, &device(store.clone())] {
        let listed = vault.list(Id::ROOT).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].incomplete);
        assert_eq!(read_all(vault, f), b"abc");
    }
    // What was written goes with the next maintenance.
    vault.maintain(true).unwrap();
    let blocks = store.list("b/").unwrap().len();
    assert_eq!(blocks, 1, "only the file's own block is left");
}

#[test]
fn an_edit_is_atomic_at_every_crash_point() {
    let base = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = new_vault(base.clone());
    let before = pattern(50_000, 6);
    let f = vault.put_file(Id::ROOT, "f", before.len() as u64, before.as_slice()).unwrap();
    drop(vault);
    let edit = vec![(100, 200, pattern(3000, 7)), (40_000, 40_000, pattern(CAPACITY, 8)), (49_000, 50_000, Vec::new())];
    let mut after = before.clone();
    apply_model(&mut after, &edit);
    let pristine = base.snapshot();
    let saved = state.saved().unwrap();
    let mut completed = false;
    for allowed in 0..40 {
        let inner = Arc::new(MemStore::new(clock()));
        inner.restore(pristine.clone());
        let faulty: Arc<dyn ObjectStore> = Arc::new(FaultStore::new(inner.clone(), allowed));
        let state = MemoryState::new();
        state.save(&saved).unwrap();
        let mut vault = match Vault::unlock(
            faulty,
            clock(),
            &Secret::Password(PW),
            config(),
            state.clone(),
            saved.clone(),
            Access::Write,
        ) {
            Ok(vault) => vault,
            Err(_) => continue,
        };
        let outcome = edit_now(&mut vault, f, to_splices(&edit));
        drop(vault);
        // Another device, and this one after it restarts: the old version or the new one, never a mix.
        for check in [device(inner.clone()), reopen(inner.clone(), &state)] {
            let seen = read_all(&check, f);
            assert!(seen == before || seen == after, "crash at write {allowed} left a mix");
            if outcome.is_ok() {
                assert_eq!(seen, after, "write {allowed}");
            }
        }
        if outcome.is_ok() {
            completed = true;
            break;
        }
    }
    assert!(completed);
}

#[test]
fn concurrent_partial_edits_keep_both_versions() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut a, _) = new_vault(store.clone());
    let base = pattern(10_000, 2);
    let f = a.put_file(Id::ROOT, "notes.txt", base.len() as u64, base.as_slice()).unwrap();
    let mut b = device(store.clone());
    let edit_a = vec![(0, 0, b"[A]".to_vec())];
    let edit_b = vec![(10_000, 10_000, b"[B]".to_vec())];
    edit_now(&mut a, f, to_splices(&edit_a)).unwrap();
    edit_now(&mut b, f, to_splices(&edit_b)).unwrap();
    a.refresh().unwrap();
    b.refresh().unwrap();
    let (mut with_a, mut with_b) = (base.clone(), base.clone());
    apply_model(&mut with_a, &edit_a);
    apply_model(&mut with_b, &edit_b);
    let copy = |vault: &Vault| {
        let listed = vault.list(Id::ROOT).unwrap();
        assert_eq!(listed.len(), 2);
        listed.into_iter().find(|item| item.id != f).unwrap()
    };
    let mut contents = vec![read_all(&a, f), read_all(&a, copy(&a).id)];
    contents.sort();
    let mut expected = vec![with_a.clone(), with_b.clone()];
    expected.sort();
    assert_eq!(contents, expected, "both versions are there, one under the name and one as a copy");
    assert_eq!(read_all(&b, f), read_all(&a, f), "every device shows the same");
    assert_eq!(copy(&a).name, copy(&b).name);
    // Editing the file settles the copy into a file of its own first.
    let named = read_all(&a, f);
    let copied = read_all(&a, copy(&a).id);
    edit_now(&mut a, f, vec![Splice::bytes(0, 0, b"!")]).unwrap();
    b.refresh().unwrap();
    for vault in [&a, &b] {
        let listed = vault.list(Id::ROOT).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(read_all(vault, f), [b"!".as_slice(), &named].concat());
        let other = listed.iter().find(|item| item.id != f).unwrap();
        assert_eq!(read_all(vault, other.id), copied);
    }
}

#[test]
fn a_partial_edit_wins_over_a_concurrent_delete() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut a, _) = new_vault(store.clone());
    let f = a.put_file(Id::ROOT, "log.txt", 4, &b"one\n"[..]).unwrap();
    let mut b = device(store.clone());
    edit_now(&mut a, f, vec![Splice::bytes(4, 4, b"two\n")]).unwrap();
    b.remove(f).unwrap();
    a.refresh().unwrap();
    b.refresh().unwrap();
    for vault in [&a, &b] {
        assert_eq!(read_all(vault, f), b"one\ntwo\n");
    }
}

#[test]
fn an_edit_computed_on_an_older_version_is_refused() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut a, _) = new_vault(store.clone());
    let f = a.put_file(Id::ROOT, "draft.md", 11, &b"hello world"[..]).unwrap();
    let mut b = device(store.clone());
    // B reads the file and computes an edit for "hello world"...
    let read_by_b = b.content_version(f).unwrap();
    // ...meanwhile A inserts at the start, and B refreshes before saving.
    edit_now(&mut a, f, vec![Splice::bytes(0, 0, b">> ")]).unwrap();
    b.refresh().unwrap();
    let before = store.snapshot();
    assert_eq!(b.edit(f, &read_by_b, vec![Splice::bytes(6, 11, b"vault")]), Err(Error::StaleVersion));
    assert_eq!(store.snapshot(), before, "nothing written");
    assert_eq!(read_all(&b, f), b">> hello world");
    // Read again, compute again: now it applies.
    let current = b.content_version(f).unwrap();
    b.edit(f, &current, vec![Splice::bytes(9, 14, b"vault")]).unwrap();
    assert_eq!(read_all(&b, f), b">> hello vault");
}

#[test]
fn an_incomplete_upload_cannot_be_edited() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, state) = new_vault(store.clone());
    let short = crymovault::Upload {
        thumbnail: None,
        attrs: crymovault::UploadAttrs::default(),
        name: "partial".into(),
        size: 100,
        reader: Box::new(&b"ten bytes!"[..]),
    };
    assert!(vault.put_files(Id::ROOT, vec![short]).is_err());
    let mut vault = reopen(store, &state);
    let partial = vault.resolve("partial").unwrap();
    assert_eq!(vault.content_version(partial), Err(Error::UploadIncomplete));
    assert_eq!(vault.edit(partial, &Default::default(), vec![Splice::bytes(0, 0, b"x")]), Err(Error::UploadIncomplete));
}

#[test]
fn a_fragmented_file_is_rewritten_whole_and_stays_intact() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    let mut model = pattern(4000, 9);
    let f = vault.put_file(Id::ROOT, "f", model.len() as u64, model.as_slice()).unwrap();
    // A few inserts keep the file in pieces...
    let few: Vec<(u64, u64, Vec<u8>)> = (0..3).map(|i| (i * 1000, i * 1000, vec![i as u8; 3])).collect();
    edit_now(&mut vault, f, to_splices(&few)).unwrap();
    apply_model(&mut model, &few);
    assert!(pieces(&vault, f) > 3);
    // ...20 more would cut it into about 50 small ones: it is rewritten contiguously instead.
    let many: Vec<(u64, u64, Vec<u8>)> = (0..20).map(|i| (i * 200, i * 200, vec![i as u8; 3])).collect();
    edit_now(&mut vault, f, to_splices(&many)).unwrap();
    apply_model(&mut model, &many);
    assert_eq!(pieces(&vault, f), 1);
    assert_eq!(read_all(&vault, f), model);
    vault.maintain(true).unwrap();
    assert_eq!(store.list("b/").unwrap().len(), 1, "the old blocks are reclaimed, one contiguous block left");
    assert_eq!(read_all(&device(store.clone()), f), model);
    assert_eq!(recovered_without_metadata(&store, "/f"), vec![model]);
}

#[test]
fn without_its_layout_recovery_falls_back_to_the_previous_version() {
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = new_vault(store.clone());
    let v1 = pattern(30_000, 1);
    let f = vault.put_file(Id::ROOT, "f", v1.len() as u64, v1.as_slice()).unwrap();
    let blocks_before: std::collections::HashSet<String> =
        store.list("b/").unwrap().into_iter().map(|o| o.path).collect();
    edit_now(&mut vault, f, vec![Splice::bytes(1000, 1000, &pattern(5000, 2))]).unwrap();
    // The edit's block (its new bytes and the new version's layout) is lost too: the intact first
    // version comes back, not a mix of the two.
    let copy = Arc::new(MemStore::new(clock()));
    copy.restore(store.snapshot());
    for block in copy.list("b/").unwrap() {
        if !blocks_before.contains(&block.path) {
            copy.delete(&block.path).unwrap();
        }
    }
    assert_eq!(recovered_without_metadata(&copy, "/f"), vec![v1]);
}

#[test]
fn maintenance_on_another_device_while_an_edit_writes_keeps_its_blocks() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut a, _) = new_vault(store.clone());
    let base = pattern(5000, 1);
    let f = a.put_file(Id::ROOT, "f", base.len() as u64, base.as_slice()).unwrap();
    a.put_file(Id::ROOT, "doomed", 3, &b"old"[..]).unwrap();
    let doomed = a.resolve("doomed").unwrap();
    a.remove(doomed).unwrap();
    let b = Arc::new(Mutex::new(device(store.clone())));
    /// New bytes whose reading pauses after the first block for another device's maintenance.
    struct Interleaved {
        left: usize,
        other: Option<Arc<Mutex<Vault>>>,
    }
    impl Read for Interleaved {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.left <= CAPACITY
                && let Some(other) = self.other.take()
            {
                let report = reclaim(&mut other.lock().unwrap()).unwrap();
                assert_eq!(report.status, crymovault::MaintenanceStatus::Reclaimed);
                assert!(report.deleted > 0, "the deleted file's block is reclaimed");
            }
            let n = buf.len().min(self.left);
            buf[..n].fill(7);
            self.left -= n;
            Ok(n)
        }
    }
    let len = CAPACITY * 2;
    let splice =
        Splice { start: 10, end: 10, len: len as u64, data: Box::new(Interleaved { left: len, other: Some(b) }) };
    edit_now(&mut a, f, vec![splice]).unwrap();
    let mut expected = base.clone();
    expected.splice(10..10, std::iter::repeat_n(7, len));
    assert_eq!(read_all(&a, f), expected);
    let mut c = device(store.clone());
    assert_eq!(read_all(&c, f), expected, "every block of the edit survived the maintenance");
    reclaim(&mut c).unwrap();
    assert_eq!(read_all(&device(store), f), expected);
}

/// Reclaims with the user's consent to the writers seen now (with other writers in the vault,
/// reclaiming waits for it); the same as `maintain(true)` for a lone writer.
fn reclaim(vault: &mut Vault) -> crymovault::Result<crymovault::MaintenanceReport> {
    vault.refresh()?;
    let consent = vault.reclaim_consent();
    vault.maintain_with_consent(&consent)
}

#[test]
fn a_partial_edit_on_a_view_another_device_compacted_and_reclaimed_stays_readable() {
    // Announcing the edit refreshes the session's view, and another device's maintenance may
    // have moved on by then. The segments to splice must come from that refreshed view, the one
    // the new version is committed on: otherwise the new version would name blocks that
    // maintenance has reclaimed, leaving no readable version of the file.
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (mut a, _) = new_vault(store.clone());
    // Three uploads, one at a time: three nearly empty blocks for compaction to pack.
    let base = pattern(600, 1);
    let f = a.put_file(Id::ROOT, "f", base.len() as u64, base.as_slice()).unwrap();
    a.put_file(Id::ROOT, "g", 600, &pattern(600, 2)[..]).unwrap();
    a.put_file(Id::ROOT, "h", 600, &pattern(600, 3)[..]).unwrap();
    // A session on another device reads the file: its entry and layout pages are cached.
    let mut b = device(store.clone());
    let version = b.content_version(f).unwrap();
    assert_eq!(read_all(&b, f), base);
    // Maintenance on the first device packs the three files' blocks into one and reclaims the
    // old blocks and pages.
    let report = a.maintain(true).unwrap();
    assert!(report.compacted_blocks >= 3, "{report:?}");
    assert!(report.deleted > 0, "{report:?}");
    // The stale session edits the file from the version it read.
    let patch = pattern(10, 9);
    b.edit(f, &version, vec![Splice::bytes(100, 200, &patch)]).unwrap();
    let mut expected = base.clone();
    expected.splice(100..200, patch.iter().copied());
    assert_eq!(read_all(&b, f), expected);
    for vault in [device(store.clone()), {
        a.refresh().unwrap();
        a
    }] {
        assert_eq!(read_all(&vault, f), expected, "the edited version is readable everywhere");
    }
}
