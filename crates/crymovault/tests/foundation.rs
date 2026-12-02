//! The index, the publisher and discovery, exercised through the internal API: copy-on-write
//! pages, crash points of a publication, isolation of faulty writers and the cost of discovery.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crymovault::internal::{Batch, Context, FileJournal, Index, Journal, Publisher, WriterState, discover};
use crymovault::{
    CountingStore, Error, Fault, FaultStore, Id, LaggingStore, LocalStore, ManualClock, MemStore, ObjectStore, Result,
    crypto,
};

fn context() -> Context {
    Context::new(Id([2; 16]), crypto::hkdf(b"public test root", b"", b"fixture"))
}
fn memory() -> MemStore {
    MemStore::new(Arc::new(ManualClock::new(0)))
}
fn upload(store: &dyn ObjectStore, batch: &Batch) {
    for page in batch.pages() {
        store.put(&page.reference.path(), &page.bytes).unwrap();
    }
}
#[derive(Clone, Default)]
struct MemoryJournal(Arc<Mutex<Option<WriterState>>>);
impl Journal for MemoryJournal {
    fn save(&mut self, state: &WriterState) -> Result<()> {
        *self.0.lock().unwrap() = Some(state.clone());
        Ok(())
    }
}
impl MemoryJournal {
    fn load(&self) -> WriterState {
        self.0.lock().unwrap().clone().unwrap()
    }
}

#[test]
fn cow_upserts_preserve_old_roots_and_scan_matches_ordered_reference() {
    let context = context();
    let store = memory();
    let index = Index::new(&context, &store);
    let mut root = None;
    let mut reference = BTreeMap::new();
    let mut historical = Vec::new();
    for n in 0..600u64 {
        let key = ((n * 137) % 601).to_be_bytes().to_vec();
        let value = vec![(n % 256) as u8; if n % 7 == 0 { 1024 } else { (n % 19) as usize }];
        let mut batch = Batch::new();
        let updated = index.insert(root, &key, &value, &mut batch).unwrap();
        let updated = index.seal(&[updated], &mut batch).unwrap()[0];
        assert!(batch.len() <= 2 * (updated.level as usize + 1) + 1, "only the final path is sealed");
        upload(&store, &batch);
        reference.insert(key.clone(), value.clone());
        root = Some(updated);
        if n % 100 == 0 {
            historical.push((root, reference.clone()));
        }
    }
    for (root, expected) in historical.into_iter().chain(std::iter::once((root, reference.clone()))) {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let page = index.scan(root, &[], None, cursor.as_ref(), 37).unwrap();
            all.extend(page.records);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(all, expected.into_iter().collect::<Vec<_>>());
    }
    for (key, value) in reference {
        assert_eq!(index.get(root, &key).unwrap(), Some(value));
    }
    assert_eq!(index.get(root, &u64::MAX.to_be_bytes()).unwrap(), None);
}

#[test]
fn cursors_are_bound_to_root_and_query_and_missing_page_never_becomes_empty() {
    let context = context();
    let store = memory();
    let index = Index::new(&context, &store);
    let root = index
        .build_sorted((0..1000u64).map(|n| (n.to_be_bytes().to_vec(), vec![0])), |p| {
            store.put(&p.reference.path(), &p.bytes)
        })
        .unwrap();
    let first = index.scan(root, &100u64.to_be_bytes(), Some(&200u64.to_be_bytes()), None, 10).unwrap();
    assert_eq!(first.records.len(), 10);
    let cursor = first.next.unwrap();
    assert!(matches!(
        index.scan(root, &101u64.to_be_bytes(), Some(&200u64.to_be_bytes()), Some(&cursor), 10),
        Err(Error::StaleVersion)
    ));
    let mut batch = Batch::new();
    let changed = index.insert(root, &100u64.to_be_bytes(), b"new", &mut batch).unwrap();
    let changed = index.seal(&[changed], &mut batch).unwrap()[0];
    upload(&store, &batch);
    assert!(matches!(
        index.scan(Some(changed), &100u64.to_be_bytes(), Some(&200u64.to_be_bytes()), Some(&cursor), 10),
        Err(Error::StaleVersion)
    ));
    store.delete(&root.unwrap().page.path()).unwrap();
    assert!(matches!(index.scan(root, &[], None, None, 10), Err(Error::NotFound(_))));
}

#[test]
fn encrypted_sorted_bulk_builder_has_bounded_cold_query_and_rejects_unsorted_input() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let index = Index::new(&context, &store);
    let root = index
        .build_sorted((0..10_000u64).map(|n| (n.to_be_bytes().to_vec(), vec![7; 17])), |p| {
            store.put(&p.reference.path(), &p.bytes)
        })
        .unwrap();
    assert!(store.counts().puts < 100, "byte packing should fill small-record pages");
    store.reset();
    let page = index.scan(root, &5000u64.to_be_bytes(), None, None, 100).unwrap();
    assert_eq!(page.records.len(), 100);
    assert_eq!(page.records[0].0, 5000u64.to_be_bytes());
    let counts = store.counts();
    assert_eq!(counts.lists, 0);
    assert!(counts.gets + counts.ranges <= 9, "{counts:?}");
    assert!(index.build_sorted([(vec![2], vec![]), (vec![1], vec![])], |_p| Ok(())).is_err());
    assert!(index.insert(root, &[], b"value", &mut Batch::new()).is_err());
    assert!(index.scan(root, &[], None, None, 1001).is_err());
}

#[test]
fn a_node_cache_answers_repeated_lookups_without_reading_pages_again() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let nodes = crymovault::internal::NodeCache::new(8);
    let index = Index::with_nodes(&context, &store, &nodes);
    let root = index
        .build_sorted((0..10_000u64).map(|n| (n.to_be_bytes().to_vec(), vec![7; 17])), |p| {
            store.put(&p.reference.path(), &p.bytes)
        })
        .unwrap();
    store.reset();
    assert_eq!(index.get(root, &5000u64.to_be_bytes()).unwrap(), Some(vec![7; 17]));
    let first = store.counts().gets + store.counts().ranges;
    assert!(first >= 2, "{first} pages for a cold lookup");
    store.reset();
    assert_eq!(index.get(root, &5000u64.to_be_bytes()).unwrap(), Some(vec![7; 17]));
    assert_eq!(index.get(root, &5001u64.to_be_bytes()).unwrap(), Some(vec![7; 17]));
    assert_eq!(store.counts().gets + store.counts().ranges, 0, "the nodes on that path are cached");
    assert!(nodes.len() <= 8);
    // Lookups all over the tree go through the whole index: the cache stays within its capacity.
    for n in (0..10_000u64).step_by(97) {
        index.get(root, &n.to_be_bytes()).unwrap();
    }
    assert!(nodes.len() <= 8, "{}", nodes.len());
    // Without a cache, every lookup reads the pages again.
    let plain = Index::new(&context, &store);
    store.reset();
    plain.get(root, &5000u64.to_be_bytes()).unwrap();
    assert_eq!(store.counts().gets + store.counts().ranges, first);
}

#[test]
fn two_writers_discover_independent_heads_without_object_pool_listing() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    for value in [b"writer a".as_slice(), b"writer b".as_slice()] {
        let mut batch = Batch::new();
        let root = Index::new(&context, &store).insert(None, b"entry", value, &mut batch).unwrap();
        let root = Index::new(&context, &store).seal(&[root], &mut batch).unwrap()[0];
        let mut publisher =
            Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
        publisher.prepare(vec![Some(root)], batch).unwrap();
        publisher.publish().unwrap();
    }
    store.reset();
    let view = discover(&context, &store, &[]).unwrap();
    assert_eq!(view.heads.len(), 2);
    assert_eq!(store.counts().lists, 1);
    assert_eq!(store.counts().deletes, 0);
    let mut values: Vec<_> = view
        .heads
        .values()
        .map(|(_, c)| Index::new(&context, &store).get(c.roots[0], b"entry").unwrap().unwrap())
        .collect();
    values.sort();
    assert_eq!(values, vec![b"writer a".to_vec(), b"writer b".to_vec()]);
}

#[test]
fn every_upload_crash_prefix_and_ambiguous_write_replays_exact_durable_intent() {
    for fault in [Fault::Lost, Fault::Landed, Fault::Outage] {
        for allowed in 0..8 {
            let context = context();
            let store = FaultStore::with_fault(memory(), allowed, fault);
            let journal = MemoryJournal::default();
            let mut publisher =
                Publisher::new(&context, &store, Box::new(journal.clone()), WriterState::new(&context)).unwrap();
            let mut batch = Batch::new();
            let root = Index::new(&context, &store).insert(None, b"secret name", b"content", &mut batch).unwrap();
            let root = Index::new(&context, &store).seal(&[root], &mut batch).unwrap()[0];
            let expected = publisher.prepare(vec![Some(root)], batch).unwrap();
            let _ = publisher.publish();
            drop(publisher);
            store.heal();
            let state = journal.load();
            let mut recovered = Publisher::new(&context, &store, Box::new(journal.clone()), state).unwrap();
            recovered.publish().unwrap();
            assert!(!recovered.state().has_pending());
            assert_eq!(recovered.state().head(), Some(&expected));
            let view = discover(&context, &store, &[]).unwrap();
            assert_eq!(view.heads.values().next().unwrap().0, expected);
            assert_eq!(
                Index::new(&context, &store).get(Some(root), b"secret name").unwrap(),
                Some(b"content".to_vec())
            );
        }
    }
}

#[test]
fn second_commit_crash_after_slot_lands_does_not_allocate_a_new_sequence() {
    let context = context();
    let inner = memory();
    let journal = MemoryJournal::default();
    let mut publisher =
        Publisher::new(&context, &inner, Box::new(journal.clone()), WriterState::new(&context)).unwrap();
    publisher.prepare(vec![], Batch::new()).unwrap();
    publisher.publish().unwrap();
    drop(publisher);
    // The commit page goes through; the slot write lands but reports failure.
    let store = FaultStore::with_fault(inner, 1, Fault::Landed);
    let mut publisher = Publisher::new(&context, &store, Box::new(journal.clone()), journal.load()).unwrap();
    let expected = publisher.prepare(vec![], Batch::new()).unwrap();
    assert_eq!(expected.seq, 2);
    assert!(publisher.publish().is_err());
    drop(publisher);
    store.heal();
    let mut recovered = Publisher::new(&context, &store, Box::new(journal.clone()), journal.load()).unwrap();
    recovered.publish().unwrap();
    assert_eq!(recovered.state().head(), Some(&expected));
    assert_eq!(discover(&context, &store, &[]).unwrap().heads.values().next().unwrap().0, expected);
}

#[test]
fn known_history_faults_are_isolated_and_anchors_retained() {
    let context = context();
    let store = memory();
    let journal = MemoryJournal::default();
    let mut publisher =
        Publisher::new(&context, &store, Box::new(journal.clone()), WriterState::new(&context)).unwrap();
    publisher.prepare(vec![], Batch::new()).unwrap();
    publisher.publish().unwrap();
    let old = store.snapshot();
    publisher.prepare(vec![], Batch::new()).unwrap();
    publisher.publish().unwrap();
    let anchors = discover(&context, &store, &[]).unwrap().anchors();
    let current = store.snapshot();
    store.restore(old);
    assert!(!discover(&context, &store, &anchors).unwrap().is_complete());
    store.restore(current.clone());
    let slot = format!("c/{}", anchors[0].head.slots[0].encode());
    store.delete(&slot).unwrap();
    assert!(!discover(&context, &store, &anchors).unwrap().is_complete());
    store.restore(current.clone());
    store.tamper(&slot, |b| b[80] ^= 1);
    assert!(!discover(&context, &store, &anchors).unwrap().is_complete());
    store.restore(current.clone());
    let bytes = store.get(&slot).unwrap();
    store.put(&(slot + " (conflicted copy)"), &bytes).unwrap();
    assert!(discover(&context, &store, &[]).unwrap().is_complete());
    store.restore(current);
    for id in anchors[0].head.slots {
        store.delete(&format!("c/{}", id.encode())).unwrap();
    }
    let missing = discover(&context, &store, &anchors).unwrap();
    assert!(!missing.is_complete());
    assert_eq!(missing.anchors(), anchors);
    assert!(missing.heads.is_empty());
}

#[test]
fn cloned_writer_branch_cannot_supersede_the_other_branch() {
    let context = context();
    let store = memory();
    let journal = MemoryJournal::default();
    let mut first = Publisher::new(&context, &store, Box::new(journal.clone()), WriterState::new(&context)).unwrap();
    first.prepare(vec![], Batch::new()).unwrap();
    first.publish().unwrap();
    let cloned = journal.load();
    let initial = store.snapshot();
    first.prepare(vec![], Batch::new()).unwrap();
    first.publish().unwrap();
    let branch = store.snapshot();
    let anchor = discover(&context, &store, &[]).unwrap().anchors();
    store.restore(initial);
    let mut second = Publisher::new(&context, &store, Box::new(MemoryJournal::default()), cloned).unwrap();
    let mut batch = Batch::new();
    let root = Index::new(&context, &store).insert(None, b"other", b"branch", &mut batch).unwrap();
    let root = Index::new(&context, &store).seal(&[root], &mut batch).unwrap()[0];
    second.prepare(vec![Some(root)], batch).unwrap();
    second.publish().unwrap();
    assert!(!discover(&context, &store, &anchor).unwrap().is_complete());
    second.prepare(vec![], Batch::new()).unwrap();
    store.restore(branch);
    assert!(second.publish().is_err());
    assert!(second.state().has_pending());
}

#[test]
fn late_dependency_keeps_original_pending_state_and_preceding_view() {
    let context = context();
    let store = LaggingStore::new(memory());
    let journal = MemoryJournal::default();
    let mut publisher =
        Publisher::new(&context, &store, Box::new(journal.clone()), WriterState::new(&context)).unwrap();
    let mut batch = Batch::new();
    let root = Index::new(&context, &store).insert(None, b"entry", b"value", &mut batch).unwrap();
    let root = Index::new(&context, &store).seal(&[root], &mut batch).unwrap()[0];
    publisher.prepare(vec![Some(root)], batch).unwrap();
    publisher.publish().unwrap();
    let view = discover(&context, &store, &[]).unwrap();
    let anchors = view.anchors();
    let expected = publisher.prepare(vec![Some(root)], Batch::new()).unwrap();
    store.hide(&root.page.path());
    assert!(publisher.publish().is_err());
    assert!(publisher.state().has_pending());
    // Discovery checks the control chain only (index pages an unsafe commit shares may be
    // reclaimed by maintenance); the page that has not arrived fails reading the view.
    let lagging = discover(&context, &store, &anchors).unwrap();
    let (_, commit) = &lagging.heads[&publisher.state().writer()];
    assert!(Index::new(&context, &store).get(commit.roots[0], b"entry").is_err());
    assert_eq!(view.heads.len(), 1);
    store.reveal_all();
    publisher.publish().unwrap();
    assert_eq!(publisher.state().head(), Some(&expected));
    discover(&context, &store, &anchors).unwrap();
}

struct FailingJournal {
    memory: MemoryJournal,
    after: usize,
    landed: bool,
}
impl Journal for FailingJournal {
    fn save(&mut self, state: &WriterState) -> Result<()> {
        if self.after > 0 {
            self.after -= 1;
            return self.memory.save(state);
        }
        if self.landed {
            self.memory.save(state)?;
        }
        Err(Error::Store("injected journal failure".into()))
    }
}
#[test]
fn ambiguous_journal_failure_poisoning_requires_reload_at_prepare_and_completion() {
    for after in [0, 1] {
        for landed in [false, true] {
            let context = context();
            let store = memory();
            let memory = MemoryJournal::default();
            let state = WriterState::new(&context);
            memory.clone().save(&state).unwrap();
            let journal = FailingJournal { memory: memory.clone(), after, landed };
            let mut publisher = Publisher::new(&context, &store, Box::new(journal), state).unwrap();
            let prepared = publisher.prepare(vec![], Batch::new());
            if after == 0 {
                assert!(prepared.is_err());
                assert_eq!(store.list("c/").unwrap().len(), 0);
            } else {
                prepared.unwrap();
                assert!(publisher.publish().is_err());
            }
            assert!(matches!(publisher.prepare(vec![], Batch::new()), Err(Error::StateRequired)));
            assert!(matches!(publisher.publish(), Err(Error::StateRequired)));
            drop(publisher);
            let mut recovered = Publisher::new(&context, &store, Box::new(memory.clone()), memory.load()).unwrap();
            recovered.publish().unwrap();
            if after == 1 || landed {
                assert!(!recovered.state().has_pending());
                discover(&context, &store, &[]).unwrap();
            }
        }
    }
}

#[test]
fn file_journal_is_exclusive_and_recovers_on_a_new_local_store_instance() {
    let context = context();
    let temp = tempfile::tempdir().unwrap();
    let state_path = temp.path().join("device.state");
    let object_path = temp.path().join("vault");
    let store = LocalStore::new(&object_path);
    let (journal, state) = FileJournal::open(&state_path, &context).unwrap();
    assert!(FileJournal::open(&state_path, &context).is_err());
    let mut publisher = Publisher::new(&context, &store, Box::new(journal), state).unwrap();
    let mut batch = Batch::new();
    let root = Index::new(&context, &store).insert(None, b"private filename", b"private contents", &mut batch).unwrap();
    let root = Index::new(&context, &store).seal(&[root], &mut batch).unwrap()[0];
    let head = publisher.prepare(vec![Some(root)], batch).unwrap();
    drop(publisher);
    let state_bytes = std::fs::read(&state_path).unwrap();
    assert!(!state_bytes.windows(16).any(|w| w == b"private filename"));
    assert!(!state_bytes.windows(16).any(|w| w == b"private contents"));
    let store = LocalStore::new(object_path);
    let (journal, state) = FileJournal::open(&state_path, &context).unwrap();
    let mut recovered = Publisher::new(&context, &store, Box::new(journal), state).unwrap();
    recovered.publish().unwrap();
    assert_eq!(recovered.state().head(), Some(&head));
    drop(recovered);
    let (_, state) = FileJournal::open(&state_path, &context).unwrap();
    assert!(!state.has_pending());
    assert_eq!(
        Index::new(&context, &store).get(Some(root), b"private filename").unwrap(),
        Some(b"private contents".to_vec())
    );
    assert_eq!(store.list("c/").unwrap().len(), 2);
}

#[test]
fn many_commits_keep_two_slots_and_cold_inheritance_cost_below_history_scan() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let journal = MemoryJournal::default();
    let mut publisher = Publisher::new(&context, &store, Box::new(journal), WriterState::new(&context)).unwrap();
    publisher.prepare(vec![], Batch::new()).unwrap();
    publisher.publish().unwrap();
    let anchors = discover(&context, &store, &[]).unwrap().anchors();
    for _ in 1..257 {
        publisher.prepare(vec![], Batch::new()).unwrap();
        publisher.publish().unwrap();
    }
    assert_eq!(store.list("c/").unwrap().len(), 2);
    store.reset();
    discover(&context, &store, &anchors).unwrap();
    let counts = store.counts();
    assert_eq!(counts.lists, 1);
    assert!(counts.gets + counts.ranges < 20, "{counts:?}");
    assert_eq!(counts.deletes, 0);
}

#[test]
fn frozen_public_metadata_view_authenticates_without_regenerating_expected_bytes() {
    let (_, keys) = crymovault::header::unlock(
        include_bytes!("../golden/header.bin"),
        &crymovault::Secret::Password("public golden password"),
    )
    .unwrap();
    let context = Context::of(&keys);
    let store = memory();
    for (id, bytes) in
        [(21, include_bytes!("../golden/leaf.bin").as_slice()), (25, include_bytes!("../golden/commit.bin").as_slice())]
    {
        store.put(&Id([id; 16]).object_path("o"), bytes).unwrap();
    }
    for (id, bytes) in
        [(27, include_bytes!("../golden/slot0.bin").as_slice()), (28, include_bytes!("../golden/slot1.bin").as_slice())]
    {
        store.put(&format!("c/{}", Id([id; 16]).encode()), bytes).unwrap();
    }
    let view = discover(&context, &store, &[]).unwrap();
    assert!(view.is_complete(), "{:?}", view.issues());
    let (_, commit) = &view.heads[&Id([3; 16])];
    assert_eq!((commit.seq, commit.maintenance_generation), (1, 0));
    let root = commit.roots.iter().flatten().next().copied();
    assert_eq!(Index::new(&context, &store).get(root, b"fixture").unwrap(), Some(b"value".to_vec()));
    // Another root key cannot read the writer.
    let old = Context::new(Id([2; 16]), zeroize::Zeroizing::new([10; 32]));
    assert!(!discover(&old, &store, &[]).unwrap().is_complete());
}

#[test]
fn conflicting_existing_immutable_bytes_are_never_overwritten() {
    let context = context();
    let store = memory();
    let journal = MemoryJournal::default();
    let mut batch = Batch::new();
    let root = Index::new(&context, &store).insert(None, b"key", b"value", &mut batch).unwrap();
    let root = Index::new(&context, &store).seal(&[root], &mut batch).unwrap()[0];
    let mut publisher = Publisher::new(&context, &store, Box::new(journal), WriterState::new(&context)).unwrap();
    publisher.prepare(vec![Some(root)], batch).unwrap();
    store.put(&root.page.path(), &[99; 4096]).unwrap();
    assert!(publisher.publish().is_err());
    assert!(publisher.state().has_pending());
    assert_eq!(store.get(&root.page.path()).unwrap(), vec![99; 4096]);
    assert!(store.list("c/").unwrap().is_empty());
}

#[test]
fn regression_system_file_does_not_block_healthy_discovery() {
    let context = context();
    let store = memory();
    let mut publisher =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    publisher.prepare(vec![], Batch::new()).unwrap();
    publisher.publish().unwrap();
    store.put("c/.DS_Store", b"external system file").unwrap();
    let view = discover(&context, &store, &[]).unwrap();
    assert_eq!(view.heads.len(), 1);
    assert!(view.is_complete());
    assert_eq!(view.foreign_objects, 1);
}

#[test]
fn regression_half_published_writer_does_not_block_healthy_discovery() {
    let context = context();
    let store = Arc::new(memory());
    let mut healthy =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    healthy.prepare(vec![], Batch::new()).unwrap();
    healthy.publish().unwrap();
    let healthy_id = healthy.state().writer();
    // The commit page, its barrier and the first slot land, the second slot is lost.
    let fault = FaultStore::new(store.clone(), 3);
    let mut broken =
        Publisher::new(&context, &fault, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    broken.prepare(vec![], Batch::new()).unwrap();
    assert!(broken.publish().is_err());
    let view = discover(&context, &store, &[]).unwrap();
    assert_eq!(view.heads.len(), 1);
    assert!(view.heads.contains_key(&healthy_id));
    assert!(!view.is_complete());
    assert_eq!(view.issues().len(), 1);
}

#[test]
fn regression_cold_discovery_does_not_fetch_history_paths() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let mut publisher =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    for _ in 0..16 {
        publisher.prepare(vec![], Batch::new()).unwrap();
        publisher.publish().unwrap();
    }
    store.reset();
    assert_eq!(discover(&context, &store, &[]).unwrap().heads.len(), 1);
    assert!(store.counts().gets + store.counts().ranges <= 4, "{:?}", store.counts());
}

#[test]
fn deletion_propagates_separator_growth_without_dropping_subtrees() {
    let context = context();
    let store = memory();
    let index = Index::new(&context, &store);
    // 67 leaves of 3952B, short max keys: root payload is 4023B.
    // Deleting a 2B maximum exposes a 128B predecessor, overflowing that branch.
    let expected: Vec<_> = (1..=67u8)
        .flat_map(|n| {
            [
                (vec![n, 1], vec![1; 1000]),
                (vec![n, 2], vec![2; 1000]),
                ([vec![n, 3], vec![0; 126]].concat(), vec![3; 1000]),
                (vec![n, 4], vec![4; 800]),
            ]
        })
        .collect();
    let old = index
        .build_sorted(expected.clone(), |page| store.create_immutable(&page.reference.path(), &page.bytes))
        .unwrap();
    assert_eq!(old.unwrap().level, 1);
    let mut batch = Batch::new();
    let root = index.remove(old, &[1, 4], &mut batch).unwrap();
    let root = root.map(|root| index.seal(&[root], &mut batch).unwrap()[0]);
    upload(&store, &batch);
    assert_eq!(index.get(root, &[67, 4]).unwrap(), Some(vec![4; 800]));
    let actual = index.scan(root, &[], None, None, 1000).unwrap().records;
    assert_eq!(actual, expected.iter().filter(|(key, _)| key != &[1, 4]).cloned().collect::<Vec<_>>());
    assert_eq!(index.scan(old, &[], None, None, 1000).unwrap().records, expected);
}

#[test]
fn cow_deletion_rebalances_variable_records_preserves_history_and_shrinks_root() {
    let context = context();
    let store = memory();
    let index = Index::new(&context, &store);
    let mut root = None;
    let mut expected = BTreeMap::new();
    let mut snapshots = Vec::new();
    let mut random = 0x5d9e_b345_2867_102fu64;
    for step in 0..2500 {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        let key = ((random >> 16) % 700).to_be_bytes().to_vec();
        let mut batch = Batch::new();
        if random.is_multiple_of(3) {
            let previous = root;
            root = index.remove(root, &key, &mut batch).unwrap();
            if expected.remove(&key).is_none() {
                assert_eq!(root, previous);
                assert!(batch.is_empty());
            }
        } else {
            let value = vec![random as u8; (random % 1025) as usize];
            root = Some(index.insert(root, &key, &value, &mut batch).unwrap());
            expected.insert(key, value);
        }
        root = root.map(|root| index.seal(&[root], &mut batch).unwrap()[0]);
        upload(&store, &batch);
        if step % 250 == 0 {
            let actual = index.scan(root, &[], None, None, 1000).unwrap().records;
            assert_eq!(actual, expected.clone().into_iter().collect::<Vec<_>>());
            snapshots.push((root, expected.clone()));
        }
    }
    for key in expected.keys() {
        let mut batch = Batch::new();
        root = index.remove(root, key, &mut batch).unwrap();
        root = root.map(|root| index.seal(&[root], &mut batch).unwrap()[0]);
        upload(&store, &batch);
    }
    assert_eq!(root, None);
    for (root, snapshot) in snapshots {
        assert_eq!(index.scan(root, &[], None, None, 1000).unwrap().records, snapshot.into_iter().collect::<Vec<_>>());
    }
    assert_eq!(store.list("c/").unwrap().len(), 0);
}

#[test]
fn corrupt_and_missing_known_writer_do_not_erase_anchors_or_hide_healthy_heads() {
    let context = context();
    let store = memory();
    let mut publishers: Vec<_> = (0..2)
        .map(|_| {
            Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap()
        })
        .collect();
    for writer in &mut publishers {
        writer.prepare(vec![], Batch::new()).unwrap();
        writer.publish().unwrap();
    }
    let initial = discover(&context, &store, &[]).unwrap();
    let anchors = initial.anchors();
    let damaged = publishers[0].state().head().unwrap().clone();
    store.tamper(&format!("c/{}", damaged.slots[0].encode()), |bytes| bytes[40] ^= 1);
    publishers[1].prepare(vec![], Batch::new()).unwrap();
    publishers[1].publish().unwrap();
    let partial = discover(&context, &store, &anchors).unwrap();
    assert!(!partial.is_complete());
    assert_eq!(partial.heads.len(), 1);
    assert_eq!(partial.anchors().len(), 2);
    assert_eq!(partial.anchors().iter().find(|anchor| anchor.head.writer == damaged.writer).unwrap().head, damaged);
    for slot in damaged.slots {
        store.delete(&format!("c/{}", slot.encode())).unwrap();
    }
    let missing = discover(&context, &store, &partial.anchors()).unwrap();
    assert!(!missing.is_complete());
    assert_eq!(missing.heads.len(), 1);
    assert_eq!(missing.anchors().len(), 2);
}

#[test]
fn visible_conflicting_versions_are_authenticated_and_only_their_writer_is_isolated() {
    let context = context();
    let store = memory();
    let journal = MemoryJournal::default();
    let mut first = Publisher::new(&context, &store, Box::new(journal.clone()), WriterState::new(&context)).unwrap();
    first.prepare(vec![], Batch::new()).unwrap();
    first.publish().unwrap();
    let clone = journal.load();
    let initial = store.snapshot();
    first.prepare(vec![], Batch::new()).unwrap();
    let fork = first.publish().unwrap().unwrap();
    let slot = format!("c/{}", fork.slots[1].encode());
    let fork_bytes = store.get(&slot).unwrap();
    store.restore(initial);
    let mut second = Publisher::new(&context, &store, Box::new(MemoryJournal::default()), clone).unwrap();
    second.prepare(vec![None], Batch::new()).unwrap();
    second.publish().unwrap();
    store.put(&(slot + " (conflicted copy)"), &fork_bytes).unwrap();
    let mut healthy =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    healthy.prepare(vec![], Batch::new()).unwrap();
    healthy.publish().unwrap();
    let partial = discover(&context, &store, &[]).unwrap();
    assert!(!partial.is_complete());
    assert_eq!(partial.heads.len(), 1);
    assert!(partial.heads.contains_key(&healthy.state().writer()));
    assert_eq!(partial.issues()[0].writer, Some(first.state().writer()));
    store.put("c/unmapped-control-file", b"opaque").unwrap();
    let view = discover(&context, &store, &[]).unwrap();
    assert_eq!(view.foreign_objects, 1);
    assert_eq!(view.issues().len(), 1, "only the forked writer is an issue");
}

#[test]
fn homepage_prefetch_really_overlaps_leaf_requests() {
    use std::sync::{
        Condvar,
        atomic::{AtomicUsize, Ordering},
    };
    struct OverlapStore {
        inner: MemStore,
        leaves: Vec<String>,
        arrived: Mutex<usize>,
        ready: Condvar,
        peak: AtomicUsize,
    }
    impl ObjectStore for OverlapStore {
        fn get(&self, path: &str) -> Result<Vec<u8>> {
            self.inner.get(path)
        }
        fn get_range(&self, path: &str, start: u64, len: u64) -> Result<Vec<u8>> {
            if self.leaves.iter().any(|leaf| leaf == path) {
                let mut arrived = self.arrived.lock().unwrap();
                *arrived += 1;
                self.peak.fetch_max(*arrived, Ordering::SeqCst);
                self.ready.notify_all();
                let (arrived, _) = self.ready.wait_timeout_while(arrived, Duration::from_secs(2), |n| *n < 2).unwrap();
                assert_eq!(*arrived, 2, "leaf requests were serialized");
            }
            self.inner.get_range(path, start, len)
        }
        fn put(&self, path: &str, bytes: &[u8]) -> Result<()> {
            self.inner.put(path, bytes)
        }
        fn list(&self, prefix: &str) -> Result<Vec<crymovault::store::ObjectInfo>> {
            self.inner.list(prefix)
        }
        fn delete(&self, path: &str) -> Result<()> {
            self.inner.delete(path)
        }
    }
    let context = context();
    let inner = memory();
    let mut emitted = Vec::new();
    let root = Index::new(&context, &inner)
        .build_sorted((0..3000u64).map(|n| (n.to_be_bytes().to_vec(), vec![0; 32])), |page| {
            emitted.push(page.reference.path());
            inner.create_immutable(&page.reference.path(), &page.bytes)
        })
        .unwrap();
    let store = OverlapStore {
        inner,
        leaves: emitted[..2].to_vec(),
        arrived: Mutex::new(0),
        ready: Condvar::new(),
        peak: AtomicUsize::new(0),
    };
    // A page of 1,000 records spans the first two leaves (a 32 KiB leaf holds about 740 here).
    let page = Index::new(&context, &store).scan(root, &[], None, None, 1000).unwrap();
    assert_eq!(page.records.len(), 1000);
    assert_eq!(store.peak.load(Ordering::SeqCst), 2);
}

#[test]
fn control_aliases_cannot_supply_path_components() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let mut writer =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    writer.prepare(vec![], Batch::new()).unwrap();
    writer.publish().unwrap();
    let slot = writer.state().head().unwrap().slots[0];
    let bytes = store.get(&format!("c/{}", slot.encode())).unwrap();
    store.put(&format!("c/{}/../../../canary", slot.encode()), &bytes).unwrap();
    store.reset();
    let view = discover(&context, &store, &[]).unwrap();
    // A slot is a file directly in c/; nothing in a subfolder can be one, so it is never read.
    assert!(view.is_complete());
    assert_eq!(view.heads.len(), 1);
    assert_eq!(view.foreign_objects, 1);
    assert_eq!(store.counts().ranges, 3, "unsafe alias must be rejected before object I/O");
}

#[test]
fn platform_and_nas_files_in_the_control_area_are_foreign_and_never_read() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let mut writer =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    writer.prepare(vec![], Batch::new()).unwrap();
    writer.publish().unwrap();
    let slot = writer.state().head().unwrap().slots[0].encode();
    let junk = [
        "c/.DS_Store".to_string(),
        "c/Thumbs.db".to_string(),
        format!("c/._{slot}"),
        "c/@eaDir/x/SYNOINDEX_MEDIA_INFO".to_string(),
        "c/#recycle/old".to_string(),
        "c/Icon\r".to_string(),
    ];
    for path in &junk {
        store.put(path, b"platform file").unwrap();
    }
    store.reset();
    let view = discover(&context, &store, &[]).unwrap();
    assert!(view.is_complete(), "{:?}", view.issues());
    assert_eq!(view.heads.len(), 1);
    assert_eq!(view.foreign_objects, junk.len());
    assert_eq!(store.counts().ranges, 3, "only the two slots and the commit are read");
    // A name that claims a slot ID is a slot version and must authenticate.
    store.put(&format!("c/{slot} (copy)"), b"not a slot").unwrap();
    assert!(!discover(&context, &store, &[]).unwrap().is_complete());
}

#[test]
fn publication_costs_one_commit_page_and_one_slot_at_any_history_length() {
    let context = context();
    let store = CountingStore::new(memory(), Duration::ZERO);
    let mut writer =
        Publisher::new(&context, &store, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    let commits = 1000u64;
    for seq in 1..=commits {
        store.reset();
        writer.prepare(vec![], Batch::new()).unwrap();
        writer.publish().unwrap();
        let counts = store.counts();
        // The commit page, then one slot (two on the first commit).
        let slots = if seq == 1 { 2 } else { 1 };
        assert_eq!(counts.puts, 1 + slots, "commit {seq}");
        // Both slots checked before advancing, then the written slots read back.
        assert_eq!(counts.gets + counts.ranges, 2 + slots, "commit {seq}: {counts:?}");
    }
    let objects = store.list("o/").unwrap().len() as u64;
    assert_eq!(objects, commits, "one metadata object per empty commit");
}

#[test]
fn edits_stay_drafts_until_sealed_and_only_the_final_tree_is_encrypted() {
    let context = context();
    let base = memory();
    let index = Index::new(&context, &base);
    let mut batch = Batch::new();
    let mut root = None;
    let mut expected = BTreeMap::new();
    for n in 0..3000u64 {
        let key = ((n * 7919) % 3001).to_be_bytes().to_vec();
        root = Some(index.insert(root, &key, &[n as u8; 40], &mut batch).unwrap());
        expected.insert(key, vec![n as u8; 40]);
        if n % 3 == 0 {
            let gone = ((n * 104_729) % 3001).to_be_bytes().to_vec();
            root = index.remove(root, &gone, &mut batch).unwrap();
            expected.remove(&gone);
        }
    }
    assert_eq!(batch.len(), 0, "nothing is encrypted while editing");
    assert!(batch.drafts() > 0);
    let mut publisher =
        Publisher::new(&context, &base, Box::new(MemoryJournal::default()), WriterState::new(&context)).unwrap();
    assert!(publisher.prepare(vec![root], batch.clone()).is_err(), "unsealed drafts are never published");
    let sealed = index.seal(&[root.unwrap()], &mut batch).unwrap()[0];
    assert_eq!(batch.drafts(), 0);
    // Exactly the final tree: a store with only these pages lists every record.
    let fresh = memory();
    upload(&fresh, &batch);
    let all = Index::new(&context, &fresh).scan(Some(sealed), &[], None, None, 1000).unwrap();
    let mut records = all.records;
    let mut cursor = all.next;
    while let Some(next) = cursor {
        let page = Index::new(&context, &fresh).scan(Some(sealed), &[], None, Some(&next), 1000).unwrap();
        records.extend(page.records);
        cursor = page.next;
    }
    assert_eq!(records, expected.into_iter().collect::<Vec<_>>());
    let leaves_lower_bound = records.len() * 46 / 4043;
    assert!(batch.len() < leaves_lower_bound * 3, "{} pages for {} records", batch.len(), records.len());
}
