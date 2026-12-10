#[test]
fn the_manifest_allowance_covers_a_typical_record() {
    let owner = Owner::File {
        entry: Id([1; 16]),
        path: format!("/{}", "p".repeat(99)),
        versions: Versions::from([(Id([2; 16]), 7), (Id([3; 16]), 1)]),
        size: u64::MAX,
    };
    assert!(crate::manifest::record_bound(&owner) as u64 <= MANIFEST_ALLOWANCE);
}
use super::state::SavedChanges;
use super::*;
use crate::meta::{Entry, Place};
use crate::{Fault, FaultStore, KdfParams, ManualClock, MemStore};

const PW: &str = "pw";
/// Small enough that a few hundred entries take several commits (32 KiB pages hold about
/// 300 entries each).
const SMALL_BUDGET: usize = 8;

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
/// [`Vault::unlock`] with a small commit budget, set before the first refresh merges.
fn unlock(store: Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Result<Vault> {
    unlock_with(store, state, SMALL_BUDGET)
}
fn unlock_with(store: Arc<dyn ObjectStore>, state: &Arc<MemoryState>, budget: usize) -> Result<Vault> {
    let saved = state.saved().unwrap_or_default();
    let (body, keyring, bytes) = header::open(store.as_ref(), &Secret::Password(PW))?;
    let mut vault = Vault::open(store, clock(), config(), body, keyring, bytes, state.clone(), saved, Access::Write)?;
    vault.budget = budget;
    vault.refresh()?;
    Ok(vault)
}
fn head(vault: &Vault) -> u64 {
    vault.writer.as_ref().and_then(|slot| slot.state.head()).map_or(0, |head| head.seq)
}
fn uploads(tag: &str, count: usize) -> Vec<Upload<'static>> {
    (0..count)
        .map(|i| Upload {
            thumbnail: None,
            attrs: UploadAttrs::default(),
            name: format!("{tag}{i:04}"),
            size: 1,
            reader: Box::new(&b"x"[..]),
        })
        .collect()
}
fn count(vault: &Vault, dir: Id) -> usize {
    vault.list(dir).unwrap().len()
}

#[test]
fn mkdirs_over_several_commits_publishes_nothing_when_a_name_is_taken() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = unlock(store.clone(), &state).unwrap();
    vault.mkdir(Id::ROOT, "taken").unwrap();
    let before = head(&vault);
    let mut dirs: Vec<(DirParent, String)> =
        (0..2000).map(|n| (DirParent::Existing(Id::ROOT), format!("d{n:04}"))).collect();
    dirs.push((DirParent::Existing(Id::ROOT), "taken".into()));
    assert!(matches!(vault.mkdirs(dirs.clone()), Err(Error::AlreadyExists(_))));
    assert_eq!(head(&vault), before, "nothing published");
    assert_eq!(count(&vault, Id::ROOT), 1);
    // The same names twice in one call, or a parent made later in the call, are refused too.
    assert!(matches!(
        vault.mkdirs(vec![(DirParent::Existing(Id::ROOT), "x".into()), (DirParent::Existing(Id::ROOT), "x".into())]),
        Err(Error::AlreadyExists(_))
    ));
    assert!(matches!(vault.mkdirs(vec![(DirParent::Made(0), "y".into())]), Err(Error::NotFound(_))));
    dirs.pop();
    assert_eq!(vault.mkdirs(dirs).unwrap().len(), 2000);
    assert!(head(&vault) > before + 1, "several commits");
    assert_eq!(count(&vault, Id::ROOT), 2001);
}

#[test]
fn changes_past_the_budget_are_published_in_several_whole_commits() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = unlock(store.clone(), &state).unwrap();
    let before = head(&vault);
    vault.put_files(Id::ROOT, uploads("f", 600)).unwrap();
    assert!(head(&vault) > before + 2, "one upload call, several commits");
    let before = head(&vault);
    let dir = vault.mkdir(Id::ROOT, "d").unwrap();
    for item in vault.list(Id::ROOT).unwrap().into_iter().filter(|item| item.id != dir) {
        vault.rename(item.id, dir, &item.name).unwrap();
    }
    vault.remove(dir).unwrap();
    assert!(head(&vault) > before + 600, "one commit per rename, several for the delete");
    assert_eq!(count(&vault, Id::ROOT), 0);
    assert_eq!(count(&unlock(store, &state).unwrap(), Id::ROOT), 0);
}

#[test]
fn an_interrupted_large_delete_leaves_a_consistent_tree_and_can_finish() {
    let inner = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(inner.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = unlock_with(inner.clone(), &state, 6).unwrap();
    let top = vault.mkdir(Id::ROOT, "top").unwrap();
    let sub = vault.mkdir(top, "sub").unwrap();
    vault.put_files(top, uploads("t", 300)).unwrap();
    vault.put_files(sub, uploads("s", 300)).unwrap();
    drop(vault);
    // Measure the delete's writes on a copy, then lose a write halfway through the real one.
    let copy: Arc<MemStore> = Arc::new(MemStore::new(clock()));
    for (path, bytes) in inner.snapshot() {
        copy.put(&path, &bytes).unwrap();
    }
    let probe_state = MemoryState::new();
    probe_state.save(&state.saved().unwrap()).unwrap();
    let mut probe = unlock_with(copy.clone(), &probe_state, 6).unwrap();
    let start = head(&probe);
    let writes_before = copy.snapshot().len();
    probe.remove(top).unwrap();
    assert!(head(&probe) > start + 2, "the delete takes several commits");
    let writes = copy.snapshot().len() - writes_before;
    let faulty: Arc<dyn ObjectStore> =
        Arc::new(FaultStore::with_fault(inner.clone(), (writes / 2) as u64, Fault::Lost));
    let mut vault = unlock_with(faulty, &state, 6).unwrap();
    assert!(vault.remove(top).is_err());
    drop(vault);
    let mut vault = unlock_with(inner.clone(), &state, 6).unwrap();
    // What is left is a tree: the directories go last, and part of the delete landed.
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1, "the directory itself goes last");
    let left = count(&vault, top) + vault.list(sub).map(|items| items.len()).unwrap_or(0);
    assert!(left < 602, "part of the delete landed: {left}");
    vault.remove(top).unwrap();
    assert_eq!(count(&vault, Id::ROOT), 0);
}

#[test]
fn a_merge_past_the_budget_is_published_in_parts_and_the_other_view_counts_once_whole() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (state_a, state_b) = (MemoryState::new(), MemoryState::new());
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state_a.clone(), DeviceState::new())
        .unwrap();
    let mut a = unlock(store.clone(), &state_a).unwrap();
    let mut b = unlock(store.clone(), &state_b).unwrap();
    a.put_files(Id::ROOT, uploads("a", 300)).unwrap();
    b.put_files(Id::ROOT, uploads("b", 300)).unwrap();
    let b_seq = head(&b);
    let a_seq = head(&a);
    let a_id = a.writer_id().unwrap();
    let b_id = b.writer_id().unwrap();
    drop(a);
    // Reopening A merges B's view: more than one commit's worth, so A publishes it in parts.
    let a = unlock(store.clone(), &state_a).unwrap();
    assert_eq!(count(&a, Id::ROOT), 600);
    assert!(head(&a) > a_seq + 1, "the merge was published in parts");
    assert_eq!(a.view.covers.get(&b_id).map(|c| c.seq), Some(b_seq), "B counts as merged once whole");
    // One maximal view again: A's covers B's newest, and B adopts it.
    let b = unlock(store.clone(), &state_b).unwrap();
    assert_eq!(count(&b, Id::ROOT), 600);
    assert_eq!(b.view.covers.get(&a_id).map(|c| c.seq), Some(head(&a)));
}

#[test]
fn same_named_items_are_listed_under_distinct_names() {
    let value = |hlc: u64, device: u8| ChildValue {
        kind: Kind::File,
        size: 1,
        mtime_ns: 1,
        created_ns: 1,
        stamp: Stamp { hlc, device: Id([device; 16]) },
        incomplete: false,
        mode: None,
        atime_ns: None,
        owner: None,
        rdev: 0,
        alias_of: None,
    };
    // Newest keeps the name; two others from one device are told apart by their IDs.
    let group = [
        (Id([1; 16]), value(5, 7)),
        (Id([2; 16]), value(9, 8)),
        (Id([3; 16]), value(6, 7)),
        (Id([4; 16]), value(1, 9)),
    ];
    let names = Vault::display_names("a.txt", &group);
    assert_eq!(names[1].1, "a.txt");
    assert_eq!(names[0].1, entry::copy_name("a.txt", Id([1; 16])));
    assert_eq!(names[2].1, entry::copy_name("a.txt", Id([3; 16])));
    assert_eq!(names[3].1, entry::copy_name("a.txt", Id([9; 16])), "a device with one duplicate tags it by device");
    let mut distinct: Vec<&String> = names.iter().map(|(_, name)| name).collect();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 4);
    // The same names whatever order the group is read in.
    let mut reversed = group;
    reversed.reverse();
    let mut again = Vault::display_names("a.txt", &reversed);
    again.reverse();
    assert_eq!(again, names);
}

#[test]
fn a_view_whose_member_record_does_not_check_out_is_left_out_not_fatal() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (state_a, state_b) = (MemoryState::new(), MemoryState::new());
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state_a.clone(), DeviceState::new())
        .unwrap();
    let mut a = unlock(store.clone(), &state_a).unwrap();
    a.put_files(Id::ROOT, uploads("a", 2)).unwrap();
    let mut b = unlock(store.clone(), &state_b).unwrap();
    b.put_files(Id::ROOT, uploads("b", 2)).unwrap();
    let b_id = b.writer_id().unwrap();
    // B publishes a commit whose annex is not a member record (a label past its limit).
    let mut view = b.view.clone();
    let index = Index::new(&b.context, b.store.as_ref());
    view.roots.writers = view::writers_root(&index, &mut view, b_id).unwrap();
    let roots = view.roots.seal(&index, &mut view.batch).unwrap();
    let batch = std::mem::take(&mut view.batch);
    b.with_publisher(|publisher| {
        let fields = CommitFields { annex: vec![200], ..CommitFields::default() };
        publisher.prepare_with(roots.to_vec(), fields, batch)?;
        publisher.publish()
    })
    .unwrap();
    let reader = Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Read,
    )
    .unwrap();
    assert!(reader.issues().iter().any(|issue| issue.writer == Some(b_id)
        && matches!(issue.reason, DiscoveryFailure::ViewRejected(crate::ErrorCode::Corrupt))));
    assert!(!reader.is_complete());
    assert_eq!(count(&reader, Id::ROOT), 2, "A's view is still read");
}

#[test]
fn changes_saved_but_never_prepared_are_published_on_the_next_open() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = unlock(store.clone(), &state).unwrap();
    vault.put_files(Id::ROOT, uploads("a", 1)).unwrap();
    // A change is made and its change set saved, then the process stops before preparing
    // the commit: storage has its blocks, nothing else.
    let mut view = vault.view.clone();
    let id = vault.new_entry_id().unwrap();
    let entry =
        Entry::new(id, Kind::Dir, Place { parent: Id::ROOT, name: "made".into(), stamp: vault.stamp().unwrap() }, 1);
    view::apply_local(&vault.index(), &mut view, vec![(None, Record::new(entry))]).unwrap();
    let seq = head(&vault) + 1;
    let saved =
        SavedChanges::seal(&vault.context, vault.writer_id().unwrap(), seq, vault.generation(), &view.local).unwrap();
    vault.save_device(|device| device.changes = Some(saved)).unwrap();
    // While saved, nothing of the change is in plaintext in the device state.
    let mut serialized = Vec::new();
    ciborium::into_writer(&state.saved().unwrap(), &mut serialized).unwrap();
    assert!(!serialized.windows(4).any(|window| window == b"made"));
    drop(vault);
    let vault = unlock(store.clone(), &state).unwrap();
    assert_eq!(head(&vault), seq, "published once");
    assert!(state.saved().unwrap().changes.is_none());
    let names: Vec<String> = vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(names, ["a0000", "made"]);
    // Opening again publishes nothing more.
    let again = unlock(store, &state).unwrap();
    assert_eq!(head(&again), seq);
}

#[test]
fn a_device_state_with_saved_changes_reopens_from_its_file_and_publishes_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.cbor");
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (file, device) = FileState::open(&path).unwrap();
    let (mut vault, _) =
        Vault::prepare_create(store.clone(), PW, config()).unwrap().publish(clock(), file, device).unwrap();
    vault.put_files(Id::ROOT, uploads("a", 1)).unwrap();
    // Changes saved, then the process stops before preparing their commit.
    let mut view = vault.view.clone();
    let entry = Entry::new(
        vault.new_entry_id().unwrap(),
        Kind::Dir,
        Place { parent: Id::ROOT, name: "made".into(), stamp: vault.stamp().unwrap() },
        1,
    );
    view::apply_local(&vault.index(), &mut view, vec![(None, Record::new(entry))]).unwrap();
    let seq = head(&vault) + 1;
    let saved =
        SavedChanges::seal(&vault.context, vault.writer_id().unwrap(), seq, vault.generation(), &view.local).unwrap();
    assert_ne!(saved.sealed.len(), crate::object::PAGE_SIZE);
    vault.save_device(|device| device.changes = Some(saved)).unwrap();
    drop(vault);
    let (file, device) = FileState::open(&path).unwrap();
    assert!(device.changes.is_some());
    let vault = Vault::unlock(store, clock(), &Secret::Password(PW), config(), file, device, Access::Write).unwrap();
    assert_eq!(head(&vault), seq, "published once");
    let names: Vec<String> = vault.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(names, ["a0000", "made"]);
}

#[test]
fn change_sets_round_trip_and_rebasing_twice_publishes_nothing_more() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = unlock(store.clone(), &state).unwrap();
    let mut view = vault.view.clone();
    let base = view.clone();
    // A file with content (segments) and a directory, as one change set.
    vault.put_files(Id::ROOT, uploads("f", 2)).unwrap();
    let local = {
        let file = vault.resolve("f0000").unwrap();
        let record = view::record(&vault.index(), &vault.view, file).unwrap().unwrap();
        let content = record.entry.contents[0].clone();
        let segments = vault.segments(&vault.view, file, &content).unwrap();
        let mut made = record.clone();
        made.entry.contents[0].segments = segments;
        view::apply_local(&vault.index(), &mut view, vec![(None, made)]).unwrap();
        view.local.clone()
    };
    let decoded = view::ChangeSet::decode(&local.encode().unwrap()).unwrap();
    assert_eq!(decoded, local);
    // Rebased onto the base it was made on, then onto the result again: the second time
    // nothing is new.
    let mut once = base.clone();
    view::rebase(&vault.index(), &mut once, &decoded, view::Evidence::Reclaimed(&HashSet::new()), false).unwrap();
    assert!(!once.local.is_empty());
    let mut twice = once.clone();
    twice.local = view::ChangeSet::default();
    view::rebase(&vault.index(), &mut twice, &decoded, view::Evidence::Reclaimed(&HashSet::new()), false).unwrap();
    assert!(twice.local.is_empty(), "already there");
}

/// Every path with its size, for comparing what devices show.
fn tree(vault: &Vault) -> Vec<String> {
    fn walk(vault: &Vault, dir: Id, prefix: &str, out: &mut Vec<String>) {
        for item in vault.list(dir).unwrap() {
            let path = format!("{prefix}/{}", item.name);
            out.push(format!("{path} {:?} {}", item.kind, item.size));
            if item.kind == Kind::Dir {
                walk(vault, item.id, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(vault, Id::ROOT, "", &mut out);
    out
}

#[test]
fn writers_converge_when_merges_are_published_in_parts() {
    for seed in 1..=6u64 {
        let mut random = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut below = |n: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random % n as u64) as usize
        };
        let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
        let states = [MemoryState::new(), MemoryState::new(), MemoryState::new()];
        Vault::prepare_create(store.clone(), PW, config())
            .unwrap()
            .publish(clock(), states[0].clone(), DeviceState::new())
            .unwrap();
        let mut vaults: Vec<Vault> = states.iter().map(|state| unlock(store.clone(), state).unwrap()).collect();
        // Every file name ever uploaded and never deleted must survive the merges.
        for step in 0..24 {
            let d = below(3);
            match below(4) {
                0 => vaults[d] = unlock(store.clone(), &states[d]).unwrap(),
                1 => {
                    let dirs: Vec<Id> = [Id::ROOT]
                        .into_iter()
                        .chain(
                            vaults[d].list(Id::ROOT).unwrap().into_iter().filter(|i| i.kind == Kind::Dir).map(|i| i.id),
                        )
                        .collect();
                    let dir = dirs[below(dirs.len())];
                    let _ = vaults[d].mkdir(Id::ROOT, &format!("dir{}", below(3)));
                    vaults[d].put_files(dir, uploads(&format!("s{seed}-{step}-{d}-"), 20 + below(60))).unwrap();
                }
                2 => {
                    let items = vaults[d].list(Id::ROOT).unwrap();
                    if let Some(item) = items.get(below(items.len().max(1))) {
                        let _ = vaults[d].rename(item.id, Id::ROOT, &format!("moved{}", below(5)));
                    }
                }
                _ => {
                    let items = vaults[d].list(Id::ROOT).unwrap();
                    if let Some(item) = items.get(below(items.len().max(1))) {
                        vaults[d].remove(item.id).unwrap();
                    }
                }
            }
        }
        for (d, state) in states.iter().enumerate() {
            vaults[d] = unlock(store.clone(), state).unwrap();
        }
        let reader = Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap();
        let expected = tree(&reader);
        for (d, vault) in vaults.iter().enumerate() {
            assert_eq!(tree(vault), expected, "seed {seed}: device {d}");
        }
        // Publishing settles on one maximal view that loses nothing.
        vaults[2].mkdir(Id::ROOT, "final").unwrap();
        for (d, state) in states.iter().enumerate() {
            let mut actual = tree(&unlock(store.clone(), state).unwrap());
            actual.retain(|path| !path.starts_with("/final "));
            assert_eq!(actual, expected, "seed {seed}: device {d} after publishing");
        }
    }
}

#[test]
fn records_that_miss_the_state_budget_are_not_kept_and_their_blocks_stay() {
    let store: Arc<dyn ObjectStore> = Arc::new(crate::store::LaggingStore::new(MemStore::new(clock())));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut vault = unlock(store.clone(), &state).unwrap();
    vault.config.register_retired = true;
    let id = vault.put_files(Id::ROOT, uploads("f", 1)).unwrap()[0];
    let blocks = store.list("b/").unwrap().len();
    // Not even the counter fits: the change set is saved alone and the delete goes through.
    vault.state_limit = 0;
    vault.remove(id).unwrap();
    assert!(vault.list(Id::ROOT).unwrap().is_empty());
    let report = vault.retired_report().unwrap();
    assert_eq!((report.registered, report.unrecorded), (0, 0));
    vault.state_limit = MAX_STATE_BYTES;
    assert_eq!(vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter).unwrap().deleted_blocks, 0);
    assert_eq!(store.list("b/").unwrap().len(), blocks, "a block that was not recorded stays");
}
#[test]
fn audit_zero_length_saved_truncation_survives_reopen() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    let (mut vault, _) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let id = vault.put_file(Id::ROOT, "file", 3, &b"old"[..]).unwrap();
    let mut view = vault.view.clone();
    let old = vault.locate(&view, id).unwrap().0;
    let mut next = old.clone();
    let zero = vault.new_content(&old.entry.seen_versions(), 0, 1, vec![]).unwrap();
    vault.note_retired(&mut view, id, &old.entry.contents[0]).unwrap();
    view::unstage_layout(&vault.index(), &mut view, id, &old.entry.contents[0]).unwrap();
    view::stage_layout(&vault.index(), &mut view, id, &zero).unwrap();
    next.entry.contents = vec![zero];
    view::apply_local(&vault.index(), &mut view, vec![(Some(old), next)]).unwrap();
    let saved = SavedChanges::seal(
        &vault.context,
        vault.writer_id().unwrap(),
        head(&vault) + 1,
        vault.generation(),
        &view.local,
    )
    .unwrap();
    vault.save_changes(saved, std::mem::take(&mut view.retiring)).unwrap();
    drop(vault);
    let vault = unlock(store, &state).unwrap();
    assert!(state.saved().unwrap().changes.is_none());
    assert_eq!(vault.stat(id).unwrap().size, 0, "durably saved truncation must replay");
}

#[test]
fn audit_causally_later_rename_survives_clock_skew_merge() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let astate = MemoryState::new();
    let (mut a, _) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), astate, DeviceState::new())
        .unwrap();
    let id = a.put_file(Id::ROOT, "old", 1, &b"x"[..]).unwrap();
    let bstate = MemoryState::new();
    let mut b = Vault::unlock(
        store.clone(),
        Arc::new(ManualClock::new(1_699_999_999_000)),
        &Secret::Password(PW),
        config(),
        bstate,
        DeviceState::new(),
        Access::Write,
    )
    .unwrap();
    let cstate = MemoryState::new();
    let mut c = Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password(PW),
        config(),
        cstate,
        DeviceState::new(),
        Access::Write,
    )
    .unwrap();
    b.rename(id, Id::ROOT, "new").unwrap();
    assert_eq!(b.stat(id).unwrap().name, "new");
    c.mkdir(Id::ROOT, "unrelated").unwrap();
    b.refresh().unwrap();
    assert_eq!(b.stat(id).unwrap().name, "new", "causally later rename cannot lose to its own base");
}
#[test]
fn an_empty_upload_completion_saved_before_prepare_reopens_as_a_readable_file() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    let (mut vault, _) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let allocation = entry::Allocation::for_upload(1, 0).unwrap();
    let id = vault.announce(vault.view.clone(), vec![], &[(Id::ROOT, "empty".into())], None, allocation).unwrap()[0];
    let mut view = vault.view.clone();
    let old = view::record(&vault.index(), &view, id).unwrap().unwrap();
    let mut finished = old.clone();
    finished.entry.contents = vec![vault.new_content(&Versions::new(), 0, 1, vec![]).unwrap()];
    finished.upload = None;
    view.local.completes(id, id);
    view::apply_local(&vault.index(), &mut view, vec![(Some(old), finished)]).unwrap();
    let saved = SavedChanges::seal(
        &vault.context,
        vault.writer_id().unwrap(),
        head(&vault) + 1,
        vault.generation(),
        &view.local,
    )
    .unwrap();
    vault.save_changes(saved, vec![]).unwrap();
    drop(vault);
    let reopened = unlock(store, &state).unwrap();
    assert!(!reopened.list(Id::ROOT).unwrap()[0].incomplete);
    assert!(reopened.open_file(id).unwrap().read_at(0, 1).unwrap().is_empty());
    assert!(state.saved().unwrap().changes.is_none());
}

#[test]
fn exhausted_hlc_is_refused_without_publishing_or_wrapping() {
    let store = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    let (mut vault, _) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    vault.save_device(|device| device.hlc = u64::MAX).unwrap();
    let before = store.snapshot();
    assert!(matches!(vault.mkdir(Id::ROOT, "later"), Err(Error::RequestTooLarge)));
    assert_eq!(store.snapshot(), before);
    assert_eq!(state.saved().unwrap().hlc, u64::MAX);
}
