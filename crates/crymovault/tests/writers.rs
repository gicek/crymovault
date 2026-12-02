//! Several writers (docs/FORMAT.md, views and merging).

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use crymovault::{Access, DeviceState, MemoryState, Vault};
use crymovault::{CountingStore, Id, KdfParams, ManualClock, MemStore, ObjectStore, Secret, Upload, VaultConfig};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}

/// One device: its state and how to open the vault there.
struct Device {
    store: Arc<dyn ObjectStore>,
    state: Arc<MemoryState>,
    clock: Arc<ManualClock>,
}
impl Device {
    fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self { store, state: MemoryState::new(), clock: clock() }
    }
    fn create(store: Arc<dyn ObjectStore>) -> Self {
        let device = Self::new(store);
        Vault::prepare_create(device.store.clone(), PW, config())
            .unwrap()
            .publish(device.clock.clone(), device.state.clone(), DeviceState::new())
            .unwrap();
        device
    }
    fn open(&self) -> Vault {
        let saved = self.state.saved().unwrap_or_default();
        Vault::unlock(
            self.store.clone(),
            self.clock.clone(),
            &Secret::Password(PW),
            config(),
            self.state.clone(),
            saved,
            Access::Write,
        )
        .unwrap()
    }
    fn reader(&self) -> Vault {
        Vault::unlock(
            self.store.clone(),
            self.clock.clone(),
            &Secret::Password(PW),
            config(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Read,
        )
        .unwrap()
    }
}

fn names(vault: &Vault, dir: Id) -> Vec<String> {
    vault.list(dir).unwrap().into_iter().map(|l| l.name).collect()
}
fn read(vault: &Vault, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    vault.open_file(vault.resolve(path).unwrap()).unwrap().read_to_end(&mut out).unwrap();
    out
}
/// Every path below `dir` with its kind, depth first, as one comparable listing.
fn tree(vault: &Vault) -> Vec<String> {
    fn walk(vault: &Vault, dir: Id, prefix: &str, out: &mut Vec<String>) {
        for item in vault.list(dir).unwrap() {
            let path = format!("{prefix}/{}", item.name);
            match item.kind {
                crymovault::Kind::Dir => {
                    out.push(format!("{path}/"));
                    walk(vault, item.id, &path, out);
                }
                crymovault::Kind::File => out.push(format!("{path} {}", item.size)),
                crymovault::Kind::Symlink => out.push(format!("{path} -> {}", vault.read_link(item.id).unwrap())),
                other => out.push(format!("{path} {other:?}")),
            }
        }
    }
    let mut out = Vec::new();
    walk(vault, Id::ROOT, "", &mut out);
    out
}

#[test]
fn a_second_device_writes_and_both_see_each_other() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    a.open().put_file(Id::ROOT, "from a", 1, &b"a"[..]).unwrap();
    let mut vault_b = b.open();
    assert!(vault_b.can_write());
    assert_eq!(names(&vault_b, Id::ROOT), ["from a"]);
    vault_b.put_file(Id::ROOT, "from b", 1, &b"b"[..]).unwrap();
    assert_eq!(names(&a.open(), Id::ROOT), ["from a", "from b"]);
    assert_eq!(names(&a.reader(), Id::ROOT), ["from a", "from b"]);
}

#[test]
fn concurrent_changes_on_two_devices_merge_the_same_way_everywhere() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    {
        let mut vault = a.open();
        let docs = vault.mkdir(Id::ROOT, "Docs").unwrap();
        vault.put_file(docs, "plan.txt", 1, &b"0"[..]).unwrap();
    }
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    // Both change things without seeing each other.
    let docs = vault_a.resolve("Docs").unwrap();
    vault_a.put_file(docs, "only a", 1, &b"a"[..]).unwrap();
    vault_a.rename(vault_a.resolve("Docs/plan.txt").unwrap(), Id::ROOT, "plan.txt").unwrap();
    vault_b.mkdir(Id::ROOT, "Photos").unwrap();
    vault_b.put_file(vault_b.resolve("Docs").unwrap(), "only b", 1, &b"b"[..]).unwrap();
    // A reader merges both views in memory; each writer merges on its next open.
    let expected = vec![
        "/Docs/".to_string(),
        "/Docs/only a 1".to_string(),
        "/Docs/only b 1".to_string(),
        "/Photos/".to_string(),
        "/plan.txt 1".to_string(),
    ];
    assert_eq!(tree(&a.reader()), expected);
    assert_eq!(tree(&a.open()), expected);
    assert_eq!(tree(&b.open()), expected);
    // Once a writer publishes the merge, there is one maximal view again.
    let mut vault = b.open();
    vault.mkdir(Id::ROOT, "after").unwrap();
    assert_eq!(tree(&a.reader()).len(), expected.len() + 1);
}

#[test]
fn a_deleted_folder_reappears_with_what_another_device_added_to_it() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    {
        let mut vault = a.open();
        let trip = vault.mkdir(Id::ROOT, "Trip").unwrap();
        vault.put_file(trip, "old.jpg", 3, &b"old"[..]).unwrap();
        vault.put_file(trip, "kept.jpg", 4, &b"kept"[..]).unwrap();
    }
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    vault_a.remove(vault_a.resolve("Trip").unwrap()).unwrap();
    vault_b.put_file(vault_b.resolve("Trip").unwrap(), "new.jpg", 3, &b"new"[..]).unwrap();
    vault_b.put_file(vault_b.resolve("Trip").unwrap(), "kept.jpg", 7, &b"changed"[..]).unwrap();
    for vault in [a.reader(), a.open(), b.open()] {
        assert_eq!(names(&vault, Id::ROOT), ["Trip"]);
        assert_eq!(names(&vault, vault.resolve("Trip").unwrap()), ["kept.jpg", "new.jpg"], "old.jpg stays deleted");
        assert_eq!(read(&vault, "Trip/kept.jpg"), b"changed");
    }
    // Deleting what is left removes the folder again.
    let mut vault = a.open();
    vault.remove(vault.resolve("Trip").unwrap()).unwrap();
    assert!(names(&b.open(), Id::ROOT).is_empty());
    assert!(names(&a.reader(), Id::ROOT).is_empty());
}

#[test]
fn moves_that_would_form_a_cycle_keep_the_earlier_one() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    {
        let mut vault = a.open();
        vault.mkdir(Id::ROOT, "X").unwrap();
        vault.mkdir(Id::ROOT, "Y").unwrap();
    }
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    // A moves X into Y first; B, unaware, moves Y into X later.
    vault_a.rename(vault_a.resolve("X").unwrap(), vault_a.resolve("Y").unwrap(), "X").unwrap();
    b.clock.advance(10);
    vault_b.rename(vault_b.resolve("Y").unwrap(), vault_b.resolve("X").unwrap(), "Y").unwrap();
    for vault in [a.reader(), a.open(), b.open()] {
        assert_eq!(tree(&vault), ["/Y/", "/Y/X/"], "the later move is rejected: Y stays at the root");
    }
}

#[test]
fn concurrent_versions_of_a_file_become_conflict_copies_and_settle_on_change() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    a.open().put_file(Id::ROOT, "notes.txt", 1, &b"0"[..]).unwrap();
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    vault_a.put_file(Id::ROOT, "notes.txt", 1, &b"A"[..]).unwrap();
    b.clock.advance(10);
    vault_b.put_file(Id::ROOT, "notes.txt", 1, &b"B"[..]).unwrap();
    let vault = a.reader();
    let listed = names(&vault, Id::ROOT);
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(read(&vault, "notes.txt"), b"B", "the newest version keeps the name");
    let copy = listed.iter().find(|name| name.contains("(conflict ")).unwrap().clone();
    assert_eq!(read(&vault, &copy), b"A");
    // Renaming the copy makes it a file of its own; the conflict is gone everywhere.
    let mut vault = a.open();
    vault.rename(vault.resolve(&copy).unwrap(), Id::ROOT, "notes from a.txt").unwrap();
    for vault in [a.reader(), b.open()] {
        assert_eq!(names(&vault, Id::ROOT), ["notes from a.txt", "notes.txt"]);
        assert_eq!(read(&vault, "notes from a.txt"), b"A");
        assert_eq!(read(&vault, "notes.txt"), b"B");
    }
}

/// Two devices write `notes.txt` in `dir` concurrently: a file shown with a conflict copy.
fn conflicted_in_dir() -> (Arc<dyn ObjectStore>, Device, Device, Id) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    let dir = {
        let mut vault = a.open();
        let dir = vault.mkdir(Id::ROOT, "dir").unwrap();
        vault.put_file(dir, "notes.txt", 1, &b"0"[..]).unwrap();
        vault.put_file(dir, "other.txt", 1, &b"o"[..]).unwrap();
        dir
    };
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    vault_a.put_file(dir, "notes.txt", 1, &b"A"[..]).unwrap();
    b.clock.advance(10);
    vault_b.put_file(dir, "notes.txt", 1, &b"B"[..]).unwrap();
    assert_eq!(names(&a.reader(), dir).len(), 3, "a conflict copy is shown");
    (store, a, b, dir)
}

#[test]
fn removing_a_directory_with_a_conflicted_file_leaves_nothing_behind() {
    let (_store, a, b, dir) = conflicted_in_dir();
    let mut vault = a.open();
    vault.remove_many(&[dir]).unwrap();
    for vault in [a.reader(), b.open()] {
        assert!(names(&vault, Id::ROOT).is_empty(), "{:?}", names(&vault, Id::ROOT));
        assert!(vault.resolve("dir").is_err());
    }
    // The same with the directory and every name in it chosen, as a mount's `rm -rf` does.
    let (_store, a, _b, dir) = conflicted_in_dir();
    let mut vault = a.open();
    let mut chosen = vec![dir];
    chosen.extend(vault.list(dir).unwrap().into_iter().map(|item| item.id));
    vault.remove_many(&chosen).unwrap();
    assert!(names(&a.reader(), Id::ROOT).is_empty());
}

#[test]
fn removing_every_version_of_a_conflicted_file_removes_it_and_one_keeps_the_other() {
    let (_store, a, _b, dir) = conflicted_in_dir();
    let mut vault = a.open();
    let shown: Vec<Id> = vault
        .list(dir)
        .unwrap()
        .into_iter()
        .filter(|item| item.name.starts_with("notes"))
        .map(|item| item.id)
        .collect();
    assert_eq!(shown.len(), 2);
    vault.remove_many(&shown).unwrap();
    assert_eq!(names(&a.reader(), dir), ["other.txt"]);
    // One version alone: the other stays, under the file's name.
    let (_store, a, _b, dir) = conflicted_in_dir();
    let mut vault = a.open();
    let copy = vault.list(dir).unwrap().into_iter().find(|item| item.name.contains("(conflict ")).unwrap();
    vault.remove(copy.id).unwrap();
    let vault = a.reader();
    assert_eq!(names(&vault, dir), ["notes.txt", "other.txt"]);
    assert_eq!(read(&vault, "dir/notes.txt"), b"B");
}

#[test]
fn same_named_entries_from_two_devices_are_both_listed() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    vault_a.put_file(Id::ROOT, "report.pdf", 1, &b"a"[..]).unwrap();
    b.clock.advance(10);
    vault_b.put_file(Id::ROOT, "report.pdf", 2, &b"bb"[..]).unwrap();
    let vault = a.reader();
    let listed = vault.list(Id::ROOT).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed.iter().filter(|item| item.name == "report.pdf").count(), 1);
    assert_eq!(read(&vault, "report.pdf"), b"bb", "the newest keeps the name");
    // The other is reachable by the name it is listed under, and stat agrees with the listing.
    let other = listed.iter().find(|item| item.name != "report.pdf").unwrap();
    assert_eq!(vault.resolve(&other.name).unwrap(), other.id);
    assert_eq!(vault.stat(other.id).unwrap().name, other.name);
    assert_eq!(read(&vault, &other.name), b"a");
}

#[test]
fn edit_beats_a_concurrent_delete() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    a.open().put_file(Id::ROOT, "draft", 1, &b"0"[..]).unwrap();
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    vault_a.remove(vault_a.resolve("draft").unwrap()).unwrap();
    vault_b.put_file(Id::ROOT, "draft", 1, &b"1"[..]).unwrap();
    for vault in [a.reader(), a.open(), b.open()] {
        assert_eq!(read(&vault, "draft"), b"1");
    }
}

#[test]
fn reading_one_maximal_view_costs_nothing_extra_and_a_merge_costs_what_changed() {
    let inner = Arc::new(MemStore::new(clock()));
    let counting = Arc::new(CountingStore::new(inner.clone(), Duration::ZERO));
    let store: Arc<dyn ObjectStore> = counting.clone();
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    {
        let mut vault = a.open();
        let dir = vault.mkdir(Id::ROOT, "big").unwrap();
        for chunk in 0..10 {
            let uploads: Vec<Upload> = (0..1000)
                .map(|i| Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: format!("{chunk}-{i:04}"),
                    size: 1,
                    reader: Box::new(&b"x"[..]),
                })
                .collect();
            vault.put_files(dir, uploads).unwrap();
        }
    }
    b.open().mkdir(Id::ROOT, "b adopted a").unwrap();
    counting.reset();
    let single = a.reader();
    let single_reads = counting.counts().gets + counting.counts().ranges;
    assert_eq!(names(&single, Id::ROOT), ["b adopted a", "big"]);
    // Now each writes a little without seeing the other: two maximal views.
    let mut vault_a = a.open();
    let mut vault_b = b.open();
    vault_a.mkdir(Id::ROOT, "a1").unwrap();
    vault_b.mkdir(Id::ROOT, "b1").unwrap();
    counting.reset();
    let merged = a.reader();
    let merged_reads = counting.counts().gets + counting.counts().ranges;
    assert_eq!(names(&merged, Id::ROOT), ["a1", "b adopted a", "b1", "big"]);
    assert!(merged_reads < single_reads + 40, "merge reads {merged_reads} vs single view {single_reads}");
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Every shown node with its kind: (id, is directory).
fn nodes(vault: &Vault) -> Vec<(Id, bool)> {
    fn walk(vault: &Vault, dir: Id, out: &mut Vec<(Id, bool)>) {
        for item in vault.list(dir).unwrap() {
            let is_dir = item.kind == crymovault::Kind::Dir;
            out.push((item.id, is_dir));
            if is_dir {
                walk(vault, item.id, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(vault, Id::ROOT, &mut out);
    out
}

#[test]
fn three_writers_with_random_operations_converge_in_any_merge_order() {
    for seed in 1..=12u64 {
        let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
        let first = Device::create(store.clone());
        let devices = [first, Device::new(store.clone()), Device::new(store.clone())];
        let mut vaults: Vec<Vault> = devices.iter().map(Device::open).collect();
        let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for step in 0..80 {
            let d = random.below(3);
            devices[d].clock.advance(1 + random.below(20) as u64);
            let vault = &mut vaults[d];
            if random.below(4) == 0 {
                vault.refresh().unwrap();
                continue;
            }
            let shown = nodes(vault);
            let dirs: Vec<Id> = [Id::ROOT].into_iter().chain(shown.iter().filter(|n| n.1).map(|n| n.0)).collect();
            let name = format!("n{}", random.below(6));
            let result = match random.below(5) {
                0 => vault.mkdir(dirs[random.below(dirs.len())], &name).map(|_| ()),
                1 | 2 => {
                    let body = format!("{seed}-{step}");
                    vault
                        .put_file(dirs[random.below(dirs.len())], &name, body.len() as u64, body.as_bytes())
                        .map(|_| ())
                }
                3 if !shown.is_empty() => {
                    vault.rename(shown[random.below(shown.len())].0, dirs[random.below(dirs.len())], &name)
                }
                4 if !shown.is_empty() => vault.remove(shown[random.below(shown.len())].0),
                _ => Ok(()),
            };
            match result {
                Ok(()) | Err(crymovault::Error::AlreadyExists(_)) | Err(crymovault::Error::InvalidName(_)) => {}
                Err(error) => panic!("seed {seed} step {step}: {error:?}"),
            }
        }
        // Every device, in its own order, merges the others; so does a reader.
        for vault in vaults.iter_mut() {
            vault.refresh().unwrap();
        }
        let expected = tree(&devices[0].reader());
        for (d, vault) in vaults.iter().enumerate() {
            assert_eq!(tree(vault), expected, "seed {seed}: device {d} after merging");
            // Content reads back from every view.
            for (id, is_dir) in nodes(vault) {
                if !is_dir {
                    let mut out = Vec::new();
                    vault.open_file(id).unwrap().read_to_end(&mut out).unwrap();
                }
            }
        }
        // Publishing the merge keeps it: one device writes, the others adopt it.
        vaults[1].mkdir(Id::ROOT, "final").unwrap();
        let mut expected = expected;
        expected.push("/final/".into());
        expected.sort();
        for (d, vault) in vaults.iter_mut().enumerate() {
            vault.refresh().unwrap();
            let mut actual = tree(vault);
            actual.sort();
            assert_eq!(actual, expected, "seed {seed}: device {d} after the merge is published");
        }
    }
}

#[test]
fn a_file_many_writers_changed_outgrows_one_index_value_and_still_merges() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let first = Device::create(store.clone());
    first.open().put_file(Id::ROOT, "shared.txt", 1, &b"0"[..]).unwrap();
    // Sixty devices each write the file in turn: its version vector names all of them.
    for n in 0..60u64 {
        let device = Device::new(store.clone());
        device.clock.advance(n * 10);
        let body = format!("{n}");
        device.open().put_file(Id::ROOT, "shared.txt", body.len() as u64, body.as_bytes()).unwrap();
    }
    // Then three of the old ones change it concurrently: three versions, each with that vector.
    let (a, b) = (Device::new(store.clone()), Device::new(store.clone()));
    let mut vaults = [first.open(), a.open(), b.open()];
    for (i, vault) in vaults.iter_mut().enumerate() {
        let body = format!("concurrent {i}");
        vault.put_file(Id::ROOT, "shared.txt", body.len() as u64, body.as_bytes()).unwrap();
    }
    let reader = first.reader();
    let listed = names(&reader, Id::ROOT);
    assert_eq!(listed.len(), 3, "{listed:?}");
    for vault in [first.open(), a.open(), b.open()] {
        assert_eq!(tree(&vault), tree(&reader));
    }
    let mut contents: Vec<Vec<u8>> = listed.iter().map(|name| read(&reader, name)).collect();
    contents.sort();
    assert_eq!(contents, [b"concurrent 0".to_vec(), b"concurrent 1".to_vec(), b"concurrent 2".to_vec()]);
}

#[test]
fn symlinks_modes_and_set_times_persist_and_merge_by_newest() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    {
        let mut vault = a.open();
        let script = vault.put_file(Id::ROOT, "run.sh", 2, &b"#!"[..]).unwrap();
        vault
            .set_attrs(&[crymovault::Attrs {
                node: script,
                mode: Some(0o755),
                mtime_ns: None,
                atime_ns: None,
                owner: None,
            }])
            .unwrap();
        vault
            .set_attrs(&[crymovault::Attrs {
                node: script,
                mode: None,
                mtime_ns: Some(1_000_000_000),
                atime_ns: None,
                owner: None,
            }])
            .unwrap();
        let link = vault.symlink(Id::ROOT, "latest", "sessions/active.jsonl").unwrap();
        assert!(vault.symlink(Id::ROOT, "latest", "x").is_err(), "the name is taken");
        assert!(vault.symlink(Id::ROOT, "bad", "").is_err());
        assert!(vault.open_file(link).is_err(), "a symlink has no content");
        assert!(
            vault
                .set_attrs(&[crymovault::Attrs {
                    node: script,
                    mode: Some(0o10000),
                    mtime_ns: None,
                    atime_ns: None,
                    owner: None
                }])
                .is_err()
        );
        // Uploading over a symlink's name does not turn the link into a file.
        assert!(matches!(vault.put_file(Id::ROOT, "latest", 1, &b"x"[..]), Err(crymovault::Error::AlreadyExists(_))));
        assert_eq!(vault.read_link(link).unwrap(), "sessions/active.jsonl");
    }
    let vault = a.reader();
    let listed = vault.list(Id::ROOT).unwrap();
    let link = listed.iter().find(|item| item.name == "latest").unwrap();
    assert_eq!((link.kind, link.size), (crymovault::Kind::Symlink, 21));
    assert_eq!(vault.read_link(link.id).unwrap(), "sessions/active.jsonl");
    let script = listed.iter().find(|item| item.name == "run.sh").unwrap();
    assert_eq!((script.mode, script.mtime_ms), (Some(0o755), 1_000));
    assert!(vault.read_link(script.id).is_err());

    // Two devices chmod without seeing each other: the newer stamp wins everywhere.
    let mut vault_a = a.open();
    let mut vault_b = b.open();
    vault_a
        .set_attrs(&[crymovault::Attrs {
            node: vault_a.resolve("run.sh").unwrap(),
            mode: Some(0o700),
            mtime_ns: None,
            atime_ns: None,
            owner: None,
        }])
        .unwrap();
    b.clock.advance(10);
    vault_b
        .set_attrs(&[crymovault::Attrs {
            node: vault_b.resolve("run.sh").unwrap(),
            mode: Some(0o750),
            mtime_ns: None,
            atime_ns: None,
            owner: None,
        }])
        .unwrap();
    for vault in [a.reader(), a.open(), b.open()] {
        assert_eq!(vault.stat(vault.resolve("run.sh").unwrap()).unwrap().mode, Some(0o750));
    }
    // Writing content after utimes shows the content's time again.
    let mut vault = a.open();
    a.clock.advance(1_000_000);
    vault.put_file(Id::ROOT, "run.sh", 3, &b"#!/"[..]).unwrap();
    let after = vault.stat(vault.resolve("run.sh").unwrap()).unwrap();
    assert!(after.mtime_ms > 1_000);
    assert_eq!(after.mode, Some(0o750), "replacing content keeps the mode");
    vault.remove(vault.resolve("latest").unwrap()).unwrap();
    assert_eq!(names(&b.open(), Id::ROOT), ["run.sh"]);
}

#[test]
fn replace_deletes_the_target_and_moves_in_one_step() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let mut vault = a.open();
    let settings = vault.mkdir(Id::ROOT, "settings").unwrap();
    vault.put_file(settings, "app.json", 3, &b"one"[..]).unwrap();
    let tmp = vault.put_file(settings, "app.json.tmp", 3, &b"two"[..]).unwrap();
    assert!(matches!(vault.rename(tmp, settings, "app.json"), Err(crymovault::Error::AlreadyExists(_))));
    vault.replace(tmp, settings, "app.json").unwrap();
    assert_eq!(names(&vault, settings), ["app.json"]);
    assert_eq!(read(&a.reader(), "settings/app.json"), b"two");

    // A file never replaces a directory, nor a directory a file or a non-empty directory.
    let full = vault.mkdir(Id::ROOT, "full").unwrap();
    vault.put_file(full, "x", 1, &b"x"[..]).unwrap();
    let empty = vault.mkdir(Id::ROOT, "empty").unwrap();
    let file = vault.resolve("settings/app.json").unwrap();
    assert!(vault.replace(file, Id::ROOT, "full").is_err());
    assert!(vault.replace(empty, settings, "app.json").is_err());
    assert!(vault.replace(empty, Id::ROOT, "full").is_err());
    let other = vault.mkdir(Id::ROOT, "other").unwrap();
    vault.replace(other, Id::ROOT, "empty").unwrap();
    assert_eq!(names(&vault, Id::ROOT), ["empty", "full", "settings"]);
    let link = vault.symlink(Id::ROOT, "link", "full/x").unwrap();
    vault.replace(link, settings, "app.json").unwrap();
    let reader = a.reader();
    assert_eq!(reader.read_link(reader.resolve("settings/app.json").unwrap()).unwrap(), "full/x");
}

#[test]
fn replacing_a_conflicted_file_keeps_its_other_version_as_a_copy() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let b = Device::new(store.clone());
    a.open().put_file(Id::ROOT, "notes.txt", 1, &b"0"[..]).unwrap();
    let mut vault_b = b.open();
    let mut vault_a = a.open();
    vault_a.put_file(Id::ROOT, "notes.txt", 1, &b"A"[..]).unwrap();
    b.clock.advance(10);
    vault_b.put_file(Id::ROOT, "notes.txt", 1, &b"B"[..]).unwrap();
    let mut vault = a.open();
    let new = vault.put_file(Id::ROOT, "notes.tmp", 1, &b"N"[..]).unwrap();
    vault.replace(new, Id::ROOT, "notes.txt").unwrap();
    let reader = a.reader();
    let listed = names(&reader, Id::ROOT);
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(read(&reader, "notes.txt"), b"N");
    let copy = listed.iter().find(|name| name.contains("(conflict ")).unwrap();
    assert_eq!(read(&reader, copy), b"A");
}

#[test]
fn attributes_of_many_entries_are_set_in_few_commits() {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let a = Device::create(store.clone());
    let mut vault = a.open();
    let uploads: Vec<Upload> = (0..600)
        .map(|n| Upload {
            thumbnail: None,
            attrs: crymovault::UploadAttrs::default(),
            name: format!("h{n:04}"),
            size: 1,
            reader: Box::new(&b"x"[..]),
        })
        .collect();
    let ids = vault.put_files(Id::ROOT, uploads).unwrap();
    let attrs: Vec<crymovault::Attrs> = ids
        .iter()
        .enumerate()
        .map(|(n, id)| crymovault::Attrs {
            node: *id,
            mode: Some(0o600),
            mtime_ns: Some(n as u64 * 1_000_000_000),
            atime_ns: None,
            owner: None,
        })
        .collect();
    vault.set_attrs(&attrs).unwrap();
    assert!(
        vault
            .set_attrs(&[crymovault::Attrs {
                node: ids[0],
                mode: Some(0o10000),
                mtime_ns: None,
                atime_ns: None,
                owner: None
            }])
            .is_err()
    );
    let reader = a.reader();
    for (n, item) in reader.list(Id::ROOT).unwrap().into_iter().enumerate() {
        assert_eq!((item.mode, item.mtime_ms), (Some(0o600), n as u64 * 1000), "{}", item.name);
    }
}

#[test]
fn a_revision_tells_own_commits_from_another_writers_taken_in() {
    // CrymoMount keeps the places of the vault's entries between batches of deletions while
    // only its own commits changed the view (docs/MOUNT.md, the idle thread).
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let mac = Device::create(store.clone());
    let phone = Device::new(store.clone());
    let mut vault = mac.open();
    let start = vault.revision();
    assert_eq!(vault.revision(), start, "no commit, the same view");
    vault.mkdir(Id::ROOT, "mine").unwrap();
    let own = vault.revision();
    assert_ne!(own, start);
    assert!(own.same_others(&start), "only this device's commit");
    let mut other = phone.open();
    other.mkdir(Id::ROOT, "theirs").unwrap();
    let before = vault.revision();
    vault.refresh().unwrap();
    let after = vault.revision();
    assert_ne!(after, before);
    assert!(!after.same_others(&before), "the view took in the phone's commit");
}

#[test]
fn places_in_one_walk_are_what_listing_every_directory_gives() {
    // Vault::places (one walk of the children index) against a listing per directory, on a
    // vault with nested directories, a conflicted file, same-named entries from two devices,
    // a hard link, a symlink and an upload in progress.
    let (_store, a, b, dir) = conflicted_in_dir();
    {
        let mut vault_b = b.open();
        let mut vault_a = a.open();
        vault_a.put_file(Id::ROOT, "report.pdf", 1, &b"a"[..]).unwrap();
        b.clock.advance(10);
        vault_b.put_file(Id::ROOT, "report.pdf", 2, &b"bb"[..]).unwrap();
    }
    let mut vault = a.open();
    let deep = vault.mkdir(dir, "deep").unwrap();
    let deeper = vault.mkdir(deep, "deeper").unwrap();
    let file = vault.put_file(deeper, "f.bin", 3, &b"xyz"[..]).unwrap();
    vault.link(file, Id::ROOT, "f link").unwrap();
    vault.symlink(deep, "to-f", "deeper/f.bin").unwrap();
    let upload = vault.begin_upload(deep, "big.part", 10).unwrap();
    drop(upload);
    let vault = a.open();

    fn listed(vault: &Vault) -> Vec<(Id, Id, String, String, bool)> {
        fn walk(vault: &Vault, dir: Id, path: &str, out: &mut Vec<(Id, Id, String, String, bool)>) {
            for item in vault.list(dir).unwrap() {
                let child = if path.is_empty() { item.name.clone() } else { format!("{path}/{}", item.name) };
                let is_dir = item.kind == crymovault::Kind::Dir;
                out.push((item.id, dir, item.name.clone(), child.clone(), is_dir));
                if is_dir {
                    walk(vault, item.id, &child, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(vault, Id::ROOT, "", &mut out);
        out.sort();
        out
    }
    let mut placed: Vec<(Id, Id, String, String, bool)> = vault
        .places()
        .unwrap()
        .into_iter()
        .map(|p| (p.id, p.parent, p.name, p.path, p.kind == crymovault::Kind::Dir))
        .collect();
    placed.sort();
    let expected = listed(&vault);
    assert!(expected.len() >= 10, "{expected:?}");
    assert!(expected.iter().any(|(_, _, name, ..)| name.contains("(conflict ")), "a conflict copy is listed");
    assert_eq!(placed, expected);
}
