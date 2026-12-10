//! Moving what a vault shows into a new vault (`crymovault::migrate`).

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use crymovault::migrate::{MigrateOptions, MigrationReport, migrate};
use crymovault::{
    Access, Attrs, DeviceState, Error, Fault, FaultStore, Id, KdfParams, Kind, ManualClock, MemStore, MemoryState,
    ObjectStore, Secret, Upload, UploadAttrs, Vault, VaultConfig,
};

const PW: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn open(store: &Arc<dyn ObjectStore>, state: &Arc<MemoryState>) -> Vault {
    let saved = state.saved().unwrap_or_default();
    Vault::unlock(store.clone(), clock(), &Secret::Password(PW), config(), state.clone(), saved, Access::Write).unwrap()
}
fn create() -> (Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (store, state)
}
fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}
fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut frame = vec![8];
    frame.extend_from_slice(&height.to_be_bytes());
    frame.extend_from_slice(&width.to_be_bytes());
    frame.extend_from_slice(&[1, 1, 0x11, 0]);
    [vec![0xFF, 0xD8], segment(0xC0, &frame), segment(0xDA, &[1, 1, 0, 0, 63, 0]), vec![7; 500], vec![0xFF, 0xD9]]
        .concat()
}
/// One item as a user sees it: kind, bytes or link target, permission bits, owner,
/// modification time, whether it is a hard link, and its thumbnail.
#[derive(Debug, PartialEq, Eq)]
struct Shown {
    kind: Kind,
    body: Vec<u8>,
    mode: Option<u16>,
    owner: Option<(u32, u32)>,
    mtime_ns: u64,
    links: u32,
    thumbnail: Option<Vec<u8>>,
}
fn tree(vault: &Vault) -> BTreeMap<String, Shown> {
    fn walk(vault: &Vault, dir: Id, prefix: &str, out: &mut BTreeMap<String, Shown>) {
        for item in vault.list(dir).unwrap() {
            let path = format!("{prefix}/{}", item.name);
            let mut body = Vec::new();
            match item.kind {
                Kind::File if !item.incomplete => {
                    vault.open_file(item.id).unwrap().read_to_end(&mut body).unwrap();
                }
                Kind::Symlink => body = vault.read_link(item.id).unwrap().into_bytes(),
                _ => {}
            }
            let thumbnail = match item.kind {
                Kind::File if !item.incomplete => vault.thumbnail(item.id).unwrap().map(|(_, bytes)| bytes),
                _ => None,
            };
            // A directory's own time moves with its children; files and links keep theirs.
            let mtime_ns = if item.kind == Kind::Dir && item.mode.is_none() { 0 } else { item.mtime_ns };
            let shown = Shown {
                kind: item.kind,
                body,
                mode: item.mode,
                owner: item.owner,
                mtime_ns,
                links: item.nlink,
                thumbnail,
            };
            out.insert(path.clone(), shown);
            if item.kind == Kind::Dir {
                walk(vault, item.id, &path, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(vault, Id::ROOT, "", &mut out);
    out
}

/// A vault with a bit of everything, and a history the copy should not carry.
fn source() -> (Arc<dyn ObjectStore>, Arc<MemoryState>) {
    let (store, state) = create();
    let mut vault = open(&store, &state);
    let photos = vault.mkdir(Id::ROOT, "photos").unwrap();
    let deep = vault.mkdir(photos, "2024").unwrap();
    let uploads = (0..150u32)
        .map(|i| Upload {
            name: format!("{i:03}.jpg"),
            size: 64,
            reader: Box::new(std::io::repeat(i as u8).take(64)),
            attrs: UploadAttrs {
                mode: Some(0o640),
                mtime_ns: Some(1_600_000_000_000_000_000 + u64::from(i)),
                atime_ns: Some(1_650_000_000_000_000_000),
                owner: Some((501, 20)),
            },
            thumbnail: (i == 3).then(|| jpeg(16, 16)),
        })
        .collect();
    vault.put_files(deep, uploads).unwrap();
    let big = vec![9u8; 3_000_000];
    let movie = vault.put_file(photos, "movie.mkv", big.len() as u64, &big[..]).unwrap();
    vault.put_file(Id::ROOT, "empty", 0, &b""[..]).unwrap();
    vault.symlink(Id::ROOT, "latest", "photos/2024").unwrap();
    vault.mknod(Id::ROOT, "pipe", Kind::Fifo, 0).unwrap();
    vault.link(movie, Id::ROOT, "movie-link.mkv").unwrap();
    let attrs = Attrs { node: photos, mode: Some(0o750), mtime_ns: Some(77), atime_ns: Some(78), owner: Some((1, 2)) };
    vault.set_attrs(&[attrs]).unwrap();
    // History: a deleted folder, a replaced file.
    let old = vault.mkdir(Id::ROOT, "old").unwrap();
    vault.put_file(old, "gone", 5, &b"gone!"[..]).unwrap();
    vault.remove(old).unwrap();
    vault.put_file(Id::ROOT, "empty", 3, &b"now"[..]).unwrap();
    drop(vault);
    (store, state)
}

fn run(source: &Vault, target: &mut Vault, verify: bool) -> crymovault::Result<MigrationReport> {
    migrate(source, target, &MigrateOptions { verify }, &mut |_| {})
}

#[test]
fn a_vault_is_copied_whole_and_its_history_stays_behind() {
    let (store, state) = source();
    let from = open(&store, &state);
    let (target_store, target_state) = create();
    let mut to = open(&target_store, &target_state);
    let mut calls = 0;
    let report = migrate(&from, &mut to, &MigrateOptions { verify: true }, &mut |_| calls += 1).unwrap();
    assert!(calls > 3);
    assert_eq!((report.directories, report.files, report.links, report.hard_links), (2, 152, 2, 1));
    assert_eq!(report.bytes, 150 * 64 + 3_000_000 + 3);
    assert_eq!((report.verified, report.already_there, report.incomplete), (152, 0, 0));
    let expected = tree(&from);
    assert_eq!(expected.len(), 2 + 152 + 2 + 1);
    assert_eq!(tree(&to), expected);
    // What the user sees is all that came along.
    assert_eq!(expected["/photos"].mode, Some(0o750));
    assert_eq!(expected["/photos/2024/003.jpg"].thumbnail.as_ref().map(Vec::len), Some(jpeg(16, 16).len()));
    assert_eq!(expected["/movie-link.mkv"].links, 2);
    assert!(from.deletions().unwrap().deleted >= 2);
    assert_eq!(to.deletions().unwrap().deleted, 0);
    // A new session of the target, and another device, read the same.
    drop(to);
    assert_eq!(tree(&open(&target_store, &target_state)), expected);
    assert_eq!(tree(&open(&target_store, &MemoryState::new())), expected);
    // Running it again copies nothing.
    let mut to = open(&target_store, &target_state);
    let again = run(&from, &mut to, true).unwrap();
    assert_eq!((again.files, again.directories, again.links, again.hard_links), (0, 0, 0, 0));
    assert_eq!(again.already_there, 2 + 152 + 2 + 1);
    assert_eq!(again.verified, 152);
    assert_eq!(tree(&to), expected);
}

#[test]
fn a_migration_that_stops_anywhere_is_finished_by_running_it_again() {
    let (store, state) = source();
    let from = open(&store, &state);
    let expected = tree(&from);
    let mut stopped = 0;
    for fault in (1..400).step_by(7) {
        let (target_store, target_state) = create();
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(target_store.clone(), fault, Fault::Lost));
        let outcome = {
            let mut to = open(&flaky, &target_state);
            run(&from, &mut to, false)
        };
        if outcome.is_ok() {
            break;
        }
        stopped += 1;
        let mut to = open(&target_store, &target_state);
        // An upload cut off leaves an unfinished entry; the next run replaces it.
        let report = run(&from, &mut to, true).unwrap();
        assert!(report.verified == 152, "fault {fault}: {report:?}");
        let shown = tree(&to);
        let differing: Vec<&String> =
            expected.keys().chain(shown.keys()).filter(|path| expected.get(*path) != shown.get(*path)).collect();
        let describe = |path: &String| {
            let brief = |shown: Option<&Shown>| {
                shown.map(|s| (s.kind, s.body.len(), s.mode, s.owner, s.mtime_ns, s.links, s.thumbnail.is_some()))
            };
            format!("{path}: {:?} vs {:?}", brief(expected.get(path)), brief(shown.get(path)))
        };
        assert!(
            differing.is_empty(),
            "fault {fault}: {:?}",
            differing.iter().take(4).map(|p| describe(p)).collect::<Vec<_>>()
        );
        assert!(tree(&open(&target_store, &MemoryState::new())) == expected, "fault {fault}");
    }
    assert!(stopped > 5);
}

#[test]
fn a_target_that_holds_something_else_under_a_name_is_left_alone() {
    let (store, state) = source();
    let from = open(&store, &state);
    let (target_store, target_state) = create();
    let mut to = open(&target_store, &target_state);
    to.put_file(Id::ROOT, "photos", 1, &b"x"[..]).unwrap();
    to.put_file(Id::ROOT, "mine", 4, &b"mine"[..]).unwrap();
    assert!(matches!(run(&from, &mut to, false), Err(Error::AlreadyExists(name)) if name == "photos"));
    // Other content of the target stays: a vault can be copied into a folder of another.
    to.remove(to.resolve("/photos").unwrap()).unwrap();
    run(&from, &mut to, false).unwrap();
    let shown = tree(&to);
    assert_eq!(shown["/mine"].body, b"mine");
    assert_eq!(shown.len(), tree(&from).len() + 1);
}

#[test]
fn existing_files_and_link_targets_must_match_when_resuming() {
    let (store, state) = create();
    let mut from = open(&store, &state);
    let doc = from.put_file(Id::ROOT, "doc", 1, &b"x"[..]).unwrap();
    from.link(doc, Id::ROOT, "alias").unwrap();
    from.symlink(Id::ROOT, "sym", "doc").unwrap();

    let (store, state) = create();
    let mut to = open(&store, &state);
    let other = to.put_file(Id::ROOT, "doc", 2, &b"no"[..]).unwrap();
    assert!(matches!(run(&from, &mut to, false), Err(Error::AlreadyExists(_))));
    assert_eq!(to.open_file(other).unwrap().read_at(0, 2).unwrap(), b"no");
    to.remove(other).unwrap();
    let sym = to.symlink(Id::ROOT, "sym", "other").unwrap();
    assert!(matches!(run(&from, &mut to, false), Err(Error::AlreadyExists(_))));
    assert_eq!(to.read_link(sym).unwrap(), "other");
    to.remove(sym).unwrap();
    let other = to.put_file(Id::ROOT, "other", 1, &b"y"[..]).unwrap();
    let alias = to.link(other, Id::ROOT, "alias").unwrap();
    assert!(matches!(run(&from, &mut to, true), Err(Error::AlreadyExists(_))));
    assert_eq!(to.stat(alias).unwrap().alias_of, Some(other));
}

#[test]
fn conflict_copies_come_along_as_files_and_unfinished_uploads_do_not() {
    let (store, state) = create();
    let phone = MemoryState::new();
    let mut mac = open(&store, &state);
    mac.put_file(Id::ROOT, "doc", 3, &b"one"[..]).unwrap();
    let mut phone_vault = open(&store, &phone);
    // Both replace the file without seeing the other's version.
    phone_vault.put_file(Id::ROOT, "doc", 5, &b"phone"[..]).unwrap();
    mac.put_file(Id::ROOT, "doc", 3, &b"mac"[..]).unwrap();
    phone_vault.begin_upload(Id::ROOT, "unfinished", 4).unwrap();
    drop(phone_vault);
    mac.refresh().unwrap();
    let listed = mac.list(Id::ROOT).unwrap();
    assert_eq!(listed.iter().filter(|item| item.name.starts_with("doc")).count(), 2, "{listed:?}");
    assert!(listed.iter().any(|item| item.incomplete));
    let (target_store, target_state) = create();
    let mut to = open(&target_store, &target_state);
    let report = run(&mac, &mut to, true).unwrap();
    assert_eq!((report.files, report.incomplete), (2, 1));
    let bodies: Vec<Vec<u8>> = tree(&to).into_values().map(|shown| shown.body).collect();
    assert!(bodies.contains(&b"mac".to_vec()) && bodies.contains(&b"phone".to_vec()), "{bodies:?}");
    let names: Vec<String> = to.list(Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    let source_names: Vec<String> =
        listed.iter().filter(|item| !item.incomplete).map(|item| item.name.clone()).collect();
    assert_eq!(names, source_names);
}

#[test]
fn the_save_status_tells_what_still_waits_on_this_device() {
    let (store, state) = create();
    let mut mac = open(&store, &state);
    mac.put_file(Id::ROOT, "a", 1, &b"1"[..]).unwrap();
    assert!(mac.save_status().unwrap().is_saved());
    let phone = MemoryState::new();
    open(&store, &phone).put_file(Id::ROOT, "p", 1, &b"p"[..]).unwrap();
    // The phone's upload is cut off at every point in turn: whenever something of it is
    // left on the device only, the status says so, and a reopened session publishes it.
    let mut waited = 0;
    for fault in 1..40 {
        let attempt = MemoryState::new();
        crymovault::StateFile::save(attempt.as_ref(), &phone.saved().unwrap()).unwrap();
        let flaky: Arc<dyn ObjectStore> = Arc::new(FaultStore::with_fault(store.clone(), fault, Fault::Lost));
        let mut vault = open(&flaky, &attempt);
        if vault.put_file(Id::ROOT, &format!("f{fault}"), 3, &b"off"[..]).is_ok() {
            break;
        }
        let status = vault.save_status().unwrap();
        drop(vault);
        if !status.is_saved() {
            waited += 1;
            assert!(status.pending || status.unconfirmed);
            assert_eq!(status.drafts, 0);
        }
        let reopened = open(&store, &attempt);
        assert!(reopened.save_status().unwrap().is_saved(), "fault {fault}");
    }
    assert!(waited > 3);
}
