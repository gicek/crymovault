use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, KdfParams, ManualClock, MemStore, MemoryState, ObjectStore, Secret, Vault, VaultConfig,
};

use super::{Entry, Fail, Home, Migrate, Registry, Session, SetAttrs, Special, Stage, TimeSet};

const PASSWORD: &str = "pw";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}

struct Env {
    store: Arc<MemStore>,
    state: Arc<MemoryState>,
    cache: std::path::PathBuf,
}

impl Env {
    fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let state = MemoryState::new();
        let store = Arc::new(MemStore::new(clock()));
        let (vault, _) = Vault::prepare_create(store.clone(), PASSWORD, config())
            .unwrap()
            .publish(clock(), state.clone(), DeviceState::new())
            .unwrap();
        let cache = dir.keep().join("cache");
        let session = Session::new(vault, cache.clone()).unwrap();
        drop(session);
        Env { store, state, cache }
    }

    fn open(&self) -> Session {
        self.try_open().unwrap()
    }

    fn try_open(&self) -> Result<Session, Fail> {
        self.try_open_with(self.state.clone())
    }

    fn try_open_with(&self, file: Arc<dyn crymovault::StateFile>) -> Result<Session, Fail> {
        let saved = self.state.saved().unwrap();
        let vault = Vault::unlock(
            self.store.clone() as Arc<dyn ObjectStore>,
            clock(),
            &Secret::Password(PASSWORD),
            config(),
            file,
            saved,
            Access::Write,
        )
        .unwrap();
        Session::new(vault, self.cache.clone())
    }
}

#[test]
fn fsync_then_kill_replays_the_cache_and_publish_lands_in_the_vault() {
    let env = Env::new();
    let mut session = env.open();
    session.create("notes.txt").unwrap();
    session.write("notes.txt", 0, b"hello").unwrap();
    session.save_snapshot().unwrap();
    drop(session);

    let mut session = env.open();
    assert_eq!(session.read("notes.txt", 0, 10).unwrap(), b"hello");
    session.publish().unwrap();
    drop(session);

    let session = env.open();
    assert_eq!(session.read("notes.txt", 0, 10).unwrap(), b"hello");
    assert!(!env.cache.join("cache.snap").exists());
}

#[test]
fn overwrite_rename_replaces_the_file() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("settings").unwrap();
    session.create("settings/app.json").unwrap();
    session.write("settings/app.json", 0, b"one").unwrap();
    session.publish().unwrap();

    session.create("settings/app.json.tmp").unwrap();
    session.write("settings/app.json.tmp", 0, b"two").unwrap();
    session.rename("settings/app.json.tmp", "settings/app.json").unwrap();
    session.publish().unwrap();
    drop(session);

    let session = env.open();
    assert_eq!(session.read("settings/app.json", 0, 10).unwrap(), b"two");
    assert!(session.lookup("settings/app.json.tmp").is_err());
}

#[test]
fn rename_of_a_new_file_is_stored_under_the_final_name() {
    let env = Env::new();
    let mut session = env.open();
    session.create("draft.txt").unwrap();
    session.write("draft.txt", 0, b"draft-before-rename\n").unwrap();
    session.rename("draft.txt", "renamed.txt").unwrap();
    session.unlink("gone.txt").unwrap_err();
    session.create("gone.txt").unwrap();
    session.unlink("gone.txt").unwrap();
    session.mkdir("empty").unwrap();
    session.publish().unwrap();
    drop(session);

    let session = env.open();
    assert_eq!(session.read("renamed.txt", 0, 32).unwrap(), b"draft-before-rename\n");
    assert_eq!(session.list("").unwrap(), vec!["empty".to_string(), "renamed.txt".to_string()]);
    assert!(session.list("empty").unwrap().is_empty());
}

#[test]
fn migration_resumes_verifies_switches_and_rolls_back() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let work = root.path().join("work");
    let vault_dir = root.path().join("vault-id");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::create_dir(source.join("nested")).unwrap();
    fs::write(source.join("nested/a.txt"), b"alpha").unwrap();
    fs::write(source.join("b.txt"), b"beta").unwrap();
    fs::create_dir(source.join("empty")).unwrap();

    let state = MemoryState::new();
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) = Vault::prepare_create(store.clone(), PASSWORD, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let mut job = Migrate::start(&source, &vault_dir, &work).unwrap();
    assert!(!job.import(&mut vault, Some(1)).unwrap());
    drop(job);
    drop(vault);

    let saved = state.saved().unwrap();
    let mut vault = Vault::unlock(
        store.clone() as Arc<dyn ObjectStore>,
        clock(),
        &Secret::Password(PASSWORD),
        config(),
        state.clone(),
        saved,
        Access::Write,
    )
    .unwrap();
    let mut job = Migrate::open(&work, &vault_dir).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    job.switch().unwrap();
    assert!(source.read_dir().unwrap().next().is_none());
    let backup = fs::read_dir(root.path()).unwrap().find_map(|entry| {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        name.contains("crymo-backup").then(|| entry.path())
    });
    let backup = backup.unwrap();
    assert_eq!(fs::read(backup.join("nested/a.txt")).unwrap(), b"alpha");
    job.rollback().unwrap();
    assert_eq!(fs::read(source.join("nested/a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(source.join("b.txt")).unwrap(), b"beta");
}

#[test]
fn migration_stops_on_a_socket() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let work = root.path().join("work");
    let vault_dir = root.path().join("vault-id");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("a.txt"), b"a").unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(source.join("link")).unwrap();
    let state = MemoryState::new();
    let store = Arc::new(MemStore::new(clock()));
    let (mut vault, _) =
        Vault::prepare_create(store, PASSWORD, config()).unwrap().publish(clock(), state, DeviceState::new()).unwrap();
    let mut job = Migrate::start(&source, &vault_dir, &work).unwrap();
    let error = job.import(&mut vault, None).unwrap_err();
    assert_eq!(error.items().unwrap(), ["link"]);
}

#[test]
fn an_eight_mib_tail_is_appended_once_and_the_next_chunk_is_not() {
    let env = Env::new();
    let before = env.store.snapshot();
    let mut session = env.open();
    session.create("video.bin").unwrap();
    let chunk = vec![7u8; 1 << 20];
    for index in 0..7 {
        session.write("video.bin", index * (1 << 20), &chunk).unwrap();
    }
    assert_eq!(env.store.snapshot(), before);
    session.write("video.bin", 7 * (1 << 20), &chunk).unwrap();
    let committed = env.store.snapshot();
    assert!(committed.len() > before.len());
    session.write("video.bin", 8 * (1 << 20), &chunk).unwrap();
    assert_eq!(env.store.snapshot(), committed);
    assert_eq!(session.read("video.bin", (8 << 20) + 10, 1).unwrap(), vec![7]);
    assert_eq!(session.read("video.bin", 0, 4).unwrap(), [7, 7, 7, 7]);
    session.close_file("video.bin").unwrap();
    let sealed = env.store.snapshot();
    for (key, bytes) in &committed {
        if key.starts_with("b/") {
            assert_eq!(sealed.get(key).map(Vec::as_slice), Some(bytes.as_slice()));
        }
    }
    assert!(
        sealed.keys().filter(|key| key.starts_with("b/")).count()
            > committed.keys().filter(|key| key.starts_with("b/")).count()
    );
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("video.bin").unwrap().1, 9 << 20);
    assert_eq!(session.read("video.bin", (8 << 20) + 10, 1).unwrap(), vec![7]);
}

#[test]
fn a_preallocated_hole_is_not_uploaded() {
    let env = Env::new();
    let before = env.store.snapshot();
    let mut session = env.open();
    session.create("video.bin").unwrap();
    session.truncate("video.bin", 9 << 20).unwrap();
    assert_eq!(env.store.snapshot(), before);
    assert_eq!(session.read("video.bin", (9 << 20) - 1, 1).unwrap(), vec![0]);
    let chunk = vec![7u8; 1 << 20];
    session.write("video.bin", 0, &chunk).unwrap();
    assert_eq!(env.store.snapshot(), before);
}

#[test]
fn reopening_after_a_committed_prefix_keeps_the_rest_pending() {
    let env = Env::new();
    let mut session = env.open();
    session.create("video.bin").unwrap();
    let chunk = vec![7u8; 1 << 20];
    for index in 0..8 {
        session.write("video.bin", index * (1 << 20), &chunk).unwrap();
    }
    session.write("video.bin", 8 * (1 << 20), &chunk).unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    let mut session = env.open();
    assert_eq!(session.lookup("video.bin").unwrap().1, 9 << 20);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("video.bin").unwrap().1, 9 << 20);
    assert_eq!(session.read("video.bin", (8 << 20) + 10, 1).unwrap(), vec![7]);
}

fn blocks(store: &MemStore) -> usize {
    store.snapshot().keys().filter(|key| key.starts_with("b/")).count()
}

#[test]
fn a_preallocated_video_is_two_blocks_and_a_flush_does_not_upload_the_hole() {
    let env = Env::new();
    let mut session = env.open();
    session.create("video.bin").unwrap();
    let size = 16_515_010;
    session.truncate("video.bin", size).unwrap();
    let chunk = vec![7u8; 1 << 20];
    let mut offset = 0u64;
    while offset < size {
        let n = chunk.len().min((size - offset) as usize);
        session.write("video.bin", offset, &chunk[..n]).unwrap();
        offset += n as u64;
        if offset == 9 << 20 {
            // The first full block went into the stream (uploaded once the next block
            // opens); a close with the hole still there commits nothing more.
            assert!(blocks(&env.store) <= 1);
            session.close_file("video.bin").unwrap();
            assert!(blocks(&env.store) <= 1);
            assert!(session.streaming("video.bin"));
        }
    }
    session.close_file("video.bin").unwrap();
    assert_eq!(blocks(&env.store), 2);
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("video.bin").unwrap().1, size);
    assert_eq!(session.read("video.bin", size - 1, 1).unwrap(), vec![7]);
}

#[test]
fn a_long_name_preallocated_file_round_trips_every_byte() {
    let env = Env::new();
    let mut session = env.open();
    let name = "Screen Recording 2026-09-29 at 16.58.51.mov";
    session.create(name).unwrap();
    let size = 19_711_968u64;
    session.truncate(name, size).unwrap();
    let mut offset = 0u64;
    while offset < size {
        let n = ((1 << 20) as u64).min(size - offset) as usize;
        let mut chunk = vec![0u8; n];
        for (index, byte) in chunk.iter_mut().enumerate() {
            *byte = ((offset as usize + index) % 251) as u8;
        }
        session.write(name, offset, &chunk).unwrap();
        if offset + n as u64 == 9 << 20 {
            session.close_file(name).unwrap();
        }
        offset += n as u64;
    }
    session.close_file(name).unwrap();
    assert_eq!(blocks(&env.store), 3);
    let got = session.read(name, 0, size).unwrap();
    assert_eq!(got.len() as u64, size);
    assert!(got.iter().enumerate().all(|(index, byte)| *byte == (index % 251) as u8));
}

#[test]
fn appledouble_and_ds_store_names_are_accepted() {
    assert_eq!(crate::clean("._notes").unwrap(), "._notes");
    assert_eq!(crate::clean("history/._h0000").unwrap(), "history/._h0000");
    assert_eq!(crate::clean(".nfs000001").unwrap(), ".nfs000001");
    assert_eq!(crate::clean("a/.DS_Store").unwrap(), "a/.DS_Store");
    assert_eq!(crate::clean("notes.txt").unwrap(), "notes.txt");
}

#[test]
fn ds_store_lives_in_the_mount_only() {
    let env = Env::new();
    let before = blocks(&env.store);
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for path in [".DS_Store", "d/.DS_Store"] {
        session.create(path).unwrap();
        session.write(path, 0, &[0u8; 6148]).unwrap();
        session.close_file(path).unwrap();
    }
    assert_eq!(session.read("d/.DS_Store", 0, 10).unwrap().len(), 10);
    let written = session.attr(".DS_Store").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 10_000, 3_000, 30_000).unwrap(), 0);
    session.save_snapshot().unwrap();
    drop(session);
    let mut session = env.open();
    assert_eq!(session.list("").unwrap(), [".DS_Store", "d"], "still there after a crash");
    session.publish().unwrap();
    assert_eq!(blocks(&env.store), before, "never uploaded");
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["d"]);
    assert!(session.list("d").unwrap().is_empty());
}

pub(super) fn fresh_vault() -> (Vault, Arc<MemStore>) {
    let store = Arc::new(MemStore::new(clock()));
    let (vault, _) = Vault::prepare_create(store.clone(), PASSWORD, config())
        .unwrap()
        .publish(clock(), MemoryState::new(), DeviceState::new())
        .unwrap();
    (vault, store)
}

#[test]
fn an_imported_tree_of_small_files_is_one_block() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir(&vault_dir).unwrap();
    // Shaped like a skill folder: many small files over many nested directories.
    let mut dir = source.clone();
    for depth in 0..10 {
        dir = dir.join(format!("level{depth}"));
        fs::create_dir_all(&dir).unwrap();
        for index in 0..4 {
            fs::write(dir.join(format!("f{index}.md")), format!("depth {depth} file {index}\n")).unwrap();
        }
    }
    let (mut vault, store) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    assert_eq!(blocks(&store), 1, "forty files in ten nested directories share one block");
}

#[test]
fn small_files_of_one_directory_share_a_block() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir_all(source.join("history")).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    for index in 0..200 {
        fs::write(source.join(format!("history/h{index:04}")), format!("entry {index}\n")).unwrap();
    }
    let (mut vault, store) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    assert_eq!(blocks(&store), 1);
}

#[test]
fn finder_metadata_is_left_out_of_the_import() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join(".DS_Store"), b"finder").unwrap();
    fs::write(source.join("._a.txt"), b"apple double").unwrap();
    fs::write(source.join("a.txt"), b"a").unwrap();
    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    let names: Vec<String> = vault.list(crymovault::Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(names, ["._a.txt", "a.txt"], "the sidecar comes along, .DS_Store does not");
    assert_eq!(super::survey(&source).unwrap(), (13, 2));
}

/// Stands in for the mount: copies the backup into the empty mount point, with symlinks,
/// modes and modification times.
pub(super) fn fake_mount(backup: &std::path::Path, target: &std::path::Path) {
    // The switched mount point is read-only; the real mount covers it, this copy cannot.
    fs::set_permissions(target, fs::Permissions::from_mode(0o755)).unwrap();
    for entry in fs::read_dir(backup).unwrap() {
        let entry = entry.unwrap();
        let to = target.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path()).unwrap(), &to).unwrap();
        } else if kind.is_dir() {
            fs::create_dir(&to).unwrap();
            fake_mount(&entry.path(), &to);
            fs::set_permissions(&to, fs::metadata(entry.path()).unwrap().permissions()).unwrap();
        } else {
            fs::copy(entry.path(), &to).unwrap();
        }
        copy_mtime(&entry.path(), &to);
    }
}

fn copy_mtime(from: &std::path::Path, to: &std::path::Path) {
    let meta = fs::symlink_metadata(from).unwrap();
    let time = rustix::fs::Timespec { tv_sec: meta.mtime(), tv_nsec: meta.mtime_nsec() };
    let times = rustix::fs::Timestamps { last_access: time, last_modification: time };
    rustix::fs::utimensat(rustix::fs::CWD, to, &times, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
}

fn find_backup(dir: &std::path::Path) -> std::path::PathBuf {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains("crymo-backup"))
        .unwrap()
}

#[test]
fn the_mount_check_finds_a_difference_and_a_match_deletes_the_backup() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::create_dir(source.join("empty")).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("nested/a.txt"), b"alpha").unwrap();
    fs::write(source.join("b.txt"), b"beta").unwrap();
    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    job.switch().unwrap();
    let backup = find_backup(root.path());

    assert!(matches!(job.verify_mount(), Err(Fail::Io(_)) | Err(Fail::Mismatch)));
    fake_mount(&backup, &source);
    job.verify_mount().unwrap();
    fs::write(source.join("b.txt"), b"bets").unwrap();
    assert!(matches!(job.verify_mount(), Err(Fail::Mismatch)));
    fs::write(source.join("b.txt"), b"beta").unwrap();
    assert!(matches!(job.verify_mount(), Err(Fail::Mismatch)), "same bytes, another time");
    copy_mtime(&backup.join("b.txt"), &source.join("b.txt"));
    fs::remove_dir(source.join("empty")).unwrap();
    assert!(matches!(job.verify_mount(), Err(Fail::Io(_)) | Err(Fail::Mismatch)));
    fs::create_dir(source.join("empty")).unwrap();
    copy_mtime(&backup.join("empty"), &source.join("empty"));

    job.verify_mount().unwrap();
    job.discard_backup().unwrap();
    assert!(!backup.exists());
    job.discard_backup().unwrap();
    assert!(job.rollback().is_err());
}

#[test]
fn the_registry_records_and_forgets_a_directory() {
    let root = tempfile::tempdir().unwrap();
    let home = Home::new(root.path());
    let dir = root.path().join("data");
    assert!(Registry::get(&home, &dir).unwrap().is_none());
    let entry = Entry {
        vault: root.path().join("vault"),
        vault_id: Some("id".into()),
        managed: true,
        not_synced: true,
        empty: false,
        stage: Stage::Migrating,
        export: None,
        export_heads: None,
        retiring: None,
        dir_mode: 0o755,
    };
    Registry::set(&home, &dir, &entry).unwrap();
    assert_eq!(Registry::get(&home, &dir).unwrap().unwrap().stage, Stage::Migrating);
    assert_eq!(Registry::all(&home).unwrap().len(), 1);
    Registry::remove(&home, &dir).unwrap();
    assert!(Registry::get(&home, &dir).unwrap().is_none());
}

#[test]
fn preflight_refuses_before_anything_is_created() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let home = Home::new(&root_path);
    let target = root_path.join("data");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("a.txt"), b"a").unwrap();
    let vaults = root_path.join("vaults");

    super::preflight(&home, &target, &vaults).unwrap();
    assert!(!vaults.exists());
    assert!(super::preflight(&home, &target, &target.join("inside")).is_err());
    assert!(super::preflight(&home, &root_path, &vaults).is_err());
    assert!(super::preflight(&home, &root_path.join(".crymovault/x"), &vaults).is_err());

    let other = root_path.join("data/sub");
    fs::create_dir(&other).unwrap();
    let entry = Entry {
        vault: vaults.join("v"),
        vault_id: None,
        managed: true,
        not_synced: true,
        empty: true,
        stage: Stage::Protected,
        export: None,
        export_heads: None,
        retiring: None,
        dir_mode: 0o755,
    };
    Registry::set(&home, &other, &entry).unwrap();
    assert!(super::preflight(&home, &target, &vaults).is_err());
    Registry::remove(&home, &other).unwrap();

    let _socket = std::os::unix::net::UnixListener::bind(target.join("link")).unwrap();
    let error = super::preflight(&home, &target, &vaults).unwrap_err();
    assert_eq!(error.items().unwrap(), ["link"]);
}

#[test]
fn export_writes_every_file_and_the_check_catches_extras() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("nested").unwrap();
    session.mkdir("empty").unwrap();
    session.create("nested/a.txt").unwrap();
    session.write("nested/a.txt", 0, b"alpha").unwrap();
    session.create("big.bin").unwrap();
    let big: Vec<u8> = (0..3_000_000u32).map(|index| (index % 251) as u8).collect();
    session.write("big.bin", 0, &big).unwrap();
    session.publish().unwrap();

    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    super::export(&session, &dest).unwrap();
    super::verify_export(&session, &dest).unwrap();
    assert_eq!(fs::read(dest.join("nested/a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(dest.join("big.bin")).unwrap(), big);
    assert!(dest.join("empty").is_dir());

    fs::write(dest.join("extra.txt"), b"x").unwrap();
    assert!(matches!(super::verify_export(&session, &dest), Err(Fail::Mismatch)));
    fs::remove_file(dest.join("extra.txt")).unwrap();
    fs::write(dest.join("nested/a.txt"), b"alphb").unwrap();
    assert!(matches!(super::verify_export(&session, &dest), Err(Fail::Mismatch)));
}

#[test]
fn discard_removes_only_a_vault_directory() {
    let root = tempfile::tempdir().unwrap();
    let home = Home::new(root.path());
    let vault = root.path().join("vault");
    fs::create_dir(&vault).unwrap();
    fs::write(vault.join("notes.txt"), b"not a vault").unwrap();
    let (bytes, body, keys, _) = crymovault::header::create(PASSWORD, KdfParams::TEST).unwrap();
    let verifier = crymovault::ObjectVerifier::new(keys);
    let id = body.vault_id.encode();
    let mut entry = Entry {
        vault: vault.clone(),
        vault_id: Some(id.clone()),
        managed: true,
        not_synced: true,
        empty: true,
        stage: Stage::Creating,
        export: None,
        export_heads: None,
        retiring: None,
        dir_mode: 0o755,
    };
    assert!(super::discard(&home, &entry, Some(&verifier)).is_err());
    assert!(vault.join("notes.txt").exists());

    fs::write(vault.join(crymovault::header::FILE_NAME), b"header").unwrap();
    assert!(super::discard(&home, &entry, Some(&verifier)).is_err());
    fs::write(vault.join(crymovault::header::FILE_NAME), bytes).unwrap();
    assert!(super::discard(&home, &entry, Some(&verifier)).is_err());
    assert_eq!(fs::read(vault.join("notes.txt")).unwrap(), b"not a vault");
    fs::remove_file(vault.join("notes.txt")).unwrap();
    fs::create_dir_all(home.work(&id)).unwrap();
    fs::create_dir_all(home.cache(&id)).unwrap();
    fs::write(home.state(&id), b"state").unwrap();
    super::discard(&home, &entry, Some(&verifier)).unwrap();
    assert!(!vault.exists());
    assert!(!home.work(&id).exists());
    assert!(!home.cache(&id).exists());
    assert!(!home.state(&id).exists());
    entry.vault_id = Some("../escape".into());
    assert!(super::discard(&home, &entry, Some(&verifier)).is_err(), "an id that is not one never becomes a path");
    entry.vault_id = None;
    super::discard(&home, &entry, Some(&verifier)).unwrap();
}

#[test]
fn symlinks_modes_and_times_survive_publish_and_reopen() {
    let env = Env::new();
    let mut session = env.open();
    session.create("run.sh").unwrap();
    session.write("run.sh", 0, b"#!/bin/sh\n").unwrap();
    session.chmod("run.sh", 0o755).unwrap();
    session.set_times("run.sh", 1_234_567).unwrap();
    session.symlink("latest", "run.sh").unwrap();
    assert!(session.symlink("latest", "x").is_err());
    assert!(session.read("latest", 0, 1).is_err());
    session.mkdir("private").unwrap();
    session.chmod("private", 0o700).unwrap();
    session.publish().unwrap();
    drop(session);

    let session = env.open();
    let run = session.attr("run.sh").unwrap();
    assert_eq!((run.kind, run.mode, run.mtime_ms), (crymovault::Kind::File, Some(0o755), 1_234_567));
    let link = session.attr("latest").unwrap();
    assert_eq!((link.kind, link.size), (crymovault::Kind::Symlink, 6));
    assert_eq!(session.readlink("latest").unwrap(), "run.sh");
    assert_eq!(session.attr("private").unwrap().mode, Some(0o700));
}

#[test]
fn a_committed_temporary_file_renamed_over_the_old_one_replaces_it() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("settings").unwrap();
    session.create("settings/app.json").unwrap();
    session.write("settings/app.json", 0, b"one").unwrap();
    session.chmod("settings/app.json", 0o600).unwrap();
    session.publish().unwrap();
    // The temporary file is committed on close, before the rename: the vault holds both.
    session.create("settings/app.json.tmp").unwrap();
    session.write("settings/app.json.tmp", 0, b"two").unwrap();
    session.close_file("settings/app.json.tmp").unwrap();
    session.rename("settings/app.json.tmp", "settings/app.json").unwrap();
    session.symlink("settings/link", "app.json").unwrap();
    session.rename("settings/link", "settings/app.json.bak").unwrap();
    session.publish().unwrap();
    drop(session);

    let session = env.open();
    assert_eq!(session.list("settings").unwrap(), ["app.json", "app.json.bak"]);
    assert_eq!(session.read("settings/app.json", 0, 10).unwrap(), b"two");
    assert_eq!(session.readlink("settings/app.json.bak").unwrap(), "app.json");
}

#[test]
fn names_freed_in_the_same_sync_are_taken_and_swapped_names_settle() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("was-dir").unwrap();
    session.symlink("was-link", "x").unwrap();
    for name in ["a", "b"] {
        session.create(name).unwrap();
        session.write(name, 0, name.as_bytes()).unwrap();
    }
    session.publish().unwrap();
    // A directory and a symlink give way to files of the same names; a and b swap.
    session.rmdir("was-dir").unwrap();
    session.unlink("was-link").unwrap();
    for name in ["was-dir", "was-link"] {
        session.create(name).unwrap();
        session.write(name, 0, b"file").unwrap();
        session.close_file(name).unwrap();
    }
    session.rename("a", "tmp").unwrap();
    session.rename("b", "a").unwrap();
    session.rename("tmp", "b").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["a", "b", "was-dir", "was-link"]);
    assert_eq!(session.read("a", 0, 1).unwrap(), b"b");
    assert_eq!(session.read("b", 0, 1).unwrap(), b"a");
    assert_eq!(session.read("was-dir", 0, 4).unwrap(), b"file");
    assert_eq!(session.attr("was-link").unwrap().kind, crymovault::Kind::File);
}

#[test]
fn a_symlink_made_where_a_deleted_file_was_takes_its_name() {
    let env = Env::new();
    let mut session = env.open();
    session.create("current").unwrap();
    session.write("current", 0, b"file").unwrap();
    session.publish().unwrap();
    session.unlink("current").unwrap();
    session.symlink("current", "elsewhere").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["current"]);
    assert_eq!(session.readlink("current").unwrap(), "elsewhere");
}

#[test]
fn migration_keeps_symlinks_modes_and_times() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir_all(source.join("bin")).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("bin/run"), b"#!/bin/sh\n").unwrap();
    fs::set_permissions(source.join("bin/run"), fs::Permissions::from_mode(0o750)).unwrap();
    std::os::unix::fs::symlink("bin/run", source.join("run")).unwrap();
    std::os::unix::fs::symlink("/outside/the/directory", source.join("abs")).unwrap();
    let old = rustix::fs::Timespec { tv_sec: 1_600_000_000, tv_nsec: 123_000_000 };
    let times = rustix::fs::Timestamps { last_access: old, last_modification: old };
    rustix::fs::utimensat(rustix::fs::CWD, source.join("bin/run"), &times, rustix::fs::AtFlags::empty()).unwrap();
    fs::set_permissions(source.join("bin"), fs::Permissions::from_mode(0o700)).unwrap();

    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    let run = vault.stat(vault.resolve("bin/run").unwrap()).unwrap();
    assert_eq!((run.mode, run.mtime_ms), (Some(0o750), 1_600_000_000_123));
    assert_eq!(vault.stat(vault.resolve("bin").unwrap()).unwrap().mode, Some(0o700));
    assert_eq!(vault.read_link(vault.resolve("run").unwrap()).unwrap(), "bin/run");
    assert_eq!(vault.read_link(vault.resolve("abs").unwrap()).unwrap(), "/outside/the/directory");

    job.switch().unwrap();
    let backup = find_backup(root.path());
    fake_mount(&backup, &source);
    job.verify_mount().unwrap();
    // A different mode or time under the mount is a difference.
    fs::set_permissions(source.join("bin/run"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(job.verify_mount(), Err(Fail::Mismatch)));
    fs::set_permissions(source.join("bin/run"), fs::Permissions::from_mode(0o750)).unwrap();
    job.verify_mount().unwrap();
    fs::remove_file(source.join("run")).unwrap();
    std::os::unix::fs::symlink("bin/other", source.join("run")).unwrap();
    copy_mtime(&backup.join("run"), &source.join("run"));
    assert!(matches!(job.verify_mount(), Err(Fail::Mismatch)));
    fs::set_permissions(backup.join("bin"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(source.join("bin"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn export_keeps_symlinks_modes_and_times() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("ro").unwrap();
    session.create("ro/a.txt").unwrap();
    session.write("ro/a.txt", 0, b"alpha").unwrap();
    session.chmod("ro/a.txt", 0o400).unwrap();
    session.set_times("ro/a.txt", 1_600_000_000_500).unwrap();
    session.link("ro/a.txt", "ro/alias").unwrap();
    session.mknod("pipe", Special::Fifo, 0o640, 0).unwrap();
    session.chmod("ro", 0o555).unwrap();
    session.set_times("ro", 1_500_000_000_000).unwrap();
    session.symlink("link", "ro/a.txt").unwrap();
    session.set_times("link", 1_400_000_000_000).unwrap();
    session.publish().unwrap();

    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    super::export(&session, &dest).unwrap();
    super::verify_export(&session, &dest).unwrap();
    assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o700);
    let file = fs::metadata(dest.join("ro/a.txt")).unwrap();
    assert_eq!(file.ino(), fs::metadata(dest.join("ro/alias")).unwrap().ino());
    assert_eq!(
        (file.permissions().mode() & 0o7777, file.mtime(), file.mtime_nsec()),
        (0o400, 1_600_000_000, 500_000_000)
    );
    let dir = fs::metadata(dest.join("ro")).unwrap();
    assert_eq!((dir.permissions().mode() & 0o7777, dir.mtime()), (0o555, 1_500_000_000));
    assert_eq!(fs::read_link(dest.join("link")).unwrap().to_str(), Some("ro/a.txt"));
    assert_eq!(fs::symlink_metadata(dest.join("link")).unwrap().mtime(), 1_400_000_000);

    session.chmod("ro/a.txt", 0o600).unwrap();
    assert!(matches!(super::verify_export(&session, &dest), Err(Fail::Mismatch)));
    fs::set_permissions(dest.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
}

// ---- in-place writes, truncation and crash recovery ----

#[test]
fn overwrite_in_the_middle_of_a_committed_file_is_kept() {
    let env = Env::new();
    let mut session = env.open();
    session.create("db.bin").unwrap();
    session.write("db.bin", 0, &[1u8; 1000]).unwrap();
    session.publish().unwrap();
    session.write("db.bin", 500, &[2u8; 100]).unwrap();
    assert_eq!(session.read("db.bin", 500, 100).unwrap(), vec![2u8; 100]);
    session.close_file("db.bin").unwrap();
    assert_eq!(session.read("db.bin", 490, 120).unwrap(), [vec![1u8; 10], vec![2u8; 100], vec![1u8; 10]].concat());
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("db.bin").unwrap().1, 1000);
    assert_eq!(session.read("db.bin", 490, 120).unwrap(), [vec![1u8; 10], vec![2u8; 100], vec![1u8; 10]].concat());
}

#[test]
fn overwrite_at_the_end_and_past_the_end_of_a_committed_file() {
    let env = Env::new();
    let mut session = env.open();
    session.create("db.bin").unwrap();
    session.write("db.bin", 0, &[1u8; 1000]).unwrap();
    session.publish().unwrap();
    session.write("db.bin", 900, &[2u8; 100]).unwrap();
    session.close_file("db.bin").unwrap();
    assert_eq!(session.read("db.bin", 890, 200).unwrap(), [vec![1u8; 10], vec![2u8; 100]].concat());
    session.write("db.bin", 950, &[3u8; 100]).unwrap();
    session.close_file("db.bin").unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("db.bin").unwrap().1, 1050);
    assert_eq!(session.read("db.bin", 0, 2000).unwrap(), [vec![1u8; 900], vec![2u8; 50], vec![3u8; 100]].concat());
}

#[test]
fn overwrite_fsynced_then_killed_survives_reopen() {
    let env = Env::new();
    let mut session = env.open();
    session.create("db.bin").unwrap();
    session.write("db.bin", 0, &[1u8; 1000]).unwrap();
    session.publish().unwrap();
    session.write("db.bin", 500, &[2u8; 100]).unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    let mut session = env.open();
    assert_eq!(session.read("db.bin", 500, 100).unwrap(), vec![2u8; 100]);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("db.bin", 500, 100).unwrap(), vec![2u8; 100]);
}

#[test]
fn truncate_shrink_then_write_past_the_cut() {
    let env = Env::new();
    let mut session = env.open();
    session.create("log.bin").unwrap();
    session.write("log.bin", 0, &[1u8; 1000]).unwrap();
    session.publish().unwrap();
    session.truncate("log.bin", 500).unwrap();
    session.write("log.bin", 500, &[2u8; 600]).unwrap();
    assert_eq!(session.read("log.bin", 0, 2000).unwrap(), [vec![1u8; 500], vec![2u8; 600]].concat());
    session.close_file("log.bin").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("log.bin").unwrap().1, 1100);
    assert_eq!(session.read("log.bin", 0, 2000).unwrap(), [vec![1u8; 500], vec![2u8; 600]].concat());
}

#[test]
fn truncate_shrink_alone_is_committed() {
    let env = Env::new();
    let mut session = env.open();
    session.create("log.bin").unwrap();
    session.write("log.bin", 0, &[1u8; 1000]).unwrap();
    session.publish().unwrap();
    session.truncate("log.bin", 10).unwrap();
    session.close_file("log.bin").unwrap();
    session.truncate("log.bin", 0).unwrap();
    session.close_file("log.bin").unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("log.bin").unwrap().1, 0);
}

#[test]
fn truncate_extend_keeps_the_size_and_a_write_into_the_hole() {
    let env = Env::new();
    let before = env.store.snapshot();
    let mut session = env.open();
    session.create("pre.bin").unwrap();
    session.write("pre.bin", 0, b"abc").unwrap();
    session.truncate("pre.bin", 4096).unwrap();
    session.write("pre.bin", 1000, &[9u8; 100]).unwrap();
    // A hole: close keeps everything in the cache.
    session.close_file("pre.bin").unwrap();
    assert_eq!(env.store.snapshot(), before);
    assert_eq!(session.lookup("pre.bin").unwrap().1, 4096);
    assert_eq!(session.read("pre.bin", 0, 4).unwrap(), b"abc\0");
    assert_eq!(session.read("pre.bin", 999, 102).unwrap(), [vec![0], vec![9u8; 100], vec![0]].concat());
    // Unmount commits the hole as zeros.
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("pre.bin").unwrap().1, 4096);
    let all = session.read("pre.bin", 0, 4096).unwrap();
    assert_eq!(all.len(), 4096);
    assert_eq!(&all[..3], b"abc");
    assert_eq!(&all[1000..1100], &[9u8; 100]);
    assert!(all[3..1000].iter().all(|b| *b == 0) && all[1100..].iter().all(|b| *b == 0));
}

#[test]
fn an_extended_committed_file_grows() {
    let env = Env::new();
    let mut session = env.open();
    session.create("f.bin").unwrap();
    session.write("f.bin", 0, &[1u8; 100]).unwrap();
    session.publish().unwrap();
    session.truncate("f.bin", 300).unwrap();
    session.close_file("f.bin").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("f.bin", 0, 400).unwrap(), [vec![1u8; 100], vec![0u8; 200]].concat());
}

#[test]
fn an_empty_new_file_survives_publish() {
    let env = Env::new();
    let mut session = env.open();
    session.create("touched").unwrap();
    session.close_file("touched").unwrap();
    session.create("never-closed").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["never-closed", "touched"]);
    assert_eq!(session.lookup("touched").unwrap().1, 0);
}

#[test]
fn overwrite_across_the_commit_boundary_of_a_big_file() {
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let chunk = vec![1u8; 1 << 20];
    for index in 0..10 {
        session.write("big.bin", index * (1 << 20), &chunk).unwrap();
    }
    session.close_file("big.bin").unwrap();
    session.publish().unwrap();
    let boundary = (crymovault::block::CAPACITY as u64) - (64 << 10);
    session.write("big.bin", boundary - 50, &[2u8; 100]).unwrap();
    session.close_file("big.bin").unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.lookup("big.bin").unwrap().1, 10 << 20);
    assert_eq!(
        session.read("big.bin", boundary - 60, 120).unwrap(),
        [vec![1u8; 10], vec![2u8; 100], vec![1u8; 10]].concat()
    );
}

#[test]
fn a_crash_between_the_edit_and_the_snapshot_is_recognised_by_its_version() {
    let env = Env::new();
    let mut session = env.open();
    session.create("db.bin").unwrap();
    session.write("db.bin", 0, &[1u8; 1000]).unwrap();
    session.publish().unwrap();
    session.write("db.bin", 500, &[2u8; 100]).unwrap();
    super::state::CRASH_AFTER_EDIT.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(session.close_file("db.bin").is_err());
    drop(session);
    let after_edit = blocks(&env.store);
    let mut session = env.open();
    assert_eq!(session.read("db.bin", 490, 120).unwrap(), [vec![1u8; 10], vec![2u8; 100], vec![1u8; 10]].concat());
    session.publish().unwrap();
    // The edit had landed: nothing is written again.
    assert_eq!(blocks(&env.store), after_edit);
    drop(session);
    let session = env.open();
    assert_eq!(session.read("db.bin", 500, 100).unwrap(), vec![2u8; 100]);
}

#[test]
fn a_snapshot_behind_the_vault_lays_its_spans_over_the_new_content() {
    let env = Env::new();
    let mut session = env.open();
    session.create("log.txt").unwrap();
    session.write("log.txt", 0, b"line one\n").unwrap();
    session.publish().unwrap();
    // This mount appends; the snapshot is saved before the commit.
    session.write("log.txt", 9, b"line two\n").unwrap();
    session.save_snapshot().unwrap();
    let saved = fs::read(env.cache.join("cache.snap")).unwrap();
    session.close_file("log.txt").unwrap();
    drop(session);
    // The snapshot from before the commit comes back (a restored backup of ~/.crymovault).
    fs::write(env.cache.join("cache.snap"), saved).unwrap();
    let mut session = env.open();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("log.txt", 0, 100).unwrap(), b"line one\nline two\n");
}

// ---- sync replays this mount's own changes; nothing else is deleted ----

fn other_device(env: &Env) -> Vault {
    Vault::unlock(
        env.store.clone() as Arc<dyn ObjectStore>,
        clock(),
        &Secret::Password(PASSWORD),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Write,
    )
    .unwrap()
}

fn put(vault: &mut Vault, parent: crymovault::Id, name: &str, bytes: &[u8]) -> crymovault::Id {
    vault.put_file(parent, name, bytes.len() as u64, std::io::Cursor::new(bytes.to_vec())).unwrap()
}

#[test]
fn a_stale_snapshot_shows_and_keeps_files_added_while_the_mount_was_down() {
    let env = Env::new();
    let mut session = env.open();
    session.create("mine.txt").unwrap();
    session.write("mine.txt", 0, b"mine").unwrap();
    session.save_snapshot().unwrap();
    drop(session); // kill -9: cache.snap stays
    assert!(env.cache.join("cache.snap").exists());
    {
        let mut other = other_device(&env);
        put(&mut other, crymovault::Id::ROOT, "theirs.txt", b"theirs");
    }
    let mut session = env.open();
    assert_eq!(session.list("").unwrap(), ["mine.txt", "theirs.txt"]);
    assert_eq!(session.read("theirs.txt", 0, 10).unwrap(), b"theirs");
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["mine.txt", "theirs.txt"]);
    assert_eq!(session.read("mine.txt", 0, 10).unwrap(), b"mine");
}

#[test]
fn moving_files_out_of_a_directory_then_removing_it_keeps_the_files() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("old").unwrap();
    session.mkdir("new").unwrap();
    session.create("old/a.txt").unwrap();
    session.write("old/a.txt", 0, b"alpha").unwrap();
    session.publish().unwrap();
    session.rename("old/a.txt", "new/a.txt").unwrap();
    session.rmdir("old").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["new"]);
    assert_eq!(session.read("new/a.txt", 0, 5).unwrap(), b"alpha");
}

#[test]
fn a_renamed_directory_over_an_empty_one_and_a_swap_still_settle() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("a").unwrap();
    session.mkdir("b").unwrap();
    session.create("a/x").unwrap();
    session.write("a/x", 0, b"x").unwrap();
    session.publish().unwrap();
    session.rename("a", "b").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["b"]);
    assert_eq!(session.read("b/x", 0, 1).unwrap(), b"x");
}

#[test]
fn reusing_a_name_in_one_session_does_not_touch_the_moved_file() {
    let env = Env::new();
    let mut session = env.open();
    session.create("a").unwrap();
    session.write("a", 0, b"first").unwrap();
    session.publish().unwrap();
    session.rename("a", "b").unwrap();
    session.create("a").unwrap();
    session.write("a", 0, b"second").unwrap();
    session.close_file("a").unwrap();
    assert_eq!(session.read("b", 0, 10).unwrap(), b"first");
    session.unlink("b").unwrap();
    session.create("b").unwrap();
    session.write("b", 0, b"third").unwrap();
    session.close_file("b").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["a", "b"]);
    assert_eq!(session.read("a", 0, 10).unwrap(), b"second");
    assert_eq!(session.read("b", 0, 10).unwrap(), b"third");
}

#[test]
fn a_directory_removed_here_but_filled_elsewhere_stays() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("shared").unwrap();
    session.publish().unwrap();
    let shared = env.store.clone();
    drop(shared);
    session.rmdir("shared").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    {
        let mut other = other_device(&env);
        let dir = other.resolve("shared").unwrap();
        put(&mut other, dir, "theirs.txt", b"t");
    }
    let mut session = env.open();
    assert_eq!(session.list("shared").unwrap(), ["theirs.txt"]);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("shared/theirs.txt", 0, 1).unwrap(), b"t");
}

#[test]
fn a_file_created_here_and_elsewhere_under_one_name_keeps_both() {
    let env = Env::new();
    let mut session = env.open();
    session.create("notes.txt").unwrap();
    session.write("notes.txt", 0, b"mine").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    {
        let mut other = other_device(&env);
        put(&mut other, crymovault::Id::ROOT, "notes.txt", b"theirs");
    }
    let mut session = env.open();
    let names = session.list("").unwrap();
    assert_eq!(names.len(), 2, "{names:?}");
    assert_eq!(session.read("notes.txt", 0, 10).unwrap(), b"mine");
    let conflict = names.iter().find(|n| n.starts_with("notes.txt (conflict ")).unwrap().clone();
    assert_eq!(session.read(&conflict, 0, 10).unwrap(), b"theirs");
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("notes.txt", 0, 10).unwrap(), b"mine");
    assert_eq!(session.read(&conflict, 0, 10).unwrap(), b"theirs");
}

#[test]
fn a_directory_moved_here_carries_what_arrived_elsewhere() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("old").unwrap();
    session.create("old/mine").unwrap();
    session.write("old/mine", 0, b"m").unwrap();
    session.publish().unwrap();
    session.rename("old", "new").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    {
        let mut other = other_device(&env);
        let dir = other.resolve("old").unwrap();
        put(&mut other, dir, "theirs", b"t");
    }
    let mut session = env.open();
    assert_eq!(session.list("").unwrap(), ["new"]);
    assert_eq!(session.list("new").unwrap(), ["mine", "theirs"]);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("new").unwrap(), ["mine", "theirs"]);
}

#[test]
fn edits_to_a_file_deleted_elsewhere_are_kept_as_a_recovered_file() {
    let env = Env::new();
    let mut session = env.open();
    session.create("log.txt").unwrap();
    session.write("log.txt", 0, b"base\n").unwrap();
    session.publish().unwrap();
    session.write("log.txt", 5, b"more\n").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    {
        let mut other = other_device(&env);
        let id = other.resolve("log.txt").unwrap();
        other.remove(id).unwrap();
    }
    let mut session = env.open();
    assert_eq!(session.list("").unwrap(), ["log.txt.recovered-edits"]);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("log.txt.recovered-edits", 5, 5).unwrap(), b"more\n");
}

#[test]
fn a_chmod_elsewhere_survives_a_mount_that_did_not_chmod() {
    let env = Env::new();
    let mut session = env.open();
    session.create("run.sh").unwrap();
    session.write("run.sh", 0, b"#!/bin/sh\n").unwrap();
    session.publish().unwrap();
    session.create("other.txt").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    {
        let mut other = other_device(&env);
        let id = other.resolve("run.sh").unwrap();
        other
            .set_attrs(&[crymovault::Attrs {
                node: id,
                mode: Some(0o755),
                mtime_ns: None,
                atime_ns: None,
                owner: None,
            }])
            .unwrap();
    }
    let mut session = env.open();
    assert_eq!(session.attr("run.sh").unwrap().mode, Some(0o755));
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.attr("run.sh").unwrap().mode, Some(0o755));
}

// ---- utimes before a write does not outlive the write ----

#[test]
fn a_write_after_utimes_shows_the_write_time_after_remount() {
    let env = Env::new();
    let mut session = env.open();
    session.create("f.txt").unwrap();
    session.write("f.txt", 0, b"one").unwrap();
    session.close_file("f.txt").unwrap();
    session.set_times("f.txt", 1_000_000_000_000).unwrap();
    assert_eq!(session.attr("f.txt").unwrap().mtime_ms, 1_000_000_000_000);
    session.write("f.txt", 0, b"two").unwrap();
    session.close_file("f.txt").unwrap();
    assert!(session.attr("f.txt").unwrap().mtime_ms > 1_000_000_000_000);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert!(session.attr("f.txt").unwrap().mtime_ms > 1_000_000_000_000, "the stale utimes value won");
}

#[test]
fn utimes_after_a_write_is_what_the_vault_shows() {
    let env = Env::new();
    let mut session = env.open();
    session.create("f.txt").unwrap();
    session.write("f.txt", 0, b"one").unwrap();
    session.close_file("f.txt").unwrap();
    session.set_times("f.txt", 1_000_000_000_000).unwrap();
    session.truncate("f.txt", 1).unwrap();
    session.close_file("f.txt").unwrap();
    session.set_times("f.txt", 1_100_000_000_000).unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.attr("f.txt").unwrap().mtime_ms, 1_100_000_000_000);
}

#[test]
fn an_idle_commit_pushes_the_attributes_of_the_files_it_committed() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for name in ["a", "b"] {
        let path = format!("d/{name}");
        session.create(&path).unwrap();
        session.write(&path, 0, name.as_bytes()).unwrap();
    }
    let written = session.attr("d/b").unwrap().mtime_ms;
    for name in ["a", "b"] {
        let path = format!("d/{name}");
        session.chmod(&path, 0o600).unwrap();
        session.set_times(&path, 1_234_000).unwrap();
    }
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 2);
    // Another device sees them before any unmount.
    let other = other_device(&env);
    for name in ["a", "b"] {
        let id = other.resolve(&format!("d/{name}")).unwrap();
        let shown = other.stat(id).unwrap();
        assert_eq!((shown.mode, shown.mtime_ms), (Some(0o600), 1_234_000), "{name}");
    }
    // A write after the push is newer than the pushed time: the content's time shows.
    session.write("d/a", 0, b"A").unwrap();
    session.publish().unwrap();
    let other = other_device(&env);
    let shown = other.stat(other.resolve("d/a").unwrap()).unwrap();
    assert!(shown.mtime_ms > 1_234_000);
    assert_eq!(shown.mode, Some(0o600));
}

#[test]
fn attributes_set_after_the_commit_go_when_the_tree_is_quiet_a_bounded_number_at_a_time() {
    let env = Env::new();
    let mut session = env.open();
    for n in 0..5 {
        session.mkdir(&format!("d{n}")).unwrap();
        session.create(&format!("d{n}/f")).unwrap();
        session.write(&format!("d{n}/f"), 0, b"x").unwrap();
    }
    let written = session.attr("d4/f").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 5);
    // `cp` sets a directory's mode after its contents were copied (and committed).
    for n in 0..5 {
        session.chmod(&format!("d{n}"), 0o700).unwrap();
    }
    // Quiet: nothing written or changed for 3 s after the last call.
    let quiet = crate::now_ms() + 3_000;
    let mode = |name: &str| {
        let other = other_device(&env);
        other.stat(other.resolve(name).unwrap()).unwrap().mode
    };
    assert_eq!(session.push_idle_attrs(quiet - 2_000, 3_000, 2).unwrap(), 0, "not while the tree is busy");
    assert_eq!(session.push_idle_attrs(quiet, 3_000, 2).unwrap(), 2);
    assert_eq!(session.push_idle_attrs(quiet, 3_000, 2).unwrap(), 2);
    assert_eq!(session.push_idle_attrs(quiet, 3_000, 2).unwrap(), 1);
    assert_eq!(session.push_idle_attrs(quiet, 3_000, 2).unwrap(), 0);
    for n in 0..5 {
        assert_eq!(mode(&format!("d{n}")), Some(0o700));
    }
    // A later change is pushed by a later call; the unmount has nothing left.
    session.chmod("d0", 0o750).unwrap();
    assert_eq!(session.push_idle_attrs(crate::now_ms() + 3_000, 3_000, 2).unwrap(), 1);
    assert_eq!(mode("d0"), Some(0o750));
    let before = env.store.snapshot().len();
    session.finish().unwrap();
    assert_eq!(env.store.snapshot().len(), before, "nothing was left for the unmount to commit");
}

#[test]
fn a_tree_removed_in_the_mount_goes_once_quiet_and_keeps_what_was_added_elsewhere() {
    let env = Env::new();
    let mut session = env.open();
    for dir in ["t", "t/x", "t/y"] {
        session.mkdir(dir).unwrap();
    }
    for dir in ["t", "t/x", "t/y"] {
        for n in 0..20 {
            let path = format!("{dir}/f{n}");
            session.create(&path).unwrap();
            session.write(&path, 0, b"z").unwrap();
        }
    }
    let written = session.attr("t/y/f19").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 60);
    // Another device adds a file to t/y while this mount removes the whole tree.
    let mut other = other_device(&env);
    let y = other.resolve("t/y").unwrap();
    put(&mut other, y, "theirs", b"theirs");
    for dir in ["t/x", "t/y", "t"] {
        for n in 0..20 {
            session.unlink(&format!("{dir}/f{n}")).unwrap();
        }
    }
    session.rmdir("t/x").unwrap();
    session.rmdir("t/y").unwrap();
    session.rmdir("t").unwrap();
    let now = crate::now_ms();
    assert!(!session.settle_idle(now, 3_000, 2_000).unwrap(), "not right after the calls");
    let before = commits(&env);
    assert!(session.settle_idle(now + 3_000, 3_000, 2_000).unwrap());
    let pages = commits(&env) - before;
    assert!(pages < 40, "{pages} pages: a commit per entry writes several pages for each of 63 entries");
    let other = other_device(&env);
    assert!(other.resolve("t/x").is_err());
    assert!(other.resolve("t/f0").is_err());
    assert_eq!(
        other.list(other.resolve("t/y").unwrap()).unwrap().into_iter().map(|i| i.name).collect::<Vec<_>>(),
        ["theirs"]
    );
    assert!(!session.settle_idle(now + 6_000, 3_000, 2_000).unwrap(), "nothing left");
    session.finish().unwrap();
}

#[test]
fn removals_go_a_bounded_batch_per_idle_tick_deepest_first() {
    let env = Env::new();
    let mut session = env.open();
    for dir in ["t", "t/x", "t/x/y"] {
        session.mkdir(dir).unwrap();
        for n in 0..5 {
            let path = format!("{dir}/f{n}");
            session.create(&path).unwrap();
            session.write(&path, 0, b"z").unwrap();
        }
    }
    session.mkdir("keep").unwrap();
    session.create("keep/k").unwrap();
    session.write("keep/k", 0, b"k").unwrap();
    let written = session.attr("keep/k").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 16);
    for dir in ["t/x/y", "t/x", "t"] {
        for n in 0..5 {
            session.unlink(&format!("{dir}/f{n}")).unwrap();
        }
        session.rmdir(dir).unwrap();
    }
    let now = crate::now_ms() + 3_000;
    let mut ticks = 0;
    while session.settle_idle(now, 3_000, 7).unwrap() {
        ticks += 1;
        // Whatever a tick leaves is consistent: nothing shown under a removed directory.
        let other = other_device(&env);
        if other.resolve("t/x").is_err() {
            assert!(other.resolve("t/x/y").is_err());
        }
        assert!(ticks < 10);
    }
    assert_eq!(ticks, 3, "18 removals, 7 a tick");
    let other = other_device(&env);
    assert!(other.resolve("t").is_err());
    assert_eq!(other.list(crymovault::Id::ROOT).unwrap().into_iter().map(|i| i.name).collect::<Vec<_>>(), ["keep"]);
    session.finish().unwrap();
}

#[test]
fn removal_batches_reuse_the_vaults_places_until_something_else_changes_it() {
    // Listing the whole vault for the places of what a batch deletes would hold the session
    // in proportion to the vault's size, every batch.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("t").unwrap();
    for n in 0..30 {
        let path = format!("t/f{n}");
        session.create(&path).unwrap();
        session.write(&path, 0, b"z").unwrap();
    }
    let written = session.attr("t/f29").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 30);
    for n in 0..20 {
        session.unlink(&format!("t/f{n}")).unwrap();
    }
    let now = crate::now_ms() + 3_000;
    let mut ticks = 0;
    while session.settle_idle(now, 3_000, 4).unwrap() {
        ticks += 1;
        assert!(ticks < 10);
    }
    assert_eq!(ticks, 5, "20 removals, 4 a tick");
    assert_eq!(session.places.builds, 1, "built once, kept while only these deletions changed the vault");
    // An upload changes the vault: the places are built again, and a file uploaded after they
    // were first built is renamed in the vault.
    session.create("new").unwrap();
    session.write("new", 0, b"n").unwrap();
    let written = session.attr("new").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1);
    session.rename("new", "t/renamed").unwrap();
    session.unlink("t/f20").unwrap();
    let now = crate::now_ms() + 3_000;
    while session.settle_idle(now, 3_000, 4).unwrap() {}
    assert_eq!(session.places.builds, 2);
    // A rename makes the next use build them again.
    session.unlink("t/f21").unwrap();
    while session.settle_idle(now + 3_000, 3_000, 4).unwrap() {}
    assert_eq!(session.places.builds, 3);
    let other = other_device(&env);
    let names = |dir: &str| {
        let mut names: Vec<String> =
            other.list(other.resolve(dir).unwrap()).unwrap().into_iter().map(|i| i.name).collect();
        names.sort();
        names
    };
    assert_eq!(names(""), ["t"]);
    let mut expected: Vec<String> = (22..30).map(|n| format!("f{n}")).collect();
    expected.push("renamed".into());
    expected.sort();
    assert_eq!(names("t"), expected);
    session.finish().unwrap();
}

#[test]
fn removal_batches_keep_what_another_device_added_meanwhile() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("t").unwrap();
    for n in 0..12 {
        let path = format!("t/f{n}");
        session.create(&path).unwrap();
        session.write(&path, 0, b"z").unwrap();
    }
    let written = session.attr("t/f11").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 12);
    for n in 0..12 {
        session.unlink(&format!("t/f{n}")).unwrap();
    }
    session.rmdir("t").unwrap();
    let now = crate::now_ms() + 3_000;
    assert!(session.settle_idle(now, 3_000, 4).unwrap());
    // Another device adds a file to the directory being removed, between two batches.
    let mut other = other_device(&env);
    let t = other.resolve("t").unwrap();
    put(&mut other, t, "theirs", b"theirs");
    while session.settle_idle(now, 3_000, 4).unwrap() {}
    // The mount's view takes in nothing of the other device (a writer refreshes only to publish
    // again), so the places stay right for it; the other device's file survives the merge.
    assert_eq!(session.places.builds, 1);
    let other = other_device(&env);
    assert_eq!(
        other.list(other.resolve("t").unwrap()).unwrap().into_iter().map(|i| i.name).collect::<Vec<_>>(),
        ["theirs"],
        "the directory stays with what was added elsewhere"
    );
    session.finish().unwrap();
}

/// One run of [`an_idle_commit_cut_short_at_any_write_loses_nothing`]: the tick's writes stop
/// after `allowed`, the process is killed, the mount comes back and publishes. Returns whether
/// the tick had finished, and the entries the vault then lists in `d` with what reading each
/// gives.
type Shown = Vec<(String, Result<Vec<u8>, String>)>;

fn cut_short_after(allowed: u64, fault: crymovault::Fault) -> (bool, Shown) {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for name in ["a", "b", "c"] {
        let path = format!("d/{name}");
        session.create(&path).unwrap();
        session.write(&path, 0, name.repeat(3).as_bytes()).unwrap();
        session.chmod(&path, 0o640).unwrap();
    }
    session.save_snapshot_if_dirty().unwrap();
    session.create("d/late").unwrap();
    session.write("d/late", 0, b"after the snapshot").unwrap();
    let written = session.attr("d/late").unwrap().mtime_ms;
    drop(session);
    let faulty: Arc<dyn ObjectStore> = Arc::new(crymovault::FaultStore::with_fault(env.store.clone(), allowed, fault));
    let vault = Vault::unlock(
        faulty,
        clock(),
        &Secret::Password(PASSWORD),
        config(),
        env.state.clone(),
        env.state.saved().unwrap(),
        Access::Write,
    )
    .unwrap();
    let mut session = Session::new(vault, env.cache.clone()).unwrap();
    // The replayed write keeps its time (to within the microseconds between the change and
    // its journal record).
    let replayed = session.attr("d/late").unwrap().mtime_ms;
    assert!((replayed - written).abs() <= 1, "{replayed} vs {written}");
    let finished = matches!(session.commit_idle(replayed.max(written) + 3_000, 3_000, 30_000), Ok(4));
    drop(session); // kill -9 wherever the writes stopped
    let mut session = env.open();
    session.publish().unwrap();
    drop(session);
    let other = other_device(&env);
    let mut shown = Vec::new();
    for item in other.list(other.resolve("d").unwrap()).unwrap() {
        let read = other.open_file(item.id).map_err(|error| format!("{error:?}")).map(|mut file| {
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut body).unwrap();
            body
        });
        if item.name == "a" {
            assert_eq!(other.stat(item.id).unwrap().mode, Some(0o640), "after {allowed} writes");
        }
        shown.push((item.name, read));
    }
    (finished, shown)
}

fn expected_body(name: &str) -> Vec<u8> {
    if name == "late" { b"after the snapshot".to_vec() } else { name.repeat(3).into_bytes() }
}

#[test]
fn an_idle_commit_cut_short_at_any_write_loses_nothing() {
    // The tick's snapshot comes after the batch: a crash before replays the journal over the
    // previous snapshot and commits again.
    'faults: for fault in [crymovault::Fault::Lost, crymovault::Fault::Landed] {
        for allowed in 0..200u64 {
            let (finished, shown) = cut_short_after(allowed, fault);
            for name in ["a", "b", "c", "late"] {
                let body = shown.iter().find(|(shown, _)| shown == name).map(|(_, body)| body.clone());
                assert_eq!(body, Some(Ok(expected_body(name))), "{name} after {allowed} writes");
            }
            assert_eq!(shown.len(), 4, "after {allowed} writes");
            if finished {
                continue 'faults;
            }
        }
        panic!("the commit never finished");
    }
}

#[test]
fn a_hard_link_made_to_a_committed_file_reaches_the_vault_at_unmount() {
    // Nothing else is pending then: the unmount must still sync.
    for size in [100usize, 9 << 20] {
        let env = Env::new();
        let mut session = env.open();
        session.create("f.bin").unwrap();
        session.write("f.bin", 0, &vec![5u8; size]).unwrap();
        session.close_file("f.bin").unwrap();
        session.save_snapshot_if_dirty().unwrap();
        session.publish().unwrap();
        session.link("f.bin", "alias.bin").unwrap();
        session.finish().unwrap();
        assert_eq!(read_vault(&other_device(&env), "alias.bin"), vec![5u8; size], "{size} bytes");
    }
}

fn read_vault(vault: &Vault, path: &str) -> Vec<u8> {
    let mut body = Vec::new();
    let id = vault.resolve(path).unwrap_or_else(|error| panic!("{path}: {error:?}"));
    std::io::Read::read_to_end(&mut vault.open_file(id).unwrap(), &mut body).unwrap();
    body
}

#[test]
fn a_large_file_edited_in_the_middle_through_the_mount_reads_back_whole() {
    // `dd conv=notrunc` of 8 MiB into a streamed file: the mount's edits leave a layout the
    // reader must handle.
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let size = 40usize << 20;
    let mut model: Vec<u8> = (0..size as u32).map(|i| (i % 249) as u8).collect();
    for (n, chunk) in model.chunks(1 << 20).enumerate() {
        session.write("big.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    session.close_file("big.bin").unwrap();
    let patch: Vec<u8> = (0..8u32 << 20).map(|i| (i % 241) as u8 ^ 0x5a).collect();
    // Just past a stream block's start (8,384,645 bytes each).
    let at = 2 * 8_384_645 + 163_831;
    for (n, chunk) in patch.chunks(128 << 10).enumerate() {
        session.write("big.bin", (at + n * (128 << 10)) as u64, chunk).unwrap();
    }
    session.close_file("big.bin").unwrap();
    model[at..at + patch.len()].copy_from_slice(&patch);
    let other = other_device(&env);
    let mut reader = other.open_file(other.resolve("big.bin").unwrap()).unwrap();
    let mut got = Vec::with_capacity(size);
    let mut buffer = vec![0u8; 4 << 20];
    loop {
        let n = std::io::Read::read(&mut reader, &mut buffer).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buffer[..n]);
    }
    assert!(got == model);
    assert_eq!(session.read("big.bin", 0, size as u64).unwrap(), model);
}

#[test]
fn overwriting_a_large_file_streams_onto_the_same_entry_and_shows_once() {
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let old: Vec<u8> = (0..20u32 << 20).map(|i| (i % 7) as u8).collect();
    for (n, chunk) in old.chunks(1 << 20).enumerate() {
        session.write("big.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    session.close_file("big.bin").unwrap();
    session.link("big.bin", "alias.bin").unwrap();
    session.publish().unwrap();
    let id = other_device(&env).resolve("big.bin").unwrap();
    assert_eq!(read_vault(&other_device(&env), "alias.bin"), old, "the link is in the vault");
    // `cp` over it: truncate to nothing, then write it all again.
    let new: Vec<u8> = (0..24u32 << 20).map(|i| (i % 13) as u8).collect();
    session.truncate("big.bin", 0).unwrap();
    for (n, chunk) in new.chunks(1 << 20).enumerate() {
        session.write("big.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    assert!(session.streaming("big.bin"), "blocks went into a stream, not into edits");
    let other = other_device(&env);
    assert_eq!(read_vault(&other, "big.bin"), old, "nothing half-written is shown while it streams");
    session.close_file("big.bin").unwrap();
    let other = other_device(&env);
    assert_eq!(other.resolve("big.bin").unwrap(), id, "the same entry, not a new one");
    assert_eq!(read_vault(&other, "big.bin"), new);
    assert_eq!(read_vault(&other, "alias.bin"), new, "the hard link sees the new content");
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("big.bin", 0, 24 << 20).unwrap(), new);
}

#[test]
fn an_overwrite_cut_short_at_any_write_loses_nothing_and_keeps_the_entry() {
    let new: Vec<u8> = (0..10u32 << 20).map(|i| (i % 13) as u8).collect();
    for allowed in (0..80u64).step_by(3) {
        let env = Env::new();
        let mut session = env.open();
        session.create("f.bin").unwrap();
        session.write("f.bin", 0, &vec![1u8; 3 << 20]).unwrap();
        session.close_file("f.bin").unwrap();
        session.publish().unwrap();
        let id = other_device(&env).resolve("f.bin").unwrap();
        session.truncate("f.bin", 0).unwrap();
        session.save_snapshot_if_dirty().unwrap();
        for (n, chunk) in new.chunks(1 << 20).enumerate() {
            session.write("f.bin", (n * (1 << 20)) as u64, chunk).unwrap();
        }
        let written = session.attr("f.bin").unwrap().mtime_ms;
        drop(session);
        let faulty: Arc<dyn ObjectStore> = Arc::new(crymovault::FaultStore::new(env.store.clone(), allowed));
        let vault = Vault::unlock(
            faulty,
            clock(),
            &Secret::Password(PASSWORD),
            config(),
            env.state.clone(),
            env.state.saved().unwrap(),
            Access::Write,
        )
        .unwrap();
        let mut session = Session::new(vault, env.cache.clone()).unwrap();
        let finished = matches!(session.commit_idle(written + 60_000, 3_000, 30_000), Ok(1));
        drop(session); // kill -9 wherever the writes stopped
        let mut session = env.open();
        session.publish().unwrap();
        drop(session);
        let other = other_device(&env);
        assert_eq!(other.resolve("f.bin").unwrap(), id, "after {allowed} writes");
        assert_eq!(read_vault(&other, "f.bin"), new, "after {allowed} writes");
        if finished {
            return;
        }
    }
    panic!("the overwrite never finished");
}

/// Hides chosen objects from reads while listings stay complete (a writer this device cannot
/// read as a whole).
struct Hiding {
    inner: Arc<dyn ObjectStore>,
    hidden: std::sync::Mutex<std::collections::BTreeSet<String>>,
}
impl Hiding {
    fn hidden(&self, path: &str) -> bool {
        self.hidden.lock().unwrap().contains(path)
    }
}
impl ObjectStore for Hiding {
    fn get(&self, path: &str) -> crymovault::Result<Vec<u8>> {
        if self.hidden(path) {
            return Err(crymovault::Error::NotFound(path.into()));
        }
        self.inner.get(path)
    }
    fn get_range(&self, path: &str, start: u64, len: u64) -> crymovault::Result<Vec<u8>> {
        if self.hidden(path) {
            return Err(crymovault::Error::NotFound(path.into()));
        }
        self.inner.get_range(path, start, len)
    }
    fn put(&self, path: &str, data: &[u8]) -> crymovault::Result<()> {
        self.inner.put(path, data)
    }
    fn create_exclusive(&self, path: &str, data: &[u8]) -> crymovault::Result<()> {
        self.inner.create_exclusive(path, data)
    }
    fn create_immutable(&self, path: &str, data: &[u8]) -> crymovault::Result<()> {
        self.inner.create_immutable(path, data)
    }
    fn delete(&self, path: &str) -> crymovault::Result<()> {
        self.inner.delete(path)
    }
    fn present(&self, path: &str) -> crymovault::Result<bool> {
        if self.hidden(path) {
            return Ok(false);
        }
        self.inner.present(path)
    }
    fn list(&self, prefix: &str) -> crymovault::Result<Vec<crymovault::store::ObjectInfo>> {
        Ok(self.inner.list(prefix)?.into_iter().filter(|info| !self.hidden(&info.path)).collect())
    }
    fn list_bounded(&self, prefix: &str, limit: usize) -> crymovault::Result<Vec<crymovault::store::ObjectInfo>> {
        Ok(self.inner.list_bounded(prefix, limit)?.into_iter().filter(|info| !self.hidden(&info.path)).collect())
    }
    fn consistent_listing(&self) -> bool {
        true
    }
}

#[test]
fn maintenance_that_cannot_run_waits_before_trying_again() {
    // Another writer writes to the vault: maintenance stays due but waits for the user's
    // consent, and once given, its control slots cannot be read. Neither is
    // retried every tick.
    let base: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let hiding = Arc::new(Hiding { inner: base.clone(), hidden: Default::default() });
    let store: Arc<dyn ObjectStore> = hiding.clone();
    let unlock = |state: &Arc<MemoryState>| {
        Vault::unlock(
            store.clone(),
            clock(),
            &Secret::Password(PASSWORD),
            config(),
            state.clone(),
            state.saved().unwrap_or_default(),
            Access::Write,
        )
        .unwrap()
    };
    let state = MemoryState::new();
    Vault::prepare_create(store.clone(), PASSWORD, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    let other = MemoryState::new();
    put(&mut unlock(&other), crymovault::Id::ROOT, "phone", b"p");
    let dir = tempfile::tempdir().unwrap();
    let mut session = Session::new(unlock(&state), dir.path().join("cache")).unwrap();
    for n in 0..80 {
        // Enough commits for maintenance to be due.
        session.mkdir(&format!("d{n}")).unwrap();
        session.publish().unwrap();
    }
    let now = crate::now_ms() + 60_000;
    let first = session.maintain_if_due(now, 0).unwrap().map(|report| report.status);
    assert_eq!(first, Some(crymovault::MaintenanceStatus::NeedsConsent));
    assert!(session.maintain_if_due(now + 500, 0).unwrap().is_none(), "not again at the next tick");
    assert!(session.maintain_if_due(now + 61_000, 0).unwrap().is_some(), "again after the wait");
    // With consent, a writer that cannot be read stops it the same way.
    for slot in base.list("c/").unwrap() {
        hiding.hidden.lock().unwrap().insert(slot.path);
    }
    let mut vault = session.finish().unwrap();
    let consent = vault.reclaim_consent();
    let report = vault.maintain_with_consent(&consent).unwrap();
    assert_eq!(report.status, crymovault::MaintenanceStatus::Incomplete);
}

// ---- deleting trees with read-only directories ----

#[test]
fn remove_tree_deletes_read_only_directories() {
    let root = tempfile::tempdir().unwrap();
    let top = root.path().join("backup");
    fs::create_dir_all(top.join("ro/inner")).unwrap();
    fs::write(top.join("ro/inner/a.txt"), b"a").unwrap();
    fs::write(top.join("ro/b.txt"), b"b").unwrap();
    std::os::unix::fs::symlink("/nowhere", top.join("link")).unwrap();
    fs::set_permissions(top.join("ro/inner"), fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(top.join("ro"), fs::Permissions::from_mode(0o500)).unwrap();
    assert!(fs::remove_dir_all(&top).is_err(), "plain remove_dir_all stops at the read-only directory");
    super::remove_tree(&top).unwrap();
    assert!(!top.exists());
    super::remove_tree(&top).unwrap();
}

#[test]
fn a_backup_with_a_read_only_directory_is_deleted_after_the_mount_check() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir_all(source.join("ro")).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("ro/a.txt"), b"alpha").unwrap();
    fs::set_permissions(source.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();
    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    job.switch().unwrap();
    let backup = find_backup(root.path());
    fake_mount(&backup, &source);
    job.verify_mount().unwrap();
    job.discard_backup().unwrap();
    assert!(!backup.exists());
    fs::set_permissions(source.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
}

// ---- what the source lost between import and verify leaves the vault ----

#[test]
fn files_deleted_after_the_import_are_deleted_from_the_vault() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir_all(source.join("keep")).unwrap();
    fs::create_dir(source.join("gone-dir")).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("keep/a.txt"), b"a").unwrap();
    fs::write(source.join("gone-dir/b.txt"), b"b").unwrap();
    fs::write(source.join("temp.txt"), b"t").unwrap();
    std::os::unix::fs::symlink("keep/a.txt", source.join("gone-link")).unwrap();
    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    fs::remove_file(source.join("temp.txt")).unwrap();
    fs::remove_file(source.join("gone-link")).unwrap();
    fs::remove_dir_all(source.join("gone-dir")).unwrap();
    job.verify(&mut vault).unwrap();
    let names: Vec<String> = vault.list(crymovault::Id::ROOT).unwrap().into_iter().map(|item| item.name).collect();
    assert_eq!(names, ["keep"]);
    job.switch().unwrap();
    let backup = find_backup(root.path());
    fake_mount(&backup, &source);
    job.verify_mount().unwrap();
}

#[test]
fn the_switched_mount_point_is_read_only_from_the_start() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("data");
    let vault_dir = root.path().join("vault");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("a.txt"), b"a").unwrap();
    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &root.path().join("work")).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    job.switch().unwrap();
    assert_eq!(fs::metadata(&source).unwrap().permissions().mode() & 0o777, 0o555);
    assert!(fs::write(source.join("plain.txt"), b"x").is_err(), "nothing lands before the mount");
    job.rollback().unwrap();
}

#[test]
fn a_directory_is_held_by_one_crymomount_at_a_time() {
    let root = tempfile::tempdir().unwrap();
    let home = Home::new(root.path());
    let dir = root.path().join("data");
    let first = super::hold(&home, &dir).unwrap();
    assert!(super::hold(&home, &dir).is_err());
    assert!(super::hold(&home, &root.path().join("other")).is_ok());
    drop(first);
    assert!(super::hold(&home, &dir).is_ok());
}

// ---- full POSIX surface in the tree (procedure mapping and POSIX semantics in docs/MOUNT.md) ----

#[test]
fn hard_links_share_one_entry_and_stay_hard_links_after_publish() {
    let env = Env::new();
    let mut session = env.open();
    session.create("a").unwrap();
    session.write("a", 0, b"shared").unwrap();
    session.link("a", "b").unwrap();
    session.mkdir("d").unwrap();
    session.link("b", "d/c").unwrap();
    let a = session.attr("a").unwrap();
    assert_eq!((a.nlink, session.attr("d/c").unwrap().fileid), (3, a.fileid));
    assert_eq!(session.read("d/c", 0, 10).unwrap(), b"shared");
    session.write("b", 6, b"!").unwrap();
    assert_eq!(session.read("a", 0, 10).unwrap(), b"shared!");
    assert_eq!(session.list("").unwrap(), ["a", "b", "d"]);
    // Dropping the holder's name keeps the entry under another.
    session.unlink("a").unwrap();
    assert_eq!(session.read("b", 0, 10).unwrap(), b"shared!");
    assert_eq!(session.attr("b").unwrap().nlink, 2);
    session.rename("d", "e").unwrap();
    assert_eq!(session.read("e/c", 0, 10).unwrap(), b"shared!");
    assert!(session.path_of(a.fileid).is_some());
    session.publish().unwrap();
    drop(session);
    let mut session = env.open();
    assert_eq!(session.list("").unwrap(), ["b", "e"]);
    assert_eq!(session.read("b", 0, 10).unwrap(), b"shared!");
    assert_eq!(session.read("e/c", 0, 10).unwrap(), b"shared!");
    // The vault keeps the hard link; both names are one entry after a remount.
    let b = session.attr("b").unwrap();
    assert_eq!((b.nlink, session.attr("e/c").unwrap().fileid), (2, b.fileid), "still one entry with two names");
    session.write("e/c", 7, b"?").unwrap();
    session.close_file("e/c").unwrap();
    assert_eq!(session.read("b", 0, 10).unwrap(), b"shared!?");
    session.unlink("b").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("").unwrap(), ["e"]);
    assert_eq!(session.read("e/c", 0, 10).unwrap(), b"shared!?");
    assert_eq!(session.attr("e/c").unwrap().nlink, 1);
}

#[test]
fn special_files_survive_publish_and_remount() {
    let env = Env::new();
    let mut session = env.open();
    session.mknod("pipe", Special::Fifo, 0o600, 0).unwrap();
    session.mknod("dev", Special::Char, 0o644, (1 << 24) | 3).unwrap();
    let pipe = session.attr("pipe").unwrap();
    assert_eq!((pipe.special, pipe.mode, pipe.size), (Some(Special::Fifo), Some(0o600), 0));
    assert_eq!(session.attr("dev").unwrap().rdev, (1 << 24) | 3);
    assert!(session.read("pipe", 0, 1).is_err());
    assert!(session.mknod("pipe", Special::Socket, 0o600, 0).is_err());
    session.save_snapshot().unwrap();
    drop(session);
    let mut session = env.open();
    assert_eq!(session.attr("pipe").unwrap().special, Some(Special::Fifo), "kept in the snapshot");
    session.publish().unwrap();
    drop(session);
    // Special files are entries of the vault, with their mode and device number.
    let mut session = env.open();
    let pipe = session.attr("pipe").unwrap();
    assert_eq!((pipe.special, pipe.mode), (Some(Special::Fifo), Some(0o600)));
    let dev = session.attr("dev").unwrap();
    assert_eq!((dev.special, dev.mode, dev.rdev), (Some(Special::Char), Some(0o644), (1 << 24) | 3));
    session.unlink("pipe").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert!(session.attr("pipe").is_err());
    assert_eq!(session.attr("dev").unwrap().rdev, (1 << 24) | 3);
}

#[test]
fn an_appledouble_file_follows_its_file() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for (name, bytes) in
        [("d/a.txt", b"a" as &[u8]), ("d/._a.txt", b"xattr-a"), ("d/b.txt", b"b"), ("d/._b.txt", b"xattr-b")]
    {
        session.create(name).unwrap();
        session.write(name, 0, bytes).unwrap();
    }
    session.rename("d/a.txt", "d/c.txt").unwrap();
    assert_eq!(session.list("d").unwrap(), ["._b.txt", "._c.txt", "b.txt", "c.txt"]);
    assert_eq!(session.read("d/._c.txt", 0, 10).unwrap(), b"xattr-a");
    // Over a file that had its own sidecar: that sidecar goes with it.
    session.rename("d/c.txt", "d/b.txt").unwrap();
    assert_eq!(session.list("d").unwrap(), ["._b.txt", "b.txt"]);
    assert_eq!(session.read("d/._b.txt", 0, 10).unwrap(), b"xattr-a");
    // A plain file renamed over one with a sidecar drops the stale sidecar.
    session.create("d/plain").unwrap();
    session.rename("d/plain", "d/b.txt").unwrap();
    assert_eq!(session.list("d").unwrap(), ["b.txt"]);
    session.create("d/._b.txt").unwrap();
    session.unlink("d/b.txt").unwrap();
    // The client removes the sidecar itself; the server leaves its handle valid until then.
    assert_eq!(session.list("d").unwrap(), ["._b.txt"]);
    session.unlink("d/._b.txt").unwrap();
    assert!(session.list("d").unwrap().is_empty());
    // An orphan sidecar follows its directory like any file during the mount.
    session.create("d/._orphan").unwrap();
    session.rename("d", "e").unwrap();
    assert_eq!(session.list("e").unwrap(), ["._orphan"]);
}

#[test]
fn sidecars_the_mount_writes_are_never_committed_and_are_gone_after_a_remount() {
    // Extended attributes are not kept (extended attributes and `._` sidecars in docs/MOUNT.md):
    // the `._name` files the NFS client writes for them live in the mount only.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for (name, bytes) in [("d/a.txt", b"a" as &[u8]), ("d/._a.txt", b"xattr-a"), ("d/._d-only", b"x")] {
        session.create(name).unwrap();
        session.write(name, 0, bytes).unwrap();
    }
    let written = crate::now_ms();
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1, "only a.txt");
    assert_eq!(session.read("d/._a.txt", 0, 10).unwrap(), b"xattr-a", "still readable in this mount");
    assert!(session.quiet_for_tests(written + 3_000, 3_000), "a sidecar does not keep the tree busy");
    let other = other_device(&env);
    assert!(other.resolve("d/a.txt").is_ok());
    assert!(other.resolve("d/._a.txt").is_err() && other.resolve("d/._d-only").is_err());
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.list("d").unwrap(), ["a.txt"], "gone after a remount");
}

#[test]
fn a_dot_underscore_file_already_in_the_vault_stays_an_ordinary_file() {
    // Protect imports `._name` files as the ordinary files they are on APFS; edits through the
    // mount are committed like any other file's.
    let env = Env::new();
    let mut vault = other_device(&env);
    let upload = |name: &str, bytes: &'static [u8]| crymovault::Upload {
        thumbnail: None,
        attrs: crymovault::UploadAttrs::default(),
        name: name.into(),
        size: bytes.len() as u64,
        reader: Box::new(bytes),
    };
    vault.put_files(crymovault::Id::ROOT, vec![upload("._kept", b"old")]).unwrap();
    drop(vault);
    let mut session = env.open();
    session.write("._kept", 0, b"new").unwrap();
    let written = crate::now_ms();
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1);
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("._kept", 0, 10).unwrap(), b"new");
}

#[test]
fn exclusive_create_is_idempotent_per_verifier() {
    let env = Env::new();
    let mut session = env.open();
    session.create_exclusive("x", 7).unwrap();
    session.create_exclusive("x", 7).unwrap();
    assert!(session.create_exclusive("x", 8).is_err());
    session.create("y").unwrap();
    assert!(session.create_exclusive("y", 1).is_err());
}

#[test]
fn setattr_sets_owner_and_both_times_apart() {
    let env = Env::new();
    let mut session = env.open();
    session.create("f").unwrap();
    session.write("f", 0, b"12345").unwrap();
    let attrs = SetAttrs {
        size: Some(2),
        mode: Some(0o640),
        uid: Some(1234),
        gid: Some(20),
        atime: Some(TimeSet::At(1_000_000_000_123_456_789)),
        mtime: Some(TimeSet::At(1_500_000_000_987_654_321)),
    };
    session.set_attrs("f", &attrs).unwrap();
    let f = session.attr("f").unwrap();
    assert_eq!((f.size, f.mode, f.uid, f.gid), (2, Some(0o640), 1234, 20));
    assert_eq!(
        (f.atime_ns, f.mtime_ns, f.mtime_ms),
        (1_000_000_000_123_456_789, 1_500_000_000_987_654_321, 1_500_000_000_987)
    );
    assert!(f.ctime_ns > f.mtime_ns);
    session.set_attrs("f", &SetAttrs { atime: Some(TimeSet::Now), ..SetAttrs::default() }).unwrap();
    let g = session.attr("f").unwrap();
    assert!(g.atime_ns > f.atime_ns && g.mtime_ns == f.mtime_ns);
    session.save_snapshot().unwrap();
    drop(session);
    let session = env.open();
    let h = session.attr("f").unwrap();
    assert_eq!((h.uid, h.atime_ns, h.mtime_ns), (1234, g.atime_ns, f.mtime_ns), "kept in the snapshot");
}

#[test]
fn idle_commit_takes_files_nobody_writes_to() {
    let env = Env::new();
    let mut session = env.open();
    session.create("log").unwrap();
    session.write("log", 0, b"line\n").unwrap();
    let written = session.attr("log").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 1_000, 3_000, 30_000).unwrap(), 0, "too soon");
    session.create("sparse").unwrap();
    session.truncate("sparse", 4096).unwrap();
    let later = session.attr("sparse").unwrap().mtime_ms.max(written);
    assert_eq!(session.commit_idle(later + 10_000, 3_000, 30_000).unwrap(), 1, "the file with a hole waits");
    assert_eq!(blocks(&env.store), 1);
    assert_eq!(session.commit_idle(written + 20_000, 3_000, 30_000).unwrap(), 0, "nothing new");
    drop(session);
    let session = env.open();
    assert_eq!(session.read("log", 0, 10).unwrap(), b"line\n");
}

#[test]
fn fileids_are_stable_across_rename_and_snapshot() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    session.create("d/f").unwrap();
    let before = session.attr("d/f").unwrap().fileid;
    session.rename("d", "e").unwrap();
    assert_eq!(session.attr("e/f").unwrap().fileid, before);
    assert_eq!(session.path_of(before).as_deref(), Some("e/f"));
    assert_eq!(session.path_of(1).as_deref(), Some(""));
    session.save_snapshot().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.attr("e/f").unwrap().fileid, before);
    assert_ne!(session.attr("e").unwrap().fileid, before);
}

#[test]
fn new_small_files_share_blocks_when_committed_together() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("history").unwrap();
    for index in 0..50 {
        let path = format!("history/h{index:04}");
        session.create(&path).unwrap();
        session.write(&path, 0, format!("entry {index}\n").as_bytes()).unwrap();
    }
    let written = session.attr("history/h0000").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 10_000, 3_000, 30_000).unwrap(), 50);
    assert_eq!(blocks(&env.store), 1, "fifty idle files went up in one block");
    drop(session);
    let session = env.open();
    assert_eq!(session.read("history/h0049", 0, 20).unwrap(), b"entry 49\n");
}

#[test]
fn a_folder_copy_across_directories_is_one_block() {
    let env = Env::new();
    let mut session = env.open();
    for dir in 0..10 {
        session.mkdir(&format!("d{dir}")).unwrap();
        for file in 0..5 {
            let path = format!("d{dir}/f{file}");
            session.create(&path).unwrap();
            session.write(&path, 0, &[7u8; 2000]).unwrap();
            let sidecar = format!("d{dir}/._f{file}");
            session.create(&sidecar).unwrap();
            session.write(&sidecar, 0, &[0u8; 4096]).unwrap();
        }
    }
    let last = session.attr("d9/f4").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(last + 1_000, 3_000, 30_000).unwrap(), 0, "the tree is not quiet yet");
    assert_eq!(session.commit_idle(last + 3_000, 3_000, 30_000).unwrap(), 50, "the sidecars stay in the mount");
    assert_eq!(blocks(&env.store), 1, "fifty files in ten directories share one block");
    drop(session);
    let session = env.open();
    assert_eq!(session.read("d3/f2", 0, 3).unwrap(), [7, 7, 7]);
}

#[test]
fn small_changed_files_are_rewritten_in_the_same_batch() {
    let env = Env::new();
    let mut session = env.open();
    for index in 0..10 {
        let path = format!("c{index}.json");
        session.create(&path).unwrap();
        session.write(&path, 0, b"{\"v\":1}").unwrap();
    }
    session.publish().unwrap();
    let before = blocks(&env.store);
    for index in 0..10 {
        session.write(&format!("c{index}.json"), 5, b"2").unwrap();
    }
    let last = session.attr("c9.json").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(last + 3_000, 3_000, 30_000).unwrap(), 10);
    assert_eq!(blocks(&env.store), before + 1, "ten edited files make one block, not ten");
    drop(session);
    let session = env.open();
    assert_eq!(session.read("c4.json", 0, 10).unwrap(), b"{\"v\":2}");
}

#[test]
fn a_file_nobody_touches_for_long_goes_while_another_keeps_writing() {
    let env = Env::new();
    let mut session = env.open();
    session.create("quiet.txt").unwrap();
    session.write("quiet.txt", 0, b"q").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    session.create("busy.log").unwrap();
    session.write("busy.log", 0, b"b").unwrap();
    let busy_at = session.attr("busy.log").unwrap().mtime_ms;
    // busy.log was just written: the tree is not quiet, but quiet.txt waited long enough.
    assert_eq!(session.commit_idle(busy_at + 5, 3_000, 15).unwrap(), 1);
    assert_eq!(session.attr("quiet.txt").unwrap().size, 1);
    assert_eq!(blocks(&env.store), 1);
}

#[test]
fn maintenance_waits_for_a_quiet_tree_and_runs_once_due() {
    let env = Env::new();
    let mut session = env.open();
    session.create("doc.txt").unwrap();
    session.write("doc.txt", 0, b"first").unwrap();
    let written = session.attr("doc.txt").unwrap().mtime_ms;
    // Pending bytes: never, however long ago the write was.
    assert!(session.maintain_if_due(written + 60_000, 10_000).unwrap().is_none());
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1);
    // Committed, but a new file drops no version and writes few pages: not due.
    assert!(session.maintain_if_due(written + 60_000, 10_000).unwrap().is_none());
    session.truncate("doc.txt", 0).unwrap();
    session.write("doc.txt", 0, b"second").unwrap();
    let rewritten = session.attr("doc.txt").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(rewritten + 3_000, 3_000, 30_000).unwrap(), 1);
    let before = env.store.snapshot().len();
    assert!(session.maintain_if_due(rewritten + 3_000, 10_000).unwrap().is_none(), "written too recently");
    let report = session.maintain_if_due(rewritten + 10_000, 10_000).unwrap().expect("quiet and a version dropped");
    assert_eq!(report.status, crymovault::MaintenanceStatus::Reclaimed);
    assert!(env.store.snapshot().len() < before, "the first version's block and pages went");
    assert!(session.maintain_if_due(rewritten + 20_000, 10_000).unwrap().is_none());
    assert_eq!(session.read("doc.txt", 0, 16).unwrap(), b"second");
}

#[test]
fn a_mount_keeps_working_after_maintenance_compacted_its_files() {
    let env = Env::new();
    let mut session = env.open();
    // Two batches, two under-filled blocks.
    for (n, body) in [(0, b"first file".as_slice()), (1, b"second file".as_slice())] {
        let path = format!("f{n}.txt");
        session.create(&path).unwrap();
        session.write(&path, 0, body).unwrap();
        let written = session.attr(&path).unwrap().mtime_ms;
        assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1);
    }
    assert_eq!(blocks(&env.store), 2);
    // A rewrite drops a version: maintenance is due once the tree is quiet.
    session.truncate("f0.txt", 0).unwrap();
    session.write("f0.txt", 0, b"first file, again").unwrap();
    let rewritten = session.attr("f0.txt").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(rewritten + 3_000, 3_000, 30_000).unwrap(), 1);
    let report = session.maintain_if_due(rewritten + 10_000, 10_000).unwrap().expect("due");
    assert_eq!(report.compacted_blocks, 2, "{report:?}");
    assert_eq!(blocks(&env.store), 1);
    assert_eq!(session.read("f0.txt", 0, 64).unwrap(), b"first file, again");
    assert_eq!(session.read("f1.txt", 0, 64).unwrap(), b"second file");
    // Writing on after the versions changed under the tree.
    session.write("f1.txt", 11, b" and more").unwrap();
    let again = session.attr("f1.txt").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(again + 3_000, 3_000, 30_000).unwrap(), 1);
    drop(session);
    let session = env.open();
    assert_eq!(session.read("f1.txt", 0, 64).unwrap(), b"second file and more");
    assert_eq!(session.read("f0.txt", 0, 64).unwrap(), b"first file, again");
}

fn data_files(env: &Env) -> Vec<std::path::PathBuf> {
    let mut out: Vec<_> = fs::read_dir(&env.cache)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("cache.") && name.ends_with(".data")
        })
        .collect();
    out.sort();
    out
}

#[test]
fn pending_bytes_live_in_the_data_file_and_the_snapshot_stays_small() {
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let body: Vec<u8> = (0..3u32 << 20).map(|i| (i % 251) as u8).collect();
    for (n, chunk) in body.chunks(128 << 10).enumerate() {
        session.write("big.bin", (n * (128 << 10)) as u64, chunk).unwrap();
    }
    session.save_snapshot().unwrap();
    let snapshot = fs::metadata(env.cache.join("cache.snap")).unwrap().len();
    assert!(snapshot < 64 << 10, "the snapshot holds offsets, not bytes: {snapshot}");
    let files = data_files(&env);
    assert_eq!(files.len(), 1);
    assert!(fs::metadata(&files[0]).unwrap().len() >= 3 << 20);
    let plain = fs::read(&files[0]).unwrap();
    assert!(!plain.windows(64).any(|w| w == &body[1000..1064]), "the data file is encrypted");
    drop(session); // kill -9
    let session = env.open();
    assert_eq!(session.read("big.bin", 0, 3 << 20).unwrap(), body);
    assert_eq!(session.read("big.bin", 1_000_000, 10).unwrap(), &body[1_000_000..1_000_010]);
}

#[test]
fn writes_after_the_last_snapshot_come_back_from_the_journal() {
    let env = Env::new();
    let mut session = env.open();
    session.create("log.txt").unwrap();
    session.write("log.txt", 0, b"first ").unwrap();
    session.save_snapshot().unwrap();
    session.write("log.txt", 6, b"second").unwrap();
    drop(session); // kill -9 before any snapshot named the second write: the journal has it
    let mut session = env.open();
    assert_eq!(session.read("log.txt", 0, 20).unwrap(), b"first second");
    session.write("log.txt", 6, b"third!").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    let mut session = env.open();
    assert_eq!(session.read("log.txt", 0, 20).unwrap(), b"first third!");
    session.publish().unwrap();
    assert!(data_files(&env).is_empty(), "unmount removes the data file with the snapshot");
    assert!(!env.cache.join("cache.snap").exists());
}

#[test]
fn a_damaged_or_missing_data_file_refuses_the_mount() {
    let env = Env::new();
    let mut session = env.open();
    session.create("doc.txt").unwrap();
    session.write("doc.txt", 0, b"hello").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    let file = data_files(&env).remove(0);
    let saved = fs::read(&file).unwrap();
    // Shorter than a span's record: refused when the snapshot is loaded.
    fs::write(&file, &saved[..10]).unwrap();
    assert!(env.try_open().is_err());
    // The right length, wrong bytes: refused when the bytes are read.
    let mut flipped = saved.clone();
    *flipped.last_mut().unwrap() ^= 1;
    fs::write(&file, &flipped).unwrap();
    let session = env.try_open().unwrap();
    assert!(session.read("doc.txt", 0, 5).is_err());
    drop(session);
    fs::remove_file(&file).unwrap();
    assert!(env.try_open().is_err());
    fs::write(&file, &saved).unwrap();
    assert_eq!(env.open().read("doc.txt", 0, 5).unwrap(), b"hello");
}

#[test]
fn the_data_file_is_rewritten_once_four_times_more_of_it_is_dead_than_live() {
    let env = Env::new();
    let mut session = env.open();
    session.create("doc.bin").unwrap();
    let body = vec![1u8; 1 << 20];
    for round in 0..4u8 {
        session.write("doc.bin", 0, &vec![round + 1; 1 << 20]).unwrap();
        session.save_snapshot().unwrap();
    }
    assert!(!session.rewrite_data_file(1 << 20).unwrap(), "3 MiB dead, 1 MiB live: not yet");
    for round in 4..6u8 {
        session.write("doc.bin", 0, &vec![round + 1; 1 << 20]).unwrap();
        session.save_snapshot().unwrap();
    }
    let before = data_files(&env);
    assert!(fs::metadata(&before[0]).unwrap().len() >= 6 << 20);
    assert!(!session.rewrite_data_file(64 << 20).unwrap(), "below the dead-bytes floor");
    assert!(session.rewrite_data_file(1 << 20).unwrap());
    let after = data_files(&env);
    assert_eq!(after.len(), 1, "the old generation is out of the way (removed in the background)");
    assert_ne!(after[0], before[0]);
    assert!(fs::metadata(&after[0]).unwrap().len() < (1 << 20) + 4096);
    assert!(!session.rewrite_data_file(1 << 20).unwrap(), "nothing dead any more");
    assert_eq!(session.read("doc.bin", 0, 1 << 20).unwrap(), vec![6u8; 1 << 20]);
    drop(session); // kill -9: the snapshot points into the new generation
    let session = env.open();
    assert_eq!(session.read("doc.bin", 0, 1 << 20).unwrap(), vec![6u8; 1 << 20]);
    let _ = body;
}

#[test]
fn a_large_sequential_file_is_one_span_and_survives_the_rewrite_in_pieces() {
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let body: Vec<u8> = (0..12u32 << 20).map(|i| (i % 239) as u8).collect();
    for round in 0..5u8 {
        for (n, chunk) in body.chunks(128 << 10).enumerate() {
            let mut chunk = chunk.to_vec();
            chunk[0] = round;
            session.write("big.bin", (n * (128 << 10)) as u64, &chunk).unwrap();
        }
    }
    assert_eq!(session.span_count("big.bin"), 1, "96 sequential writes chain into one span");
    let mut expected = body.clone();
    for chunk in expected.chunks_mut(128 << 10) {
        chunk[0] = 4;
    }
    assert!(session.rewrite_data_file(1 << 20).unwrap(), "four rounds are dead");
    assert_eq!(session.span_count("big.bin"), 1, "copied in 8 MiB pieces into consecutive records");
    assert_eq!(session.read("big.bin", 0, 12 << 20).unwrap(), expected);
    assert_eq!(session.read("big.bin", (8 << 20) - 3, 10).unwrap(), expected[(8 << 20) - 3..(8 << 20) + 7]);
    session.save_snapshot().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("big.bin", 0, 12 << 20).unwrap(), expected);
}

// ---- a large new file streams into one upload session (commits in docs/MOUNT.md) ----

fn commits(env: &Env) -> usize {
    env.store.snapshot().keys().filter(|key| key.starts_with("o/")).count()
}

#[test]
fn a_large_new_file_streams_block_by_block_and_finishes_with_one_commit() {
    let env = Env::new();
    let mut session = env.open();
    session.create("video.bin").unwrap();
    let body: Vec<u8> = (0..20u32 << 20).map(|i| (i % 241) as u8).collect();
    let pages_before = commits(&env);
    for (n, chunk) in body.chunks(128 << 10).enumerate() {
        session.write("video.bin", (n * (128 << 10)) as u64, chunk).unwrap();
    }
    // Two full blocks went into the stream as they filled; the entry is incomplete until the
    // finish, and the pages written so far are the announcement's (plus an extension).
    assert!(session.streaming("video.bin"));
    assert!(commits(&env) - pages_before <= 12, "{}", commits(&env) - pages_before);
    session.close_file("video.bin").unwrap();
    assert!(session.streams_open() == 0);
    assert_eq!(session.read("video.bin", 0, 20 << 20).unwrap(), body);
    assert_eq!(blocks(&env.store), 3);
    drop(session);
    let session = env.open();
    assert_eq!(session.read("video.bin", (20 << 20) - 10, 10).unwrap(), &body[(20 << 20) - 10..]);
}

#[test]
fn a_stream_cut_short_by_a_crash_with_blocks_left_starts_over_from_the_first_byte() {
    // The stream is gone with the process: what a snapshot says was streamed means nothing
    // after a remount. With more than a block left, a new stream from that mark would leave
    // out the first bytes.
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let body: Vec<u8> = (0..28u32 << 20).map(|i| (i % 251) as u8).collect();
    for (n, chunk) in body.chunks(1 << 20).enumerate() {
        session.write("big.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    assert!(session.streaming("big.bin"));
    session.save_snapshot().unwrap();
    drop(session); // kill -9 after the snapshot recorded the streamed blocks
    let mut session = env.open();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("big.bin", 0, 28 << 20).unwrap(), body);
}

#[test]
fn a_snapshot_taken_mid_stream_does_not_resume_the_stream_after_a_crash() {
    // A snapshot between two streamed blocks recorded how far the stream got; the stream
    // dies with the process. After a remount, more than a block of bytes left must not start
    // a new stream from that mark: the file would lose its first bytes.
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let body: Vec<u8> = (0..40u32 << 20).map(|i| (i % 239) as u8).collect();
    for (n, chunk) in body[..(12 << 20)].chunks(1 << 20).enumerate() {
        session.write("big.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    assert!(session.streaming("big.bin"));
    session.save_snapshot().unwrap();
    for (n, chunk) in body[(12 << 20)..].chunks(1 << 20).enumerate() {
        session.write("big.bin", ((12 << 20) + n * (1 << 20)) as u64, chunk).unwrap();
    }
    drop(session); // kill -9
    let mut session = env.open();
    session.publish().unwrap();
    drop(session);
    let other = other_device(&env);
    assert!(read_vault(&other, "big.bin") == body);
}

#[test]
fn a_stream_cut_short_by_a_crash_is_uploaded_again_from_the_cache() {
    let env = Env::new();
    let mut session = env.open();
    session.create("big.bin").unwrap();
    let body = vec![3u8; 12 << 20];
    for (n, chunk) in body.chunks(1 << 20).enumerate() {
        session.write("big.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    session.save_snapshot().unwrap();
    assert!(session.streaming("big.bin"), "a block went into a stream");
    drop(session); // kill -9: the stream and its incomplete entry are left behind
    let mut session = env.open();
    assert_eq!(session.read("big.bin", 0, 12 << 20).unwrap(), body, "the cache still has every byte");
    session.publish().unwrap();
    assert_eq!(session.list("").unwrap(), ["big.bin"], "no incomplete copy next to the file");
    drop(session);
    let session = env.open();
    assert_eq!(session.read("big.bin", 0, 12 << 20).unwrap(), body);
}

#[test]
fn a_write_below_the_streamed_mark_restarts_the_file_whole() {
    let env = Env::new();
    let mut session = env.open();
    session.create("edited.bin").unwrap();
    let mut body = vec![5u8; 10 << 20];
    for (n, chunk) in body.chunks(1 << 20).enumerate() {
        session.write("edited.bin", (n * (1 << 20)) as u64, chunk).unwrap();
    }
    assert!(session.streaming("edited.bin"));
    session.write("edited.bin", 100, b"patched").unwrap();
    body[100..107].copy_from_slice(b"patched");
    session.close_file("edited.bin").unwrap();
    assert!(session.streams_open() == 0);
    assert_eq!(session.read("edited.bin", 0, 10 << 20).unwrap(), body);
    drop(session);
    let session = env.open();
    assert_eq!(session.read("edited.bin", 0, 200).unwrap(), &body[..200]);
    assert_eq!(session.list("").unwrap(), ["edited.bin"]);
}

#[test]
fn owner_and_access_time_set_in_the_mount_survive_publish_and_remount() {
    let env = Env::new();
    let mut session = env.open();
    session.create("owned.txt").unwrap();
    session.write("owned.txt", 0, b"mine").unwrap();
    session.close_file("owned.txt").unwrap();
    session
        .set_attrs(
            "owned.txt",
            &SetAttrs {
                uid: Some(501),
                gid: Some(20),
                atime: Some(TimeSet::At(1_600_000_000_123_456_789)),
                ..SetAttrs::default()
            },
        )
        .unwrap();
    let before = session.attr("owned.txt").unwrap();
    assert_eq!((before.uid, before.gid, before.atime_ns), (501, 20, 1_600_000_000_123_456_789));
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    let after = session.attr("owned.txt").unwrap();
    assert_eq!((after.uid, after.gid), (501, 20), "chown reached the vault");
    assert_eq!(after.atime_ns, 1_600_000_000_123_456_789, "an explicit atime reached the vault, to the nanosecond");
    // The content's time is the vault clock's; what it shows is at least millisecond-exact.
    assert_eq!(after.mtime_ns / 1_000_000, after.mtime_ms);
    assert!(after.ctime_ns >= after.mtime_ns);
}

#[test]
fn metadata_calls_journal_and_leave_the_snapshot_to_the_next_flush() {
    let env = Env::new();
    let mut session = env.open();
    // The first change after a load writes the snapshot the journal continues.
    session.mkdir("d").unwrap();
    assert!(env.cache.join("cache.snap").exists());
    let first = fs::read(env.cache.join("cache.snap")).unwrap();
    session.create("d/f").unwrap();
    session.chmod("d/f", 0o600).unwrap();
    assert_eq!(fs::read(env.cache.join("cache.snap")).unwrap(), first, "later calls only journal");
    session.save_snapshot_if_dirty().unwrap();
    assert_ne!(fs::read(env.cache.join("cache.snap")).unwrap(), first);
    let written = fs::metadata(env.cache.join("cache.snap")).unwrap().modified().unwrap();
    session.save_snapshot_if_dirty().unwrap();
    assert_eq!(fs::metadata(env.cache.join("cache.snap")).unwrap().modified().unwrap(), written, "nothing changed");
    session.rename("d/f", "d/g").unwrap();
    drop(session); // kill -9 within a tick: the journal replays the rename over the snapshot
    let session = env.open();
    assert_eq!(session.list("d").unwrap(), ["g"]);
    assert_eq!(session.attr("d/g").unwrap().mode, Some(0o600));
}

#[test]
fn changes_after_a_merge_at_remount_survive_the_next_crash() {
    // While the mount was down another device made a file under the same name: the merge at
    // the remount shows one of them under a conflict name. The journal continues the merged
    // tree, so a write to that name survives a second crash (continuing the snapshot from
    // before the merge would stop the replay at the unknown name).
    let env = Env::new();
    let mut session = env.open();
    session.create("x").unwrap();
    session.write("x", 0, b"mine").unwrap();
    session.save_snapshot_if_dirty().unwrap();
    drop(session); // kill -9
    put(&mut other_device(&env), crymovault::Id::ROOT, "x", b"theirs");
    let mut session = env.open();
    let mut names = session.list("").unwrap();
    names.sort();
    assert_eq!(names.len(), 2, "{names:?}");
    let renamed = names.iter().find(|name| name.as_str() != "x").unwrap().clone();
    let size = session.attr(&renamed).unwrap().size;
    session.write(&renamed, size, b"+more").unwrap();
    session.mkdir("after").unwrap();
    drop(session); // kill -9 again
    let session = env.open();
    let content = session.read(&renamed, 0, 100).unwrap();
    assert!(content.ends_with(b"+more"), "{:?}", String::from_utf8_lossy(&content));
    assert!(session.lookup("after").is_ok());
}

#[test]
fn the_journal_continues_the_snapshot_of_the_first_change_even_before_the_first_byte() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    session.create("d/a").unwrap();
    session.write("d/a", 0, b"alpha").unwrap();
    drop(session); // kill -9 before the idle thread's first tick
    let mut session = env.open();
    assert_eq!(session.read("d/a", 0, 10).unwrap(), b"alpha");
    session.publish().unwrap();
    assert!(!env.cache.join("cache.snap").exists());
    // A snapshot written before any byte has no data file; the writes after it create one.
    session.mkdir("e").unwrap();
    session.save_snapshot_if_dirty().unwrap();
    session.create("e/b").unwrap();
    session.write("e/b", 0, b"beta").unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("e/b", 0, 10).unwrap(), b"beta");
    assert_eq!(session.read("d/a", 0, 10).unwrap(), b"alpha");
}

fn journal_files(env: &Env) -> Vec<std::path::PathBuf> {
    let mut out: Vec<_> = fs::read_dir(&env.cache)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().ends_with(".journal"))
        .collect();
    out.sort();
    out
}

#[test]
fn an_unconfirmed_record_that_fails_authentication_ends_the_journal() {
    // Nothing past the confirmed end was acknowledged to a client, so a damaged complete
    // record there must not refuse the mount for good.
    for damage_data in [false, true] {
        let env = Env::new();
        let mut session = env.open();
        session.create("first").unwrap();
        session.save_snapshot().unwrap();
        session.write("first", 0, b"first").unwrap();
        session.create("later").unwrap();
        session.write("later", 0, b"later").unwrap();
        drop(session);
        let journal = journal_files(&env).remove(0);
        let path = if damage_data { data_files(&env).remove(0) } else { journal.clone() };
        let original = fs::read(&path).unwrap();
        let mut damaged = original.clone();
        damaged[28] ^= 1;
        fs::write(&path, &damaged).unwrap();
        // The mount opens; the journal ends where the damage began (the load writes a new
        // snapshot and generation, so the cut journal itself is gone by now).
        let session = env.open();
        assert_eq!(session.lookup("first").unwrap().1, 0, "the write before the damage is gone with it");
        assert!(session.lookup("later").is_err());
        drop(session);
        assert!(!journal.exists(), "the generation moved on");
        assert!(env.open().lookup("later").is_err());
    }
}

#[test]
fn journal_damage_past_the_confirmed_end_is_cut_and_at_or_below_it_refused() {
    let env = Env::new();
    let mut session = env.open();
    session.create("first").unwrap();
    session.save_snapshot().unwrap();
    session.create("confirmed").unwrap();
    session.make_durable().unwrap();
    session.create("unconfirmed").unwrap();
    drop(session);
    let journal = journal_files(&env).remove(0);
    let intact = fs::read(&journal).unwrap();
    let confirmed_end = {
        // The first record's length word gives where the confirmed record ends.
        let len = u32::from_be_bytes(intact[..4].try_into().unwrap()) as usize;
        28 + len
    };
    assert!(confirmed_end < intact.len());

    // The confirmed record itself damaged: refused, and the file left alone.
    let mut tampered = intact.clone();
    tampered[confirmed_end - 1] ^= 1;
    fs::write(&journal, &tampered).unwrap();
    assert!(env.try_open().is_err());
    assert_eq!(fs::read(&journal).unwrap(), tampered);

    // A record past the confirmed end whose tag fails is the end: the mount opens without
    // it. (A load writes a new generation; the cut journal itself is gone by then.)
    let mut tampered = intact.clone();
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(&journal, &tampered).unwrap();
    let mut session = env.open();
    assert!(session.lookup("confirmed").is_ok());
    assert!(session.lookup("unconfirmed").is_err());
    session.create("again").unwrap();
    drop(session);

    // A tail of zeros (the file grew before the bytes reached the disk) is the end, and the
    // whole records before it stand.
    let journal = journal_files(&env).remove(0);
    let intact = fs::read(&journal).unwrap();
    fs::write(&journal, [intact, vec![0; 4096]].concat()).unwrap();
    let session = env.open();
    assert!(session.lookup("confirmed").is_ok());
    assert!(session.lookup("again").is_ok());
}

#[test]
fn a_rename_onto_a_name_another_writer_took_during_the_mount_settles() {
    // The other writer's entry gets a conflict name; the settle loop must not park this
    // mount's entry under a temporary name again and again (one vault commit per pass, with
    // the session held).
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("dir").unwrap();
    session.create("x").unwrap();
    session.write("x", 0, b"mine").unwrap();
    session.publish().unwrap();
    {
        let mut other = other_device(&env);
        let dir = other.resolve("dir").unwrap();
        put(&mut other, dir, "n", b"theirs");
    }
    session.refresh_vault().unwrap();
    session.rename("x", "dir/n").unwrap();
    session.publish().unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("dir/n", 0, 10).unwrap(), b"mine", "this mount's entry keeps the name");
    let names = session.list("dir").unwrap();
    assert_eq!(names.len(), 2, "{names:?}");
    let conflict = names.iter().find(|name| name.starts_with("n (conflict ")).unwrap();
    assert_eq!(session.read(&format!("dir/{conflict}"), 0, 10).unwrap(), b"theirs");
    assert!(session.lookup("x").is_err());
}

#[test]
fn directory_operations_sync_the_journal_before_returning() {
    // RFC 1813 has them stable on reply, and macOS never sends a COMMIT for a directory: an
    // application's save (write, fsync, rename) must not lose the rename.
    let env = Env::new();
    let mut session = env.open();
    session.create("a").unwrap();
    session.write("a", 0, b"bytes").unwrap();
    session.make_durable().unwrap();
    session.create("unchecked").unwrap();
    assert!(session.journal_unsynced(), "an unchecked create is cheap: the file's COMMIT syncs it");
    let journal = journal_files(&env).remove(0);
    let before = fs::metadata(&journal).unwrap().len();
    session.rename("a", "b").unwrap();
    assert!(!session.journal_unsynced(), "the rename's record was synced");
    assert!(fs::metadata(&journal).unwrap().len() > before, "the rename's record is in the file");
    type Op = Box<dyn Fn(&mut Session) -> Result<(), Fail>>;
    let ops: [(&str, Op); 8] = [
        ("mkdir", Box::new(|s| s.mkdir("d"))),
        ("create_guarded", Box::new(|s| s.create_guarded("g"))),
        ("create_exclusive", Box::new(|s| s.create_exclusive("e", 7))),
        ("symlink", Box::new(|s| s.symlink("l", "b"))),
        ("link", Box::new(|s| s.link("b", "h"))),
        ("mknod", Box::new(|s| s.mknod("p", Special::Fifo, 0o600, 0))),
        ("unlink", Box::new(|s| s.unlink("h"))),
        ("rmdir", Box::new(|s| s.rmdir("d"))),
    ];
    for (name, op) in ops {
        session.write("b", 0, b"dirty").unwrap();
        assert!(session.journal_unsynced());
        op(&mut session).unwrap();
        assert!(!session.journal_unsynced(), "{name} returned with the journal unsynced");
    }
}

#[test]
fn oversized_sidecars_and_extensions_past_free_space_are_refused() {
    // A client-chosen size must not be allocated whole: it would abort the daemon.
    let env = Env::new();
    let mut session = env.open();
    session.create("._x").unwrap();
    session.write("._x", 0, b"xattr").unwrap();
    let fbig = -rustix::io::Errno::FBIG.raw_os_error();
    let nospc = -rustix::io::Errno::NOSPC.raw_os_error();
    let cap = super::state::INLINE_SIDECAR_MAX;
    assert_eq!(super::errno(&session.write("._x", cap, b"z").unwrap_err()), fbig);
    assert_eq!(super::errno(&session.truncate("._x", cap + 1).unwrap_err()), fbig);
    session.truncate("._x", cap).unwrap();
    assert_eq!(session.lookup("._x").unwrap().1, cap);
    assert_eq!(session.read("._x", 0, 5).unwrap(), b"xattr");

    session.create("file").unwrap();
    session.write("file", 0, b"data").unwrap();
    assert_eq!(super::errno(&session.truncate("file", 1 << 62).unwrap_err()), nospc);
    assert_eq!(
        super::errno(&session.set_attrs("file", &SetAttrs { size: Some(1 << 62), ..SetAttrs::default() }).unwrap_err()),
        nospc
    );
    assert_eq!(super::errno(&session.write("file", 1 << 62, b"far").unwrap_err()), nospc);
    assert_eq!(session.lookup("file").unwrap().1, 4, "nothing changed");
    session.truncate("file", 1 << 20).unwrap();
    session.write("file", 1 << 20, b"near").unwrap();
    assert_eq!(session.lookup("file").unwrap().1, (1 << 20) + 4);
}

#[test]
fn mkdir_and_symlink_refuse_a_name_held_by_a_hard_link() {
    // A hard link's name is taken like any node's.
    let env = Env::new();
    let mut session = env.open();
    session.create("a").unwrap();
    session.link("a", "b").unwrap();
    let exist = -rustix::io::Errno::EXIST.raw_os_error();
    assert_eq!(super::errno(&session.mkdir("b").unwrap_err()), exist);
    assert_eq!(super::errno(&session.symlink("b", "a").unwrap_err()), exist);
    assert_eq!(session.list("").unwrap(), ["a", "b"]);
}

#[test]
fn readlink_follows_a_hard_link_to_a_symlink() {
    // The alias name reads the holder's target, not NOENT.
    let env = Env::new();
    let mut session = env.open();
    session.symlink("s", "target").unwrap();
    session.link("s", "h").unwrap();
    assert_eq!(session.readlink("h").unwrap(), "target");
    assert_eq!(session.readlink("s").unwrap(), "target");
}

#[test]
fn a_rejected_cache_is_named_and_discarding_the_record_lets_the_mount_go_on() {
    // A device state restored from a backup is reported as a cache mismatch, not as the
    // vault's generic rollback error; `crymomount cache discard` resets the record.
    let env = Env::new();
    let mut session = env.open();
    session.create("kept").unwrap();
    session.write("kept", 0, b"vault").unwrap();
    session.publish().unwrap();
    session.create("first").unwrap();
    session.write("first", 0, b"old").unwrap();
    session.make_durable().unwrap();
    let older = env.state.saved().unwrap();
    session.write("first", 0, b"new").unwrap();
    session.make_durable().unwrap();
    drop(session);
    let backup = MemoryState::new();
    crymovault::StateFile::save(&*backup, &older).unwrap();
    // The device state of before the second confirmation, with the cache of after it.
    let swapped = Env { store: env.store.clone(), state: backup.clone(), cache: env.cache.clone() };
    assert!(matches!(swapped.try_open(), Err(Fail::CacheMismatch)));
    let mut reset = backup.saved().unwrap();
    reset.discard_mount_cache();
    crymovault::StateFile::save(&*backup, &reset).unwrap();
    super::remove_cache_files(&env.cache).unwrap();
    let session = swapped.open();
    assert_eq!(session.read("kept", 0, 5).unwrap(), b"vault", "what the vault has");
    assert!(session.lookup("first").is_err(), "what only the cache had is gone with it");
    drop(session);
    assert_eq!(super::cache_files(&env.cache).unwrap().0, 0);
}

#[test]
fn the_journal_replays_every_kind_of_change_and_stops_at_a_damaged_tail() {
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    session.create("d/a").unwrap();
    session.write("d/a", 0, b"alpha").unwrap();
    session.save_snapshot_if_dirty().unwrap();
    // Everything after the snapshot goes through the journal only.
    session.create("d/b").unwrap();
    session.write("d/b", 0, b"beta").unwrap();
    session.truncate("d/b", 3).unwrap();
    session.chmod("d/b", 0o640).unwrap();
    session.symlink("d/l", "a").unwrap();
    session.link("d/a", "d/a2").unwrap();
    session.mknod("d/p", Special::Fifo, 0o600, 0).unwrap();
    session.rename("d/a", "d/c").unwrap();
    session.set_times("d/c", 1_234_567_000).unwrap();
    session
        .set_attrs(
            "d/b",
            &SetAttrs { uid: Some(7), gid: Some(8), atime: Some(TimeSet::At(99_000_000_000)), ..SetAttrs::default() },
        )
        .unwrap();
    session.unlink("d/a2").unwrap();
    session.mkdir("e").unwrap();
    session.rmdir("e").unwrap();
    assert_eq!(journal_files(&env).len(), 1);
    drop(session); // kill -9: nothing but the journal knows of all this
    let session = env.open();
    let mut names = session.list("d").unwrap();
    names.sort();
    assert_eq!(names, ["b", "c", "l", "p"]);
    assert_eq!(session.read("d/c", 0, 10).unwrap(), b"alpha");
    assert_eq!(session.read("d/b", 0, 10).unwrap(), b"bet");
    let b = session.attr("d/b").unwrap();
    assert_eq!((b.mode, b.uid, b.gid, b.atime_ns), (Some(0o640), 7, 8, 99_000_000_000));
    assert_eq!(session.attr("d/c").unwrap().mtime_ms, 1_234_567_000);
    assert_eq!(session.readlink("d/l").unwrap(), "a");
    assert_eq!(session.attr("d/p").unwrap().special, Some(Special::Fifo));
    assert!(session.lookup("e").is_err());
    assert_eq!(session.attr("d/c").unwrap().nlink, 1, "the link was removed again");
    drop(session);
    // A torn last record (the crash came mid-append) is ignored; what precedes it stands.
    let mut session = env.open();
    session.create("d/late").unwrap();
    session.write("d/late", 0, b"late").unwrap();
    drop(session);
    let journal = journal_files(&env).remove(0);
    let bytes = fs::read(&journal).unwrap();
    fs::write(&journal, &bytes[..bytes.len() - 7]).unwrap();
    let mut session = env.open();
    assert!(session.lookup("d/late").is_ok(), "the create came before the torn write record");
    assert_eq!(session.read("d/late", 0, 10).unwrap(), b"", "the torn write is gone");
    assert_eq!(session.read("d/c", 0, 10).unwrap(), b"alpha");
    // Changes after the torn tail go where it was cut: a second crash keeps them.
    session.write("d/late", 0, b"again").unwrap();
    session.mkdir("after").unwrap();
    drop(session);
    let session = env.open();
    assert_eq!(session.read("d/late", 0, 10).unwrap(), b"again");
    assert!(session.lookup("after").is_ok());
}

#[test]
fn a_commit_creates_only_the_directories_it_needs_and_a_level_at_once() {
    let env = Env::new();
    let mut session = env.open();
    for dir in ["a", "a/x", "a/x/y", "b", "b/z"] {
        session.mkdir(dir).unwrap();
    }
    session.create("a/x/y/f.txt").unwrap();
    session.write("a/x/y/f.txt", 0, b"deep").unwrap();
    let written = session.attr("a/x/y/f.txt").unwrap().mtime_ms;
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1);
    let mut names: Vec<String> =
        other_device(&env).list(crymovault::Id::ROOT).unwrap().into_iter().map(|i| i.name).collect();
    names.sort();
    assert_eq!(names, ["a"], "only the file's ancestors went, not the empty b/");
    session.publish().unwrap();
    let mut names: Vec<String> =
        other_device(&env).list(crymovault::Id::ROOT).unwrap().into_iter().map(|i| i.name).collect();
    names.sort();
    assert_eq!(names, ["a", "b"]);
    drop(session);
    let session = env.open();
    assert_eq!(session.read("a/x/y/f.txt", 0, 4).unwrap(), b"deep");
    assert!(session.attr("b/z").unwrap().kind == crymovault::Kind::Dir);
}

#[test]
fn listing_and_rmdir_see_only_the_directory_itself_not_prefix_siblings() {
    // `list` and `has_children` take the key range below `dir/`: a sibling whose name merely starts with the directory's name must not leak in.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("a").unwrap();
    session.mkdir("a/b").unwrap();
    session.mkdir("ab").unwrap();
    session.create("a/b/c.txt").unwrap();
    session.create("a/x.txt").unwrap();
    session.create("ab/y.txt").unwrap();
    session.link("a/x.txt", "ab/z-link").unwrap();
    assert_eq!(session.list("").unwrap(), ["a", "ab"]);
    assert_eq!(session.list("a").unwrap(), ["b", "x.txt"]);
    assert_eq!(session.list("a/b").unwrap(), ["c.txt"]);
    assert_eq!(session.list("ab").unwrap(), ["y.txt", "z-link"]);
    assert!(session.rmdir("a/b").is_err(), "not empty");
    session.unlink("a/b/c.txt").unwrap();
    session.rmdir("a/b").unwrap();
    assert!(session.rmdir("a").is_err(), "x.txt is still there");
    session.unlink("a/x.txt").unwrap();
    session.rmdir("a").unwrap();
    assert_eq!(session.list("").unwrap(), ["ab"]);
    assert_eq!(session.list("ab").unwrap(), ["y.txt", "z-link"], "the prefix sibling is untouched");
}

#[test]
fn maintenance_waits_until_the_push_of_deletions_is_done() {
    // The idle thread (docs/MOUNT.md): each batch of deletions retires versions and makes
    // maintenance due, but a run between batches only walks the vault for a few blocks.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("t").unwrap();
    for n in 0..12 {
        let path = format!("t/f{n}");
        session.create(&path).unwrap();
        session.write(&path, 0, b"bytes").unwrap();
    }
    session.publish().unwrap();
    for n in 0..12 {
        session.unlink(&format!("t/f{n}")).unwrap();
    }
    let now = crate::now_ms() + 60_000;
    assert!(session.settle_idle(now, 3_000, 4).unwrap(), "the first batch of four");
    assert!(session.maintain_if_due(now, 0).unwrap().is_none(), "eight deletions still wait");
    while session.settle_idle(now, 3_000, 4).unwrap() {}
    assert!(session.maintain_if_due(now, 0).unwrap().is_some(), "due once the push is done");
    session.finish().unwrap();
}

#[test]
fn idle_steps_report_a_backlog_so_the_next_round_follows_at_once() {
    // The idle thread (docs/MOUNT.md): a full batch means more may wait.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for n in 0..450 {
        let path = format!("d/f{n:03}");
        session.create(&path).unwrap();
        session.write(&path, 0, b"x").unwrap();
    }
    let written = crate::now_ms();
    let commit = Session::IDLE_STEPS[1];
    assert!(commit(&mut session, written + 3_000), "200 of 450");
    assert!(commit(&mut session, written + 3_000), "400 of 450");
    assert!(!commit(&mut session, written + 3_000), "the last 50");
    assert!(!commit(&mut session, written + 3_000), "nothing left");
    for n in 0..450 {
        session.unlink(&format!("d/f{n:03}")).unwrap();
    }
    let settle = Session::IDLE_STEPS[3];
    let now = crate::now_ms() + 60_000;
    let mut rounds = 0;
    while settle(&mut session, now) {
        rounds += 1;
        assert!(rounds < 1_000);
    }
    assert_eq!(session.pending_removals(), 0, "the last round reports no backlog once everything went");
    session.finish().unwrap();
}

#[test]
fn the_idle_thread_snapshots_by_journal_size_or_quiet_not_every_round() {
    // The write cache (docs/MOUNT.md): a round only syncs the journal; the whole-tree snapshot
    // waits for a quiet tree or a journal past its bounds.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    let after_first_change = session.snapshot_generation();
    assert_eq!(after_first_change, 1, "the first change after a load writes the snapshot the journal continues");
    for n in 0..100 {
        session.create(&format!("d/f{n}")).unwrap();
    }
    let checkpoint = Session::IDLE_STEPS[0];
    let now = crate::now_ms();
    checkpoint(&mut session, now);
    checkpoint(&mut session, now + 500);
    assert_eq!(session.snapshot_generation(), 1, "busy rounds write no snapshot");
    checkpoint(&mut session, now + 10_000);
    assert_eq!(session.snapshot_generation(), 2, "a quiet tree gets one");
    checkpoint(&mut session, now + 20_000);
    assert_eq!(session.snapshot_generation(), 2, "and not again without a change");
    // Enough records: every create journals two (the entry, then its owner and times).
    let creates = crate::state::SNAPSHOT_JOURNAL_RECORDS / 2 + 10;
    for n in 0..creates {
        session.create(&format!("d/g{n}")).unwrap();
    }
    checkpoint(&mut session, now + 20_001);
    assert_eq!(session.snapshot_generation(), 3, "the journal grew past its record bound");
    drop(session);
    let session = env.open();
    assert_eq!(session.list("d").unwrap().len() as u64, 100 + creates, "everything journaled or snapshotted is back");
}

#[test]
fn a_batch_upload_carries_the_files_attributes_so_no_attribute_commit_follows() {
    // Commits (docs/MOUNT.md): the idle commit makes no extra commit for the modes and times
    // the client set on the files it has just uploaded.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("d").unwrap();
    for n in 0..5 {
        let path = format!("d/f{n}");
        session.create(&path).unwrap();
        session.write(&path, 0, b"bytes").unwrap();
        session.chmod(&path, 0o640).unwrap();
    }
    let written = crate::now_ms();
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 5);
    let before = commits(&env);
    assert_eq!(session.push_idle_attrs(written + 60_000, 3_000, 100).unwrap(), 0, "they went with the upload");
    assert_eq!(commits(&env), before, "no page written for attributes");
    let other = other_device(&env);
    for n in 0..5 {
        assert_eq!(other.stat(other.resolve(&format!("d/f{n}")).unwrap()).unwrap().mode, Some(0o640));
    }
    session.finish().unwrap();
}

#[test]
fn sidecars_live_in_memory_so_a_rewrite_copies_none_of_them_and_a_load_drops_them() {
    // The sidecars this mount makes are never committed; keeping them in the data file would
    // make every rewrite copy them with the session held, and emptying them would make
    // `listxattr` fail. Their bytes live in memory, shared by content.
    let env = Env::new();
    let mut session = env.open();
    session.create("doc.bin").unwrap();
    session.write("doc.bin", 0, &vec![7u8; 1 << 20]).unwrap();
    for n in 0..64 {
        let path = format!("._f{n}");
        session.create(&path).unwrap();
        session.write(&path, 0, &[9u8; 4096]).unwrap();
    }
    session.create("._g").unwrap();
    session.truncate("._g", 10).unwrap();
    session.write("._g", 2, b"xy").unwrap();
    assert_eq!(session.read("._g", 0, 10).unwrap(), [0, 0, b'x', b'y', 0, 0, 0, 0, 0, 0]);
    let written = crate::now_ms();
    assert_eq!(session.commit_idle(written + 3_000, 3_000, 30_000).unwrap(), 1, "doc.bin only");
    assert!(session.rewrite_data_file(1 << 20).unwrap());
    let after = data_files(&env);
    assert!(fs::metadata(&after[0]).unwrap().len() < 4096, "no sidecar byte was in the data file");
    assert_eq!(session.read("._f0", 0, 4096).unwrap(), vec![9u8; 4096], "still readable in this mount");
    assert_eq!(session.read("doc.bin", 0, 3).unwrap(), [7, 7, 7]);
    // Renamed to an ordinary name, a sidecar becomes an ordinary file and is kept.
    session.rename("._f1", "kept.bin").unwrap();
    drop(session); // kill -9
    let session = env.open();
    assert!(session.lookup("._f0").is_err(), "the mount's sidecars are dropped by a load");
    assert_eq!(session.read("kept.bin", 0, 4096).unwrap(), vec![9u8; 4096]);
}

#[test]
fn maintenance_waits_until_the_push_of_attributes_is_done() {
    // Every batch of pushed attributes commits pages that make maintenance due again; the two
    // must not take turns until the attributes are all out.
    let env = Env::new();
    let mut session = env.open();
    session.mkdir("t").unwrap();
    for n in 0..6 {
        let path = format!("t/f{n}");
        session.create(&path).unwrap();
        session.write(&path, 0, b"bytes").unwrap();
    }
    session.publish().unwrap();
    for n in 0..6 {
        session.chmod(&format!("t/f{n}"), 0o600).unwrap();
    }
    session.unlink("t/f5").unwrap();
    let now = crate::now_ms() + 60_000;
    while session.settle_idle(now, 3_000, 100).unwrap() {}
    assert_eq!(session.push_idle_attrs(now, 3_000, 2).unwrap(), 2, "a full batch, three more wait");
    assert!(session.maintain_if_due(now, 0).unwrap().is_none(), "not between two batches");
    assert_eq!(session.push_idle_attrs(now, 3_000, 2).unwrap(), 2);
    assert!(session.maintain_if_due(now, 0).unwrap().is_none());
    assert_eq!(session.push_idle_attrs(now, 3_000, 2).unwrap(), 1, "the last one");
    assert!(session.maintain_if_due(now, 0).unwrap().is_some(), "once the push is done");
    session.finish().unwrap();
}

#[test]
fn names_that_differ_only_in_normalization_clash() {
    let mut seen = std::collections::BTreeMap::new();
    assert_eq!(super::migrate::clash(&mut seen, "Caf\u{e9}", "docs/Caf\u{e9}"), None);
    assert_eq!(super::migrate::clash(&mut seen, "Cafe", "docs/Cafe"), None);
    assert_eq!(super::migrate::clash(&mut seen, "Cafe\u{301}", "docs/Cafe\u{301}"), Some("docs/Caf\u{e9}".to_string()));
    assert_eq!(Fail::NameClash(vec!["a".into(), "b".into()]).items(), Some(&["a".to_string(), "b".to_string()][..]));
}

#[test]
fn only_the_shape_crymomount_mounts_is_its_own() {
    use super::nfs::is_own_source;
    assert!(is_own_source("localhost:/0123456789abcdef0123456789abcdef/h2"));
    assert!(is_own_source("localhost:/0123456789abcdef0123456789abcdef/vault"));
    for other in [
        "localhost:/Users/me/export",
        "127.0.0.1:/0123456789abcdef0123456789abcdef/h2",
        "localhost:/0123456789ABCDEF0123456789ABCDEF/h2",
        "localhost:/0123456789abcdef0123456789abcde/h2",
        "localhost:/0123456789abcdef0123456789abcdef",
        "localhost:/0123456789abcdef0123456789abcdef/",
        "localhost:/0123456789abcdef0123456789abcdef/a/b",
        "nas.local:/0123456789abcdef0123456789abcdef/h2",
    ] {
        assert!(!is_own_source(other), "{other}");
    }
}

#[test]
fn partial_local_confirmation_preserves_the_next_write_and_hard_link() {
    for missing in 1..=3 {
        let env = Env::new();
        let mut session = env.open();
        session.create("a").unwrap();
        session.write("a", 0, b"old").unwrap();
        session.link("a", "alias").unwrap();
        session.publish().unwrap();
        session.write("a", 0, b"new").unwrap();
        for name in ["b", "c"] {
            session.create(name).unwrap();
            session.write(name, 0, b"new").unwrap();
        }
        session.save_snapshot().unwrap();
        crate::state::CUT_BEFORE_BATCH_SYNC.with(|cut| cut.set(true));
        assert!(session.commit_idle(i64::MAX, 0, 0).is_err());
        drop(session);
        // The vault has the entire batch. Lose only the tail of the local confirmation log.
        let journal = journal_files(&env).remove(0);
        let bytes = fs::read(&journal).unwrap();
        let mut starts = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            starts.push(at);
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 28 + len;
        }
        fs::write(journal, &bytes[..starts[starts.len() - missing]]).unwrap();
        drop(env.open());
        let mut session = env.open();
        assert_eq!(session.read("alias", 0, 3).unwrap(), b"new");
        session.write("a", 3, b"!").unwrap();
        drop(session);
        let mut session = env.open();
        session.publish().unwrap();
        let vault = other_device(&env);
        assert_eq!(vault.list(crymovault::Id::ROOT).unwrap().len(), 4);
        assert_eq!(read_vault(&vault, "alias"), b"new!");
        assert_eq!(read_vault(&vault, "c"), b"new");
    }
}

#[test]
fn a_snapshot_of_another_version_is_refused() {
    // Only the current snapshot layout is read; nothing older is converted.
    let env = Env::new();
    let mut session = env.open();
    session.create("file").unwrap();
    session.write("file", 0, b"bytes").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    let path = env.cache.join("cache.snap");
    let snapshot = fs::read(&path).unwrap();
    let version = b"CMVMOUNT1".len();
    assert_eq!(snapshot[version], 1);
    for other in [0, 2] {
        let mut altered = snapshot.clone();
        altered[version] = other;
        fs::write(&path, &altered).unwrap();
        assert!(matches!(env.try_open(), Err(Fail::Bad("write cache is from another version of CrymoMount"))));
        assert_eq!(fs::read(&path).unwrap(), altered, "the cache is left as it is");
    }
    fs::write(&path, &snapshot).unwrap();
    assert_eq!(env.open().read("file", 0, 5).unwrap(), b"bytes");
}

#[test]
fn confirmed_journal_damage_refuses_recovery_and_keeps_the_files() {
    let env = Env::new();
    let mut session = env.open();
    session.create("first").unwrap();
    session.save_snapshot().unwrap();
    session.create("confirmed").unwrap();
    session.make_durable().unwrap();
    drop(session);
    let journal = journal_files(&env).remove(0);
    let marker = journal.with_extension("seal");
    let bytes = fs::read(&journal).unwrap();
    let seal = fs::read(&marker).unwrap();
    let mut oversized = bytes.clone();
    oversized[..4].copy_from_slice(&(1u32 << 20).to_be_bytes());
    for damaged in [Vec::new(), bytes[..bytes.len() - 1].to_vec(), oversized] {
        fs::write(&journal, &damaged).unwrap();
        assert!(env.try_open().is_err());
        assert_eq!(fs::read(&journal).unwrap(), damaged);
    }
    fs::remove_file(&journal).unwrap();
    assert!(env.try_open().is_err());
    assert!(!journal.exists());
    fs::write(&journal, &bytes).unwrap();
    fs::remove_file(&marker).unwrap();
    assert!(env.try_open().is_err());
    let mut corrupt = seal.clone();
    corrupt[30] ^= 1;
    fs::write(&marker, corrupt).unwrap();
    assert!(env.try_open().is_err());
    assert_eq!(fs::read(&journal).unwrap(), bytes);
    fs::write(&marker, seal).unwrap();
    assert!(env.open().lookup("confirmed").is_ok());
}

#[test]
fn a_failed_snapshot_rotation_keeps_the_previous_seal_and_short_tail_recoverable() {
    let env = Env::new();
    let mut session = env.open();
    session.create("before").unwrap();
    session.save_snapshot().unwrap();
    session.create("confirmed").unwrap();
    session.make_durable().unwrap();
    let journal = journal_files(&env).remove(0);
    let marker = journal.with_extension("seal");
    let original = fs::read(&marker).unwrap();
    let temp = env.cache.join("cache.snap.tmp");
    fs::create_dir(&temp).unwrap();
    assert!(session.save_snapshot().is_err());
    assert_eq!(fs::read(&marker).unwrap(), original);
    fs::remove_dir(temp).unwrap();
    session.create("torn").unwrap();
    drop(session);
    let bytes = fs::read(&journal).unwrap();
    fs::write(&journal, &bytes[..bytes.len() - 1]).unwrap();
    let mut recovered = env.open();
    assert!(recovered.lookup("confirmed").is_ok());
    assert!(recovered.lookup("torn").is_err());
    recovered.mkdir("after").unwrap();
    recovered.make_durable().unwrap();
    drop(recovered);
    let marker = journal_files(&env).remove(0).with_extension("seal");
    let correct = fs::read(&marker).unwrap();
    fs::write(&marker, original).unwrap();
    assert!(env.try_open().is_err());
    fs::write(&marker, correct).unwrap();
    assert!(env.open().lookup("after").is_ok());
}

#[test]
fn paired_rollback_and_stale_cache_after_publish_are_rejected() {
    let env = Env::new();
    let mut session = env.open();
    session.create("first").unwrap();
    session.write("first", 0, b"old").unwrap();
    session.make_durable().unwrap();
    let journal = journal_files(&env).remove(0);
    let seal = journal.with_extension("seal");
    let old = (fs::read(&journal).unwrap(), fs::read(&seal).unwrap());
    session.write("first", 0, b"new").unwrap();
    session.make_durable().unwrap();
    drop(session);
    let latest = (fs::read(&journal).unwrap(), fs::read(&seal).unwrap());
    fs::write(&journal, &old.0).unwrap();
    fs::write(&seal, &old.1).unwrap();
    assert!(env.try_open().is_err());
    assert_eq!(fs::read(&journal).unwrap(), old.0);
    fs::write(&journal, latest.0).unwrap();
    fs::write(&seal, latest.1).unwrap();

    let backup = env.cache.with_extension("saved");
    fs::rename(&env.cache, &backup).unwrap();
    assert!(env.try_open().is_err(), "an empty cache cannot replace confirmed writes");
    fs::remove_dir(&env.cache).unwrap();
    fs::rename(&backup, &env.cache).unwrap();
    let mut recovered = env.open();
    assert_eq!(recovered.read("first", 0, 3).unwrap(), b"new");
    let saved: Vec<_> = fs::read_dir(&env.cache)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.path(), fs::read(entry.path()).unwrap())
        })
        .collect();
    recovered.publish().unwrap();
    drop(recovered);
    for (path, bytes) in saved {
        fs::write(path, bytes).unwrap();
    }
    assert!(env.try_open().is_err(), "published cache cannot reappear");
}

#[test]
fn failed_device_receipt_writes_can_be_retried_or_recovered() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailSave {
        state: Arc<MemoryState>,
        remaining: AtomicUsize,
    }
    impl crymovault::StateFile for FailSave {
        fn save(&self, state: &DeviceState) -> crymovault::Result<()> {
            if self.remaining.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)) == Ok(1) {
                return Err(crymovault::Error::Store("injected device state failure".into()));
            }
            self.state.save(state)
        }
    }
    for checkpoint in [false, true] {
        for fail_at in [1, 2] {
            for reopen in [false, true] {
                let env = Env::new();
                let file = Arc::new(FailSave { state: env.state.clone(), remaining: AtomicUsize::new(0) });
                let mut session = env.try_open_with(file.clone()).unwrap();
                session.create("file").unwrap();
                session.write("file", 0, b"confirmed").unwrap();
                session.make_durable().unwrap();
                session.write("file", 9, b"!").unwrap();
                file.remaining.store(fail_at, Ordering::Relaxed);
                let sync = |session: &mut Session| {
                    if checkpoint { session.save_snapshot() } else { session.make_durable() }
                };
                assert!(sync(&mut session).is_err());
                if reopen {
                    drop(session);
                    session = env.open();
                } else {
                    sync(&mut session).unwrap();
                }
                drop(session);
                assert_eq!(env.open().read("file", 0, 16).unwrap(), b"confirmed!");
            }
        }
    }
}

#[test]
fn restoring_the_device_receipt_together_with_the_cache_is_outside_detection() {
    let env = Env::new();
    let mut session = env.open();
    session.create("file").unwrap();
    session.write("file", 0, b"before").unwrap();
    session.save_snapshot().unwrap();
    let saved_state = env.state.saved().unwrap();
    let backup = env.cache.with_extension("backup");
    fs::create_dir(&backup).unwrap();
    for entry in fs::read_dir(&env.cache).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), backup.join(entry.file_name())).unwrap();
    }
    session.write("file", 0, b"after!").unwrap();
    session.save_snapshot().unwrap();
    drop(session);
    fs::rename(&env.cache, env.cache.with_extension("current")).unwrap();
    fs::rename(&backup, &env.cache).unwrap();
    assert!(matches!(env.try_open(), Err(Fail::CacheMismatch)));
    let mut missing = ciborium::value::Value::serialized(&saved_state).unwrap();
    missing.as_map_mut().unwrap().retain(|(key, _)| key.as_text() != Some("mount_receipts"));
    crymovault::StateFile::save(&*env.state, &missing.deserialized().unwrap()).unwrap();
    assert!(matches!(env.try_open(), Err(Fail::CacheMismatch)));
    crymovault::StateFile::save(&*env.state, &saved_state).unwrap();
    assert_eq!(env.open().read("file", 0, 6).unwrap(), b"before");
}

#[test]
fn independent_caches_reject_each_others_journal_and_data_records() {
    let env = Env::new();
    let other_cache = env.cache.with_extension("other");
    let mut sessions = [env.open(), Session::new(other_device(&env), other_cache.clone()).unwrap()];
    for (session, bytes) in sessions.iter_mut().zip([b"first", b"other"]) {
        session.create("file").unwrap();
        session.write("file", 0, bytes).unwrap();
        session.make_durable().unwrap();
    }
    drop(sessions);
    let journal = journal_files(&env).remove(0);
    for path in [journal, env.cache.join("cache.1.data")] {
        let original = fs::read(&path).unwrap();
        let foreign = fs::read(other_cache.join(path.file_name().unwrap())).unwrap();
        assert_eq!(original.len(), foreign.len());
        fs::write(&path, &foreign).unwrap();
        assert!(env.try_open().is_err());
        assert_eq!(fs::read(&path).unwrap(), foreign);
        fs::write(path, original).unwrap();
    }
    assert_eq!(env.open().read("file", 0, 5).unwrap(), b"first");
}

#[test]
fn a_failed_data_rewrite_keeps_appending_to_the_durable_generation() {
    let env = Env::new();
    let mut session = env.open();
    session.create("file").unwrap();
    for byte in 0..8 {
        session.write("file", 0, &[byte; 512]).unwrap();
    }
    session.save_snapshot().unwrap();
    let blocked = env.cache.join("cache.snap.tmp");
    fs::create_dir(&blocked).unwrap();
    assert!(session.rewrite_data_file(1).is_err());
    fs::remove_dir(blocked).unwrap();
    session.write("file", 512, b"after").unwrap();
    session.make_durable().unwrap();
    drop(session);
    assert_eq!(env.open().read("file", 0, 517).unwrap(), [&[7; 512][..], b"after"].concat());
}

#[test]
fn restored_copies_isolate_appends_and_keep_the_common_prefix() {
    for has_data in [false, true] {
        let env = Env::new();
        let mut original = env.open();
        original.create("file").unwrap();
        let prefix = if has_data { &b"shared"[..] } else { &[] };
        if has_data {
            original.write("file", 0, prefix).unwrap();
        }
        original.save_snapshot().unwrap();
        let state = MemoryState::new();
        crymovault::StateFile::save(&*state, &env.state.saved().unwrap()).unwrap();
        let fork = Env { store: env.store.clone(), state, cache: env.cache.with_extension("fork") };
        fs::create_dir(&fork.cache).unwrap();
        for entry in fs::read_dir(&env.cache).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), fork.cache.join(entry.file_name())).unwrap();
        }
        let mut restored = fork.open();
        for (session, suffix) in [(&mut original, b"first"), (&mut restored, b"other")] {
            session.write("file", prefix.len() as u64, suffix).unwrap();
            session.make_durable().unwrap();
        }
        drop((original, restored));
        let original_data = data_files(&env).remove(0);
        let fork_data = data_files(&fork).remove(0);
        let a = fs::read(&original_data).unwrap();
        let b = fs::read(&fork_data).unwrap();
        assert_eq!(a.len(), b.len());
        for (side, path, correct, wrong) in [(&env, original_data, &a, &b), (&fork, fork_data, &b, &a)] {
            fs::write(&path, wrong).unwrap();
            assert!(side.try_open().is_err());
            fs::write(path, correct).unwrap();
        }
        assert_eq!(env.open().read("file", 0, 32).unwrap(), [prefix, b"first"].concat());
        assert_eq!(fork.open().read("file", 0, 32).unwrap(), [prefix, b"other"].concat());
    }
}

#[test]
fn missing_snapshot_requires_a_trusted_empty_receipt_before_cleaning_remnants() {
    let env = Env::new();
    let mut session = env.open();
    session.create("file").unwrap();
    session.write("file", 0, b"pending").unwrap();
    session.make_durable().unwrap();
    let data = data_files(&env).remove(0);
    let journal = journal_files(&env).remove(0);
    let records = [(&data, fs::read(&data).unwrap()), (&journal, fs::read(&journal).unwrap())];
    session.publish().unwrap();
    drop(session);
    let empty = env.state.saved().unwrap();
    let mut unenrolled = ciborium::value::Value::serialized(&empty).unwrap();
    unenrolled.as_map_mut().unwrap().retain(|(k, _)| k.as_text() != Some("mount_receipts"));
    crymovault::StateFile::save(&*env.state, &unenrolled.deserialized().unwrap()).unwrap();
    for (path, bytes) in &records {
        fs::write(path, bytes).unwrap();
    }
    assert!(env.try_open().is_err());
    for (path, bytes) in &records {
        assert_eq!(fs::read(path).unwrap(), *bytes);
    }

    let unrelated = env.cache.join("cache.notes.data.dead");
    fs::write(&unrelated, b"keep").unwrap();
    crymovault::StateFile::save(&*env.state, &empty).unwrap();
    let snap = env.cache.join("cache.snap");
    std::os::unix::fs::symlink("missing-target", &snap).unwrap();
    assert!(env.try_open().is_err());
    assert!(journal.exists());
    fs::remove_file(snap).unwrap();
    assert_eq!(env.open().read("file", 0, 7).unwrap(), b"pending");
    assert!(!data.exists());
    assert!(!journal.exists());
    assert_eq!(fs::read(unrelated).unwrap(), b"keep");
}

pub(super) fn with_switched_backup(
    run: impl FnOnce(&mut Migrate, &std::path::Path, &std::path::Path, &std::path::Path, &std::path::Path),
) {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    let s = p.join("data");
    let v = p.join("vault");
    let w = p.join("work");
    fs::create_dir(&s).unwrap();
    fs::create_dir(&v).unwrap();
    fs::write(s.join("original"), b"one").unwrap();
    let (mut vault, _) = fresh_vault();
    let mut j = Migrate::start(&s, &v, &w).unwrap();
    assert!(j.import(&mut vault, None).unwrap());
    j.verify(&mut vault).unwrap();
    j.switch().unwrap();
    run(&mut j, &s, &find_backup(p), &w, &v);
}

#[test]
fn cleanup_requires_a_successful_mount_comparison() {
    with_switched_backup(|j, _, b, _, _| {
        assert!(j.discard_backup().is_err() && b.exists());
    });
}

#[test]
fn late_changes_stop_cleanup_before_deleting_any_file() {
    with_switched_backup(|j, s, b, _, _| {
        fake_mount(b, s);
        j.verify_mount().unwrap();
        fs::write(b.join("late"), b"new").unwrap();
        fs::write(b.join("original"), b"two").unwrap();
        assert!(j.discard_backup().is_err());
        assert!(b.join("late").exists() && b.join("original").exists());
    });
}

#[test]
fn cleanup_refuses_a_replaced_backup() {
    with_switched_backup(|j, s, b, w, v| {
        fake_mount(b, s);
        j.verify_mount().unwrap();
        fs::rename(b, b.with_extension("moved")).unwrap();
        fs::create_dir(b).unwrap();
        fs::write(b.join("other"), b"new").unwrap();
        assert!(Migrate::open(w, v).unwrap().discard_backup().is_err());
        assert!(b.join("other").exists());
    });
}

#[test]
fn repeating_cleanup_preserves_a_reused_path() {
    with_switched_backup(|j, s, b, w, v| {
        fake_mount(b, s);
        j.verify_mount().unwrap();
        j.discard_backup().unwrap();
        fs::create_dir(b).unwrap();
        fs::write(b.join("other"), b"new").unwrap();
        assert!(Migrate::open(w, v).unwrap().discard_backup().is_err());
        assert!(b.join("other").exists());
    });
}

#[test]
fn missing_backup_preserves_the_mount_point() {
    with_switched_backup(|j, s, b, _, _| {
        fs::rename(b, b.with_extension("moved")).unwrap();
        let result = j.rollback();
        assert!(result.is_err() && s.is_dir());
    });
}

#[test]
fn rollback_refuses_a_replaced_backup() {
    with_switched_backup(|j, s, b, _, _| {
        fs::rename(b, b.with_extension("moved")).unwrap();
        fs::create_dir(b).unwrap();
        fs::write(b.join("other"), b"new").unwrap();
        assert!(j.rollback().is_err() && !s.join("other").exists());
    });
}

#[test]
fn failed_open_file_scan_is_not_an_empty_selection() {
    let root = tempfile::tempdir().unwrap();
    assert!(super::open_files(&root.path().join("absent")).is_err());
}

#[test]
fn rollback_recognizes_a_restored_source_after_a_failed_save() {
    with_switched_backup(|j, s, b, w, v| {
        let tmp = w.join("migrate.cbor.tmp");
        fs::create_dir(&tmp).unwrap();
        assert!(j.rollback().is_err());
        assert!(!b.exists());
        assert_eq!(fs::read(s.join("original")).unwrap(), b"one");
        fs::remove_dir(tmp).unwrap();
        assert!(Migrate::open(w, v).unwrap().rollback().is_ok(), "already restored, retry refused");
    });
}

#[test]
fn cleanup_retries_the_failed_phase_save_on_the_same_handle() {
    with_switched_backup(|j, s, b, w, _| {
        fake_mount(b, s);
        j.verify_mount().unwrap();
        let tmp = w.join("migrate.cbor.tmp");
        fs::create_dir(&tmp).unwrap();
        assert!(j.discard_backup().is_err());
        assert!(b.exists());
        assert!(j.discard_backup().is_err() && b.exists(), "retry on same handle deleted before Cleaning was saved");
    });
}

#[test]
fn reopening_does_not_bypass_a_failed_phase_save() {
    with_switched_backup(|j, s, b, w, v| {
        fake_mount(b, s);
        j.verify_mount().unwrap();
        fs::create_dir(w.join("migrate.cbor.tmp")).unwrap();
        assert!(j.discard_backup().is_err());
        assert!(b.exists());
        assert!(Migrate::open(w, v).unwrap().discard_backup().is_err() && b.exists());
    });
}

#[test]
fn finished_cleanup_is_idempotent() {
    with_switched_backup(|j, s, b, w, v| {
        fake_mount(b, s);
        j.verify_mount().unwrap();
        j.discard_backup().unwrap();
        assert!(!b.exists());
        assert!(Migrate::open(w, v).unwrap().discard_backup().is_ok());
    });
}
