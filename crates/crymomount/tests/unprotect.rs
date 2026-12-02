//! Exercise the normal recovery command against temporary registered folders without NFS.
#![cfg(target_os = "macos")]
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;

use crymomount::{Entry, Home, Registry, Stage};
use crymovault::{
    Access, DeviceState, FileState, Id, KdfParams, LocalStore, MemoryState, Secret, SystemClock, Vault, VaultConfig,
};
use tempfile::TempDir;

struct Folder {
    _temp: TempDir,
    home: Home,
    target: PathBuf,
    entry: Entry,
}

impl Folder {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let home = Home::new(root.join("home"));
        let target = root.join("files");
        fs::create_dir(&target).unwrap();
        // The child clears XDG_DATA_HOME. Keep its simulated default under this fixture
        // even when the parent running the tests has configured a real XDG data path.
        let vaults = if cfg!(target_os = "macos") {
            "Library/Application Support/CrymoVault/Vaults"
        } else {
            ".local/share/crymovault/vaults"
        };
        let path = home.root().join(vaults).join("test");
        fs::create_dir_all(&path).unwrap();
        let config = VaultConfig { kdf: KdfParams::TEST, ..Default::default() };
        let prepared = Vault::prepare_create(Arc::new(LocalStore::new(&path)), "pw", config).unwrap();
        let id = prepared.vault_id().encode();
        let (state, device) = FileState::open(home.state(&id)).unwrap();
        let (mut vault, _) = prepared.publish(Arc::new(SystemClock), state, device).unwrap();
        vault.put_file(Id::ROOT, "first", 3, &b"one"[..]).unwrap();
        vault.put_file(Id::ROOT, "second", 3, &b"two"[..]).unwrap();
        let entry = Entry {
            vault: path,
            vault_id: Some(id),
            managed: true,
            not_synced: true,
            empty: false,
            stage: Stage::Protected,
            export: None,
            export_heads: None,
            retiring: None,
            dir_mode: 0o700,
        };
        Registry::set(&home, &target, &entry).unwrap();
        Self { _temp: temp, home, target, entry }
    }

    fn run(&self, pause: bool) -> Output {
        self.command(pause).output().unwrap()
    }

    fn command(&self, pause: bool) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_crymomount"));
        cmd.env("HOME", self.home.root())
            .env_remove("XDG_DATA_HOME")
            .env("CMV_PASSWORD", "pw")
            .env_remove("CRYMOMOUNT_TEST_STOP_AT_RETIREMENT")
            .env_remove("CRYMOMOUNT_TEST_STOP_AT_SWAPPED")
            .arg("--json")
            .arg("unprotect")
            .arg(&self.target);
        if pause {
            cmd.env("CRYMOMOUNT_TEST_STOP_AT_SWAPPED", "1");
        }
        cmd
    }

    fn success(&self) -> String {
        let output = self.run(false);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{text}");
        assert_eq!(fs::read(self.target.join("first")).unwrap(), b"one");
        assert_eq!(fs::read(self.target.join("second")).unwrap(), b"two");
        text
    }
}

#[test]
fn resume_checks_files_inside_a_previously_verified_export() {
    let folder = Folder::new();
    assert!(!folder.run(true).status.success());
    let staged = Registry::get(&folder.home, &folder.target).unwrap().unwrap().export.unwrap();
    let missing = staged.join("second");
    let saved = folder.home.root().join("saved");
    fs::rename(&missing, &saved).unwrap();
    assert!(!folder.run(false).status.success());
    assert!(folder.entry.vault.join("main.crymovault").exists());
    assert!(folder.target.read_dir().unwrap().next().is_none());
    fs::rename(saved, missing).unwrap();
    folder.success();
    assert!(!folder.entry.vault.exists());
}

#[test]
fn a_foreign_file_prevents_cleanup_and_survives_the_retry() {
    let folder = Folder::new();
    let extra = folder.entry.vault.join("unrelated");
    fs::write(&extra, b"keep").unwrap();
    assert!(!folder.run(false).status.success());
    assert!(folder.entry.vault.join("main.crymovault").exists());
    assert_eq!(fs::read(&extra).unwrap(), b"keep");
    fs::rename(extra, folder.home.root().join("kept")).unwrap();
    folder.success();
}

#[test]
fn missing_writer_is_retryable_and_all_writers_data_survives() {
    let folder = Folder::new();
    let path = &folder.entry.vault;
    let open = |state, device| {
        Vault::unlock(
            Arc::new(LocalStore::new(path)),
            Arc::new(SystemClock),
            &Secret::Password("pw"),
            VaultConfig::default(),
            state,
            device,
            Access::Write,
        )
        .unwrap()
    };
    let mut peer = open(MemoryState::new(), DeviceState::new());
    peer.put_file(Id::ROOT, "peer", 4, &b"peer"[..]).unwrap();
    drop(peer);
    let (state, device) = FileState::open(folder.home.state(folder.entry.vault_id.as_ref().unwrap())).unwrap();
    drop(open(state, device)); // Persist both anchors.
    let saved = folder.home.root().join("offline");
    fs::rename(path.join("c"), &saved).unwrap();
    assert!(!folder.run(false).status.success());
    assert!(path.join("main.crymovault").exists());
    fs::rename(saved, path.join("c")).unwrap();
    assert!(folder.success().contains("retained_vault"));
    assert_eq!(fs::read(folder.target.join("peer")).unwrap(), b"peer");
    assert!(path.join("main.crymovault").exists());
}

#[test]
fn a_source_with_other_users_or_an_unknown_location_is_preserved() {
    let mut folder = Folder::new();
    let reader = LocalStore::new(&folder.entry.vault);
    crymovault::header::read(&reader, crymovault::header::FILE_NAME).unwrap();
    assert!(!folder.run(false).status.success());
    assert!(folder.entry.vault.exists());
    drop(reader);
    folder.entry.managed = false;
    Registry::set(&folder.home, &folder.target, &folder.entry).unwrap();
    assert!(folder.success().contains("retained_vault"));
    assert!(folder.entry.vault.join("main.crymovault").exists());
}

#[test]
fn a_canonical_filename_alone_cannot_authorize_removal() {
    let folder = Folder::new();
    let foreign = folder.entry.vault.join(Id::random().object_path("o"));
    fs::create_dir_all(foreign.parent().unwrap()).unwrap();
    fs::write(&foreign, b"unrelated").unwrap();
    assert!(!folder.run(false).status.success());
    assert_eq!(fs::read(&foreign).unwrap(), b"unrelated");
    assert!(folder.entry.vault.join("main.crymovault").exists());
}

#[cfg(debug_assertions)]
#[test]
fn interrupted_cleanup_rechecks_the_installed_plaintext() {
    let folder = Folder::new();
    let output = folder.command(false).env("CRYMOMOUNT_TEST_STOP_AT_RETIREMENT", "1").output().unwrap();
    assert!(!output.status.success());
    assert!(!folder.entry.vault.exists());
    let retired =
        folder.entry.vault.with_file_name(format!(".crymo-retiring-{}", folder.entry.vault_id.as_ref().unwrap()));
    let file = folder.target.join("first");
    let saved = folder.home.root().join("original");
    fs::rename(&file, &saved).unwrap();
    assert!(!folder.run(false).status.success());
    assert!(retired.join("main.crymovault").exists());
    fs::rename(saved, file).unwrap();
    folder.success();
    assert!(!retired.exists());
}
