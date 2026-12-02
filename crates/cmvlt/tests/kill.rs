//! `cmvlt put` killed with SIGKILL at varying moments; the same device state then carries on,
//! every finished file stays readable, and an upload the kill interrupted is listed as
//! incomplete (docs/FORMAT.md, uploads).

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Id, KdfParams, Kind, LocalStore, ManualClock, MemoryState, Secret, Vault, VaultConfig,
};

const PW: &str = "kill test password";

fn cmvlt(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cmvlt"));
    command
        .arg("--vault")
        .arg(root.join("vault"))
        .arg("--state")
        .arg(root.join("state.cbor"))
        .env("CMV_PASSWORD", PW)
        .env_remove("CMV_RECOVERY_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn run(root: &Path, args: &[&str]) {
    let output = cmvlt(root).args(args).output().unwrap();
    assert!(output.status.success(), "cmvlt {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn killed_uploads_leave_a_vault_the_same_device_keeps_writing_to() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
    let store = Arc::new(LocalStore::new(root.join("vault")));
    Vault::prepare_create(store.clone(), PW, config.clone())
        .unwrap()
        .publish(Arc::new(ManualClock::new(0)), MemoryState::new(), DeviceState::new())
        .unwrap();

    let big: Vec<u8> = (0..24usize << 20).map(|i| (i % 249) as u8).collect();
    let local = root.join("big.bin");
    std::fs::write(&local, &big).unwrap();
    let small = root.join("small.txt");
    std::fs::write(&small, b"small").unwrap();

    // Kill moments spread over a whole upload, from its announcement to its last commit and past it.
    let started = std::time::Instant::now();
    run(root, &["put", local.to_str().unwrap(), "/big-complete"]);
    let full = started.elapsed();
    let rounds = 12;
    for round in 0..rounds {
        let mut child = cmvlt(root).args(["put", local.to_str().unwrap(), &format!("/big{round}")]).spawn().unwrap();
        std::thread::sleep(full.mul_f64(1.2 * round as f64 / (rounds - 1) as f64));
        let _ = child.kill(); // SIGKILL; the upload may also have finished already.
        child.wait().unwrap();
        run(root, &["put", small.to_str().unwrap(), &format!("/small{round}")]);
    }
    run(root, &["ls"]);

    // A new device sees every follow-up file, complete big files, and the interrupted ones as
    // incomplete (to delete), never a big file with part of its content.
    let vault = Vault::unlock(
        store,
        Arc::new(ManualClock::new(0)),
        &Secret::Password(PW),
        config.clone(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Read,
    )
    .unwrap();
    let (mut smalls, mut bigs, mut incomplete) = (0, 0, 0);
    for item in vault.list(Id::ROOT).unwrap() {
        assert_eq!(item.kind, Kind::File);
        if item.incomplete {
            assert!(vault.open_file(item.id).is_err());
            incomplete += 1;
            continue;
        }
        let mut data = Vec::new();
        vault.open_file(item.id).unwrap().read_to_end(&mut data).unwrap();
        if item.name.starts_with("small") {
            assert_eq!(data, b"small");
            smalls += 1;
        } else {
            assert!(data == big, "{} is incomplete", item.name);
            bigs += 1;
        }
    }
    assert_eq!(smalls, rounds);
    assert!(bigs + incomplete <= rounds + 1);
    eprintln!("{} of {rounds} killed uploads had finished, {incomplete} are listed as incomplete", bigs - 1);
}
