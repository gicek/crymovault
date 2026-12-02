use crymovault::{DeviceState, Id, KdfParams, LocalStore, ManualClock, MemoryState, Vault, VaultConfig};
use std::sync::Arc;

#[test]
fn stat_reports_english_fields_without_printing_user_names() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vault");
    let (mut vault, _) = Vault::prepare_create(
        Arc::new(LocalStore::new(&root)),
        "test-password",
        VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() },
    )
    .unwrap()
    .publish(Arc::new(ManualClock::new(1234)), MemoryState::new(), DeviceState::new())
    .unwrap();
    vault.put_file(Id::ROOT, "私人文件", 3, &b"abc"[..]).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cmvlt"))
        .args([
            "--vault",
            root.to_str().unwrap(),
            "--state",
            dir.path().join("state.cbor").to_str().unwrap(),
            "stat",
            "/私人文件",
        ])
        .env("CMV_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.is_ascii());
    for field in [
        "id ",
        "size_bytes 3",
        "mtime_ms 1234",
        "created_ms 1234",
        "version ",
        "object_count 1",
        "ciphertext_bytes ",
        "algorithms [Aes256Gcm]",
    ] {
        assert!(text.contains(field), "{text}");
    }
}
