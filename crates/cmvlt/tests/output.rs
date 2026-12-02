//! Actual CLI output must not echo localized input or private diagnostic context.
use std::process::{Command, Output};

fn run(root: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cmvlt"))
        .arg("--vault")
        .arg(root.join("vault"))
        .arg("--state")
        .arg(root.join("state"))
        .args(args)
        .env("CMV_PASSWORD", "public CLI test password")
        .env("CMV_NEW_PASSWORD", "public CLI test password")
        .env_remove("CMV_RECOVERY_KEY")
        .output()
        .unwrap()
}

#[test]
fn errors_and_recovery_diagnostics_are_english_but_requested_names_are_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    assert!(run(root, &["create"]).status.success());
    assert!(run(root, &["mkdir", "中文目录"]).status.success());
    let listing = run(root, &["ls"]);
    assert!(listing.status.success());
    assert!(String::from_utf8(listing.stdout).unwrap().contains("中文目录"));
    for args in [
        vec!["--中文选项"],
        vec!["get", "中文不存在", "-"],
        vec!["mkdir", "中文目录"],
        vec!["put", "中文本地文件", "中文目标/"],
        vec!["reclaim", "--中文参数"],
    ] {
        let output = run(root, &args);
        assert!(!output.status.success());
        assert!(output.stderr.is_ascii());
        assert!(output.stdout.is_ascii());
    }
    let output = run(root, &["--help"]);
    assert!(output.status.success());
    assert!(output.stdout.is_ascii());
    assert!(String::from_utf8(output.stdout).unwrap().contains("CrymoVault command-line tool"));
    let output_dir = root.join("中文恢复目录");
    let output = run(root, &["recover", output_dir.to_str().unwrap()]);
    assert!(output.status.success());
    assert!(output.stdout.is_ascii());
    assert!(output.stderr.is_ascii());
}
