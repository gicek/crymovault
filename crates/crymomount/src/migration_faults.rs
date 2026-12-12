//! Faults are local to the test thread. Child exits skip all Rust destructors.
use super::*;
use crate::tests::{fake_mount, fresh_vault, with_switched_backup};
use std::cell::RefCell;
use std::process::Command;

type Hook = Box<dyn FnMut(&str) -> std::io::Result<()>>;
thread_local! {
    static HOOK: RefCell<Option<Hook>> = const {RefCell::new(None)};
}

pub(super) fn point(name: &str) -> std::io::Result<()> {
    HOOK.with_borrow_mut(|hook| match hook {
        Some(f) => f(name),
        None => Ok(()),
    })
}

fn perform(job: &mut Migrate, operation: &str) -> Result<(), Fail> {
    match operation {
        "switch" => job.switch(),
        "compare" => job.verify_mount(),
        "rollback" => job.rollback(),
        "cleanup" => job.discard_backup(),
        _ => unreachable!(),
    }
}

#[test]
#[ignore = "invoked with a temporary job by migration_boundary_sweep"]
fn interrupted_child() {
    let root = PathBuf::from(std::env::var_os("CMV_TEST_JOB").unwrap());
    let operation = std::env::var("CMV_TEST_STEP").unwrap();
    let fault = std::env::var("CMV_TEST_FAULT").unwrap();
    let mut remaining: usize = std::env::var("CMV_TEST_INDEX").unwrap().parse().unwrap();
    let mut job = Migrate::open(&root.join("work"), &root.join("vault")).unwrap();
    HOOK.set(Some(Box::new(move |name| {
        if remaining == 0 {
            assert_eq!(name, fault);
            if std::env::var_os("CMV_TEST_EIO").is_none() {
                std::process::exit(86);
            }
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        remaining -= 1;
        Ok(())
    })));
    assert!(matches!(perform(&mut job, &operation), Err(Fail::Io(e)) if e.raw_os_error() == Some(libc::EIO)));
}

fn interrupt(operation: &str, index: usize, fault: &str, eio: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let source = root.join("source");
    let work = root.join("work");
    let vault_dir = root.join("vault");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::create_dir(&vault_dir).unwrap();
    fs::write(source.join("nested/item"), b"verified").unwrap();
    let (mut vault, _) = fresh_vault();
    let mut job = Migrate::start(&source, &vault_dir, &work).unwrap();
    assert!(job.import(&mut vault, None).unwrap());
    job.verify(&mut vault).unwrap();
    if operation != "switch" {
        job.switch().unwrap();
        if operation != "rollback" {
            fake_mount(job.job.backup.as_ref().unwrap(), &source);
            if operation == "cleanup" {
                job.verify_mount().unwrap();
            }
        }
    }
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--ignored", "--exact", "migrate::faults::interrupted_child"])
        .env("CMV_TEST_JOB", &root)
        .env("CMV_TEST_STEP", operation)
        .env("CMV_TEST_INDEX", index.to_string())
        .env("CMV_TEST_FAULT", fault)
        .env_remove("CMV_TEST_EIO")
        .env("HOME", &root);
    if eio {
        cmd.env("CMV_TEST_EIO", "1");
    }
    let result = cmd.output().unwrap();
    assert_eq!(
        result.status.code(),
        Some(if eio { 0 } else { 86 }),
        "{operation} {index} {fault}: {}",
        String::from_utf8_lossy(&result.stdout)
    );
    let mut reopened = Migrate::open(&work, &vault_dir).unwrap();
    perform(&mut reopened, operation).unwrap();
    if operation == "switch" {
        reopened.rollback().unwrap();
    }
    if operation == "compare" {
        reopened.discard_backup().unwrap();
    }
    assert_eq!(fs::read(source.join("nested/item")).unwrap(), b"verified");
    assert!(
        !fs::read_dir(&root).unwrap().any(|item| item.unwrap().file_name().to_string_lossy().contains("crymo-backup-"))
    );
}

#[test]
fn migration_boundary_sweep() {
    let cases: &[(&str, &[&str])] = &[
        ("switch", &["temporary", "job", "rename", "source", "temporary", "job"]),
        ("rollback", &["placeholder_removed", "rename", "source", "temporary", "job"]),
        ("compare", &["temporary", "job"]),
        (
            "cleanup",
            &[
                "temporary",
                "job",
                "pre_unlink",
                "unlinked",
                "directory",
                "pre_unlink",
                "unlinked",
                "directory",
                "removed",
            ],
        ),
    ];
    for &(operation, points) in cases {
        for (index, &point) in points.iter().enumerate() {
            interrupt(operation, index, point, false);
            if !matches!(point, "placeholder_removed" | "pre_unlink" | "unlinked") {
                interrupt(operation, index, point, true);
            }
        }
    }
}

#[test]
fn concurrent_replacement_after_hash_is_preserved() {
    with_switched_backup(|job, source, backup, _, _| {
        fake_mount(backup, source);
        job.verify_mount().unwrap();
        let path = backup.join("original");
        let replacement = path.clone();
        HOOK.set(Some(Box::new(move |name| {
            if name == "pre_unlink" {
                let target = replacement.clone();
                std::thread::spawn(move || {
                    fs::write(target.with_extension("tmp"), b"new").unwrap();
                    fs::rename(target.with_extension("tmp"), target).unwrap();
                })
                .join()
                .unwrap();
            }
            Ok(())
        })));
        let result = job.discard_backup();
        HOOK.set(None);
        assert!(matches!(result, Err(Fail::Mismatch)));
        assert_eq!(fs::read(path).unwrap(), b"new");
        assert_eq!(fs::read(source.join("original")).unwrap(), b"one");
    });
}

#[test]
fn failed_job_barrier_is_retried_before_cleanup() {
    with_switched_backup(|job, source, backup, work, vault| {
        fake_mount(backup, source);
        job.verify_mount().unwrap();
        HOOK.set(Some(Box::new(|name| match name {
            "job" | "reopen" => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            _ => Ok(()),
        })));
        assert!(job.discard_backup().is_err());
        assert!(Migrate::open(work, vault).is_err());
        HOOK.set(None);
        assert_eq!(fs::read(backup.join("original")).unwrap(), b"one");
        Migrate::open(work, vault).unwrap().discard_backup().unwrap();
        assert!(!backup.exists());
    });
}
