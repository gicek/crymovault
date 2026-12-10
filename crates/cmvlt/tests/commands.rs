//! The commands end to end on a local folder: create, write, read, edit, members, reclaim,
//! password change and recovery.
use std::path::Path;
use std::process::{Command, Output};

const PW: &str = "commands test password";

fn cmvlt(root: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cmvlt"));
    command
        .arg("--vault")
        .arg(root.join("vault"))
        .arg("--state")
        .arg(root.join("state.cbor"))
        .args(args)
        .env("CMV_PASSWORD", PW)
        .env_remove("CMV_NEW_PASSWORD")
        .env_remove("CMV_RECOVERY_KEY")
        .env_remove("CMV_DEVICE_NAME");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}
fn ok(root: &Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let output = cmvlt(root, args, env);
    assert!(output.status.success(), "cmvlt {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}
fn failure(root: &Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let output = cmvlt(root, args, env);
    assert!(!output.status.success(), "cmvlt {args:?} should fail");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn a_vault_is_written_read_edited_reclaimed_repassworded_and_recovered() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    // The device joins under the name it is given (or its computer name), with its first commit.
    let named = [("CMV_DEVICE_NAME", "Laptop")];
    let created = ok(root, &["create"], &named);
    assert!(created.contains("recovery key (shown once)"));
    let recovery = created.trim().rsplit(' ').next().unwrap().to_string();
    assert!(failure(root, &["create"], &[]).contains("already exists"));

    let local = root.join("notes.txt");
    std::fs::write(&local, b"hello world").unwrap();
    ok(root, &["mkdir", "/docs"], &named);
    ok(root, &["put", local.to_str().unwrap(), "/docs/"], &[]);
    let ins = root.join("insert.txt");
    std::fs::write(&ins, b">> ").unwrap();
    assert!(ok(root, &["edit", "/docs/notes.txt", "--insert", "0", ins.to_str().unwrap()], &[]).contains("14 bytes"));
    assert_eq!(ok(root, &["get", "/docs/notes.txt", "-"], &[]), ">> hello world");
    assert!(ok(root, &["members"], &[]).contains("Laptop (this device)"));
    assert!(ok(root, &["info"], &[]).contains("complete  yes"));

    // A replaced file leaves blocks to reclaim; that needs a folder declared not synced.
    ok(root, &["put", local.to_str().unwrap(), "/docs/notes.txt"], &[]);
    assert!(ok(root, &["reclaim", "--retired", "--dry-run"], &[]).contains("Audited"));
    assert!(failure(root, &["reclaim", "--retired"], &[]).contains("single-writer"));
    assert!(ok(root, &["reclaim", "--retired", "--single-writer"], &[]).contains("Reclaimed"));
    assert_eq!(ok(root, &["get", "/docs/notes.txt", "-"], &[]), "hello world");
    assert!(ok(root, &["reclaim"], &[]).starts_with("Unsupported"));
    assert!(ok(root, &["--not-synced", "reclaim", "--dry-run"], &[]).starts_with("Audited"));
    assert!(ok(root, &["--not-synced", "reclaim"], &[]).starts_with("Reclaimed"));
    assert_eq!(ok(root, &["get", "/docs/notes.txt", "-"], &[]), "hello world");

    // A new password: the old one no longer opens it; the recovery key from creation still does.
    ok(root, &["passwd"], &[("CMV_NEW_PASSWORD", "next password")]);
    assert!(failure(root, &["ls"], &[]).contains("wrong password"));
    let next = [("CMV_PASSWORD", "next password")];
    assert_eq!(ok(root, &["get", "/docs/notes.txt", "-"], &next), "hello world");
    assert!(ok(root, &["--recovery", "ls", "/docs"], &[("CMV_RECOVERY_KEY", recovery.as_str())]).contains("notes.txt"));

    // Recovery from the blocks alone.
    let out = root.join("recovered");
    let report = ok(root, &["recover", out.to_str().unwrap()], &next);
    assert!(report.starts_with("recovered "), "{report}");
    let mut found = Vec::new();
    for entry in walk(&out) {
        found.push(std::fs::read(entry).unwrap());
    }
    assert!(found.contains(&b"hello world".to_vec()), "the current version is among the recovered files");
}

#[test]
fn preview_prints_what_the_upload_found_and_refresh_works_it_out_after_an_edit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&640u32.to_be_bytes());
    png.extend_from_slice(&480u32.to_be_bytes());
    png.extend_from_slice(&[0; 64]);
    let local = root.join("photo.png");
    std::fs::write(&local, &png).unwrap();
    ok(root, &["put", local.to_str().unwrap(), "/photo.png"], &[]);
    let shown = ok(root, &["preview", "/photo.png"], &[]);
    assert_eq!(shown, "format png\npixels 640x480\n");
    assert!(!shown.contains("photo"), "no name");
    // An edit writes a version without one; --refresh works it out and saves it.
    let wider = root.join("wider");
    std::fs::write(&wider, 1024u32.to_be_bytes()).unwrap();
    ok(root, &["edit", "/photo.png", "--write", "16", wider.to_str().unwrap()], &[]);
    assert_eq!(ok(root, &["preview", "/photo.png"], &[]), "no preview\n");
    assert_eq!(ok(root, &["preview", "--refresh", "/photo.png"], &[]), "format png\npixels 1024x480\n");
    assert_eq!(ok(root, &["preview", "/photo.png"], &[]), "format png\npixels 1024x480\n");
    // A thumbnail: set from a local image (the PNG's text chunk is dropped), read back.
    let mut thumb = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    thumb.extend_from_slice(&[0, 0, 0, 32, 0, 0, 0, 24, 8, 6, 0, 0, 0, 0, 0, 0, 0]);
    thumb.extend_from_slice(b"\0\0\0\x09tEXtAuthor\0me\0\0\0\0");
    thumb.extend_from_slice(b"\0\0\0\x01IDAT\x07\0\0\0\0\0\0\0\0IEND\0\0\0\0");
    let local = root.join("thumb.png");
    std::fs::write(&local, &thumb).unwrap();
    assert_eq!(ok(root, &["thumbnail", "set", "/photo.png", local.to_str().unwrap()], &[]), "thumbnail set\n");
    let got = cmvlt(root, &["thumbnail", "get", "/photo.png", "-"], &[]);
    assert!(got.status.success());
    assert!(got.stdout.starts_with(b"\x89PNG") && !got.stdout.windows(4).any(|w| w == b"tEXt"));
    assert!(
        ok(root, &["preview", "/photo.png"], &[]).ends_with(&format!("thumbnail png 32x24 {}\n", got.stdout.len()))
    );
}

#[test]
fn probe_reports_what_an_upload_would_record_and_the_rounds_without_a_vault() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    // A recording with its movie box at the end, 300 KiB in: beyond the last 128 KiB.
    let boxed = |kind: &[u8], body: &[u8]| [&((8 + body.len()) as u32).to_be_bytes()[..], kind, body].concat();
    let mut mvhd = vec![0; 12];
    mvhd.extend_from_slice(&1_000u32.to_be_bytes());
    mvhd.extend_from_slice(&5_000u32.to_be_bytes());
    mvhd.extend_from_slice(&[0; 80]);
    let movie = boxed(b"moov", &[boxed(b"mvhd", &mvhd), boxed(b"trak", &vec![1; 300_000])].concat());
    let clip = [boxed(b"ftyp", b"isom\0\0\0\0"), boxed(b"mdat", &vec![2; 1_000_000]), movie].concat();
    let local = root.join("clip.mp4");
    std::fs::write(&local, &clip).unwrap();
    let out = ok(root, &["probe", local.to_str().unwrap()], &[]);
    assert!(out.contains("format bmff\nduration_ms 5000\nrange movie"), "{out}");
    assert!(out.contains("rounds_head_tail 3"), "its header, then its start, each a round of their own: {out}");
    assert!(out.contains("rounds_with_preview 1"), "{out}");
    assert!(!out.contains("clip"), "no name");
    std::fs::write(&local, b"plain text").unwrap();
    assert!(ok(root, &["probe", local.to_str().unwrap()], &[]).contains("no preview"));
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

#[test]
fn an_interrupted_upload_is_listed_as_incomplete_and_can_be_removed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    // An upload whose source ends early stops after announcing it (made through the library:
    // a local file shrinking between cmvlt's size check and its read is a race to arrange).
    let store = std::sync::Arc::new(crymovault::LocalStore::new(root.join("vault")));
    let state = root.join("state.cbor");
    let (file, device) = crymovault::FileState::open(&state).unwrap();
    let mut vault = crymovault::Vault::unlock(
        store,
        std::sync::Arc::new(crymovault::SystemClock),
        &crymovault::Secret::Password(PW),
        crymovault::VaultConfig::default(),
        file,
        device,
        crymovault::Access::Write,
    )
    .unwrap();
    let short = crymovault::Upload {
        thumbnail: None,
        attrs: crymovault::UploadAttrs::default(),
        name: "partial.bin".into(),
        size: 1000,
        reader: Box::new(&b"ten bytes!"[..]),
    };
    assert!(vault.put_files(crymovault::Id::ROOT, vec![short]).is_err());
    drop(vault);
    let listing = ok(root, &["ls"], &[]);
    assert!(listing.contains("incomplete  partial.bin"), "{listing}");
    assert!(failure(root, &["get", "/partial.bin", "-"], &[]).contains("upload has not finished"));
    ok(root, &["rm", "/partial.bin"], &[]);
    assert!(!ok(root, &["ls"], &[]).contains("partial.bin"));
}

#[test]
fn deletions_are_counted_and_compacted_and_another_writer_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    ok(root, &["create"], &[]);
    let local = root.join("local");
    std::fs::create_dir(&local).unwrap();
    for n in 0..3 {
        std::fs::write(local.join(format!("f{n}")), b"x").unwrap();
    }
    let files: Vec<String> = (0..3).map(|n| local.join(format!("f{n}")).display().to_string()).collect();
    let mut put = vec!["put"];
    put.extend(files.iter().map(String::as_str));
    put.push("/");
    ok(root, &put, &[]);
    ok(root, &["rm", "/f0"], &[]);
    ok(root, &["rm", "/f1"], &[]);
    assert!(ok(root, &["deletions"], &[]).starts_with("2 deleted entries: 0 compact, 2 full"));
    let out = ok(root, &["deletions", "compact"], &[]);
    assert!(out.contains("compacted 2 deleted entries"), "{out}");
    assert!(out.contains("2 deleted entries: 2 compact, 0 full"), "{out}");
    assert_eq!(ok(root, &["ls", "/"], &[]).lines().count(), 1, "f2 still there");
    // Another device (its own state file) writes: compaction is refused from then on.
    let other = Command::new(env!("CARGO_BIN_EXE_cmvlt"))
        .arg("--vault")
        .arg(root.join("vault"))
        .arg("--state")
        .arg(root.join("other.cbor"))
        .args(["mkdir", "/from-other"])
        .env("CMV_PASSWORD", PW)
        .output()
        .unwrap();
    assert!(other.status.success());
    ok(root, &["rm", "/f2"], &[]);
    let refused = failure(root, &["deletions", "compact"], &[]);
    assert!(refused.contains("other writer"), "{refused}");
}

#[test]
fn with_another_device_writing_reclaiming_waits_for_consent_from_the_activity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    ok(root, &["create"], &[]);
    let local = root.join("local");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(local.join("doc"), b"one").unwrap();
    let doc = local.join("doc").display().to_string();
    ok(root, &["put", &doc, "/"], &[]);
    std::fs::write(local.join("doc"), b"two").unwrap();
    ok(root, &["put", &doc, "/"], &[]);
    // Another device, with its own state file.
    let other = |args: &[&str]| {
        // It reaches the vault through complete listings too: a device writing through a
        // synced folder would put off every reclaim.
        let out = Command::new(env!("CARGO_BIN_EXE_cmvlt"))
            .arg("--vault")
            .arg(root.join("vault"))
            .arg("--state")
            .arg(root.join("other.cbor"))
            .arg("--not-synced")
            .args(args)
            .env("CMV_PASSWORD", PW)
            .env("CMV_DEVICE_NAME", "Phone")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    other(&["mkdir", "/from-other"]);
    let waiting = ok(root, &["--not-synced", "reclaim"], &[]);
    assert!(waiting.starts_with("NeedsConsent"), "{waiting}");
    assert!(waiting.contains("cmvlt activity"), "{waiting}");
    // The activity names both devices and what they did, and ends with the token.
    let activity = ok(root, &["activity"], &[]);
    assert!(activity.contains("(this device)"), "{activity}");
    let line = |path: &str| activity.lines().find(|line| line.contains(path)).unwrap_or_default().to_string();
    assert!(line("/from-other").contains("added") && line("/from-other").contains("folder"), "{activity}");
    // Each device under its own name: the other one chose "Phone".
    assert!(line("/from-other").ends_with("Phone"), "{activity}");
    assert!(
        activity.lines().any(|l| l.trim_start().starts_with("Phone ") && !l.contains("(this device)")),
        "{activity}"
    );
    assert!(line("/doc").contains("modified") && line("/doc").contains("file"), "{activity}");
    let token = activity.lines().last().unwrap().strip_prefix("consent token: ").unwrap().to_string();
    assert_ne!(token, "none");
    // The other device writes again after the user looked: the token no longer holds.
    other(&["mkdir", "/later"]);
    let stale = ok(root, &["--not-synced", "reclaim", "--consent", &token], &[]);
    assert!(stale.starts_with("NeedsConsent"), "{stale}");
    let activity = ok(root, &["activity", "--limit", "1"], &[]);
    assert!(activity.contains("/later"), "{activity}");
    let token = activity.lines().last().unwrap().strip_prefix("consent token: ").unwrap().to_string();
    let done = ok(root, &["--not-synced", "reclaim", "--consent", &token], &[]);
    assert!(done.starts_with("Reclaimed"), "{done}");
    assert_eq!(ok(root, &["get", "/doc", "-"], &[]), "two");
    assert!(failure(root, &["--not-synced", "reclaim", "--consent", "garbage"], &[]).contains("invalid consent token"));
    assert!(failure(root, &["reclaim", "--retired"], &[]).contains("--single-writer or --consent"));
}

#[test]
fn an_occupied_state_path_leaves_the_vault_uncreated() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let state = root.join("state.cbor");
    std::fs::write(&state, b"occupied").unwrap();
    let out = cmvlt(root, &["create"], &[]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!root.join("vault/main.crymovault").exists());
    assert_eq!(std::fs::read(state).unwrap(), b"occupied");
}

/// A 32x24 PNG with a text chunk, as `thumbnail set` takes it.
fn tiny_png() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&[0, 0, 0, 32, 0, 0, 0, 24, 8, 6, 0, 0, 0, 0, 0, 0, 0]);
    png.extend_from_slice(b"\0\0\0\x09tEXtAuthor\0me\0\0\0\0");
    png.extend_from_slice(b"\0\0\0\x01IDAT\x07\0\0\0\0\0\0\0\0IEND\0\0\0\0");
    png
}

#[test]
fn thumbnail_get_says_when_there_is_none_and_writes_a_local_file_like_get() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let local = root.join("doc.txt");
    std::fs::write(&local, b"a document").unwrap();
    ok(root, &["put", local.to_str().unwrap(), "/doc.txt"], &[]);
    let out = root.join("thumb.png");
    // The CLI's own message reaches the terminal, not the generic one.
    let missing = failure(root, &["thumbnail", "get", "/doc.txt", out.to_str().unwrap()], &[]);
    assert_eq!(missing.trim(), "cmvlt: the file has no thumbnail");
    assert!(!out.exists());
    let image = root.join("image.png");
    std::fs::write(&image, tiny_png()).unwrap();
    ok(root, &["thumbnail", "set", "/doc.txt", image.to_str().unwrap()], &[]);
    let shown = cmvlt(root, &["thumbnail", "get", "/doc.txt", "-"], &[]);
    assert!(shown.status.success());
    // To a file: the same bytes, complete, with no temporary left beside it.
    ok(root, &["thumbnail", "get", "/doc.txt", out.to_str().unwrap()], &[]);
    assert_eq!(std::fs::read(&out).unwrap(), shown.stdout);
    assert!(!std::fs::read_dir(root).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".tmp")));
    // Like `get`, an existing file is replaced as a whole.
    std::fs::write(&out, b"stale").unwrap();
    ok(root, &["thumbnail", "get", "/doc.txt", out.to_str().unwrap()], &[]);
    assert_eq!(std::fs::read(&out).unwrap(), shown.stdout);
    // A directory is not silently written into.
    let dir = root.join("a-directory");
    std::fs::create_dir(&dir).unwrap();
    let refused = failure(root, &["thumbnail", "get", "/doc.txt", dir.to_str().unwrap()], &[]);
    assert!(refused.contains("is a directory"), "{refused}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn thumbnail_set_refuses_an_oversized_image_before_reading_it() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let local = root.join("doc.txt");
    std::fs::write(&local, b"a document").unwrap();
    ok(root, &["put", local.to_str().unwrap(), "/doc.txt"], &[]);
    let big = root.join("big.png");
    let mut bytes = tiny_png();
    bytes.resize(crymovault::MAX_THUMBNAIL + 1, 0);
    std::fs::write(&big, &bytes).unwrap();
    let refused = failure(root, &["thumbnail", "set", "/doc.txt", big.to_str().unwrap()], &[]);
    assert_eq!(refused.trim(), "cmvlt: the local image is larger than the 64 KiB thumbnail limit");
    assert!(!ok(root, &["preview", "/doc.txt"], &[]).contains("thumbnail"));
    let missing = failure(root, &["thumbnail", "set", "/doc.txt", root.join("none.png").to_str().unwrap()], &[]);
    assert_eq!(missing.trim(), "cmvlt: cannot open local file");
}

#[test]
fn mv_renames_in_place_and_moves_between_directories() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let local = root.join("notes.txt");
    std::fs::write(&local, b"hello").unwrap();
    ok(root, &["mkdir", "/docs"], &[]);
    ok(root, &["mkdir", "/archive"], &[]);
    ok(root, &["put", local.to_str().unwrap(), "/docs/"], &[]);
    // Rename: a full path in the same directory.
    ok(root, &["mv", "/docs/notes.txt", "/docs/renamed.txt"], &[]);
    let docs = ok(root, &["ls", "/docs"], &[]);
    assert!(docs.contains("renamed.txt") && !docs.contains("notes.txt"), "{docs}");
    // Into a directory: keeps its name.
    ok(root, &["mv", "/docs/renamed.txt", "/archive"], &[]);
    assert_eq!(ok(root, &["ls", "/docs"], &[]), "");
    assert!(ok(root, &["ls", "/archive"], &[]).contains("renamed.txt"));
    // To a full path in another directory: moved and renamed at once; content is kept.
    ok(root, &["mv", "/archive/renamed.txt", "/docs/final.txt"], &[]);
    assert_eq!(ok(root, &["ls", "/archive"], &[]), "");
    assert!(ok(root, &["ls", "/docs"], &[]).contains("final.txt"));
    assert_eq!(ok(root, &["get", "/docs/final.txt", "-"], &[]), "hello");
    // A directory moves with its content.
    ok(root, &["mv", "/docs", "/archive/"], &[]);
    assert!(ok(root, &["ls", "/archive"], &[]).contains("docs/"));
    assert_eq!(ok(root, &["get", "/archive/docs/final.txt", "-"], &[]), "hello");
    let gone = failure(root, &["mv", "/docs", "/elsewhere/"], &[]);
    assert!(gone.contains("not found"), "{gone}");
}

#[test]
fn get_into_an_existing_directory_uses_the_vault_name() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let local = root.join("notes.txt");
    std::fs::write(&local, b"hello").unwrap();
    ok(root, &["put", local.to_str().unwrap(), "/stored.txt"], &[]);
    let dir = root.join("out");
    std::fs::create_dir(&dir).unwrap();
    ok(root, &["get", "/stored.txt", dir.to_str().unwrap()], &[]);
    assert_eq!(std::fs::read(dir.join("stored.txt")).unwrap(), b"hello");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary left");
    // A path ending in `/` must be a directory that exists.
    let absent = format!("{}/", root.join("absent").display());
    assert!(failure(root, &["get", "/stored.txt", &absent], &[]).contains("local directory does not exist"));
    // A plain path is the file itself.
    let file = root.join("copy.txt");
    ok(root, &["get", "/stored.txt", file.to_str().unwrap()], &[]);
    assert_eq!(std::fs::read(&file).unwrap(), b"hello");
}

#[test]
fn edit_appends_deletes_truncates_and_replaces() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let local = root.join("text");
    std::fs::write(&local, b"0123456789").unwrap();
    ok(root, &["put", local.to_str().unwrap(), "/text"], &[]);
    let piece = root.join("piece");
    std::fs::write(&piece, b"ABC").unwrap();
    let piece = piece.to_str().unwrap();
    assert!(ok(root, &["edit", "/text", "--append", piece], &[]).starts_with("13 bytes\n"));
    assert_eq!(ok(root, &["get", "/text", "-"], &[]), "0123456789ABC");
    assert!(ok(root, &["edit", "/text", "--delete", "2", "3"], &[]).starts_with("10 bytes\n"));
    assert_eq!(ok(root, &["get", "/text", "-"], &[]), "0156789ABC");
    assert!(ok(root, &["edit", "/text", "--truncate", "4"], &[]).starts_with("4 bytes\n"));
    assert_eq!(ok(root, &["get", "/text", "-"], &[]), "0156");
    assert!(ok(root, &["edit", "/text", "--replace", "1", "3", piece], &[]).starts_with("5 bytes\n"));
    assert_eq!(ok(root, &["get", "/text", "-"], &[]), "0ABC6");
    // Replacing with an empty range inserts; past the end is refused in English.
    assert!(ok(root, &["edit", "/text", "--replace", "5", "5", piece], &[]).starts_with("8 bytes\n"));
    assert_eq!(ok(root, &["get", "/text", "-"], &[]), "0ABC6ABC");
    assert!(failure(root, &["edit", "/text", "--delete", "7", "5"], &[]).contains("invalid range"));
    assert!(failure(root, &["edit", "/text", "--insert", "x", piece], &[]).contains("not an offset"));
    assert!(failure(root, &["edit", "/text", "--append", piece, "--truncate", "1"], &[]).contains("invalid command"));
}

#[test]
fn exit_codes_tell_usage_wrong_secrets_and_a_busy_state_apart() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    ok(root, &["create"], &[]);
    let code = |args: &[&str], env: &[(&str, &str)]| cmvlt(root, args, env).status.code();
    assert_eq!(code(&["ls"], &[("CMV_PASSWORD", "not the password")]), Some(3), "wrong password");
    assert_eq!(code(&["recover", root.join("out").to_str().unwrap()], &[("CMV_PASSWORD", "wrong")]), Some(3));
    assert_eq!(code(&["--recovery", "ls"], &[("CMV_RECOVERY_KEY", "not a key")]), Some(3), "a bad recovery key");
    assert_eq!(code(&["get", "/absent", "-"], &[]), Some(1), "a plain failure");
    assert_eq!(code(&["ls", "--bogus"], &[]), Some(2), "usage");
    // Another process holds this device's state file: 4, and nothing else is reported.
    let lock = crymovault::lock_state(&root.join("state.cbor")).unwrap();
    let busy = cmvlt(root, &["ls"], &[]);
    assert_eq!(busy.status.code(), Some(4));
    assert!(String::from_utf8(busy.stderr).unwrap().contains("in use"));
    drop(lock);
    assert_eq!(code(&["ls"], &[]), Some(0));
    // --vault is required by every command that opens a vault.
    let without = Command::new(env!("CARGO_BIN_EXE_cmvlt"))
        .args(["--state", root.join("state.cbor").to_str().unwrap(), "ls"])
        .env("CMV_PASSWORD", PW)
        .output()
        .unwrap();
    assert_eq!(without.status.code(), Some(2));
    assert!(String::from_utf8(without.stderr).unwrap().contains("--vault"));
    let probe =
        Command::new(env!("CARGO_BIN_EXE_cmvlt")).args(["probe", root.join("notes").to_str().unwrap()]).output();
    assert_eq!(probe.unwrap().status.code(), Some(1), "probe needs no vault; the missing local file fails it");
    let help = Command::new(env!("CARGO_BIN_EXE_cmvlt")).arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("Exit codes:") && help.contains("  4  "), "{help}");
}

#[test]
fn the_device_label_is_announced_when_a_device_is_new_to_the_vault() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let created = cmvlt(root, &["create"], &[("CMV_DEVICE_NAME", "Laptop")]);
    assert!(created.status.success());
    let stderr = String::from_utf8(created.stderr).unwrap();
    assert!(stderr.contains("joins the vault as \"Laptop\"") && stderr.contains("CMV_DEVICE_NAME"), "{stderr}");
    assert!(!String::from_utf8(created.stdout).unwrap().contains("Laptop"), "the notice is not output");
    // The same device again: its state file exists, nothing is announced.
    let again = cmvlt(root, &["ls"], &[("CMV_DEVICE_NAME", "Laptop")]);
    assert!(again.status.success());
    assert!(!String::from_utf8(again.stderr).unwrap().contains("joins"), "known device");
    // A new state file is a new device, under the name it is given.
    let other = Command::new(env!("CARGO_BIN_EXE_cmvlt"))
        .arg("--vault")
        .arg(root.join("vault"))
        .arg("--state")
        .arg(root.join("other.cbor"))
        .args(["mkdir", "/from-other"])
        .env("CMV_PASSWORD", PW)
        .env("CMV_DEVICE_NAME", "Phone")
        .output()
        .unwrap();
    assert!(other.status.success());
    assert!(String::from_utf8(other.stderr).unwrap().contains("joins the vault as \"Phone\""));
    let members = ok(root, &["members"], &[]);
    assert!(members.contains("Phone"));
    // Retiring the phone: listed as retired, and reclaiming needs no consent afterwards.
    let phone = members.lines().find(|l| l.contains("Phone")).unwrap().split_whitespace().next().unwrap().to_string();
    assert!(!ok(root, &["activity"], &[]).contains("consent token: none"));
    ok(root, &["retire", &phone], &[]);
    let members = ok(root, &["members"], &[]);
    assert!(members.lines().any(|l| l.contains("Phone") && l.contains("(retired)")));
    assert!(ok(root, &["activity"], &[]).contains("consent token: none"));
    let bad = cmvlt(root, &["retire", "not-an-id"], &[]);
    assert!(!bad.status.success());
    assert!(String::from_utf8(bad.stderr).unwrap().contains("invalid writer identity"));
}

#[test]
fn optimize_reclaims_at_once_or_after_the_grace_period_and_drafts_are_listed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    ok(root, &["create"], &[]);
    let local = root.join("local");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(local.join("doc"), vec![7u8; 200_000]).unwrap();
    let doc = local.join("doc").display().to_string();
    ok(root, &["put", &doc, "/"], &[]);
    ok(root, &["rm", "/doc"], &[]);
    let blocks = || walk(&root.join("vault").join("b")).len();
    assert!(blocks() > 0);
    // In a synced folder: marked now, deleted once the grace period is over.
    let marked = ok(root, &["optimize"], &[]);
    assert!(marked.contains("0 object(s) (0 bytes) deleted"), "{marked}");
    assert!(marked.contains("run `cmvlt optimize` again"), "{marked}");
    assert!(blocks() > 0);
    let swept = ok(root, &["optimize", "--grace-days", "0"], &[]);
    assert!(swept.starts_with("Reclaimed"), "{swept}");
    assert_eq!(blocks(), 0, "{swept}");
    // With complete listings: at once, and the deletion record goes too.
    std::fs::write(local.join("doc"), vec![8u8; 200_000]).unwrap();
    ok(root, &["--not-synced", "put", &doc, "/"], &[]);
    ok(root, &["--not-synced", "rm", "/doc"], &[]);
    let purged = ok(root, &["--not-synced", "optimize", "--purge"], &[]);
    assert!(purged.starts_with("Reclaimed"), "{purged}");
    assert!(purged.contains("deleted entries removed for good"), "{purged}");
    assert_eq!(blocks(), 0);
    assert!(ok(root, &["deletions"], &[]).starts_with("0 deleted entries"));
    assert_eq!(ok(root, &["drafts"], &[]).trim(), "no drafts");
    assert_eq!(ok(root, &["drafts", "discard"], &[]).trim(), "discarded 0 draft(s)");
    assert!(failure(root, &["drafts", "get", "nonsense", "out"], &[]).contains("invalid draft ID"));
}

#[test]
fn migrate_copies_what_the_vault_shows_into_another_vault() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    ok(root, &["create"], &[]);
    let local = root.join("local");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(local.join("doc"), b"kept").unwrap();
    std::fs::write(local.join("old"), b"deleted").unwrap();
    let (doc, old) = (local.join("doc").display().to_string(), local.join("old").display().to_string());
    ok(root, &["mkdir", "/dir"], &[]);
    ok(root, &["put", &doc, "/dir"], &[]);
    ok(root, &["put", &old, "/"], &[]);
    ok(root, &["rm", "/old"], &[]);
    // The other vault, with its own state file and password.
    let next = root.join("next");
    let other = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_cmvlt"))
            .arg("--vault")
            .arg(next.join("vault"))
            .arg("--state")
            .arg(next.join("state.cbor"))
            .args(args)
            .env("CMV_PASSWORD", "another password")
            .env("CMV_NEW_PASSWORD", "another password")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    std::fs::create_dir(&next).unwrap();
    other(&["create"]);
    let (to, to_state) = (next.join("vault").display().to_string(), next.join("state.cbor").display().to_string());
    let args = ["migrate", "--to", &to, "--to-state", &to_state, "--verify"];
    let copied = ok(root, &args, &[("CMV_NEW_PASSWORD", "another password")]);
    assert!(copied.starts_with("copied 1 file(s) (4 bytes), 1 folder(s)"), "{copied}");
    assert!(copied.contains("1 verified"), "{copied}");
    assert_eq!(other(&["get", "/dir/doc", "-"]), "kept");
    assert!(other(&["deletions"]).starts_with("0 deleted entries"));
    let again = ok(root, &args, &[("CMV_NEW_PASSWORD", "another password")]);
    assert!(again.starts_with("copied 0 file(s)") && again.contains("2 already there"), "{again}");
    let same = root.join("vault").display().to_string();
    let refused = failure(root, &["migrate", "--to", &same], &[("CMV_NEW_PASSWORD", PW)]);
    assert!(refused.contains("the other vault is this vault"), "{refused}");
}
