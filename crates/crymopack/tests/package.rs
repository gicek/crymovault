use crymopack::{Entry, Error, Package, create};
use std::{fs, io::Cursor};

fn item(parent: u32, name: &str, size: Option<u64>) -> Entry {
    Entry { parent, name: name.into(), size, modified_ms: Some(123) }
}

#[test]
fn authenticated_ranges_and_exact_end() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.crymopack");
    let entries = [
        item(0, "dir", None),
        item(1, "empty", None),
        item(1, "first", Some(3)),
        item(0, "movie.mp4", Some(140000)),
        item(0, "zero", Some(0)),
    ];
    let data: Vec<_> = (0..140000).map(|i| (i % 239) as u8).collect();
    create(
        &path,
        "cafe\u{301}",
        &entries,
        |id, at, out| {
            if id == 3 {
                out.copy_from_slice(b"abc")
            } else {
                assert_eq!(id, 4);
                out.copy_from_slice(&data[at as usize..at as usize + out.len()])
            }
            Ok(())
        },
        || true,
    )
    .unwrap();
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 168 + 4096 + 3 * 65576);
    assert!(!bytes.windows(9).any(|b| b == b"movie.mp4"));
    let open = |bytes| Package::open(Cursor::new(bytes), "café");
    let mut pack = open(bytes.clone()).unwrap();
    assert!(pack.entries() == entries);
    assert_eq!(pack.read_at(3, 0, 30).unwrap(), b"abc");
    assert_eq!(pack.read_at(4, 65530, 16).unwrap(), data[65530..65546]);
    assert_eq!(pack.read_at(4, 130000, 30000).unwrap(), data[130000..]);
    assert!(pack.read_at(0, 0, 1).is_err());
    assert!(pack.read_at(1, 0, 1).is_err());
    assert!(pack.read_at(4, u64::MAX, 1).unwrap().is_empty());
    assert!(pack.read_at(5, 0, 1).unwrap().is_empty());
    assert!(pack.read_at(3, 0, u64::MAX).is_err());
    assert!(matches!(Package::open(Cursor::new(&bytes), "bad"), Err(Error::Unlock)));
    for i in [0, 9, 30, 120, 180, 4200] {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert!(open(bad).is_err());
    }
    let mut bad = bytes.clone();
    bad.pop();
    assert!(open(bad).is_err());
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(open(extra).is_err());
    let mut swapped = bytes.clone();
    swapped.copy_within(4264..4264 + 65576, 4264 + 65576);
    let mut pack = open(swapped).unwrap();
    assert_eq!(pack.read_at(3, 0, 3).unwrap(), b"abc");
    assert!(pack.read_at(4, 65536, 1).is_err());
    assert!(pack.verify(|| true).is_err());
    assert!(matches!(create(&path, "pw", &entries, |_, _, _| panic!(), || true), Err(Error::Exists)));
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn failed_exports_leave_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("failed.crymopack");
    let entries = [item(0, "x", Some(1))];
    assert!(create(&path, "pw", &entries, |_, _, _| Err(Error::Cancelled), || true).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    let mut calls = 0;
    assert!(
        create(
            &path,
            "pw",
            &entries,
            |_, _, _| Ok(()),
            || {
                calls += 1;
                calls < 3
            }
        )
        .is_err()
    );
    assert!(!path.exists());
}

#[test]
#[ignore = "writes a new candidate only on explicit request"]
fn generate_package_candidate() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/golden");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.crymopack");
    let entries = [item(0, "folder", None), item(1, "sample.bin", Some(65537)), item(1, "empty", None)];
    let tmp = tempfile::tempdir_in(&dir).unwrap();
    let file = tmp.path().join("candidate");
    create(
        &file,
        "test only",
        &entries,
        |_, offset, out| {
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = (offset + i as u64) as u8;
            }
            Ok(())
        },
        || true,
    )
    .unwrap();
    fs::rename(file, path).unwrap();
}

#[test]
fn frozen_v1_and_edits_after_open() {
    let bytes = include_bytes!("v1.crymopack");
    let mut opened = Package::open(Cursor::new(bytes), "test only").unwrap();
    assert_eq!(opened.entries().len(), 3);
    assert_eq!(opened.entries()[1].name, "sample.bin");
    assert_eq!(opened.read_at(2, 65533, 12).unwrap(), [253, 254, 255, 0]);
    opened.verify(|| true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("modified.crymopack");
    fs::write(&path, bytes).unwrap();
    let mut package = Package::open(fs::File::open(&path).unwrap(), "test only").unwrap();
    for position in [69, 138, 4300, bytes.len() - 1] {
        let mut changed = bytes.to_vec();
        changed[position] ^= 1;
        fs::write(&path, changed).unwrap();
        assert!(package.verify(|| true).is_err());
    }
}
