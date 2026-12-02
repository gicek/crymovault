//! Thumbnails (docs/FORMAT.md, thumbnails): handed in with an upload, at the end of a streamed
//! one or later for existing files; cleaned of metadata; kept with their content version
//! through merges, reclaiming, compaction and crashes; left out of recovery.

use std::io::Read;
use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Error, FaultStore, Format, Id, KdfParams, ManualClock, MemStore, MemoryState, ObjectStore,
    Recovery, Secret, Splice, StateFile, Upload, UploadAttrs, Vault, VaultConfig,
};

const PW: &str = "thumbnail test password";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn create() -> (Arc<MemStore>, Arc<dyn ObjectStore>, Arc<MemoryState>, Vault) {
    let inner = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = inner.clone();
    let state = MemoryState::new();
    let (vault, _) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), state.clone(), DeviceState::new())
        .unwrap();
    (inner, store, state, vault)
}
fn device(store: &Arc<dyn ObjectStore>) -> Vault {
    Vault::unlock(
        store.clone(),
        clock(),
        &Secret::Password(PW),
        config(),
        MemoryState::new(),
        DeviceState::new(),
        Access::Write,
    )
    .unwrap()
}
fn put(vault: &mut Vault, name: &str, body: &[u8], thumbnail: Option<Vec<u8>>) -> Id {
    let upload = Upload {
        name: name.into(),
        size: body.len() as u64,
        reader: Box::new(body),
        attrs: UploadAttrs::default(),
        thumbnail,
    };
    vault.put_files(Id::ROOT, vec![upload]).unwrap()[0]
}
fn blocks(store: &MemStore) -> usize {
    store.list("b/").unwrap().len()
}
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}
/// A small JPEG as a phone writes it: EXIF with GPS before the image.
fn jpeg(width: u16, height: u16, fill: u8) -> Vec<u8> {
    jpeg_of(width, height, fill, 2_000)
}
fn jpeg_of(width: u16, height: u16, fill: u8, len: usize) -> Vec<u8> {
    let mut frame = vec![8];
    frame.extend_from_slice(&height.to_be_bytes());
    frame.extend_from_slice(&width.to_be_bytes());
    frame.extend_from_slice(&[1, 1, 0x11, 0]);
    [
        vec![0xFF, 0xD8],
        segment(0xE1, b"Exif\0\0GPS 48.85N 2.35E"),
        segment(0xC0, &frame),
        segment(0xDA, &[1, 1, 0, 0, 63, 0]),
        vec![fill; len],
        vec![0xFF, 0xD9],
    ]
    .concat()
}
fn body(n: u8) -> Vec<u8> {
    format!("photo {n} ").repeat(60).into_bytes()
}

#[test]
fn an_upload_keeps_its_thumbnail_cleaned_and_every_device_reads_it() {
    let (_, store, _, mut vault) = create();
    let node = put(&mut vault, "a.heic", &body(1), Some(jpeg(320, 240, 7)));
    let (thumbnail, bytes) = vault.thumbnail(node).unwrap().expect("a thumbnail");
    assert_eq!((thumbnail.format, thumbnail.width, thumbnail.height), (Format::Jpeg, 320, 240));
    assert_eq!(thumbnail.size as usize, bytes.len());
    assert!(!contains(&bytes, b"Exif") && !contains(&bytes, b"GPS"), "no metadata is kept");
    assert!(contains(&bytes, &[7; 2_000]));
    // The file reads as it was; another device sees the same thumbnail.
    let mut read = Vec::new();
    vault.open_file(node).unwrap().read_to_end(&mut read).unwrap();
    assert_eq!(read, body(1));
    assert_eq!(device(&store).thumbnail(node).unwrap().unwrap().1, bytes);
    // A file without one.
    let plain = put(&mut vault, "b.txt", b"text", None);
    assert!(vault.thumbnail(plain).unwrap().is_none());
}

#[test]
fn an_image_that_is_not_a_small_clean_one_is_refused_before_anything_is_written() {
    let (inner, _, _, mut vault) = create();
    let before = inner.list("").unwrap().len();
    let upload = Upload {
        name: "a".into(),
        size: 1,
        reader: Box::new(&b"x"[..]),
        attrs: UploadAttrs::default(),
        thumbnail: Some(b"GIF89a".to_vec()),
    };
    assert!(matches!(vault.put_files(Id::ROOT, vec![upload]), Err(Error::InvalidRange(_))));
    assert_eq!(inner.list("").unwrap().len(), before);
    assert!(vault.list(Id::ROOT).unwrap().is_empty());
    let node = put(&mut vault, "b", b"y", None);
    assert!(matches!(vault.set_thumbnails(vec![(node, jpeg(2000, 10, 1))]), Err(Error::InvalidRange(_))));
}

#[test]
fn a_streamed_upload_ends_with_its_thumbnail() {
    let (_, _, _, mut vault) = create();
    let video = vec![3u8; 3 << 20];
    let mut session = vault.begin_upload(Id::ROOT, "clip.mov", 1).unwrap();
    for piece in video.chunks(700_000) {
        session.write(&mut vault, piece).unwrap();
    }
    let node = session.finish_with_thumbnail(&mut vault, &jpeg(160, 90, 9)).unwrap();
    let (thumbnail, _) = vault.thumbnail(node).unwrap().unwrap();
    assert_eq!((thumbnail.width, thumbnail.height), (160, 90));
    let mut read = Vec::new();
    vault.open_file(node).unwrap().read_to_end(&mut read).unwrap();
    assert_eq!(read, video);
}

#[test]
fn thumbnails_set_later_go_with_their_version_and_an_edit_leaves_the_new_one_without() {
    let (_, store, _, mut vault) = create();
    let a = put(&mut vault, "a.jpg", &body(1), None);
    let b = put(&mut vault, "b.jpg", &body(2), Some(jpeg(10, 10, 2)));
    let set = vault.set_thumbnails(vec![(a, jpeg(64, 48, 1)), (b, jpeg(20, 20, 3))]).unwrap();
    assert_eq!(set, vec![true, false], "b keeps the one it has");
    assert_eq!(vault.thumbnail(a).unwrap().unwrap().0.width, 64);
    assert_eq!(vault.thumbnail(b).unwrap().unwrap().0.width, 10);
    assert_eq!(device(&store).thumbnail(a).unwrap().unwrap().0.width, 64);
    assert_eq!(vault.list(Id::ROOT).unwrap().len(), 2, "the hidden upload entries are not listed");
    // The bytes change: the new version has no picture of them yet.
    let base = vault.content_version(a).unwrap();
    vault.edit(a, &base, vec![Splice::bytes(0, 5, b"PHOTO")]).unwrap();
    assert!(vault.thumbnail(a).unwrap().is_none());
    assert_eq!(vault.set_thumbnails(vec![(a, jpeg(30, 30, 4))]).unwrap(), vec![true]);
    assert_eq!(vault.thumbnail(a).unwrap().unwrap().0.width, 30);
}

#[test]
fn two_devices_setting_one_versions_thumbnail_converge_on_one_without_a_conflict() {
    let (_, store, _, mut vault) = create();
    let node = put(&mut vault, "a.jpg", &body(1), None);
    let mut a = device(&store);
    let mut b = device(&store);
    a.set_thumbnails(vec![(node, jpeg(10, 10, 1))]).unwrap();
    b.set_thumbnails(vec![(node, jpeg(20, 20, 2))]).unwrap();
    let mut seen = Vec::new();
    for vault in [&mut a, &mut b, &mut vault] {
        vault.refresh().unwrap();
        seen.push(vault.thumbnail(node).unwrap().unwrap().1);
        assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1);
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "every device shows the same one");
}

#[test]
fn reclaiming_keeps_a_thumbnails_block_and_frees_a_replaced_ones() {
    let (inner, _, _, mut vault) = create();
    let node = put(&mut vault, "a.jpg", &body(1), None);
    // Set on its own: the thumbnail is the only thing in its block.
    vault.set_thumbnails(vec![(node, jpeg(64, 48, 1))]).unwrap();
    vault.maintain(true).unwrap();
    let (_, bytes) = vault.thumbnail(node).unwrap().unwrap();
    assert!(contains(&bytes, &[1; 2_000]));
    // Replaced with a new version: the old one's blocks, thumbnail included, go.
    let node = put(&mut vault, "a.jpg", &body(2), Some(jpeg(32, 24, 5)));
    vault.maintain(true).unwrap();
    assert_eq!(blocks(&inner), 1, "the new file and its thumbnail share one block");
    assert!(contains(&vault.thumbnail(node).unwrap().unwrap().1, &[5; 2_000]));
}

#[test]
fn compaction_moves_thumbnails_with_the_bytes() {
    let inner = Arc::new(MemStore::new(clock()));
    let store: Arc<dyn ObjectStore> = inner.clone();
    // Small files written one at a time are packed once there are two of them.
    let config = VaultConfig { maintain_after_solo_blocks: 2, maintain_after_solo_bytes: u64::MAX, ..config() };
    let (mut vault, _) = Vault::prepare_create(store.clone(), PW, config)
        .unwrap()
        .publish(clock(), MemoryState::new(), DeviceState::new())
        .unwrap();
    // One small file per upload, each with its thumbnail: a block each, holding one version.
    let nodes: Vec<Id> =
        (0..4).map(|n| put(&mut vault, &format!("p{n}"), &body(n), Some(jpeg_of(8, 8, n, 300)))).collect();
    // And one whose thumbnail came later, alone in a nearly empty block.
    let later = put(&mut vault, "later", &body(9), None);
    vault.set_thumbnails(vec![(later, jpeg_of(9, 9, 9, 200))]).unwrap();
    assert_eq!(blocks(&inner), 6);
    let before: Vec<Vec<u8>> =
        nodes.iter().chain([&later]).map(|node| vault.thumbnail(*node).unwrap().unwrap().1).collect();
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 6, "{report:?}");
    assert_eq!(blocks(&inner), 1, "every live byte, thumbnails included, in one block");
    let reopened = device(&store);
    for (node, bytes) in nodes.iter().chain([&later]).zip(&before) {
        assert_eq!(&reopened.thumbnail(*node).unwrap().unwrap().1, bytes);
    }
}

#[test]
fn setting_thumbnails_interrupted_at_any_write_leaves_nothing_behind_once_run_again() {
    let (base, _, state, mut vault) = create();
    let node = put(&mut vault, "a.jpg", &body(1), None);
    drop(vault);
    let pristine = base.snapshot();
    let saved = state.saved().unwrap();
    for allowed in 0..12 {
        let inner = Arc::new(MemStore::new(clock()));
        inner.restore(pristine.clone());
        let faulty: Arc<dyn ObjectStore> = Arc::new(FaultStore::new(inner.clone(), allowed));
        let state = MemoryState::new();
        state.save(&saved).unwrap();
        if let Ok(mut vault) =
            Vault::unlock(faulty, clock(), &Secret::Password(PW), config(), state.clone(), saved.clone(), Access::Write)
        {
            let _ = vault.set_thumbnails(vec![(node, jpeg(16, 16, 6))]);
        }
        // The same device again, on healthy storage: it finishes, and what the stopped run
        // announced is withdrawn and reclaimed.
        let store: Arc<dyn ObjectStore> = inner.clone();
        let reopened = state.saved().unwrap_or_else(|| saved.clone());
        let mut vault =
            Vault::unlock(store, clock(), &Secret::Password(PW), config(), state.clone(), reopened, Access::Write)
                .unwrap();
        vault.set_thumbnails(vec![(node, jpeg(16, 16, 6))]).unwrap();
        vault.maintain(true).unwrap();
        assert!(contains(&vault.thumbnail(node).unwrap().unwrap().1, &[6; 2_000]), "write {allowed}");
        assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1, "write {allowed}");
        assert_eq!(
            blocks(&inner),
            2,
            "write {allowed}: the file's and the thumbnail's, nothing held for a stopped run"
        );
    }
}

#[test]
fn recovery_from_blocks_leaves_thumbnails_out() {
    let (inner, _, _, mut vault) = create();
    put(&mut vault, "a.jpg", &body(1), Some(jpeg(8, 8, 1)));
    let node = put(&mut vault, "b.jpg", &body(2), None);
    vault.set_thumbnails(vec![(node, jpeg(8, 8, 2))]).unwrap();
    let copy = Arc::new(MemStore::new(clock()));
    copy.restore(inner.snapshot());
    for object in copy.list("").unwrap() {
        if object.path.starts_with("o/") || object.path.starts_with("c/") {
            copy.delete(&object.path).unwrap();
        }
    }
    let recovery = Recovery::scan(copy, &Secret::Password(PW)).unwrap();
    let mut found: Vec<(String, Vec<u8>)> = recovery
        .files
        .iter()
        .map(|file| {
            let mut out = Vec::new();
            recovery.open(file).unwrap().read_to_end(&mut out).unwrap();
            (file.path.clone(), out)
        })
        .collect();
    found.sort();
    assert_eq!(found, vec![("/a.jpg".to_string(), body(1)), ("/b.jpg".to_string(), body(2))]);
}

/// A PNG whose IHDR says `width` × `height`, with a text chunk to be dropped.
fn png(width: u32, height: u32) -> Vec<u8> {
    let chunk = |kind: &[u8; 4], body: &[u8]| [&(body.len() as u32).to_be_bytes()[..], kind, body, &[0; 4]].concat();
    let ihdr = [&width.to_be_bytes()[..], &height.to_be_bytes(), &[8, 6, 0, 0, 0]].concat();
    [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        chunk(b"IHDR", &ihdr),
        chunk(b"tEXt", b"Author\0me"),
        chunk(b"IDAT", &[1, 2, 3]),
        chunk(b"IEND", &[]),
    ]
    .concat()
}
/// A stored ZIP of `entries` with its central directory and end record.
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let offset = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&[0; 24]);
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}
/// A photo whose EXIF (big-endian) carries `thumbnail` in IFD1, before a 4032 × 3024 frame.
fn photo_with_exif_thumbnail(thumbnail: &[u8]) -> Vec<u8> {
    let mut tiff = b"MM\0*\0\0\0\x08\0\0".to_vec();
    // IFD0 has no entries; IFD1 follows it.
    tiff.extend_from_slice(&14u32.to_be_bytes());
    let data = 14 + 2 + 2 * 12 + 4;
    tiff.extend_from_slice(&2u16.to_be_bytes());
    for (tag, value) in [(0x0201u16, data as u32), (0x0202, thumbnail.len() as u32)] {
        tiff.extend_from_slice(&tag.to_be_bytes());
        tiff.extend_from_slice(&4u16.to_be_bytes());
        tiff.extend_from_slice(&1u32.to_be_bytes());
        tiff.extend_from_slice(&value.to_be_bytes());
    }
    tiff.extend_from_slice(&0u32.to_be_bytes());
    tiff.extend_from_slice(thumbnail);
    let app1 = [b"Exif\0\0".to_vec(), tiff].concat();
    let mut file = vec![0xFF, 0xD8];
    file.extend(segment(0xE1, &app1));
    file.extend(jpeg(4032, 3024, 5)[2..].iter());
    file
}

#[test]
fn files_that_carry_a_thumbnail_get_it_cleaned_without_the_app_making_one() {
    let (_, store, _, mut vault) = create();
    // A camera photo: its EXIF thumbnail (itself with GPS in its own EXIF), cleaned.
    let photo = put(&mut vault, "IMG_0001.jpg", &photo_with_exif_thumbnail(&jpeg(160, 120, 1)), None);
    let (thumbnail, bytes) = vault.thumbnail(photo).unwrap().expect("the EXIF thumbnail");
    assert_eq!((thumbnail.width, thumbnail.height), (160, 120));
    assert!(!contains(&bytes, b"GPS"));
    // An office document: the picture in its ZIP.
    let document = zip(&[("[Content_Types].xml", b"<Types/>"), ("docProps/thumbnail.png", &png(256, 181))]);
    let node = put(&mut vault, "report.docx", &document, None);
    let (thumbnail, bytes) = vault.thumbnail(node).unwrap().expect("the document's thumbnail");
    assert_eq!((thumbnail.format, thumbnail.width, thumbnail.height), (Format::Png, 256, 181));
    assert!(!contains(&bytes, b"tEXt"));
    assert_eq!(device(&store).thumbnail(node).unwrap().unwrap().1, bytes);
    // One the app made wins over the one the file carries.
    let node = put(&mut vault, "IMG_0002.jpg", &photo_with_exif_thumbnail(&jpeg(160, 120, 1)), Some(jpeg(512, 384, 2)));
    assert_eq!(vault.thumbnail(node).unwrap().unwrap().0.width, 512);
    // One too large once cleaned is left out: the file has none.
    let node = put(&mut vault, "big.docx", &zip(&[("docProps/thumbnail.png", &png(2048, 2048))]), None);
    assert!(vault.thumbnail(node).unwrap().is_none());
}

#[test]
fn a_streamed_upload_and_a_refresh_after_an_edit_find_the_thumbnail_a_file_carries() {
    let (_, _, _, mut vault) = create();
    let document = zip(&[("Thumbnails/thumbnail.png", &png(128, 128)), ("content.xml", &vec![b'x'; 300_000])]);
    let mut session = vault.begin_upload(Id::ROOT, "notes.odt", 1).unwrap();
    for piece in document.chunks(7_000) {
        session.write(&mut vault, piece).unwrap();
    }
    let node = session.finish(&mut vault).unwrap();
    assert_eq!(vault.thumbnail(node).unwrap().unwrap().0.width, 128);
    // An edit writes a version without one; a refresh reads it from the new bytes.
    let base = vault.content_version(node).unwrap();
    let at = document.len() as u64 - 30;
    vault.edit(node, &base, vec![Splice::bytes(at, at, b"")]).unwrap();
    let base = vault.content_version(node).unwrap();
    vault.edit(node, &base, vec![Splice::bytes(200, 201, b"y")]).unwrap();
    assert!(vault.thumbnail(node).unwrap().is_none());
    assert!(vault.refresh_preview(node).unwrap().is_some());
    assert_eq!(vault.thumbnail(node).unwrap().unwrap().0.width, 128);
}
