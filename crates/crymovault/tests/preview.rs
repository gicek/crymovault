//! Previews (docs/FORMAT.md, previews): worked out as files are uploaded, whole or streamed;
//! kept with the content version they describe through merges and compaction; gone with an
//! edit and worked out again on request.

use std::sync::Arc;

use crymovault::{
    Access, DeviceState, Format, Id, KdfParams, KeyRange, ManualClock, MemStore, MemoryState, ObjectStore, Preview,
    Role, Secret, Splice, Vault, VaultConfig,
};

const PW: &str = "preview test password";

fn config() -> VaultConfig {
    VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() }
}
fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_700_000_000_000))
}
fn create() -> (Arc<dyn ObjectStore>, Vault) {
    let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(clock()));
    let (vault, _) = Vault::prepare_create(store.clone(), PW, config())
        .unwrap()
        .publish(clock(), MemoryState::new(), DeviceState::new())
        .unwrap();
    (store, vault)
}
/// Another device.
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
fn put(vault: &mut Vault, name: &str, body: &[u8]) -> Id {
    vault.put_file(Id::ROOT, name, body.len() as u64, body).unwrap()
}
fn read(vault: &Vault, node: Id, range: KeyRange) -> Vec<u8> {
    vault.open_read_only_file(node).unwrap().read_at(range.offset, range.len).unwrap()
}

fn bmff_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out
}
/// A recording as phones write it: media first, the movie box (10 s) at the end.
fn mp4() -> Vec<u8> {
    let mut mvhd = vec![0; 12];
    mvhd.extend_from_slice(&1_000u32.to_be_bytes());
    mvhd.extend_from_slice(&10_000u32.to_be_bytes());
    mvhd.extend_from_slice(&[0; 80]);
    [
        bmff_box(b"ftyp", b"qt  \0\0\0\0qt  "),
        bmff_box(b"mdat", &vec![9; 200_000]),
        bmff_box(b"moov", &[bmff_box(b"mvhd", &mvhd), bmff_box(b"trak", &[1; 500])].concat()),
    ]
    .concat()
}
fn zip() -> Vec<u8> {
    let mut out = b"PK\x03\x04".to_vec();
    out.extend_from_slice(&[0; 26]);
    out.extend_from_slice(&[4; 90_000]);
    let cd_offset = out.len() as u32;
    let cd = [b"PK\x01\x02".as_slice(), &[0; 42]].concat();
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}
fn png(width: u32, height: u32, filler: usize) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&vec![7; filler]);
    out
}

#[test]
fn an_upload_records_the_ranges_a_parser_starts_from() {
    let (_, mut vault) = create();
    let video = mp4();
    let node = put(&mut vault, "clip.mov", &video);
    let preview = vault.preview(node).unwrap().expect("a preview");
    assert_eq!(preview.format, Format::Bmff);
    assert_eq!(preview.duration_ms, Some(10_000));
    let movie = preview.range(Role::Movie).unwrap();
    assert_eq!(movie.offset + movie.len, video.len() as u64, "the movie box ends the file");
    assert_eq!(&read(&vault, node, movie)[4..8], b"moov");
    // The read-only handle carries the preview of the version it opened.
    assert_eq!(vault.open_read_only_file(node).unwrap().preview(), Some(&preview));

    let archive = zip();
    let node = put(&mut vault, "report.docx", &archive);
    let preview = vault.preview(node).unwrap().unwrap();
    assert_eq!(&read(&vault, node, preview.range(Role::CentralDirectory).unwrap())[..4], b"PK\x01\x02");
    assert_eq!(&read(&vault, node, preview.range(Role::EndOfCentralDirectory).unwrap())[..4], b"PK\x05\x06");

    let node = put(&mut vault, "photo.png", &png(640, 480, 100));
    assert_eq!(vault.preview(node).unwrap().unwrap().pixels, Some((640, 480)));
    // Nothing to tell: no preview.
    let node = put(&mut vault, "notes.txt", b"plain text");
    assert_eq!(vault.preview(node).unwrap(), None);
    let node = put(&mut vault, "empty", b"");
    assert_eq!(vault.preview(node).unwrap(), None);
}

#[test]
fn a_streamed_upload_gets_the_same_preview_as_a_whole_one() {
    let (_, mut vault) = create();
    let video = mp4();
    let whole = put(&mut vault, "whole.mov", &video);
    // Pieces of uneven sizes, a size hint far below the length.
    let mut session = vault.begin_upload(Id::ROOT, "streamed.mov", 10).unwrap();
    let mut at = 0;
    for piece in [1, 7, 30, 4_096, 65_519, 1].into_iter().cycle() {
        if at == video.len() {
            break;
        }
        let end = (at + piece).min(video.len());
        session.write(&mut vault, &video[at..end]).unwrap();
        at = end;
    }
    let streamed = session.finish(&mut vault).unwrap();
    assert!(vault.preview(whole).unwrap().is_some());
    assert_eq!(vault.preview(streamed).unwrap(), vault.preview(whole).unwrap());
}

#[test]
fn an_edit_drops_the_preview_and_a_refresh_publishes_it_on_the_new_version() {
    let (store, mut vault) = create();
    let node = put(&mut vault, "photo.png", &png(10, 20, 1_000));
    assert!(vault.preview(node).unwrap().is_some());
    // The bytes change: the new version has none of its own yet.
    let base = vault.content_version(node).unwrap();
    vault.edit(node, &base, vec![Splice::bytes(16, 20, &30u32.to_be_bytes())]).unwrap();
    assert_eq!(vault.preview(node).unwrap(), None);
    let found = vault.refresh_preview(node).unwrap().expect("found again");
    assert_eq!(found.pixels, Some((30, 20)));
    assert_eq!(vault.preview(node).unwrap(), Some(found.clone()));
    // Published: another device sees it; a second refresh publishes nothing.
    let other = device(&store);
    assert_eq!(other.preview(node).unwrap(), Some(found.clone()));
    let revision = vault.revision();
    assert_eq!(vault.refresh_preview(node).unwrap(), Some(found));
    assert_eq!(vault.revision(), revision);
    // A file the probe finds nothing in: nothing is published.
    let text = put(&mut vault, "notes.txt", b"plain text");
    let revision = vault.revision();
    assert_eq!(vault.refresh_preview(text).unwrap(), None);
    assert_eq!(vault.revision(), revision);
}

#[test]
fn devices_refreshing_the_same_version_converge_without_a_conflict() {
    let (store, mut vault) = create();
    let node = put(&mut vault, "photo.png", &png(10, 20, 1_000));
    let base = vault.content_version(node).unwrap();
    vault.edit(node, &base, vec![Splice::bytes(1_000, 1_000, b"more")]).unwrap();
    let mut a = device(&store);
    let mut b = device(&store);
    let found = a.refresh_preview(node).unwrap().unwrap();
    assert_eq!(b.refresh_preview(node).unwrap(), Some(found.clone()));
    for vault in [&mut a, &mut b, &mut vault] {
        vault.refresh().unwrap();
        assert_eq!(vault.preview(node).unwrap(), Some(found.clone()));
        assert_eq!(vault.list(Id::ROOT).unwrap().len(), 1, "the same version, not a conflict");
    }
    // A device that only now learns of the preview, merging a view without it.
    let mut c = device(&store);
    c.refresh().unwrap();
    assert_eq!(c.preview(node).unwrap(), Some(found));
}

#[test]
fn compaction_moves_the_bytes_and_keeps_their_preview() {
    let (store, mut vault) = create();
    // One small file per upload: one nearly empty block each.
    let nodes: Vec<Id> = (0..4).map(|n| put(&mut vault, &format!("p{n}.png"), &png(n + 1, 2, 500))).collect();
    let before: Vec<Option<Preview>> = nodes.iter().map(|node| vault.preview(*node).unwrap()).collect();
    assert!(before.iter().all(Option::is_some));
    let report = vault.maintain(true).unwrap();
    assert_eq!(report.compacted_blocks, 4, "{report:?}");
    let reopened = device(&store);
    for (node, preview) in nodes.iter().zip(&before) {
        assert_eq!(&reopened.preview(*node).unwrap(), preview);
    }
}
