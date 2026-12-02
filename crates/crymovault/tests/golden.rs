//! The frozen public vectors (`golden/` in this crate) through the public API: the header and its
//! recovery slot, refused headers, both content algorithms' first and last chunks, and a block
//! manifest. The tests read checked-in bytes and never regenerate them.

use crymovault::{ContentAlg, Error, Id, RecoveryKey, Secret, block, header};

const HEADER: &[u8] = include_bytes!("../golden/header.bin");
const PASSWORD: &str = "public golden password";
/// The key salt in the header of block 09….
const BLOCK_SALT: [u8; 16] = [14; 16];

fn recovery_key() -> RecoveryKey {
    RecoveryKey::parse(&data_encoding::BASE32_NOPAD.encode(&[11; 32])).unwrap()
}

#[test]
fn the_header_opens_with_its_password_and_recovery_key_and_reencodes_identically() {
    let (body, keys) = header::unlock(HEADER, &Secret::Password(PASSWORD)).unwrap();
    assert_eq!(header::encode(&body, &keys), HEADER);
    assert_eq!((body.format(), body.vault_id), (header::FORMAT, Id([2; 16])));
    let (_, by_recovery) = header::unlock(HEADER, &Secret::Recovery(&recovery_key())).unwrap();
    // The same root behind both slots: the same block bytes come out of either key set.
    let reference = block::BlockRef { id: Id([9; 16]), alg: ContentAlg::Aes256Gcm, units: 3 };
    let payload = vec![7; reference.capacity()];
    assert_eq!(
        block::seal(&reference, &BLOCK_SALT, &by_recovery, &payload),
        block::seal(&reference, &BLOCK_SALT, &keys, &payload)
    );
    assert!(matches!(header::unlock(HEADER, &Secret::Password("wrong")), Err(Error::WrongPassword)));
    let mut altered = HEADER.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    assert!(matches!(header::unlock(&altered, &Secret::Password(PASSWORD)), Err(Error::HeaderTampered)));
}

#[test]
fn refused_headers_fail_before_any_key_is_derived() {
    // A header of another format number (here 13) is refused by number, without migration.
    let other = include_bytes!("../golden/invalid-header-other-format.bin");
    assert!(matches!(header::unlock(other, &Secret::Password(PASSWORD)), Err(Error::UnsupportedFormat(2))));
    // 512 MiB + 1 KiB of Argon2id memory: refused while parsing, the KDF never runs.
    let kdf = include_bytes!("../golden/invalid-header-kdf.bin");
    let started = std::time::Instant::now();
    assert!(matches!(header::unlock(kdf, &Secret::Password(PASSWORD)), Err(Error::Corrupt(_))));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn both_content_algorithms_match_their_first_and_last_chunks() {
    let (_, keys) = header::unlock(HEADER, &Secret::Password(PASSWORD)).unwrap();
    let cases: [(ContentAlg, &[u8], &[u8]); 2] = [
        (ContentAlg::Aes256Gcm, include_bytes!("../golden/aes-0.bin"), include_bytes!("../golden/aes-127.bin")),
        (
            ContentAlg::ChaCha20Poly1305,
            include_bytes!("../golden/chacha-0.bin"),
            include_bytes!("../golden/chacha-127.bin"),
        ),
    ];
    let mut payload = vec![0; block::CAPACITY];
    payload[..7].copy_from_slice(b"fixture");
    payload[127 * block::CHUNK_PT..127 * block::CHUNK_PT + 7].copy_from_slice(b"fixture");
    for (alg, first, last) in cases {
        let reference = block::BlockRef { id: Id([9; 16]), alg, units: block::MAX_UNITS };
        let bytes = block::seal(&reference, &BLOCK_SALT, &keys, &payload);
        assert_eq!(bytes.len(), block::BLOCK_SIZE);
        assert_eq!(&bytes[..8], &[b'C', b'M', b'V', b'K', 1, alg as u8, 8, 0]);
        assert_eq!(&bytes[8..24], &BLOCK_SALT);
        assert!(bytes[24..block::HEADER_LEN].iter().all(|b| *b == 0));
        assert_eq!(&bytes[block::HEADER_LEN..block::HEADER_LEN + block::CHUNK_CT], first);
        assert_eq!(&bytes[block::HEADER_LEN + 127 * block::CHUNK_CT..], last);
        assert_ne!(first, last);
    }
}

#[test]
fn a_short_block_matches_its_frozen_object() {
    let (_, keys) = header::unlock(HEADER, &Secret::Password(PASSWORD)).unwrap();
    let cases: [(ContentAlg, &[u8]); 2] = [
        (ContentAlg::Aes256Gcm, include_bytes!("../golden/aes-12k.bin")),
        (ContentAlg::ChaCha20Poly1305, include_bytes!("../golden/chacha-12k.bin")),
    ];
    for (alg, frozen) in cases {
        let reference = block::BlockRef { id: Id([9; 16]), alg, units: 3 };
        let mut payload = vec![0; reference.capacity()];
        payload[..7].copy_from_slice(b"fixture");
        let bytes = block::seal(&reference, &BLOCK_SALT, &keys, &payload);
        assert_eq!(bytes.len(), 12_288);
        assert_eq!(bytes, frozen);
        assert_eq!(&bytes[..8], &[b'C', b'M', b'V', b'K', 1, alg as u8, 0, 3]);
    }
}

#[test]
fn the_frozen_manifest_decodes() {
    let manifest = block::decode_manifest(include_bytes!("../golden/manifest.cbor")).unwrap();
    assert_eq!((manifest.runs.len(), manifest.layouts.len()), (1, 1));
    let block::Owner::File { entry, path, size, .. } = &manifest.runs[0].owner else { panic!("a file's run") };
    assert_eq!((*entry, path.as_str(), *size), (Id([30; 16]), "/fixture", 7));
    assert_eq!(manifest.layouts[0].segments, vec![(Id([9; 16]), 0, 7)]);
    // A thumbnail's run.
    let manifest = block::decode_manifest(include_bytes!("../golden/manifest-thumbnail.cbor")).unwrap();
    let block::Owner::Thumbnail { entry, size, .. } = &manifest.runs[0].owner else { panic!("a thumbnail's run") };
    assert_eq!((*entry, *size, manifest.runs[0].block_offset), (Id([30; 16]), 5, 7));
}
