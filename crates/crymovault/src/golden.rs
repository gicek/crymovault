//! Frozen format vectors (`crates/crymovault/golden/`, see its README): every one is built here from public
//! fixed inputs and compared byte for byte with the checked-in file; the header and the content
//! chunks are assembled from the primitives directly rather than through the encoders they
//! check. `make golden` writes candidates to `target/golden` for review; tests never
//! regenerate what they compare against.

use std::collections::BTreeMap;

use ciborium::Value;
use zeroize::Zeroizing;

use crate::crypto::{self, ContentAlg, ContentCipher, KdfParams};
use crate::entry::{Allocation, ChildValue, Cover, Member, Record, Stored, WriterRecord, encode_stored};
use crate::header::{self, Secret};
use crate::id::Id;
use crate::meta::{Content, Entry, Kind, Place, Set, Stamp, Tombstone, Versions};
use crate::object::{Context, PageRef};

const PASSWORD: &str = "public golden password";
const VAULT: Id = Id([2; 16]);
const ROOT: [u8; 32] = [1; 32];
const RECOVERY: [u8; 32] = [11; 32];
/// The key salt of block 09… (bytes `[8,24)` of its header).
const BLOCK_SALT: [u8; 16] = [14; 16];

fn num(n: u64) -> Value {
    Value::Integer(n.into())
}
fn array(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| num(*b as u64)).collect())
}
fn map(fields: Vec<(&str, Value)>) -> Value {
    Value::Map(fields.into_iter().map(|(k, v)| (Value::Text(k.into()), v)).collect())
}

/// A header assembled field by field; `format` and `m_kib` are varied for the refused vectors.
/// The refused-format header has the same fields as the current one; only its number refuses it.
fn header_bytes(format: u64, m_kib: u32) -> Vec<u8> {
    let (salt, slot, nonce) = ([3u8; 16], [4u8; 8], [5u8; 24]);
    let kek = crypto::argon2id(PASSWORD.as_bytes(), &salt, KdfParams::TEST).unwrap();
    let aad = [&VAULT.0[..], &slot[..]].concat();
    let wrapped = crypto::xc20p_seal(&kek, &nonce, &ROOT, &aad);
    let recovery_kek = crypto::hkdf(&RECOVERY, &VAULT.0, b"cmv/recovery");
    let recovery_aad = [&VAULT.0[..], &[12u8; 8][..]].concat();
    let recovery_wrapped = crypto::xc20p_seal(&recovery_kek, &[13; 24], &ROOT, &recovery_aad);
    let slots = Value::Array(vec![
        map(vec![
            ("id", array(&slot)),
            ("kind", Value::Text("Password".into())),
            ("kdf", map(vec![("m_kib", num(m_kib.into())), ("t", num(1)), ("p", num(1)), ("salt", array(&salt))])),
            ("nonce", array(&nonce)),
            ("wrapped", array(&wrapped)),
        ]),
        map(vec![
            ("id", array(&[12; 8])),
            ("kind", Value::Text("Recovery".into())),
            ("kdf", Value::Null),
            ("nonce", array(&[13; 24])),
            ("wrapped", array(&recovery_wrapped)),
        ]),
    ]);
    let mut fields = vec![("format", num(format)), ("vault_id", array(&VAULT.0)), ("epoch", num(1))];
    fields.push(("slots", slots));
    let mut cbor = Vec::new();
    ciborium::into_writer(&map(fields), &mut cbor).unwrap();
    let mut out = b"CMVAULT1".to_vec();
    out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
    out.extend_from_slice(&cbor);
    let mac_key = crypto::hkdf(&ROOT, &VAULT.0, b"cmv/mac");
    let mac = crypto::hmac_sha256(&mac_key[..], &out);
    out.extend_from_slice(&mac);
    out
}

/// The 128-byte header of block 09… and its content key, from the derivation rules directly.
fn block_head(alg: ContentAlg, units: u16) -> (Vec<u8>, crypto::Key) {
    let block = Id([9; 16]);
    let content = crypto::hkdf(&ROOT, &VAULT.0, b"cmv/content");
    let key = crypto::hkdf(&content[..], &BLOCK_SALT, &[&b"cmv/block"[..], &block.0].concat());
    let mut head = b"CMVK".to_vec();
    head.extend_from_slice(&[1, alg as u8]);
    head.extend_from_slice(&units.to_be_bytes());
    head.extend_from_slice(&BLOCK_SALT);
    head.resize(crate::block::HEADER_LEN, 0);
    (head, key)
}

fn chunk_nonce(index: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    nonce[8] = u8::from(last);
    nonce
}

/// The first and last ciphertext chunk of a full block 09… under `alg`, from the content key
/// derivation and chunk nonce rules directly.
fn chunks(alg: ContentAlg) -> [Vec<u8>; 2] {
    let (head, key) = block_head(alg, 2048);
    let mut plain = vec![0; crate::block::CHUNK_PT];
    plain[..7].copy_from_slice(b"fixture");
    let aad = [&head[..], &[9u8; 16][..]].concat();
    let cipher = ContentCipher::new(alg, &key);
    [0u64, 127].map(|index| cipher.seal(&chunk_nonce(index, index == 127), &plain, &aad))
}

/// A whole 12 KiB block 09… under `alg` (three units, one sub-chunk of 12,160 bytes, the last):
/// ASCII `fixture` and zeros.
fn short_block(alg: ContentAlg) -> Vec<u8> {
    let (mut out, key) = block_head(alg, 3);
    let mut plain = vec![0; 12_288 - crate::block::HEADER_LEN - 16];
    plain[..7].copy_from_slice(b"fixture");
    let aad = [&out[..], &[9u8; 16][..]].concat();
    out.extend_from_slice(&ContentCipher::new(alg, &key).seal(&chunk_nonce(0, true), &plain, &aad));
    out
}

fn stamp(n: u8) -> Stamp {
    Stamp { hlc: u64::from(n) << 16, device: Id([n; 16]) }
}

/// Every frozen vector by file name.
fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    // Header and refused headers.
    let header = header_bytes(u64::from(header::FORMAT), 64);
    let (_, keys) = header::unlock(&header, &Secret::Password(PASSWORD)).unwrap();
    out.push(("header.bin", header));
    out.push(("invalid-header-other-format.bin", header_bytes(2, 64)));
    out.push(("invalid-header-kdf.bin", header_bytes(u64::from(header::FORMAT), 512 * 1024 + 1)));
    // Content chunks.
    for (name, alg) in [("aes", ContentAlg::Aes256Gcm), ("chacha", ContentAlg::ChaCha20Poly1305)] {
        let [first, last] = chunks(alg);
        out.push((if name == "aes" { "aes-0.bin" } else { "chacha-0.bin" }, first));
        out.push((if name == "aes" { "aes-127.bin" } else { "chacha-127.bin" }, last));
        out.push((if name == "aes" { "aes-12k.bin" } else { "chacha-12k.bin" }, short_block(alg)));
    }
    // A block manifest: one run of a file and a version's complete layout.
    let versions = BTreeMap::from([(Id([6; 16]), 1)]);
    let owner =
        crate::block::Owner::File { entry: Id([30; 16]), path: "/fixture".into(), versions: versions.clone(), size: 7 };
    let run = crate::block::Record { owner, offset: 0, block_offset: 0, len: 7, written_ms: 42 };
    let layout = crate::block::Layout {
        entry: Id([30; 16]),
        path: "/fixture".into(),
        versions,
        size: 7,
        segments: vec![(Id([9; 16]), 0, 7)],
        written_ms: 42,
    };
    out.push(("manifest.cbor", crate::manifest::encode_manifest(&[run], &[layout])));
    // A block manifest with a thumbnail's run: left out by recovery.
    let thumbnail =
        crate::block::Owner::Thumbnail { entry: Id([30; 16]), versions: BTreeMap::from([(Id([6; 16]), 1)]), size: 5 };
    let run = crate::block::Record { owner: thumbnail, offset: 0, block_offset: 7, len: 5, written_ms: 42 };
    out.push(("manifest-thumbnail.cbor", crate::manifest::encode_manifest(&[run], &[])));
    // Metadata pages: a leaf, a commit whose root is that leaf, its writer's two slots, a
    // maintenance marker.
    let context = Context::of(&keys);
    let payload = b"\0\x01\0\x07fixture\0\x05value".to_vec();
    out.push(("leaf-payload.bin", payload.clone()));
    let leaf = context.seal_at(Id([21; 16]), [22; 24], 1, &payload, false).unwrap();
    out.push(("leaf.bin", leaf.bytes.clone()));
    let writer = Id([3; 16]);
    // Commit 1: writer, seq, maintenance generation 0, one root (a single leaf: level 0, one
    // record), an empty annex.
    let mut commit = writer.0.to_vec();
    commit.extend_from_slice(&1u64.to_be_bytes());
    commit.extend_from_slice(&0u64.to_be_bytes());
    commit.extend_from_slice(&42u64.to_be_bytes()); // observed HLC
    commit.push(1);
    commit.push(1);
    leaf.reference.encode(&mut commit);
    commit.push(0);
    commit.extend_from_slice(&1u64.to_be_bytes());
    commit.push(0);
    let commit = context.seal_at(Id([25; 16]), [26; 24], 3, &commit, false).unwrap();
    out.push(("commit.bin", commit.bytes.clone()));
    // Head of a first commit: writer, slot pair, seq 1, the commit, no previous commit.
    let mut head = writer.0.to_vec();
    head.extend_from_slice(&[27; 16]);
    head.extend_from_slice(&[28; 16]);
    head.extend_from_slice(&1u64.to_be_bytes());
    commit.reference.encode(&mut head);
    head.push(0);
    for (id, nonce, name) in [(27, 29, "slot0.bin"), (28, 30, "slot1.bin")] {
        out.push((name, context.seal_at(Id([id; 16]), [nonce; 24], 5, &head, true).unwrap().bytes));
    }
    out.push(("marker.bin", context.seal_maintenance_with([31; 24], "g/0000000000000001", &1u64.to_be_bytes())));
    // One generation's deletion evidence and the plan that authenticates its root, assembled by hand.
    let mut history = 1u16.to_be_bytes().to_vec();
    history.extend_from_slice(&16u16.to_be_bytes());
    history.extend_from_slice(&[9; 16]);
    history.extend_from_slice(&0u16.to_be_bytes());
    let history = context.seal_at(Id([32; 16]), [33; 24], 1, &history, false).unwrap();
    out.push(("reclaimed-index.bin", history.bytes));
    let mut plan = 1u64.to_be_bytes().to_vec();
    plan.extend_from_slice(&[34; 16]);
    plan.extend_from_slice(&1u32.to_be_bytes());
    plan.extend_from_slice(&writer.0);
    plan.extend_from_slice(&1u64.to_be_bytes());
    commit.reference.encode(&mut plan);
    plan.extend_from_slice(&1u32.to_be_bytes());
    plan.extend_from_slice(&1u64.to_be_bytes());
    plan.extend_from_slice(&(8u64 << 20).to_be_bytes());
    plan.push(1);
    history.reference.encode(&mut plan);
    plan.push(0);
    plan.extend_from_slice(&1u64.to_be_bytes());
    // No deletion records removed, no origin, no absorbed writers.
    plan.extend_from_slice(&0u64.to_be_bytes());
    plan.push(0);
    plan.extend_from_slice(&0u32.to_be_bytes());
    out.push(("plan.bin", context.seal_maintenance_with([35; 24], "g/0000000000000001.plan", &plan)));
    // Index records (unsealed values).
    let entry = Entry {
        id: Id([1; 16]),
        kind: Kind::File,
        place: Place { parent: Id([2; 16]), name: "café.mkv".into(), stamp: stamp(3) },
        created_ns: 7,
        contents: vec![Content {
            versions: BTreeMap::from([(Id([4; 16]), 2), (Id([5; 16]), 1)]),
            stamp: stamp(6),
            size: 1 << 40,
            mtime_ns: 9,
            origin: None,
            preview: None,
            thumbnail: None,
            segments: Vec::new(),
        }],
        tombstone: Some(Tombstone { stamp: stamp(8), seen: BTreeMap::from([(Id([4; 16]), 1)]) }),
        link: None,
        mode: Some(Set { value: 0o644, stamp: stamp(10) }),
        mtime: Some(Set { value: 11, stamp: stamp(11) }),
        atime: Some(Set { value: 12, stamp: stamp(12) }),
        owner: Some(Set { value: (501, 20), stamp: stamp(13) }),
        rdev: None,
        alias_of: None,
    };
    let symlink = Record {
        entry: Entry {
            id: Id([12; 16]),
            kind: Kind::Symlink,
            place: Place { parent: Id([2; 16]), name: "latest".into(), stamp: stamp(12) },
            created_ns: 13,
            contents: Vec::new(),
            tombstone: None,
            link: Some("../sessions/active.jsonl".into()),
            mode: None,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        },
        prior: None,
        shown: Some(Id([2; 16])),
        upload: None,
    };
    let record = Record {
        entry: entry.clone(),
        prior: Some((Id([6; 16]), "old.mkv".into())),
        shown: Some(Id([2; 16])),
        upload: None,
    };
    let uploading = Record {
        entry: Entry { contents: Vec::new(), tombstone: None, ..entry.clone() },
        prior: None,
        shown: Some(Id([2; 16])),
        upload: Some(Allocation { seed: [13; 16], blocks: 3 }),
    };
    let writer_record = WriterRecord {
        cover: Cover { seq: 42, commit: PageRef { id: Id([10; 16]), digest: [11; 32] } },
        member: Member { label: "Golden Mac".into(), retired_at: 0, eventual_at: 0 },
    };
    let hard_link = Record {
        entry: Entry {
            id: Id([14; 16]),
            kind: Kind::File,
            place: Place { parent: Id([2; 16]), name: "café (link).mkv".into(), stamp: stamp(14) },
            created_ns: 15,
            contents: Vec::new(),
            tombstone: None,
            link: None,
            mode: None,
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: Some(entry.id),
        },
        prior: None,
        shown: Some(Id([2; 16])),
        upload: None,
    };
    let fifo = Record {
        entry: Entry {
            id: Id([16; 16]),
            kind: Kind::Fifo,
            place: Place { parent: Id([2; 16]), name: "pipe".into(), stamp: stamp(16) },
            created_ns: 17,
            contents: Vec::new(),
            tombstone: None,
            link: None,
            mode: Some(Set { value: 0o600, stamp: stamp(17) }),
            mtime: None,
            atime: None,
            owner: None,
            rdev: None,
            alias_of: None,
        },
        prior: None,
        shown: Some(Id([2; 16])),
        upload: None,
    };
    let device = Record {
        entry: Entry {
            id: Id([18; 16]),
            kind: Kind::Char,
            place: Place { parent: Id([2; 16]), name: "null".into(), stamp: stamp(18) },
            created_ns: 19,
            contents: Vec::new(),
            tombstone: None,
            link: None,
            mode: None,
            mtime: None,
            atime: None,
            owner: Some(Set { value: (0, 0), stamp: stamp(19) }),
            rdev: Some(0x0300_0002),
            alias_of: None,
        },
        prior: None,
        shown: Some(Id([2; 16])),
        upload: None,
    };
    out.push(("entry-hard-link.bin", encode_stored(&Stored::Record(hard_link.clone())).unwrap()));
    out.push(("child-value-hard-link.bin", ChildValue::of(&hard_link).encode()));
    out.push(("entry-fifo.bin", encode_stored(&Stored::Record(fifo)).unwrap()));
    out.push(("entry-device.bin", encode_stored(&Stored::Record(device.clone())).unwrap()));
    out.push(("child-value-device.bin", ChildValue::of(&device).encode()));
    out.push(("child-value.bin", ChildValue::of(&record).encode()));
    out.push(("entry-record.bin", encode_stored(&Stored::Record(record)).unwrap()));
    out.push(("entry-alias.bin", encode_stored(&Stored::Alias(entry.id)).unwrap()));
    out.push(("child-value-symlink.bin", ChildValue::of(&symlink).encode()));
    out.push(("entry-symlink.bin", encode_stored(&Stored::Record(symlink)).unwrap()));
    out.push(("entry-uploading.bin", encode_stored(&Stored::Record(uploading)).unwrap()));
    // A deleted file in the compact form: kind and tombstone only.
    let compact = Record::compact(
        Id([20; 16]),
        Kind::File,
        Tombstone { stamp: stamp(21), seen: Versions::from([(Id([3; 16]), 7), (Id([4; 16]), 2)]) },
    );
    out.push(("entry-compact.bin", encode_stored(&Stored::Record(compact)).unwrap()));
    // A file whose content version carries a preview: an MP4 with its movie box
    // at the end and a duration.
    let mut previewed = Entry { id: Id([22; 16]), tombstone: None, ..entry.clone() };
    previewed.place.name = "clip.mp4".into();
    previewed.contents[0].preview = Some(crate::Preview {
        format: crate::Format::Bmff,
        duration_ms: Some(15_000),
        pixels: None,
        ranges: vec![crate::KeyRange { role: crate::Role::Movie, offset: (1 << 40) - 70_000, len: 70_000 }],
    });
    let previewed = Record { entry: previewed, prior: None, shown: Some(Id([2; 16])), upload: None };
    out.push(("entry-preview.bin", encode_stored(&Stored::Record(previewed)).unwrap()));
    // A photo whose content version has a preview and a thumbnail in two pieces.
    let mut photo = Entry { id: Id([24; 16]), tombstone: None, ..entry.clone() };
    photo.place.name = "IMG_0001.png".into();
    photo.contents[0].size = 2_000_000;
    photo.contents[0].preview = Some(crate::Preview {
        format: crate::Format::Png,
        duration_ms: None,
        pixels: Some((4032, 3024)),
        ranges: Vec::new(),
    });
    let block = |id: u8, units: u16| crate::block::BlockRef { id: Id([id; 16]), alg: ContentAlg::Aes256Gcm, units };
    photo.contents[0].thumbnail = Some(crate::Thumbnail {
        format: crate::Format::Jpeg,
        width: 320,
        height: 240,
        size: 12_000,
        segments: vec![
            crate::block::Segment { block: block(25, 2048), offset: 8_380_000, len: 6_000 },
            crate::block::Segment { block: block(26, 16), offset: 0, len: 6_000 },
        ],
    });
    let photo = Record { entry: photo, prior: None, shown: Some(Id([2; 16])), upload: None };
    out.push(("entry-thumbnail.bin", encode_stored(&Stored::Record(photo)).unwrap()));
    out.push(("writer-record.bin", writer_record.encode()));
    out
}

fn directory() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("golden")
}

fn sha256sums(files: &[(&str, Vec<u8>)]) -> String {
    let mut names: Vec<_> = files.iter().collect();
    names.sort_by_key(|(name, _)| *name);
    names
        .iter()
        .map(|(name, bytes)| {
            let digest: String = crypto::sha256(bytes).iter().map(|b| format!("{b:02x}")).collect();
            format!("{digest}  {name}\n")
        })
        .collect()
}

#[test]
fn every_vector_matches_its_frozen_bytes() {
    let fixtures = fixtures();
    for (name, bytes) in &fixtures {
        let frozen = std::fs::read(directory().join(name)).unwrap_or_else(|_| panic!("{name} is checked in"));
        assert!(frozen == *bytes, "{name} differs from the frozen bytes");
    }
    let sums = std::fs::read_to_string(directory().join("SHA256SUMS")).unwrap();
    assert_eq!(sums, sha256sums(&fixtures));
}

#[test]
fn the_frozen_vectors_open_with_the_current_code() {
    let read = |name: &str| std::fs::read(directory().join(name)).unwrap();
    let (body, keys) = header::unlock(&read("header.bin"), &Secret::Password(PASSWORD)).unwrap();
    assert_eq!(body.vault_id, VAULT);
    let context = Context::of(&keys);
    let leaf = read("leaf.bin");
    let reference = PageRef { id: Id([21; 16]), digest: crypto::sha256(&leaf) };
    assert_eq!(context.open(reference, &leaf, false).unwrap(), (1, read("leaf-payload.bin")));
    assert_eq!(context.open_maintenance("g/0000000000000001", &read("marker.bin")).unwrap(), 1u64.to_be_bytes());
    use crate::ObjectStore;
    let store = crate::MemStore::new(std::sync::Arc::new(crate::ManualClock::new(0)));
    store.put("g/0000000000000001.plan", &read("plan.bin")).unwrap();
    store.put(&Id([32; 16]).object_path("o"), &read("reclaimed-index.bin")).unwrap();
    let plan = crate::maintenance::read_plan(&context, &store, 1).unwrap().unwrap();
    let blocks = std::collections::HashSet::from([Id([9; 16]), Id([8; 16])]);
    assert_eq!(
        crate::maintenance::deleted_among(&context, &store, &plan, &blocks).unwrap(),
        std::collections::HashSet::from([Id([9; 16])])
    );
    // Another root key does not open it.
    let other = Context::new(VAULT, Zeroizing::new([10; 32]));
    assert!(other.open(reference, &leaf, false).is_err());
}

#[test]
#[ignore = "`make golden` writes candidates to target/golden for review"]
fn generate_golden_candidates() {
    // `<target dir>/golden`, honouring `CARGO_TARGET_DIR` like Cargo itself.
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let out = target.join("golden");
    std::fs::create_dir_all(&out).unwrap();
    let fixtures = fixtures();
    for (name, bytes) in &fixtures {
        std::fs::write(out.join(name), bytes).unwrap();
    }
    std::fs::write(out.join("SHA256SUMS"), sha256sums(&fixtures)).unwrap();
}
