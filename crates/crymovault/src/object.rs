use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Id, ObjectStore, Result, crypto};

/// Metadata pages `o/` are 32 KiB. On a high-latency store a listing or a merge is bound by
/// the number of requests, so larger pages make them several times faster; the cost is that a
/// small change (a rename) uploads more bytes. Pages of 128 KiB read no faster and write about
/// four times more (docs/DESIGN.md).
pub const PAGE_SIZE: usize = 32 * 1024;
/// Writer bootstrap slots `c/` are 4 KiB: one is overwritten by every commit, a head fits in
/// far less, and slots live under their own prefix, so their size tells storage nothing new.
pub const SLOT_SIZE: usize = 4096;
/// Cleartext page header: magic, version, three zero bytes, the nonce.
const HEADER_LEN: usize = 8 + 24;
pub(crate) const PAYLOAD_SIZE: usize = PAGE_SIZE - HEADER_LEN - 16 - 5;
pub(crate) const SLOT_PAYLOAD_SIZE: usize = SLOT_SIZE - HEADER_LEN - 16 - 5;
/// A batch holds at most 16 MiB of pages (a pending publication is kept in the device state).
pub(crate) const MAX_BATCH_PAGES: usize = (16 << 20) / PAGE_SIZE;
/// Cleartext envelope of every page: magic, version 1 and three zero bytes. A page with any
/// other envelope is corrupt.
const ENVELOPE: &[u8; 8] = b"CMVO\x01\0\0\0";

/// The sealed size of a page (`slot`: a writer's bootstrap slot).
pub(crate) const fn sealed_size(slot: bool) -> usize {
    if slot { SLOT_SIZE } else { PAGE_SIZE }
}
/// The largest payload such a page holds.
const fn payload_size(slot: bool) -> usize {
    if slot { SLOT_PAYLOAD_SIZE } else { PAYLOAD_SIZE }
}
/// Page kinds: 1 index leaf, 2 index branch, 3 commit, 5 bootstrap slot; 4 is unassigned.
fn valid_kind(kind: u8) -> bool {
    matches!(kind, 1..=3 | 5)
}

/// The metadata keys of an unlocked vault, derived from its root key. Built only from an
/// authenticated header ([`Context::of`]); do not construct it from untrusted settings.
pub struct Context {
    /// The vault identifier bound into every key derivation and every authenticated object.
    pub vault: Id,
    object: crypto::Key,
    slot: crypto::Key,
    local: crypto::Key,
    maintenance: crypto::Key,
}

/// Authenticates a complete object at its canonical path before a local vault is retired.
pub struct ObjectVerifier {
    keys: crate::header::VaultKeys,
    context: Context,
}
impl ObjectVerifier {
    /// A verifier for the vault `keys` unlock.
    pub fn new(keys: crate::header::VaultKeys) -> Self {
        Self { context: Context::of(&keys), keys }
    }

    /// The vault whose objects the verifier accepts.
    pub fn vault_id(&self) -> Id {
        self.keys.vault_id
    }

    /// Checks that `bytes` are the complete, authentic object of this vault at `path`: the
    /// header or its `.bak` (MAC and vault ID), a maintenance object under `g/`, a content
    /// block under `b/`, a bootstrap slot under `c/` or a metadata page under `o/`. Errors:
    /// [`Error::Unauthentic`] when `path` is not a canonical object path or the bytes do not
    /// authenticate under it, [`Error::Truncated`] or [`Error::Corrupt`] when they are
    /// incomplete or malformed for that kind of object.
    pub fn verify(&self, path: &str, bytes: &[u8]) -> Result<()> {
        use crate::header;
        if matches!(path, header::FILE_NAME | header::BACKUP_NAME) {
            let body = header::decode(bytes)?;
            if body.vault_id != self.keys.vault_id {
                return Err(Error::Unauthentic);
            }
            return header::verify_mac(bytes, &self.keys);
        }
        if path.starts_with("g/") {
            return self.context.open_maintenance(path, bytes).map(drop);
        }
        let id = path.rsplit('/').next().and_then(Id::decode).ok_or(Error::Unauthentic)?;
        if path == id.object_path("b") {
            return crate::block::verify_object(id, bytes, &self.keys);
        }
        let slot = path == format!("c/{}", id.encode());
        if !slot && path != id.object_path("o") {
            return Err(Error::Unauthentic);
        }
        self.context.open(PageRef { id, digest: crypto::sha256(bytes) }, bytes, slot).map(drop)
    }
}

impl Context {
    /// The context of a vault with this root key. Tests and benchmarks only: a vault's context
    /// comes from its authenticated header ([`Context::of`]), never from a caller-supplied root.
    #[doc(hidden)]
    pub fn new(vault: Id, root: crypto::Key) -> Self {
        Self {
            vault,
            object: crypto::hkdf(root.as_ref(), &vault.0, b"cmv/metadata"),
            slot: crypto::hkdf(root.as_ref(), &vault.0, b"cmv/bootstrap"),
            local: crypto::hkdf(root.as_ref(), &vault.0, b"cmv/local-changes"),
            maintenance: crypto::hkdf(root.as_ref(), &vault.0, b"cmv/maintenance"),
        }
    }

    /// The context of an unlocked header's keys.
    pub fn of(keys: &crate::header::VaultKeys) -> Self {
        Self::new(keys.vault_id, Zeroizing::new(**keys.root()))
    }

    fn maintenance_aad(&self, path: &str) -> Vec<u8> {
        [&b"cmv/maintenance"[..], &self.vault.0, path.as_bytes()].concat()
    }

    /// Encrypts a maintenance control object (`nonce(24) | ciphertext`), bound to its path.
    pub(crate) fn seal_maintenance(&self, path: &str, plaintext: &[u8]) -> Vec<u8> {
        self.seal_maintenance_with(crypto::random_array(), path, plaintext)
    }

    /// [`Context::seal_maintenance`] with a given nonce (fixed public test vectors only).
    pub(crate) fn seal_maintenance_with(&self, nonce: [u8; 24], path: &str, plaintext: &[u8]) -> Vec<u8> {
        let mut out = nonce.to_vec();
        out.extend_from_slice(&crypto::xc20p_seal(&self.maintenance, &nonce, plaintext, &self.maintenance_aad(path)));
        out
    }

    pub(crate) fn open_maintenance(&self, path: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        let (nonce, ciphertext) = sealed.split_first_chunk::<24>().ok_or(Error::Unauthentic)?;
        crypto::xc20p_open(&self.maintenance, nonce, ciphertext, &self.maintenance_aad(path))
    }

    fn local_aad(&self, writer: Id, seq: u64) -> Vec<u8> {
        [&b"cmv/local-changes"[..], &self.vault.0, &writer.0, &seq.to_be_bytes()].concat()
    }

    /// Encrypts a change set this device keeps until it is published (`nonce(24) | ciphertext`),
    /// bound to the vault, writer and commit it is saved for. Local state never holds names or
    /// other vault metadata in plaintext.
    pub(crate) fn seal_local(&self, writer: Id, seq: u64, plaintext: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = crypto::random_array();
        let mut out = nonce.to_vec();
        out.extend_from_slice(&crypto::xc20p_seal(&self.local, &nonce, plaintext, &self.local_aad(writer, seq)));
        out
    }

    pub(crate) fn open_local(&self, writer: Id, seq: u64, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, ciphertext) = sealed.split_first_chunk::<24>().ok_or(Error::Unauthentic)?;
        Ok(Zeroizing::new(crypto::xc20p_open(&self.local, nonce, ciphertext, &self.local_aad(writer, seq))?))
    }

    fn drafts_aad(&self) -> Vec<u8> {
        [&b"cmv/drafts"[..], &self.vault.0].concat()
    }

    /// Encrypts the drafts record (`nonce(24) | ciphertext`): content versions this device made
    /// and could not publish. Bound to the vault only, like the retired-content record.
    pub(crate) fn seal_drafts(&self, plaintext: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = crypto::random_array();
        let mut out = nonce.to_vec();
        out.extend_from_slice(&crypto::xc20p_seal(&self.local, &nonce, plaintext, &self.drafts_aad()));
        out
    }

    pub(crate) fn open_drafts(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, ciphertext) = sealed.split_first_chunk::<24>().ok_or(Error::Unauthentic)?;
        Ok(Zeroizing::new(crypto::xc20p_open(&self.local, nonce, ciphertext, &self.drafts_aad())?))
    }

    fn retired_aad(&self) -> Vec<u8> {
        [&b"cmv/retired"[..], &self.vault.0].concat()
    }

    /// Encrypts the retired-content record (`nonce(24) | ciphertext`). Bound to the vault, not to a
    /// writer or commit: the same bytes are read back after this device changes identity.
    pub(crate) fn seal_retired(&self, plaintext: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = crypto::random_array();
        let mut out = nonce.to_vec();
        out.extend_from_slice(&crypto::xc20p_seal(&self.local, &nonce, plaintext, &self.retired_aad()));
        out
    }

    pub(crate) fn open_retired(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, ciphertext) = sealed.split_first_chunk::<24>().ok_or(Error::Unauthentic)?;
        Ok(Zeroizing::new(crypto::xc20p_open(&self.local, nonce, ciphertext, &self.retired_aad())?))
    }

    fn aad(&self, id: Id, header: &[u8], slot: bool) -> Vec<u8> {
        let domain: &[u8] = if slot { b"cmv/slot" } else { b"cmv/object" };
        [domain, &self.vault.0, &id.0, header].concat()
    }

    pub(crate) fn seal(&self, kind: u8, payload: &[u8]) -> Result<SealedPage> {
        self.seal_at(Id::random(), crypto::random_array(), kind, payload, false)
    }

    pub(crate) fn seal_slot(&self, id: Id, payload: &[u8]) -> Result<SealedPage> {
        self.seal_at(id, crypto::random_array(), 5, payload, true)
    }

    pub(crate) fn seal_at(&self, id: Id, nonce: [u8; 24], kind: u8, payload: &[u8], slot: bool) -> Result<SealedPage> {
        let size = sealed_size(slot);
        if payload.len() > payload_size(slot) || !valid_kind(kind) || slot != (kind == 5) || id == Id::ROOT {
            return Err(corrupt());
        }
        let mut header = ENVELOPE.to_vec();
        header.extend_from_slice(&nonce);
        let mut plain = Zeroizing::new(vec![0; size - HEADER_LEN - 16]);
        plain[0] = kind;
        plain[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        plain[5..5 + payload.len()].copy_from_slice(payload);
        let key = if slot { &self.slot } else { &self.object };
        let ciphertext = crypto::xc20p_seal(key, &nonce, &plain, &self.aad(id, &header, slot));
        header.extend_from_slice(&ciphertext);
        Ok(SealedPage { reference: PageRef { id, digest: crypto::sha256(&header) }, bytes: header })
    }

    pub(crate) fn open(&self, reference: PageRef, bytes: &[u8], slot: bool) -> Result<(u8, Vec<u8>)> {
        let size = sealed_size(slot);
        if bytes.len() < size {
            return Err(Error::Truncated);
        }
        if bytes.len() != size || reference.id == Id::ROOT {
            return Err(corrupt());
        }
        if !crypto::equal(&reference.digest, &crypto::sha256(bytes)) {
            return Err(Error::Unauthentic);
        }
        if &bytes[..8] != ENVELOPE {
            return Err(corrupt());
        }
        let nonce = bytes[8..HEADER_LEN].try_into().expect("fixed header");
        let key = if slot { &self.slot } else { &self.object };
        let aad = self.aad(reference.id, &bytes[..HEADER_LEN], slot);
        let plain = Zeroizing::new(crypto::xc20p_open(key, &nonce, &bytes[HEADER_LEN..], &aad)?);
        let len = u32::from_be_bytes(plain[1..5].try_into().expect("fixed length")) as usize;
        if len > payload_size(slot)
            || !valid_kind(plain[0])
            || slot != (plain[0] == 5)
            || plain[5 + len..].iter().any(|b| *b != 0)
        {
            return Err(corrupt());
        }
        Ok((plain[0], plain[5..5 + len].to_vec()))
    }

    pub(crate) fn read(&self, store: &dyn ObjectStore, reference: PageRef) -> Result<(u8, Vec<u8>)> {
        self.open(reference, &store.get_page(&reference.path(), &reference.digest)?, false)
    }

    /// [`Context::read`] for a full walk: caches are used but not filled
    /// ([`ObjectStore::scan_page`]).
    pub(crate) fn scan(&self, store: &dyn ObjectStore, reference: PageRef) -> Result<(u8, Vec<u8>)> {
        self.open(reference, &store.scan_page(&reference.path(), &reference.digest)?, false)
    }
}

/// Identity plus a commitment to the complete encrypted immutable object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRef {
    /// The object's identifier; its page lives at [`PageRef::path`]. Never [`Id::ROOT`].
    pub id: Id,
    /// SHA-256 of the complete sealed page, checked on every read.
    pub digest: [u8; 32],
}

impl PageRef {
    /// Encoded size: the ID and the digest.
    pub(crate) const LEN: usize = 16 + 32;
    /// The storage path of the metadata page, `o/<first two characters>/<id>`.
    pub fn path(&self) -> String {
        self.id.object_path("o")
    }
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.0);
        out.extend_from_slice(&self.digest);
    }
    pub(crate) fn decode(input: &mut Input<'_>) -> Result<Self> {
        let id = Id(input.array()?);
        if id == Id::ROOT {
            return Err(corrupt());
        }
        Ok(Self { id, digest: input.array()? })
    }
}

/// Encrypted bytes only; intentionally no Debug implementation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedPage {
    /// The identifier of the page and the digest of `bytes`.
    pub reference: PageRef,
    #[serde(with = "page_bytes")]
    /// The sealed page: exactly [`PAGE_SIZE`] bytes for a metadata page, [`SLOT_SIZE`] for a
    /// bootstrap slot.
    pub bytes: Vec<u8>,
}

impl SealedPage {
    /// A metadata page: [`PAGE_SIZE`] bytes matching its digest.
    pub(crate) fn validate(&self) -> Result<()> {
        self.validate_sized(PAGE_SIZE)
    }
    /// A writer's bootstrap slot: [`SLOT_SIZE`] bytes matching its digest.
    pub(crate) fn validate_slot(&self) -> Result<()> {
        self.validate_sized(SLOT_SIZE)
    }
    fn validate_sized(&self, size: usize) -> Result<()> {
        if self.reference.id == Id::ROOT
            || self.bytes.len() != size
            || !crypto::equal(&crypto::sha256(&self.bytes), &self.reference.digest)
        {
            return Err(corrupt());
        }
        Ok(())
    }
}

/// Immutable pages staged for one durable publication. No page is uploaded by this type.
///
/// While an index is being edited, its changed nodes are plaintext **drafts** kept only in
/// memory and updated in place; [`crate::index::Index::seal`] encrypts the reachable ones once, bottom
/// up, and discards the rest. Drafts are never serialized, and a batch with drafts cannot be
/// published.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pages: BTreeMap<Id, SealedPage>,
    #[serde(skip)]
    drafts: BTreeMap<Id, crate::index::Node>,
}

impl Batch {
    /// An empty batch.
    pub fn new() -> Self {
        Self::default()
    }
    /// Sealed pages staged so far (drafts are not counted; see [`Batch::drafts`]).
    pub fn len(&self) -> usize {
        self.pages.len()
    }
    /// Whether no sealed page is staged.
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }
    /// The staged sealed pages, in order of their IDs.
    pub fn pages(&self) -> impl Iterator<Item = &SealedPage> {
        self.pages.values()
    }
    /// Stages a sealed metadata page and returns its reference. Pushing the same page twice is
    /// a no-op. Errors: [`Error::Corrupt`] when the page is not [`PAGE_SIZE`] bytes matching its
    /// digest, [`Error::Unauthentic`] when the batch already holds that ID with different
    /// bytes, [`Error::RequestTooLarge`] beyond 512 pages (16 MiB).
    pub fn push(&mut self, page: SealedPage) -> Result<PageRef> {
        page.validate()?;
        if let Some(old) = self.pages.get(&page.reference.id) {
            if old.bytes != page.bytes {
                return Err(Error::Unauthentic);
            }
            return Ok(old.reference);
        }
        if self.pages.len() >= MAX_BATCH_PAGES {
            return Err(Error::RequestTooLarge);
        }
        let reference = page.reference;
        self.pages.insert(reference.id, page);
        Ok(reference)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.drafts.is_empty() {
            return Err(Error::Corrupt("batch has unsealed index drafts".into()));
        }
        if self.pages.len() > MAX_BATCH_PAGES {
            return Err(Error::RequestTooLarge);
        }
        for (id, page) in &self.pages {
            page.validate()?;
            if *id != page.reference.id {
                return Err(corrupt());
            }
        }
        Ok(())
    }
    /// Unsealed index nodes awaiting [`crate::index::Index::seal`].
    pub fn drafts(&self) -> usize {
        self.drafts.len()
    }
    pub(crate) fn draft(&self, id: Id) -> Option<&crate::index::Node> {
        self.drafts.get(&id)
    }
    pub(crate) fn is_draft(&self, id: Id) -> bool {
        self.drafts.contains_key(&id)
    }
    pub(crate) fn put_draft(&mut self, id: Id, node: crate::index::Node) {
        self.drafts.insert(id, node);
    }
    pub(crate) fn take_draft(&mut self, id: Id) -> Option<crate::index::Node> {
        self.drafts.remove(&id)
    }
    pub(crate) fn clear_drafts(&mut self) {
        self.drafts.clear();
    }
    pub(crate) fn read(&self, context: &Context, store: &dyn ObjectStore, reference: PageRef) -> Result<(u8, Vec<u8>)> {
        self.read_with(context, store, reference, false)
    }

    /// [`Batch::read`], filling no cache when `scan` (a full walk).
    pub(crate) fn read_with(
        &self,
        context: &Context,
        store: &dyn ObjectStore,
        reference: PageRef,
        scan: bool,
    ) -> Result<(u8, Vec<u8>)> {
        if let Some(page) = self.pages.get(&reference.id) {
            context.open(reference, &page.bytes, false)
        } else if scan {
            context.scan(store, reference)
        } else {
            context.read(store, reference)
        }
    }
}

pub(crate) fn corrupt() -> Error {
    Error::Corrupt("metadata".into())
}

pub(crate) struct Input<'a> {
    bytes: &'a [u8],
}
impl<'a> Input<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.bytes.len() {
            return Err(corrupt());
        }
        let (value, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(value)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("checked length"))
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn field(&mut self, max: usize, nonempty: bool) -> Result<Vec<u8>> {
        let len = self.u16()? as usize;
        if len > max || (nonempty && len == 0) {
            return Err(corrupt());
        }
        Ok(self.take(len)?.to_vec())
    }
    pub fn end(self) -> Result<()> {
        if self.bytes.is_empty() { Ok(()) } else { Err(corrupt()) }
    }
}

/// An encrypted page or slot as one CBOR byte string of exactly [`PAGE_SIZE`] or [`SLOT_SIZE`]
/// bytes (which one is checked where it is used).
pub(crate) mod page_bytes {
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl serde::de::Visitor<'_> for Bytes {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an encrypted page")
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
                if bytes.len() != super::PAGE_SIZE && bytes.len() != super::SLOT_SIZE {
                    return Err(E::custom("page length"));
                }
                Ok(bytes.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Vec<u8>, E> {
                if bytes.len() != super::PAGE_SIZE && bytes.len() != super::SLOT_SIZE {
                    return Err(E::custom("page length"));
                }
                Ok(bytes)
            }
        }
        deserializer.deserialize_byte_buf(Bytes)
    }
}

/// Bytes of any length as one CBOR byte string (rather than an array of integers); the
/// enclosing state's size limit bounds them.
pub(crate) mod byte_string {
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl serde::de::Visitor<'_> for Bytes {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
                Ok(bytes.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(bytes)
            }
        }
        deserializer.deserialize_byte_buf(Bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        Context::new(Id([2; 16]), Zeroizing::new([1; 32]))
    }
    fn leaf() -> Vec<u8> {
        b"\0\x01\0\x07fixture\0\x05value".to_vec()
    }

    #[test]
    fn authenticated_envelope_binds_identity_vault_purpose_and_padding() {
        let context = context();
        let page = context.seal(1, &leaf()).unwrap();
        assert_eq!(page.bytes.len(), PAGE_SIZE);
        assert_eq!(context.open(page.reference, &page.bytes, false).unwrap(), (1, leaf()));
        let moved = PageRef { id: Id([8; 16]), ..page.reference };
        assert!(context.open(moved, &page.bytes, false).is_err());
        assert!(Context::new(Id([3; 16]), Zeroizing::new([1; 32])).open(page.reference, &page.bytes, false).is_err());
        assert!(Context::new(Id([2; 16]), Zeroizing::new([2; 32])).open(page.reference, &page.bytes, false).is_err());
        assert!(context.open(page.reference, &page.bytes, true).is_err());
        for offset in [0, 4, 7, 8, 31, 32, 4095] {
            let mut bytes = page.bytes.clone();
            bytes[offset] ^= 1;
            let reference = PageRef { digest: crypto::sha256(&bytes), ..page.reference };
            assert!(context.open(reference, &bytes, false).is_err());
        }
        for len in [0, 31, 32, 4095] {
            assert!(context.open(page.reference, &page.bytes[..len], false).is_err());
        }
        let nonce = page.bytes[8..HEADER_LEN].try_into().unwrap();
        let key = &context.object;
        let mut plain = crypto::xc20p_open(
            key,
            &nonce,
            &page.bytes[HEADER_LEN..],
            &context.aad(page.reference.id, &page.bytes[..HEADER_LEN], false),
        )
        .unwrap();
        for offset in [0, 1, plain.len() - 1] {
            let mut altered = plain.clone();
            altered[offset] = 255;
            let mut bytes = page.bytes[..HEADER_LEN].to_vec();
            bytes.extend_from_slice(&crypto::xc20p_seal(
                key,
                &nonce,
                &altered,
                &context.aad(page.reference.id, &bytes, false),
            ));
            let reference = PageRef { digest: crypto::sha256(&bytes), ..page.reference };
            assert!(matches!(context.open(reference, &bytes, false), Err(Error::Corrupt(_))));
        }
        use zeroize::Zeroize;
        plain.zeroize();
        assert!(context.seal(1, &vec![0; PAYLOAD_SIZE + 1]).is_err());
    }
    #[test]
    fn maintenance_objects_and_change_sets_bind_their_path_writer_and_commit() {
        let context = context();
        let plan = context.seal_maintenance("g/0000000000000001.plan", b"plan");
        assert_eq!(context.open_maintenance("g/0000000000000001.plan", &plan).unwrap(), b"plan");
        assert!(context.open_maintenance("g/0000000000000002.plan", &plan).is_err());
        let local = context.seal_local(Id([6; 16]), 4, b"changes");
        assert_eq!(*context.open_local(Id([6; 16]), 4, &local).unwrap(), b"changes");
        assert!(context.open_local(Id([6; 16]), 5, &local).is_err());
        assert!(context.open_local(Id([7; 16]), 4, &local).is_err());
        let other = Context::new(Id([3; 16]), Zeroizing::new([1; 32]));
        assert!(other.open_maintenance("g/0000000000000001.plan", &plan).is_err(), "another vault");
    }

    #[test]
    fn batch_never_rebinds_an_id_to_different_bytes() {
        let context = context();
        let page = context.seal_at(Id([9; 16]), [4; 24], 1, &leaf(), false).unwrap();
        let mut batch = Batch::new();
        batch.push(page.clone()).unwrap();
        batch.push(page).unwrap();
        assert_eq!(batch.len(), 1);
        let changed = context.seal_at(Id([9; 16]), [5; 24], 1, &leaf(), false).unwrap();
        assert!(batch.push(changed).is_err());
    }
}
