//! `main.crymovault`: key slots and the header MAC (docs/FORMAT.md, keys and vault header).
//! A vault has one root key for its whole life: there is no key rotation; moving the data
//! into a new vault is the remedy for a key that must be retired.

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, Key};
use crate::error::{Error, Result};
use crate::id::Id;
use crate::store::ObjectStore;

/// Object name of the vault header at the vault root.
pub const FILE_NAME: &str = "main.crymovault";
/// Previous header, present only while a new one is being written.
pub const BACKUP_NAME: &str = "main.crymovault.bak";

const MAGIC: &[u8; 8] = b"CMVAULT1";
/// The vault format (docs/FORMAT.md). Only this number is opened; a header of any other
/// format is refused by number, without migration.
pub const FORMAT: u16 = 1;
const MAX_HEADER_BODY: usize = 1 << 20;
const MAX_SLOTS: usize = 8;
const MAX_PASSWORD_SLOTS: usize = 2;
const MAX_KDF_MEMORY: u32 = 512 * 1024;
const MAX_KDF_TIME: u32 = 10;
const MAX_KDF_LANES: u32 = 16;

fn validate_kdf(params: KdfParams) -> Result<()> {
    if params.m_kib > MAX_KDF_MEMORY || params.t > MAX_KDF_TIME || params.p > MAX_KDF_LANES {
        return Err(Error::Corrupt("password KDF exceeds resource limits".into()));
    }
    Ok(())
}

/// The keys of an unlocked vault, derived from its root key. The derivation labels
/// are fixed strings that never change with the format number.
#[derive(Clone)]
pub struct VaultKeys {
    /// The vault's identity: random at creation, never changed, and the salt of every key
    /// derived from the root key.
    pub vault_id: Id,
    root: Key,
    pub(crate) content: Key,
    pub(crate) mac: Key,
}

impl VaultKeys {
    fn derive(root: Key, vault_id: Id) -> VaultKeys {
        let salt = vault_id.0;
        VaultKeys {
            vault_id,
            content: crypto::hkdf(root.as_ref(), &salt, b"cmv/content"),
            mac: crypto::hkdf(root.as_ref(), &salt, b"cmv/mac"),
            root,
        }
    }

    /// The root key, for the metadata keys (see [`crate::object::Context`]).
    pub(crate) fn root(&self) -> &Key {
        &self.root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
/// What kind of secret unlocks a key slot.
pub enum SlotKind {
    /// Wrapped by a key Argon2id derives from a password; the slot stores the parameters and
    /// salt. A header holds at most two.
    Password,
    /// Wrapped by a key HKDF derives from the [`RecoveryKey`]; nothing else is stored.
    Recovery,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KdfRecord {
    m_kib: u32,
    t: u32,
    p: u32,
    salt: [u8; 16],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SlotRecord {
    id: [u8; 8],
    kind: SlotKind,
    kdf: Option<KdfRecord>,
    nonce: [u8; 24],
    wrapped: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// The authenticated body of `main.crymovault`: format number, vault identity, epoch and key
/// slots. [`decode`] parses it and bounds the slots; [`unlock`] verifies its MAC.
pub struct HeaderBody {
    format: u16,
    /// The vault's identity, the same value as [`VaultKeys::vault_id`].
    pub vault_id: Id,
    /// Incremented by every header replacement (a password change). A device remembers the
    /// highest epoch it unlocked and refuses a lower one: storage history cannot bring an old
    /// password slot back unnoticed.
    epoch: u64,
    slots: Vec<SlotRecord>,
}

impl HeaderBody {
    /// The format number the header declares; always [`FORMAT`] for a body [`decode`] accepted.
    pub fn format(&self) -> u16 {
        self.format
    }
    /// The header replacement count: 1 for a new vault, one more after each password change.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// What unlocks a slot.
pub enum Secret<'a> {
    /// A password, NFC-normalized before derivation; opens a [`SlotKind::Password`] slot.
    Password(&'a str),
    /// The recovery key shown once at creation; opens the [`SlotKind::Recovery`] slot.
    Recovery(&'a RecoveryKey),
}

/// 32 random bytes shown to the user once, as Base32 groups.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

impl RecoveryKey {
    fn generate() -> RecoveryKey {
        RecoveryKey(crypto::random_key())
    }

    /// The key as Base32 groups of four, for the user to write down. Zeroized when dropped.
    pub fn display(&self) -> Zeroizing<String> {
        let text = Zeroizing::new(BASE32_NOPAD.encode(self.0.as_ref()));
        Zeroizing::new(
            text.as_bytes()
                .chunks(4)
                .map(|c| std::str::from_utf8(c).expect("Base32 text is ASCII"))
                .collect::<Vec<_>>()
                .join("-"),
        )
    }

    /// Parses a key as [`RecoveryKey::display`] prints it: Base32 in either case, with the
    /// group separators and any other non-alphanumeric characters ignored. Returns
    /// [`Error::WrongPassword`] when the text does not decode to exactly 32 bytes, so a
    /// mistyped key reads like a wrong password.
    pub fn parse(text: &str) -> Result<RecoveryKey> {
        let mut compact = Zeroizing::new(text.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>());
        compact.make_ascii_uppercase();
        let bytes = Zeroizing::new(BASE32_NOPAD.decode(compact.as_bytes()).map_err(|_| Error::WrongPassword)?);
        let array: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::WrongPassword)?;
        Ok(RecoveryKey(Zeroizing::new(array)))
    }
}

fn slot_aad(vault_id: Id, slot_id: &[u8; 8]) -> Vec<u8> {
    [&vault_id.0[..], slot_id].concat()
}

fn password_kek(password: &str, kdf: &KdfRecord) -> Result<Key> {
    let params = KdfParams { m_kib: kdf.m_kib, t: kdf.t, p: kdf.p };
    validate_kdf(params)?;
    let normalized = Zeroizing::new(password.nfc().collect::<String>());
    crypto::argon2id(normalized.as_bytes(), &kdf.salt, params)
}

fn recovery_kek(key: &RecoveryKey, vault_id: Id) -> Key {
    crypto::hkdf(key.0.as_ref(), &vault_id.0, b"cmv/recovery")
}

fn seal_slot(kind: SlotKind, kek: &Key, kdf: Option<KdfRecord>, root: &Key, vault_id: Id) -> SlotRecord {
    let id = crypto::random_array();
    let nonce = crypto::random_array();
    let wrapped = crypto::xc20p_seal(kek, &nonce, root.as_ref(), &slot_aad(vault_id, &id));
    SlotRecord { id, kind, kdf, nonce, wrapped }
}

fn password_slot(password: &str, params: KdfParams, root: &Key, vault_id: Id) -> Result<SlotRecord> {
    let kdf = KdfRecord { m_kib: params.m_kib, t: params.t, p: params.p, salt: crypto::random_array() };
    let kek = password_kek(password, &kdf)?;
    Ok(seal_slot(SlotKind::Password, &kek, Some(kdf), root, vault_id))
}

fn recovery_slot(key: &RecoveryKey, root: &Key, vault_id: Id) -> SlotRecord {
    seal_slot(SlotKind::Recovery, &recovery_kek(key, vault_id), None, root, vault_id)
}

/// Serializes the body and appends the MAC.
pub fn encode(body: &HeaderBody, keys: &VaultKeys) -> Vec<u8> {
    let mut cbor = Vec::new();
    ciborium::into_writer(body, &mut cbor).expect("header serializes");
    let mut out = Vec::with_capacity(cbor.len() + 44);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
    out.extend_from_slice(&cbor);
    let mac = crypto::hmac_sha256(keys.mac.as_ref(), &out);
    out.extend_from_slice(&mac);
    out
}

/// Maximum encoded header length including its MAC.
pub const MAX_HEADER_BYTES: usize = MAX_HEADER_BODY + 12 + 32;

/// Read at most one bounded header, including a byte that detects an oversized object.
pub fn read(store: &dyn ObjectStore, name: &str) -> Result<Vec<u8>> {
    store.get_range(name, 0, (MAX_HEADER_BYTES + 1) as u64)
}

/// Opens the header with `secret`, falling back to the backup when the header is missing or
/// damaged. A wrong secret, an unsupported format and a failed MAC do not fall back: a header
/// that parses and unwraps the root but fails its MAC was tampered with, which the backup must
/// not hide. Returns the bytes it authenticated.
pub fn open(store: &dyn ObjectStore, secret: &Secret) -> Result<(HeaderBody, VaultKeys, Vec<u8>)> {
    let unlock_at = |path: &str| {
        let bytes = read(store, path)?;
        let (body, keys) = unlock(&bytes, secret)?;
        Ok((body, keys, bytes))
    };
    match unlock_at(FILE_NAME) {
        Ok(opened) => Ok(opened),
        Err(error @ (Error::WrongPassword | Error::UnsupportedFormat(_) | Error::HeaderTampered)) => Err(error),
        Err(first) => match unlock_at(BACKUP_NAME) {
            Ok(opened) => Ok(opened),
            Err(_) => Err(first),
        },
    }
}

/// Replaces the header, if it is still `expected` (the bytes this session authenticated). Keeps
/// the previous header in `.bak` only while the new one is written: a stale backup would keep an
/// old password slot alive after a password change. There is no compare-and-swap: this narrows
/// the window for a concurrent change, and the read-back reports one that slipped in. The root
/// key never changes, so a lost race only decides which password slots remain.
pub fn replace(store: &dyn ObjectStore, expected: &[u8], bytes: &[u8]) -> Result<()> {
    match read(store, FILE_NAME) {
        Ok(old) if old == expected => store.put(BACKUP_NAME, &old)?,
        Ok(_) | Err(Error::NotFound(_)) => return Err(Error::HeaderChanged),
        Err(error) => return Err(error),
    }
    store.barrier()?;
    store.put(FILE_NAME, bytes)?;
    store.barrier()?;
    if read(store, FILE_NAME)? != bytes {
        return Err(Error::HeaderChanged);
    }
    store.delete(BACKUP_NAME)
}

/// Parses the header without verifying it (verification needs the root key).
pub fn decode(bytes: &[u8]) -> Result<HeaderBody> {
    if bytes.len() < 12 + 32 || &bytes[..8] != MAGIC {
        return Err(Error::Corrupt("not a CrymoVault header".into()));
    }
    let len = u32::from_be_bytes(bytes[8..12].try_into().expect("four bytes")) as usize;
    if len > MAX_HEADER_BODY || bytes.len() != 12 + len + 32 {
        return Err(Error::Corrupt("header length".into()));
    }
    // The format is checked before the body's other fields: a header of another format may
    // lack fields this one requires, and must be refused by number rather than as corrupt.
    let value = crate::cbor::value(&bytes[12..12 + len])?;
    if let Some(format) = format_of(&value)
        && format != FORMAT
    {
        return Err(Error::UnsupportedFormat(format));
    }
    let body: HeaderBody = value.deserialized().map_err(|_| Error::Corrupt("header fields".into()))?;
    if body.slots.len() > MAX_SLOTS {
        return Err(Error::Corrupt("too many key slots".into()));
    }
    if body.slots.iter().filter(|slot| slot.kind == SlotKind::Password).count() > MAX_PASSWORD_SLOTS {
        return Err(Error::Corrupt("too many password slots".into()));
    }
    let mut ids = std::collections::HashSet::new();
    for slot in &body.slots {
        if !ids.insert(slot.id) || slot.wrapped.len() != 48 || (slot.kind == SlotKind::Password) != slot.kdf.is_some() {
            return Err(Error::Corrupt("key slot fields".into()));
        }
    }
    let mut work = 0u64;
    for slot in &body.slots {
        if let Some(kdf) = &slot.kdf {
            validate_kdf(KdfParams { m_kib: kdf.m_kib, t: kdf.t, p: kdf.p })?;
            work += kdf.m_kib as u64 * kdf.t as u64;
        }
    }
    if work > MAX_KDF_MEMORY as u64 * MAX_KDF_TIME as u64 {
        return Err(Error::Corrupt("password slots exceed total KDF work limit".into()));
    }
    Ok(body)
}

/// The `format` field of a header body, if it has one that fits a u16.
fn format_of(value: &ciborium::Value) -> Option<u16> {
    value.as_map()?.iter().find_map(|(key, value)| match (key, value) {
        (ciborium::Value::Text(key), ciborium::Value::Integer(n)) if key == "format" => u16::try_from(*n).ok(),
        _ => None,
    })
}

/// A new vault: one password slot and one recovery slot.
pub fn create(password: &str, params: KdfParams) -> Result<(Vec<u8>, HeaderBody, VaultKeys, RecoveryKey)> {
    let vault_id = Id::random();
    let root = crypto::random_key();
    let recovery = RecoveryKey::generate();
    let slots = vec![password_slot(password, params, &root, vault_id)?, recovery_slot(&recovery, &root, vault_id)];
    let body = HeaderBody { format: FORMAT, vault_id, epoch: 1, slots };
    let keys = VaultKeys::derive(root, vault_id);
    let encoded = encode(&body, &keys);
    decode(&encoded)?;
    Ok((encoded, body, keys, recovery))
}

/// Opens a slot with the secret, then verifies the header MAC.
pub fn unlock(bytes: &[u8], secret: &Secret) -> Result<(HeaderBody, VaultKeys)> {
    let body = decode(bytes)?;
    let mut root = None;
    for slot in &body.slots {
        let kek = match (secret, slot.kind, &slot.kdf) {
            (Secret::Password(pw), SlotKind::Password, Some(kdf)) => password_kek(pw, kdf)?,
            (Secret::Recovery(key), SlotKind::Recovery, None) => recovery_kek(key, body.vault_id),
            _ => continue,
        };
        let aad = slot_aad(body.vault_id, &slot.id);
        if let Ok(opened) = crypto::xc20p_open(&kek, &slot.nonce, &slot.wrapped, &aad).map(Zeroizing::new)
            && let Ok(array) = <[u8; 32]>::try_from(opened.as_slice())
        {
            root = Some(Zeroizing::new(array));
            break;
        }
    }
    let root = root.ok_or(Error::WrongPassword)?;
    let keys = VaultKeys::derive(root, body.vault_id);
    verify_mac(bytes, &keys)?;
    Ok((body, keys))
}

pub(crate) fn verify_mac(bytes: &[u8], keys: &VaultKeys) -> Result<()> {
    let signed_len = bytes.len().checked_sub(32).ok_or(Error::Truncated)?;
    let (signed, tag) = bytes.split_at(signed_len);
    if crypto::hmac_sha256_verify(keys.mac.as_ref(), signed, tag) { Ok(()) } else { Err(Error::HeaderTampered) }
}

/// Replaces every password slot with one for `new_password` and advances the epoch; the root
/// key is unchanged.
pub fn change_password(
    body: &HeaderBody,
    keys: &VaultKeys,
    new_password: &str,
    params: KdfParams,
) -> Result<HeaderBody> {
    let mut next = body.clone();
    next.epoch = body.epoch.checked_add(1).ok_or(Error::RequestTooLarge)?;
    next.slots.retain(|s| s.kind != SlotKind::Password);
    next.slots.insert(0, password_slot(new_password, params, &keys.root, body.vault_id)?);
    decode(&encode(&next, keys))?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_fields_and_complete_cbor_are_validated() {
        let (_, body, keys, _) = create("pw", KdfParams::TEST).unwrap();
        let mut duplicate = body.clone();
        duplicate.slots.push(duplicate.slots[0].clone());
        assert!(decode(&encode(&duplicate, &keys)).is_err());
        let mut invalid = body.clone();
        invalid.slots[0].wrapped.pop();
        assert!(decode(&encode(&invalid, &keys)).is_err());
        let mut invalid = body.clone();
        invalid.slots[0].kdf = None;
        assert!(decode(&encode(&invalid, &keys)).is_err());
        let bytes = encode(&body, &keys);
        let len = bytes.len() - 44;
        let mut trailing = bytes[..12 + len].to_vec();
        trailing.push(0);
        trailing.extend_from_slice(&bytes[12 + len..]);
        trailing[8..12].copy_from_slice(&((len + 1) as u32).to_be_bytes());
        assert!(decode(&trailing).is_err());
    }

    #[test]
    fn other_format_numbers_are_refused() {
        let (_, body, keys, _) = create("pw", KdfParams::TEST).unwrap();
        for format in [0, 2, 3, 14, 255, u16::MAX] {
            let other = HeaderBody { format, ..body.clone() };
            assert!(
                matches!(unlock(&encode(&other, &keys), &Secret::Password("pw")), Err(Error::UnsupportedFormat(f)) if f == format)
            );
        }
    }

    #[test]
    fn unlocks_with_password_and_recovery_key() {
        let (bytes, body, _, recovery) = create("hunter2", KdfParams::TEST).unwrap();
        let (opened, _) = unlock(&bytes, &Secret::Password("hunter2")).unwrap();
        assert_eq!(opened.vault_id, body.vault_id);
        let parsed = RecoveryKey::parse(&recovery.display().to_lowercase()).unwrap();
        assert!(unlock(&bytes, &Secret::Recovery(&parsed)).is_ok());
        assert!(matches!(unlock(&bytes, &Secret::Password("nope")), Err(Error::WrongPassword)));
    }

    #[test]
    fn password_is_nfc_normalized() {
        let (bytes, ..) = create("Caf\u{e9}", KdfParams::TEST).unwrap();
        assert!(unlock(&bytes, &Secret::Password("Cafe\u{301}")).is_ok());
    }

    #[test]
    fn tampered_header_is_rejected() {
        let (mut bytes, ..) = create("pw", KdfParams::TEST).unwrap();
        // Change the epoch (CBOR: "epoch" then the one-byte integer 1); only the MAC protects it.
        let key = b"\x65epoch\x01";
        let at = bytes.windows(key.len()).position(|w| w == key).unwrap() + key.len() - 1;
        bytes[at] = 0x02;
        assert!(matches!(unlock(&bytes, &Secret::Password("pw")), Err(Error::HeaderTampered)));
    }

    #[test]
    fn a_tampered_header_does_not_fall_back_to_the_backup() {
        use crate::store::{MemStore, ObjectStore};
        let (bytes, ..) = create("pw", KdfParams::TEST).unwrap();
        let store = MemStore::new(std::sync::Arc::new(crate::clock::ManualClock::new(0)));
        store.put(BACKUP_NAME, &bytes).unwrap();
        let mut tampered = bytes.clone();
        let key = b"\x65epoch\x01";
        let at = tampered.windows(key.len()).position(|w| w == key).unwrap() + key.len() - 1;
        tampered[at] = 0x02;
        store.put(FILE_NAME, &tampered).unwrap();
        assert!(matches!(open(&store, &Secret::Password("pw")), Err(Error::HeaderTampered)));
        // A damaged (unparsable) header still falls back.
        store.put(FILE_NAME, b"garbage").unwrap();
        assert!(open(&store, &Secret::Password("pw")).is_ok());
    }

    #[test]
    fn every_password_change_advances_the_epoch() {
        let (_, body, keys, _) = create("a", KdfParams::TEST).unwrap();
        assert_eq!(body.epoch(), 1);
        let next = change_password(&body, &keys, "b", KdfParams::TEST).unwrap();
        assert_eq!(next.epoch(), 2);
        let (reopened, _) = unlock(&encode(&next, &keys), &Secret::Password("b")).unwrap();
        assert_eq!(reopened.epoch(), 2);
    }

    #[test]
    fn change_password_keeps_root() {
        let (_, body, keys, recovery) = create("old", KdfParams::TEST).unwrap();
        let next = change_password(&body, &keys, "new", KdfParams::TEST).unwrap();
        let bytes = encode(&next, &keys);
        assert!(matches!(unlock(&bytes, &Secret::Password("old")), Err(Error::WrongPassword)));
        let (_, reopened) = unlock(&bytes, &Secret::Password("new")).unwrap();
        assert_eq!(*reopened.content, *keys.content);
        assert!(unlock(&bytes, &Secret::Recovery(&recovery)).is_ok(), "the recovery key keeps working");
    }

    #[test]
    fn excessive_kdf_work_and_slot_count_are_refused_before_unlock() {
        let (_, mut body, keys, _) = create("pw", KdfParams::TEST).unwrap();
        body.slots[0].kdf.as_mut().unwrap().t = 11;
        assert!(matches!(unlock(&encode(&body, &keys), &Secret::Password("pw")), Err(Error::Corrupt(_))));
        body.slots[0].kdf.as_mut().unwrap().t = 1;
        body.slots = vec![body.slots[0].clone(); 9];
        assert!(matches!(unlock(&encode(&body, &keys), &Secret::Password("pw")), Err(Error::Corrupt(_))));
    }

    #[test]
    fn header_limits_cover_memory_lanes_total_work_and_size() {
        let (_, body, keys, _) = create("pw", KdfParams::TEST).unwrap();
        for (memory, time, lanes) in [(MAX_KDF_MEMORY + 1, 1, 1), (64, 1, MAX_KDF_LANES + 1)] {
            let mut excessive = body.clone();
            let kdf = excessive.slots[0].kdf.as_mut().unwrap();
            kdf.m_kib = memory;
            kdf.t = time;
            kdf.p = lanes;
            assert!(matches!(decode(&encode(&excessive, &keys)), Err(Error::Corrupt(_))));
        }
        let mut excessive = body.clone();
        excessive.slots[0].kdf.as_mut().unwrap().m_kib = MAX_KDF_MEMORY;
        excessive.slots[0].kdf.as_mut().unwrap().t = MAX_KDF_TIME;
        excessive.slots.push(excessive.slots[0].clone());
        assert!(matches!(decode(&encode(&excessive, &keys)), Err(Error::Corrupt(_))));
        let mut excessive = body;
        excessive.slots[0].wrapped.resize(MAX_HEADER_BODY, 0);
        assert!(matches!(decode(&encode(&excessive, &keys)), Err(Error::Corrupt(_))));
    }

    #[test]
    fn password_slot_limit_precedes_kdf() {
        let (_, mut body, keys, _) = create("pw", KdfParams::TEST).unwrap();
        body.slots = vec![body.slots[0].clone(); 3];
        assert!(matches!(unlock(&encode(&body, &keys), &Secret::Password("pw")), Err(Error::Corrupt(_))));
    }
}
