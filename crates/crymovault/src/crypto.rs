//! Thin wrappers over the standard primitives the format is built from.
//! Nothing here invents cryptography: HKDF-SHA256, HMAC-SHA256, Argon2id,
//! XChaCha20-Poly1305, AES-256-GCM and ChaCha20-Poly1305.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// A 32-byte symmetric key, zeroized when dropped. Every key the format derives or wraps
/// (root, content, MAC, block and key-encryption keys) has this type.
pub type Key = Zeroizing<[u8; 32]>;

/// `N` bytes from the operating system's random source (block IDs, salts, nonces). Panics
/// when that source is unavailable: no vault operation can proceed without it.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("system random source");
    bytes
}

/// A fresh random [`Key`] from the operating system's random source.
pub fn random_key() -> Key {
    Zeroizing::new(random_array())
}

/// HKDF-SHA256: extracts from `ikm` with `salt`, then expands `info` into a 32-byte [`Key`].
/// Deterministic for the same three inputs; the format's derivation labels are the `info`.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out.as_mut()).expect("32 bytes is a valid length");
    out
}

/// The 32-byte HMAC-SHA256 tag of `data` under `key` (any key length). Compare tags with
/// [`hmac_sha256_verify`] or [`equal`], never with `==`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The 32-byte SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    Sha256::digest(data).into()
}

/// Hashes authenticated file ranges without converting storage errors to I/O errors.
pub(crate) fn sha256_reader(mut reader: crate::FileReader) -> crate::Result<[u8; 32]> {
    use sha2::Digest;
    let mut hash = Sha256::new();
    let mut offset = 0;
    loop {
        let bytes = reader.read_at(offset, 1 << 20)?;
        if bytes.is_empty() {
            return Ok(hash.finalize().into());
        }
        offset += bytes.len() as u64;
        hash.update(bytes);
    }
}

/// Constant-time comparison for MACs and hashes. The accumulator goes through `black_box` so
/// the optimizer cannot turn the fold back into an early-exit compare.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc = std::hint::black_box(acc | (x ^ y));
    }
    acc == 0
}

/// Verifies `tag` against HMAC-SHA256 of `data` in constant time.
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}

/// Argon2id parameters stored with each password slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB. A header slot asking for more than 512 MiB (`524288`) is refused
    /// as corrupt before any derivation starts.
    pub m_kib: u32,
    /// Number of passes over the memory. A header slot asking for more than 10 is refused.
    pub t: u32,
    /// Degree of parallelism (lanes). A header slot asking for more than 16 is refused.
    pub p: u32,
}

impl KdfParams {
    /// Default for new password slots: 128 MiB, three passes, one lane.
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 128 * 1024, t: 3, p: 1 };
    /// Cheap parameters for tests only.
    pub const TEST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };
}

/// Argon2id (version 0x13) of `password` with `salt` under `params`, as a 32-byte [`Key`].
/// Returns [`Error::Corrupt`] when the parameters are outside what the implementation accepts
/// or hashing fails. The caller normalizes the password (NFC) and bounds the parameters first.
pub fn argon2id(password: &[u8], salt: &[u8], params: KdfParams) -> Result<Key> {
    let argon_params = argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|e| Error::Corrupt(format!("argon2 parameters: {e}")))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(password, salt, out.as_mut()).map_err(|e| Error::Corrupt(format!("argon2: {e}")))?;
    Ok(out)
}

/// XChaCha20-Poly1305 with a random 24-byte nonce: keys, slots and metadata.
pub fn xc20p_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let nonce = chacha20poly1305::XNonce::try_from(&nonce[..]).expect("24-byte nonce");
    cipher.encrypt(&nonce, Payload { msg: plaintext, aad }).expect("in-memory encryption")
}

/// Decrypts and authenticates what [`xc20p_seal`] produced under the same key, nonce and
/// `aad`. Returns [`Error::Unauthentic`] when any of them differs or the ciphertext was altered.
pub fn xc20p_open(key: &[u8; 32], nonce: &[u8; 24], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let nonce = chacha20poly1305::XNonce::try_from(&nonce[..]).expect("24-byte nonce");
    cipher.decrypt(&nonce, Payload { msg: ciphertext, aad }).map_err(|_| Error::Unauthentic)
}

/// Content algorithm of a block (the `alg` byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentAlg {
    /// AES-256-GCM (`alg` byte 1): 32-byte key, 12-byte nonce, 16-byte tag.
    Aes256Gcm = 1,
    /// ChaCha20-Poly1305 (`alg` byte 2): 32-byte key, 12-byte nonce, 16-byte tag.
    ChaCha20Poly1305 = 2,
}

impl ContentAlg {
    /// The algorithm an `alg` byte names. Returns [`Error::Corrupt`] for any value other than
    /// 1 or 2.
    pub fn from_byte(byte: u8) -> Result<ContentAlg> {
        match byte {
            1 => Ok(ContentAlg::Aes256Gcm),
            2 => Ok(ContentAlg::ChaCha20Poly1305),
            other => Err(Error::Corrupt(format!("unknown content algorithm {other}"))),
        }
    }
}

/// A per-block AEAD with 12-byte nonces built by the caller (never random, never reused:
/// every block is written once, with a fresh key).
pub enum ContentCipher {
    /// AES-256-GCM keyed for one block.
    Aes(Box<Aes256Gcm>),
    /// ChaCha20-Poly1305 keyed for one block.
    ChaCha(Box<ChaCha20Poly1305>),
}

impl ContentCipher {
    /// Keys `alg` with one block's 32-byte key.
    pub fn new(alg: ContentAlg, key: &[u8; 32]) -> ContentCipher {
        match alg {
            ContentAlg::Aes256Gcm => ContentCipher::Aes(Box::new(Aes256Gcm::new_from_slice(key).expect("32-byte key"))),
            ContentAlg::ChaCha20Poly1305 => {
                ContentCipher::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(key).expect("32-byte key")))
            }
        }
    }

    /// Encrypts `plaintext` under `nonce`, authenticating `aad` with it; the result is the
    /// plaintext length plus a 16-byte tag. The caller builds each nonce from the sub-chunk's
    /// index and last-chunk flag and never reuses one under the same key.
    pub fn seal(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let payload = Payload { msg: plaintext, aad };
        match self {
            ContentCipher::Aes(c) => c.encrypt(&aes_gcm::Nonce::try_from(&nonce[..]).expect("12"), payload),
            ContentCipher::ChaCha(c) => c.encrypt(&chacha20poly1305::Nonce::try_from(&nonce[..]).expect("12"), payload),
        }
        .expect("in-memory encryption")
    }

    /// Decrypts and authenticates what [`ContentCipher::seal`] produced under the same nonce
    /// and `aad`. Returns [`Error::Unauthentic`] when either differs or the ciphertext was
    /// altered.
    pub fn open(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload { msg: ciphertext, aad };
        match self {
            ContentCipher::Aes(c) => c.decrypt(&aes_gcm::Nonce::try_from(&nonce[..]).expect("12"), payload),
            ContentCipher::ChaCha(c) => c.decrypt(&chacha20poly1305::Nonce::try_from(&nonce[..]).expect("12"), payload),
        }
        .map_err(|_| Error::Unauthentic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xc20p_rejects_wrong_aad() {
        let key = random_key();
        let nonce = random_array();
        let sealed = xc20p_seal(&key, &nonce, b"secret", b"a");
        assert_eq!(xc20p_open(&key, &nonce, &sealed, b"a").unwrap(), b"secret");
        assert_eq!(xc20p_open(&key, &nonce, &sealed, b"b"), Err(Error::Unauthentic));
    }

    #[test]
    fn content_ciphers_round_trip() {
        for alg in [ContentAlg::Aes256Gcm, ContentAlg::ChaCha20Poly1305] {
            let cipher = ContentCipher::new(alg, &random_key());
            let nonce = [7u8; 12];
            let sealed = cipher.seal(&nonce, b"chunk", b"file");
            assert_eq!(sealed.len(), 5 + 16);
            assert_eq!(cipher.open(&nonce, &sealed, b"file").unwrap(), b"chunk");
            assert_eq!(cipher.open(&[8u8; 12], &sealed, b"file"), Err(Error::Unauthentic));
        }
    }

    #[test]
    fn argon2id_is_deterministic_per_salt() {
        let a = argon2id(b"pw", b"saltsaltsaltsalt", KdfParams::TEST).unwrap();
        let b = argon2id(b"pw", b"saltsaltsaltsalt", KdfParams::TEST).unwrap();
        let c = argon2id(b"pw", b"othersaltothersa", KdfParams::TEST).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }
    #[test]
    fn hkdf_matches_rfc5869_case_one() {
        // RFC 5869 appendix A.1: our fixed 32-byte output is the prefix of its 42-byte OKM.
        let key = hkdf(&[0x0b; 22], &(0x00..=0x0c).collect::<Vec<u8>>(), &(0xf0..=0xf9).collect::<Vec<u8>>());
        let expected = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a, 0x2d, 0x2d,
            0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        ];
        assert!(*key == expected);
    }
    // Known-answer tests against the public vectors of each primitive, through this module's
    // wrappers: the frozen format vectors in `golden/` are self-generated and
    // only catch drift; these catch a wrong wiring of key, nonce, AAD or tag.

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    const RFC8439_KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91,
        0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ];
    const RFC8439_AAD: [u8; 12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    const RFC8439_PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
for the future, sunscreen would be it.";

    #[test]
    fn chacha20_poly1305_matches_rfc8439_section_2_8_2() {
        let nonce = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let expected = hex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b",
            "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        ));
        let cipher = ContentCipher::new(ContentAlg::ChaCha20Poly1305, &RFC8439_KEY);
        assert_eq!(cipher.seal(&nonce, RFC8439_PLAINTEXT, &RFC8439_AAD), expected);
        assert_eq!(cipher.open(&nonce, &expected, &RFC8439_AAD).unwrap(), RFC8439_PLAINTEXT);
    }

    #[test]
    fn xchacha20_poly1305_matches_the_cfrg_draft_appendix_a_3_1() {
        // draft-irtf-cfrg-xchacha-03, appendix A.3.1 (same key, AAD and plaintext as RFC 8439).
        let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
        let expected = hex(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c",
            "54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812",
            "f615c68b13b52ec0875924c1c7987947deafd8780acf49"
        ));
        assert_eq!(xc20p_seal(&RFC8439_KEY, &nonce, RFC8439_PLAINTEXT, &RFC8439_AAD), expected);
        assert_eq!(xc20p_open(&RFC8439_KEY, &nonce, &expected, &RFC8439_AAD).unwrap(), RFC8439_PLAINTEXT);
    }

    #[test]
    fn aes_256_gcm_matches_the_nist_cavs_vectors() {
        // gcmEncryptExtIV256.rsp, the first vector (empty plaintext and AAD: the tag alone).
        let key: [u8; 32] = hex("b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4").try_into().unwrap();
        let nonce: [u8; 12] = hex("516c33929df5a3284ff463d7").try_into().unwrap();
        let cipher = ContentCipher::new(ContentAlg::Aes256Gcm, &key);
        assert_eq!(cipher.seal(&nonce, b"", b""), hex("bdc1ac884d332457a1d2664f168c76f0"));
        // NIST SP 800-38D test case 14 (AES-256, zero key and IV, one zero block).
        let cipher = ContentCipher::new(ContentAlg::Aes256Gcm, &[0u8; 32]);
        assert_eq!(
            cipher.seal(&[0u8; 12], &[0u8; 16], b""),
            hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_2() {
        let tag = hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_vec(), tag);
        assert!(hmac_sha256_verify(b"Jefe", b"what do ya want for nothing?", &tag));
        assert!(!hmac_sha256_verify(b"Jefe", b"what do ya want for nothing!", &tag));
    }

    #[test]
    fn sha256_matches_fips_180_4_example() {
        assert_eq!(sha256(b"abc").to_vec(), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    }
}
