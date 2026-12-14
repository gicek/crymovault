//! CrymoPack v1. Create a new encrypted package with [create], then use
//! [Package::open] to browse or stream it without extracting plaintext.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod index;
use crymovault::crypto::{self, Key};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CRYMPACK";
const FRAME: u64 = 65536;
const RECORD: u64 = FRAME + 40;
const MAX_INDEX: usize = 32 << 20;
const HEADER: usize = 128;
type Header = [u8; HEADER];

/// Failures contain no package names, passwords or entry data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An input, output or synchronization operation failed.
    #[error("Package I/O failed.")]
    Io(#[from] std::io::Error),
    /// Unrecognized file signature.
    #[error("Not a CrymoPack file.")]
    Signature,
    /// Unsupported package format or flags.
    #[error("Unsupported CrymoPack version or flags.")]
    Unsupported,
    /// The password could not authenticate the header.
    #[error("Incorrect package password or damaged header.")]
    Unlock,
    /// The package is malformed, incomplete or failed authentication.
    #[error("Damaged or invalid package.")]
    Invalid,
    /// Invalid, duplicate or unsafe entry.
    #[error("Invalid package entry or duplicate name.")]
    Entry,
    /// A resource limit would be exceeded.
    #[error("Package limit exceeded.")]
    Limit,
    /// The destination already exists.
    #[error("The destination already exists.")]
    Exists,
    /// The caller stopped the transfer.
    #[error("Package transfer cancelled.")]
    Cancelled,
}
/// Result of a package operation.
pub type Result<T> = std::result::Result<T, Error>;

/// One item. Its one-based position in the index is its ID.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// Parent directory ID. Zero identifies the package root.
    pub parent: u32,
    /// One NFC component, never a host path.
    pub name: String,
    /// File length in bytes, or None for a directory.
    pub size: Option<u64>,
    /// Unix milliseconds if supplied by the source.
    pub modified_ms: Option<u64>,
}

/// Generate a password with 160 bits of entropy. Send it separately.
pub fn generate_password() -> Zeroizing<String> {
    let bytes = Zeroizing::new(crypto::random_array::<20>());
    Zeroizing::new(data_encoding::BASE32_NOPAD.encode(bytes.as_ref()))
}

fn kek(password: &str, salt: &[u8]) -> Result<Key> {
    if password.is_empty() || password.len() > 4096 {
        return Err(Error::Unlock);
    }
    let password = Zeroizing::new(password.nfc().collect::<String>());
    if password.len() > 1024 {
        return Err(Error::Unlock);
    }
    crypto::argon2id(password.as_bytes(), salt, crypto::KdfParams { m_kib: 131072, t: 3, p: 1 })
        .map_err(|_| Error::Unlock)
}

fn key(root: &Key, h: &Header, label: &[u8]) -> Key {
    crypto::hkdf(root.as_ref(), &h[12..28], label)
}
const INDEX_KEY: &[u8] = b"crymopack/v1/index";
const DATA_KEY: &[u8] = b"crymopack/v1/data";
fn aad(h: &Header, i: u64) -> [u8; 136] {
    let mut bytes = [0; 136];
    bytes[..128].copy_from_slice(h);
    bytes[128..].copy_from_slice(&i.to_be_bytes());
    bytes
}

fn read_exact(r: &mut impl Read, buf: &mut [u8]) -> Result<()> {
    r.read_exact(buf)
        .map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::Invalid } else { Error::Io(e) })
}

fn read_record(r: &mut impl Read, key: &Key, len: usize, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut nonce = [0; 24];
    read_exact(r, &mut nonce)?;
    let mut cipher = vec![0; len + 16];
    read_exact(r, &mut cipher)?;
    crypto::xc20p_open(key, &nonce, &cipher, aad).map(Zeroizing::new).map_err(|_| Error::Invalid)
}

fn write_record(w: &mut impl Write, key: &Key, plain: &[u8], aad: &[u8]) -> Result<()> {
    let nonce = crypto::random_array();
    w.write_all(&nonce)?;
    w.write_all(&crypto::xc20p_seal(key, &nonce, plain, aad))?;
    Ok(())
}

fn length(start: u64, size: u64) -> Result<u64> {
    size.div_ceil(FRAME)
        .checked_mul(RECORD)
        .and_then(|n| start.checked_add(n))
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or(Error::Limit)
}

/// An open, read-only package. Drop the handle on lock.
pub struct Package<R> {
    source: R,
    header: Header,
    key: Key,
    index_key: Key,
    index_digest: [u8; 32],
    entries: Vec<Entry>,
    offsets: Vec<u64>,
    start: u64,
    total: u64,
}

impl<R: Read + Seek> Package<R> {
    /// Authenticate the header and index and check the exact package length.
    /// Payload bytes are authenticated on demand.
    pub fn open(mut source: R, password: &str) -> Result<Self> {
        let end = source.seek(SeekFrom::End(0))?;
        source.rewind()?;
        let mut header = [0; HEADER];
        read_exact(&mut source, &mut header)?;
        if &header[..8] != MAGIC {
            return Err(Error::Signature);
        }
        if header[8..12] != [0, 1, 0, 0] {
            return Err(Error::Unsupported);
        }
        let wrap = kek(password, &header[28..44])?;
        let secret = Zeroizing::new(
            crypto::xc20p_open(
                &wrap,
                header[44..68].try_into().map_err(|_| Error::Invalid)?,
                &header[68..],
                &header[..68],
            )
            .map_err(|_| Error::Unlock)?,
        );
        if secret[40..] != [0; 4] {
            return Err(Error::Invalid);
        }
        let root = Zeroizing::new(secret[..32].try_into().map_err(|_| Error::Invalid)?);
        let len = usize::try_from(u64::from_be_bytes(secret[32..40].try_into().map_err(|_| Error::Invalid)?))
            .map_err(|_| Error::Limit)?;
        if len == 0 || len > MAX_INDEX || !len.is_multiple_of(4096) {
            return Err(Error::Invalid);
        }
        let start = 168 + len as u64;
        if end < start {
            return Err(Error::Invalid);
        }
        let index_key = key(&root, &header, INDEX_KEY);
        let index = read_record(&mut source, &index_key, len, &header)?;
        let index_digest = crypto::sha256(&index);
        let entries = index::decode(&index)?;
        let (offsets, total) = index::validate(&entries)?;
        if length(start, total)? != end {
            return Err(Error::Invalid);
        }
        Ok(Self {
            source,
            header,
            index_key,
            index_digest,
            key: key(&root, &header, DATA_KEY),
            entries,
            offsets,
            start,
            total,
        })
    }

    /// Validated entries in payload order, with parents before children.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn frame(&mut self, i: u64) -> Result<Zeroizing<Vec<u8>>> {
        self.source.seek(SeekFrom::Start(self.start + i * RECORD))?;
        let bytes = read_record(&mut self.source, &self.key, FRAME as usize, &aad(&self.header, i))?;
        let used = (self.total - i * FRAME).min(FRAME) as usize;
        if bytes[used..].iter().any(|b| *b != 0) {
            return Err(Error::Invalid);
        }
        Ok(bytes)
    }

    /// Read up to 8 MiB from a file ID. Reads stop at its end, including
    /// when the following file shares a frame.
    pub fn read_at(&mut self, id: u32, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len > 8 << 20 {
            return Err(Error::Limit);
        }
        let pos = id.checked_sub(1).ok_or(Error::Entry)? as usize;
        let size = self.entries.get(pos).and_then(|e| e.size).ok_or(Error::Entry)?;
        let mut at = self.offsets[pos] + offset.min(size);
        let end = at + len.min(size.saturating_sub(offset));
        let mut out = Vec::with_capacity((end - at) as usize);
        while at < end {
            let bytes = self.frame(at / FRAME)?;
            let first = at % FRAME;
            let n = (end - at).min(FRAME - first);
            out.extend_from_slice(&bytes[first as usize..(first + n) as usize]);
            at += n;
        }
        Ok(out)
    }

    /// Recheck the header and index, authenticate every frame and confirm the file still has
    /// its original length. Return false from the callback to cancel.
    pub fn verify(&mut self, mut proceed: impl FnMut() -> bool) -> Result<()> {
        if !proceed() {
            return Err(Error::Cancelled);
        }
        self.source.rewind()?;
        let mut header = [0; HEADER];
        read_exact(&mut self.source, &mut header)?;
        if header != self.header {
            return Err(Error::Invalid);
        }
        let index = read_record(&mut self.source, &self.index_key, (self.start - 168) as usize, &header)?;
        if crypto::sha256(&index) != self.index_digest {
            return Err(Error::Invalid);
        }
        drop(index);
        for i in 0..self.total.div_ceil(FRAME) {
            if !proceed() {
                return Err(Error::Cancelled);
            }
            self.frame(i)?;
        }
        if self.source.seek(SeekFrom::End(0))? != length(self.start, self.total)? {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Write a verified package beside its final destination, then install it
/// without overwriting. The callback fills exactly the requested plaintext
/// for (file ID, offset, buffer). Pin each source for the duration of export.
pub fn create(
    path: &Path,
    password: &str,
    entries: &[Entry],
    mut read: impl FnMut(u32, u64, &mut [u8]) -> Result<()>,
    mut proceed: impl FnMut() -> bool,
) -> Result<()> {
    let (_, total) = index::validate(entries)?;
    let index = index::encode(entries)?;
    length(168 + index.len() as u64, total)?;
    if !proceed() {
        return Err(Error::Cancelled);
    }
    if path.try_exists()? {
        return Err(Error::Exists);
    }
    let parent = path.parent().ok_or(Error::Entry)?;
    let mut tmp = tempfile::NamedTempFile::new_in(if parent.as_os_str().is_empty() { Path::new(".") } else { parent })?;
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[9] = 1;
    header[12..68].copy_from_slice(&crypto::random_array::<56>());
    let root = crypto::random_key();
    let mut secret = Zeroizing::new([0u8; 44]);
    secret[..32].copy_from_slice(root.as_ref());
    secret[32..40].copy_from_slice(&(index.len() as u64).to_be_bytes());
    let wrap = kek(password, &header[28..44])?;
    let wrapped = crypto::xc20p_seal(
        &wrap,
        header[44..68].try_into().map_err(|_| Error::Invalid)?,
        secret.as_ref(),
        &header[..68],
    );
    header[68..].copy_from_slice(&wrapped);
    tmp.write_all(&header)?;
    write_record(&mut tmp, &key(&root, &header, INDEX_KEY), &index, &header)?;
    drop(index);
    let data_key = key(&root, &header, DATA_KEY);
    let mut frame = Zeroizing::new(vec![0; FRAME as usize]);
    let mut at = 0u64;
    for (i, entry) in entries.iter().enumerate() {
        let size = entry.size.unwrap_or(0);
        let mut offset = 0;
        while offset < size {
            if !proceed() {
                return Err(Error::Cancelled);
            }
            let from = at % FRAME;
            let n = (size - offset).min(FRAME - from);
            let slice = &mut frame[from as usize..(from + n) as usize];
            slice.fill(0);
            read(i as u32 + 1, offset, slice)?;
            at += n;
            offset += n;
            if at.is_multiple_of(FRAME) || at == total {
                frame[(from + n) as usize..].fill(0);
                write_record(&mut tmp, &data_key, &frame, &aad(&header, (at - 1) / FRAME))?;
            }
        }
    }
    tmp.as_file().sync_all()?;
    // Release the plaintext and wrapping material before the independent read-back.
    drop(frame);
    drop(secret);
    drop(wrap);
    drop(data_key);
    drop(root);
    let mut check = Package::open(tmp.reopen()?, password)?;
    check.verify(&mut proceed)?;
    if !proceed() {
        return Err(Error::Cancelled);
    }
    tmp.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists { Error::Exists } else { Error::Io(e.error) }
    })?;
    Ok(())
}
