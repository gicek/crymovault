//! The write cache's data file ([`DataFile`]): the pending bytes, one encrypted record per
//! write, and the in-memory pool of `._` sidecar contents ([`InlinePool`]).

use super::dirty::Span;
use super::journal::generation_file;

use crate::{Fail, remove_if_present};
use crymovault::Id;
use crymovault::crypto::{self, Key};
use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The pending bytes themselves: `cache.<generation>.data`, append-only records the snapshot's
/// spans point into (the write cache in docs/MOUNT.md).
const DATA_MAGIC: &[u8] = b"CMVMDATA1";

/// Plaintext per data record at most: one write lands in one record unless it is larger.
const DATA_RECORD_MAX: usize = 1 << 20;

/// How much of a span the data file's rewrite copies at a time.
pub(super) const COMPACT_PIECE: u64 = 8 << 20;

/// The pending bytes of every dirty file, on disk as they are written (never in memory as a
/// whole): one encrypted record per write, appended to `cache.<generation>.data`, referenced by
/// the spans of the snapshot and of the journal's write records. Records are never changed;
/// bytes a later write, truncate or commit leaves unreferenced are dead until the file is
/// rewritten ([`Tree::rewrite_data_file`]) or removed at unmount. It is synced before a
/// snapshot that points into it and on a client's `fsync`; a replay checks each record it
/// uses.
pub(crate) struct DataFile {
    pub(super) generation: u64,
    pub(super) file: File,
    pub(super) end: u64,
    pub(super) key: Key,
    // Start offset and random AAD suffix of each resumed append range. Records before the
    // first range carry no suffix; every record keeps the AAD it was written with.
    pub(super) append_ranges: Vec<(u64, Id)>,
    pub(super) vault_id: Id,
    pub(super) unsynced: AtomicBool,
    /// The record read last, decrypted: sequential reads of one write's bytes hit it.
    pub(super) last: Mutex<Option<(u64, Vec<u8>)>>,
    /// Where the last walk along each chain got to: chain start → (plaintext bytes skipped,
    /// record reached), so sequential reads of a long chain do not walk it from the start each
    /// time. One entry per chain (at most [`WALKS`]): with a single shared entry, reading any
    /// other file (the client writes a copied file's `._` sidecar right after it) would send the
    /// next read of a large file back to its first record and walk every header again with the
    /// session held.
    walk: Mutex<HashMap<u64, (u64, u64)>>,
    /// Record headers read by walks (tests).
    #[cfg(test)]
    pub(super) headers_read: AtomicU64,
}

/// Chains whose walk position a data file remembers; past it the positions start over.
const WALKS: usize = 256;

/// The distinct contents of in-memory sidecars ([`Dirty::inline`]), so that sidecars with the
/// same bytes (a copy's files all carry the same `com.apple.provenance`) share one buffer.
/// Past [`INLINE_BUDGET`] distinct bytes, new sidecars go to the data file as before.
#[derive(Default)]
pub(super) struct InlinePool {
    by_hash: HashMap<u64, Vec<std::sync::Weak<Vec<u8>>>>,
    /// Distinct bytes interned since the last prune (an upper bound of what is alive).
    pub(super) bytes: u64,
}

/// Distinct inline sidecar bytes held at most (16,000 distinct 16 KiB sidecars).
const INLINE_BUDGET: u64 = 256 << 20;

/// A `._` sidecar this mount keeps in memory is at most this large; a write or truncate past
/// it is `FBIG` (its size comes from the client and is allocated whole).
/// A real AppleDouble file is a few KiB; a resource fork of this size has no place in a vault
/// that keeps no extended attributes anyway.
pub(crate) const INLINE_SIDECAR_MAX: u64 = 16 << 20;

impl InlinePool {
    pub(super) fn room(&self) -> bool {
        self.bytes < INLINE_BUDGET
    }

    pub(super) fn intern(&mut self, bytes: Vec<u8>) -> Arc<Vec<u8>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        bytes.hash(&mut hasher);
        let hash = hasher.finish();
        let bucket = self.by_hash.entry(hash).or_default();
        bucket.retain(|weak| weak.strong_count() > 0);
        if let Some(found) = bucket.iter().filter_map(std::sync::Weak::upgrade).find(|held| **held == bytes) {
            return found;
        }
        self.bytes += bytes.len() as u64;
        let held = Arc::new(bytes);
        bucket.push(Arc::downgrade(&held));
        if self.bytes >= INLINE_BUDGET {
            self.prune();
        }
        held
    }

    /// Forgets contents no sidecar holds any more, and recounts the rest.
    fn prune(&mut self) {
        self.by_hash.retain(|_, bucket| {
            bucket.retain(|weak| weak.strong_count() > 0);
            !bucket.is_empty()
        });
        self.bytes =
            self.by_hash.values().flatten().filter_map(std::sync::Weak::upgrade).map(|held| held.len() as u64).sum();
    }
}

impl DataFile {
    pub(super) fn name(generation: u64) -> String {
        format!("cache.{generation}.data")
    }
    /// The data file's key: derived from `scope`, the random identifier its snapshot keeps,
    /// so no two data files (not even restored copies of one cache) share a key.
    fn data_key(key: &Key, scope: Id) -> Key {
        crypto::hkdf(key.as_ref(), &scope.0, b"cmv/mount-cache/data")
    }
    /// A new, empty data file for `generation`.
    pub(super) fn create(dir: &Path, key: &Key, vault_id: Id, generation: u64, scope: Id) -> Result<DataFile, Fail> {
        std::fs::create_dir_all(dir)?;
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(dir.join(Self::name(generation)))?;
        File::open(dir)?.sync_all()?;
        Ok(DataFile {
            generation,
            file,
            end: 0,
            key: Self::data_key(key, scope),
            append_ranges: Vec::new(),
            vault_id,
            unsynced: AtomicBool::new(true),
            last: Mutex::new(None),
            walk: Mutex::new(HashMap::new()),
            #[cfg(test)]
            headers_read: AtomicU64::new(0),
        })
    }
    /// The data file a snapshot points into.
    pub(super) fn open(dir: &Path, key: &Key, vault_id: Id, generation: u64, scope: Id) -> Result<DataFile, Fail> {
        let file = File::options()
            .read(true)
            .write(true)
            .open(dir.join(Self::name(generation)))
            .map_err(|_| Fail::Bad("the write cache's data file is missing"))?;
        let end = file.metadata()?.len();
        Ok(DataFile {
            generation,
            file,
            end,
            key: Self::data_key(key, scope),
            append_ranges: Vec::new(),
            vault_id,
            unsynced: AtomicBool::new(false),
            last: Mutex::new(None),
            walk: Mutex::new(HashMap::new()),
            #[cfg(test)]
            headers_read: AtomicU64::new(0),
        })
    }
    /// Removes every data file in `dir` except generation `keep`.
    pub(super) fn remove_others(dir: &Path, keep: Option<u64>) -> Result<(), Fail> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some((generation, suffix)) = generation_file(name)
                && (suffix == "data.dead" || (suffix == "data" && Some(generation) != keep))
            {
                remove_if_present(&entry.path())?;
            }
        }
        Ok(())
    }
    pub(super) fn begin_append_range(&mut self) {
        if self.append_ranges.last().is_some_and(|(start, _)| *start == self.end) {
            self.append_ranges.pop();
        }
        self.append_ranges.push((self.end, Id::random()));
    }

    pub(super) fn aad(&self, at: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(DATA_MAGIC.len() + 16 + 16);
        aad.extend_from_slice(DATA_MAGIC);
        aad.extend_from_slice(&self.vault_id.0);
        aad.extend_from_slice(&self.generation.to_be_bytes());
        aad.extend_from_slice(&at.to_be_bytes());
        let limit = self.append_ranges.partition_point(|(start, _)| *start <= at);
        if let Some((_, scope)) = self.append_ranges[..limit].last() {
            aad.extend_from_slice(&scope.0);
        }
        aad
    }
    /// Appends `data` as one or more records; returns each record's offset and plaintext length.
    pub(super) fn append(&mut self, data: &[u8]) -> Result<Vec<(u64, u64)>, Fail> {
        let mut out = Vec::with_capacity(data.len().div_ceil(DATA_RECORD_MAX).max(1));
        for chunk in data.chunks(DATA_RECORD_MAX) {
            let at = self.end;
            let nonce: [u8; 24] = crypto::random_array();
            let sealed = crypto::xc20p_seal(&self.key, &nonce, chunk, &self.aad(at));
            let mut record = Vec::with_capacity(4 + 24 + sealed.len());
            record.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
            record.extend_from_slice(&nonce);
            record.extend_from_slice(&sealed);
            self.file.write_all_at(&record, at)?;
            self.end += record.len() as u64;
            self.unsynced.store(true, Ordering::Relaxed);
            out.push((at, chunk.len() as u64));
        }
        Ok(out)
    }
    /// Where the record at `at` with `len` plaintext bytes ends (the next record's offset).
    pub(super) fn record_end(at: u64, len: u64) -> u64 {
        at + 28 + len + 16
    }
    /// The plaintext length of the record at `at`, from its header alone.
    fn record_len(&self, at: u64) -> Result<u64, Fail> {
        #[cfg(test)]
        self.headers_read.fetch_add(1, Ordering::Relaxed);
        let damaged = || Fail::Bad("the write cache's data file is damaged");
        let mut header = [0u8; 4];
        self.file.read_exact_at(&mut header, at).map_err(|_| damaged())?;
        let len = u32::from_be_bytes(header) as usize;
        if !(16..=DATA_RECORD_MAX + 16).contains(&len) || Self::record_end(at, (len - 16) as u64) > self.end {
            return Err(damaged());
        }
        Ok((len - 16) as u64)
    }
    /// The plaintext of the record at `at`.
    pub(super) fn record(&self, at: u64) -> Result<Vec<u8>, Fail> {
        if let Some((cached_at, plain)) = &*self.last.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
            && *cached_at == at
        {
            return Ok(plain.clone());
        }
        let damaged = || Fail::Bad("the write cache's data file is damaged");
        #[cfg(test)]
        self.headers_read.fetch_add(1, Ordering::Relaxed);
        let mut header = [0u8; 28];
        self.file.read_exact_at(&mut header, at).map_err(|_| damaged())?;
        let len = u32::from_be_bytes(header[..4].try_into().expect("4 bytes")) as usize;
        if !(16..=DATA_RECORD_MAX + 16).contains(&len) {
            return Err(damaged());
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&header[4..]);
        let mut sealed = vec![0u8; len];
        self.file.read_exact_at(&mut sealed, at + 28).map_err(|_| damaged())?;
        let plain = crypto::xc20p_open(&self.key, &nonce, &sealed, &self.aad(at)).map_err(|_| damaged())?;
        *self.last.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((at, plain.clone()));
        Ok(plain)
    }
    /// `len` bytes of the chain of records starting at `chain`, from `skip` into its
    /// plaintext. A record's length steers the walk, so authenticate skipped records too.
    pub(super) fn read(&self, chain: u64, skip: u64, len: u64) -> Result<Vec<u8>, Fail> {
        if len == 0 {
            return Ok(Vec::new());
        }
        // `skipped`: plaintext bytes of the chain before the record at `at`.
        let (mut skipped, mut at) = (0u64, chain);
        if let Some(&(reached_skipped, reached_at)) =
            self.walk.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(&chain)
            && reached_skipped <= skip
        {
            skipped = reached_skipped;
            at = reached_at;
        }
        let mut out = Vec::with_capacity(len as usize);
        while (out.len() as u64) < len {
            let plain = self.record(at)?;
            let record_len = plain.len() as u64;
            if skipped + record_len <= skip {
                skipped += record_len;
                at = Self::record_end(at, record_len);
                continue;
            }
            let from = skip + out.len() as u64 - skipped;
            let take = (record_len - from).min(len - out.len() as u64);
            out.extend_from_slice(&plain[from as usize..(from + take) as usize]);
            if (out.len() as u64) < len {
                skipped += record_len;
                at = Self::record_end(at, record_len);
            }
        }
        // The record the last byte came from: the next read along the chain starts there.
        let mut walks = self.walk.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if walks.len() >= WALKS && !walks.contains_key(&chain) {
            walks.clear();
        }
        walks.insert(chain, (skipped, at));
        Ok(out)
    }
    /// Whether a span's chain of records lies within the file (checked when a snapshot is
    /// loaded or a journal replayed).
    pub(super) fn holds(&self, span: &Span) -> bool {
        let Some(mut need) = span.skip.checked_add(span.len) else { return false };
        let mut at = span.at;
        loop {
            let Ok(len) = self.record_len(at) else { return false };
            if need <= len {
                return span.tail == 0 || span.tail == Self::record_end(at, len);
            }
            need -= len;
            at = Self::record_end(at, len);
        }
    }
    /// Makes every record appended so far durable.
    pub(super) fn sync(&self) -> Result<(), Fail> {
        if self.unsynced.load(Ordering::Relaxed) {
            rustix::fs::fsync(&self.file).map_err(std::io::Error::from)?;
            self.unsynced.store(false, Ordering::Relaxed);
        }
        Ok(())
    }
}
