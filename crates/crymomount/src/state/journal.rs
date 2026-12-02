//! The write cache's operation journal and its confirmation seal ([`Journal`], [`JournalSeal`]),
//! the record type ([`Op`]), and the cache directory's file names.

use super::dirty::Body;

use super::snapshot::SNAP_NAME;
use super::tree::{SetAttrs, Special};
use crate::{Fail, remove_if_present, sync_directory};
use crymovault::Id;
use crymovault::crypto::{self, Key};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// The confirmed byte offset of one snapshot's journal. The snapshot nonce separates
/// even two caches of the same vault that both started at generation one.
pub(super) struct JournalSeal {
    pub(super) dir: PathBuf,
    pub(super) name: String,
    pub(super) key: Key,
}

impl JournalSeal {
    pub(super) fn new(dir: &Path, key: &Key, nonce: &[u8; 24], generation: u64) -> Self {
        Self {
            dir: dir.into(),
            name: format!("cache.{generation}.seal"),
            key: crypto::hkdf(key.as_ref(), nonce, b"cmv/mount-cache/journal-end"),
        }
    }

    pub(super) fn encode(&self, end: u64) -> Vec<u8> {
        let nonce: [u8; 24] = crypto::random_array();
        let sealed = crypto::xc20p_seal(&self.key, &nonce, &end.to_be_bytes(), self.name.as_bytes());
        [&nonce[..], &sealed].concat()
    }

    pub(super) fn read(&self) -> Result<(u64, [u8; 32]), Fail> {
        use std::io::Read;
        let mut record = [0u8; 48];
        let mut file = File::open(self.dir.join(&self.name))?;
        if file.metadata()?.len() != record.len() as u64 {
            return Err(Fail::Bad("invalid write cache journal seal"));
        }
        file.read_exact(&mut record)?;
        let nonce = record[..24].try_into().expect("nonce length");
        let plain = crypto::xc20p_open(&self.key, nonce, &record[24..], self.name.as_bytes())?;
        Ok((u64::from_be_bytes(plain.try_into().expect("authenticated eight-byte offset")), crypto::sha256(&record)))
    }
}

/// The write cache's operation journal (the write cache in docs/MOUNT.md): every metadata change and every write's span is appended as one encrypted record
/// to `cache.<generation>.journal` as it happens, and replayed on top of the snapshot it
/// follows at the next mount. Each snapshot starts a new generation, so a journal only ever
/// holds what its snapshot lacks. Records are appended without `fsync` (a process crash loses
/// nothing: the kernel has them); `COMMIT` / `fsync` from the client and every snapshot sync
/// it. Replay drops a short final record. Invalid complete records stop recovery.
pub(super) struct Journal {
    pub(super) generation: u64,
    pub(super) file: File,
    pub(super) end: u64,
    /// Records appended since the journal was opened (this process; a replayed journal
    /// starts over, which only brings the next snapshot forward).
    pub(super) records: u64,
    pub(super) key: Key,
    pub(super) vault_id: Id,
    pub(super) unsynced: AtomicBool,
}

/// Journal format version 2: each record is `(time of the call in ns, change)`. Records
/// under any other magic fail authentication.
const JOURNAL_MAGIC: &[u8] = b"CMVMJRNL1";

/// Only names emitted for an actual generation belong to cache cleanup.
pub(super) fn generation_file(name: &str) -> Option<(u64, &str)> {
    let (number, suffix) = name.strip_prefix("cache.")?.split_once('.')?;
    if !matches!(number.as_bytes().first(), Some(b'1'..=b'9')) || !number.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((number.parse().ok()?, suffix))
}

/// Whether `name` is one of the write cache's own files ([`has_cache_remnants`]).
fn cache_file(name: &str) -> bool {
    matches!(name, SNAP_NAME | "cache.snap.tmp")
        || matches!(generation_file(name), Some((_, "journal" | "seal" | "seal.tmp" | "data" | "data.dead")))
}

/// The write cache's files in `dir` and their bytes (none when the directory is missing):
/// what `crymomount cache discard` announces.
pub fn cache_files(dir: &Path) -> Result<(usize, u64), Fail> {
    let (mut files, mut bytes) = (0, 0);
    let items = match std::fs::read_dir(dir) {
        Ok(items) => items,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error.into()),
    };
    for entry in items {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(cache_file) {
            files += 1;
            bytes += entry.metadata()?.len();
        }
    }
    Ok((files, bytes))
}

/// Removes the write cache's files from `dir` (`crymomount cache discard`); the device's record
/// of the cache is reset by the caller first.
pub fn remove_cache_files(dir: &Path) -> Result<(), Fail> {
    let items = match std::fs::read_dir(dir) {
        Ok(items) => items,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in items {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(cache_file) {
            remove_if_present(&entry.path())?;
        }
    }
    sync_directory(dir)
}

pub(super) fn has_cache_remnants(dir: &Path) -> Result<bool, Fail> {
    for entry in std::fs::read_dir(dir)? {
        if entry?.file_name().to_str().is_some_and(cache_file) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Journal {
    pub(super) fn name(generation: u64) -> String {
        format!("cache.{generation}.journal")
    }
    /// Opens (creating it as needed) the journal of `generation`. Its key is derived from the
    /// authenticated nonce of the snapshot it continues, so every snapshot starts a journal
    /// under its own key.
    pub(super) fn open(
        dir: &Path,
        key: &Key,
        vault_id: Id,
        generation: u64,
        nonce: &[u8; 24],
    ) -> Result<Journal, Fail> {
        let key = crypto::hkdf(key.as_ref(), nonce, b"cmv/mount-cache/journal");
        std::fs::create_dir_all(dir)?;
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(Self::name(generation)))?;
        File::open(dir)?.sync_all()?;
        let end = file.metadata()?.len();
        Ok(Journal { generation, file, end, records: 0, key, vault_id, unsynced: AtomicBool::new(false) })
    }
    pub(super) fn remove_others(dir: &Path, keep: Option<u64>) -> Result<(), Fail> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some((generation, "journal" | "seal")) = generation_file(name)
                && Some(generation) != keep
            {
                remove_if_present(&entry.path())?;
            }
        }
        Ok(())
    }
    pub(super) fn aad(&self, at: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(JOURNAL_MAGIC.len() + 16 + 16);
        aad.extend_from_slice(JOURNAL_MAGIC);
        aad.extend_from_slice(&self.vault_id.0);
        aad.extend_from_slice(&self.generation.to_be_bytes());
        aad.extend_from_slice(&at.to_be_bytes());
        aad
    }
    pub(super) fn append(&mut self, plain: &[u8]) -> Result<(), Fail> {
        let at = self.end;
        let nonce: [u8; 24] = crypto::random_array();
        let sealed = crypto::xc20p_seal(&self.key, &nonce, plain, &self.aad(at));
        let mut record = Vec::with_capacity(4 + 24 + sealed.len());
        record.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&sealed);
        self.file.write_all_at(&record, at)?;
        self.end += record.len() as u64;
        self.records += 1;
        self.unsynced.store(true, Ordering::Relaxed);
        Ok(())
    }
    /// Returns complete authenticated records. Up to `confirmed` (the end a client was
    /// promised durable) every record must be whole and authentic; past it, records were
    /// appended without `fsync`, so after a power loss the tail can read back as zeros or as a
    /// record whose tag fails: the journal ends at the first such record, as it does at a
    /// short final append: nothing past `confirmed` was acknowledged, so a damaged tail there
    /// must not refuse the mount or `unprotect`.
    pub(super) fn read_all(&self, confirmed: u64) -> Result<Vec<(u64, Vec<u8>)>, Fail> {
        // Each record with where it ends; the replay cuts the file after the last it applied.
        let mut out = Vec::new();
        let mut at = 0u64;
        while at + 28 <= self.end {
            let strict = at < confirmed;
            let mut header = [0u8; 28];
            self.file.read_exact_at(&mut header, at)?;
            let len = u32::from_be_bytes(header[..4].try_into().expect("4 bytes")) as u64;
            if !(16..=16 << 20).contains(&len) {
                if strict {
                    return Err(Fail::Bad("invalid write cache journal record length"));
                }
                break;
            }
            if at + 28 + len > self.end {
                break;
            }
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&header[4..]);
            let mut sealed = vec![0u8; len as usize];
            self.file.read_exact_at(&mut sealed, at + 28)?;
            let Ok(plain) = crypto::xc20p_open(&self.key, &nonce, &sealed, &self.aad(at)) else {
                if strict {
                    return Err(Fail::Bad("write cache journal authentication failed"));
                }
                break;
            };
            out.push((at + 28 + len, plain));
            at += 28 + len;
        }
        if confirmed != 0 && !out.iter().any(|(end, _)| *end == confirmed) {
            return Err(Fail::Bad("confirmed write cache journal records are missing"));
        }
        Ok(out)
    }
    /// Cuts the file at `at` (where a damaged tail began), so later records go there.
    pub(super) fn truncate_to(&mut self, at: u64) -> Result<(), Fail> {
        if at < self.end {
            self.file.set_len(at)?;
            self.end = at;
            self.unsynced.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
    pub(super) fn sync(&self) -> Result<(), Fail> {
        if self.unsynced.load(Ordering::Relaxed) {
            rustix::fs::fsync(&self.file).map_err(std::io::Error::from)?;
            self.unsynced.store(false, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// One journaled change of the tree, as the mount's calls make them (paths as given; replay
/// goes through the same methods).
#[derive(Serialize, Deserialize)]
pub(super) enum Op {
    Create {
        path: String,
    },
    CreateExclusive {
        path: String,
        verf: u64,
    },
    Mkdir {
        path: String,
    },
    Symlink {
        path: String,
        target: String,
    },
    Link {
        existing: String,
        path: String,
    },
    Mknod {
        path: String,
        kind: Special,
        mode: u16,
        rdev: u64,
    },
    /// A write: the data records (offset in the data file, plaintext length) it landed in.
    Write {
        path: String,
        offset: u64,
        records: Vec<(u64, u64)>,
    },
    Truncate {
        path: String,
        size: u64,
    },
    Unlink {
        path: String,
    },
    Rmdir {
        path: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Chmod {
        path: String,
        mode: u16,
    },
    SetTimes {
        path: String,
        mtime_ms: u64,
    },
    SetOwnerAndTimes {
        path: String,
        attrs: SetAttrs,
    },
    /// A commit's effect on one file, as the commit left it: before a vault write (with the
    /// version it will produce, synced before the write) and after it.
    Commit {
        path: String,
        vault_id: Option<Id>,
        body: Body,
    },
    /// A hard link made in the vault: the entry that `alias` (a name in [`Tree::links`]) is.
    LinkId {
        alias: String,
        id: Id,
    },
}
