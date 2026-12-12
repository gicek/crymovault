//! Import an existing directory into a vault, then swap the directory for an empty mount point.
//!
//! Progress is a file in the work directory. Stopping after any saved file is resumed by
//! running the import again. Rollback renames the backup onto the original path only when
//! that path is an empty directory and not currently mounted.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use crymovault::{Attrs, Id, Kind, Upload, Vault};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::{Fail, name, parent};

#[cfg(test)]
#[path = "migration_faults.rs"]
mod faults;

const JOB: &str = "migrate.cbor";
/// Files per `put_files` call; a vault commit holds at most 1000 entries.
const BATCH_FILES: usize = 1000;
/// Bytes per `put_files` call before the batch is closed.
const BATCH_BYTES: u64 = 64 << 20;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Phase {
    Import,
    Verified,
    Switching,
    Switched,
    /// The mount matched the backup; the backup is being deleted. No rollback from here.
    Cleaning,
}

#[derive(Clone, Serialize, Deserialize)]
struct FileRec {
    size: u64,
    mtime_ms: u64,
    hash: [u8; 32],
    mode: u16,
}

const JOB_VERSION: u32 = 1;
type Identity = (u64, u64);

fn identity(path: &Path) -> Result<Option<Identity>, Fail> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(Some((m.dev(), m.ino()))),
        Ok(_) => Err(Fail::Mismatch),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn move_directory(from: &Path, to: &Path) -> Result<(), Fail> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?;
    #[cfg(test)]
    faults::point("rename")?;
    crate::sync_parent(to)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stamp {
    id: Identity,
    mode: u32,
    modified: (i64, i64),
}

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    #[serde(default)]
    original: Option<Identity>,
    #[serde(default)]
    placeholder: Option<Identity>,
    #[serde(default)]
    checked: Option<BTreeMap<String, Stamp>>,

    version: u32,
    phase: Phase,
    source: PathBuf,
    vault: PathBuf,
    backup: Option<PathBuf>,
    files: BTreeMap<String, FileRec>,
    dirs: BTreeSet<String>,
    /// Imported symlinks and their targets.
    links: BTreeMap<String, String>,
    /// Modes and times are set on everything imported once all of it is in the vault.
    attrs_done: bool,
}

/// One directory's import into a vault, resumable. The job file in the work directory
/// records every imported file (size, modification time, SHA-256, mode), the directories,
/// the symlinks and the phase. The steps run in order: [`Migrate::import`],
/// [`Migrate::verify`], [`Migrate::switch`], [`Migrate::verify_mount`] with the directory
/// mounted, then [`Migrate::discard_backup`] or [`Migrate::rollback`]. Every step saves as it
/// goes and can be called again after an interruption.
pub struct Migrate {
    work: PathBuf,
    job: Job,
}

impl Migrate {
    /// Begins a job: creates `work`, canonicalizes `source` (the directory to import) and
    /// `vault` (the vault directory) and writes the job file. [`Fail::Bad`] when `work`
    /// already holds a job; [`Fail::Io`] when a path cannot be canonicalized.
    pub fn start(source: &Path, vault: &Path, work: &Path) -> Result<Migrate, Fail> {
        fs::create_dir_all(work)?;
        let path = work.join(JOB);
        if path.try_exists()? {
            return Err(Fail::Bad("migration work directory is already in use"));
        }
        let source = source.canonicalize()?;
        let original = identity(&source)?.ok_or(Fail::Mismatch)?;
        let job = Job {
            version: JOB_VERSION,
            original: Some(original),
            placeholder: None,
            checked: None,
            phase: Phase::Import,
            source,
            vault: vault.canonicalize()?,
            backup: None,
            files: BTreeMap::new(),
            dirs: BTreeSet::new(),
            links: BTreeMap::new(),
            attrs_done: false,
        };
        let migrate = Migrate { work: work.to_path_buf(), job };
        migrate.save()?;
        Ok(migrate)
    }

    /// Resumes the job in `work`. [`Fail::Io`] when there is none; [`Fail::Bad`] when the
    /// job file cannot be read, was written by another version, or belongs to a vault other
    /// than `vault`.
    pub fn open(work: &Path, vault: &Path) -> Result<Migrate, Fail> {
        let path = work.join(JOB);
        let file = File::open(&path)?;
        let job: Job = ciborium::from_reader(file).map_err(|_| Fail::Bad("migration state could not be read"))?;
        if job.version != JOB_VERSION {
            return Err(Fail::Bad("migration state is from another version"));
        }
        if job.original.is_none() {
            return Err(Fail::Bad("migration state lacks the original directory identity"));
        }
        if job.vault != vault.canonicalize()? {
            return Err(Fail::Bad("migration state belongs to another vault"));
        }
        // A previous save may have renamed the job but failed to sync its
        // directory. Retry the barrier before trusting any visible phase.
        #[cfg(test)]
        faults::point("reopen")?;
        crate::sync_directory(work)?;
        Ok(Migrate { work: work.to_path_buf(), job })
    }

    /// Imports up to `limit` files that are not in the state yet. `None` imports the rest.
    /// Returns whether every regular file and empty directory is now in the vault.
    pub fn import(&mut self, vault: &mut Vault, limit: Option<usize>) -> Result<bool, Fail> {
        self.import_with(vault, limit, &mut |_, _| {})
    }

    /// [`Migrate::import`], reporting `(files imported, files in the directory)` after each batch.
    pub fn import_with(
        &mut self,
        vault: &mut Vault,
        limit: Option<usize>,
        progress: &mut dyn FnMut(usize, usize),
    ) -> Result<bool, Fail> {
        if self.job.phase != Phase::Import {
            return Ok(true);
        }
        if identity(&self.job.source)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        let found = scan(&self.job.source)?;
        found.importable()?;
        if self.job.files.is_empty() && self.job.dirs.is_empty() && !vault.list(Id::ROOT)?.is_empty() {
            return Err(Fail::Bad("vault is not empty"));
        }
        let mut pending_dirs: Vec<String> = found.dirs.into_iter().filter(|dir| !self.job.dirs.contains(dir)).collect();
        pending_dirs.sort_by_key(|dir| dir.matches('/').count());
        for dir in pending_dirs {
            let parent = parent_id(vault, parent(&dir))?;
            match vault.mkdir(parent, name(&dir)) {
                Ok(_) | Err(crymovault::Error::AlreadyExists(_)) => {}
                Err(error) => return Err(error.into()),
            }
            self.job.dirs.insert(dir);
            self.save()?;
        }
        let pending: Vec<String> = found.files.into_iter().filter(|file| !self.job.files.contains_key(file)).collect();
        let take = limit.map_or(pending.len(), |limit| limit.min(pending.len()));
        let more = take < pending.len();
        // Files go up in batches across directories, one packer per batch, so small files
        // share blocks whatever directory they are in.
        let files: Vec<&str> = pending[..take].iter().map(String::as_str).collect();
        let total = self.job.files.len() + pending.len();
        progress(self.job.files.len(), total);
        let mut start = 0;
        while start < files.len() {
            let mut end = start;
            let mut bytes = 0u64;
            let mut metas = Vec::new();
            while end < files.len() && end - start < BATCH_FILES && (end == start || bytes < BATCH_BYTES) {
                let meta = fs::symlink_metadata(self.job.source.join(files[end]))?;
                bytes += meta.len();
                metas.push(meta);
                end += 1;
            }
            self.import_batch(vault, &files[start..end], &metas)?;
            self.save()?;
            progress(self.job.files.len(), total);
            start = end;
        }
        if more {
            return Ok(false);
        }
        for link in found.links {
            if self.job.links.contains_key(&link) {
                continue;
            }
            let target = link_target(&self.job.source.join(&link))?;
            let parent = parent_id(vault, parent(&link))?;
            match vault.symlink(parent, name(&link), &target) {
                Ok(_) => {}
                // Created before an interruption: the same target is the same link.
                Err(crymovault::Error::AlreadyExists(_)) if vault.read_link(vault.resolve(&link)?)? == target => {}
                Err(error) => return Err(error.into()),
            }
            self.job.links.insert(link, target);
            self.save()?;
        }
        if !self.job.attrs_done {
            self.apply_attrs(vault)?;
            self.job.attrs_done = true;
            self.save()?;
        }
        Ok(true)
    }

    /// Sets the source's modes and modification times on everything imported: files and
    /// directories get both, symlinks their time. Directories come last, deepest first.
    fn apply_attrs(&self, vault: &mut Vault) -> Result<(), Fail> {
        let mut attrs = Vec::new();
        for (file, rec) in &self.job.files {
            attrs.push(Attrs {
                node: vault.resolve(file)?,
                mode: Some(rec.mode),
                mtime_ns: Some((rec.mtime_ms).saturating_mul(1_000_000)),
                atime_ns: None,
                owner: None,
            });
        }
        for link in self.job.links.keys() {
            let meta = fs::symlink_metadata(self.job.source.join(link))?;
            attrs.push(Attrs {
                node: vault.resolve(link)?,
                mode: None,
                mtime_ns: Some((mtime_ms(&meta)?).saturating_mul(1_000_000)),
                atime_ns: None,
                owner: None,
            });
        }
        let mut dirs: Vec<&String> = self.job.dirs.iter().collect();
        dirs.sort_by_key(|dir| std::cmp::Reverse(dir.matches('/').count()));
        for dir in dirs {
            let meta = fs::symlink_metadata(self.job.source.join(dir))?;
            attrs.push(Attrs {
                node: vault.resolve(dir)?,
                mode: Some(mode(&meta)),
                mtime_ns: Some((mtime_ms(&meta)?).saturating_mul(1_000_000)),
                atime_ns: None,
                owner: None,
            });
        }
        vault.set_attrs(&attrs)?;
        Ok(())
    }

    /// Checks the vault against the source directory after [`Migrate::import`]: every file's
    /// SHA-256 read back from the vault, every symlink's target, every directory's kind. A
    /// file whose size, time or hash changed since its import is imported again first;
    /// modes and times that differ are set again; what the source lost since the import is
    /// removed from the vault. A file that still differs after that is [`Fail::Bad`].
    /// Nothing happens once the job is past the import phase; on success the job is
    /// verified, which [`Migrate::switch`] requires.
    pub fn verify(&mut self, vault: &mut Vault) -> Result<(), Fail> {
        self.verify_with(vault, &mut |_, _| {})
    }

    /// [`Migrate::verify`], reporting `(files checked, files)` as it goes.
    pub fn verify_with(&mut self, vault: &mut Vault, progress: &mut dyn FnMut(usize, usize)) -> Result<(), Fail> {
        if self.job.phase != Phase::Import {
            return Ok(());
        }
        if identity(&self.job.source)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        let found = scan(&self.job.source)?;
        found.importable()?;
        // Times and modes that differ from the source (a file changed since its import, a
        // directory whose entries changed) are set again, then checked like the rest.
        let mut fix = Vec::new();
        let total = found.files.len();
        for (done, file) in found.files.iter().enumerate() {
            if done % 100 == 0 {
                progress(done, total);
            }
            let absolute = self.job.source.join(file);
            let meta = fs::symlink_metadata(&absolute)?;
            let (mtime_ms, mode) = (mtime_ms(&meta)?, mode(&meta));
            let size = meta.len();
            let hash = sha256_file(&absolute)?;
            let recorded = self.job.files.get(file);
            if recorded.is_none_or(|rec| rec.size != size || rec.mtime_ms != mtime_ms || rec.hash != hash) {
                self.import_file(vault, file)?;
                self.save()?;
            }
            let id = vault.resolve(file)?;
            if sha256_reader(&mut vault.open_file(id)?)? != hash {
                return Err(Fail::Bad("imported file does not match the source"));
            }
            let listed = vault.stat(id)?;
            if listed.mode != Some(mode) || listed.mtime_ms != mtime_ms {
                fix.push(Attrs {
                    node: id,
                    mode: Some(mode),
                    mtime_ns: Some((mtime_ms).saturating_mul(1_000_000)),
                    atime_ns: None,
                    owner: None,
                });
            }
        }
        for link in &found.links {
            let id = vault.resolve(link)?;
            if vault.stat(id)?.kind != Kind::Symlink
                || vault.read_link(id)? != link_target(&self.job.source.join(link))?
            {
                return Err(Fail::Bad("imported symlink does not match the source"));
            }
            let mtime_ms = mtime_ms(&fs::symlink_metadata(self.job.source.join(link))?)?;
            if vault.stat(id)?.mtime_ms != mtime_ms {
                fix.push(Attrs {
                    node: id,
                    mode: None,
                    mtime_ns: Some((mtime_ms).saturating_mul(1_000_000)),
                    atime_ns: None,
                    owner: None,
                });
            }
        }
        for dir in &found.dirs {
            let id = vault.resolve(dir)?;
            let listed = vault.stat(id)?;
            if listed.kind != Kind::Dir {
                return Err(Fail::Bad("imported directory is not a directory"));
            }
            let meta = fs::symlink_metadata(self.job.source.join(dir))?;
            let (mtime_ms, mode) = (mtime_ms(&meta)?, mode(&meta));
            if listed.mode != Some(mode) || listed.mtime_ms != mtime_ms {
                fix.push(Attrs {
                    node: id,
                    mode: Some(mode),
                    mtime_ns: Some((mtime_ms).saturating_mul(1_000_000)),
                    atime_ns: None,
                    owner: None,
                });
            }
        }
        if !fix.is_empty() {
            vault.set_attrs(&fix)?;
        }
        // What the source lost since the import leaves the vault too, deepest first, so the
        // mount shows the directory as it is now rather than failing the mount check.
        let present: BTreeSet<&str> =
            found.files.iter().chain(&found.links).chain(&found.dirs).map(String::as_str).collect();
        let mut gone: Vec<String> = self
            .job
            .files
            .keys()
            .chain(self.job.links.keys())
            .chain(self.job.dirs.iter())
            .filter(|path| !present.contains(path.as_str()))
            .cloned()
            .collect();
        gone.sort_by(|a, b| b.matches('/').count().cmp(&a.matches('/').count()).then(b.cmp(a)));
        for path in gone {
            match vault.resolve(&path) {
                Ok(id) => match vault.remove(id) {
                    Ok(()) | Err(crymovault::Error::NotFound(_)) => {}
                    Err(error) => return Err(error.into()),
                },
                Err(crymovault::Error::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
            self.job.files.remove(&path);
            self.job.links.remove(&path);
            self.job.dirs.remove(&path);
            self.save()?;
        }
        self.transition(|job| job.phase = Phase::Verified)
    }

    // Publish a phase only after its record is durable. Retrying a failed save
    // on the same handle must still go through the same checks.
    fn transition(&mut self, update: impl FnOnce(&mut Job)) -> Result<(), Fail> {
        let previous = self.job.clone();
        update(&mut self.job);
        if let Err(error) = self.save() {
            self.job = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Moves the verified source aside exclusively and installs an empty mount point.
    pub fn switch(&mut self) -> Result<(), Fail> {
        if self.job.phase == Phase::Verified {
            let name = self
                .job
                .source
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(Fail::Bad("source directory has no name"))?;
            let backup = self.job.source.with_file_name(format!("{name}.crymo-backup-{}", Id::random().encode()));
            self.transition(|job| {
                job.backup = Some(backup);
                job.phase = Phase::Switching;
            })?;
        }
        if !matches!(self.job.phase, Phase::Switching | Phase::Switched) {
            return Err(Fail::Bad("migration is not verified"));
        }
        let source = &self.job.source;
        let backup = self.job.backup.as_ref().ok_or(Fail::Mismatch)?;
        if self.job.phase == Phase::Switching && identity(backup)?.is_none() && identity(source)? == self.job.original {
            move_directory(source, backup)?;
        }
        if identity(backup)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        if self.job.phase == Phase::Switched {
            if identity(source)? != self.job.placeholder || self.job.placeholder.is_none() {
                return Err(Fail::Mismatch);
            }
            return Ok(());
        }
        if identity(source)?.is_none() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o555).create(source)?;
        }
        if is_mount_point(source)?
            || fs::read_dir(source)?.next().is_some()
            || mode(&fs::metadata(source)?) & 0o222 != 0
        {
            return Err(Fail::Mismatch);
        }
        #[cfg(test)]
        faults::point("source")?;
        crate::sync_parent(source)?;
        let placeholder = identity(source)?.ok_or(Fail::Mismatch)?;
        self.transition(|job| {
            job.placeholder = Some(placeholder);
            job.phase = Phase::Switched;
        })
    }

    /// Compares every file of the backup with the same path under the mounted directory.
    /// A difference is [`Fail::Mismatch`]; a read error (for example the mount went away)
    /// is returned as is, so the caller can tell the two apart.
    pub fn verify_mount(&mut self) -> Result<(), Fail> {
        self.verify_mount_with(&mut |_, _| {})
    }

    /// [`Migrate::verify_mount`], reporting `(files compared, files)` as it goes.
    pub fn verify_mount_with(&mut self, progress: &mut dyn FnMut(usize, usize)) -> Result<(), Fail> {
        if self.job.phase != Phase::Switched {
            return Err(Fail::Bad("migration is not switched"));
        }
        if self.job.checked.is_some() {
            self.transition(|job| job.checked = None)?;
        }
        let backup = self.job.backup.as_ref().ok_or(Fail::Mismatch)?;
        if identity(backup)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        let checked = self.inspect_backup(false)?;
        let found = scan(backup)?;
        found.importable()?;
        if found.dirs.iter().cloned().collect::<BTreeSet<_>>() != self.job.dirs
            || found.files.len() != self.job.files.len()
            || found.files.iter().any(|file| !self.job.files.contains_key(file))
            || found.links.len() != self.job.links.len()
            || found.links.iter().any(|link| !self.job.links.contains_key(link))
        {
            return Err(Fail::Mismatch);
        }
        // Modes and modification times are compared too; times to the millisecond, as the
        // mount reports them.
        let same = |relative: &str| -> Result<bool, Fail> {
            let original = fs::symlink_metadata(backup.join(relative))?;
            let mounted = fs::symlink_metadata(self.job.source.join(relative))?;
            Ok(original.file_type() == mounted.file_type()
                && (original.file_type().is_symlink() || mode(&original) == mode(&mounted))
                && mtime_ms(&original)? == mtime_ms(&mounted)?)
        };
        let total = found.files.len();
        for (done, file) in found.files.iter().enumerate() {
            if done % 100 == 0 {
                progress(done, total);
            }
            let original = sha256_file(&backup.join(file))?;
            let mounted = sha256_file(&self.job.source.join(file))?;
            if original != mounted || self.job.files.get(file).is_none_or(|rec| rec.hash != original) || !same(file)? {
                return Err(Fail::Mismatch);
            }
        }
        for link in &found.links {
            if link_target(&backup.join(link))? != link_target(&self.job.source.join(link))? || !same(link)? {
                return Err(Fail::Mismatch);
            }
        }
        for dir in &found.dirs {
            if !same(dir)? {
                return Err(Fail::Mismatch);
            }
        }
        self.transition(|job| job.checked = Some(checked))
    }

    /// Delete only entries that still match the successful mount comparison.
    /// A partially cleaned tree may be resumed, never rolled back.
    pub fn discard_backup(&mut self) -> Result<(), Fail> {
        if !matches!(self.job.phase, Phase::Switched | Phase::Cleaning) || self.job.checked.is_none() {
            return Err(Fail::Bad("backup has no completed mount comparison"));
        }
        // An interrupted cleanup runs with the mount down. Only the recorded
        // placeholder may stand in for the verified mount on a retry.
        if !is_mount_point(&self.job.source)?
            && (self.job.placeholder.is_none() || identity(&self.job.source)? != self.job.placeholder)
        {
            return Err(Fail::Mismatch);
        }
        let backup = self.job.backup.clone().ok_or(Fail::Mismatch)?;
        if self.job.phase == Phase::Cleaning && identity(&backup)?.is_none() {
            return crate::sync_parent(&backup);
        }
        if identity(&backup)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        let open = crate::open_files(&backup)?;
        if !open.is_empty() {
            return Err(Fail::InUse(open));
        }
        self.inspect_backup(false)?;
        if self.job.phase == Phase::Switched {
            self.transition(|job| job.phase = Phase::Cleaning)?;
        }
        self.inspect_backup(true)?;
        if identity(&backup)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        fs::remove_dir(&backup)?;
        #[cfg(test)]
        faults::point("removed")?;
        crate::sync_parent(&backup)
    }

    /// Restore only the recorded original directory. A retry after the rename
    /// recognizes it even if the final job save failed.
    pub fn rollback(&mut self) -> Result<(), Fail> {
        if self.job.phase == Phase::Cleaning {
            return Err(Fail::Bad("backup cleanup has started"));
        }
        let source = &self.job.source;
        if is_mount_point(source)? {
            return Err(Fail::Bad("unmount before rolling back"));
        }
        if let Some(backup) = &self.job.backup
            && let Some(id) = identity(backup)?
        {
            if Some(id) != self.job.original {
                return Err(Fail::Mismatch);
            }
            if let Some(id) = identity(source)? {
                if self.job.placeholder != Some(id) {
                    return Err(Fail::Mismatch);
                }
                fs::remove_dir(source)?;
                #[cfg(test)]
                faults::point("placeholder_removed")?;
            }
            move_directory(backup, source)?;
        }
        if identity(source)? != self.job.original {
            return Err(Fail::Mismatch);
        }
        #[cfg(test)]
        faults::point("source")?;
        crate::sync_parent(source)?;
        if self.job.backup.is_none() {
            return Ok(());
        }
        self.transition(|job| {
            job.phase = Phase::Verified;
            job.backup = None;
            job.placeholder = None;
            job.checked = None;
        })
    }

    /// The source directory's canonical path: after [`Migrate::switch`], the empty directory
    /// to mount at.
    pub fn mount_point(&self) -> &Path {
        &self.job.source
    }

    fn import_file(&mut self, vault: &mut Vault, relative: &str) -> Result<(), Fail> {
        let meta = fs::symlink_metadata(self.job.source.join(relative))?;
        self.import_batch(vault, &[relative], &[meta])
    }

    /// Uploads files, from any directories, in one `put_files_at` call. Each hash covers the
    /// bytes that were uploaded, read once.
    fn import_batch(&mut self, vault: &mut Vault, files: &[&str], metas: &[fs::Metadata]) -> Result<(), Fail> {
        let hashers: Vec<Arc<Mutex<Sha256>>> = files.iter().map(|_| Arc::new(Mutex::new(Sha256::new()))).collect();
        let mut parents: BTreeMap<&str, Id> = BTreeMap::new();
        let mut uploads = Vec::with_capacity(files.len());
        for ((file, meta), hasher) in files.iter().zip(metas).zip(&hashers) {
            let dir = parent(file);
            let parent_id = match parents.get(dir) {
                Some(id) => *id,
                None => {
                    let id = parent_id(vault, dir)?;
                    parents.insert(dir, id);
                    id
                }
            };
            uploads.push((
                parent_id,
                Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: name(file).to_string(),
                    size: meta.len(),
                    reader: Box::new(Tee {
                        path: self.job.source.join(file),
                        file: None,
                        remaining: meta.len(),
                        hasher: hasher.clone(),
                    }),
                },
            ));
        }
        vault.put_files_at(uploads)?;
        for ((file, meta), hasher) in files.iter().zip(metas).zip(hashers) {
            let hash = hasher.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone().finalize().into();
            let rec = FileRec { size: meta.len(), mtime_ms: mtime_ms(meta)?, hash, mode: mode(meta) };
            self.job.files.insert(file.to_string(), rec);
        }
        Ok(())
    }

    fn save(&self) -> Result<(), Fail> {
        let path = self.work.join(JOB);
        let temporary = self.work.join("migrate.cbor.tmp");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = File::options().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
            ciborium::into_writer(&self.job, &mut file)
                .map_err(|_| Fail::Bad("migration state could not be written"))?;
            #[cfg(test)]
            faults::point("temporary")?;
            file.sync_all()?;
        }
        fs::rename(temporary, path)?;
        // The rename is durable only once the directory is.
        #[cfg(test)]
        faults::point("job")?;
        File::open(&self.work)?.sync_all()?;
        Ok(())
    }
}

/// Opens the file on first read and closes it after `remaining` bytes, so a batch of a
/// thousand files does not hold a thousand descriptors.
struct Tee {
    path: PathBuf,
    file: Option<File>,
    remaining: u64,
    hasher: Arc<Mutex<Sha256>>,
}

impl Read for Tee {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        if self.file.is_none() {
            self.file = Some(File::open(&self.path)?);
        }
        let want = buffer.len().min(self.remaining.min(usize::MAX as u64) as usize);
        let read = self.file.as_mut().map_or(Ok(0), |file| file.read(&mut buffer[..want]))?;
        self.hasher.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).update(&buffer[..read]);
        self.remaining -= read as u64;
        if read == 0 || self.remaining == 0 {
            self.file = None;
        }
        Ok(read)
    }
}

/// What a directory holds before anything is created for it: regular file bytes and count.
/// Items that cannot be imported are [`Fail::Unsupported`], names that would collide in the
/// vault [`Fail::NameClash`].
pub fn survey(root: &Path) -> Result<(u64, usize), Fail> {
    let found = scan(root)?;
    found.importable()?;
    let mut bytes = 0u64;
    for file in &found.files {
        bytes += fs::symlink_metadata(root.join(file))?.len();
    }
    Ok((bytes, found.files.len()))
}

/// Files with more than one link: each path is imported as a file of its own.
pub fn hard_links(root: &Path) -> Result<Vec<String>, Fail> {
    use std::os::unix::fs::MetadataExt;
    let mut found = Vec::new();
    for file in scan(root)?.files {
        if fs::symlink_metadata(root.join(&file))?.nlink() > 1 {
            found.push(file);
        }
    }
    Ok(found)
}

struct Scan {
    files: Vec<String>,
    dirs: Vec<String>,
    links: Vec<String>,
    specials: Vec<String>,
    /// Names in one directory that differ only in Unicode normalization: the vault keeps names
    /// in NFC, where they would be one entry.
    clashes: Vec<String>,
}

impl Scan {
    fn importable(&self) -> Result<(), Fail> {
        if !self.specials.is_empty() {
            return Err(Fail::Unsupported(self.specials.clone()));
        }
        if !self.clashes.is_empty() {
            return Err(Fail::NameClash(self.clashes.clone()));
        }
        Ok(())
    }
}

fn scan(root: &Path) -> Result<Scan, Fail> {
    let mut found =
        Scan { files: Vec::new(), dirs: Vec::new(), links: Vec::new(), specials: Vec::new(), clashes: Vec::new() };
    fn walk(root: &Path, relative: &str, found: &mut Scan) -> Result<(), Fail> {
        let mut entries: Vec<_> = fs::read_dir(root.join(relative))?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for entry in entries {
            let name = entry.file_name();
            let name = name.to_str().ok_or(Fail::Bad("file name is not valid"))?;
            if name.contains('/') || name == "." || name == ".." {
                return Err(Fail::Bad("file name is not valid"));
            }
            // Finder's .DS_Store never enters the vault (see `clean`); AppleDouble sidecars
            // (`._name`) carry extended attributes and are imported with their files.
            if name == ".DS_Store" && entry.file_type()?.is_file() {
                continue;
            }
            let relative = if relative.is_empty() { name.to_string() } else { format!("{relative}/{name}") };
            if name == ".DS_Store" {
                found.specials.push(relative);
                continue;
            }
            if let Some(first) = clash(&mut seen, name, &relative) {
                found.clashes.extend([first, relative]);
                continue;
            }
            let meta = fs::symlink_metadata(entry.path())?;
            let kind = meta.file_type();
            if kind.is_symlink() {
                // A target the vault cannot hold (not UTF-8, too long) is listed, not dropped.
                if link_target(&entry.path()).is_ok() {
                    found.links.push(relative);
                } else {
                    found.specials.push(relative);
                }
            } else if kind.is_fifo() || kind.is_socket() || kind.is_block_device() || kind.is_char_device() {
                found.specials.push(relative);
            } else if kind.is_dir() {
                found.dirs.push(relative.clone());
                walk(root, &relative, found)?;
            } else if kind.is_file() {
                found.files.push(relative);
            } else {
                found.specials.push(relative);
            }
        }
        Ok(())
    }
    walk(root, "", &mut found)?;
    Ok(found)
}

/// Records `name` (at `relative`) among the names already seen in its directory; returns the
/// earlier path when both are the same name in NFC. APFS never holds such a pair, other file
/// systems a protected directory can live on do.
pub(crate) fn clash(seen: &mut BTreeMap<String, String>, name: &str, relative: &str) -> Option<String> {
    seen.insert(name.nfc().collect(), relative.to_string())
}

fn parent_id(vault: &Vault, path: &str) -> Result<Id, Fail> {
    if path.is_empty() { Ok(Id::ROOT) } else { Ok(vault.resolve(path)?) }
}

/// A symlink's target as the vault stores it.
fn link_target(path: &Path) -> Result<String, Fail> {
    let target = fs::read_link(path)?;
    let target = target.to_str().ok_or(Fail::Bad("symlink target is not UTF-8"))?;
    if target.is_empty() || target.len() > crymovault::MAX_LINK {
        return Err(Fail::Bad("symlink target is too long"));
    }
    Ok(target.to_string())
}

fn mode(meta: &fs::Metadata) -> u16 {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & u32::from(crymovault::MAX_MODE)) as u16
}

fn mtime_ms(meta: &std::fs::Metadata) -> Result<u64, Fail> {
    let modified = meta.modified()?;
    Ok(modified.duration_since(UNIX_EPOCH).map(|duration| duration.as_millis() as u64).unwrap_or(0))
}

fn sha256_file(path: &Path) -> Result<[u8; 32], Fail> {
    sha256_reader(&mut File::open(path)?)
}

pub(crate) fn sha256_reader(reader: &mut impl Read) -> Result<[u8; 32], Fail> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

/// Whether `path` is the root of a mounted filesystem, that is, on another device than its
/// parent. A missing path or parent is `false`; any other failure to stat is [`Fail::Io`], so
/// a mount whose server is slow to answer does not pass for unmounted.
pub fn is_mount_point(path: &Path) -> Result<bool, Fail> {
    // Only a missing path is "not a mount point": `Path::exists` is false on any error, so a
    // mount whose server is slow to answer would look unmounted.
    let missing = |path: &Path| match std::fs::metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(Fail::from(error)),
    };
    if missing(path)? {
        return Ok(false);
    }
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    if missing(parent)? {
        return Ok(false);
    }
    let here = rustix::fs::stat(path).map_err(std::io::Error::from)?;
    let above = rustix::fs::stat(parent).map_err(std::io::Error::from)?;
    Ok(here.st_dev != above.st_dev)
}

// Walk from a pinned directory. Never follow a substituted parent or recursively
// remove a directory just because it has the expected name.
impl Migrate {
    fn inspect_backup(&self, delete: bool) -> Result<BTreeMap<String, Stamp>, Fail> {
        let path = self.job.backup.as_ref().ok_or(Fail::Mismatch)?;
        let root = File::options().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
        let meta = root.metadata()?;
        if Some((meta.dev(), meta.ino())) != self.job.original {
            return Err(Fail::Mismatch);
        }
        let mut seen = BTreeMap::new();
        self.walk_backup(&root, "", delete, &mut seen)?;
        if self.job.phase != Phase::Cleaning
            && (self
                .job
                .files
                .keys()
                .chain(self.job.links.keys())
                .chain(&self.job.dirs)
                .any(|name| !seen.contains_key(name))
                || self.job.checked.as_ref().is_some_and(|old| old != &seen))
        {
            return Err(Fail::Mismatch);
        }
        Ok(seen)
    }

    fn walk_backup(
        &self,
        dir: &File,
        prefix: &str,
        delete: bool,
        seen: &mut BTreeMap<String, Stamp>,
    ) -> Result<(), Fail> {
        use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, readlinkat, statat, unlinkat};
        if delete {
            let mut permissions = dir.metadata()?.permissions();
            if permissions.mode() & 0o700 != 0o700 {
                permissions.set_mode(permissions.mode() | 0o700);
                dir.set_permissions(permissions)?;
            }
        }
        for item in Dir::read_from(dir)? {
            let item = item?;
            let name = item.file_name().to_str().map_err(|_| Fail::Mismatch)?;
            if matches!(name, "." | "..") {
                continue;
            }
            let path = crate::join(prefix, name);
            let stat = || statat(dir, name, AtFlags::SYMLINK_NOFOLLOW);
            let m = stat()?;
            let kind = FileType::from_raw_mode(m.st_mode);
            let stamp = Stamp {
                id: (m.st_dev as u64, m.st_ino),
                mode: u32::from(m.st_mode),
                modified: (m.st_mtime, m.st_mtime_nsec),
            };
            if let Some(old) = &self.job.checked {
                let expected = old.get(&path).ok_or(Fail::Mismatch)?;
                if expected.id != stamp.id
                    || (expected != &stamp && !(kind == FileType::Directory && self.job.phase == Phase::Cleaning))
                {
                    return Err(Fail::Mismatch);
                }
            }
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            match kind {
                FileType::Directory if self.job.dirs.contains(&path) => {
                    let child = File::from(openat(dir, name, flags | OFlags::DIRECTORY, Mode::empty())?);
                    let meta = child.metadata()?;
                    if (meta.dev(), meta.ino()) != stamp.id {
                        return Err(Fail::Mismatch);
                    }
                    self.walk_backup(&child, &path, delete, seen)?;
                }
                FileType::RegularFile if name == ".DS_Store" => {}
                FileType::RegularFile => {
                    let rec = self.job.files.get(&path).ok_or(Fail::Mismatch)?;
                    if self.job.checked.is_some() {
                        let mut file = File::from(openat(dir, name, flags, Mode::empty())?);
                        let meta = file.metadata()?;
                        if !meta.is_file()
                            || (meta.dev(), meta.ino()) != stamp.id
                            || meta.len() != rec.size
                            || sha256_reader(&mut file)? != rec.hash
                        {
                            return Err(Fail::Mismatch);
                        }
                    }
                }
                FileType::Symlink => {
                    if readlinkat(dir, name, Vec::new())?.as_bytes()
                        != self.job.links.get(&path).ok_or(Fail::Mismatch)?.as_bytes()
                    {
                        return Err(Fail::Mismatch);
                    }
                }
                _ => return Err(Fail::Mismatch),
            }
            if delete {
                #[cfg(test)]
                faults::point("pre_unlink")?;
                let after = stat()?;
                if (after.st_dev, after.st_ino) != (m.st_dev, m.st_ino)
                    || (kind != FileType::Directory
                        && (after.st_mtime, after.st_mtime_nsec, after.st_size)
                            != (m.st_mtime, m.st_mtime_nsec, m.st_size))
                {
                    return Err(Fail::Mismatch);
                }
                unlinkat(dir, name, if kind == FileType::Directory { AtFlags::REMOVEDIR } else { AtFlags::empty() })?;
                #[cfg(test)]
                faults::point("unlinked")?;
            }
            seen.insert(path, stamp);
        }
        if delete {
            #[cfg(test)]
            faults::point("directory")?;
            dir.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{fake_mount, with_switched_backup};

    #[test]
    fn cleanup_resumes_only_with_verified_entries() {
        with_switched_backup(|job, source, backup, work, vault| {
            fake_mount(backup, source);
            job.verify_mount().unwrap();
            job.transition(|job| job.phase = Phase::Cleaning).unwrap();
            fs::remove_file(backup.join("original")).unwrap();
            fs::write(backup.join("new"), b"new").unwrap();
            let mut reopened = Migrate::open(work, vault).unwrap();
            assert!(reopened.discard_backup().is_err());
            assert_eq!(fs::read(backup.join("new")).unwrap(), b"new");
            fs::remove_file(backup.join("new")).unwrap();
            reopened.discard_backup().unwrap();
            assert!(!backup.exists());
        });
    }

    #[test]
    fn resumed_cleanup_refuses_a_substitute_mount_point() {
        with_switched_backup(|job, source, backup, work, vault| {
            fake_mount(backup, source);
            job.verify_mount().unwrap();
            job.transition(|job| job.phase = Phase::Cleaning).unwrap();
            fs::rename(source, source.with_extension("saved")).unwrap();
            fs::create_dir(source).unwrap();
            assert!(matches!(Migrate::open(work, vault).unwrap().discard_backup(), Err(Fail::Mismatch)));
            assert_eq!(fs::read(backup.join("original")).unwrap(), b"one");
        });
    }

    #[test]
    fn missing_original_identity_cannot_authorize_deletion() {
        with_switched_backup(|job, _, backup, work, vault| {
            assert_eq!(job.job.version, 1);
            job.job.original = None;
            job.save().unwrap();
            assert!(Migrate::open(work, vault).is_err());
            assert!(backup.join("original").exists());
        });
    }
}
