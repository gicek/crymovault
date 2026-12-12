//! `crymomount protect` / `unprotect`: the user names a directory; the vault, its state and the
//! migration work live in fixed places, recorded in a registry (one-step protect in
//! docs/MOUNT.md).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crymovault::{Kind, ObjectVerifier};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Fail, Session, Special, is_mount_point, join, remove_if_present, survey, sync_directory, sync_parent, write_atomic,
};

const REGISTRY: &str = "mounts.cbor";
const REGISTRY_LOCK: &str = "mounts.lock";
/// Bytes read from the vault per call while exporting.
const EXPORT_CHUNK: u64 = 1 << 20;

/// Where CrymoMount keeps its files, rooted at the user's home directory.
#[derive(Clone)]
pub struct Home {
    root: PathBuf,
}

impl Home {
    /// A home rooted at `root` (tests use a temporary directory).
    pub fn new(root: impl Into<PathBuf>) -> Home {
        Home { root: root.into() }
    }

    /// The home from `$HOME`, or the current directory when it is not set.
    pub fn from_env() -> Home {
        Home::new(std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")))
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `~/.crymovault`: device state, page cache, write cache, migration work, the registry.
    pub fn state_dir(&self) -> PathBuf {
        self.root.join(".crymovault")
    }

    /// Parent of vaults that `protect` creates when no location is given.
    pub fn default_vaults(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.root.join("Library/Application Support/CrymoVault/Vaults")
        } else {
            let data = std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| self.root.join(".local/share"));
            data.join("crymovault/vaults")
        }
    }

    /// `~/.crymovault/<vault_id>.cbor`: this device's state file for the vault.
    pub fn state(&self, vault_id: &str) -> PathBuf {
        self.state_dir().join(format!("{vault_id}.cbor"))
    }

    /// `~/.crymovault/<vault_id>.mount`: the write cache directory ([`Session`]).
    pub fn cache(&self, vault_id: &str) -> PathBuf {
        self.state_dir().join(format!("{vault_id}.mount"))
    }

    /// `~/.crymovault/<vault_id>.pages`: the page cache directory.
    pub fn pages(&self, vault_id: &str) -> PathBuf {
        self.state_dir().join(format!("{vault_id}.pages"))
    }

    /// `~/.crymovault/<vault_id>.migrate`: the migration work directory ([`crate::Migrate`]).
    pub fn work(&self, vault_id: &str) -> PathBuf {
        self.state_dir().join(format!("{vault_id}.migrate"))
    }
}

/// Progress of one protected directory.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Stage {
    /// The vault path is chosen; the vault may be half created.
    Creating,
    /// The vault exists; the recovery key was not confirmed yet. The key cannot be shown
    /// again, so a resume deletes this vault and creates a new one.
    KeyPending,
    /// Recovery key confirmed; the initial header may already be visible.
    Publishing,
    /// Import, verify, switch, mount and compare. Abandoning puts the backup back.
    Migrating,
    /// The mount matched; the plaintext backup is being deleted. No way back from here.
    Cleaning,
    /// The directory is the mount point of its vault and the backup is gone: the steady
    /// state between protect and unprotect.
    Protected,
    /// `unprotect` is writing the export directory; the vault is untouched.
    Exporting,
    /// The export was verified; it is being moved into place, then the vault is deleted.
    Swapped,
}

impl Stage {
    /// Whether a protect is under way (any stage before [`Stage::Protected`]): the next
    /// `protect` of the directory resumes it.
    pub fn protecting(self) -> bool {
        matches!(self, Stage::Creating | Stage::KeyPending | Stage::Publishing | Stage::Migrating | Stage::Cleaning)
    }

    /// Whether an unprotect is under way ([`Stage::Exporting`] or [`Stage::Swapped`]): the
    /// next `unprotect` of the directory resumes it.
    pub fn unprotecting(self) -> bool {
        matches!(self, Stage::Exporting | Stage::Swapped)
    }
}

/// The registry's record of one protected directory: where its vault is, how far protect or
/// unprotect got, and what a resume needs. [`Registry`] keys it by the directory's path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    /// The vault directory.
    pub vault: PathBuf,
    /// The vault's id, which names its files under [`Home`]; `None` until the vault is
    /// created.
    pub vault_id: Option<String>,
    /// The vault directory is not filled by a sync client.
    pub not_synced: bool,
    /// Created by this version in the default local vault directory.
    #[serde(default)]
    pub managed: bool,
    /// The directory was empty: nothing to import and no backup.
    pub empty: bool,
    /// How far protect or unprotect got.
    pub stage: Stage,
    /// Where unprotect stages the export before moving it into place; `None` when no export
    /// is under way.
    pub export: Option<PathBuf>,
    /// Writer heads during backup cleanup or staged export. A changed view
    /// prevents the interrupted operation from resuming against another revision.
    #[serde(default)]
    pub export_heads: Option<Vec<(crymovault::Id, crymovault::PageRef)>>,
    /// Identity of a local vault to be retired once the final export is durable.
    #[serde(default)]
    pub retiring: Option<Retirement>,
    /// The directory's own permission bits before protect, restored by unprotect. While
    /// nothing is mounted the directory is read-only ([`guard`]).
    #[serde(default = "default_dir_mode")]
    pub dir_mode: u32,
}

/// The identity of a local vault that unprotect retires, saved in the registry before the
/// vault directory is renamed aside, so a resume deletes only that directory and only while
/// the export it was taken from is still intact.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Retirement {
    /// Device and inode number of the vault directory.
    pub source: (u64, u64),
    /// SHA-256 over the export ([`export_digest`]); a resume computes it again from the
    /// directory and stops with [`Fail::Mismatch`] when it differs.
    pub export_digest: [u8; 32],
}

fn default_dir_mode() -> u32 {
    0o755
}

/// Holds `~/.crymovault/dir-<hash>.lock` for one protected directory while protect or unprotect
/// works on it, so two of them on the same directory never interleave (one would
/// create a second vault, or pull the backup away under the other). The file stays locked
/// as long as the returned handle lives; a second process fails at once.
pub fn hold(home: &Home, dir: &Path) -> Result<File, Fail> {
    private_dir(&home.state_dir())?;
    let digest = Sha256::digest(dir.as_os_str().as_encoded_bytes());
    let name = format!("dir-{}.lock", digest[..8].iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    let file = File::options().create(true).truncate(false).write(true).open(home.state_dir().join(name))?;
    file.try_lock().map_err(|_| Fail::Bad("another CrymoMount process is working on this directory"))?;
    Ok(file)
}

/// Whether what is mounted at `path` is CrymoMount's own: NFS from `localhost:/<token>/<name>`
/// ([`crate::nfs::is_own_source`]). Only such a mount may be forced off a protected directory;
/// anything else there, another local NFS export included, is not ours.
pub fn is_own_mount(path: &Path) -> Result<bool, Fail> {
    let stat = rustix::fs::statfs(path).map_err(std::io::Error::from)?;
    let text = |bytes: &[std::ffi::c_char]| {
        let bytes: Vec<u8> = bytes.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let kind = text(&stat.f_fstypename);
    let from = text(&stat.f_mntfromname);
    Ok(kind == "nfs" && crate::nfs::is_own_source(&from))
}

/// Makes the unmounted directory read-only (`0555`): a program that starts before the mount
/// gets "permission denied" instead of writing plaintext where the vault belongs. The mount
/// itself covers it.
pub fn guard(dir: &Path) -> Result<(), Fail> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o555))?;
    Ok(())
}

/// Undoes [`guard`]: sets the directory's permission bits to `mode & 0o7777` (the bits
/// [`Entry::dir_mode`] kept) when the directory goes back to the user.
pub fn unguard(dir: &Path, mode: u32) -> Result<(), Fail> {
    fs::set_permissions(dir, fs::Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
struct Map {
    version: u32,
    dirs: BTreeMap<PathBuf, Entry>,
}

/// `~/.crymovault/mounts.cbor`. Every change re-reads the file under an exclusive lock and replaces
/// it whole. Holds paths and progress only, no keys.
pub struct Registry;

impl Registry {
    /// The entry for `dir`; `None` when the directory is not registered.
    pub fn get(home: &Home, dir: &Path) -> Result<Option<Entry>, Fail> {
        Self::with(home, |map| Ok(map.dirs.get(dir).cloned()))
    }

    /// Every registered directory with its entry, in path order.
    pub fn all(home: &Home) -> Result<Vec<(PathBuf, Entry)>, Fail> {
        Self::with(home, |map| Ok(map.dirs.iter().map(|(dir, entry)| (dir.clone(), entry.clone())).collect()))
    }

    /// Adds or replaces the entry for `dir`, durably.
    pub fn set(home: &Home, dir: &Path, entry: &Entry) -> Result<(), Fail> {
        Self::change(home, |map| {
            map.dirs.insert(dir.to_path_buf(), entry.clone());
            Ok(())
        })
    }

    /// Removes the entry for `dir`, durably; no error when there is none.
    pub fn remove(home: &Home, dir: &Path) -> Result<(), Fail> {
        Self::change(home, |map| {
            map.dirs.remove(dir);
            Ok(())
        })
    }

    fn with<T>(home: &Home, body: impl FnOnce(&Map) -> Result<T, Fail>) -> Result<T, Fail> {
        let _lock = Self::lock(home)?;
        body(&Self::load(home)?)
    }

    fn change(home: &Home, body: impl FnOnce(&mut Map) -> Result<(), Fail>) -> Result<(), Fail> {
        let _lock = Self::lock(home)?;
        let mut map = Self::load(home)?;
        body(&mut map)?;
        map.version = 1;
        let mut bytes = Vec::new();
        ciborium::into_writer(&map, &mut bytes).map_err(|_| Fail::Bad("the registry could not be written"))?;
        write_atomic(&home.state_dir().join(REGISTRY), &bytes)?;
        sync_directory(&home.state_dir())
    }

    fn lock(home: &Home) -> Result<File, Fail> {
        private_dir(&home.state_dir())?;
        let file =
            File::options().create(true).truncate(false).write(true).open(home.state_dir().join(REGISTRY_LOCK))?;
        file.lock()?;
        Ok(file)
    }

    fn load(home: &Home) -> Result<Map, Fail> {
        let path = home.state_dir().join(REGISTRY);
        match File::open(&path) {
            Ok(file) => {
                let map: Map = ciborium::from_reader(file).map_err(|_| Fail::Bad("the registry could not be read"))?;
                if map.version != 1 {
                    return Err(Fail::Bad("the registry is from another version"));
                }
                Ok(map)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Map { version: 1, ..Map::default() }),
            Err(error) => Err(error.into()),
        }
    }
}

/// Checks that need nothing created: run before a vault exists, and again on resume.
/// `target` is canonical. Open files are checked separately ([`open_files`]).
pub fn preflight(home: &Home, target: &Path, vault_parent: &Path) -> Result<(), Fail> {
    if !target.is_dir() {
        return Err(Fail::Bad("the directory does not exist"));
    }
    let home_root = resolved(home.root());
    if target.parent().is_none() || target == home_root {
        return Err(Fail::Bad("the home folder and / cannot be protected"));
    }
    if is_mount_point(target)? {
        return Err(Fail::Bad("the directory is a mount point"));
    }
    if overlaps(target, &resolved(&home.state_dir())) {
        return Err(Fail::Bad("the directory overlaps ~/.crymovault"));
    }
    if overlaps(target, &resolved(vault_parent)) {
        return Err(Fail::Bad("the vault location must be outside the directory"));
    }
    for (dir, _) in Registry::all(home)? {
        if dir != target && overlaps(target, &dir) {
            return Err(Fail::Bad("the directory overlaps another protected directory"));
        }
    }
    let (bytes, _) = survey(target)?;
    // Blocks are padded and every commit adds pages; 10 % plus 64 MiB covers both.
    let needed = bytes + bytes / 10 + (64 << 20);
    if free_space(vault_parent)? < needed {
        return Err(Fail::Bad("not enough free space at the vault location"));
    }
    Ok(())
}

/// A system tool by its usual absolute path, so a `PATH` entry of the same name is not what
/// runs; the bare name when none of the usual places has it.
pub fn tool(name: &str) -> PathBuf {
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

/// A vault id from the registry or a state file name, as text, checked to be one before it
/// is used in a path under `~/.crymovault`.
pub fn checked_id(id: &str) -> Result<&str, Fail> {
    match crymovault::Id::decode(id) {
        Some(_) => Ok(id),
        None => Err(Fail::Bad("the registry holds a vault id that is not valid")),
    }
}

/// Programs with a file open under `dir`, as `command (pid N): path`. Empty when none.
pub fn open_files(dir: &Path) -> Result<Vec<String>, Fail> {
    let output = std::process::Command::new(tool("lsof"))
        .env_remove("CMV_PASSWORD")
        .arg("-Fpcn")
        .arg("+D")
        .arg(dir)
        .output()
        .map_err(|_| Fail::Bad("cannot check for open files (lsof)"))?;
    // lsof exits 1 for an empty selection as well as for scan errors.
    if !output.stderr.is_empty()
        || !(output.status.success() || output.status.code() == Some(1) && output.stdout.is_empty())
    {
        return Err(Fail::Bad("open-file scan incomplete (lsof)"));
    }
    let me = std::process::id().to_string();
    let mut found = Vec::new();
    let (mut pid, mut command) = (String::new(), String::new());
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let (tag, value) = line.split_at(line.len().min(1));
        match tag {
            "p" => pid = value.to_string(),
            "c" => command = value.to_string(),
            "n" if pid != me => found.push(format!("{command} (pid {pid}): {value}")),
            _ => {}
        }
    }
    Ok(found)
}

/// Deletes a directory tree the caller owns in full. Migration backups require
/// checked, per-entry cleanup instead. Directories inside it that lost their owner write
/// bit (a source tree with `0555` directories) get it back first, so `remove_dir_all` does not
/// stop halfway and leave protect or unprotect stuck. A symlink is removed, not followed. The
/// error names the tree's top and how much is left, not the item that refused.
pub fn remove_tree(root: &Path) -> Result<(), Fail> {
    let failed = |error: std::io::Error| Fail::Remove { top: root.to_path_buf(), left: items_under(root), error };
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed(error)),
    };
    if meta.is_dir() {
        writable_dirs(root).and_then(|()| fs::remove_dir_all(root)).map_err(failed)
    } else {
        fs::remove_file(root).map_err(failed)
    }
}

/// Gives every directory under `dir` (and `dir`) its owner `rwx` bits, top down, so each can
/// be listed and emptied.
fn writable_dirs(dir: &Path) -> std::io::Result<()> {
    let mode = fs::symlink_metadata(dir)?.permissions().mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700))?;
    }
    for item in fs::read_dir(dir)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            writable_dirs(&item.path())?;
        }
    }
    Ok(())
}

/// How many entries are under `root` (itself not counted; what cannot be read counts as
/// nothing), for the count a failed deletion reports.
fn items_under(root: &Path) -> usize {
    let Ok(items) = fs::read_dir(root) else { return 0 };
    items
        .flatten()
        .map(|item| 1 + if item.file_type().is_ok_and(|kind| kind.is_dir()) { items_under(&item.path()) } else { 0 })
        .sum()
}

const FOREIGN_VAULT: Fail = Fail::Bad("the vault directory contains unrecognized data; nothing may be discarded");

fn canonical_id(name: &str) -> bool {
    name.len() == 26 && crymovault::Id::decode(name).is_some_and(|id| id.encode() == name)
}

fn control_name(name: &str) -> bool {
    fn hex(s: &str, len: usize) -> bool {
        s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    let mut parts = name.split('.');
    if !hex(parts.next().unwrap_or(""), 16) {
        return false;
    }
    match (parts.next(), parts.next(), parts.next()) {
        (None | Some("plan" | "done"), None, None) => true,
        (Some(plan), Some(chunk), None) => canonical_id(plan) && chunk.strip_prefix('d').is_some_and(|s| hex(s, 8)),
        _ => false,
    }
}

/// Only descend into the canonical object layout. A second walk unlinks individual
/// recognized files and empty directories, so a new unrelated entry never rides along
/// in a recursive removal. Leave the header until last to make cleanup restartable.
fn walk_vault(dir: &File, prefix: &str, delete: bool, verifier: &ObjectVerifier) -> Result<(), Fail> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat, unlinkat};
    for item in Dir::read_from(dir)? {
        let item = item?;
        let name = item.file_name().to_str().map_err(|_| FOREIGN_VAULT)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let kind = FileType::from_raw_mode(statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
        let owned = match (prefix, kind) {
            ("", FileType::RegularFile) => {
                matches!(name, crymovault::header::FILE_NAME | crymovault::header::BACKUP_NAME)
            }
            ("", FileType::Directory) => matches!(name, "b" | "o" | "c" | "g"),
            ("o" | "b", FileType::Directory) => {
                name.len() == 2 && name.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            }
            ("c", FileType::RegularFile) => canonical_id(name),
            ("g", FileType::RegularFile) => control_name(name),
            (shard, FileType::RegularFile) => {
                shard.split_once('/').is_some_and(|(_, prefix)| name.starts_with(prefix) && canonical_id(name))
            }
            _ => false,
        };
        if !owned {
            return Err(FOREIGN_VAULT);
        }
        if kind == FileType::Directory {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let child = File::from(openat(dir, name, flags, Mode::empty())?);
            let next = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
            walk_vault(&child, &next, delete, verifier)?;
            if delete {
                unlinkat(dir, name, AtFlags::REMOVEDIR)?;
            }
        } else {
            let file =
                File::from(openat(dir, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK, Mode::empty())?);
            if !file.metadata()?.is_file() {
                return Err(FOREIGN_VAULT);
            }
            let mut bytes = Vec::new();
            let max = crymovault::block::BLOCK_SIZE;
            file.take(max as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > max {
                return Err(FOREIGN_VAULT);
            }
            let path = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
            verifier.verify(&path, &bytes)?;
            if delete && path != crymovault::header::FILE_NAME {
                unlinkat(dir, name, AtFlags::empty())?;
            }
        }
    }
    Ok(())
}

fn open_vault_dir(path: &Path) -> Result<Option<File>, Fail> {
    match File::options().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path) {
        Ok(dir) => Ok(Some(dir)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn validate_owned_dir(entry: &Entry, dir: &File, verifier: &ObjectVerifier) -> Result<(), Fail> {
    use rustix::fs::{AtFlags, FileType, statat};
    let id = verifier.vault_id().encode();
    if entry.vault_id.as_ref() != Some(&id) {
        return Err(FOREIGN_VAULT);
    }
    let head = statat(dir, crymovault::header::FILE_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(head.st_mode) != FileType::RegularFile {
        return Err(FOREIGN_VAULT);
    }
    walk_vault(dir, "", false, verifier)
}

/// Checks the recorded vault identity and the entire object tree before retirement.
pub fn validate_vault_for_discard(entry: &Entry, path: &Path, verifier: &ObjectVerifier) -> Result<(), Fail> {
    let dir = open_vault_dir(path)?.ok_or(FOREIGN_VAULT)?;
    validate_owned_dir(entry, &dir, verifier)
}

fn discard_objects(entry: &Entry, path: &Path, verifier: Option<&ObjectVerifier>) -> Result<(), Fail> {
    use rustix::fs::{AtFlags, Dir, unlinkat};
    let Some(dir) = open_vault_dir(path)? else { return Ok(()) };
    // An empty directory can remain after removing the header but before removing the root.
    let nonempty = Dir::read_from(&dir)?
        .try_fold(false, |any, entry| entry.map(|item| any || !matches!(item.file_name().to_bytes(), b"." | b"..")))?;
    if nonempty {
        let verifier = verifier.ok_or(FOREIGN_VAULT)?;
        validate_owned_dir(entry, &dir, verifier)?;
        walk_vault(&dir, "", true, verifier)?;
        dir.sync_all()?;
        unlinkat(&dir, crymovault::header::FILE_NAME, AtFlags::empty())?;
        dir.sync_all()?;
    }
    let here = dir.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if (here.dev(), here.ino()) != (current.dev(), current.ino()) {
        return Err(FOREIGN_VAULT);
    }
    fs::remove_dir(path)?;
    sync_parent(path)
}

/// Clears local state under the caller's writer lock. The lock inode is stable across
/// deletion and recreation of a state file; unlinking it would allow a second writer.
fn discard_local(home: &Home, entry: &Entry) -> Result<(), Fail> {
    if let Some(id) = &entry.vault_id {
        let id = checked_id(id)?;
        remove_if_present(&home.state(id))?;
        for dir in [home.pages(id), home.cache(id), home.work(id)] {
            remove_tree(&dir)?;
        }
    }
    Ok(())
}

/// Abandons a protect attempt. A nonempty tree requires a matching registered vault ID.
pub fn discard(home: &Home, entry: &Entry, verifier: Option<&ObjectVerifier>) -> Result<(), Fail> {
    let _lock = entry
        .vault_id
        .as_deref()
        .map(|id| {
            let id = checked_id(id)?;
            Ok::<_, Fail>(crymovault::lock_state(&home.state(id))?)
        })
        .transpose()?;
    let _lease = if entry.vault.try_exists()? {
        Some(crymovault::LocalStore::new(&entry.vault).for_retirement()?)
    } else {
        None
    };
    discard_objects(entry, &entry.vault, verifier)?;
    discard_local(home, entry)
}

/// The caller holds the writer lock and has checked the retired directory's inode.
pub fn discard_retired_vault(
    home: &Home,
    entry: &Entry,
    retired: &Path,
    verifier: Option<&ObjectVerifier>,
) -> Result<(), Fail> {
    discard_objects(entry, retired, verifier)?;
    discard_local(home, entry)
}

/// Writes every file, directory and symlink of the session into `dest`, which must not
/// exist, with their modes and modification times.
pub fn export(session: &Session, dest: &Path) -> Result<(), Fail> {
    fs::DirBuilder::new().mode(0o700).create(dest)?;
    let mut links = Vec::new();
    let mut directories = Vec::new();
    export_dir(session, "", dest, &mut links, &mut directories)?;
    for (alias, holder) in links {
        fs::hard_link(dest.join(holder), dest.join(alias))?;
    }
    // Children appear before parents. Creating a hard link changes the parent's mtime
    // and needs it to be writable, even when its final mode is read-only.
    for (dir, mode, mtime) in directories {
        let handle = File::open(&dir)?;
        if let Some(mode) = mode {
            handle.set_permissions(fs::Permissions::from_mode(u32::from(mode)))?;
        }
        set_mtime(&dir, mtime)?;
        handle.sync_all()?;
    }
    File::open(dest)?.sync_all()?;
    Ok(())
}

fn export_dir(
    session: &Session,
    dir: &str,
    dest: &Path,
    links: &mut Vec<(String, String)>,
    directories: &mut Vec<(PathBuf, Option<u16>, i64)>,
) -> Result<(), Fail> {
    for name in session.list(dir)? {
        let path = join(dir, &name);
        if let Some(holder) = session.link_target(&path) {
            links.push((path, holder));
            continue;
        }
        let attr = session.attr(&path)?;
        let target = dest.join(&path);
        match (attr.kind, attr.special) {
            (_, Some(Special::Fifo)) | (Kind::Fifo, _) => {
                let c_path = std::ffi::CString::new(target.as_os_str().as_encoded_bytes())
                    .map_err(|_| Fail::Bad("a path with a NUL byte"))?;
                // SAFETY: a valid NUL-terminated path; mkfifo reads it and creates the node.
                if unsafe { libc::mkfifo(c_path.as_ptr(), libc::mode_t::from(attr.mode.unwrap_or(0o600))) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                if let Some(mode) = attr.mode {
                    fs::set_permissions(&target, fs::Permissions::from_mode(u32::from(mode)))?;
                }
                set_mtime(&target, attr.mtime_ms)?;
                continue;
            }
            (_, Some(_)) | (Kind::Socket | Kind::Block | Kind::Char, _) => {
                return Err(Fail::Bad("the vault contains a socket or device that cannot be restored"));
            }
            _ => {}
        }
        match attr.kind {
            Kind::Dir => {
                fs::create_dir(&target)?;
                export_dir(session, &path, dest, links, directories)?;
                directories.push((target, attr.mode, attr.mtime_ms));
                continue;
            }
            Kind::Symlink => std::os::unix::fs::symlink(session.readlink(&path)?, &target)?,
            Kind::Fifo | Kind::Socket | Kind::Block | Kind::Char => continue,
            Kind::File => {
                let mut file = File::options().write(true).create_new(true).mode(0o600).open(&target)?;
                let mut offset = 0;
                while offset < attr.size {
                    let bytes = session.read(&path, offset, EXPORT_CHUNK.min(attr.size - offset))?;
                    if bytes.is_empty() {
                        return Err(Fail::Bad("a vault file ended early"));
                    }
                    file.write_all(&bytes)?;
                    offset += bytes.len() as u64;
                }
                if let Some(mode) = attr.mode {
                    file.set_permissions(fs::Permissions::from_mode(u32::from(mode)))?;
                }
                set_mtime(&target, attr.mtime_ms)?;
                file.sync_all()?;
                continue;
            }
        }
        // Symlink timestamps are set without following the target.
        set_mtime(&target, attr.mtime_ms)?;
    }
    Ok(())
}

/// Compares `dest` with the session: same names, kinds, bytes, symlink targets, modes and
/// modification times, nothing extra.
pub fn verify_export(session: &Session, dest: &Path) -> Result<[u8; 32], Fail> {
    export_digest(dest, Some(session))
}

/// Recheck the verified destination even if cleanup was interrupted mid-deletion and
/// the vault no longer holds every object necessary to reconstruct the session.
pub fn export_digest(dest: &Path, session: Option<&Session>) -> Result<[u8; 32], Fail> {
    let root = fs::symlink_metadata(dest)?;
    if !root.is_dir() {
        return Err(Fail::Mismatch);
    }
    let mut hash = Sha256::new();
    hash.update(root.dev().to_be_bytes());
    hash.update(root.ino().to_be_bytes());
    digest_dir(session, "", dest, &mut hash)?;
    Ok(hash.finalize().into())
}

fn digest_dir(session: Option<&Session>, dir: &str, dest: &Path, hash: &mut Sha256) -> Result<(), Fail> {
    let mut names = Vec::new();
    for item in fs::read_dir(dest.join(dir))? {
        names.push(item?.file_name().into_string().map_err(|_| Fail::Mismatch)?);
    }
    names.sort();
    if let Some(session) = session {
        let mut expected = session.list(dir)?;
        expected.sort();
        if names != expected {
            return Err(Fail::Mismatch);
        }
    }
    for name in names {
        let path = join(dir, &name);
        let local = dest.join(&path);
        let meta = fs::symlink_metadata(&local)?;
        let kind = if meta.is_dir() {
            Kind::Dir
        } else if meta.is_file() {
            Kind::File
        } else if meta.is_symlink() {
            Kind::Symlink
        } else if meta.file_type().is_fifo() {
            Kind::Fifo
        } else {
            return Err(Fail::Mismatch);
        };
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path.as_bytes());
        hash.update(meta.mode().to_be_bytes());
        hash.update(meta.dev().to_be_bytes());
        hash.update(meta.ino().to_be_bytes());
        hash.update(meta.mtime().to_be_bytes());
        hash.update(meta.mtime_nsec().to_be_bytes());
        if let Some(session) = session {
            let attr = session.attr(&path)?;
            let modified = meta.modified()?.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
            let expected_kind = if attr.special == Some(Special::Fifo) { Kind::Fifo } else { attr.kind };
            if expected_kind != kind
                || modified != attr.mtime_ms
                || (kind != Kind::Symlink && attr.mode.is_some_and(|mode| meta.mode() & 0o7777 != u32::from(mode)))
            {
                return Err(Fail::Mismatch);
            }
            if let Some(holder) = session.link_target(&path) {
                let original = fs::symlink_metadata(dest.join(holder))?;
                if (original.dev(), original.ino()) != (meta.dev(), meta.ino()) {
                    return Err(Fail::Mismatch);
                }
            }
        }
        match kind {
            Kind::Dir => digest_dir(session, &path, dest, hash)?,
            Kind::Symlink => {
                let link = fs::read_link(&local)?;
                if let Some(session) = session
                    && link.to_str() != Some(session.readlink(&path)?.as_str())
                {
                    return Err(Fail::Mismatch);
                }
                let bytes = link.as_os_str().as_encoded_bytes();
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(bytes);
            }
            Kind::File => {
                let mut file =
                    File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&local)?;
                let opened = file.metadata()?;
                if (meta.dev(), meta.ino()) != (opened.dev(), opened.ino()) || !opened.is_file() {
                    return Err(Fail::Mismatch);
                }
                let digest = crate::migrate::sha256_reader(&mut file)?;
                if let Some(session) = session {
                    if session.attr(&path)?.size != meta.len() {
                        return Err(Fail::Mismatch);
                    }
                    let mut source = Sha256::new();
                    let mut offset = 0;
                    while offset < meta.len() {
                        let bytes = session.read(&path, offset, EXPORT_CHUNK.min(meta.len() - offset))?;
                        if bytes.is_empty() {
                            return Err(Fail::Mismatch);
                        }
                        source.update(&bytes);
                        offset += bytes.len() as u64;
                    }
                    if <[u8; 32]>::from(source.finalize()) != digest {
                        return Err(Fail::Mismatch);
                    }
                }
                hash.update(digest);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Sets the modification time of `path` itself (a symlink is not followed).
fn set_mtime(path: &Path, mtime_ms: i64) -> Result<(), Fail> {
    let time =
        rustix::fs::Timespec { tv_sec: mtime_ms.div_euclid(1000), tv_nsec: mtime_ms.rem_euclid(1000) * 1_000_000 };
    let times = rustix::fs::Timestamps { last_access: time, last_modification: time };
    rustix::fs::utimensat(rustix::fs::CWD, path, &times, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(std::io::Error::from)?;
    Ok(())
}

/// True when the directory holds anything other than a Finder `.DS_Store`.
pub fn nonempty(path: &Path) -> Result<bool, Fail> {
    for item in fs::read_dir(path)? {
        let item = item?;
        if item.file_name() != ".DS_Store" || !item.file_type()?.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Absolute path with symlinks resolved, also for a path that does not exist yet.
pub fn resolved(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        if let Ok(real) = current.canonicalize() {
            return rest.iter().rev().fold(real, |path, part| path.join(part));
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                current = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn free_space(path: &Path) -> Result<u64, Fail> {
    let mut current = resolved(path);
    while !current.exists() {
        current = current.parent().ok_or(Fail::Bad("the vault location is not valid"))?.to_path_buf();
    }
    let stat = rustix::fs::statvfs(&current).map_err(std::io::Error::from)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// `~/.crymovault` and what it holds are this user's alone: created `0700`, tightened when found wider.
fn private_dir(dir: &Path) -> Result<(), Fail> {
    fs::create_dir_all(dir)?;
    if fs::metadata(dir)?.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
