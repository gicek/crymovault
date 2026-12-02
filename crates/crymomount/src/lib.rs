//! CrymoMount: a CrymoVault mounted in place over its own local NFSv3 server, with a local
//! encrypted write cache: pending bytes in a data file, every change in a journal, the tree in
//! a snapshot the idle thread writes; the idle thread commits to the vault (`state.rs`).
//! The write cache is described in `docs/MOUNT.md`.
#![warn(missing_docs)]

// The mount itself is macOS only (`getmntinfo`, `mount_nfs`, `lsof`): the crate compiles to
// its portable part elsewhere.
#[cfg(target_os = "macos")]
mod migrate;
#[cfg(target_os = "macos")]
pub mod nfs;
#[cfg(target_os = "macos")]
pub mod nfs3;
#[cfg(target_os = "macos")]
mod protect;
#[cfg(target_os = "macos")]
mod state;

#[cfg(all(test, target_os = "macos"))]
mod tests;

#[cfg(target_os = "macos")]
pub use migrate::{Migrate, hard_links, is_mount_point, survey};
#[cfg(target_os = "macos")]
pub use protect::{
    Entry, Home, Registry, Retirement, Stage, checked_id, discard, discard_retired_vault, export, export_digest, guard,
    hold, is_own_mount, nonempty, open_files, preflight, remove_tree, resolved, tool, unguard,
    validate_vault_for_discard, verify_export,
};
#[cfg(target_os = "macos")]
pub use state::{
    Attr, IDLE_TICK_MS, IDLE_YIELD_MS, IdleStep, RECLAIM_BATCH_OBJECTS, Session, SetAttrs, Special, TimeSet,
    cache_files, idle_pause, remove_cache_files,
};

use std::fs::File;
use std::io::Write;
use std::path::Path;

use crymovault::Error;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Milliseconds since the epoch, for the idle and maintenance clocks.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// What a maintenance attempt did, on stderr (stdout is the caller's channel): one line when it
/// ran, one when it failed, nothing when there was nothing to do. Counts only, never names.
pub fn report_maintenance(result: Result<Option<crymovault::MaintenanceReport>, Fail>) {
    match result {
        Ok(None) => {}
        Ok(Some(report)) if report.status == crymovault::MaintenanceStatus::NeedsConsent => eprintln!(
            "crymomount: maintenance waits: other devices write to this vault; reclaim with cmvlt activity and cmvlt reclaim --consent"
        ),
        Ok(Some(report)) => eprintln!(
            "crymomount: maintenance {:?}: {} block(s) ({} bytes) compacted, {} object(s) ({} bytes) reclaimed",
            report.status, report.compacted_blocks, report.compacted_bytes, report.deleted, report.bytes
        ),
        Err(error) => eprintln!("crymomount: maintenance failed: {error}"),
    }
}

/// Why a mount, cache, migration, protect or unprotect operation failed. [`errno`] maps it to
/// the POSIX error number an NFS reply carries; [`Fail::items`] lists the paths or programs
/// the variants with a `Vec<String>` name. Messages never contain file names.
#[derive(Debug, Error)]
pub enum Fail {
    /// An error from the vault library.
    #[error("{0}")]
    Vault(#[from] Error),
    /// A local I/O error: the cache directory, a state file, the directory being imported
    /// or exported.
    #[error("local I/O error")]
    Io(#[from] std::io::Error),
    /// A POSIX error number for the NFS client (`ENOENT`, `EEXIST`, `ENOTEMPTY`, ...).
    #[error("filesystem error")]
    Os(#[from] rustix::io::Errno),
    /// A precondition that does not hold, with a fixed message for the user.
    #[error("{0}")]
    Bad(&'static str),
    /// Items in the directory to import that cannot go into a vault: fifos, sockets, device
    /// nodes, unreadable symlinks, anything that is not a regular file, directory or symlink.
    /// Paths are relative to the directory.
    #[error("the directory contains items this version cannot import")]
    Unsupported(Vec<String>),
    /// Names in one directory that differ only in Unicode normalization (`Café` written two
    /// ways): the vault keeps names in NFC, so they would become one entry.
    #[error("the directory has names that differ only in Unicode normalization; rename one of each pair first")]
    NameClash(Vec<String>),
    /// Programs with a file open under the directory, as `command (pid N): path`. The user
    /// quits them and runs the command again.
    #[error("programs have files open in the directory; quit them first")]
    InUse(Vec<String>),
    /// A comparison failed: the mounted directory differs from the plaintext backup, or an
    /// export or a vault being retired differs from the record of it. Nothing is deleted.
    #[error("the mounted copy does not match the original")]
    Mismatch,
    /// The comparison after mounting did not run to the end (the mount was not ready in time,
    /// or reading failed). Nothing was decided: the backup stays, protect can be run again.
    #[error("the mount check did not finish; run crymomount protect again")]
    CheckIncomplete,
    /// A directory tree that should be gone could not be deleted whole: the tree's top (a
    /// backup, an export or a vault directory this program made), how many items are still
    /// under it, and the error. The item that refused is not named: diagnostics carry no
    /// file names.
    #[error("could not delete everything under {top} ({left} item(s) left): {error}")]
    Remove {
        /// The top of the tree that was being deleted.
        top: std::path::PathBuf,
        /// Items still under `top` when deletion stopped.
        left: usize,
        /// The error that stopped it.
        error: std::io::Error,
    },
    /// The write cache and this device's record of it disagree (`RollbackDetected` from the
    /// mount cache anchor): one of them was restored from a backup, or the cache is damaged.
    #[error(
        "the write cache does not match this device's record of it (restored from a backup, or damaged); \
         if nothing written through the mount is missing from the vault, run crymomount cache discard <dir>"
    )]
    CacheMismatch,
}

impl Fail {
    /// The paths or programs a failure lists under its message.
    pub fn items(&self) -> Option<&[String]> {
        match self {
            Fail::Unsupported(items) | Fail::NameClash(items) | Fail::InUse(items) => Some(items),
            _ => None,
        }
    }
}

/// Vault-relative path: no leading slash, `.` dropped, `..` rejected, names in NFC.
pub fn clean(path: &str) -> Result<String, Fail> {
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains('\0') {
            return Err(Fail::Os(rustix::io::Errno::INVAL));
        }
        // Finder's .DS_Store never enters the vault, but refusing it makes Finder abort a
        // whole folder copy (-8062): it is accepted in the mount and dropped at sync
        // (`state::transient`). AppleDouble sidecars (._name, the extended attributes macOS
        // keeps beside a file over NFSv3) are accepted and follow their file (extended
        // attributes and `._` sidecars in docs/MOUNT.md).
        let name: String = part.nfc().collect();
        if name.len() > crymovault::MAX_NAME {
            return Err(Fail::Os(rustix::io::Errno::NAMETOOLONG));
        }
        parts.push(name);
    }
    Ok(parts.join("/"))
}

/// The POSIX error number of a failure, negated (`-ENOENT`, ...), for the NFS status mapping.
/// [`Fail::Os`] keeps its number; a vault `NotFound`, `AlreadyExists` or `InvalidName` becomes
/// `ENOENT`, `EEXIST` or `EINVAL`; a local I/O error that has an OS code keeps it (a full
/// cache volume is `ENOSPC`); everything else is `EIO`.
pub fn errno(error: &Fail) -> i32 {
    let raw = match error {
        Fail::Os(errno) => errno.raw_os_error(),
        Fail::Vault(Error::NotFound(_)) => rustix::io::Errno::NOENT.raw_os_error(),
        Fail::Vault(Error::AlreadyExists(_)) => rustix::io::Errno::EXIST.raw_os_error(),
        Fail::Vault(Error::InvalidName(_)) => rustix::io::Errno::INVAL.raw_os_error(),
        // A local error keeps its own code: a full cache directory is ENOSPC to the program,
        // not "the disk is broken".
        Fail::Io(error) if error.raw_os_error().is_some() => error.raw_os_error().unwrap_or_default(),
        Fail::Vault(_)
        | Fail::Io(_)
        | Fail::Bad(_)
        | Fail::Unsupported(_)
        | Fail::NameClash(_)
        | Fail::InUse(_)
        | Fail::Mismatch
        | Fail::CheckIncomplete
        | Fail::CacheMismatch
        | Fail::Remove { .. } => rustix::io::Errno::IO.raw_os_error(),
    };
    -raw
}

/// The directory part of a vault-relative path (`""` at the root).
pub(crate) fn parent(path: &str) -> &str {
    path.rfind('/').map(|index| &path[..index]).unwrap_or("")
}

/// The last component of a vault-relative path.
pub(crate) fn name(path: &str) -> &str {
    path.rfind('/').map(|index| &path[index + 1..]).unwrap_or(path)
}

/// `dir/name`, or `name` at the root.
pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

/// Removes a file; one that is already gone is no error.
pub(crate) fn remove_if_present(path: &Path) -> Result<(), Fail> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => Ok(result?),
    }
}

/// Writes `bytes` to `<path>.tmp` (`0600`), syncs it and renames it over `path`. The
/// directory is not synced: the caller does ([`sync_directory`]) once it has adopted the new
/// file in memory, so a failure in between leaves its state consistent.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Fail> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    {
        let mut file = File::options().write(true).create(true).truncate(true).mode(0o600).open(&temporary)?;
        file.write_all(bytes)?;
        rustix::fs::fsync(&file).map_err(std::io::Error::from)?;
    }
    std::fs::rename(&temporary, path)?;
    Ok(())
}

/// Makes a directory's entries durable (after a rename or unlink in it).
pub fn sync_directory(dir: &Path) -> Result<(), Fail> {
    rustix::fs::fsync(&File::open(dir)?).map_err(std::io::Error::from)?;
    Ok(())
}

/// [`sync_directory`] of the directory holding `path`.
pub fn sync_parent(path: &Path) -> Result<(), Fail> {
    sync_directory(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))
}

/// Resources mounted, recovered, or backed up separately must have disjoint paths.
pub fn separate(cache: &Path, other: &Path) -> Result<(), Fail> {
    let cache = cache.canonicalize().unwrap_or_else(|_| cache.to_path_buf());
    let other = other.canonicalize().unwrap_or_else(|_| other.to_path_buf());
    if cache.starts_with(&other) || other.starts_with(&cache) {
        return Err(Fail::Bad("the cache, device state, vault and mount point must have separate paths"));
    }
    Ok(())
}
