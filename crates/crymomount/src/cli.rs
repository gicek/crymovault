//! The `crymomount` command line: protect a directory with a CrymoVault and mount it in place.
//!
//! With `--json` every report is one JSON object per line on stdout (the machine interface
//! in docs/MOUNT.md); with `--password-stdin` the password is the first line of stdin.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Parser, Subcommand};
use crymovault::{
    Access, FileState, LocalStore, ObjectStore, RecoveryKey, Secret, StateFile, SystemClock, Vault, VaultConfig,
};
use zeroize::{Zeroize, Zeroizing};

use crymomount::{
    Entry, Fail, Home, Migrate, RECLAIM_BATCH_OBJECTS, Registry, Session, Stage, discard, export, guard, hold,
    is_mount_point, is_own_mount, nonempty, open_files, preflight, resolved, separate, sync_directory, sync_parent,
    unguard, verify_export,
};

use crate::out::{self, V, event, say};

#[derive(Parser)]
#[command(name = "crymomount", version, about = "Protect a directory with a CrymoVault and mount it in place")]
struct Cli {
    /// Vault directory, for `mount` of a vault that was not created by `protect`, and for
    /// `migrate` / `rollback` (default there: `.`).
    #[arg(long, short = 'v', global = true)]
    vault: Option<PathBuf>,
    /// Device state file (default: ~/.crymovault/<vault id>.cbor).
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    /// Encrypted write-cache directory (default: beside the state file). Not inside the vault or the mount.
    #[arg(long, global = true)]
    cache: Option<PathBuf>,
    /// The vault directory is not filled by a sync client.
    #[arg(long, global = true)]
    not_synced: bool,
    /// Report as JSON lines on stdout, for programs.
    #[arg(long, global = true)]
    json: bool,
    /// Read the password from the first line of stdin (not from the terminal or CMV_PASSWORD).
    #[arg(long, global = true)]
    password_stdin: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a directory: create a vault, move its files in, delete the plaintext, mount in place.
    Protect {
        dir: PathBuf,
        /// Create the vault under this directory instead of the default location.
        #[arg(long)]
        vault_at: Option<PathBuf>,
        /// Write the recovery key to this new file instead of asking to confirm it.
        #[arg(long)]
        recovery_key_out: Option<PathBuf>,
    },
    /// Restore a protected directory. External or shared vaults are retained.
    Unprotect { dir: PathBuf },
    /// Serve a protected directory until it is unmounted. With --vault: any vault, at an empty directory.
    Mount { mountpoint: PathBuf },
    /// Import a directory into the vault, then replace it with an empty mount point.
    Migrate {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        work: PathBuf,
    },
    /// Put the backup back, when the mount point is empty and not mounted.
    Rollback {
        #[arg(long)]
        work: PathBuf,
    },
    /// List protected directories: stage, whether mounted, whether a CrymoMount process has the vault open.
    Status,
    /// Unmount a protected directory and wait until its write cache is committed.
    Unmount {
        dir: PathBuf,
        /// Unmount even while programs use it, or when its CrymoMount process is gone.
        #[arg(long)]
        force: bool,
    },
    /// The local write cache of a protected directory.
    Cache {
        #[command(subcommand)]
        action: CacheCommand,
    },
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Drop the write cache and this device's record of it, so the directory can be mounted
    /// again after the cache was damaged or restored from a backup. Changes made through the
    /// mount that the cache still held and the vault does not are lost.
    Discard {
        dir: PathBuf,
        /// Do it without asking.
        #[arg(long)]
        yes: bool,
    },
}

static PASSWORD_STDIN: AtomicBool = AtomicBool::new(false);
/// Set once a thread other than the main one may exist: the password is taken from the
/// environment before that (`password`), as changing the environment is only sound while the
/// process is single-threaded.
static THREADS_STARTED: AtomicBool = AtomicBool::new(false);

pub fn main() {
    let cli = Cli::parse();
    out::set_json(cli.json);
    PASSWORD_STDIN.store(cli.password_stdin, Ordering::Relaxed);
    if let Err(error) = run(cli) {
        if out::json() {
            let items = error.items().unwrap_or_default();
            event(
                "error",
                &[("code", V::S(code(&error))), ("message", V::S(&error.to_string())), ("items", V::L(items))],
            );
        } else if let Some(items) = error.items() {
            eprintln!("{error}:");
            for item in items {
                eprintln!("{item}");
            }
        } else {
            eprintln!("{error}");
        }
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Fail> {
    match &cli.command {
        Command::Protect { dir, vault_at, recovery_key_out } => {
            protect(&cli, dir, vault_at.as_deref(), recovery_key_out.as_deref())
        }
        Command::Unprotect { dir } => unprotect(dir),
        Command::Mount { mountpoint } => mount(&cli, mountpoint),
        Command::Migrate { source, work } => migrate(&cli, source, work),
        Command::Rollback { work } => {
            let mut job = Migrate::open(work, &plain_vault(&cli))?;
            job.rollback()?;
            say(&format!("restored {}", job.mount_point().display()));
            Ok(())
        }
        Command::Status => status(),
        Command::Unmount { dir, force } => unmount_command(dir, *force),
        Command::Cache { action: CacheCommand::Discard { dir, yes } } => cache_discard(dir, *yes),
    }
}

/// A stable name for the kind of failure, for programs.
fn code(error: &Fail) -> &'static str {
    match error {
        Fail::Vault(crymovault::Error::WrongPassword) => "wrong_password",
        Fail::Vault(crymovault::Error::UnsupportedFormat(_)) => "unsupported_format",
        Fail::Vault(crymovault::Error::StateInUse) => "vault_in_use",
        Fail::InUse(_) => "in_use",
        Fail::Unsupported(_) => "unsupported_items",
        Fail::NameClash(_) => "name_clash",
        Fail::Mismatch => "mismatch",
        Fail::CheckIncomplete => "check_incomplete",
        Fail::CacheMismatch => "cache_mismatch",
        _ => "failed",
    }
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Creating => "creating",
        Stage::KeyPending => "key_pending",
        Stage::Publishing => "publishing",
        Stage::Migrating => "migrating",
        Stage::Cleaning => "cleaning",
        Stage::Protected => "protected",
        Stage::Exporting => "exporting",
        Stage::Swapped => "swapped",
    }
}

fn stage(name: &str, text: &str) {
    event("stage", &[("stage", V::S(name))]);
    say(text);
}

fn progress(stage: &'static str) -> impl FnMut(usize, usize) {
    move |done, total| {
        event("progress", &[("stage", V::S(stage)), ("done", V::N(done as u64)), ("total", V::N(total as u64))])
    }
}

/// Whether a CrymoMount process has this entry's vault open (it holds the device state lock). A
/// lock that cannot be checked counts as held.
fn in_use(home: &Home, entry: &Entry) -> bool {
    entry
        .vault_id
        .as_ref()
        .and_then(|id| crymomount::checked_id(id).ok())
        .is_some_and(|id| crymovault::state_in_use(&home.state(id)).unwrap_or(true))
}

fn status() -> Result<(), Fail> {
    let home = Home::from_env();
    for (dir, entry) in Registry::all(&home)? {
        let mounted = is_mount_point(&dir).unwrap_or(false);
        let busy = in_use(&home, &entry);
        let text = dir.display().to_string();
        event(
            "folder",
            &[
                ("dir", V::S(&text)),
                ("stage", V::S(stage_name(entry.stage))),
                ("mounted", V::B(mounted)),
                ("in_use", V::B(busy)),
            ],
        );
        let state = match (mounted, busy) {
            (true, true) => "mounted",
            (true, false) => "mounted, but its CrymoMount process is gone (crymomount unmount --force)",
            (false, true) => "busy",
            (false, false) => "not mounted",
        };
        say(&format!("{text}  {}  {state}", stage_name(entry.stage)));
    }
    Ok(())
}

fn unmount_command(dir: &Path, force: bool) -> Result<(), Fail> {
    let home = Home::from_env();
    let target = resolved(dir);
    let entry = Registry::get(&home, &target)?.ok_or(Fail::Bad("the directory is not protected"))?;
    if is_mount_point(&target)? {
        if !is_own_mount(&target)? {
            return Err(Fail::Bad("something else is mounted on the directory; not unmounting it"));
        }
        let mut args = vec![];
        if force {
            args.push("-f");
        }
        let unmounted = std::process::Command::new(crymomount::tool("umount"))
            .env_remove("CMV_PASSWORD")
            .args(&args)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !unmounted {
            let open = open_files(&target).unwrap_or_default();
            return Err(if open.is_empty() {
                Fail::Bad("the directory could not be unmounted")
            } else {
                Fail::InUse(open)
            });
        }
    }
    // The mount process commits its write cache after the unmount; wait until it lets go.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while in_use(&home, &entry) {
        if std::time::Instant::now() > deadline {
            return Err(Fail::Bad("the mount process is still committing; check again later"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    event("unmounted", &[("dir", V::S(&target.display().to_string()))]);
    say(&format!("unmounted {}", target.display()));
    Ok(())
}

/// Drops the write cache of a protected directory and this device's record of it, so the
/// next mount starts from the vault alone (the write cache in docs/MOUNT.md). The
/// directory must not be mounted; what will be dropped is reported first, and nothing happens
/// without `--yes` or a confirmation at the terminal.
fn cache_discard(dir: &Path, yes: bool) -> Result<(), Fail> {
    let home = Home::from_env();
    let target = resolved(dir);
    let _held = hold(&home, &target)?;
    let entry = Registry::get(&home, &target)?.ok_or(Fail::Bad("the directory is not protected"))?;
    let id = crymomount::checked_id(entry.vault_id.as_deref().ok_or(Fail::Bad("the registry entry has no vault"))?)?;
    if is_mount_point(&target)? {
        return Err(Fail::Bad(
            "unmount the directory first (crymomount unmount <dir>, --force if its process is gone)",
        ));
    }
    let cache = home.cache(id);
    let (files, bytes) = crymomount::cache_files(&cache)?;
    event(
        "cache",
        &[("dir", V::S(&target.display().to_string())), ("files", V::N(files as u64)), ("bytes", V::N(bytes))],
    );
    say(&format!("{} cache file(s), {bytes} byte(s), and this device's record of the cache will be dropped.", files));
    say("Changes made through the mount that the vault does not have yet are lost with them.");
    if !yes {
        if out::json() || PASSWORD_STDIN.load(Ordering::Relaxed) || !std::io::stdin().is_terminal() {
            return Err(Fail::Bad("pass --yes to discard the write cache"));
        }
        print!("Type yes to discard the write cache: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim() != "yes" {
            return Err(Fail::Bad("the write cache was kept"));
        }
    }
    // The state file is locked for this (a mount process holding it refuses the discard);
    // the record goes first, so a crash between the two leaves a cache the next mount
    // cleans up rather than one it refuses.
    let (file, mut device) = FileState::open(home.state(id))?;
    device.discard_mount_cache();
    file.save(&device)?;
    crymomount::remove_cache_files(&cache)?;
    event("cache_discarded", &[("dir", V::S(&target.display().to_string())), ("files", V::N(files as u64))]);
    say(&format!("discarded the write cache of {}", target.display()));
    Ok(())
}

fn begin_migration(home: &Home, target: &Path, entry: &mut Entry) -> Result<(), Fail> {
    if !entry.empty {
        let id = entry.vault_id.as_deref().ok_or(Fail::Mismatch)?;
        let work = home.work(crymomount::checked_id(id)?);
        if !work.join("migrate.cbor").try_exists()? {
            Migrate::start(target, &entry.vault, &work)?;
        }
    }
    entry.stage = Stage::Migrating;
    Ok(())
}

fn migration(home: &Home, target: &Path, entry: &Entry) -> Result<Migrate, Fail> {
    let id = crymomount::checked_id(entry.vault_id.as_deref().ok_or(Fail::Mismatch)?)?;
    let job = Migrate::open(&home.work(id), &entry.vault)?;
    if job.mount_point() != target {
        return Err(Fail::Mismatch);
    }
    Ok(job)
}

fn finish_cleanup(home: &Home, target: &Path, entry: &mut Entry, vault: &Vault) -> Result<(), Fail> {
    if !vault.is_complete() || entry.export_heads.as_ref() != Some(&vault.writer_heads()) {
        return Err(Fail::Mismatch);
    }
    if is_mount_point(target)? || nonempty(target)? {
        return Err(Fail::Mismatch);
    }
    // The registry rename may have survived a failed directory sync.
    sync_directory(&home.state_dir())?;
    migration(home, target, entry)?.discard_backup()?;
    entry.export_heads = None;
    entry.stage = Stage::Protected;
    Registry::set(home, target, entry)
}

fn protect(cli: &Cli, dir: &Path, vault_at: Option<&Path>, key_out: Option<&Path>) -> Result<(), Fail> {
    let home = Home::from_env();
    let target = resolved(dir);
    let _held = hold(&home, &target)?;
    let registered = Registry::get(&home, &target)?;
    if !target.try_exists()?
        && !registered.as_ref().is_some_and(|entry| entry.stage == Stage::Migrating && !entry.empty)
    {
        return Err(Fail::Bad("the directory does not exist"));
    }
    let resuming = registered.is_some();
    let mut entry = match registered {
        Some(entry) if entry.stage == Stage::Protected => {
            return Err(Fail::Bad("the directory is already protected; use crymomount mount"));
        }
        Some(entry) if entry.stage.unprotecting() => {
            return Err(Fail::Bad("unprotect has not finished; run crymomount unprotect again"));
        }
        Some(entry) => {
            say(&format!("resuming protect of {}", target.display()));
            entry
        }
        None => {
            let parent = vault_at.map(resolved).unwrap_or_else(|| home.default_vaults());
            Entry {
                vault: parent.join(vault_name(&target)),
                vault_id: None,
                managed: vault_at.is_none(),
                not_synced: vault_at.is_none() || cli.not_synced,
                empty: false,
                stage: Stage::Creating,
                export: None,
                export_heads: None,
                retiring: None,
                dir_mode: {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::metadata(&target)?.permissions().mode() & 0o7777
                },
            }
        }
    };

    if entry.stage == Stage::Publishing {
        if metadata_if_present(&entry.vault.join(crymovault::header::FILE_NAME))?.is_some() {
            begin_migration(&home, &target, &mut entry)?;
        } else {
            entry.stage = Stage::KeyPending;
        }
        Registry::set(&home, &target, &entry)?;
    }
    let mut password = if matches!(entry.stage, Stage::Creating | Stage::KeyPending) {
        // Nothing of this directory is in the vault yet; a vault from an interrupted run is
        // replaced, because its recovery key cannot be shown again.
        if key_out.is_none() && !out::json() && !std::io::stdin().is_terminal() {
            return Err(Fail::Bad("cannot confirm the recovery key without a terminal; pass --recovery-key-out"));
        }
        if let Some(out) = key_out {
            if resolved(out).starts_with(&target) {
                return Err(Fail::Bad("the recovery key file must be outside the directory"));
            }
            if std::fs::symlink_metadata(out).is_ok() {
                return Err(Fail::Bad("the recovery key file already exists"));
            }
        }
        let parent = entry.vault.parent().ok_or(Fail::Bad("the vault location is not valid"))?.to_path_buf();
        stage("checking", "checking …");
        preflight(&home, &target, &parent)?;
        check_open(&target)?;
        let linked = crymomount::hard_links(&target)?;
        if !linked.is_empty() {
            event("note", &[("kind", V::S("hard_links")), ("items", V::L(&linked))]);
            say("note: these files have hard links; each path becomes a separate file in the vault:");
            for path in &linked {
                say(&format!("  {path}"));
            }
        }
        event("note", &[("kind", V::S("xattr"))]);
        say("note: extended attributes (xattr) and Finder metadata (.DS_Store) are not kept");
        if vault_at.is_some() {
            event("note", &[("kind", V::S("synced_location"))]);
            say(&format!(
                "note: if {} is synced to other devices, do not mount this vault on two devices at once",
                parent.display()
            ));
        }
        let password = new_password()?;
        stage("creating", "creating the vault …");
        if resuming {
            // The previous attempt's vault holds no files (nothing is imported before
            // `migrating`), but deleting it still needs its keys. It was made with the
            // password of that attempt, which may differ from the one just typed: when the
            // new password does not open it, the previous one is asked for by name, so a
            // changed password does not end in "wrong password" with no way forward.
            let store = LocalStore::new(&entry.vault);
            let verifier = match cleanup_verifier(&entry.vault, &store, || Ok(password.clone())) {
                Err(Fail::Vault(crymovault::Error::WrongPassword)) => {
                    cleanup_verifier(&entry.vault, &store, previous_password)?
                }
                other => other?,
            };
            discard(&home, &entry, verifier.as_ref())?;
        }
        entry.vault_id = None;
        entry.empty = !nonempty(&target)?;
        entry.stage = Stage::Creating;
        Registry::set(&home, &target, &entry)?;
        std::fs::create_dir_all(&parent)?;
        std::fs::create_dir(&entry.vault)?;
        let config = VaultConfig { register_retired: true, ..VaultConfig::default() };
        let prepared = Vault::prepare_create(store(&entry.vault, entry.not_synced), &password, config)?;
        let id = prepared.vault_id().encode();
        let path = home.state(&id);
        let (file, mut device) = FileState::open(&path)?;
        if path.try_exists()? {
            return Err(Fail::Bad("the state file already exists"));
        }
        device.set_label("crymomount");
        entry.vault_id = Some(id);
        entry.stage = Stage::KeyPending;
        Registry::set(&home, &target, &entry)?;
        confirm_recovery(prepared.recovery_key(), key_out)?;
        entry.stage = Stage::Publishing;
        Registry::set(&home, &target, &entry)?;
        prepared.publish(Arc::new(SystemClock), file, device)?;
        begin_migration(&home, &target, &mut entry)?;
        Registry::set(&home, &target, &entry)?;
        password
    } else {
        // A protect killed while serving leaves a mount nobody answers: clear it before
        // anything (lsof, chmod, the next mount) touches the directory.
        if is_mount_point(&target)? {
            if entry.vault_id.as_ref().is_some_and(|_| in_use(&home, &entry)) {
                return Err(Fail::Bad("the directory is mounted by another CrymoMount process"));
            }
            if !is_own_mount(&target)? {
                return Err(Fail::Bad("something else is mounted on the directory; unmount it first"));
            }
            unmount(&target);
            if is_mount_point(&target)? {
                return Err(Fail::Bad(
                    "the directory is mounted and could not be unmounted; try crymomount unmount --force",
                ));
            }
        }
        if entry.stage == Stage::Migrating && !entry.empty && target.try_exists()? {
            check_open(&target)?;
        }
        password()?
    };

    let id = entry.vault_id.clone().ok_or(Fail::Bad("the registry entry has no vault"))?;
    crymomount::checked_id(&id)?;
    let vault = open_vault(&entry.vault, Some(home.state(&id)), entry.not_synced, &password);
    password.zeroize();
    let mut vault = vault?.0;
    if vault.vault_id().encode() != id || !vault.is_complete() {
        return Err(Fail::Mismatch);
    }
    let cache = home.cache(&id);
    separate(&cache, &home.state(&id))?;
    separate(&cache, &entry.vault)?;
    separate(&cache, &target)?;

    match entry.stage {
        Stage::Migrating if entry.empty => {
            if nonempty(&target)? {
                return Err(Fail::Bad(
                    "files appeared in the directory during protect; run crymomount unprotect to abandon, then protect again",
                ));
            }
            entry.stage = Stage::Protected;
            Registry::set(&home, &target, &entry)?;
            guard(&target)?;
            event("protected", &[("dir", V::S(&target.display().to_string())), ("empty", V::B(true))]);
            say(&format!("protected {} (it was empty)", target.display()));
            say(&format!("serving until unmounted (umount {})", target.display()));
            serve(Session::new(vault, cache)?, &target)
        }
        Stage::Migrating => {
            let mut job = migration(&home, &target, &entry)?;
            stage("importing", &format!("importing {} …", target.display()));
            while !job.import_with(&mut vault, None, &mut progress("importing"))? {}
            stage("verifying", "verifying …");
            job.verify_with(&mut vault, &mut progress("verifying"))?;
            stage("switching", "switching …");
            job.switch()?;
            guard(&target)?;
            if nonempty(&target)? {
                return Err(Fail::Bad(
                    "files appeared in the directory before it could be mounted; move them away first",
                ));
            }
            stage("mounting", "mounting …");
            serve_and_check(&home, &target, entry, job, Session::new(vault, cache)?)
        }
        Stage::Cleaning => {
            finish_cleanup(&home, &target, &mut entry, &vault)?;
            guard(&target)?;
            if nonempty(&target)? {
                return Err(Fail::Bad(
                    "files appeared in the directory while it was not mounted; move them away first",
                ));
            }
            finished(&target);
            serve(Session::new(vault, cache)?, &target)
        }
        _ => Err(Fail::Bad("the registry entry is in an unexpected stage")),
    }
}

/// Keep NFS read-only until the verified migration is durable. A mismatch
/// identifies neither side as disposable, including a replayed write cache.
fn serve_and_check(
    home: &Home,
    target: &Path,
    mut entry: Entry,
    mut job: Migrate,
    mut session: Session,
) -> Result<(), Fail> {
    THREADS_STARTED.store(true, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    let verifying = session.guard_migration();
    entry.export_heads = Some(session.writer_heads());
    let checker = {
        let (home, target, stop) = (home.clone(), target.to_path_buf(), stop.clone());
        std::thread::spawn(move || {
            let result = check_mount(&home, &target, &stop, &mut entry, &mut job, &verifying);
            if result.is_err() && is_own_mount(&target).unwrap_or(false) {
                unmount(&target);
            }
            result
        })
    };
    let served = serve(session, target);
    stop.store(true, Ordering::Relaxed);
    checker.join().map_err(|_| Fail::Bad("the mount check stopped unexpectedly"))??;
    served
}

fn check_mount(
    home: &Home,
    target: &Path,
    stop: &AtomicBool,
    entry: &mut Entry,
    job: &mut Migrate,
    verifying: &AtomicBool,
) -> Result<(), Fail> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !is_mount_point(target)? {
        if stop.load(Ordering::Relaxed) || std::time::Instant::now() > deadline {
            return Err(Fail::CheckIncomplete);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    stage("comparing", "comparing the mounted directory with the original …");
    match job.verify_mount_with(&mut progress("comparing")) {
        Ok(()) => {}
        Err(Fail::Mismatch) => return Err(Fail::Mismatch),
        // A read that failed (the mount went away, an I/O error) decides nothing.
        Err(_) => return Err(Fail::CheckIncomplete),
    }
    // For `make verify-mount`: behave as if the check had not finished (`stop`), or hang here
    // so the process can be killed with the mount up (`hang`). Both only make protect stop
    // short of deleting the backup.
    match std::env::var("CRYMOMOUNT_TEST_AFTER_COMPARE").as_deref() {
        Ok("stop") => return Err(Fail::CheckIncomplete),
        Ok("hang") => loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        },
        _ => {}
    }
    if stop.load(Ordering::Acquire) || !is_own_mount(target)? {
        return Err(Fail::CheckIncomplete);
    }
    entry.stage = Stage::Cleaning;
    Registry::set(home, target, entry)?;
    stage("cleaning", "deleting the plaintext copy …");
    job.discard_backup()?;
    entry.export_heads = None;
    entry.stage = Stage::Protected;
    Registry::set(home, target, entry)?;
    verifying.store(false, Ordering::Release);
    finished(target);
    Ok(())
}

fn finished(target: &Path) {
    event("protected", &[("dir", V::S(&target.display().to_string())), ("empty", V::B(false))]);
    say(&format!("protected {}", target.display()));
    say("The files are in the vault and the plaintext copy was deleted.");
    say("Deleting does not guarantee the plaintext is gone from the disk: APFS snapshots, Time Machine \
         and cloud sync may still hold copies. Turn on FileVault, delete local snapshots (tmutil), and \
         exclude or clean this directory in backup and sync tools.");
    say(&format!("serving until unmounted (umount {})", target.display()));
}

fn unprotect(dir: &Path) -> Result<(), Fail> {
    let home = Home::from_env();
    let target = resolved(dir);
    let _held = hold(&home, &target)?;
    let mut entry = Registry::get(&home, &target)?.ok_or(Fail::Bad("the directory is not protected"))?;
    if is_mount_point(&target)? {
        return Err(Fail::Bad(
            "unmount the directory first (crymomount unmount <dir>, --force if its process is gone)",
        ));
    }
    match entry.stage {
        Stage::Migrating if !entry.empty => {
            let mut job = migration(&home, &target, &entry)?;
            job.rollback()?;
            unguard(&target, entry.dir_mode)?;
            Registry::remove(&home, &target)?;
            let path = entry.vault.display().to_string();
            event("abandoned", &[("dir", V::S(&target.display().to_string())), ("retained_vault", V::S(&path))]);
            say(&format!("restored the directory; kept the vault at {path} and its local state"));
            return Ok(());
        }
        Stage::Creating | Stage::KeyPending | Stage::Publishing | Stage::Migrating => {
            unguard(&target, entry.dir_mode)?;
            let verifier = cleanup_verifier(&entry.vault, &LocalStore::new(&entry.vault), || {
                password_with("Password of the vault the interrupted protect made: ")
            })?;
            discard(&home, &entry, verifier.as_ref())?;
            Registry::remove(&home, &target)?;
            event("abandoned", &[("dir", V::S(&target.display().to_string()))]);
            say(&format!("abandoned protect; {} is as it was", target.display()));
            return Ok(());
        }
        Stage::Cleaning | Stage::Protected | Stage::Exporting | Stage::Swapped => {}
    }
    use std::os::unix::fs::MetadataExt;
    let id = crymomount::checked_id(entry.vault_id.as_deref().ok_or(Fail::Mismatch)?)?.to_owned();
    let retired = entry.vault.with_file_name(format!(".crymo-retiring-{id}"));
    if let Some(receipt) = entry.retiring {
        if crymomount::export_digest(&target, None)? != receipt.export_digest {
            return Err(Fail::Mismatch);
        }
        let expected = receipt.source;
        if let Some(meta) = metadata_if_present(&retired)? {
            if (meta.dev(), meta.ino()) != expected || !meta.is_dir() {
                return Err(Fail::Mismatch);
            }
            let _state_lock = crymovault::lock_state(&home.state(&id))?;
            let (lease, pinned) = LocalStore::new(&retired).for_retirement()?;
            if pinned != expected {
                return Err(Fail::Mismatch);
            }
            let verifier = cleanup_verifier(&retired, &lease, password)?;
            crymomount::discard_retired_vault(&home, &entry, &retired, verifier.as_ref())?;
            return finish_unprotect(&home, &target, None);
        }
        if metadata_if_present(&entry.vault)?.is_none() {
            let _state_lock = crymovault::lock_state(&home.state(&id))?;
            crymomount::discard_retired_vault(&home, &entry, &retired, None)?;
            return finish_unprotect(&home, &target, None);
        }
    }
    let managed = entry.managed && entry.not_synced && entry.vault.parent() == Some(home.default_vaults().as_path());
    let local = LocalStore::new(&entry.vault);
    let local = if entry.not_synced { local.with_consistent_listing() } else { local };
    let (local, pinned) = if managed {
        match local.for_retirement() {
            Ok((store, identity)) => (store, Some(identity)),
            Err(crymovault::Error::StateInUse) => return Err(crymovault::Error::StateInUse.into()),
            Err(_) => (LocalStore::new(&entry.vault).with_consistent_listing(), None),
        }
    } else {
        (local, None)
    };
    let password = password()?;
    let (vault, _) = open_store(Arc::new(local), Some(home.state(&id)), &password)?;
    drop(password);
    if vault.vault_id().encode() != id || !vault.is_complete() {
        return Err(Fail::Bad("cannot export an incomplete or different vault"));
    }
    if entry.stage == Stage::Cleaning {
        finish_cleanup(&home, &target, &mut entry, &vault)?;
    }
    separate(&home.cache(&id), &home.state(&id))?;
    let mut session = Session::new(vault, home.cache(&id))?;
    session.publish()?;
    let view = session.refresh_export()?;
    let cleanup = pinned.is_some() && view.1.len() == 1 && view.1[0].this_device;
    let verifier = session.object_verifier();
    if cleanup {
        crymomount::validate_vault_for_discard(&entry, &entry.vault, &verifier)?;
    }

    let heads = session.writer_heads();
    install_export(&session, &home, &target, &mut entry, &heads)?;
    if session.refresh_export()? != view || session.writer_heads() != heads {
        return Err(Fail::Mismatch);
    }
    let export_digest = verify_export(&session, &target)?;
    unguard(&target, entry.dir_mode)?;
    sync_directory(&target)?;
    if !cleanup {
        return finish_unprotect(&home, &target, Some(&entry.vault));
    }
    let meta = std::fs::symlink_metadata(&entry.vault)?;
    let identity = (meta.dev(), meta.ino());
    if pinned != Some(identity) || entry.retiring.is_some_and(|old| old.source != identity) {
        return Err(Fail::Mismatch);
    }
    entry.retiring = Some(crymomount::Retirement { source: identity, export_digest });
    Registry::set(&home, &target, &entry)?;
    rename_new(&entry.vault, &retired)?;
    sync_parent(&retired)?;
    #[cfg(debug_assertions)]
    if std::env::var_os("CRYMOMOUNT_TEST_STOP_AT_RETIREMENT").is_some() {
        return Err(Fail::Bad("stopped after vault rename for the test"));
    }
    let moved = std::fs::symlink_metadata(&retired)?;
    if (moved.dev(), moved.ino()) != identity {
        return Err(Fail::Mismatch);
    }
    crymomount::discard_retired_vault(&home, &entry, &retired, Some(&verifier))?;
    finish_unprotect(&home, &target, None)
}

/// Recover the recorded staging tree or write one, then atomically install it.
fn install_export(
    session: &Session,
    home: &Home,
    target: &Path,
    entry: &mut Entry,
    heads: &[(crymovault::Id, crymovault::PageRef)],
) -> Result<(), Fail> {
    let staged = match &entry.export {
        Some(path) if metadata_if_present(path)?.is_some() => Some(path.clone()),
        _ => None,
    };
    let present = metadata_if_present(target)?.is_some();
    let occupied = present && nonempty(target)?;
    if (staged.is_some() || occupied) && entry.export_heads.as_deref().is_some_and(|old| old != heads) {
        return Err(Fail::Bad("the vault changed since the export; move the saved export aside and retry"));
    }
    if entry.stage == Stage::Swapped && staged.is_none() && present && verify_export(session, target).is_ok() {
        return sync_parent(target);
    }
    if occupied {
        return Err(Fail::Bad("the destination contains unverified files; the vault was kept"));
    }

    let destination = match staged {
        Some(path) => {
            verify_export(session, &path)
                .map_err(|_| Fail::Bad("the saved export is incomplete; move it aside and retry"))?;
            path
        }
        None => {
            let path = export_name(target)?;
            entry.export = Some(path.clone());
            entry.export_heads = Some(heads.to_vec());
            entry.stage = Stage::Exporting;
            Registry::set(home, target, entry)?;
            stage("exporting", "exporting the vault …");
            export(session, &path)?;
            stage("verifying", "verifying the export …");
            verify_export(session, &path)?;
            path
        }
    };
    sync_parent(&destination)?;
    entry.stage = Stage::Swapped;
    Registry::set(home, target, entry)?;
    if std::env::var_os("CRYMOMOUNT_TEST_STOP_AT_SWAPPED").is_some() {
        return Err(Fail::Bad("stopped at swapped for the test"));
    }
    if present {
        unguard(target, 0o700)?;
        let finder = target.join(".DS_Store");
        if metadata_if_present(&finder)?.is_some() {
            std::fs::remove_file(finder)?;
        }
        std::fs::remove_dir(target)?;
    }
    rename_new(&destination, target)?;
    sync_parent(target)
}

fn finish_unprotect(home: &Home, target: &Path, retained: Option<&Path>) -> Result<(), Fail> {
    Registry::remove(home, target)?;
    let dir = target.display().to_string();
    if let Some(vault) = retained {
        let path = vault.display().to_string();
        event("unprotected", &[("dir", V::S(&dir)), ("retained_vault", V::S(&path))]);
        say(&format!("unprotected {dir}; the vault was retained at {path}"));
    } else {
        event("unprotected", &[("dir", V::S(&dir))]);
        say(&format!("unprotected {dir}; the vault was deleted"));
    }
    Ok(())
}

fn cleanup_verifier(
    path: &Path,
    store: &LocalStore,
    secret: impl FnOnce() -> Result<Zeroizing<String>, Fail>,
) -> Result<Option<crymovault::ObjectVerifier>, Fail> {
    if metadata_if_present(&path.join(crymovault::header::FILE_NAME))?.is_none() {
        return Ok(None);
    }
    let (_, keys, _) = crymovault::header::open(store, &Secret::Password(&secret()?))?;
    Ok(Some(crymovault::ObjectVerifier::new(keys)))
}

fn metadata_if_present(path: &Path) -> Result<Option<std::fs::Metadata>, Fail> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn rename_new(from: &Path, to: &Path) -> Result<(), Fail> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?;
    Ok(())
}

fn mount(cli: &Cli, mountpoint: &Path) -> Result<(), Fail> {
    if !mountpoint.is_dir() {
        return Err(Fail::Bad("mount point does not exist"));
    }
    let (vault_dir, state, cache, not_synced) = match &cli.vault {
        Some(vault) => (vault.clone(), cli.state.clone(), cli.cache.clone(), cli.not_synced),
        None => {
            let home = Home::from_env();
            let entry = Registry::get(&home, &mountpoint.canonicalize()?)?
                .ok_or(Fail::Bad("the directory is not protected; run crymomount protect, or pass --vault"))?;
            if entry.stage.protecting() {
                return Err(Fail::Bad("protect has not finished; run crymomount protect again"));
            }
            if entry.stage.unprotecting() {
                return Err(Fail::Bad("unprotect has not finished; run crymomount unprotect again"));
            }
            let id = entry.vault_id.clone().ok_or(Fail::Bad("the registry entry has no vault"))?;
            if is_mount_point(mountpoint)? {
                if in_use(&home, &entry) {
                    return Err(Fail::Bad("the directory is already mounted"));
                }
                if !is_own_mount(mountpoint)? {
                    return Err(Fail::Bad("something else is mounted on the directory; unmount it first"));
                }
                // Its CrymoMount process was killed: the dead mount answers nothing. Clear it.
                unmount(mountpoint);
            }
            guard(mountpoint)?;
            (entry.vault, Some(home.state(&id)), Some(home.cache(&id)), entry.not_synced)
        }
    };
    let mut password = password()?;
    let opened = open_vault(&vault_dir, state, not_synced, &password);
    password.zeroize();
    let (vault, state_path) = opened?;
    let cache = cache.unwrap_or_else(|| state_path.with_extension("mount"));
    std::fs::create_dir_all(&cache)?;
    separate(&cache, &state_path)?;
    separate(&cache, &vault_dir)?;
    separate(&cache, mountpoint)?;
    separate(&vault_dir, mountpoint)?;
    if nonempty(mountpoint)? {
        return Err(Fail::Bad(
            "mount point is not empty; files already there are not copied into the vault. Use an empty directory, or crymomount protect",
        ));
    }
    serve(Session::new(vault, cache)?, mountpoint)
}

fn migrate(cli: &Cli, source: &Path, work: &Path) -> Result<(), Fail> {
    let existing = work.join("migrate.cbor").try_exists()?;
    if source.try_exists()? {
        check_open(source)?;
    } else if !existing {
        return Err(Fail::Bad("source directory does not exist"));
    }
    let vault_dir = plain_vault(cli);
    let mut password = password()?;
    let opened = open_vault(&vault_dir, cli.state.clone(), cli.not_synced, &password);
    password.zeroize();
    let mut vault = opened?.0;
    let mut job = if existing {
        let job = Migrate::open(work, &vault_dir)?;
        if job.mount_point() != resolved(source) {
            return Err(Fail::Mismatch);
        }
        job
    } else {
        Migrate::start(source, &vault_dir, work)?
    };
    while !job.import(&mut vault, None)? {}
    job.verify(&mut vault)?;
    job.switch()?;
    say(&format!("migrated {}", job.mount_point().display()));
    Ok(())
}

/// Serves until unmounted; reports `mounted` once the mount answers and `unmounted` at the end.
fn serve(session: Session, mountpoint: &Path) -> Result<(), Fail> {
    THREADS_STARTED.store(true, Ordering::Relaxed);
    let target = mountpoint.to_path_buf();
    let served = crymomount::nfs::serve(session, mountpoint, &mut || {
        event("mounted", &[("dir", V::S(&target.display().to_string()))]);
    });
    if served.is_ok() {
        event("unmounted", &[("dir", V::S(&mountpoint.display().to_string()))]);
    }
    served
}

fn unmount(target: &Path) {
    let quiet = |args: &[&str]| {
        std::process::Command::new(crymomount::tool("umount"))
            .env_remove("CMV_PASSWORD")
            .args(args)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    };
    if !quiet(&[]) {
        quiet(&["-f"]);
    }
}

fn plain_vault(cli: &Cli) -> PathBuf {
    cli.vault.clone().unwrap_or_else(|| PathBuf::from("."))
}

fn store(vault_dir: &Path, not_synced: bool) -> Arc<dyn ObjectStore> {
    let mut store = LocalStore::new(vault_dir);
    if not_synced {
        store = store.with_consistent_listing();
    }
    Arc::new(store)
}

fn open_vault(
    vault_dir: &Path,
    state: Option<PathBuf>,
    not_synced: bool,
    password: &str,
) -> Result<(Vault, PathBuf), Fail> {
    open_store(store(vault_dir, not_synced), state, password)
}

fn open_store(store: Arc<dyn ObjectStore>, state: Option<PathBuf>, password: &str) -> Result<(Vault, PathBuf), Fail> {
    let bytes = crymovault::header::read(store.as_ref(), crymovault::header::FILE_NAME)?;
    let body = crymovault::header::decode(&bytes)?;
    let state_path = state.unwrap_or_else(|| Home::from_env().state(&body.vault_id.encode()));
    let config = VaultConfig {
        register_retired: true,
        page_cache: Some(state_path.with_extension("pages")),
        // A maintenance run holds the session; a bounded share per idle round keeps every
        // round under what the NFS client tolerates (the idle thread in docs/MOUNT.md).
        reclaim_batch_objects: RECLAIM_BATCH_OBJECTS,
        ..VaultConfig::default()
    };
    let (file, mut state) = FileState::open(&state_path)?;
    state.set_label("crymomount");
    let vault =
        Vault::unlock(store, Arc::new(SystemClock), &Secret::Password(password), config, file, state, Access::Write)?;
    Ok((vault, state_path))
}

fn confirm_recovery(key: &RecoveryKey, out: Option<&Path>) -> Result<(), Fail> {
    let text = Zeroizing::new(key.display());
    if out::json() && out.is_none() {
        // The key goes to the program over the pipe; it shows it and asks the person.
        event("recovery_key", &[("key", V::S(text.as_str()))]);
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim() == "confirm" {
            return Ok(());
        }
        return Err(Fail::Bad(
            "the recovery key was not confirmed; run crymomount protect again to start over with a new vault",
        ));
    }
    if let Some(out) = out {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(out)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        sync_parent(out)?;
        say(&format!("recovery key written to {}", out.display()));
        return Ok(());
    }
    println!();
    println!("Recovery key (shown once; it unlocks the vault if the password is forgotten):");
    println!();
    println!("    {}", text.as_str());
    println!();
    println!("When protect finishes, the vault is the only copy of these files. Keep the key outside this computer.");
    let last = text.rsplit('-').next().unwrap_or_default().to_string();
    for _ in 0..3 {
        print!("Type the last group of the recovery key to confirm it is saved: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim().eq_ignore_ascii_case(&last) {
            return Ok(());
        }
        println!("That does not match.");
    }
    Err(Fail::Bad("the recovery key was not confirmed; run crymomount protect again to start over with a new vault"))
}

fn check_open(target: &Path) -> Result<(), Fail> {
    let open = open_files(target)?;
    if open.is_empty() { Ok(()) } else { Err(Fail::InUse(open)) }
}

/// `<name>-<8 hex>`: the directory name without leading dots, so the vault is not hidden.
fn vault_name(target: &Path) -> String {
    let name = target.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let name = name.trim_start_matches('.');
    let name = if name.is_empty() { "vault" } else { name };
    let suffix: [u8; 4] = crymovault::crypto::random_array();
    format!("{name}-{}", suffix.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
}

fn export_name(target: &Path) -> Result<PathBuf, Fail> {
    let name = target.file_name().and_then(|name| name.to_str()).ok_or(Fail::Bad("the directory has no name"))?;
    let suffix = crymovault::Id::random().encode();
    let path = target.with_file_name(format!("{name}.crymo-export-{suffix}"));
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(Fail::Bad("the export directory already exists; retry in a second"));
    }
    Ok(path)
}

fn new_password() -> Result<Zeroizing<String>, Fail> {
    if PASSWORD_STDIN.load(Ordering::Relaxed) || std::env::var_os("CMV_PASSWORD").is_some() {
        return password();
    }
    let first = password()?;
    let second = Zeroizing::new(
        rpassword::prompt_password("Repeat password: ")
            .map_err(|_| Fail::Bad("cannot read from the terminal; set CMV_PASSWORD instead"))?,
    );
    if *first != *second {
        return Err(Fail::Bad("the passwords do not match"));
    }
    Ok(first)
}

/// The password of the vault a previous, interrupted protect made, when it is not the one
/// just typed: only a terminal can be asked for a second one.
fn previous_password() -> Result<Zeroizing<String>, Fail> {
    if PASSWORD_STDIN.load(Ordering::Relaxed) || std::env::var_os("CMV_PASSWORD").is_some() {
        return Err(Fail::Bad(
            "the vault of the previous protect attempt uses a different password; run crymomount unprotect with that password to discard it, then protect again",
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(Fail::Bad(
            "cannot read from the terminal; run crymomount unprotect with the previous password first",
        ));
    }
    say(
        "The vault of the previous protect attempt was made with a different password. It holds no files and will be deleted.",
    );
    password_with("Password of the previous attempt: ")
}

fn password() -> Result<Zeroizing<String>, Fail> {
    password_with("Password: ")
}

/// The password: the first line of stdin with `--password-stdin`, else `CMV_PASSWORD`, else
/// asked at the terminal with `prompt`.
fn password_with(prompt: &str) -> Result<Zeroizing<String>, Fail> {
    if PASSWORD_STDIN.load(Ordering::Relaxed) {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        let password = Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string());
        if password.is_empty() {
            return Err(Fail::Bad("the password must not be empty"));
        }
        return Ok(password);
    }
    if let Ok(password) = std::env::var("CMV_PASSWORD") {
        // Taken once; the processes this one starts (lsof, mount_nfs, umount) must
        // not inherit it. SAFETY: no other thread exists yet (threads start in `serve` and
        // `serve_and_check`, after the password is read; `THREADS_STARTED` checks that), so
        // changing the environment races with nothing.
        debug_assert!(!THREADS_STARTED.load(Ordering::Relaxed), "the environment changes before any thread starts");
        unsafe { std::env::remove_var("CMV_PASSWORD") };
        if password.is_empty() {
            return Err(Fail::Bad("the password must not be empty"));
        }
        return Ok(Zeroizing::new(password));
    }
    if !std::io::stdin().is_terminal() {
        return Err(Fail::Bad("cannot read from the terminal; set CMV_PASSWORD instead"));
    }
    let password = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .map_err(|_| Fail::Bad("cannot read from the terminal; set CMV_PASSWORD instead"))?,
    );
    if password.is_empty() {
        return Err(Fail::Bad("the password must not be empty"));
    }
    Ok(password)
}
