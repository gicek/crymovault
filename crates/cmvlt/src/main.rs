//! `cmvlt`: command-line tool for CrymoVault — manual checks and benchmarks.
//!
//! Passwords are prompted on the terminal (input hidden). For scripts, the environment
//! variables `CMV_PASSWORD`, `CMV_NEW_PASSWORD` and `CMV_RECOVERY_KEY` take precedence.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use crymovault::block::{BlockWriter, FileReader, Owner};
use crymovault::header;
use crymovault::{
    Access, ActivityReport, Change, ContentAlg, CountingStore, DeletionCompaction, DeviceState, FileState, Format, Id,
    KdfParams, Kind, LocalStore, MaintenanceReport, MaintenanceStatus, ManualClock, MemStore, MemoryState, ObjectStore,
    OptimizeOptions, Preview, ReclaimConsent, Recovery, RecoveryKey, RetiredReclaim, RetiredReclaimReport, Role,
    Secret as VaultSecret, Splice, SweepReport, SystemClock, Upload, Vault, VaultConfig,
};

/// Exit codes, for scripts (also listed in `--help`). Usage errors are 2, as in most tools.
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_WRONG_SECRET: i32 = 3;
const EXIT_STATE_IN_USE: i32 = 4;
const EXIT_UNSUPPORTED_FORMAT: i32 = 5;
const EXIT_RETRY: i32 = 6;

const AFTER_HELP: &str = "Exit codes:
  0  success
  1  failure (the message on stderr says what)
  2  invalid command arguments
  3  wrong password or recovery key, or data that failed authentication
  4  this device's state file is in use by another cmvlt or crymomount
  5  the vault uses a format this version does not open
  6  the vault changed under the command; run it again

Environment: CMV_PASSWORD, CMV_NEW_PASSWORD and CMV_RECOVERY_KEY replace the prompts;
CMV_DEVICE_NAME is the name this device joins a vault under (else the computer name).";

#[derive(Parser)]
#[command(name = "cmvlt", version, about = "CrymoVault command-line tool", after_help = AFTER_HELP)]
struct Cli {
    /// Vault directory on the local file system (required by every command that opens a vault;
    /// `bench` and `probe` do not).
    #[arg(long, short = 'v', global = true, value_name = "DIR")]
    vault: Option<PathBuf>,
    /// Device state file (default: ~/.crymovault/{vault id}.cbor); metadata pages are cached beside it in
    /// `<file>.pages/`.
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    /// Unlock with the recovery key instead of the password.
    #[arg(long, global = true)]
    recovery: bool,
    /// The vault directory is not filled by a sync client (iCloud Drive, Dropbox, OneDrive, ...):
    /// a listing is complete at once. Needed to reclaim space; giving it for
    /// a synced folder can delete data other devices have not uploaded yet.
    #[arg(long, global = true)]
    not_synced: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a vault; prints the recovery key once.
    Create,
    /// Show vault and device information.
    Info,
    /// List the device identities that wrote to the vault, and whether each is retired.
    Members,
    /// Retire a device identity that will not write again (`cmvlt members` lists them): it
    /// stops counting for `reclaim --consent`, so a vault with no other active device is
    /// maintained automatically again. Nothing is deleted; a device that writes again is
    /// revived by itself.
    Retire {
        /// The writer identity, as `cmvlt members` prints it.
        writer: String,
    },
    /// What the devices writing to this vault did lately: each one's latest change, and the
    /// newest changes with their names (like `ls`). Ends with the consent token that
    /// `reclaim --consent` takes when other devices write to the vault too.
    Activity {
        /// How many recent changes to list.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show authenticated file metadata without printing its name or reading content.
    Stat { path: String },
    /// What the upload found in a file's content: its format, duration or pixel size, and the
    /// byte ranges a reader starts from. Prints no name and no content bytes.
    Preview {
        path: String,
        /// Work it out for a version that has none (written by `edit`), and save it.
        #[arg(long)]
        refresh: bool,
    },
    /// A file's thumbnail: `set` stores a JPEG or PNG made of the file (cleaned of EXIF, GPS
    /// and other metadata first; the version keeps one it already has), `get` writes it to a
    /// local file (`-` for stdout).
    Thumbnail {
        #[arg(value_parser = ["set", "get"])]
        action: String,
        path: String,
        local: PathBuf,
    },
    /// List a directory.
    Ls { path: Option<String> },
    /// Create a directory (the parent must exist).
    Mkdir { path: String },
    /// Encrypt a local file into the vault (into a directory, or to a full path).
    Put {
        /// Local files, then the vault destination (a directory when several files are given).
        #[arg(required = true, num_args = 2..)]
        args: Vec<String>,
    },
    /// Decrypt a vault file to a local file or directory (`-` for stdout).
    Get { path: String, local: PathBuf },
    /// Change part of a vault file in place; only the new bytes are uploaded.
    Edit {
        path: String,
        #[command(flatten)]
        change: EditChange,
    },
    /// Move into a directory, or move / rename to a full path.
    Mv { from: String, to: String },
    /// Delete a file, or a directory with everything in it.
    Rm { path: String },
    /// Change the password (the keys and the recovery key stay).
    Passwd,
    /// Reclaim space no current view needs. Needs --not-synced.
    /// With --retired, reclaims blocks of content this device removed, including in a synced folder.
    Reclaim {
        /// Only count what would be reclaimed.
        #[arg(long)]
        dry_run: bool,
        /// Reclaim blocks of content versions this device removed (delete, replace, edit).
        #[arg(long)]
        retired: bool,
        /// This device is the only writer, and every other device has finished syncing.
        /// Required to delete with --retired (or --consent). An audit does not need it.
        #[arg(long)]
        single_writer: bool,
        /// Other devices write to this vault too: reclaim anyway, with the token `cmvlt activity`
        /// printed, once you have checked they are done (and synced). If one of them has written
        /// since, nothing is reclaimed: look at `cmvlt activity` again.
        #[arg(long, value_name = "TOKEN")]
        consent: Option<String>,
    },
    /// Tidy the vault's storage, whatever it is. With --not-synced space is reclaimed at once
    /// (as `reclaim`). In a synced folder, or while another device writes through one, what
    /// no device needs is deleted after a grace period: run it again later.
    Optimize {
        /// Also remove the records of deleted entries for good (only where space is
        /// reclaimed at once).
        #[arg(long)]
        purge: bool,
        /// Other devices write to this vault too: the token `cmvlt activity` printed.
        #[arg(long, value_name = "TOKEN")]
        consent: Option<String>,
        /// How long an object must stay unneeded before it is deleted, in days.
        #[arg(long, value_name = "DAYS", default_value_t = 7)]
        grace_days: u64,
    },
    /// Copy everything this vault shows into another vault, made beforehand with `create`
    /// (its password: CMV_NEW_PASSWORD or a prompt). Deleted entries, replaced versions and
    /// the list of devices stay behind. A run that stopped is started again.
    Migrate {
        /// The other vault's directory.
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
        /// The other vault's device state file (default: ~/.crymovault/{vault id}.cbor).
        #[arg(long, value_name = "FILE")]
        to_state: Option<PathBuf>,
        /// The other vault's directory is not filled by a sync client.
        #[arg(long)]
        to_not_synced: bool,
        /// Read every file back from the other vault and compare it with this one.
        #[arg(long)]
        verify: bool,
    },
    /// Content this device made and could not publish (a write cut off, and the vault
    /// tidied more than once before this device came back). Without an action, lists it.
    Drafts {
        #[command(subcommand)]
        action: Option<DraftAction>,
    },
    /// What deleting has left in the vault's metadata; `compact` shrinks deleted entries to
    /// their kind and tombstone (their names and places leave the vault). Only in a vault with
    /// no writer but this device.
    Deletions {
        #[arg(value_parser = ["compact"])]
        action: Option<String>,
    },
    /// What an upload of a local file would record (preview, thumbnails it carries) and how many
    /// dependent reads opening it takes: with only its start and end fetched, and with the
    /// preview's ranges too. Reads only the local file; prints no name and no content.
    Probe { local: PathBuf },
    /// Rebuild files from the blocks alone (no metadata needed) into a local directory.
    /// Paths are as of upload; deleted files not yet reclaimed come back too.
    Recover { local: PathBuf },
    /// Benchmarks (in memory; nothing is written to disk).
    Bench {
        #[command(subcommand)]
        which: Bench,
    },
}

/// Exactly one kind of change per `cmvlt edit`.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct EditChange {
    /// Append a local file to the end.
    #[arg(long, value_name = "LOCAL")]
    append: Option<PathBuf>,
    /// Insert a local file at OFFSET (nothing is overwritten).
    #[arg(long, num_args = 2, value_names = ["OFFSET", "LOCAL"])]
    insert: Option<Vec<String>>,
    /// Overwrite bytes from OFFSET with a local file (may extend the file).
    #[arg(long, num_args = 2, value_names = ["OFFSET", "LOCAL"])]
    write: Option<Vec<String>>,
    /// Replace bytes [START, END) with a local file (any length): the general form of all others.
    #[arg(long, num_args = 3, value_names = ["START", "END", "LOCAL"])]
    replace: Option<Vec<String>>,
    /// Delete LEN bytes from OFFSET.
    #[arg(long, num_args = 2, value_names = ["OFFSET", "LEN"])]
    delete: Option<Vec<u64>>,
    /// Cut the file to SIZE bytes.
    #[arg(long, value_name = "SIZE")]
    truncate: Option<u64>,
}

#[derive(Subcommand)]
enum Bench {
    /// Encryption and decryption throughput per algorithm and chunk size.
    Crypto {
        #[arg(long, default_value_t = 256)]
        mib: u64,
    },
    /// Argon2id unlock time for a grid of parameters.
    Kdf,
    /// Cold open + list of the root while one deep folder holds many files, with request counts
    /// and simulated latency.
    List {
        #[arg(long, default_value_t = 10_000)]
        entries: usize,
        #[arg(long, default_value_t = 80)]
        latency_ms: u64,
    },
    /// Random seeks into a large file: requests and bytes fetched per seek.
    Seek {
        #[arg(long, default_value_t = 256)]
        mib: u64,
        #[arg(long, default_value_t = 200)]
        seeks: u64,
    },
}

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// A message the CLI itself chose: a fixed English literal, so `diagnostic` prints it as it is.
/// Library and I/O errors are not wrapped in it; they are rendered without their payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliError(&'static str);

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for CliError {}

type Secret = zeroize::Zeroizing<String>;

/// The secrets scripts give instead of answering a prompt.
#[derive(Clone, Copy)]
enum SecretEnv {
    Password,
    NewPassword,
    RecoveryKey,
}

impl SecretEnv {
    fn name(self) -> &'static str {
        match self {
            Self::Password => "CMV_PASSWORD",
            Self::NewPassword => "CMV_NEW_PASSWORD",
            Self::RecoveryKey => "CMV_RECOVERY_KEY",
        }
    }
    fn no_terminal(self) -> CliError {
        CliError(match self {
            Self::Password => "cannot read from the terminal; set CMV_PASSWORD instead",
            Self::NewPassword => "cannot read from the terminal; set CMV_NEW_PASSWORD instead",
            Self::RecoveryKey => "cannot read from the terminal; set CMV_RECOVERY_KEY instead",
        })
    }
}

fn from_env(env: SecretEnv) -> Option<Secret> {
    std::env::var(env.name()).ok().filter(|v| !v.is_empty()).map(zeroize::Zeroizing::new)
}

/// Hidden prompt on the terminal (not stdin, so piping output still works).
fn prompt(label: &str, env: SecretEnv) -> Fallible<Secret> {
    let value = rpassword::prompt_password(format!("{label}: ")).map_err(|_| env.no_terminal())?;
    Ok(zeroize::Zeroizing::new(value))
}

/// An existing secret: environment variable, else one hidden prompt.
fn existing(label: &str, env: SecretEnv) -> Fallible<Secret> {
    match from_env(env) {
        Some(value) => Ok(value),
        None => prompt(label, env),
    }
}

/// A new password: environment variable, else prompted twice and compared.
fn new_password(env: SecretEnv) -> Fallible<Secret> {
    if let Some(value) = from_env(env) {
        return Ok(value);
    }
    let first = prompt("New password", env)?;
    if first.is_empty() {
        return Err(CliError("the password must not be empty").into());
    }
    let second = prompt("Repeat new password", env)?;
    if *first != *second {
        return Err(CliError("the passwords do not match").into());
    }
    Ok(first)
}

/// The vault directory, which every command but `bench` and `probe` needs.
fn vault_dir(cli: &Cli) -> &std::path::Path {
    cli.vault.as_deref().expect("main checks --vault before running a vault command")
}

fn state_path(state: &Option<PathBuf>, vault_id: Id) -> PathBuf {
    state.clone().unwrap_or_else(|| {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        home.join(".crymovault").join(format!("{}.cbor", vault_id.encode()))
    })
}

#[derive(Subcommand)]
enum DraftAction {
    /// Write a draft's bytes to a local file.
    Get { id: String, local: PathBuf },
    /// Forget drafts: the IDs given, or all of them.
    Discard { ids: Vec<String> },
}

fn config() -> VaultConfig {
    // `reclaim --retired` is offered here, so what it reclaims is registered.
    VaultConfig { register_retired: true, ..VaultConfig::default() }
}

/// The name this device joins a vault under (`cmvlt members`, `cmvlt activity`), written once with
/// its first commit: `CMV_DEVICE_NAME`, else the computer name (macOS: the name in System
/// Settings), else the host name, else `cmvlt`.
fn device_name() -> String {
    let computer = if cfg!(target_os = "macos") {
        std::process::Command::new("/usr/sbin/scutil")
            .args(["--get", "ComputerName"])
            .env_remove("CMV_PASSWORD")
            .env_remove("CMV_NEW_PASSWORD")
            .env_remove("CMV_RECOVERY_KEY")
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
    } else {
        None
    };
    pick_device_name(std::env::var("CMV_DEVICE_NAME").ok(), computer, host_name())
}

fn host_name() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is valid for its length; gethostname writes at most that many bytes.
    if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } != 0 {
        return None;
    }
    let end = buffer.iter().position(|b| *b == 0).unwrap_or(buffer.len());
    String::from_utf8(buffer[..end].to_vec()).ok()
}

/// The first usable of the chosen name, the computer name and the host name (without its
/// `.local` suffix); `cmvlt` if none is.
fn pick_device_name(chosen: Option<String>, computer: Option<String>, host: Option<String>) -> String {
    let host = host.map(|host| host.trim().trim_end_matches(".local").to_string());
    [chosen, computer, host]
        .into_iter()
        .flatten()
        .map(|name| name.trim().to_string())
        .find(|name| !name.is_empty() && !name.chars().any(char::is_control))
        .unwrap_or_else(|| "cmvlt".to_string())
}

/// Said once per device state, when the state file is new: the label is written into the vault
/// with the first commit, where every member can read it. The user chose it (or it is the
/// computer name), so it is not file content and may be shown.
fn announce_label(label: &str) {
    eprintln!("cmvlt: this device joins the vault as \"{label}\" (set CMV_DEVICE_NAME to use another name)");
}

fn store(cli: &Cli) -> Arc<dyn ObjectStore> {
    let store = LocalStore::new(vault_dir(cli));
    Arc::new(if cli.not_synced { store.with_consistent_listing() } else { store })
}

/// The separate lock inode stays in place when the state file is replaced.
#[cfg(test)]
fn lock_state(path: &std::path::Path) -> Fallible<crymovault::StateLock> {
    Ok(crymovault::lock_state(path)?)
}

/// Complete and sync the plaintext before replacing the destination.
fn download_to(reader: &mut impl Read, target: &std::path::Path) -> Fallible<()> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    copy_large(reader, &mut temp)?;
    temp.as_file().sync_all()?;
    temp.persist(target).map_err(|e| e.error)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Publish a complete recovered file without ever replacing an existing name.
struct RecoveryTemp {
    dir: std::fs::File,
    name: String,
    file: std::fs::File,
}

impl Drop for RecoveryTemp {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(&self.dir, &self.name, rustix::fs::AtFlags::empty());
    }
}

fn recover_to(reader: &mut impl Read, root: &std::path::Path, relative: &std::path::Path, entry: Id) -> Fallible<()> {
    use rustix::fs::{AtFlags, Mode, OFlags, linkat, mkdirat, openat};
    use rustix::io::Errno;
    std::fs::create_dir_all(root)?;
    // The user-selected root is trusted; everything below it is opened relative to handles.
    let mut dir = std::fs::File::open(root.canonicalize()?)?;
    let components: Vec<_> = relative.components().collect();
    if components.is_empty() || components.iter().any(|c| !matches!(c, std::path::Component::Normal(_))) {
        return Err(CliError("invalid recovery path").into());
    }
    for component in &components[..components.len() - 1] {
        let name = component.as_os_str();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match openat(&dir, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                match mkdirat(&dir, name, Mode::RWXU) {
                    Ok(()) => dir.sync_all()?,
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                openat(&dir, name, flags, Mode::empty())?
            }
            Err(e) => return Err(e.into()),
        };
        dir = std::fs::File::from(fd);
    }
    let name = relative.file_name().ok_or(CliError("recovery target has no file name"))?;
    let temporary = format!(".tmp-{}", Id::random().encode());
    let file = std::fs::File::from(openat(
        &dir,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let mut temp = RecoveryTemp { dir, name: temporary, file };
    copy_large(reader, &mut temp.file)?;
    crymovault::store::sync_file(&temp.file)?;
    let mut candidate = name.to_os_string();
    let mut index = 0u64;
    loop {
        match linkat(&temp.dir, &temp.name, &temp.dir, &candidate, AtFlags::empty()) {
            Ok(()) => {
                crymovault::store::sync_file(&temp.dir)?;
                return Ok(());
            }
            Err(Errno::EXIST) => {
                index += 1;
                candidate = name.to_os_string();
                candidate.push(format!(" (recovered {} {index})", entry.short()));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The vault keeps the state file locked and saves it while writing (an interrupted write is
/// published from it by the next command).
fn open(cli: &Cli, config: VaultConfig) -> Fallible<Vault> {
    let store = store(cli);
    let body = header::decode(&header::read(store.as_ref(), header::FILE_NAME)?)?;
    let path = state_path(&cli.state, body.vault_id);
    // Metadata pages are cached beside the state file (docs/FORMAT.md, page cache): `<state>.pages/`.
    let config = VaultConfig { page_cache: Some(path.with_extension("pages")), ..config };
    // The state file is written with the first commit; until then the device is new here.
    let new_device = !path.try_exists()?;
    let (file, mut state) = FileState::open(path)?;
    let label = device_name();
    if new_device {
        announce_label(&label);
    }
    state.set_label(&label);
    let vault = if cli.recovery {
        let key = RecoveryKey::parse(&existing("Recovery key", SecretEnv::RecoveryKey)?)?;
        Vault::unlock(store, Arc::new(SystemClock), &VaultSecret::Recovery(&key), config, file, state, Access::Write)?
    } else {
        let password = existing("Password", SecretEnv::Password)?;
        Vault::unlock(
            store,
            Arc::new(SystemClock),
            &VaultSecret::Password(&password),
            config,
            file,
            state,
            Access::Write,
        )?
    };
    Ok(vault)
}

/// Vault paths are always absolute; `.` is dropped and `..` goes up, so `video`, `/video`,
/// `./video/` and `video/x/..` all mean the same directory.
fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    format!("/{}", parts.join("/"))
}

fn split(path: &str) -> Fallible<(String, String)> {
    let cleaned = clean(path);
    match cleaned.rsplit_once('/') {
        Some((parent, name)) if !name.is_empty() => Ok((parent.to_string(), name.to_string())),
        _ => Err(CliError("not a file path").into()),
    }
}

/// Where a `put` / `mv` lands, like `cp` and `mv`: an existing directory (or a path ending in
/// `/`) receives the item under `default_name`; anything else is the full new path.
fn destination(vault: &Vault, path: &str, default_name: &str) -> Fallible<(Id, String)> {
    let cleaned = clean(path);
    if let Ok(id) = vault.resolve(&cleaned)
        && (id == Id::ROOT || vault.stat(id)?.kind == Kind::Dir)
    {
        return Ok((id, default_name.to_string()));
    }
    if path.ends_with('/') {
        return Err(CliError("no such directory").into());
    }
    let (parent, name) = split(&cleaned)?;
    Ok((vault.resolve(&parent)?, name))
}

/// `deletions compact` refused: the vault has writers besides this device.
const NOT_ONLY_WRITER: CliError =
    CliError("not compacted: the vault has other writers; compacting is only safe with this device as the only writer");
/// `deletions compact` refused: discovery could not read every writer.
const WRITER_INCOMPLETE: CliError = CliError("not compacted: another writer could not be read completely");
/// `reclaim --retired` without a declaration that the other devices are done.
const RETIRED_NEEDS_DECLARATION: CliError =
    CliError("reclaim --retired deletes only with --single-writer or --consent");
const BAD_CONSENT: CliError = CliError("invalid consent token; copy it from cmvlt activity");
const BAD_WRITER: CliError = CliError("invalid writer identity; copy it from cmvlt members");
const BAD_DRAFT: CliError = CliError("invalid draft ID; copy it from cmvlt drafts");
const CANNOT_OPEN_LOCAL: CliError = CliError("cannot open local file");
/// `thumbnail set`: the local image is refused before it is read in.
const THUMBNAIL_TOO_LARGE: CliError = CliError("the local image is larger than the 64 KiB thumbnail limit");

/// The library error behind a failure, if there is one (directly, or inside an `io::Error`).
fn library_error<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a crymovault::Error> {
    if let Some(error) = error.downcast_ref::<crymovault::Error>() {
        return Some(error);
    }
    error.downcast_ref::<std::io::Error>()?.get_ref()?.downcast_ref::<crymovault::Error>()
}

/// What `cmvlt` prints and returns for a failure. Only three sources are rendered: library
/// errors (their Display carries no payload), I/O errors (as a fixed phrase, since the OS text
/// can name files or be localized) and the CLI's own `CliError` literals. Anything else prints
/// "operation failed", so a message reaches the terminal only by construction.
fn outcome(error: &(dyn std::error::Error + 'static)) -> (i32, String) {
    if let Some(error) = library_error(error) {
        let code = match error {
            crymovault::Error::WrongPassword | crymovault::Error::Unauthentic | crymovault::Error::HeaderTampered => {
                EXIT_WRONG_SECRET
            }
            crymovault::Error::StateInUse => EXIT_STATE_IN_USE,
            crymovault::Error::UnsupportedFormat(_) => EXIT_UNSUPPORTED_FORMAT,
            crymovault::Error::StaleVersion | crymovault::Error::HeaderChanged => EXIT_RETRY,
            _ => EXIT_FAILURE,
        };
        return (code, error.to_string());
    }
    if error.is::<std::io::Error>() {
        return (EXIT_FAILURE, "local I/O error".into());
    }
    if let Some(CliError(message)) = error.downcast_ref::<CliError>() {
        return (EXIT_FAILURE, (*message).into());
    }
    (EXIT_FAILURE, "operation failed".into())
}

/// The message alone, for tests.
#[cfg(test)]
fn diagnostic(error: &(dyn std::error::Error + 'static)) -> String {
    outcome(error).1
}

fn usage_error(message: &str) -> ! {
    eprintln!("cmvlt: {message}; use --help for usage");
    std::process::exit(EXIT_USAGE);
}

fn main() {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if matches!(error.kind(), clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion) {
            error.exit();
        }
        usage_error("invalid command arguments");
    });
    if cli.vault.is_none() && !matches!(cli.command, Command::Bench { .. } | Command::Probe { .. }) {
        usage_error("--vault <DIR> is required");
    }
    if let Err(error) = run(&cli) {
        let (code, message) = outcome(error.as_ref());
        eprintln!("cmvlt: {message}");
        std::process::exit(code);
    }
}

fn run(cli: &Cli) -> Fallible<()> {
    match &cli.command {
        Command::Create => {
            let store = store(cli);
            let password = new_password(SecretEnv::Password)?;
            let prepared = Vault::prepare_create(store, &password, config())?;
            let path = state_path(&cli.state, prepared.vault_id());
            let (file, mut device) = FileState::open(&path)?;
            if path.try_exists()? {
                return Err(CliError("the state file already exists").into());
            }
            let label = device_name();
            announce_label(&label);
            device.set_label(&label);
            let mut output = std::io::stdout().lock();
            writeln!(output, "vault {}", prepared.vault_id().encode())?;
            writeln!(
                output,
                "recovery key (shown once): {}",
                zeroize::Zeroizing::new(prepared.recovery_key().display()).as_str()
            )?;
            output.flush()?;
            prepared.publish(Arc::new(SystemClock), file, device)?;
            return Ok(());
        }
        Command::Bench { which } => return bench(which),
        Command::Recover { local } => return recover(cli, local),
        Command::Probe { local } => return probe(local),
        _ => {}
    }
    let opened_with = match &cli.command {
        Command::Optimize { grace_days, .. } => {
            VaultConfig { sweep_grace_ms: grace_days.saturating_mul(24 * 60 * 60 * 1000), ..config() }
        }
        _ => config(),
    };
    let mut vault = open(cli, opened_with)?;
    match &cli.command {
        Command::Info => {
            println!("vault     {}", vault.vault_id().encode());
            let members = vault.members();
            if let Some(me) = members.iter().find(|m| m.this_device) {
                println!("writer    {}", me.writer.encode());
            }
            println!("writers   {}", members.len());
            println!("complete  {}", if vault.is_complete() { "yes" } else { "no" });
        }
        Command::Members => {
            for member in vault.members() {
                let mark = match (member.this_device, member.retired) {
                    (true, _) => " (this device)",
                    (false, true) => " (retired)",
                    (false, false) => "",
                };
                println!("{}  {:>8}  {}{mark}", member.writer.encode(), member.seq, member.label);
            }
        }
        Command::Retire { writer } => {
            let writer = Id::decode(writer).ok_or(BAD_WRITER)?;
            vault.retire_writer(writer)?;
        }
        Command::Activity { limit } => {
            let report = vault.activity(*limit)?;
            print_activity(&report);
            println!("consent token: {}", vault.reclaim_consent().to_token());
        }
        Command::Stat { path } => {
            let file = vault.open_read_only_file(vault.resolve(&clean(path))?)?;
            let info = file.info();
            println!("id {}", info.node.encode());
            println!("size_bytes {}", info.size);
            println!("mtime_ms {}", info.mtime_ms);
            if let Some(created) = info.created_ms {
                println!("created_ms {created}");
            }
            println!("version {}", info.version.iter().map(|b| format!("{b:02x}")).collect::<String>());
            println!("object_count {}", info.object_count);
            println!("ciphertext_bytes {}", info.ciphertext_bytes);
            println!("algorithms {:?}", info.algorithms);
        }
        Command::Preview { path, refresh } => {
            let node = vault.resolve(&clean(path))?;
            let preview = if *refresh { vault.refresh_preview(node)? } else { vault.preview(node)? };
            match preview {
                None => println!("no preview"),
                Some(preview) => print_preview(&preview),
            }
            if let Some((thumbnail, _)) = vault.thumbnail(node)? {
                let format = if thumbnail.format == Format::Png { "png" } else { "jpeg" };
                println!("thumbnail {format} {}x{} {}", thumbnail.width, thumbnail.height, thumbnail.size);
            }
        }
        Command::Thumbnail { action, path, local } => {
            let node = vault.resolve(&clean(path))?;
            if action == "set" {
                let image = read_thumbnail(local)?;
                let set = vault.set_thumbnails(vec![(node, image)])?;
                println!("{}", if set[0] { "thumbnail set" } else { "the file already has a thumbnail" });
            } else {
                let Some((_, bytes)) = vault.thumbnail(node)? else {
                    return Err(CliError("the file has no thumbnail").into());
                };
                if local.as_os_str() == "-" {
                    std::io::Write::write_all(&mut std::io::stdout().lock(), &bytes)?;
                } else {
                    // Like `get`: complete in a temporary file beside the target, then renamed in.
                    if local.is_dir() {
                        return Err(CliError("the local path is a directory; name the image file").into());
                    }
                    download_to(&mut bytes.as_slice(), local)?;
                }
            }
        }
        Command::Ls { path } => {
            let dir = vault.resolve(&clean(path.as_deref().unwrap_or("/")))?;
            for item in vault.list(dir)? {
                let mark = if item.kind == Kind::Dir { "/" } else { "" };
                let size = if item.kind == Kind::Dir {
                    "-".to_string()
                } else if item.incomplete {
                    "incomplete".to_string()
                } else {
                    item.size.to_string()
                };
                if item.kind == Kind::Symlink {
                    println!("{:>14}  {} -> {}", "link", item.name, vault.read_link(item.id)?);
                    continue;
                }
                println!("{size:>14}  {}{mark}", item.name);
            }
            if !vault.is_complete() {
                eprintln!("cmvlt: some writers could not be read; the listing may be incomplete");
            }
        }
        Command::Mkdir { path } => {
            let (parent, name) = split(path)?;
            let parent = vault.resolve(&parent)?;
            vault.mkdir(parent, &name)?;
            maintain_if_due(&mut vault)?;
        }
        Command::Put { args } => {
            let (target, locals) = args.split_last().expect("clap requires two or more");
            let mut uploads = Vec::with_capacity(locals.len());
            let mut parent = None;
            let mut total = 0u64;
            for local in locals {
                let local = PathBuf::from(local);
                let local_name = local
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or(CliError("a local path has no file name"))?
                    .to_string();
                let (dir, name) = destination(&vault, target, &local_name)?;
                if locals.len() > 1 && name != local_name {
                    return Err(CliError("with several files the destination must be a directory").into());
                }
                parent = Some(dir);
                let file = std::fs::File::open(&local)?;
                let size = file.metadata()?.len();
                total += size;
                uploads.push(Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name,
                    size,
                    reader: Box::new(file),
                });
            }
            let started = Instant::now();
            vault.put_files(parent.expect("at least one file"), uploads)?;
            report("put", total, started.elapsed());
            print_retired_note(&vault)?;
            maintain_if_due(&mut vault)?;
        }
        Command::Get { path, local } => {
            let id = vault.resolve(&clean(path))?;
            let mut reader = vault.open_file(id)?;
            let started = Instant::now();
            let size = reader.size();
            if local.as_os_str() == "-" {
                copy_large(&mut reader, &mut std::io::stdout().lock())?;
            } else {
                // An existing local directory receives the file under its vault name.
                let target = if local.is_dir() { local.join(&vault.stat(id)?.name) } else { local.clone() };
                if local.as_os_str().to_string_lossy().ends_with('/') && !local.is_dir() {
                    return Err(CliError("local directory does not exist").into());
                }
                download_to(&mut reader, &target)?;
                report("get", size, started.elapsed());
            }
        }
        Command::Edit { path, change } => {
            let id = vault.resolve(&clean(path))?;
            let size = vault.stat(id)?.size;
            let open_local = |p: &str| -> Fallible<(std::fs::File, u64)> {
                let file = std::fs::File::open(p).map_err(|_| CANNOT_OPEN_LOCAL)?;
                let len = file.metadata()?.len();
                Ok((file, len))
            };
            let offset = |text: &str| -> Fallible<u64> { Ok(text.parse().map_err(|_| CliError("not an offset"))?) };
            let splice = if let Some(local) = &change.append {
                let (file, len) = open_local(&local.to_string_lossy())?;
                Splice { start: size, end: size, len, data: Box::new(file) }
            } else if let Some(args) = &change.insert {
                let (file, len) = open_local(&args[1])?;
                let at = offset(&args[0])?;
                Splice { start: at, end: at, len, data: Box::new(file) }
            } else if let Some(args) = &change.write {
                let (file, len) = open_local(&args[1])?;
                let at = offset(&args[0])?;
                Splice { start: at, end: (at.saturating_add(len)).min(size).max(at), len, data: Box::new(file) }
            } else if let Some(args) = &change.replace {
                let (file, len) = open_local(&args[2])?;
                Splice { start: offset(&args[0])?, end: offset(&args[1])?, len, data: Box::new(file) }
            } else if let Some(args) = &change.delete {
                Splice {
                    start: args[0],
                    end: args[0].saturating_add(args[1]),
                    len: 0,
                    data: Box::new(std::io::empty()),
                }
            } else {
                let to = change.truncate.expect("clap requires one change");
                Splice { start: to.min(size), end: size, len: 0, data: Box::new(std::io::empty()) }
            };
            let base = vault.content_version(id)?;
            vault.edit(id, &base, vec![splice])?;
            println!("{} bytes", vault.stat(id)?.size);
            print_retired_note(&vault)?;
            maintain_if_due(&mut vault)?;
        }
        Command::Mv { from, to } => {
            let id = vault.resolve(&clean(from))?;
            let current = vault.stat(id)?.name;
            let (parent, name) = destination(&vault, to, &current)?;
            vault.rename(id, parent, &name)?;
            maintain_if_due(&mut vault)?;
        }
        Command::Rm { path } => {
            let id = vault.resolve(&clean(path))?;
            vault.remove(id)?;
            print_retired_note(&vault)?;
            maintain_if_due(&mut vault)?;
        }
        Command::Passwd => vault.change_password(&new_password(SecretEnv::NewPassword)?)?,
        Command::Reclaim { dry_run, retired, single_writer, consent } => {
            let consent = consent.as_deref().map(ReclaimConsent::from_token).transpose().map_err(|_| BAD_CONSENT)?;
            let consent = consent.filter(|_| !dry_run);
            if *retired {
                let report = match &consent {
                    Some(consent) => vault.reclaim_retired_with_consent(consent)?,
                    None if *dry_run => vault.reclaim_retired(RetiredReclaim::Audit)?,
                    None if *single_writer => vault.reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter)?,
                    None => return Err(RETIRED_NEEDS_DECLARATION.into()),
                };
                print_retired(&report);
            } else {
                let report = match &consent {
                    Some(consent) => vault.maintain_with_consent(consent)?,
                    None => vault.maintain(!dry_run)?,
                };
                print_report(&report);
            }
        }
        Command::Optimize { purge, consent, .. } => {
            let consent = consent.as_deref().map(ReclaimConsent::from_token).transpose().map_err(|_| BAD_CONSENT)?;
            let report = vault.optimize(&OptimizeOptions { consent, purge: *purge })?;
            if let Some(reclaim) = &report.reclaim {
                print_report(reclaim);
                if reclaim.purged > 0 {
                    println!("{} deleted entries removed for good", reclaim.purged);
                }
            }
            if let Some(sweep) = &report.sweep {
                if report.compacted_blocks > 0 {
                    println!("{} block(s) ({} bytes) compacted", report.compacted_blocks, report.compacted_bytes);
                }
                print_sweep(sweep);
            }
        }
        Command::Migrate { to, to_state, to_not_synced, verify } => {
            let store = LocalStore::new(to);
            let store: Arc<dyn ObjectStore> =
                Arc::new(if *to_not_synced { store.with_consistent_listing() } else { store });
            let body = header::decode(&header::read(store.as_ref(), header::FILE_NAME)?)?;
            if body.vault_id == vault.vault_id() {
                return Err(CliError("the other vault is this vault").into());
            }
            let path = state_path(to_state, body.vault_id);
            let config = VaultConfig { page_cache: Some(path.with_extension("pages")), ..config() };
            let (file, mut state) = FileState::open(path)?;
            state.set_label(&device_name());
            let password = existing("Password of the other vault", SecretEnv::NewPassword)?;
            let secret = VaultSecret::Password(&password);
            let mut target = Vault::unlock(store, Arc::new(SystemClock), &secret, config, file, state, Access::Write)?;
            let options = crymovault::migrate::MigrateOptions { verify: *verify };
            let report = crymovault::migrate::migrate(&vault, &mut target, &options, &mut |_| {})?;
            println!(
                "copied {} file(s) ({} bytes), {} folder(s), {} link(s), {} hard link(s); {} already there, {} unfinished upload(s) left out, {} verified",
                report.files,
                report.bytes,
                report.directories,
                report.links,
                report.hard_links,
                report.already_there,
                report.incomplete,
                report.verified
            );
        }
        Command::Drafts { action } => match action {
            None => {
                let drafts = vault.drafts()?;
                for draft in &drafts {
                    println!("{}  {:>12} bytes", draft.id.encode(), draft.size);
                }
                if drafts.is_empty() {
                    println!("no drafts");
                }
            }
            Some(DraftAction::Get { id, local }) => {
                let id = Id::decode(id).ok_or(BAD_DRAFT)?;
                download_to(&mut vault.open_draft(id)?, local)?;
            }
            Some(DraftAction::Discard { ids }) => {
                let ids = if ids.is_empty() {
                    vault.drafts()?.into_iter().map(|draft| draft.id).collect()
                } else {
                    ids.iter().map(|id| Id::decode(id).ok_or(BAD_DRAFT)).collect::<Result<Vec<Id>, _>>()?
                };
                vault.discard_drafts(&ids)?;
                println!("discarded {} draft(s)", ids.len());
            }
        },
        Command::Deletions { action } => {
            if action.as_deref() == Some("compact") {
                match vault.compact_deletions()? {
                    DeletionCompaction::Compacted { entries, commits } => {
                        println!("compacted {entries} deleted entries in {commits} commit(s)");
                        maintain_if_due(&mut vault)?;
                    }
                    DeletionCompaction::OtherWriters { .. } => {
                        return Err(NOT_ONLY_WRITER.into());
                    }
                    DeletionCompaction::Incomplete => {
                        return Err(WRITER_INCOMPLETE.into());
                    }
                }
            }
            let d = vault.deletions()?;
            println!(
                "{} deleted entries: {} compact, {} full ({} bytes; {} bytes compacted); {} other writer(s)",
                d.deleted, d.compact, d.compactable, d.compactable_bytes, d.compacted_bytes, d.other_writers
            );
        }
        Command::Create | Command::Bench { .. } | Command::Recover { .. } | Command::Probe { .. } => unreachable!(),
    }
    Ok(())
}

fn recover(cli: &Cli, local: &std::path::Path) -> Fallible<()> {
    let store = store(cli);
    let recovery = if cli.recovery {
        let key = RecoveryKey::parse(&existing("Recovery key", SecretEnv::RecoveryKey)?)?;
        Recovery::scan(store, &VaultSecret::Recovery(&key))?
    } else {
        Recovery::scan(store, &VaultSecret::Password(&existing("Password", SecretEnv::Password)?))?
    };
    let (mut written, mut bytes, mut incomplete) = (0, 0u64, 0);
    for file in &recovery.files {
        if file.missing > 0 {
            eprintln!("incomplete file skipped ({} of {} bytes missing)", file.missing, file.size);
            incomplete += 1;
            continue;
        }
        let relative: PathBuf = file.path.split('/').filter(|p| !p.is_empty() && *p != "." && *p != "..").collect();
        recover_to(&mut recovery.open(file)?, local, &relative, file.entry)?;
        written += 1;
        bytes += file.size;
    }
    println!(
        "recovered {written} file(s), {bytes} bytes; {incomplete} incomplete; {} unreadable block(s)",
        recovery.unreadable.len()
    );
    Ok(())
}

/// `thumbnail set`: the local image, refused before it is read when it is over the limit the
/// library keeps for a thumbnail (its size is checked, then the read is capped as well, since
/// the file can grow in between).
fn read_thumbnail(local: &std::path::Path) -> Fallible<Vec<u8>> {
    let limit = crymovault::MAX_THUMBNAIL as u64;
    let file = std::fs::File::open(local).map_err(|_| CANNOT_OPEN_LOCAL)?;
    if file.metadata()?.len() > limit {
        return Err(THUMBNAIL_TOO_LARGE.into());
    }
    let mut image = Vec::new();
    file.take(limit + 1).read_to_end(&mut image)?;
    if image.len() as u64 > limit {
        return Err(THUMBNAIL_TOO_LARGE.into());
    }
    Ok(image)
}

/// `io::copy` moves 8 KiB at a time; large reads let the reader fetch and decrypt in bulk.
fn copy_large(reader: &mut impl Read, writer: &mut impl Write) -> std::io::Result<u64> {
    let mut buffer = vec![0u8; 4 << 20];
    let mut total = 0;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buffer[..n])?;
        total += n as u64;
    }
}

/// `cmvlt probe`: the upload's probe over a local file (docs/INTEGRATION.md, prefetching by format).
/// Rounds count dependent reads: one for what is fetched at once (the first 64 KiB and the last
/// 128 KiB, plus the preview's ranges when known), one more for each read outside it.
fn probe(local: &std::path::Path) -> Fallible<()> {
    use std::io::{Read, Seek, SeekFrom};
    const HEAD: u64 = 64 << 10;
    const TAIL: u64 = 128 << 10;
    let mut file = std::fs::File::open(local).map_err(|_| CANNOT_OPEN_LOCAL)?;
    let size = file.metadata()?.len();
    let inspection = crymovault::preview::inspect(size, |offset, len| {
        let mut bytes = vec![0; len as usize];
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(&mut bytes))
            .map_err(crymovault::Error::from)?;
        Ok(bytes)
    })?;
    println!("size_bytes {size}");
    match &inspection.preview {
        None => println!("no preview"),
        Some(preview) => print_preview(preview),
    }
    for thumbnail in &inspection.thumbnails {
        match thumbnail.kept {
            Some((format, width, height, bytes)) => {
                let format = if format == Format::Png { "png" } else { "jpeg" };
                println!("carried_thumbnail {} bytes, kept {format} {width}x{height} {bytes}", thumbnail.bytes);
            }
            None => println!("carried_thumbnail {} bytes, refused", thumbnail.bytes),
        }
    }
    let inside = |(offset, len): (u64, u64), ranges: &[(u64, u64)]| {
        ranges.iter().any(|(start, n)| offset >= *start && offset + len <= start + n)
    };
    let edges = [(0, HEAD.min(size)), (size.saturating_sub(TAIL), TAIL.min(size))];
    let mut hinted = edges.to_vec();
    hinted.extend(inspection.preview.iter().flat_map(|p| p.ranges.iter().map(|r| (r.offset, r.len))));
    let outside = |ranges: &[(u64, u64)]| inspection.reads.iter().filter(|read| !inside(**read, ranges)).count();
    let bytes: u64 = inspection.reads.iter().map(|(_, len)| len).sum();
    println!("probe_reads {} ({bytes} bytes)", inspection.reads.len());
    println!("rounds_head_tail {}", 1 + outside(&edges));
    if inspection.preview.as_ref().is_some_and(|p| !p.ranges.is_empty()) {
        let fetched: u64 = hinted.iter().map(|(_, len)| len).sum();
        println!("rounds_with_preview {} ({fetched} bytes fetched at once)", 1 + outside(&hinted));
    }
    Ok(())
}

/// `cmvlt preview`: one fact per line, no name and no content bytes.
fn print_preview(preview: &Preview) {
    let format = match preview.format {
        Format::Bmff => "bmff",
        Format::Zip => "zip",
        Format::Pdf => "pdf",
        Format::Jpeg => "jpeg",
        Format::Png => "png",
    };
    println!("format {format}");
    if let Some(ms) = preview.duration_ms {
        println!("duration_ms {ms}");
    }
    if let Some((width, height)) = preview.pixels {
        println!("pixels {width}x{height}");
    }
    for range in &preview.ranges {
        let role = match range.role {
            Role::Movie => "movie",
            Role::Meta => "meta",
            Role::CentralDirectory => "central_directory",
            Role::EndOfCentralDirectory => "end_of_central_directory",
            Role::CrossReference => "cross_reference",
        };
        println!("range {role} {} {}", range.offset, range.len);
    }
}

/// After a writing command: maintenance when enough has piled up (docs/FORMAT.md, maintenance
/// triggers), only where `--not-synced` declared complete listings; the same policy the mount uses.
fn maintain_if_due(vault: &mut Vault) -> Fallible<()> {
    if let Some(report) = vault.maintain_if_due()? {
        print_report(&report);
    }
    Ok(())
}

fn print_report(report: &MaintenanceReport) {
    println!(
        "{:?}: generation {}, {} objects ({} bytes) reclaimable, {} deleted, {} block(s) ({} bytes) compacted",
        report.status,
        report.generation,
        report.objects,
        report.bytes,
        report.deleted,
        report.compacted_blocks,
        report.compacted_bytes
    );
    consent_hint(report.status);
}

/// What to do when reclaiming waits for the user (docs/DESIGN.md, reclaiming).
fn consent_hint(status: MaintenanceStatus) {
    if status == MaintenanceStatus::NeedsConsent {
        println!(
            "other devices write to this vault: run cmvlt activity, check they are done, then cmvlt reclaim --consent <token>"
        );
    }
}

fn print_activity(report: &ActivityReport) {
    let label = |writer: Option<Id>| match writer {
        Some(writer) => report
            .writers
            .iter()
            .find(|w| w.writer == writer)
            .map(|w| if w.label.is_empty() { writer.encode() } else { w.label.clone() })
            .unwrap_or_else(|| writer.encode()),
        None => "(maintenance)".to_string(),
    };
    println!("writers");
    for writer in &report.writers {
        let mark = match (writer.this_device, writer.retired) {
            (true, _) => " (this device)",
            (false, true) => " (retired)",
            (false, false) => "",
        };
        let last = writer.last_change_ms.map_or_else(|| "nothing left".to_string(), utc);
        println!(
            "  {}{mark}  commit {}  last change {last}  latest in {} entries",
            label(Some(writer.writer)),
            writer.seq,
            writer.latest_changes
        );
    }
    println!("recent");
    for activity in &report.recent {
        let change = match activity.change {
            Change::Added => "added",
            Change::Modified => "modified",
            Change::Moved => "moved",
            Change::Attributes => "attributes",
            Change::Deleted => "deleted",
        };
        let kind = match activity.kind {
            Kind::File => "file",
            Kind::Dir => "folder",
            Kind::Symlink => "link",
            _ => "special",
        };
        let path = match (&activity.folder, &activity.name) {
            (Some(folder), Some(name)) if folder.is_empty() => format!("/{name}"),
            (Some(folder), Some(name)) => format!("/{folder}/{name}"),
            (None, Some(name)) => format!(".../{name}"),
            (_, None) => "(name not kept)".to_string(),
        };
        println!("  {}  {change:<10}  {kind:<6}  {path}  {}", utc(activity.time_ms), label(activity.writer));
    }
    if !report.complete {
        println!("(a writer could not be read completely: changes may be missing)");
    }
}

/// `YYYY-MM-DD HH:MM:SS UTC` for milliseconds since the epoch (days to civil date: Howard
/// Hinnant's algorithm).
fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC", rest / 3600, rest / 60 % 60, rest % 60)
}

fn print_sweep(report: &SweepReport) {
    println!(
        "{:?}: {} object(s) ({} bytes) deleted, {} ({} bytes) waiting out the grace period, {} ({} bytes) due",
        report.status,
        report.deleted,
        report.deleted_bytes,
        report.waiting,
        report.waiting_bytes,
        report.due,
        report.due_bytes
    );
    if let Some(due) = report.next_due_ms {
        let now = crymovault::Clock::now_ms(&SystemClock);
        let hours = due.saturating_sub(now).div_ceil(60 * 60 * 1000);
        println!("run `cmvlt optimize` again in about {hours} hour(s) to delete what is waiting");
    }
}

fn print_retired(report: &RetiredReclaimReport) {
    println!(
        "{:?}: {} version(s) registered, {} not recorded, {} not yet confirmed, {} block(s) still referenced, {} absent, {} block(s) ({} bytes) reclaimable, {} block(s) ({} bytes) deleted",
        report.status,
        report.registered,
        report.unrecorded,
        report.unconfirmed,
        report.protected_blocks,
        report.absent_blocks,
        report.reclaimable_blocks,
        report.reclaimable_bytes,
        report.deleted_blocks,
        report.deleted_bytes
    );
    consent_hint(report.status);
}

fn print_retired_note(vault: &Vault) -> Fallible<()> {
    let report = vault.retired_report()?;
    if report.registered > 0 || report.unrecorded > 0 {
        println!("retired content: {} version(s) registered, {} not recorded", report.registered, report.unrecorded);
    }
    Ok(())
}

fn report(what: &str, bytes: u64, elapsed: Duration) {
    let mib = bytes as f64 / (1 << 20) as f64;
    eprintln!(
        "{what}: {mib:.1} MiB in {:.2}s ({:.0} MiB/s)",
        elapsed.as_secs_f64(),
        mib / elapsed.as_secs_f64().max(1e-9)
    );
}

/// A vault for benchmarks: test KDF parameters, device state in memory.
fn test_vault(store: Arc<dyn ObjectStore>, clock: Arc<ManualClock>) -> Fallible<(Vault, Arc<MemoryState>)> {
    let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
    let state = MemoryState::new();
    let (vault, _) =
        Vault::prepare_create(store, "bench", config)?.publish(clock, state.clone(), DeviceState::new())?;
    Ok((vault, state))
}

/// A device unlocking the benchmark vault for the first time, reading only.
fn cold(store: Arc<dyn ObjectStore>, clock: Arc<ManualClock>) -> Fallible<Vault> {
    let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
    let secret = VaultSecret::Password("bench");
    Ok(Vault::unlock(store, clock, &secret, config, MemoryState::new(), DeviceState::new(), Access::Read)?)
}

fn bench(which: &Bench) -> Fallible<()> {
    match which {
        Bench::Crypto { mib } => {
            let data: Vec<u8> = (0..(mib << 20)).map(|i| (i % 251) as u8).collect();
            let (_, _, keys, _) = header::create("bench", KdfParams::TEST)?;
            // Sealing and opening split a block's sub-blocks over every core (`block::parallel_map`).
            let threads = std::thread::available_parallelism().map(|t| t.get()).unwrap_or(1);
            println!("8 MiB blocks, {mib} MiB in memory, {threads} thread(s)");
            println!("{:<20} {:>12} {:>12}", "algorithm", "encrypt", "decrypt");
            for alg in [ContentAlg::Aes256Gcm, ContentAlg::ChaCha20Poly1305] {
                let store: Arc<dyn ObjectStore> = Arc::new(MemStore::new(Arc::new(ManualClock::new(0))));
                let started = Instant::now();
                let mut writer = BlockWriter::new(store.clone(), &keys, alg, 0);
                let owner = Owner::File {
                    entry: Id::random(),
                    path: "/bench".into(),
                    versions: Default::default(),
                    size: data.len() as u64,
                };
                let mut segments = writer.write_bytes(&data, &owner, 0)?;
                writer.finish()?.place(&mut segments)?;
                let enc_time = started.elapsed();
                let started = Instant::now();
                let mut reader = FileReader::open(store, &keys, &segments, data.len() as u64)?;
                let mut sink = Vec::with_capacity(data.len());
                reader.read_to_end(&mut sink)?;
                let dec_time = started.elapsed();
                assert!(sink == data);
                let rate = |d: Duration| format!("{:.0} MiB/s", *mib as f64 / d.as_secs_f64());
                println!("{:<20} {:>12} {:>12}", format!("{alg:?}"), rate(enc_time), rate(dec_time));
            }
        }
        Bench::Kdf => {
            // One lane, as the vault's default parameters use (`KdfParams::DEFAULT`).
            let p = KdfParams::DEFAULT.p;
            println!("Argon2id, p = {p} (the vault's setting); m and t vary");
            println!("{:>8} {:>3} {:>3} {:>10}", "m (MiB)", "t", "p", "time");
            for m in [19u32, 64, 128, 256, 512] {
                for t in [1u32, 2, 3] {
                    let params = KdfParams { m_kib: m * 1024, t, p };
                    let started = Instant::now();
                    crymovault::crypto::argon2id(b"benchmark password", b"0123456789abcdef", params)?;
                    println!("{m:>8} {t:>3} {:>3} {:>8.0}ms", params.p, started.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
        Bench::List { entries, latency_ms } => {
            let latency = Duration::from_millis(*latency_ms);
            let clock = Arc::new(ManualClock::new(1_700_000_000_000));
            let mem = Arc::new(MemStore::new(clock.clone()));
            let (mut vault, _) = test_vault(mem.clone(), clock.clone())?;
            for top in ["Documents", "Music", "Photos", "Videos"] {
                vault.mkdir(Id::ROOT, top)?;
            }
            let deep = vault.mkdir(vault.resolve("Photos")?, "Archive")?;
            for chunk in 0..entries.div_ceil(1000) {
                let uploads: Vec<Upload> = (0..1000.min(entries - chunk * 1000))
                    .map(|i| Upload {
                        thumbnail: None,
                        attrs: crymovault::UploadAttrs::default(),
                        name: format!("Holiday video {:06}.mp4", chunk * 1000 + i),
                        size: 1,
                        reader: Box::new(&b"x"[..]),
                    })
                    .collect();
                vault.put_files(deep, uploads)?;
            }
            drop(vault);
            let store = Arc::new(CountingStore::new(mem.clone(), latency));
            let started = Instant::now();
            let reader = cold(store.clone(), clock.clone())?;
            let listed = reader.list(Id::ROOT)?.len();
            let counts = store.counts();
            println!(
                "CrymoVault, cold open + list the root ({entries} files deep in one folder), {latency_ms} ms per request:"
            );
            println!(
                "  {listed} entries  {} requests  {:.1} KiB  {:.2}s",
                counts.total(),
                counts.bytes_read as f64 / 1024.0,
                started.elapsed().as_secs_f64()
            );
            store.reset();
            let started = Instant::now();
            let page = reader.list_page(deep, None, 1000)?;
            let counts = store.counts();
            println!(
                "  first page of the deep folder: {} entries  {} requests  {:.2}s",
                page.items.len(),
                counts.total(),
                started.elapsed().as_secs_f64()
            );
        }
        Bench::Seek { mib, seeks } => {
            let clock = Arc::new(ManualClock::new(0));
            let mem = Arc::new(MemStore::new(clock.clone()));
            let (mut vault, _) = test_vault(mem.clone(), clock.clone())?;
            let size = mib << 20;
            let data: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
            let id = vault.put_file(Id::ROOT, "movie.mp4", size, data.as_slice())?;
            let store = Arc::new(CountingStore::new(mem.clone(), Duration::ZERO));
            let cold = cold(store.clone(), clock)?;
            let mut reader = cold.open_file(id)?;
            store.reset();
            let mut x: u64 = 0x9e3779b97f4a7c15;
            let want = 64 * 1024;
            for _ in 0..*seeks {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let offset = x % (size - want);
                let got = reader.read_at(offset, want)?;
                assert_eq!(got.as_slice(), &data[offset as usize..(offset + want) as usize]);
            }
            let counts = store.counts();
            println!(
                "{seeks} random 64 KiB reads in a {mib} MiB file ({} blocks): {:.2} requests/seek, {:.0} KiB fetched/seek",
                cold.open_read_only_file(id)?.info().object_count,
                counts.total() as f64 / *seeks as f64,
                counts.bytes_read as f64 / 1024.0 / *seeks as f64,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CANNOT_OPEN_LOCAL, CliError, EXIT_FAILURE, EXIT_RETRY, EXIT_STATE_IN_USE, EXIT_UNSUPPORTED_FORMAT, EXIT_USAGE,
        EXIT_WRONG_SECRET, THUMBNAIL_TOO_LARGE, clean, diagnostic, download_to, lock_state, outcome, pick_device_name,
        read_thumbnail, recover_to, utc,
    };

    #[test]
    fn the_device_name_is_the_first_usable_choice() {
        let some = |s: &str| Some(s.to_string());
        assert_eq!(pick_device_name(some("Studio"), some("Alice's MacBook"), some("host")), "Studio");
        assert_eq!(pick_device_name(None, some("Alice's MacBook\n"), some("host")), "Alice's MacBook");
        assert_eq!(pick_device_name(some("  "), None, some("alices-mbp.local")), "alices-mbp");
        assert_eq!(pick_device_name(None, some("bad\u{7}name"), None), "cmvlt");
        assert_eq!(pick_device_name(None, None, None), "cmvlt");
    }

    #[test]
    fn times_print_as_utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_700_000_000_123), "2023-11-14 22:13:20 UTC");
        assert_eq!(utc(1_709_164_800_000), "2024-02-29 00:00:00 UTC");
        assert_eq!(utc(4_102_444_799_000), "2099-12-31 23:59:59 UTC");
    }
    use crymovault::Id;
    use std::io::{self, Read};

    #[test]
    fn paths_are_cleaned() {
        for (input, want) in
            [("video", "/video"), ("./video/", "/video"), ("/a/./b/../c", "/a/c"), ("", "/"), ("..", "/")]
        {
            assert_eq!(clean(input), want, "{input}");
        }
    }
    struct InterruptedRead {
        delivered: bool,
    }

    impl Read for InterruptedRead {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.delivered {
                return Err(io::Error::other("injected read failure"));
            }
            self.delivered = true;
            out[..3].copy_from_slice(b"new");
            Ok(3)
        }
    }

    #[test]
    fn failed_download_preserves_destination() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("file");
        std::fs::write(&target, b"valuable").unwrap();
        assert!(download_to(&mut InterruptedRead { delivered: false }, &target).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"valuable");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        download_to(&mut &b"complete"[..], &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"complete");
    }

    #[test]
    fn diagnostics_never_echo_private_or_localized_context() {
        let secret = "private/中文文件名";
        assert_eq!(diagnostic(&crymovault::Error::NotFound(secret.into())), "not found");
        assert_eq!(diagnostic(&std::io::Error::other(secret)), "local I/O error");
        let wrapped = std::io::Error::other(crymovault::Error::Unauthentic);
        assert_eq!(diagnostic(&wrapped), crymovault::Error::Unauthentic.to_string());
        // A bare string is not the CLI's own message: it could carry anything.
        let external: Box<dyn std::error::Error> = secret.into();
        assert_eq!(diagnostic(external.as_ref()), "operation failed");
        let external: Box<dyn std::error::Error> = "not an offset".into();
        assert_eq!(diagnostic(external.as_ref()), "operation failed");
        // Every CLI literal is printed as it is, with no list to keep in step.
        for message in ["not an offset", "the file has no thumbnail", "recovery target has no file name"] {
            let own: Box<dyn std::error::Error> = CliError(message).into();
            assert_eq!(diagnostic(own.as_ref()), message);
        }
    }

    #[test]
    fn exit_codes_follow_the_library_error_wherever_it_is_wrapped() {
        use crymovault::Error;
        let code = |error: Box<dyn std::error::Error>| outcome(error.as_ref()).0;
        assert_eq!(code(Box::new(Error::WrongPassword)), EXIT_WRONG_SECRET);
        assert_eq!(code(Box::new(Error::Unauthentic)), EXIT_WRONG_SECRET);
        assert_eq!(code(Box::new(Error::HeaderTampered)), EXIT_WRONG_SECRET);
        assert_eq!(code(Box::new(Error::StateInUse)), EXIT_STATE_IN_USE);
        assert_eq!(code(Box::new(std::io::Error::other(Error::StateInUse))), EXIT_STATE_IN_USE);
        assert_eq!(code(Box::new(Error::UnsupportedFormat(3))), EXIT_UNSUPPORTED_FORMAT);
        assert_eq!(code(Box::new(Error::StaleVersion)), EXIT_RETRY);
        assert_eq!(code(Box::new(Error::HeaderChanged)), EXIT_RETRY);
        assert_eq!(code(Box::new(Error::NotFound("x".into()))), EXIT_FAILURE);
        assert_eq!(code(Box::new(std::io::Error::other("disk"))), EXIT_FAILURE);
        assert_eq!(code(Box::new(CliError("not an offset"))), EXIT_FAILURE);
        assert_eq!(code("anything".into()), EXIT_FAILURE);
        assert_eq!(EXIT_USAGE, 2);
    }

    #[test]
    fn the_thumbnail_limit_message_names_the_library_limit() {
        assert_eq!(crymovault::MAX_THUMBNAIL, 64 << 10, "update THUMBNAIL_TOO_LARGE with the new limit");
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image");
        std::fs::write(&image, vec![0u8; crymovault::MAX_THUMBNAIL]).unwrap();
        assert_eq!(read_thumbnail(&image).unwrap().len(), crymovault::MAX_THUMBNAIL);
        std::fs::write(&image, vec![0u8; crymovault::MAX_THUMBNAIL + 1]).unwrap();
        let error = read_thumbnail(&image).unwrap_err();
        assert_eq!(diagnostic(error.as_ref()), THUMBNAIL_TOO_LARGE.0);
        assert_eq!(diagnostic(read_thumbnail(&dir.path().join("missing")).unwrap_err().as_ref()), CANNOT_OPEN_LOCAL.0);
    }

    #[test]
    fn recovery_never_overwrites_existing_copies() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("file");
        let entry = Id::random();
        std::fs::write(&target, b"original").unwrap();
        for _ in 0..3 {
            recover_to(&mut &b"recovered"[..], dir.path(), std::path::Path::new("file"), entry).unwrap();
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
        let copies: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().path()).collect();
        for path in &copies {
            std::fs::write(path, b"keep").unwrap();
        }
        recover_to(&mut &b"another version"[..], dir.path(), std::path::Path::new("file"), entry).unwrap();
        for path in &copies {
            assert_eq!(std::fs::read(path).unwrap(), b"keep");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 5);
        assert!(
            recover_to(&mut InterruptedRead { delivered: false }, dir.path(), std::path::Path::new("file"), entry)
                .is_err()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 5);
    }

    #[test]
    fn state_lock_excludes_another_process_and_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let lock = lock_state(&state).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::state_lock_contender"])
            .env("CMV_TEST_LOCK_STATE", &state)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        drop(lock);
        assert!(lock_state(&state).is_ok());
    }

    #[test]
    #[ignore = "invoked by state_lock_excludes_another_process_and_is_released"]
    fn state_lock_contender() {
        let state = std::env::var_os("CMV_TEST_LOCK_STATE").expect("parent supplies state");
        assert!(lock_state(std::path::Path::new(&state)).is_err());
    }
    #[test]
    fn recovery_rejects_a_symlink_directory() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).unwrap();
        assert!(
            recover_to(&mut &b"secret"[..], dir.path(), std::path::Path::new("linked/file"), Id::random()).is_err()
        );
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }
}
