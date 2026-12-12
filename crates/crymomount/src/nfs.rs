//! The NFS backend: serve the session over a local NFSv3 server and have macOS's own NFS
//! client mount it (mounting, unmounting and the idle thread in docs/MOUNT.md). No kernel
//! extension, nothing to install.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crymovault::crypto;

use crate::nfs3::Server;
use crate::{Fail, IDLE_TICK_MS, Session, tool};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// The mount point's own name as the export's last component: what Finder shows. Only
/// characters that survive a MOUNT path unchanged; anything else falls back to `vault`.
fn export_name(mountpoint: &Path) -> String {
    let name = mountpoint.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    if name.is_empty() || name.contains('/') || name.contains('\0') || name.starts_with('.') {
        "vault".to_string()
    } else {
        name
    }
}

/// Whether the kernel's mount table still shows `source` mounted on `mountpoint`. Read with
/// `MNT_NOWAIT`, so nothing is asked of the file systems, ours included: a `stat` of the mount
/// point would be a request to this very server, and a busy or confused answer must not be
/// taken for an unmount (that would commit and exit in the middle of a copy, leaving a dead
/// mount). A table that cannot be read counts as still mounted, and the next check tries again.
fn still_mounted(mountpoint: &Path, source: &str) -> bool {
    let text =
        |bytes: &[std::ffi::c_char]| -> Vec<u8> { bytes.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect() };
    let mut table: *mut libc::statfs = std::ptr::null_mut();
    // SAFETY: getmntinfo fills `table` with `count` entries in a buffer it owns and reuses on
    // the next call from this thread; they are read before then.
    let count = unsafe { libc::getmntinfo(&mut table, libc::MNT_NOWAIT) };
    if count <= 0 || table.is_null() {
        return true;
    }
    // SAFETY: `count` entries starting at `table`, as getmntinfo returned them.
    let entries = unsafe { std::slice::from_raw_parts(table, count as usize) };
    let on = mountpoint.as_os_str().as_encoded_bytes();
    entries.iter().any(|entry| text(&entry.f_mntonname) == on && text(&entry.f_mntfromname) == source.as_bytes())
}

/// Whether a mount table source is one [`serve`] mounts: `localhost:/<token>/<name>`, the
/// token 32 lowercase hex digits and the name one component. The token itself is one-shot and
/// not kept, so a mount left by a killed CrymoMount is recognised by this shape.
pub fn is_own_source(from: &str) -> bool {
    let Some(export) = from.strip_prefix("localhost:/") else {
        return false;
    };
    let Some((token, name)) = export.split_once('/') else {
        return false;
    };
    token.len() == 32
        && token.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && !name.is_empty()
        && !name.contains('/')
}

/// What `mount_nfs` is given (mount options in docs/MOUNT.md).
pub fn mount_options(port: u16) -> String {
    // CRYMOMOUNT_NFS_OPTIONS replaces the options after the port ones, for experiments.
    let rest = std::env::var("CRYMOMOUNT_NFS_OPTIONS")
        .unwrap_or_else(|_| "locallocks,nfc,soft,intr,deadtimeout=60,actimeo=1,rsize=131072,wsize=131072".to_string());
    format!("vers=3,tcp,port={port},mountport={port},{rest}")
}

/// Serves `mountpoint` until it is unmounted (by the user, `crymomount unmount`, or SIGTERM), then
/// commits the write cache. While it runs, the idle thread works through
/// [`Session::IDLE_STEPS`] every [`IDLE_TICK_MS`].
pub fn serve(session: Session, mountpoint: &Path, on_mounted: &mut dyn FnMut()) -> Result<(), Fail> {
    let token: [u8; 16] = crypto::random_array();
    let token = token.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    // macOS shows a mount by the last part of what it was mounted from, not by the mount
    // point: the export ends in the directory's own name, after the one-shot token.
    let export = format!("{token}/{}", export_name(mountpoint));
    let shared = Arc::new(Mutex::new(Some(session)));
    let (server, port) = Server::start(shared.clone(), export.clone())?;

    // SIGTERM / SIGINT: unmount ourselves, then commit (see below). The handler only sets a
    // flag (async-signal-safe).
    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: `on_signal` has the handler's C ABI and only stores an atomic.
        unsafe { libc::signal(sig, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t) };
    }

    let status = std::process::Command::new(tool("mount_nfs"))
        .env_remove("CMV_PASSWORD")
        .arg("-o")
        .arg(mount_options(port))
        .arg(format!("localhost:/{export}"))
        .arg(mountpoint)
        .status();
    match status {
        Ok(status) if status.success() => {}
        Ok(_) => return Err(Fail::Bad("mount_nfs failed")),
        Err(_) => return Err(Fail::Bad("mount_nfs could not be run")),
    }
    on_mounted();
    // The mount table names the mount point by its real path (`/tmp` is `/private/tmp`).
    let mounted_on = std::fs::canonicalize(mountpoint)?;
    let source = format!("localhost:/{export}");

    let idle = {
        let shared = shared.clone();
        std::thread::Builder::new().name("nfs-idle".into()).spawn(move || {
            let mut pause = Duration::from_millis(IDLE_TICK_MS);
            loop {
                std::thread::sleep(pause);
                let now = crate::now_ms();
                let started = std::time::Instant::now();
                let mut busy = false;
                for step in Session::IDLE_STEPS {
                    // The lock is taken per step: client calls get through between them.
                    let mut guard = shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    let Some(session) = guard.as_mut() else { return };
                    if session.migration_in_progress() {
                        break;
                    }
                    busy |= step(session, now);
                }
                pause = crate::idle_pause(busy, started.elapsed());
            }
        })?
    };

    // Serve until the mount is gone.
    let mut asked_to_stop = false;
    loop {
        std::thread::sleep(Duration::from_millis(250));
        if server.unmounted() || !still_mounted(&mounted_on, &source) {
            break;
        }
        if STOP.load(Ordering::Relaxed) && !asked_to_stop {
            asked_to_stop = true;
            let _ = std::process::Command::new(tool("umount")).env_remove("CMV_PASSWORD").arg(mountpoint).status();
        }
    }
    let session = shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
    drop(idle);
    let Some(session) = session else {
        return Err(Fail::Bad("the session was gone before the commit"));
    };
    let mut vault = session.finish()?;
    crate::report_maintenance(Session::maintain_finished(&mut vault));
    Ok(())
}
