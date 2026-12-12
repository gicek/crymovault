//! A local NFSv3 server (RFC 1813, with the MOUNT protocol of its appendix) over the mount's
//! [`Session`]. Every request runs under the session's mutex, one at a time (the procedure
//! mapping and access control are described in docs/MOUNT.md).

pub mod rpc;
pub mod xdr;

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crymovault::Kind;
use crymovault::crypto;

use crate::{Fail, Session, SetAttrs, Special, TimeSet, clean, errno};
use rpc::{Call, MOUNT_PROGRAM, NFS_PROGRAM, Reject};
use xdr::{Reader, Short, Writer};

const OK: u32 = 0;
const NFS3ERR_PERM: u32 = 1;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_XDEV: u32 = 18;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_FBIG: u32 = 27;
const NFS3ERR_NOSPC: u32 = 28;
const NFS3ERR_NAMETOOLONG: u32 = 63;
const NFS3ERR_NOTEMPTY: u32 = 66;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_BADHANDLE: u32 = 10001;
const NFS3ERR_NOT_SYNC: u32 = 10002;
const NFS3ERR_NOTSUPP: u32 = 10004;
const NFS3ERR_TOOSMALL: u32 = 10005;
const NFS3ERR_BADTYPE: u32 = 10007;

const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3BLK: u32 = 3;
const NF3CHR: u32 = 4;
const NF3LNK: u32 = 5;
const NF3SOCK: u32 = 6;
const NF3FIFO: u32 = 7;

const ACCESS_READ: u32 = 1;
const ACCESS_LOOKUP: u32 = 2;
const ACCESS_MODIFY: u32 = 4;
const ACCESS_EXTEND: u32 = 8;
const ACCESS_DELETE: u32 = 16;
const ACCESS_EXECUTE: u32 = 32;

const UNSTABLE: u32 = 0;
const FILE_SYNC: u32 = 2;
/// Largest READ / WRITE the server advertises.
pub const TRANSFER: u32 = 128 << 10;
/// Handle: fileid, then the first 24 bytes of its HMAC under the mount key.
const HANDLE_LEN: usize = 32;
/// Connections served at once; the kernel client opens a few. Past it a connection is closed
/// unanswered, so each connection costs a thread but a flood of them cannot start one each.
const MAX_CONNECTIONS: usize = 64;
/// The smallest READDIR / READDIRPLUS entry on the wire (a one-byte name), to size a page.
const ENTRY_MIN: usize = 4 + 8 + 4 + 4 + 8;
const ENTRYPLUS_MIN: usize = ENTRY_MIN + 4 + 84 + 4 + 4 + HANDLE_LEN;

/// The server for one mount: the session, the mount key for handles, and the one-shot
/// mount token.
pub struct Server {
    session: Arc<Mutex<Option<Session>>>,
    key: [u8; 32],
    /// The MOUNT path the kernel must name, without its leading slash: `<token>/<name>`.
    token: String,
    /// The only uid served besides root (the kernel's own calls).
    uid: u32,
    mounted: AtomicBool,
    unmounted: AtomicBool,
    connections: AtomicUsize,
    cookieverf: [u8; 8],
    writeverf: [u8; 8],
    fsid: u64,
}

impl Server {
    /// Binds `127.0.0.1` on a free port and serves in background threads. Returns the server
    /// and the port. `token` is the export path without its leading slash (`<token>/<name>`).
    pub fn start(session: Arc<Mutex<Option<Session>>>, token: String) -> Result<(Arc<Server>, u16), Fail> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let key: [u8; 32] = crypto::random_array();
        let fsid = u64::from_le_bytes(crypto::random_array());
        let server = Arc::new(Server {
            session,
            key,
            token,
            uid: rustix::process::getuid().as_raw(),
            mounted: AtomicBool::new(false),
            unmounted: AtomicBool::new(false),
            connections: AtomicUsize::new(0),
            cookieverf: crypto::random_array(),
            writeverf: crypto::random_array(),
            fsid,
        });
        let accepting = server.clone();
        std::thread::Builder::new().name("nfs-accept".into()).spawn(move || {
            for stream in listener.incoming() {
                // A transient accept error (out of descriptors, a reset) is not the end of
                // the listener: wait a little and go on.
                let Ok(stream) = stream else {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                };
                if accepting.connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                    accepting.connections.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let server = accepting.clone();
                let spawned = std::thread::Builder::new().name("nfs-conn".into()).spawn(move || {
                    server.connection(stream);
                    server.connections.fetch_sub(1, Ordering::AcqRel);
                });
                if spawned.is_err() {
                    accepting.connections.fetch_sub(1, Ordering::AcqRel);
                }
            }
        })?;
        Ok((server, port))
    }

    /// The kernel told us it unmounted (UMNT of this mount's path).
    pub fn unmounted(&self) -> bool {
        self.unmounted.load(Ordering::Relaxed)
    }

    fn connection(&self, mut stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        loop {
            let record = match rpc::read_record(&mut stream) {
                Ok(Some(record)) => record,
                _ => return,
            };
            let reply = self.dispatch(&record);
            if rpc::write_record(&mut stream, &reply).is_err() {
                return;
            }
        }
    }

    fn dispatch(&self, record: &[u8]) -> Vec<u8> {
        let debug = std::env::var_os("CRYMOMOUNT_NFS_DEBUG").is_some();
        let Ok(mut call) = rpc::parse_call(record) else {
            // Without an xid there is nothing to answer to; the client times out.
            if debug {
                eprintln!("nfs: unparsable call ({} bytes)", record.len());
            }
            return rpc::reject(0, Reject::GarbageArgs);
        };
        // Only this user (access control in docs/MOUNT.md). The kernel itself calls as root:
        // NULL probes, MNT and the first attribute calls of a mount; root is outside the
        // threat model anyway.
        // The NULL procedure does nothing and is answered for anyone.
        if call.uid != Some(self.uid) && call.uid != Some(0) && call.procedure != 0 {
            if debug {
                eprintln!("nfs: prog {} proc {} rejected: uid {:?}", call.program, call.procedure, call.uid);
            }
            return rpc::reject(call.xid, Reject::AuthError);
        }
        let xid = call.xid;
        let (program, procedure) = (call.program, call.procedure);
        let started = std::time::Instant::now();
        let result = match (call.program, call.version) {
            (NFS_PROGRAM, 3) => self.nfs(&mut call),
            (NFS_PROGRAM, _) => Err(Reject::ProgMismatch { low: 3, high: 3 }),
            (MOUNT_PROGRAM, 3) => self.mount(&mut call),
            // The kernel unmounts with MOUNT version 1: the same NULL / UMNT / UMNTALL.
            (MOUNT_PROGRAM, 1) if matches!(call.procedure, 0 | 3 | 4) => self.mount(&mut call),
            (MOUNT_PROGRAM, _) => Err(Reject::ProgMismatch { low: 1, high: 3 }),
            _ => Err(Reject::ProgUnavail),
        };
        if debug {
            let outcome = match &result {
                Ok(body) => format!(
                    "status {}",
                    body.get(..4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
                ),
                Err(Reject::GarbageArgs) => {
                    let shown: String = record.iter().take(96).map(|byte| format!("{byte:02x}")).collect();
                    format!("GarbageArgs (record {} bytes: {shown}…)", record.len())
                }
                Err(why) => format!("{why:?}"),
            };
            eprintln!("nfs: prog {program} proc {procedure} -> {outcome} ({} ms)", started.elapsed().as_millis());
        }
        match result {
            Ok(body) => rpc::reply(xid, &body),
            Err(why) => rpc::reject(xid, why),
        }
    }

    // ---- MOUNT ----

    fn mount(&self, call: &mut Call<'_>) -> Result<Vec<u8>, Reject> {
        let mut w = Writer::new();
        match call.procedure {
            0 => {}
            1 => {
                let path = call.args.string().map_err(|_| Reject::GarbageArgs)?;
                let wanted = format!("/{}", self.token);
                if path != wanted && path != self.token {
                    w.u32(NFS3ERR_NOENT);
                } else if self.mounted.swap(true, Ordering::Relaxed) {
                    // One mount per server: nobody else gets the root handle (§8).
                    w.u32(NFS3ERR_ACCES);
                } else {
                    w.u32(OK).opaque(&self.handle(1)).u32(1).u32(1);
                }
            }
            // DUMP and EXPORT answer with nothing: the export path is the one-shot token,
            // and listing it would hand it to any local caller. UMNT counts only for this
            // mount's path, and UMNTALL not at all: any local peer could end the mount with
            // one; the serve loop watches the kernel's mount table anyway.
            2 | 5 => {
                w.bool(false);
            }
            3 => {
                let path = call.args.string().map_err(|_| Reject::GarbageArgs)?;
                if path == format!("/{}", self.token) || path == self.token {
                    self.unmounted.store(true, Ordering::Relaxed);
                }
            }
            4 => {}
            _ => return Err(Reject::ProcUnavail),
        }
        Ok(w.into_bytes())
    }

    // ---- handles ----

    fn handle(&self, fileid: u64) -> Vec<u8> {
        let mut out = fileid.to_be_bytes().to_vec();
        let mac = crypto::hmac_sha256(&self.key, &fileid.to_be_bytes());
        out.extend_from_slice(&mac[..HANDLE_LEN - 8]);
        out
    }

    fn fileid(&self, handle: &[u8]) -> Result<u64, u32> {
        if handle.len() != HANDLE_LEN {
            return Err(NFS3ERR_BADHANDLE);
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&handle[..8]);
        let mac = crypto::hmac_sha256(&self.key, &id);
        if !same(&mac[..HANDLE_LEN - 8], &handle[8..]) {
            return Err(NFS3ERR_STALE);
        }
        Ok(u64::from_be_bytes(id))
    }

    // ---- NFS ----

    fn nfs(&self, call: &mut Call<'_>) -> Result<Vec<u8>, Reject> {
        if call.procedure == 0 {
            return Ok(Vec::new());
        }
        if call.procedure > 21 {
            return Err(Reject::ProcUnavail);
        }
        let mut guard = self.session.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(session) = guard.as_mut() else {
            // Unmounting: everything is stale from here.
            let mut w = Writer::new();
            w.u32(NFS3ERR_STALE);
            return Ok(w.into_bytes());
        };
        let mut w = Writer::new();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Handler { server: self, session }.procedure(call.procedure, &mut call.args, &mut w)
        }));
        match outcome {
            Ok(Ok(())) => Ok(w.into_bytes()),
            Ok(Err(Short)) => Err(Reject::GarbageArgs),
            Err(_) => {
                let mut w = Writer::new();
                w.u32(NFS3ERR_IO);
                Ok(w.into_bytes())
            }
        }
    }
}

/// One request against the session.
struct Handler<'a> {
    server: &'a Server,
    session: &'a mut Session,
}

/// What the client sent as `sattr3`.
#[derive(Default)]
struct Sattr {
    attrs: SetAttrs,
}

fn read_sattr(r: &mut Reader<'_>) -> Result<Sattr, Short> {
    let mut attrs = SetAttrs::default();
    if r.bool()? {
        attrs.mode = Some((r.u32()? & 0o7777) as u16);
    }
    if r.bool()? {
        attrs.uid = Some(r.u32()?);
    }
    if r.bool()? {
        attrs.gid = Some(r.u32()?);
    }
    if r.bool()? {
        attrs.size = Some(r.u64()?);
    }
    attrs.atime = read_time_how(r)?;
    attrs.mtime = read_time_how(r)?;
    Ok(Sattr { attrs })
}

fn read_time_how(r: &mut Reader<'_>) -> Result<Option<TimeSet>, Short> {
    Ok(match r.u32()? {
        0 => None,
        1 => Some(TimeSet::Now),
        2 => {
            let seconds = r.u32()? as i64;
            let nanos = r.u32()? as i64;
            Some(TimeSet::At(seconds * 1_000_000_000 + nanos))
        }
        _ => return Err(Short),
    })
}

fn status(error: &Fail) -> u32 {
    match -errno(error) {
        1 => NFS3ERR_PERM,
        2 => NFS3ERR_NOENT,
        13 => NFS3ERR_ACCES,
        17 => NFS3ERR_EXIST,
        18 => NFS3ERR_XDEV,
        20 => NFS3ERR_NOTDIR,
        21 => NFS3ERR_ISDIR,
        22 => NFS3ERR_INVAL,
        27 => NFS3ERR_FBIG,
        28 => NFS3ERR_NOSPC,
        63 => NFS3ERR_NAMETOOLONG,
        66 => NFS3ERR_NOTEMPTY,
        _ => NFS3ERR_IO,
    }
}

fn time(w: &mut Writer, ns: i64) {
    let seconds = ns.div_euclid(1_000_000_000).max(0);
    let nanos = ns.rem_euclid(1_000_000_000);
    w.u32(seconds.min(u32::MAX as i64) as u32).u32(nanos as u32);
}

impl Handler<'_> {
    fn path(&self, r: &mut Reader<'_>) -> Result<Result<String, u32>, Short> {
        let handle = r.opaque()?;
        Ok(match self.server.fileid(handle) {
            Ok(id) => self.session.path_of(id).ok_or(NFS3ERR_STALE),
            Err(status) => Err(status),
        })
    }

    /// `diropargs3`: the directory's path and the child's path.
    fn child(&self, r: &mut Reader<'_>) -> Result<Result<(String, String), u32>, Short> {
        let dir = self.path(r)?;
        let name = r.string()?.to_string();
        Ok(dir.and_then(|dir| {
            if name.contains('/') || name.is_empty() || name == "." || name == ".." {
                return Err(NFS3ERR_INVAL);
            }
            let joined = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            clean(&joined).map(|child| (dir, child)).map_err(|error| status(&error))
        }))
    }

    fn fattr(&self, w: &mut Writer, path: &str) -> Result<(), u32> {
        let attr = self.session.attr(path).map_err(|error| status(&error))?;
        let (kind, default_mode) = match (attr.kind, attr.special) {
            (_, Some(Special::Block)) => (NF3BLK, 0o600),
            (_, Some(Special::Char)) => (NF3CHR, 0o600),
            (_, Some(Special::Socket)) => (NF3SOCK, 0o600),
            (_, Some(Special::Fifo)) => (NF3FIFO, 0o600),
            (Kind::Dir, _) => (NF3DIR, 0o755),
            (Kind::Symlink, _) => (NF3LNK, 0o777),
            (Kind::File, _) => (NF3REG, 0o644),
            (Kind::Block, _) => (NF3BLK, 0o600),
            (Kind::Char, _) => (NF3CHR, 0o600),
            (Kind::Socket, _) => (NF3SOCK, 0o600),
            (Kind::Fifo, _) => (NF3FIFO, 0o600),
        };
        w.u32(kind)
            .u32(u32::from(attr.mode.unwrap_or(default_mode)))
            .u32(attr.nlink)
            .u32(attr.uid)
            .u32(attr.gid)
            .u64(attr.size)
            .u64(attr.size.div_ceil(512) * 512)
            .u32(((attr.rdev >> 24) & 0xff) as u32)
            .u32((attr.rdev & 0xff_ffff) as u32)
            .u64(self.server.fsid)
            .u64(attr.fileid);
        time(w, attr.atime_ns);
        time(w, attr.mtime_ns);
        time(w, attr.ctime_ns);
        Ok(())
    }

    fn post_op_attr(&self, w: &mut Writer, path: &str) {
        let mark = w.len();
        w.bool(true);
        if self.fattr(w, path).is_err() {
            w.truncate(mark);
            w.bool(false);
        }
    }

    /// `wcc_attr` of a path before a change, for `wcc_data.before`.
    fn before(&self, path: &str) -> Option<(u64, i64, i64)> {
        self.session.attr(path).ok().map(|attr| (attr.size, attr.mtime_ns, attr.ctime_ns))
    }

    fn wcc(&self, w: &mut Writer, before: Option<(u64, i64, i64)>, path: &str) {
        match before {
            Some((size, mtime, ctime)) => {
                w.bool(true).u64(size);
                time(w, mtime);
                time(w, ctime);
            }
            None => {
                w.bool(false);
            }
        }
        self.post_op_attr(w, path);
    }

    fn post_op_fh(&self, w: &mut Writer, path: &str) {
        match self.session.attr(path) {
            Ok(attr) => {
                w.bool(true).opaque(&self.server.handle(attr.fileid));
            }
            Err(_) => {
                w.bool(false);
            }
        }
    }

    fn procedure(&mut self, procedure: u32, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        if matches!(procedure, 2 | 7..=15) && self.session.migration_in_progress() {
            // NFS3ERR_ROFS. Failure arms carry one empty wcc_data, two for
            // RENAME, and an extra absent post_op_attr for LINK.
            w.u32(30);
            if procedure == 15 {
                w.u32(0);
            }
            w.u32(0).u32(0);
            if procedure == 14 {
                w.u32(0).u32(0);
            }
            return Ok(());
        }
        match procedure {
            1 => self.getattr(r, w),
            2 => self.setattr(r, w),
            3 => self.lookup(r, w),
            4 => self.access(r, w),
            5 => self.readlink(r, w),
            6 => self.read(r, w),
            7 => self.write(r, w),
            8 => self.create(r, w),
            9 => self.mkdir(r, w),
            10 => self.symlink(r, w),
            11 => self.mknod(r, w),
            12 | 13 => self.remove(r, w, procedure == 13),
            14 => self.rename(r, w),
            15 => self.link(r, w),
            16 => self.readdir(r, w, false),
            17 => self.readdir(r, w, true),
            18 => self.fsstat(r, w),
            19 => self.fsinfo(r, w),
            20 => self.pathconf(r, w),
            21 => self.commit(r, w),
            _ => {
                w.u32(NFS3ERR_NOTSUPP);
                Ok(())
            }
        }
    }

    fn getattr(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        match self.path(r)? {
            Ok(path) => {
                let mark = w.len();
                w.u32(OK);
                if let Err(status) = self.fattr(w, &path) {
                    w.truncate(mark);
                    w.u32(status);
                }
            }
            Err(status) => {
                w.u32(status);
            }
        }
        Ok(())
    }

    fn setattr(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let path = self.path(r)?;
        let sattr = read_sattr(r)?;
        let guard = if r.bool()? {
            let seconds = r.u32()? as i64;
            let nanos = r.u32()? as i64;
            Some(seconds * 1_000_000_000 + nanos)
        } else {
            None
        };
        let path = match path {
            Ok(path) => path,
            Err(status) => {
                w.u32(status).bool(false).bool(false);
                return Ok(());
            }
        };
        let before = self.before(&path);
        if let (Some(guard), Some((_, _, ctime))) = (guard, before)
            && guard != ctime
        {
            w.u32(NFS3ERR_NOT_SYNC);
            self.wcc(w, before, &path);
            return Ok(());
        }
        if std::env::var_os("CRYMOMOUNT_NFS_DEBUG").is_some() {
            let a = &sattr.attrs;
            eprintln!(
                "nfs: setattr {} size={:?} mode={:?} uid={:?} gid={:?} atime={:?} mtime={:?} guard={:?}",
                path.len(),
                a.size,
                a.mode,
                a.uid,
                a.gid,
                a.atime.map(|t| matches!(t, TimeSet::Now)),
                a.mtime.map(|t| matches!(t, TimeSet::Now)),
                guard.is_some()
            );
        }
        let result = self.session.set_attrs(&path, &sattr.attrs);
        w.u32(result.as_ref().map_or_else(status, |_| OK));
        self.wcc(w, before, &path);
        Ok(())
    }

    fn lookup(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        match self.child(r)? {
            Ok((dir, child)) => match self.session.attr(&child) {
                Ok(attr) => {
                    w.u32(OK).opaque(&self.server.handle(attr.fileid));
                    self.post_op_attr(w, &child);
                    self.post_op_attr(w, &dir);
                }
                Err(error) => {
                    w.u32(status(&error));
                    self.post_op_attr(w, &dir);
                }
            },
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn access(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let path = self.path(r)?;
        let wanted = r.u32()?;
        match path.and_then(|path| self.session.attr(&path).map(|attr| (path, attr)).map_err(|error| status(&error))) {
            Ok((path, attr)) => {
                // The caller is the owner (dispatch admits only our uid): the owner bits rule.
                let mode = u32::from(attr.mode.unwrap_or(if attr.kind == Kind::Dir { 0o755 } else { 0o644 }));
                let mut allowed = 0;
                if mode & 0o400 != 0 {
                    allowed |= ACCESS_READ;
                }
                if mode & 0o200 != 0 {
                    allowed |= ACCESS_MODIFY | ACCESS_EXTEND | ACCESS_DELETE;
                }
                if mode & 0o100 != 0 {
                    allowed |= if attr.kind == Kind::Dir { ACCESS_LOOKUP } else { ACCESS_EXECUTE };
                }
                if attr.kind == Kind::Dir && mode & 0o100 != 0 {
                    allowed |= ACCESS_LOOKUP;
                }
                w.u32(OK);
                self.post_op_attr(w, &path);
                w.u32(wanted & allowed);
            }
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn readlink(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        match self.path(r)? {
            Ok(path) => match self.session.readlink(&path) {
                Ok(target) => {
                    w.u32(OK);
                    self.post_op_attr(w, &path);
                    w.string(&target);
                }
                Err(error) => {
                    w.u32(status(&error));
                    self.post_op_attr(w, &path);
                }
            },
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn read(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let path = self.path(r)?;
        let offset = r.u64()?;
        let count = r.u32()?.min(TRANSFER);
        match path {
            Ok(path) => match self.session.read(&path, offset, u64::from(count)) {
                Ok(bytes) => {
                    let size = self.session.attr(&path).map(|attr| attr.size).unwrap_or(0);
                    w.u32(OK);
                    self.post_op_attr(w, &path);
                    w.u32(bytes.len() as u32).bool(offset + bytes.len() as u64 >= size).opaque(&bytes);
                }
                Err(error) => {
                    w.u32(status(&error));
                    self.post_op_attr(w, &path);
                }
            },
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn write(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let path = self.path(r)?;
        let offset = r.u64()?;
        let count = r.u32()? as usize;
        let stable = r.u32()?;
        let data = r.opaque()?;
        let data = &data[..count.min(data.len())];
        match path {
            Ok(path) => {
                let before = self.before(&path);
                if stable > FILE_SYNC {
                    w.u32(NFS3ERR_INVAL);
                    self.wcc(w, before, &path);
                    return Ok(());
                }
                let result = self.session.write(&path, offset, data).and_then(|()| {
                    if stable == UNSTABLE { Ok(UNSTABLE) } else { self.session.make_durable().map(|()| FILE_SYNC) }
                });
                match result {
                    Ok(committed) => {
                        w.u32(OK);
                        self.wcc(w, before, &path);
                        w.u32(data.len() as u32).u32(committed).fixed(&self.server.writeverf);
                    }
                    Err(error) => {
                        w.u32(status(&error));
                        self.wcc(w, before, &path);
                    }
                }
            }
            Err(status) => {
                w.u32(status).bool(false).bool(false);
            }
        }
        Ok(())
    }

    /// The reply of CREATE, MKDIR, SYMLINK and MKNOD: the new entry's handle and attributes,
    /// and the directory before and after.
    fn created(
        &self,
        w: &mut Writer,
        result: Result<(), Fail>,
        dir: &str,
        child: &str,
        before: Option<(u64, i64, i64)>,
    ) {
        match result {
            Ok(()) => {
                w.u32(OK);
                self.post_op_fh(w, child);
                self.post_op_attr(w, child);
            }
            Err(error) => {
                w.u32(status(&error));
            }
        }
        self.wcc(w, before, dir);
    }

    fn create(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let child = self.child(r)?;
        let how = r.u32()?;
        let (sattr, verf) = match how {
            0 | 1 => (read_sattr(r)?, None),
            2 => {
                let verf = r.fixed(8)?;
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(verf);
                (Sattr::default(), Some(u64::from_be_bytes(bytes)))
            }
            _ => return Err(Short),
        };
        let Ok((dir, child)) = child else {
            w.u32(child.err().unwrap_or(NFS3ERR_IO)).bool(false).bool(false);
            return Ok(());
        };
        let before = self.before(&dir);
        let exists = self.session.attr(&child).is_ok();
        let result = match (how, verf) {
            (2, Some(verf)) => self.session.create_exclusive(&child, verf),
            (1, _) if exists => Err(Fail::Os(rustix::io::Errno::EXIST)),
            (1, _) => self.session.create_guarded(&child).and_then(|_| self.session.set_attrs(&child, &sattr.attrs)),
            _ => {
                let created = if exists { Ok(()) } else { self.session.create(&child) };
                created.and_then(|_| self.session.set_attrs(&child, &sattr.attrs))
            }
        };
        self.created(w, result, &dir, &child, before);
        Ok(())
    }

    fn mkdir(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let child = self.child(r)?;
        let sattr = read_sattr(r)?;
        let Ok((dir, child)) = child else {
            w.u32(child.err().unwrap_or(NFS3ERR_IO)).bool(false).bool(false);
            return Ok(());
        };
        let before = self.before(&dir);
        let result = self.session.mkdir(&child).and_then(|_| self.session.set_attrs(&child, &sattr.attrs));
        self.created(w, result, &dir, &child, before);
        Ok(())
    }

    fn symlink(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let child = self.child(r)?;
        let sattr = read_sattr(r)?;
        let target = r.string()?.to_string();
        let Ok((dir, child)) = child else {
            w.u32(child.err().unwrap_or(NFS3ERR_IO)).bool(false).bool(false);
            return Ok(());
        };
        let before = self.before(&dir);
        let attrs = SetAttrs { size: None, mode: None, ..sattr.attrs };
        let result = self.session.symlink(&child, &target).and_then(|_| self.session.set_attrs(&child, &attrs));
        self.created(w, result, &dir, &child, before);
        Ok(())
    }

    fn mknod(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let child = self.child(r)?;
        let kind = r.u32()?;
        let (special, sattr, rdev) = match kind {
            NF3CHR | NF3BLK => {
                let sattr = read_sattr(r)?;
                let major = r.u32()? as u64;
                let minor = r.u32()? as u64;
                (
                    Some(if kind == NF3CHR { Special::Char } else { Special::Block }),
                    sattr,
                    (major << 24) | (minor & 0xff_ffff),
                )
            }
            NF3SOCK | NF3FIFO => {
                (Some(if kind == NF3SOCK { Special::Socket } else { Special::Fifo }), read_sattr(r)?, 0)
            }
            _ => (None, Sattr::default(), 0),
        };
        let Ok((dir, child)) = child else {
            w.u32(child.err().unwrap_or(NFS3ERR_IO)).bool(false).bool(false);
            return Ok(());
        };
        let Some(special) = special else {
            w.u32(NFS3ERR_BADTYPE).bool(false).bool(false);
            return Ok(());
        };
        let before = self.before(&dir);
        let mode = sattr.attrs.mode.unwrap_or(0o600);
        let attrs = SetAttrs { size: None, mode: None, ..sattr.attrs };
        let result =
            self.session.mknod(&child, special, mode, rdev).and_then(|_| self.session.set_attrs(&child, &attrs));
        self.created(w, result, &dir, &child, before);
        Ok(())
    }

    fn remove(&mut self, r: &mut Reader<'_>, w: &mut Writer, directory: bool) -> Result<(), Short> {
        match self.child(r)? {
            Ok((dir, child)) => {
                let before = self.before(&dir);
                let result = if directory { self.session.rmdir(&child) } else { self.session.unlink(&child) };
                w.u32(result.as_ref().map_or_else(status, |_| OK));
                self.wcc(w, before, &dir);
            }
            Err(status) => {
                w.u32(status).bool(false).bool(false);
            }
        }
        Ok(())
    }

    fn rename(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let from = self.child(r)?;
        let to = self.child(r)?;
        match (from, to) {
            (Ok((from_dir, from)), Ok((to_dir, to))) => {
                let (before_from, before_to) = (self.before(&from_dir), self.before(&to_dir));
                let result = self.session.rename(&from, &to);
                w.u32(result.as_ref().map_or_else(status, |_| OK));
                self.wcc(w, before_from, &from_dir);
                self.wcc(w, before_to, &to_dir);
            }
            (Err(status), _) | (_, Err(status)) => {
                w.u32(status).bool(false).bool(false).bool(false).bool(false);
            }
        }
        Ok(())
    }

    fn link(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let existing = self.path(r)?;
        let link = self.child(r)?;
        match (existing, link) {
            (Ok(existing), Ok((dir, child))) => {
                let before = self.before(&dir);
                let result = self.session.link(&existing, &child);
                w.u32(result.as_ref().map_or_else(status, |_| OK));
                self.post_op_attr(w, &existing);
                self.wcc(w, before, &dir);
            }
            (Err(status), _) | (_, Err(status)) => {
                w.u32(status).bool(false).bool(false).bool(false);
            }
        }
        Ok(())
    }

    fn readdir(&mut self, r: &mut Reader<'_>, w: &mut Writer, plus: bool) -> Result<(), Short> {
        let dir = self.path(r)?;
        let cookie = r.u64()?;
        let _verf = r.fixed(8)?;
        let (_dircount, maxcount) = if plus { (r.u32()?, r.u32()?) } else { (0, r.u32()?) };
        let dir = match dir {
            Ok(dir) => dir,
            Err(status) => {
                w.u32(status).bool(false);
                return Ok(());
            }
        };
        // Entries in fileid order, the fileid as the cookie: a listing in pages stays
        // consistent while names come and go. `.` and `..` take cookies 1 and 2. One page
        // asks the tree only for the entries that can fit (`want`, by the smallest entry on
        // the wire), one more to know whether the listing ends here.
        let want = maxcount as usize / if plus { ENTRYPLUS_MIN } else { ENTRY_MIN } + 1;
        let mut listed = match self.session.list_from(&dir, cookie, want + 1) {
            Ok(listed) => listed,
            Err(error) => {
                w.u32(status(&error));
                self.post_op_attr(w, &dir);
                return Ok(());
            }
        };
        let more = listed.len() > want;
        listed.truncate(want);
        let mut entries: Vec<(u64, u64, String, String)> = Vec::with_capacity(listed.len() + 2);
        if cookie < 1 {
            let dir_id = self.session.attr(&dir).map(|attr| attr.fileid).unwrap_or(1);
            entries.push((1, dir_id, ".".into(), dir.clone()));
        }
        if cookie < 2 {
            let parent_id = if dir.is_empty() {
                1
            } else {
                let parent = dir.rfind('/').map(|at| &dir[..at]).unwrap_or("");
                self.session.attr(parent).map(|attr| attr.fileid).unwrap_or(1)
            };
            entries.push((2, parent_id, "..".into(), String::new()));
        }
        for (fileid, name) in listed {
            let path = if dir.is_empty() { name.clone() } else { format!("{dir}/{name}") };
            entries.push((fileid, fileid, name, path));
        }
        w.u32(OK);
        self.post_op_attr(w, &dir);
        w.fixed(&self.server.cookieverf);
        let limit = (maxcount as usize).saturating_sub(64);
        let mut eof = !more;
        for (index, (entry_cookie, fileid, name, path)) in entries.into_iter().enumerate() {
            let mark = w.len();
            w.bool(true).u64(fileid).string(&name).u64(entry_cookie);
            if plus {
                self.post_op_attr(w, &path);
                self.post_op_fh(w, &path);
            }
            if w.len() > limit {
                w.truncate(mark);
                if index == 0 {
                    // Not even one entry fits.
                    w.truncate(0);
                    w.u32(NFS3ERR_TOOSMALL);
                    self.post_op_attr(w, &dir);
                    return Ok(());
                }
                eof = false;
                break;
            }
        }
        w.bool(false).bool(eof);
        Ok(())
    }

    fn fsstat(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        match self.path(r)? {
            Ok(path) => match self.session.space() {
                Ok((frsize, blocks, bavail)) => {
                    w.u32(OK);
                    self.post_op_attr(w, &path);
                    let free = bavail.saturating_mul(frsize);
                    w.u64(blocks.saturating_mul(frsize))
                        .u64(free)
                        .u64(free)
                        .u64(1 << 20)
                        .u64(1 << 19)
                        .u64(1 << 19)
                        .u32(0);
                }
                Err(error) => {
                    w.u32(status(&error));
                    self.post_op_attr(w, &path);
                }
            },
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn fsinfo(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        match self.path(r)? {
            Ok(path) => {
                w.u32(OK);
                self.post_op_attr(w, &path);
                // rtmax rtpref rtmult wtmax wtpref wtmult dtpref maxfilesize time_delta properties
                w.u32(TRANSFER).u32(TRANSFER).u32(4096).u32(TRANSFER).u32(TRANSFER).u32(4096).u32(64 << 10);
                w.u64(i64::MAX as u64);
                w.u32(0).u32(1);
                // FSF3_LINK | FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME
                w.u32(1 | 2 | 8 | 16);
            }
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn pathconf(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        match self.path(r)? {
            Ok(path) => {
                w.u32(OK);
                self.post_op_attr(w, &path);
                // linkmax name_max no_trunc chown_restricted case_insensitive case_preserving
                w.u32(32767).u32(255).bool(true).bool(false).bool(false).bool(true);
            }
            Err(status) => {
                w.u32(status).bool(false);
            }
        }
        Ok(())
    }

    fn commit(&mut self, r: &mut Reader<'_>, w: &mut Writer) -> Result<(), Short> {
        let path = self.path(r)?;
        let _offset = r.u64()?;
        let _count = r.u32()?;
        match path {
            Ok(path) => {
                let before = self.before(&path);
                let result = self.session.make_durable();
                w.u32(result.as_ref().map_or_else(status, |_| OK));
                self.wcc(w, before, &path);
                if result.is_ok() {
                    w.fixed(&self.server.writeverf);
                }
            }
            Err(status) => {
                w.u32(status).bool(false).bool(false);
            }
        }
        Ok(())
    }
}

/// Constant-time equality for handle MACs.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfs3::rpc::{MOUNT_PROGRAM, NFS_PROGRAM};
    use crymovault::{DeviceState, KdfParams, ManualClock, MemStore, MemoryState, Vault, VaultConfig};

    fn server() -> (Arc<Server>, u16, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap().keep();
        let store = Arc::new(MemStore::new(Arc::new(ManualClock::new(1_700_000_000_000))));
        let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
        let (vault, _) = Vault::prepare_create(store, "pw", config)
            .unwrap()
            .publish(Arc::new(ManualClock::new(1_700_000_000_000)), MemoryState::new(), DeviceState::new())
            .unwrap();
        let session = Session::new(vault, dir.join("cache")).unwrap();
        let shared = Arc::new(Mutex::new(Some(session)));
        let (server, port) = Server::start(shared, "token".into()).unwrap();
        (server, port, dir)
    }

    fn call(program: u32, procedure: u32, uid: Option<u32>, args: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(7).u32(0).u32(2).u32(program).u32(3).u32(procedure);
        match uid {
            Some(uid) => {
                let mut cred = Writer::new();
                cred.u32(0).string("mac").u32(uid).u32(20).u32(0);
                w.u32(1).opaque(&cred.into_bytes());
            }
            None => {
                w.u32(0).opaque(&[]);
            }
        }
        w.u32(0).opaque(&[]).fixed(args);
        w.into_bytes()
    }

    /// The body after the RPC reply header (24 bytes: xid, type, stat, verf flavor+len, accept).
    fn body(reply: &[u8]) -> &[u8] {
        &reply[24..]
    }

    fn accepted(reply: &[u8]) -> bool {
        Reader::new(&reply[8..]).u32().unwrap() == 0 && Reader::new(&reply[20..]).u32().unwrap() == 0
    }

    #[test]
    fn migration_refuses_every_mutation_with_its_nfs_failure_attributes() {
        let (server, _, _) = server();
        let me = rustix::process::getuid().as_raw();
        let flag = server.session.lock().unwrap().as_mut().unwrap().guard_migration();
        for procedure in [2, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            let reply = server.dispatch(&call(NFS_PROGRAM, procedure, Some(me), &[]));
            let mut expected = vec![
                0u8;
                match procedure {
                    14 => 20,
                    15 => 16,
                    _ => 12,
                }
            ];
            expected[3] = 30;
            assert_eq!(body(&reply), expected);
        }
        flag.store(false, std::sync::atomic::Ordering::Release);
        assert!(!accepted(&server.dispatch(&call(NFS_PROGRAM, 7, Some(me), &[]))));
    }

    #[test]
    fn mount_is_handed_out_once_for_the_token_and_the_handle_is_checked() {
        let (server, _, _) = server();
        let me = rustix::process::getuid().as_raw();
        let mut path = Writer::new();
        path.string("/wrong");
        let reply = server.dispatch(&call(MOUNT_PROGRAM, 1, Some(me), &path.into_bytes()));
        assert_eq!(Reader::new(body(&reply)).u32().unwrap(), NFS3ERR_NOENT);
        let mut path = Writer::new();
        path.string("/token");
        let args = path.into_bytes();
        let reply = server.dispatch(&call(MOUNT_PROGRAM, 1, Some(0), &args));
        let mut r = Reader::new(body(&reply));
        assert_eq!(r.u32().unwrap(), OK, "the kernel mounts as root");
        let root = r.opaque().unwrap().to_vec();
        assert_eq!(root.len(), HANDLE_LEN);
        let again = server.dispatch(&call(MOUNT_PROGRAM, 1, Some(me), &args));
        assert_eq!(Reader::new(body(&again)).u32().unwrap(), NFS3ERR_ACCES, "a second MNT gets nothing");

        let mut getattr = Writer::new();
        getattr.opaque(&root);
        let reply = server.dispatch(&call(NFS_PROGRAM, 1, Some(me), &getattr.into_bytes()));
        let mut r = Reader::new(body(&reply));
        assert_eq!(r.u32().unwrap(), OK);
        assert_eq!(r.u32().unwrap(), NF3DIR);

        let mut forged = root.clone();
        forged[HANDLE_LEN - 1] ^= 1;
        let mut getattr = Writer::new();
        getattr.opaque(&forged);
        let reply = server.dispatch(&call(NFS_PROGRAM, 1, Some(me), &getattr.into_bytes()));
        assert_eq!(Reader::new(body(&reply)).u32().unwrap(), NFS3ERR_STALE, "a handle without our MAC is stale");
    }

    #[test]
    fn stable_write_and_commit_wait_for_the_confirmed_journal_end() {
        let (server, _, dir) = server();
        let handle = {
            let mut guard = server.session.lock().unwrap();
            let session = guard.as_mut().unwrap();
            session.create("file").unwrap();
            server.handle(session.attr("file").unwrap().fileid)
        };
        let cache = dir.join("cache");
        let seal = cache.join("cache.1.seal");
        let blocked = cache.join("cache.1.seal.tmp");
        let request = |procedure, args: Writer| {
            server.dispatch(&call(NFS_PROGRAM, procedure, Some(rustix::process::getuid().as_raw()), &args.into_bytes()))
        };
        let write = |stable| {
            let mut args = Writer::new();
            args.opaque(&handle).u64(0).u32(1).u32(stable).opaque(b"x");
            request(7, args)
        };
        let commit = || {
            let mut args = Writer::new();
            args.opaque(&handle).u64(0).u32(0);
            request(21, args)
        };
        let committed = |reply: &[u8]| {
            let response = body(reply);
            assert_eq!(Reader::new(response).u32().unwrap(), OK);
            u32::from_be_bytes(response[response.len() - 12..response.len() - 8].try_into().unwrap())
        };
        let initial = std::fs::read(&seal).unwrap();
        assert_eq!(committed(&write(UNSTABLE)), UNSTABLE);
        assert_eq!(std::fs::read(&seal).unwrap(), initial);
        std::fs::create_dir(&blocked).unwrap();
        for reply in [write(1), write(FILE_SYNC), commit()] {
            assert_ne!(Reader::new(body(&reply)).u32().unwrap(), OK);
        }
        assert_eq!(std::fs::read(&seal).unwrap(), initial);
        std::fs::remove_dir(blocked).unwrap();
        assert_eq!(Reader::new(body(&commit())).u32().unwrap(), OK);
        let confirmed = std::fs::read(&seal).unwrap();
        assert_ne!(confirmed, initial);
        assert_eq!(Reader::new(body(&commit())).u32().unwrap(), OK);
        assert_eq!(std::fs::read(&seal).unwrap(), confirmed);
        for stable in [1, FILE_SYNC] {
            assert_eq!(committed(&write(stable)), FILE_SYNC);
        }
    }

    #[test]
    fn other_users_are_refused_and_null_is_for_everyone() {
        let (server, _, _) = server();
        let me = rustix::process::getuid().as_raw();
        let reply = server.dispatch(&call(NFS_PROGRAM, 0, Some(me + 1), &[]));
        assert!(accepted(&reply), "NULL answers anyone");
        let mut path = Writer::new();
        path.string("/token");
        let reply = server.dispatch(&call(MOUNT_PROGRAM, 1, Some(me + 1), &path.into_bytes()));
        assert!(!accepted(&reply), "another uid is denied");
        let reply = server.dispatch(&call(NFS_PROGRAM, 18, None, &[]));
        assert!(!accepted(&reply), "no credentials is denied");
    }

    #[test]
    fn dump_and_export_reveal_nothing_and_only_this_mounts_umnt_counts() {
        // DUMP and EXPORT must not hand out the one-shot token, and neither a UMNT for another
        // path nor a UMNTALL from a local peer may end the mount.
        let (server, _, _) = server();
        let me = rustix::process::getuid().as_raw();
        for procedure in [2, 5] {
            let reply = server.dispatch(&call(MOUNT_PROGRAM, procedure, Some(me), &[]));
            assert!(accepted(&reply));
            assert_eq!(body(&reply), 0u32.to_be_bytes(), "an empty list");
        }
        let umnt = |path: &str| {
            let mut args = Writer::new();
            args.string(path);
            server.dispatch(&call(MOUNT_PROGRAM, 3, Some(me), &args.into_bytes()));
        };
        umnt("/other");
        assert!(!server.unmounted());
        server.dispatch(&call(MOUNT_PROGRAM, 4, Some(me), &[]));
        assert!(!server.unmounted(), "UMNTALL is ignored");
        umnt("/token");
        assert!(server.unmounted());
    }

    #[test]
    fn a_readdir_page_looks_up_only_the_entries_it_returns() {
        // A page must not list, look up and sort the whole directory.
        use std::sync::atomic::Ordering;
        let (server, _, _) = server();
        let me = rustix::process::getuid().as_raw();
        let mut path = Writer::new();
        path.string("/token");
        let reply = server.dispatch(&call(MOUNT_PROGRAM, 1, Some(0), &path.into_bytes()));
        let mut r = Reader::new(body(&reply));
        r.u32().unwrap();
        let root = r.opaque().unwrap().to_vec();
        {
            let mut guard = server.session.lock().unwrap();
            let session = guard.as_mut().unwrap();
            for n in 0..3000 {
                session.create(&format!("f{n:04}")).unwrap();
            }
        }
        let mut seen = Vec::new();
        let mut cookie = 0;
        let mut pages = 0;
        loop {
            let before = crate::state::ATTR_CALLS.load(Ordering::Relaxed);
            let mut args = Writer::new();
            args.opaque(&root).u64(cookie).fixed(&[0; 8]).u32(4096).u32(4096);
            let reply = server.dispatch(&call(NFS_PROGRAM, 17, Some(me), &args.into_bytes()));
            let looked_up = crate::state::ATTR_CALLS.load(Ordering::Relaxed) - before;
            let mut r = Reader::new(body(&reply));
            assert_eq!(r.u32().unwrap(), OK);
            if r.bool().unwrap() {
                r.fixed(84).unwrap();
            }
            r.fixed(8).unwrap();
            let mut returned = 0;
            while r.bool().unwrap() {
                r.u64().unwrap();
                seen.push(r.string().unwrap().to_string());
                cookie = r.u64().unwrap();
                if r.bool().unwrap() {
                    r.fixed(84).unwrap();
                }
                if r.bool().unwrap() {
                    r.opaque().unwrap();
                }
                returned += 1;
            }
            pages += 1;
            assert!(looked_up <= 4 * returned as u64 + 8, "page of {returned} entries looked up {looked_up}");
            if r.bool().unwrap() {
                break;
            }
        }
        assert!(pages > 10, "{pages} pages");
        let mut names: Vec<String> = seen.into_iter().filter(|n| n != "." && n != "..").collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 3000, "every entry once");
    }

    #[test]
    fn a_listing_in_pages_survives_names_coming_and_going() {
        let (server, _, _) = server();
        let me = rustix::process::getuid().as_raw();
        let mut path = Writer::new();
        path.string("/token");
        let reply = server.dispatch(&call(MOUNT_PROGRAM, 1, Some(0), &path.into_bytes()));
        let mut r = Reader::new(body(&reply));
        r.u32().unwrap();
        let root = r.opaque().unwrap().to_vec();
        {
            let mut guard = server.session.lock().unwrap();
            let session = guard.as_mut().unwrap();
            for name in ["a", "b", "c", "d"] {
                session.create(name).unwrap();
            }
        }
        // One entry per page: cookie 0 → ".", then "..", then a..d by fileid.
        let page = |cookie: u64| -> (Vec<String>, u64, bool) {
            let mut args = Writer::new();
            args.opaque(&root).u64(cookie).fixed(&[0; 8]).u32(200);
            let reply = server.dispatch(&call(NFS_PROGRAM, 16, Some(me), &args.into_bytes()));
            let mut r = Reader::new(body(&reply));
            assert_eq!(r.u32().unwrap(), OK);
            if r.bool().unwrap() {
                r.fixed(84).unwrap();
            }
            r.fixed(8).unwrap();
            let mut names = Vec::new();
            let mut last = cookie;
            while r.bool().unwrap() {
                r.u64().unwrap();
                names.push(r.string().unwrap().to_string());
                last = r.u64().unwrap();
            }
            let eof = r.bool().unwrap();
            (names, last, eof)
        };
        let (first, cookie, eof) = page(0);
        assert!(!eof && !first.is_empty());
        // Between pages: "b" goes, "e" comes.
        {
            let mut guard = server.session.lock().unwrap();
            let session = guard.as_mut().unwrap();
            session.unlink("b").unwrap();
            session.create("e").unwrap();
        }
        let mut seen = first;
        let mut next = cookie;
        loop {
            let (names, last, eof) = page(next);
            seen.extend(names);
            next = last;
            if eof {
                break;
            }
        }
        let mut seen: Vec<String> = seen.into_iter().filter(|n| n != "." && n != "..").collect();
        seen.sort();
        assert_eq!(seen, ["a", "c", "d", "e"], "nothing listed twice, nothing surviving skipped");
    }
}
