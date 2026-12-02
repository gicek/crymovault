//! ONC RPC version 2 (RFC 5531) over TCP: record marking, call and reply headers, AUTH_SYS.

use super::xdr::{Reader, Short, Writer};

/// The ONC RPC program number of NFS; this server answers version 3.
pub const NFS_PROGRAM: u32 = 100_003;
/// The ONC RPC program number of the mount protocol.
pub const MOUNT_PROGRAM: u32 = 100_005;

const MSG_CALL: u32 = 0;
const MSG_REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;

/// A record on the wire: at most this many bytes, so a bad peer cannot ask for the moon.
pub const MAX_RECORD: usize = (1 << 20) + 4096;
/// Fragments one record may be sent in: a stream of empty non-last fragments would otherwise
/// hold a connection thread forever. The macOS client sends one.
pub const MAX_FRAGMENTS: usize = 64;

/// What `accept_stat` says when the call is not served as asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// `PROG_UNAVAIL`: the program number is not served here.
    ProgUnavail,
    /// `PROG_MISMATCH`: the program is served, but not at the version asked for.
    ProgMismatch {
        /// The lowest version served.
        low: u32,
        /// The highest version served.
        high: u32,
    },
    /// `PROC_UNAVAIL`: the program has no such procedure.
    ProcUnavail,
    /// `GARBAGE_ARGS`: the arguments could not be decoded.
    GarbageArgs,
    /// `MSG_DENIED` with `AUTH_ERROR`: credentials this server does not take.
    AuthError,
}

/// The parsed call header; `args` is what follows it.
pub struct Call<'a> {
    /// The transaction id, echoed in the reply so the client matches the two.
    pub xid: u32,
    /// The program number ([`NFS_PROGRAM`], [`MOUNT_PROGRAM`], or one not served).
    pub program: u32,
    /// The program version the caller asks for.
    pub version: u32,
    /// The procedure number within the program.
    pub procedure: u32,
    /// `AUTH_SYS` uid, when the caller sent one.
    pub uid: Option<u32>,
    /// `AUTH_SYS` primary gid, when the caller sent one.
    pub gid: Option<u32>,
    /// The procedure's arguments, positioned just after the header; the procedure decodes them.
    pub args: Reader<'a>,
}

/// Decodes the call header at the start of one record. [`Short`] when the record ends inside
/// the header, is not a call, or is not RPC version 2. `AUTH_SYS` credentials give the uid
/// and gid; any other flavor leaves them `None`. Both verifiers are skipped.
pub fn parse_call(record: &[u8]) -> Result<Call<'_>, Short> {
    let mut r = Reader::new(record);
    let xid = r.u32()?;
    if r.u32()? != MSG_CALL || r.u32()? != 2 {
        return Err(Short);
    }
    let program = r.u32()?;
    let version = r.u32()?;
    let procedure = r.u32()?;
    let flavor = r.u32()?;
    let cred = r.opaque()?;
    let _verf_flavor = r.u32()?;
    let _verf = r.opaque()?;
    let (uid, gid) = if flavor == AUTH_SYS {
        let mut c = Reader::new(cred);
        let _stamp = c.u32()?;
        let _machine = c.opaque()?;
        let uid = c.u32()?;
        let gid = c.u32()?;
        (Some(uid), Some(gid))
    } else {
        (None, None)
    };
    Ok(Call { xid, program, version, procedure, uid, gid, args: r })
}

/// A successful reply: header plus `body`.
pub fn reply(xid: u32, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(xid).u32(MSG_REPLY).u32(MSG_ACCEPTED).u32(AUTH_NONE).opaque(&[]).u32(0);
    w.fixed(body);
    w.into_bytes()
}

/// A reply that does not serve the call: an accepted reply with the `accept_stat` of `why`,
/// or for [`Reject::AuthError`] a denied reply with `AUTH_ERROR` / `AUTH_TOOWEAK`.
pub fn reject(xid: u32, why: Reject) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(xid).u32(MSG_REPLY);
    match why {
        Reject::AuthError => {
            // reject_stat AUTH_ERROR(1), auth_stat AUTH_TOOWEAK(5)
            w.u32(MSG_DENIED).u32(1).u32(5);
        }
        other => {
            w.u32(MSG_ACCEPTED).u32(AUTH_NONE).opaque(&[]);
            match other {
                Reject::ProgUnavail => {
                    w.u32(1);
                }
                Reject::ProgMismatch { low, high } => {
                    w.u32(2).u32(low).u32(high);
                }
                Reject::ProcUnavail => {
                    w.u32(3);
                }
                Reject::GarbageArgs | Reject::AuthError => {
                    w.u32(4);
                }
            }
        }
    }
    w.into_bytes()
}

/// Reads one record (all its fragments) from a stream. `None` at a clean end of stream.
pub fn read_record(stream: &mut impl std::io::Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut record = Vec::new();
    let mut fragments = 0;
    loop {
        fragments += 1;
        if fragments > MAX_FRAGMENTS {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "RPC record in too many fragments"));
        }
        let mut header = [0u8; 4];
        match stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && record.is_empty() => return Ok(None),
            Err(error) => return Err(error),
        }
        let word = u32::from_be_bytes(header);
        let last = word & 0x8000_0000 != 0;
        let len = (word & 0x7fff_ffff) as usize;
        if record.len() + len > MAX_RECORD {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "RPC record too large"));
        }
        let start = record.len();
        record.resize(start + len, 0);
        stream.read_exact(&mut record[start..])?;
        if last {
            return Ok(Some(record));
        }
    }
}

/// Writes one record as a single last fragment.
pub fn write_record(stream: &mut impl std::io::Write, record: &[u8]) -> std::io::Result<()> {
    let header = (record.len() as u32 | 0x8000_0000).to_be_bytes();
    stream.write_all(&header)?;
    stream.write_all(record)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_with_auth_sys_parses_and_the_reply_frames() {
        let mut w = Writer::new();
        let mut cred = Writer::new();
        cred.u32(1).string("host").u32(501).u32(20).u32(0);
        let cred = cred.into_bytes();
        w.u32(42).u32(0).u32(2).u32(NFS_PROGRAM).u32(3).u32(1).u32(AUTH_SYS).opaque(&cred).u32(0).opaque(&[]).u32(99);
        let bytes = w.into_bytes();
        let mut call = parse_call(&bytes).unwrap();
        assert_eq!(
            (call.xid, call.program, call.version, call.procedure, call.uid, call.gid),
            (42, NFS_PROGRAM, 3, 1, Some(501), Some(20))
        );
        assert_eq!(call.args.u32().unwrap(), 99);

        let framed = {
            let mut out = Vec::new();
            write_record(&mut out, &reply(42, &[1, 2, 3, 4])).unwrap();
            out
        };
        let record = read_record(&mut framed.as_slice()).unwrap().unwrap();
        assert_eq!(&record[record.len() - 4..], &[1, 2, 3, 4]);
        // A header promising more than the stream holds is an error; a stream ending between
        // records is a clean end.
        assert!(read_record(&mut framed[..6].as_ref()).is_err());
        assert!(read_record(&mut [].as_ref()).unwrap().is_none());
    }

    #[test]
    fn a_record_in_too_many_fragments_is_refused() {
        // Endless empty non-last fragments must not hold the connection thread.
        let fragmented = |count: usize| -> Vec<u8> {
            let mut out = Vec::new();
            for _ in 0..count - 1 {
                out.extend_from_slice(&0u32.to_be_bytes());
            }
            out.extend_from_slice(&(2u32 | 0x8000_0000).to_be_bytes());
            out.extend_from_slice(&[7, 8]);
            out
        };
        assert_eq!(read_record(&mut fragmented(3).as_slice()).unwrap().unwrap(), [7, 8]);
        assert_eq!(read_record(&mut fragmented(MAX_FRAGMENTS).as_slice()).unwrap().unwrap(), [7, 8]);
        assert!(read_record(&mut fragmented(MAX_FRAGMENTS + 1).as_slice()).is_err());
    }
}
