//! Error codes and fixed English messages shared by every module.

use thiserror::Error;

/// The result of every fallible operation in this crate, with [`Error`](enum@Error) as the error type.
pub type Result<T> = std::result::Result<T, Error>;

/// Every failure the library reports. The `Display` text is fixed English without any
/// payload; the `String` payloads carry a storage path, the name an operation was given or an
/// internal field for diagnostics (never file content) and are not a stable part of the API:
/// match on the variant, not on the text.
#[derive(Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// No slot of the vault header opens with the given password or recovery key (a recovery
    /// key that is not valid Base32 counts as wrong). Returned by unlock; nothing was changed,
    /// so ask for the credential again.
    #[error("wrong password or key")]
    WrongPassword,
    /// The header in storage is no longer the one this session authenticated, so a header
    /// replacement (a password change) was not applied, or the read-back after writing it shows
    /// another header. Unlock the vault again and repeat the operation.
    #[error("vault header changed; unlock again")]
    HeaderChanged,
    /// The header's MAC does not verify under the keys the password derived: the header was
    /// modified after it was written. The vault must not be used; report corruption and restore
    /// the header from a backup.
    #[error("vault header failed its integrity check")]
    HeaderTampered,
    /// An authentication tag, digest or identity check failed: the bytes were modified, or they
    /// belong to another vault, object, writer or path. Nothing was accepted. Retrying with the
    /// same bytes fails again; treat it as tampering or a misplaced object.
    #[error("authentication failed; the data was modified or belongs elsewhere")]
    Unauthentic,
    /// A stored object is shorter than its format requires (a page, slot, header or content
    /// block cut off), usually because a sync client has not finished delivering it. Retry
    /// later; if it persists, the object is damaged.
    #[error("stored object is shorter than expected")]
    Truncated,
    /// The content blocks of a file do not match what its metadata entry records (size or
    /// digest), so the bytes read are not the file that was uploaded. Report corruption; the
    /// file cannot be read reliably until it is written again.
    #[error("file content does not match its metadata entry")]
    ContentMismatch,
    /// Storage shows an older state of a writer than this device already observed: an older
    /// head in its slots, or a slot that disappeared. Usually a sync client is still delivering
    /// newer objects; nothing was written, so retry later.
    #[error(
        "storage shows an older state than this device has already seen (a sync client may still be delivering changes; try again later)"
    )]
    RollbackDetected,
    /// The file changed since the version the caller named, or a scan cursor was passed with a
    /// different root or range than the one that produced it. Read the current state (or start
    /// the scan again) and repeat the operation.
    #[error("the file changed since the given version; read it again before editing")]
    StaleVersion,
    /// A byte range, mode or similar numeric argument is outside what the file or the format
    /// allows (an edit past the end of the file, a mode with unsupported bits). The payload names
    /// the argument. Fix the arguments; nothing was changed.
    #[error("invalid range")]
    InvalidRange(String),
    /// The object, entry or path does not exist, in storage or in the vault. The payload is the
    /// storage path or an internal identifier. For a storage object this can be transient while a
    /// sync client is still delivering; for a vault entry, re-list the directory.
    #[error("not found")]
    NotFound(String),
    /// What is being created is already there: an entry with that name in the directory, or a
    /// storage object at that path. The payload is the name or path. Nothing was written; choose
    /// another name or use the existing entry.
    #[error("already exists")]
    AlreadyExists(String),
    /// A name, path, symlink target or token does not satisfy the format's rules (empty, too
    /// long, a path separator or NUL, a reserved spelling, a malformed object path). The payload
    /// names what was rejected. Fix the argument; nothing was changed.
    #[error("invalid name")]
    InvalidName(String),
    /// The file's upload has not finished (on this or another device); it has no content yet.
    #[error("the file's upload has not finished")]
    UploadIncomplete,
    /// Authenticated bytes decode to something the format forbids (a bad kind, length, order or
    /// reference), or the device state is inconsistent with itself. The payload names the
    /// structure. Retrying returns the same error; report corruption.
    #[error("corrupt data")]
    Corrupt(String),
    /// The storage adapter failed (an I/O or network error); the payload is its message.
    /// Retrying is safe: every object is written atomically, and an interrupted publication
    /// resumes from the device state.
    #[error("storage error")]
    Store(String),
    /// Another process holds this device's state (the `.lock` beside the state file).
    #[error("device state is in use; retry after the other writer finishes")]
    StateInUse,
    /// The operation would write, but the session has no writer (the vault was opened without a
    /// device state) or the storage adapter is read-only. Open the vault with a device state on
    /// writable storage to mutate it.
    #[error("read-only storage does not support mutations")]
    ReadOnly,
    /// An argument or a stored structure exceeds a fixed limit: a read above the supported size,
    /// a scan limit over 1000, an index key over 288 bytes or value over 1024, too many control
    /// slots or pages, a device state over 20 MiB, or a writer that reached its commit limit.
    /// Reduce the request; nothing was changed.
    #[error("read request exceeds the supported limit")]
    RequestTooLarge,
    /// This device's state is needed to write and is not usable: no state store is attached, a
    /// save of the state failed (the writer is poisoned until the state is reloaded), or a
    /// prepared publication is still pending. Attach or reload the state, or publish the pending
    /// intent first.
    #[error("writing requires a device state store; attach one before writing")]
    StateRequired,
    /// A reader passed to an upload or edit returned [`Cancelled`](struct@Cancelled) as an
    /// `std::io::Error`, so the operation stopped. Nothing became visible; the caller may start
    /// it again.
    #[error("the operation was cancelled")]
    Cancelled,
    /// The header is valid but of another vault format (any format other than the current one is rejected). Unlike
    /// `Corrupt`, the data is not damaged.
    #[error("the vault uses a format this version does not open")]
    UnsupportedFormat(u16),
}

/// Return `std::io::Error::other(Cancelled)` from a reader passed to an upload or edit to stop
/// it; the operation then fails with [`Error::Cancelled`] and nothing becomes visible.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        if error.get_ref().is_some_and(|inner| inner.is::<Cancelled>()) {
            return Error::Cancelled;
        }
        Error::Store(error.to_string())
    }
}

/// Machine-readable error categories. Payloads are deliberately excluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The code of [`Error::WrongPassword`].
    WrongPassword,
    /// The code of [`Error::HeaderChanged`].
    HeaderChanged,
    /// The code of [`Error::HeaderTampered`].
    HeaderTampered,
    /// The code of [`Error::Unauthentic`].
    Unauthentic,
    /// The code of [`Error::Truncated`].
    Truncated,
    /// The code of [`Error::ContentMismatch`].
    ContentMismatch,
    /// The code of [`Error::RollbackDetected`].
    RollbackDetected,
    /// The code of [`Error::StaleVersion`].
    StaleVersion,
    /// The code of [`Error::InvalidRange`].
    InvalidRange,
    /// The code of [`Error::NotFound`].
    NotFound,
    /// The code of [`Error::AlreadyExists`].
    AlreadyExists,
    /// The code of [`Error::InvalidName`].
    InvalidName,
    /// The code of [`Error::UploadIncomplete`].
    UploadIncomplete,
    /// The code of [`Error::Corrupt`].
    Corrupt,
    /// The code of [`Error::Store`].
    Store,
    /// The code of [`Error::StateInUse`].
    StateInUse,
    /// The code of [`Error::ReadOnly`].
    ReadOnly,
    /// The code of [`Error::RequestTooLarge`].
    RequestTooLarge,
    /// The code of [`Error::StateRequired`].
    StateRequired,
    /// The code of [`Error::Cancelled`].
    Cancelled,
    /// The code of [`Error::UnsupportedFormat`].
    UnsupportedFormat,
}

impl Error {
    /// Use this code, Display, or Debug for diagnostics; none includes private payloads.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::WrongPassword => ErrorCode::WrongPassword,
            Self::HeaderChanged => ErrorCode::HeaderChanged,
            Self::HeaderTampered => ErrorCode::HeaderTampered,
            Self::Unauthentic => ErrorCode::Unauthentic,
            Self::Truncated => ErrorCode::Truncated,
            Self::ContentMismatch => ErrorCode::ContentMismatch,
            Self::RollbackDetected => ErrorCode::RollbackDetected,
            Self::StaleVersion => ErrorCode::StaleVersion,
            Self::InvalidRange(_) => ErrorCode::InvalidRange,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::AlreadyExists(_) => ErrorCode::AlreadyExists,
            Self::InvalidName(_) => ErrorCode::InvalidName,
            Self::UploadIncomplete => ErrorCode::UploadIncomplete,
            Self::Corrupt(_) => ErrorCode::Corrupt,
            Self::Store(_) => ErrorCode::Store,
            Self::StateInUse => ErrorCode::StateInUse,
            Self::ReadOnly => ErrorCode::ReadOnly,
            Self::RequestTooLarge => ErrorCode::RequestTooLarge,
            Self::StateRequired => ErrorCode::StateRequired,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::UnsupportedFormat(_) => ErrorCode::UnsupportedFormat,
        }
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.code(), f)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const PAYLOAD: &str = "payload-that-must-stay-private";

    /// One instance of every variant, each with its code.
    fn every_variant() -> Vec<(Error, ErrorCode)> {
        vec![
            (Error::WrongPassword, ErrorCode::WrongPassword),
            (Error::HeaderChanged, ErrorCode::HeaderChanged),
            (Error::HeaderTampered, ErrorCode::HeaderTampered),
            (Error::Unauthentic, ErrorCode::Unauthentic),
            (Error::Truncated, ErrorCode::Truncated),
            (Error::ContentMismatch, ErrorCode::ContentMismatch),
            (Error::RollbackDetected, ErrorCode::RollbackDetected),
            (Error::StaleVersion, ErrorCode::StaleVersion),
            (Error::InvalidRange(PAYLOAD.into()), ErrorCode::InvalidRange),
            (Error::NotFound(PAYLOAD.into()), ErrorCode::NotFound),
            (Error::AlreadyExists(PAYLOAD.into()), ErrorCode::AlreadyExists),
            (Error::InvalidName(PAYLOAD.into()), ErrorCode::InvalidName),
            (Error::UploadIncomplete, ErrorCode::UploadIncomplete),
            (Error::Corrupt(PAYLOAD.into()), ErrorCode::Corrupt),
            (Error::Store(PAYLOAD.into()), ErrorCode::Store),
            (Error::StateInUse, ErrorCode::StateInUse),
            (Error::ReadOnly, ErrorCode::ReadOnly),
            (Error::RequestTooLarge, ErrorCode::RequestTooLarge),
            (Error::StateRequired, ErrorCode::StateRequired),
            (Error::Cancelled, ErrorCode::Cancelled),
            (Error::UnsupportedFormat(4_321), ErrorCode::UnsupportedFormat),
        ]
    }

    #[test]
    fn every_variant_maps_to_its_own_code() {
        let table = every_variant();
        let codes: HashSet<ErrorCode> = table.iter().map(|(error, _)| error.code()).collect();
        assert_eq!(codes.len(), table.len(), "no two variants share a code");
        for (error, code) in &table {
            assert_eq!(error.code(), *code);
            match error {
                Error::WrongPassword
                | Error::HeaderChanged
                | Error::HeaderTampered
                | Error::Unauthentic
                | Error::Truncated
                | Error::ContentMismatch
                | Error::RollbackDetected
                | Error::StaleVersion
                | Error::InvalidRange(_)
                | Error::NotFound(_)
                | Error::AlreadyExists(_)
                | Error::InvalidName(_)
                | Error::UploadIncomplete
                | Error::Corrupt(_)
                | Error::Store(_)
                | Error::StateInUse
                | Error::ReadOnly
                | Error::RequestTooLarge
                | Error::StateRequired
                | Error::Cancelled
                | Error::UnsupportedFormat(_) => {}
            }
        }
    }

    #[test]
    fn display_is_fixed_text_without_the_payload() {
        for (error, _) in every_variant() {
            let text = error.to_string();
            assert!(!text.is_empty());
            assert!(text.is_ascii(), "{text}");
            assert!(!text.contains(PAYLOAD), "{text}");
            assert!(!text.contains("4321") && !text.contains("4_321"), "{text}");
        }
        assert_eq!(Error::NotFound("a".into()).to_string(), Error::NotFound("b".into()).to_string());
        assert_eq!(Error::Store("x".into()).to_string(), "storage error");
        assert_eq!(Error::UnsupportedFormat(1).to_string(), Error::UnsupportedFormat(2).to_string());
        assert_eq!(Error::Cancelled.to_string(), "the operation was cancelled");
    }

    #[test]
    fn debug_prints_the_code_only() {
        for (error, code) in every_variant() {
            let debug = format!("{error:?}");
            assert_eq!(debug, format!("{code:?}"));
            assert!(!debug.contains(PAYLOAD) && !debug.contains('(') && !debug.contains("4321"));
        }
        assert_eq!(format!("{:?}", Error::NotFound(PAYLOAD.into())), "NotFound");
        assert_eq!(format!("{:#?}", Error::Corrupt(PAYLOAD.into())), "Corrupt");
    }

    #[test]
    fn errors_compare_by_variant_and_payload() {
        assert_eq!(Error::NotFound("a".into()), Error::NotFound("a".into()));
        assert_ne!(Error::NotFound("a".into()), Error::NotFound("b".into()));
        assert_ne!(Error::NotFound("a".into()), Error::AlreadyExists("a".into()));
        assert_ne!(Error::UnsupportedFormat(1), Error::UnsupportedFormat(2));
        let error = Error::Corrupt("page".into());
        assert_eq!(error.clone(), error);
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn an_io_error_carrying_cancelled_becomes_cancelled_whatever_its_kind() {
        for kind in [std::io::ErrorKind::Other, std::io::ErrorKind::Interrupted, std::io::ErrorKind::BrokenPipe] {
            let error = Error::from(std::io::Error::new(kind, Cancelled));
            assert!(matches!(error, Error::Cancelled));
        }
        assert!(matches!(Error::from(std::io::Error::other(Cancelled)), Error::Cancelled));
        let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(Cancelled);
        assert!(matches!(Error::from(std::io::Error::other(boxed)), Error::Cancelled));
    }

    #[test]
    fn any_other_io_error_becomes_a_store_error_with_its_message() {
        let other = std::io::Error::other("disk full");
        let message = other.to_string();
        assert!(matches!(Error::from(other), Error::Store(m) if m == message));
        let simple = std::io::Error::from(std::io::ErrorKind::NotFound);
        let message = simple.to_string();
        assert!(matches!(Error::from(simple), Error::Store(m) if m == message));
        #[derive(Debug)]
        struct Custom;
        impl std::fmt::Display for Custom {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("custom")
            }
        }
        impl std::error::Error for Custom {}
        assert!(matches!(Error::from(std::io::Error::other(Custom)), Error::Store(m) if m == "custom"));
        let wrapped_text = std::io::Error::other("cancelled");
        assert!(matches!(Error::from(wrapped_text), Error::Store(m) if m == "cancelled"));
    }

    #[test]
    fn cancelled_displays_as_cancelled_and_is_a_plain_error() {
        assert_eq!(Cancelled.to_string(), "cancelled");
        assert_eq!(format!("{Cancelled:?}"), "Cancelled");
        assert_eq!(<Cancelled as Default>::default(), Cancelled);
        let as_error: &dyn std::error::Error = &Cancelled;
        assert!(as_error.source().is_none());
        assert_eq!(as_error.to_string(), "cancelled");
        let io = std::io::Error::other(Cancelled);
        assert!(io.get_ref().is_some_and(|inner| inner.is::<Cancelled>()));
        assert!(io.into_inner().unwrap().downcast::<Cancelled>().is_ok());
    }

    #[test]
    fn the_result_alias_carries_the_crate_error_and_converts_io_errors() {
        fn fails() -> Result<u8> {
            Err(Error::ReadOnly)
        }
        fn succeeds() -> Result<u8> {
            Ok(7)
        }
        fn reads(error: std::io::Error) -> Result<()> {
            Err(error)?;
            Ok(())
        }
        assert!(matches!(fails(), Err(Error::ReadOnly)));
        assert_eq!(succeeds().unwrap(), 7);
        assert!(matches!(reads(std::io::Error::other(Cancelled)), Err(Error::Cancelled)));
        assert!(matches!(reads(std::io::Error::other("lost")), Err(Error::Store(_))));
        assert_eq!(fails().map_err(|e| e.code()), Err(ErrorCode::ReadOnly));
    }
}
