//! CrymoVault is an encrypted vault format with random access and partial writes.
//!
//! File content lives in immutable encrypted blocks; names, the directory tree and file
//! attributes live in an authenticated, encrypted copy-on-write index. Reading or editing a
//! part of a file touches only the objects that part lives in. Several devices write to one
//! vault without coordinating: each publishes its own commit chain, every reader merges the
//! chains deterministically, and conflicting edits become visible conflict copies. Space is
//! reclaimed conservatively: on its own when one device writes, with the user's consent when
//! several do.
//!
//! The byte-level format and the storage contract are specified in `docs/FORMAT.md`; the
//! goals, threat model and design rationale in `docs/DESIGN.md`; the integration guide, with
//! the full call sequences for uploads, partial edits, maintenance and recovery, in
//! `docs/INTEGRATION.md`.
//!
//! # Where to start
//!
//! - [`Vault`] is the entry point: [`Vault::prepare_create`] and [`PreparedVault::publish`]
//!   create a vault, [`Vault::unlock`] opens one, and its methods list, read, upload, edit,
//!   move, delete and maintain.
//! - [`ObjectStore`] is the storage a vault lives on. [`LocalStore`] serves a local directory;
//!   an integrating application implements the trait for any object store. [`MemStore`],
//!   [`CountingStore`], [`FaultStore`] and [`LaggingStore`] are test doubles; with the
//!   `testkit` feature, [`conformance`] checks a store against the contract.
//! - [`StateFile`] and [`DeviceState`] hold the device's identity, anchors and pending
//!   publication: [`FileState`] on disk, [`MemoryState`] in memory. No key is ever stored.
//! - [`Clock`] is the injected wall clock: [`SystemClock`] in production, [`ManualClock`] in
//!   tests.
//! - [`FileReader`] and [`ReadOnlyFile`] read a file by range; [`Splice`] describes a partial
//!   edit; [`Upload`] and [`UploadSession`] feed content in; [`Preview`] and [`Thumbnail`]
//!   describe what a reader can know about a file without reading it whole.
//! - [`Recovery`] rebuilds files from the content blocks alone when the metadata is lost.
//! - [`Error`] and [`ErrorCode`] are the only failure type: every error has a code and a fixed
//!   English message without payload.
//!
//! # Example
//!
//! Create a vault on an in-memory store, upload a file, then unlock the vault from a fresh
//! device state and read the file back. The `TEST` KDF parameters keep the example fast;
//! production vaults use [`KdfParams::DEFAULT`].
//!
//! ```
//! use std::io::Read;
//! use std::sync::Arc;
//!
//! use crymovault::{
//!     Access, DeviceState, Id, KdfParams, MemStore, MemoryState, Secret, SystemClock, Vault,
//!     VaultConfig,
//! };
//!
//! # fn main() -> crymovault::Result<()> {
//! let clock = Arc::new(SystemClock);
//! let store = Arc::new(MemStore::new(clock.clone()));
//! let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
//!
//! // Creating a vault publishes the header once and returns the recovery key once;
//! // show it to the user before anything else is written.
//! let (mut vault, recovery_key) = Vault::prepare_create(store.clone(), "correct horse", config.clone())?
//!     .publish(clock.clone(), MemoryState::new(), DeviceState::new())?;
//! let _shown_once = recovery_key.display();
//!
//! let docs = vault.mkdir(Id::ROOT, "docs")?;
//! let note = vault.put_file(docs, "note.txt", 5, &b"hello"[..])?;
//!
//! // Another session: unlock with the password and read the file by path.
//! let secret = Secret::Password("correct horse");
//! let vault = Vault::unlock(store, clock, &secret, config, MemoryState::new(), DeviceState::new(), Access::Read)?;
//! let node = vault.resolve("/docs/note.txt")?;
//! assert_eq!(node, note);
//!
//! let mut text = String::new();
//! vault.open_file(node)?.read_to_string(&mut text)?;
//! assert_eq!(text, "hello");
//! # Ok(())
//! # }
//! ```
//!
//! A partial edit replaces a byte range of the file as it was when it was read and uploads
//! only the new bytes; the version the edit was computed against guards it against a
//! concurrent change ([`Error::StaleVersion`]).
//!
//! ```
//! use std::io::Read;
//! use std::sync::Arc;
//!
//! use crymovault::{DeviceState, Id, KdfParams, MemStore, MemoryState, Splice, SystemClock, Vault, VaultConfig};
//!
//! # fn main() -> crymovault::Result<()> {
//! let clock = Arc::new(SystemClock);
//! let store = Arc::new(MemStore::new(clock.clone()));
//! let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
//! let (mut vault, _recovery_key) = Vault::prepare_create(store, "correct horse", config)?
//!     .publish(clock, MemoryState::new(), DeviceState::new())?;
//!
//! let note = vault.put_file(Id::ROOT, "note.txt", 11, &b"hello world"[..])?;
//! let base = vault.content_version(note)?;
//! vault.edit(note, &base, vec![Splice::bytes(6, 11, b"vault")])?;
//!
//! let mut text = String::new();
//! vault.open_file(note)?.read_to_string(&mut text)?;
//! assert_eq!(text, "hello vault");
//! # Ok(())
//! # }
//! ```
//!
//! # Features
//!
//! - `testkit`: enables [`conformance`], the storage conformance checks an integrator runs
//!   against an empty location of a real backend.
//!
//! # Errors and panics
//!
//! Every input read from storage or received from a caller fails with an [`Error`]; nothing
//! is trusted before it is authenticated. Panics are reserved for broken internal invariants
//! and carry the invariant in an `expect` message; `unwrap` is a lint error outside tests.
#![warn(missing_docs)]
#![warn(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod activity;
#[cfg(target_os = "macos")]
mod appledouble;
pub mod block;
mod cache;
mod cbor;
pub mod clock;
#[cfg(feature = "testkit")]
pub mod conformance;
pub mod crypto;
mod entry;
pub mod error;
#[cfg(test)]
mod golden;
pub mod header;
pub mod id;
mod index;
mod io;
mod maintenance;
mod manifest;
pub mod meta;
pub mod migrate;
mod object;
pub mod preview;
mod publish;
pub mod reader;
pub mod recovery;
mod retired;
pub mod store;
pub mod thumbnail;
pub mod vault;
mod view;

pub use activity::{Activity, ActivityReport, Change, ReclaimConsent, WriterActivity};
pub use block::FileReader;
pub use cache::PageCache;
pub use clock::{Clock, ManualClock, SystemClock};
pub use crypto::{ContentAlg, KdfParams};
pub use entry::{MAX_LINK, MAX_MODE, MAX_NAME};
pub use error::{Cancelled, Error, ErrorCode, Result};
pub use header::{RecoveryKey, Secret};
pub use id::Id;
pub use meta::{Kind, Versions};
pub use object::{ObjectVerifier, PAGE_SIZE, PageRef, SLOT_SIZE};
pub use preview::{Format, KeyRange, Preview, Role};
pub use publish::{DiscoveryFailure, DiscoveryIssue};
pub use reader::{ByteRange, FileInfo, FileReadPlan, LogicalRangeMapping, MAX_READ_SIZE, ObjectRange, ReadOnlyFile};
pub use recovery::{Recovered, Recovery};
pub use store::{
    CountingStore, Fault, FaultStore, LaggingStore, LocalStore, MemStore, ObjectStore, RequestCounts, StateLock,
    lock_state, state_in_use,
};
pub use thumbnail::{MAX_THUMBNAIL, MAX_THUMBNAIL_SIDE, Thumbnail};
/// Protocol-level building blocks (the metadata index, sealed pages, the publication and
/// discovery layer). They are exported for this crate's own tests and benchmarks and for
/// `docs/FORMAT.md` readers; they are not part of the supported API and may change in any
/// release.
#[doc(hidden)]
pub mod internal {
    pub use crate::index::{Cursor, Index, IndexRoot, NODE_CACHE, NodeCache, Prefetch, Record, ScanPage};
    pub use crate::object::{Batch, Context, SealedPage};
    pub use crate::publish::{
        Anchor, Commit, CommitFields, Discovery, FileJournal, Head, Journal, MAX_COMMITS, Publisher, WriterState,
        discover,
    };
}

pub use vault::{
    Access, Attrs, DeletionCompaction, Deletions, DeviceState, DirParent, Draft, EntryPlace, FileState, ListCursor,
    ListPage, Listing, MaintenanceReport, MaintenanceStatus, MemberInfo, MemoryState, MountCacheAnchor,
    OptimizeOptions, OptimizeReport, PreparedVault, RetiredReclaim, RetiredReclaimReport, Revision, SaveStatus, Splice,
    StateFile, SweepReport, Upload, UploadAttrs, UploadSession, UploadTicket, Vault, VaultConfig,
};
