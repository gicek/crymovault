# Integration Guide

This guide is for applications that embed the `crymovault` library: how to implement a storage adapter, open and unlock a vault, browse and read files, write and edit them, recover from blocks, and reclaim space. The public API is what `crates/crymovault/src/lib.rs` re-exports; the `#[doc(hidden)]` `internal` module is not supported API. The byte-level format and the storage contract are in [docs/FORMAT.md](FORMAT.md); the goals, threat model and known limitations are in [docs/DESIGN.md](DESIGN.md). `crates/cmvlt/src/main.rs` is a complete integrator and a good reference for every call sequence shown here.

## Integration model

- The library is embedded as a Rust crate. It provides no FFI; a binding for another language wraps the API described here and keeps its semantics.
- Every call is synchronous and may block on storage. Call the library from a background executor, never from a UI thread, and never wait for a library call from inside that same executor.
- A `Vault` is one open session on one device. Writes need `Access::Write`; `Access::Read` never creates a writer identity.
- Opening a vault of another format number fails with `UnsupportedFormat`; tell the user to upgrade rather than trying to read it.

## CrymoPack

Pass a parent-first list of `crymopack::Entry` values to `crymopack::create`. Use `None` for a directory size and `Some(0)` for an empty file. The read callback fills the requested slice from a pinned source. The continuation callback returns false to cancel. The writer verifies the temporary package before publishing it at a new path.

`Package::open` accepts a seekable reader and a password. Use one-based IDs from `entries()` with `read_at` (up to 8 MiB). Call `verify` before importing. Drop the package and all plaintext buffers on lock. See [the format limits](FORMAT.md#crymopack-version-1).

## Storage adapter

The application implements `ObjectStore` for its backend (a cloud folder, a WebDAV server, an object store); the library brings no HTTP dependency. The per-method contract is in [docs/FORMAT.md](FORMAT.md); the points an adapter most often gets wrong:

| Method | What the adapter must do |
|---|---|
| `get` / `get_range` | A range past the end returns the remaining bytes; a range at the end returns nothing |
| `put` | Whole-object write; readers see either the old object or the complete new one. Intermediate directories are created. Used only for the header, its `.bak` and the control slots |
| `create_exclusive` | Publishes the first header. Readers see absence or the complete object. If any object holds the name, even with identical bytes, it stays and the call returns `AlreadyExists`. Needs an atomic conditional create in the backend; the default implementation fails with `ReadOnly` |
| `create_immutable` | Conditional create (for example WebDAV `PUT` with `If-None-Match: *`; on a precondition failure read back and compare: equal bytes succeed, a strict prefix is completed, anything else is `Unauthentic`). Never simulate it with GET then PUT; an adapter without conditional creation keeps the default (`ReadOnly`) and never falls back to an unconditional write |
| `list` / `list_bounded` | Every object under the prefix, recursively. `list_bounded` fails when the limit is exceeded; a truncated success is forbidden |
| `delete` | Succeeds when the object does not exist |
| `present` | Existence without downloading the body; keep the default (`ReadOnly`) when the backend cannot answer that way |
| `barrier` | Keep the default no-op on remote storage that is durable on return; a local adapter flushes here once per commit |
| `consistent_listing` | Return `true` only for a direct service, or a local folder no sync client fills from other devices. A sync folder must return `false` (the default). Immediate reclamation requires complete listings |

- A missing object is `Error::NotFound(path)` with the **full path as requested**. Network failures, timeouts and authorization failures are `Error::Store`, never disguised as a missing object.
- A write may fail after it happened ("written but reported as failed"); the library is designed for that. A write must never report success without having happened.
- On macOS, each local store caches the last successful AppleDouble filesystem check by parent device ID.
- A local directory is `LocalStore::new(root)`; add `.with_consistent_listing()` only once you know no sync client fills it.

**Conformance suite.** With the `testkit` feature enabled, run `crymovault::conformance::check(&store)` against an empty test location of the real backend before using that backend for writing. `Ok(())` means every check passed; otherwise the `Violation` is one English sentence naming the broken requirement. The suite checks `NotFound` with the full path, writing and reading back objects of both sizes the format uses, three kinds of range read, first exclusive creation (a repeat keeps the original), immutable creation (equal bytes retried, different bytes refused, a strict prefix completed), whole replacement by `put`, recursive listing, bounded listing without truncation, and delete plus repeated delete. What one client cannot observe is not checked: that a write is visible whole, that two devices racing to create one object see one winner, and that listings are complete at once; verify those per backend.

## Open and unlock

```rust
use std::{path::Path, sync::Arc};
use crymovault::{Access, FileState, Id, LocalStore, Secret, SystemClock, Vault, VaultConfig};

fn session(root: &Path, state_path: &Path, password: &str, device_name: &str) -> crymovault::Result<Vault> {
    // Locks the state file for as long as the vault holds it.
    let (file, mut device) = FileState::open(state_path)?;
    device.set_label(device_name); // recorded once, by this device's first commit
    Vault::unlock(
        Arc::new(LocalStore::new(root)), // .with_consistent_listing() only for a folder no sync client fills
        Arc::new(SystemClock),
        &Secret::Password(password),     // or Secret::Recovery(&RecoveryKey::parse(text)?)
        VaultConfig::default(),
        file,
        device,
        Access::Write, // Access::Read never creates a writer identity
    )
}

fn browse_and_upload(vault: &mut Vault, name: &str, data: &[u8]) -> crymovault::Result<Id> {
    for item in vault.list(Id::ROOT)? {
        // item.incomplete: an upload that has not finished. List it, offer to delete it.
        let _ = item;
    }
    if !vault.is_complete() {
        // Some writer could not be read: say so; never treat missing items as deleted.
    }
    vault.put_file(Id::ROOT, name, data.len() as u64, data)
}
```

**Device state.** Each vault gets its own trusted, application-private state path. `FileState::open` takes a system file lock on `<path>.lock` so only one process opens it; a second opener gets `StateInUse` (`state_in_use(path)` probes without taking the lock). `DeviceState` holds no keys and no plaintext metadata. The library saves it in the middle of writes; a failed write must not roll back or discard the saved state, which may hold a pending publication. Never copy one device's state to several paths and write from them independently. Before removing a device, finish its mounts and confirm nothing is pending. Discarding the state loses this device's local recovery information and its trusted anchors; the device then rejoins under a new identity. The `StateFile` trait is the persistence abstraction; `MemoryState` is an in-memory implementation for tests.

**Device name.** `DeviceState::set_label` gives the name a new writer identity joins with (at most 64 bytes are kept). It is written by the identity's first commit and never changes; other devices see it in the member list and in activity reports.

**Retiring a device.** `members()` lists every writer identity with its label, newest commit, whether it is this device and whether it is retired. When a device is gone for good (a replaced computer, a vault on an external drive that moved to another machine), the user may retire its identity with `retire_writer(id)`: from then on it does not count for the reclamation consent, so a vault whose other identities are all retired is maintained automatically again. Nothing is deleted and nothing the identity wrote is touched. If the device writes again, the identity is revived by the next refresh that merges its commit, and the user may retire it again. The call is refused for this device's own identity, for an identity the view does not know, in a read-only session, and with `StaleVersion` when storage shows a newer commit of that identity than the view has merged: refresh and repeat. Show the member list before offering the choice, and never retire an identity on the user's behalf.

**Create.** On an empty location, `Vault::prepare_create(store, password, config)` returns a `PreparedVault` that exists only in memory. Use `vault_id()` to choose and lock the new state file, hand `recovery_key()` to the user (`RecoveryKey::display()` gives the Base32 groups; it is zeroized when dropped), then call `publish(clock, file, device)`, which returns the open `Vault` together with the recovery key. Report the vault as created only after `publish` returns. If the result is uncertain, unlock with the same credentials and compare the vault ID; if another initializer published first, keep the winner and discard this candidate's credentials.

**Access.** With `Access::Write` the device writes under its own writer identity. With `Access::Read` it creates no identity, publishes nothing, and every write returns `ReadOnly`. `can_write()` tells whether the session can still write.

**Refresh.** `refresh()` takes in other devices' changes; on failure the previous view stays. When `is_complete()` is false some writer could not be read completely: the interface must say so and must not present missing entries as deleted. `issues()` lists each `DiscoveryIssue` (the writer, the slot and a `DiscoveryFailure` reason). `revision()` returns a `Revision` that identifies the current view; two equal revisions are the same view, and `Revision::same_others` tells whether only this device's own calls changed it in between. `members()` lists every writer identity with its label and newest commit.

**Change password.** `change_password(new)` rewrites the password slots only; the root key, every object and the recovery key stay, and the header epoch increases by one. A password change on another device does not interrupt this device's session; the new password is needed at the next unlock. A device that has seen the new header and meets the old one again (brought back by a sync client or a cloud version history) gets `RollbackDetected`.

**Configuration (`VaultConfig`).** The fields an integrator usually sets:

| Field | Meaning |
|---|---|
| `page_cache` | A directory of this device where metadata pages are kept as ciphertext across sessions (at most 64 MiB; it may be deleted at any time). One directory per vault; `None` keeps pages in memory only |
| `upload_parallelism` | Blocks uploaded at the same time; tune per backend |
| `register_retired` | Register the content versions this device drops, for manual reclaim on sync folders (`reclaim_retired`). Off by default |
| `kdf`, `alg` | Argon2id parameters for new password slots; content algorithm of new blocks |
| `maintain_after_*`, `compact_below_percent`, `compact_batch_blocks`, `reclaim_batch_objects` | When `maintain_if_due` runs and how much one maintenance run does; see the doc comments on the struct |

**Lock.** To lock, drop the `Vault`, every file handle and every plaintext buffer the application holds. The library writes no plaintext to disk and keeps neither the password nor the recovery key.

## Browse and read

| Call | Purpose |
|---|---|
| `list(dir)` / `list_page(dir, cursor, limit)` | Children of a directory, sorted by name. Page through large directories with `limit` (1 to 1,000) and pass `ListPage.next` back as the cursor; a cursor is valid only within one view and returns `StaleVersion` across a refresh |
| `places()` | Every entry under the root with its parent, name, path and kind, in one walk (parents first); cheaper than listing every directory |
| `stat(node)` / `resolve(path)` | One entry's `Listing`; the node for a `/`-separated path (`/` and the empty string are the root) |
| `read_link(node)` | A symbolic link's target |
| `open_file(node)` | `FileReader` (`Read + Seek`, `read_at`, `verify`): decrypts on demand, reading only the 64 KiB sub-chunks a request touches |
| `open_read_only_file(node)` | `ReadOnlyFile` with authenticated metadata, a download plan and the version's preview; the preferred handle for an application |
| `preview(node)` / `refresh_preview(node)` | The content version's preview (see below); `refresh_preview` works it out and publishes it for a version that has none (one written by an edit or streamed without one) |
| `thumbnail(node)` | The version's `Thumbnail` with its bytes, or `None` without reading any block; missing ones are generated by the application and set with `set_thumbnails` |

A `Listing` with `incomplete` set is an upload that has not finished: list it so the user sees it and can delete it; reading or editing it returns `UploadIncomplete`. Conflict copies are listed under their own `id` and can be read and edited like any file. `Listing` also carries the kind, size, the three times in nanoseconds, mode, owner, hard-link information (`alias_of`, `nlink`) and `rdev` for device files.

**`ReadOnlyFile`.**

- It is pinned to the version current when it was opened; later refreshes and edits do not affect it. To see a newer version, open it again. A handle does not stop other devices from reclaiming: once old objects are gone a read may return `NotFound`, and opening again resolves it.
- `read_at(offset, len)` returns at most `MAX_READ_SIZE` (8 MiB) per call and fails with `RequestTooLarge` before touching storage when asked for more; loop for larger reads. At or beyond the end it returns an empty buffer; a read across the end returns the remaining bytes. A random read authenticates only the range it returns; call `verify()` to authenticate the whole file.
- `info()` returns a `FileInfo`: node, size, modification and creation times, a version fingerprint, the content algorithms, the number of objects and the ciphertext bytes a full download needs. It reads no content and holds no name. The fingerprint identifies the content layout of this node in this vault; it is not a plaintext hash, and it serves as a cache key.
- `read_plan()` returns a `FileReadPlan`: `objects` are the objects to download with their byte ranges (block headers and the whole sub-chunks the file touches, merged), and `mappings` map logical ranges to objects. When caching whole blocks, download by the plan and never take a physical block's length for the file's size. `cached_plaintext_ranges(contains)` projects the ciphertext ranges already cached onto plaintext ranges that can be served; a cached range is not yet authenticated, so `verify()` still runs after the download.
- Serialize access to one handle; open a separate handle per stream.

### Prefetch by format

`preview()` returns the opened version's `Format`, its duration or pixel size when known, and the key ranges worth reading first (`Preview::range(role)` finds one by `Role`). Map them to ciphertext with `read_plan().objects_for(offset, len)` and fetch them together with the head and tail of the file in one parallel round. Without a preview, a parser still reads on demand through the same handle.

| File | What the preview records | What the application still does |
|---|---|---|
| MP4, MOV, M4A, 3GP; HEIC, AVIF | The top-level `moov` or `meta` box (`Role::Movie`, `Role::Meta`), with the duration when present. Fragmented files may have no hint | The player parses tracks and sample tables; the image decoder parses item locations. The hint locates the whole `meta` box, not individual thumbnail items or tiles |
| ZIP, DOCX, XLSX, PPTX, ODF, EPUB, JAR, APK | The central directory and the end records, ZIP64 records included (`Role::CentralDirectory`, `Role::EndOfCentralDirectory`) | Find the entry by name, read and decompress it. Rendering a document may need several parts |
| PDF | The last cross-reference section to the end of the file (`Role::CrossReference`) | The parser may follow older cross-reference tables, the page tree, fonts and images; how much it reads depends on the document and the renderer |
| JPEG, PNG | Width and height as stored (EXIF orientation not applied); a thumbnail carried by a JPEG or by a ZIP document is extracted at upload | How much a full decode reads is decided by the decoder; the pixel size cannot predict it |

Other formats are read through the generic interfaces: `Read + Seek` on `FileReader`, `read_at` and the download plan on `ReadOnlyFile`. Which bytes a parser needs is the parser's decision: a log can be read from its tail, an SQLite file by page, a TAR by walking entry headers, a WAV or MP3 sequentially. Before choosing a parser, decide what the user will do with the file: playing audio sequentially does not imply seeking to a time precisely, which depends on the bit rate or a seek table in the file; a solid archive or a single large compressed block makes random extraction close to a sequential scan; a renderer may read a whole file even when a preview or record table could be read on its own. There are no location hints for MKV cues, 7z headers, RAW or TIFF embedded previews, and no indexes built at upload for TS or Ogg timing, TAR member lists, gzip restart points or text line numbers. Playback, paging, extraction by name and prefetch scheduling belong to the application.

`cmvlt probe <local file>` shows which hints and embedded thumbnails an upload would extract from a file and how many rounds of reads the probe needs; `cmvlt preview <path in vault>` shows what is stored, and `cmvlt preview --refresh` probes a version written by an edit.

**Thumbnails.** The vault decodes no images; the application makes thumbnails with its platform decoder and hands in a JPEG or PNG with a longest side of at most `MAX_THUMBNAIL_SIDE` (1,024 pixels) and at most `MAX_THUMBNAIL` (64 KiB) after cleaning. The library strips EXIF, GPS, XMP and comments; the application must not keep them either. `crymovault::thumbnail::clean(bytes)` runs the same check ahead of an upload, to report a refusal (`InvalidRange`) before anything is written.

- At upload: set `Upload.thumbnail`, or finish a streamed upload with `UploadSession::finish_with_thumbnail`; the thumbnail is committed with the file.
- For existing files: where `thumbnail(node)` is `None` while listing a folder, generate the images and set them in one batch with `set_thumbnails(vec![(node, image), ...])`, which registers once, writes one group of blocks and commits once, and returns per item whether it was set (a version that already has one keeps it; a version replaced or deleted meanwhile gets none). Do not call it per image: every call writes at least one block and two commits.
- To replace an existing image, read `thumbnail_revision(node)` alongside `thumbnail(node)` before generating a candidate. Pass `(node, revision, image)` tuples to `replace_thumbnails`. A missing, changed or conflicted file is skipped. Like compaction, a successful update advances `content_version` without changing file bytes. Recheck any pending edit against the new version.
- A version written by an edit has no thumbnail; regenerate when the application sees it missing.

Attach every parser to a `FileReader` or `ReadOnlyFile`. **Do not export a plaintext temporary file first.**

## Writes

Every write needs `Access::Write`. After a call returns, the same `Vault` reads the result at once and other devices see it after their next refresh. A batch upload may be split into several commits; on failure, check progress per file.

**Uploads.**

| Call | Purpose |
|---|---|
| `put_file(parent, name, size, reader)` | One file |
| `put_files(parent, Vec<Upload>)` | Several files into one directory; small files are packed into shared blocks |
| `put_files_at(Vec<(parent, Upload)>)` | Files across directories, sharing one packer |
| `begin_upload(parent, name, size_hint)` → `UploadSession` | Streaming upload: `write(&mut vault, bytes)` per piece, `finish(vault)` commits once, `cancel(vault)` withdraws; `written()` is the byte count so far. The session borrows nothing from the vault, so it lives beside the vault for as long as the file is being written |

- A file with an existing name gets a new content version replacing the old one; a name held by a directory, symlink or special file returns `AlreadyExists`. One name per directory per call.
- `Upload.attrs` (`UploadAttrs`: mode, modification and access times in nanoseconds, owner) is written into the entry by the commit that gives the file its content, so no `set_attrs` call is needed afterwards.
- Files go up in groups (at most 1,000 files and 128 directories per commit). Each group first registers a visible incomplete entry, then writes its blocks, then completes. An interruption (network loss, process exit, a failing data source) leaves a visible incomplete entry that can be deleted. Uploading the same name again does not remove an earlier registration; one writer may hold two independent streams at once. A registration that coincides with another device's reclaim returns `StaleVersion`: refresh and retry.

**Crash-recoverable uploads.** A caller that must resume after a crash uses tickets:

1. `plan_upload(parent, name, target)` returns an `UploadTicket` without touching storage. Pass `None` for a new file, or `Some((id, &versions))` with the content version read to replace exactly that version. Persist the ticket together with the data in the caller's own authenticated storage and sync it before sending. The ticket holds the file name (`UploadTicket::name`), so it must not go into diagnostics.
2. Hand the ticket and its `Upload` to `put_planned(vec![(ticket, upload)])`, or stream through `begin_planned_stream(&ticket, size_hint)`. One writer uses one ticket and its data serially.
3. On an uncertain result, `refresh()` first. `uploaded(&ticket)` returns `Some(id)` only when exactly that operation completed. For items that did not complete, `retry_upload(&ticket)` returns a fresh ticket (a new registration when the previous attempt published its allocation): persist it, then resend the same bytes. An ambiguous result (a changed writer, a competing replacement, an incomplete view, a concurrent change of the target) is `StaleVersion`: keep the local data and handle it. `cancel_upload(&ticket)` withdraws only that ticket's registrations.
4. Sync the completed result locally before discarding the cached data. A plain `begin_upload` stream is still cancelled through its session; two sessions under one name never withdraw each other.

**Cancellation and progress.** The library has no callbacks. Upload and edit data comes from the caller's `Read` (which must be `Send`), and the bytes read so far are the progress. To cancel, have the reader return `std::io::Error::other(crymovault::Cancelled)`: the operation returns `Cancelled` and its incomplete entry is withdrawn, leaving nothing in any device's listing. A data source shorter than the declared size is `Store`, not a cancellation.

**Directories and entries.**

| Call | Notes |
|---|---|
| `mkdir(parent, name)` / `mkdirs(Vec<(DirParent, String)>)` | Make directories; `mkdirs` makes a whole tree in one call, later entries under ones made earlier in the same call (`DirParent::Made(index)`), all names checked before anything is published |
| `rename(node, new_parent, new_name)` | Move or rename; an occupied target returns `AlreadyExists`; a directory cannot move into itself |
| `replace(node, new_parent, new_name)` | Rename that deletes the holder of the target name in the same commit, as POSIX `rename` does |
| `remove(node)` / `remove_many(&[Id])` | Delete an entry, a directory with everything below it; blocks go when maintenance reclaims them |
| `set_attrs(&[Attrs])` | Mode (at most `0o7777`), times and owner of many entries in as few commits as possible |
| `symlink(parent, name, target)` / `link(existing, parent, name)` / `mknod(parent, name, kind, rdev)` | Symbolic links, hard links, special files (`Kind::Fifo`, `Socket`, `Block`, `Char`) |

Concurrent changes from other devices follow the merge rules in [docs/FORMAT.md](FORMAT.md): concurrent modifications of one file are kept as conflict copies, and an edit wins over a concurrent delete.

## Partial edits

An edit replaces some byte ranges of a file with new content. Only the new bytes are encrypted and uploaded; the rest keeps pointing at its existing blocks. Append, insert, overwrite, delete and truncate are all special cases of the same operation.

| Suited to | Examples |
|---|---|
| A small change in a large file | Tags in a video or audio file, a few lines of a large text, an incremental PDF save |
| Appending | Logs, recordings, rows of a CSV |
| Replacing one part of a ZIP-based document | One sheet or one slide in DOCX, XLSX, PPTX or ODT |

**Not suited:** files an application always rewrites whole on save (office suites saving their own documents, image editors). Upload those with `put_file`. Below 8 MiB both ways upload one block; an edit only saves re-reading the old content.

### API

```rust
use crymovault::{Splice, Vault, Versions};

// 1. Record the version when reading.
let base: Versions = vault.content_version(node)?;
let mut reader = vault.open_file(node)?;          // Read + Seek, decrypted on demand
// ... the editor computes the ranges to replace ...

// 2. Save.
vault.edit(node, &base, vec![
    Splice::bytes(10, 20, b"new text"),          // replace [10, 20) with 8 bytes
    Splice::bytes(500, 500, b"inserted"),        // insert at 500
    Splice { start: 900, end: 1000, len: big_len, data: Box::new(big_reader) }, // large data as a Read
])?;
```

| Item | Meaning |
|---|---|
| `content_version(node) -> Versions` | The current version of the file's content (`node` may be an entry or a conflict copy). Take it when reading, pass it back to `edit` |
| `next_version(&base) -> Versions` | The version an edit of `base` by this writer will produce; record it before `edit` to tell after a crash whether the edit landed |
| `edit(node, &base, splices)` | One edit |
| `Splice { start, end, len, data }` | Replace bytes `[start, end)` with `len` bytes read from `data` (`Read + Send`); `Splice::bytes(start, end, &[u8])` for in-memory data |
| `stat(node).size` | The current size |

| Operation | Splice |
|---|---|
| Append | `start = end = size` |
| Insert | `start = end = position` |
| Overwrite (same length) | `end - start = len` |
| Replace (any length) | any `start <= end`, any `len` |
| Delete | `len = 0` |
| Truncate to `n` | `start = n, end = size, len = 0` |

### Semantics

- **All offsets are in the file before the edit.** Every splice's `start` and `end` refer to the file as it was, unaffected by earlier splices of the same call. An editor folds the user's operations into "which ranges of the old file become what", like a diff.
- **Order.** Splices are sorted by `start` and do not overlap (one's `end` is at most the next one's `start`); splices with equal starts apply in the order given.
- **Atomicity.** An edit takes effect whole or not at all. A network loss, crash or kill in the middle leaves the file at its old version. An edit with new bytes first registers an incomplete entry under the file's name in the same directory; it disappears on completion, stays listed (as an incomplete, same-named copy) when the edit stops halfway, so it can be deleted and the edit retried, and is withdrawn at once when the user cancels.
- **Version check.** If `base` is not the current version the edit returns `StaleVersion` and writes nothing. Usually another device's change arrived after the file was opened; offsets computed against the old content would land in the wrong places. Read again, recompute on the new content (or ask the user), and save again.
- **Concurrency.** Two devices editing from the same version both succeed; after sync there are two versions, the newer under the original name and the other as a conflict copy. Nothing is overwritten. Editing a file that has conflict copies, or a copy itself, first settles the copies into files of their own.
- **Edit versus delete.** The edit wins; the file stays.

### Errors of an edit

| Error | When | What to do |
|---|---|---|
| `InvalidRange` | `start > end`, past the end of the file, out of order, overlapping | A programming error: fix the computation |
| `StaleVersion` | `base` is not the current version; or the registration coincided with another device's reclaim | Read and recompute; or refresh and retry |
| `NotFound` | The node does not exist or is not a file | Refresh the directory |
| `UploadIncomplete` | The file itself is an unfinished upload | Wait for it or delete it |
| `Store` | Storage failed, including `data` yielding fewer than `len` bytes | The file is at its old version and an incomplete entry may remain; retry. A commit published but not confirmed is resent before the next write and never applies twice |
| `Cancelled` | `data` returned `std::io::Error::other(crymovault::Cancelled)` | The user cancelled; the file is at its old version and nothing is listed |
| `ReadOnly` | Opened with `Access::Read` | Open with `Access::Write` |
| `Unauthentic`, `Corrupt`, ... | Damaged data | Report to the user |

Blocks already uploaded by a failed edit are protected by the registration; after the incomplete entry is deleted the next maintenance run frees them, and a cancelled edit's blocks go with the next run as well.

### Limits and costs

| Limit | Explanation | What the application does |
|---|---|---|
| Every commit writes at least one block | Changing one byte uploads a block (at least 4 KiB) and a few metadata pages; an edit with new bytes publishes two commits (register, complete), a pure deletion one commit and no block | Accumulate changes in memory and commit on save, not per keystroke; batch appends by time or size |
| Pieces fragment | Each edit adds at most two cuts. When an edit leaves more than 16 pieces averaging at most 1 MiB, or the version's complete layout would exceed a quarter of a block's capacity, that edit rewrites the file into contiguous blocks | Nothing; that one edit uploads the whole file |
| A pure deletion writes no complete layout | If every metadata page were lost, recovery from blocks returns the version before the deletion (intact, never scrambled) | Nothing |
| No diffing | A new file saved whole by an application is not compared with the old one | Upload with `put_file` |
| No knowledge of formats | The vault replaces bytes; a broken structure (a miscomputed ZIP offset) goes unnoticed | The application owns format correctness and validates with the format's own reader |

Format parsing and re-encoding belong to the application; validate the result with a reader of that format. The repository's own checks of real formats are described in [CONTRIBUTING.md](../CONTRIBUTING.md).

### Computing replacement ranges per format

**Text, Markdown, source code, CSV.** Compute replacements in bytes, not characters, merged into ascending non-overlapping ranges. Convert character positions using the file's own encoding and never cut inside a multi-byte sequence; keep UTF-16 aligned to 2 bytes and keep its BOM; preserve the file's line-ending style.

**ZIP-based documents (DOCX, XLSX, PPTX, ODT, ODS, ODP, EPUB).** Replace a part by appending; `scripts/check-edit-formats.py` (`zip_replace_entry`) is a reference implementation.

1. Find the end-of-central-directory record `PK\x05\x06` in the last 22 bytes to 64 KiB; read the central directory offset `cd_offset` and the entry count.
2. Read the central directory and find the entry to replace.
3. Write a new local file header and compressed data at `cd_offset`.
4. Build a new central directory: copy the other entries unchanged; give the replaced entry its new CRC, sizes and offset, and clear its data-descriptor flag.
5. Build a new end record: the central directory offset becomes `cd_offset` plus the new data's length; the entry count and the comment stay.
6. Commit one edit: `Splice { start: cd_offset, end: size, data: new data + new central directory + new end record }`. To replace several parts, append them all and replace the tail in the same edit.

Limits:

- The old parts become dead space that accumulates; once it exceeds half the file or several megabytes, rewrite with `put_file`.
- Only for documents without ZIP64, encryption or digital signatures; changing a part invalidates a signature, which the user should be told.
- ODF requires `mimetype` as the first, stored entry; appending never touches the head of the file, so this holds.
- Tools that stream from the start without consulting the central directory see the old entry under the same name. `zipfile`, `unzip`, `textutil` and QuickLook go by the central directory; verify interoperability with each office application separately.

**PDF.** Use the format's own incremental update: append new objects, a cross-reference section and a `trailer` whose `/Prev` points at the previous cross-reference.

**Audio and video tags.** An MP3's ID3v2 or a FLAC's metadata is overwritten in place when its padding suffices, otherwise replaced by a larger tag area; the audio data is not re-uploaded. An MP4 or M4A's `moov` is overwritten in place when a `free` box follows it; otherwise replace `moov` and update `stco` / `co64` offsets, preferably with a mature library.

**Not suited to partial edits:** legacy compound-file Office documents (DOC, XLS, PPT), iWork documents, and images that are recompressed whole after editing. Use `put_file`.

## Recovery from blocks

Every block ends with a manifest naming whose bytes it holds, so files can be rebuilt without any metadata page, given the header and a password or the recovery key:

```rust
use std::sync::Arc;
use crymovault::{Recovery, Secret};

let recovery = Recovery::scan(store, &Secret::Password(password))?;
for file in &recovery.files {
    // file.path is the path when this version was written; file.missing > 0 means
    // bytes no remaining block holds, and open() refuses such a version.
    if file.missing == 0 {
        let mut reader = recovery.open(file)?; // FileReader
        let _ = &mut reader;
    }
}
// recovery.unreadable: blocks whose header or manifest could not be read.
```

`Recovery::files` holds, per file, every newest complete version (several when devices changed the file concurrently), or the newest incomplete one when no version is complete. Blocks not yet reclaimed are included, so deleted files can come back too; later renames and moves are not in blocks, so the recorded path is the one at the time of writing.

## Maintenance and reclaim consent

Compaction (rewriting sparse blocks and small solo blocks into full ones) and reclaim (deleting objects no current view references) together are maintenance; the protocol is in [docs/FORMAT.md](FORMAT.md).

| Call | Notes |
|---|---|
| `maintain_if_due()` | Runs one maintenance round when this device's writes have reached the configured thresholds, else returns `None` at no cost and without touching storage. Call it when idle or after a batch of writes, never on the save path |
| `maintain(reclaim)` | Runs now; `false` only counts |
| `activity(limit)` → `ActivityReport` | Every writer identity with the time of its latest change still in the vault, the `limit` most recent changes (with name and folder), and whether the view is complete. Call only when the user looks; it costs about as much as listing every folder |
| `reclaim_consent()` → `ReclaimConsent` | The other writers the user sees at this moment, each at its newest commit. `to_token()` / `from_token()` carry it across a command line |
| `maintain_with_consent(&consent)` | Reclaim after the user confirmed |
| `purge_deletions(consent)` | A reclaim that also removes the records of deleted entries for good (`MaintenanceReport::purged`); `None` as consent when this device is the only writer. Offer it as part of an explicit clean-up, not on every idle moment |
| `deletions()` / `compact_deletions()` | Metadata left by deleted entries; with a single writer, shrink the full records to the compact form |

Handling `MaintenanceReport.status`:

| Status | Meaning | What to do |
|---|---|---|
| `Reclaimed` / `Audited` | A round completed / only counted | Nothing |
| `Reclaiming` | This call deleted its share (`VaultConfig::reclaim_batch_objects`) and more remains | Call again at the next idle moment |
| `Unsupported` | Storage does not declare `consistent_listing` (a sync folder), or a device writes to the vault through such storage: no plan is made | Use `optimize` / `sweep` instead |
| `Incomplete` | A writer could not be read completely: no plan is made | Retry later |
| `NeedsConsent` | Other writer identities are in the view, so reclaiming is the user's decision; nothing was compacted or deleted | Show `activity`; once the user confirms the other devices are done, pass the `reclaim_consent()` taken at that moment to `maintain_with_consent`. If a writer has written since or a new one joined, the consent is void and the status is `NeedsConsent` again |

- Readers (`Access::Read`) register no identity and count as no writer.
- **Storage cleanup.** Call `optimize(&options)` for manual cleanup and `optimize_if_due()` when idle. Immediate reclamation returns `report.reclaim`; `options.purge` also removes deletion records. Delayed reclamation returns `report.sweep`; schedule another run at `next_due_ms`. Set `sweep_grace_ms` longer than the maximum sync delay. It defaults to seven days and is at least one day with other active writers. Automatic sweeping requires `sweep_automatically`. `set_sweep_grace_ms` and `set_sweep_automatically` change both settings in an open vault.
- **Save status.** `save_status()` reads local device state and reports what still waits on this device: `pending` or `unconfirmed` mean "not yet visible to other devices" (the next refresh publishes it; keep the app from discarding its state), `drafts` means the user has something to look at. Show "saved" only when `is_saved()`.
- **Moving to a new vault.** `crymovault::migrate::migrate(&source, &mut target, &options, &mut progress)` copies what the source shows into a vault created beforehand; call it again after an interruption. Offer it when the user wants to shed history on storage without complete listings, or to change the root key.
- **Drafts.** A device whose write was cut off and that returns after the vault was reclaimed more than once does not publish the content it made then; it keeps those versions as drafts. After unlocking or refreshing, check `drafts()`; when it is not empty, tell the user, let them save each one that still reads whole (`open_draft(id)`; put it back with an ordinary upload), then `discard_drafts(ids)`. A draft whose blocks were reclaimed fails to read with `StaleVersion`.
- Sessions on other devices whose view was reclaimed get `StaleVersion` on their next read or write; they refresh and retry.
- **Manual reclaim on sync folders.** Offer it only when the user asks. With `VaultConfig::register_retired` on, the content versions this device deletes, replaces or edits away are registered. `reclaim_retired(RetiredReclaim::Audit)` counts; `reclaim_retired(RetiredReclaim::DeleteAsOnlyWriter)` deletes, the variant name being the caller's declaration that only this device writes and every other device has finished syncing; with other writers use `reclaim_retired_with_consent(&consent)`. `retired_report()` counts the registrations without touching storage. Deleted blocks can no longer be recovered from blocks.

## Errors and diagnostics

`Error::code()` returns the payload-free `ErrorCode`, which is what to carry across a language boundary. `Display` is fixed English with no path, name or storage text; `Debug` prints only the code name. Payloads are for Rust callers only, and **must not** be logged, nor must storage messages, passwords, recovery keys, file names or content. The meaning of each error is in [docs/FORMAT.md](FORMAT.md).

| `ErrorCode` | What to do |
|---|---|
| `WrongPassword` | Wrong password or recovery key |
| `HeaderChanged` | Only when changing the password on this device: another device changed it after this unlock. Unlock again with the new password, then change it |
| `UnsupportedFormat` | The vault's format is not the one this version opens; prompt to upgrade |
| `HeaderTampered` / `Unauthentic` / `Truncated` / `ContentMismatch` / `Corrupt` | Tampered or damaged data: report, do not retry. `Corrupt` when opening the device state means that file is damaged or written by a newer build: delete it and the device rejoins under a new identity; nothing in the vault depends on it |
| `RollbackDetected` | Storage shows an older state (writer chain or vault header) than this device has seen; a sync client may still be delivering. Retry later; report if it persists |
| `StaleVersion` | The view was reclaimed, a cursor crossed a refresh, an edit's base is outdated, or a registration coincided with a reclaim: refresh and retry (recompute an edit) |
| `NotFound` / `AlreadyExists` / `InvalidName` | Path and name problems: refresh the directory or ask for another name |
| `InvalidRange` | A programming error (ranges, mode bits, thumbnail image): fix the computation |
| `UploadIncomplete` | The entry is an unfinished upload: wait or delete it |
| `Store` | Storage failed and the operation may have partly happened: check what took effect, then follow the operation's retry rules |
| `StateInUse` | Another process holds the state file: wait for it |
| `StateRequired` | The writer stopped after the device state could not be saved: unlock again (reloading the persisted state) before writing |
| `ReadOnly` | A read-only session or read-only storage refused a write |
| `RequestTooLarge` | A read over 8 MiB (read in pieces), a bounded listing over its limit, or a device state over its size limit (the previous state is kept) |
| `Cancelled` | The user cancelled; no error to show |

## Test doubles

For an integrator's own tests the crate ships `MemStore` (in-memory store with `tamper`, `snapshot` and `restore`), `CountingStore` (request counts and simulated latency), `FaultStore` (fails writes after a budget as a `Fault`: `Lost`, `Landed` or `Outage`, healed with `heal()`), `LaggingStore` (hides objects until `reveal_all()`, like a sync client that has not delivered them yet), `ManualClock` and `MemoryState`. Tests must use only `MemStore` or temporary directories.

The mount-specific pieces of the API (`mount_cache_key`, `mount_cache_anchor`, `MountCacheAnchor`, `LocalStore::for_retirement`, `ObjectVerifier`) serve CrymoMount and are described in [docs/MOUNT.md](MOUNT.md).
