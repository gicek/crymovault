# Vault Design

This document explains why the CrymoVault format is built the way it is: its scope, goals, threat model, the shape of content and metadata, and the reasoning behind the main decisions. The byte-level encoding and storage contract are in [FORMAT.md](FORMAT.md); the frozen vectors that pin the encoding are in [crates/crymovault/golden/README.md](../crates/crymovault/golden/README.md). The mount tool has its own architecture document, [MOUNT.md](MOUNT.md), and the library is integrated as described in [INTEGRATION.md](INTEGRATION.md).

## Scope and components

CrymoVault provides an encrypted vault format, a Rust implementation of it, and local tools. The storage side must not learn file names, directory structure or content, and a client must only read the ranges it needs to open a file.

| Component | Responsibility |
|---|---|
| `crymovault` (library) | Keys and format validation, authenticated reads, uploads and partial edits, multi-writer merging, maintenance and recovery, preview ranges and thumbnail storage, the storage adapter interface and its test wrappers |
| `cmvlt` (CLI) | Creates, unlocks, reads, writes, checks and reclaims local vaults; recovers files from content blocks; runs benchmarks |
| `crymomount` (CrymoMount) | User-space NFSv3 mount on macOS with an encrypted write cache; imports an existing directory into a vault and exports it back |

The library is the product. An integrating application is responsible for:

- storage adapters for cloud and network backends (the library ships a local-directory store and in-memory and fault-injecting test stores);
- user interfaces;
- language bindings;
- media decoding: the core never parses or renders images, PDF or video, and thumbnails are supplied by the caller or taken from the file's own embedded data.

## CrymoPack

`crymopack` is a separate Rust crate for immutable, password-protected [packages](FORMAT.md#crymopack-version-1). The writer accepts a validated tree and streams the selected bytes in entry order. The reader exposes listing, bounded range reads and full verification. Both use the existing crypto module. No vault key, recovery slot, device identity or unselected file data enters the package.

A single encrypted index supports direct seeks. Packing small files together avoids per-file padding. Memory scales with bounded metadata and the current transfer buffer. The outer name, total length and access patterns remain visible. An observer can estimate content size and try passwords offline. A password holder can copy or replace the package. There is no sender authentication, revocation, expiry or password recovery.

Export includes selected files, directory trees, empty directories and modification times where available. Reject links, special files, unfinished uploads and ambiguous names. Pin source versions where supported and abort on detected changes. Separate file reads do not guarantee a simultaneous snapshot. Stage ciphertext only, verify the finished package, then publish without replacing an existing file. Discard incomplete output on cancellation or failure.

Opening authenticates the header and index. Playback verifies requested frames on demand. Before importing selected entries, verify the entire package and check destination conflicts. Reauthenticate data during import. Never overwrite existing files or follow links. A failed multi-file import reports completed entries and leaves unrelated files untouched.

## Goals and non-goals

Goals, in priority order:

1. **Security.** Only standard, well-reviewed primitives are combined: AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, Argon2id, HKDF-SHA256, HMAC-SHA256 and SHA-256. No primitive is invented and no algorithm is implemented in-house.
2. **Metadata confidentiality.** Names, hierarchy, references, exact sizes and business timestamps are hidden from the storage provider. Swapped, truncated or rolled-back ciphertext is detectable.
3. **On-demand access.** The first screen (unlock and list one directory) costs a number of requests that grows with the index height, not with the vault size. Reading or writing part of a file touches only the objects involved.
4. **Multiple devices.** Several devices write concurrently without locks or consensus and converge on the same tree. Users do not register devices; a device that is gone for good may be retired by the user, and it rejoins by itself if it writes again. Reclamation does not require cooperation from other devices.
5. **Storage friendliness.** The format assumes storage that writes whole objects, reads by range, and has neither transactions nor compare-and-swap. Stronger storage capabilities only make things faster; they never change the cryptographic semantics.

The format deliberately does not:

- hide that a vault exists, or offer deniable encryption;
- deduplicate or use convergent encryption, because deduplication reveals that two files have the same content;
- defend against malware on an unlocked device, or against a malicious writer who holds the keys;
- prevent the storage provider from deleting data or denying service;
- hide access patterns (no ORAM) or add cover traffic without a security argument;
- grant shared access to a live vault or use public-key encryption;
- provide device key slots or hardware key slots;
- rotate the root key. A vault has one root key for its whole life; if the key must be retired, the data is moved into a new vault;
- migrate vaults from earlier format versions;
- write other vault formats or synchronise with them.

## Design principles

- **Standard primitives only.** Composition follows publicly reviewed schemes: segmented authenticated encryption in the style of STREAM for block content, LUKS-style key slots for the header.
- **Honest privacy boundaries.** Everything the storage side can observe is listed item by item in the leakage budget below. Security goals are stated separately from verified results: the budget is a design constraint, not an external audit.
- **Write once, never overwrite.** Apart from the vault header (and its `.bak` during replacement) and two overwritable encrypted boot slots per writer, every object is created atomically and written once. Content blocks are written before the metadata that references them.
- **Conservative reclamation.** Reclamation deletes only objects that no current view references; an incomplete view never authorises deletion. Leaving extra objects behind is always preferred to deleting one wrongly.
- **Multi-device complexity hidden from the user.** No device registration. The judgements left to the user are when to reclaim space in a vault with several active writers, and whether a device that no longer writes is gone for good.
- **Visible leftovers.** An interrupted upload or edit leaves a visible, deletable entry rather than a hidden one.

## Threat model and leakage budget

The adversary is the storage provider, a network intermediary, or someone who obtains the storage account. They can read a static snapshot, observe accesses and writes over a long period, and delete, hide or replay ciphertext.

| Observer or failure | Protection and its limits |
|---|---|
| Obtains a static copy of the vault | Content, names, directory structure, file attributes and exact logical lengths are encrypted. Only three kinds of size are visible: 4 KiB boot slots, 32 KiB metadata pages, and block lengths on a 224-rung Padmé grid. Several files share a block, so the block count is not the file count. A block holding a single file still reveals that file's size class (see Known limitations). |
| Observes the storage over time | The number of objects, the number of writers, request ranges, timing of accesses and writes, and correlations between objects are visible. File count and sizes are protected only in a static snapshot; the write process (request timing, upload order, modification times) is outside the protected scope. |
| Replaces, truncates or hides ciphertext | Reads verify the block, sub-block or metadata page actually read. A random read verifies only the part it reads, so reading the beginning of a file does not detect truncation of its end; integrity checks use whole-file verification. The sub-block construction follows the structure of STREAM but does not inherit its security proof. |
| Replays an old version | A device's local anchors detect rollback of writers it has seen. The header carries an epoch: once a device has unlocked a newer header, a replayed older header (together with the password slots it replaced) is rejected with `RollbackDetected`. A device opening the vault for the first time cannot detect a completely hidden unknown writer, nor whether the header was ever replaced. If device state and cache are rolled back together to a matching old copy, the device cannot tell which is older. |
| Offline password guessing | Every guess costs an Argon2id evaluation. The header MAC prevents parameter downgrade, and resource limits are checked before any KDF runs. Changing the password only re-wraps the root key: an old header in the storage's version history still opens with the old password on a device that has never seen the new header. If the root key is suspected to be compromised, the data must be moved into a new vault. |
| A locked device is lost | The cache holds only ciphertext; local state contains no keys and no plaintext metadata. |
| An unlocked device | A process can read whatever plaintext it has access to. While a vault is mounted, other programs running as the same user can access the mount directory. Application caches, backups and historical snapshots of the original directory must be managed separately. |

## Content and metadata

### Content blocks

Each content block has a fresh random 128-bit ID and a 128-bit key salt. The block key is derived with HKDF from the content key, the salt and the block ID. The sub-block index and a last-block flag form the nonce; the block ID and the block header (including the salt) are authenticated as associated data. Partial edits write new blocks and publish a new segment layout; nothing is ever modified in place. Not reusing block IDs remains a writing discipline, but even if it were violated, distinct salts would keep two blocks from sharing a key and nonce.

Blocks are padded to a Padmé rung between 4 KiB and 8 MiB in 4 KiB units: 224 valid lengths in total. Several small files are packed into one block; large files are read randomly by 64 KiB sub-blocks, each sealed separately.

Previews record the key byte ranges of media containers so that a reader can request those bytes ahead of time. Thumbnails hang off a content version and are packed into content blocks like any other content.

### Metadata and index

The encrypted index is a copy-on-write tree of 32 KiB pages; page references carry a digest. Index edits are made in an in-memory draft and sealed once at commit time, split into commits of at most 256 pages. Entry IDs are prefixed with the writer's clock, and entry values are limited to 1,024 bytes.

### Writers and commits

Each writer publishes commits through two overwritable 4 KiB boot slots, and commits form a per-writer hash chain. A reader discovers writers from the boot slots, checks history with the commit chains and its local anchors, and fetches pages on demand. A commit is a materialised view with four roots (entries, children, layouts, writers) and carries the upper bound of the hybrid logical clock it has observed.

Files edited concurrently on two devices are kept as visible conflict copies. Concurrent moves that would form a cycle are resolved by rejecting the later move; a directory deleted on one device while another device put content into it reappears with that content.

### Concurrent devices and retirement

Several devices may write to one vault at the same time without any coordination. What a second device changes, and what a retired identity changes, is small and fixed:

| Situation | What happens |
|---|---|
| Two devices write different files | Both commits merge; every device converges on the same tree. No conflict, no loss |
| Two devices change the same file | Both versions are kept; the other one is listed as a conflict copy next to the file |
| Two devices rename the same entry | The later stamp wins the name; nothing is lost |
| One device deletes a directory another fills | The directory reappears with the new content |
| One device reclaims while another publishes on an older view | The device rebases unpublished changes. Content whose deletion evidence has expired may survive only as a local draft |

Every effect above is handled by the merge rules and the protected set, which never depend on what the user declared. The only thing the user is asked is whether reclamation may run while other identities exist, because software cannot know that a device is gone for good.

Retirement answers that question once, per identity:

| | Active identity present | All other identities retired |
|---|---|---|
| Reads, writes, merges, conflicts | identical | identical |
| Discovery and the protected set | identical; every identity's head is read and kept | identical |
| Automatic maintenance (`maintain_if_due`) | returns `NeedsConsent`; the user confirms with a token from the activity report | runs, as in a vault with one writer |
| The identity writes again | counted as before | revived by the merge; the user may retire it again |

Retirement is therefore a statement about a device ("this one will not write again"), not a lock and not a reduction of concurrency. Retiring other identities automatically would gain nothing: concurrency handling is unchanged, the confirmation would be answered "yes" without the user's knowledge, a device still in use would have its publications set aside while it works, and every retirement and revival costs a commit. The software never retires an identity on the user's behalf.

### Upload protocol

An upload is registered first, then its blocks are written, and finally the references to them are published. A retry after an interruption identifies its target by the upload credential and confirms, file by file, what actually landed. Blocks produced by partial edits go through the same register, write, publish flow, and a file with too many fragments is rewritten as a whole.

## Maintenance and recovery

Immediate reclamation requires complete listings and no active writer whose latest commit used synced storage. With several active writers, confirmation binds the other writers’ observed sequence numbers. It cannot establish whether another device still holds offline changes.

| Cleanup | When it runs |
|---|---|
| Immediate reclamation and compaction | Automatically for one active writer, or with confirmation from the activity report |
| Delayed reclamation | On synced storage or while an active writer’s latest commit used it. Objects must outlast the grace period; compaction needs confirmation when several writers are active |
| Manual reclamation of locally retired content | On request, after declaring this device the sole writer or confirming the other writers’ activity |

Maintenance compacts before it reclaims. A version that only changes layout carries an explicit provenance so that an already deleted file cannot be resurrected by inference. Reclamation evidence comes from the storage: a missing object is not treated as a deletion, and versions are discarded only according to the planned deletion list.

Tombstones stop a late-arriving old view from reviving deleted entries. A single writer can compact them to records that keep only the entry kind.

Every content block carries a recovery manifest. If the metadata is lost, files can be extracted from the surviving blocks together with the paths they had when written. Empty directories cannot be restored, and old files not yet reclaimed may reappear. Recovery from blocks is not a substitute for a rehearsed full backup.

## Design rationale

Each bullet states a decision and the reason behind it.

### Format and keys

- Own format rather than an extension of an existing one-object-per-file format: packed shared blocks are the opposite of one object per file.
- Several files are packed into shared blocks instead of padding per-file objects: per-file padding still exposes the number of files.
- Block keys are derived from the content key and a random block ID with HKDF instead of storing wrapped keys: the reachable key set is the same and the metadata is smaller.
- The block header carries a 16-byte random key salt that enters the HKDF: a repeated block ID no longer means a repeated key and nonce, so the "never reuse a block ID" rule becomes a second line of defence rather than the only one.
- One root key per vault with no rotation; a compromised key means migrating to a new vault: rotation would not re-encrypt old data, and mutual exclusion plus rollback detection on storage without a central authority would cost too much.
- Partial writes work at block granularity and content never goes into metadata pages: writing content into a page would reveal that a small piece was changed.
- Default KDF is Argon2id with 128 MiB memory, 3 passes and 1 lane: a few hundred milliseconds on current phones and laptops; doubling the memory pushes low-end phones well beyond that.

### Header

- The header carries a monotonic epoch and each device remembers the highest epoch it has unlocked: when the storage's version history brings back a header from before a password change, devices that have seen the newer header refuse it. There is no cross-device compare-and-swap, so a device opening the vault for the first time has no reference point.
- A tampered main header does not fall back to `.bak`: falling back would let the backup mask tampering. The backup is used only when the main header is missing or unparsable.
- The first publication of the header uses an atomic exclusive create, and the recovery key is delivered to the user before it: concurrent creation has exactly one winner, and after an interruption the user still holds a recovery credential.

### Blocks

- Variable block length (4 KiB units, Padmé rungs, 8 MiB ceiling), filled primarily by uploads and secondarily by compaction: fixed 8 MiB blocks inflate a vault several-fold in the mount scenario.
- Blocks produced by edits share the register, write, publish flow with uploads, and files with too many fragments are rewritten whole: otherwise reclamation would delete new blocks that are not yet committed.
- Each plan lists the blocks its own generation deletes, and nothing older: a device that returns one generation later learns exactly which of its unpublished blocks are gone. A device further behind cannot know, so the versions it made and never published are kept on that device as drafts instead of entering the vault. A cumulative list would answer for every generation but grows for the life of the vault and caps the number of blocks a vault can ever write.
- Control objects are read with a per-type bound before authentication: an attacker must not be able to inflate an object to consume resources before it is checked.

### Metadata and index

- Metadata pages are 32 KiB and boot slots 4 KiB: 4 KiB pages need too many round trips to list a large directory on high-latency storage, and 128 KiB pages are no faster while quadrupling write amplification.
- Commits are materialised views with four roots (entries, children, layouts, writers): inlining override sets would impose a hidden ceiling on the number of writers.
- Index edits are made in an in-memory draft, sealed once before commit and split by a 256-page budget: intermediate pages are not encrypted and uploaded repeatedly.
- Entry IDs are prefixed with the writer's clock and entry values are capped at 1,024 bytes: random IDs would make a bulk add rewrite the whole index.
- Entries cover the POSIX attributes a mount needs, each field timestamped with last-writer-wins; hard links are aliases: programs behind a mount depend on these semantics, and aliases do not touch content or reclamation.
- Extended attributes are not preserved: macOS attaches provenance attributes to every new file, and sidecar files would double the entries and commits.
- A single writer can compact tombstones to records that keep only the kind: names, paths and attributes are removed without any device coordination.
- Deletion records are removed for good only by a reclamation whose plan carries the whole tidied view: a deletion record exists to stop an older view from bringing the entry back, so it may go only when no older view is ever merged again. The plan is the one object every device must read before it merges anything, and it is written atomically; a separate commit without the records could be merged with an older view before the plan appeared.
- Moving to a new vault is an ordinary copy between two open vaults, not a storage-level operation: it needs no cooperation from the storage, leaves the old vault untouched until the user deletes it, and carries exactly what the user sees. It is the one way to shed history on storage where a plan cannot be made, and to change the root key.
- A change another device never published to an entry that was deleted and purged meanwhile is dropped, and its content kept as a draft on that device: without the record nothing can order the change against the deletion, and bringing a deleted file back silently is the worse error.
- The activity record is derived from entry timestamps rather than a separate log: a reliable log would need a second per-writer chain.

### Multi-writer protocol

- Two overwritable 4 KiB boot slots per writer instead of a shared root pointer: a shared pointer gets overwritten by other writers, and write-once control records would grow without bound.
- Per-writer commit hash chains instead of a Merkle append-only log: the nodes a consistency proof needs would be reclaimed, and a hash chain keeps the control write per commit constant.
- Identities carry no state beyond an optional retirement mark, reclamation needs no device cooperation, and there is no single maintenance identity: a permanently offline device must not block reclamation, and retiring it is the user's judgement, reversed automatically if the device writes again.
- Concurrent moves that form a cycle reject the later move, and a deleted directory reappears when content was concurrently put into it: this avoids lost entries and whole-vault scans.
- Immutable creation relies on the store's atomic `create_immutable`; local directories use an exclusive lock plus prefix completion: check-then-write races, and exFAT has neither exclusive rename nor hard links.
- Control-object failures are isolated per writer and the full set of anchors is kept: one bad slot does not take down healthy writers, and an incomplete view does not authorise deletion.
- Commits carry the observed upper bound of the hybrid logical clock: a rename from a device with a slow clock is not undone by an unrelated merge.
- A retry after an interruption explicitly takes over the exact registration ID and leaves other registrations alone: the same writer can have two uploads with the same name in flight.
- Batch and streaming uploads record their registration identity explicitly: revoking by name would hit active sessions.

### Maintenance

- Reclamation evidence comes from the storage and a missing object is not a deletion; versions are discarded only according to the planned deletion list.
- Maintenance compacts first and then reclaims, and layout-only versions carry an explicit provenance: inferring provenance would resurrect deleted files.
- Delayed reclamation protects active writers’ views and waits a grace period before deleting unreachable objects because sync clients may deliver a commit after its blocks. Automatic sweeping is opt-in because only the user knows the longest expected sync delay.
- Maintenance in a multi-writer vault requires the user to confirm after reviewing the activity record: multi-writer reclamation is the only step that can cause irreversible loss.
- Maintenance is triggered by the core library according to accumulated work; `cmvlt` calls it after write commands and `crymomount` when the tree is quiet and at unmount: both entry points behave the same way.

### Previews and thumbnails

- Previews and thumbnails hang off the content version, and thumbnail bytes are packed into content blocks: they follow the version's merge rules, and putting them into pages would reveal the number of images.
- Replacing a thumbnail uses a layout-only version so a stale copy cannot win by image encoding order and concurrent content edits and deletions still win.
- The core does not decode media; thumbnails are generated by the caller or taken from the file, and no format index is built at upload time: parser attack surface stays out of the core.

### Mount

- CrymoMount is a separate component with its own write cache and semantic layer: it serves programs that do not know a vault exists.
- A self-written local NFSv3 server is the only backend: an ordinary user can mount it, no kernel extension is needed, the protocol is public and the licensing is clean.
- Protection is one step: the user picks a directory and the vault lives in the local application data directory by default: vault location, state and working directory are implementation details.
- The plaintext backup is deleted automatically after every item has been verified through the mount point: keeping the plaintext contradicts "only ciphertext on disk".
- The write cache records byte spans on top of a base version and writes a landed marker before commit for crash judgement: judging by vault length would lose or duplicate data.
- Unmount synchronisation deletes only entries this mount explicitly deleted, renames before deletes, and the snapshot is overlaid on the current vault at mount time: content added elsewhere must not be deleted.
- When the same file was changed elsewhere, local spans are overlaid on the new content and three consecutive mismatches are an error: this is the correct merge for an append-style log.
- Whole-file overwrite is distinguished from partial edit: an overwrite replaces the content of the same entry as a stream, preserving the entry ID and its hard links.
- `._` sidecar files are accepted and paired on the server side, and `.DS_Store` is writable inside the mount but never stored: rejecting them makes `cp` and Finder copies fail.
- Snapshots are written by journal volume (16 MiB or 200,000 records) or after a quiet period: a full-tree snapshot grows linearly with the tree, and snapshotting every round would dominate copy time.
- Stable writes and COMMIT are acknowledged only after the journal tail is confirmed on disk; the confirmed boundary is bound to the device receipt and an independent append range: this avoids premature acknowledgement and detects cache rollback and swapped records after a fork.
- Directory operations `fsync` the journal before replying (UNCHECKED CREATE and attribute changes excepted): NFSv3 requires a reply to be stable, macOS sends no COMMIT for directories, and the rename of an atomic save would otherwise be lost.
- A corrupt journal record after the confirmed tail is treated as end of journal, and `cache discard` resets the receipt: the unconfirmed tail may legitimately be torn, and that must not make the mount fail permanently.
- A rename during synchronisation that finds the name taken elsewhere gives the other side a conflict name, parks each item at most once, and bounds the number of passes: this matches the merge at mount time and the loop must terminate.
- The in-memory sidecar limit is 16 MiB and growing a file must not exceed the free space of the cache volume: the size comes from the client, and a single whole-size allocation would abort the daemon.
- When maintenance on a multi-writer vault returns `NeedsConsent`, the mount does not confirm on the user's behalf: only the user can confirm the preconditions for reclamation.
- Unprotect aborts on a socket or device node it cannot restore, and cleans the managed source vault only after verifying exclusive access, writers and the plaintext snapshot: when an export is incomplete or the plaintext was modified, recoverable ciphertext must be kept.

## Intended use

CrymoVault is designed for personal and small-team files on storage the owner does not control: synchronised folders, network shares and object stores. The format assumes that files are written once and read many times, changed occasionally, and reached from several devices that are not online at the same time. Its properties follow from that assumption: objects are written once, so a sync client may deliver them in any order and a storage provider cannot distinguish a change from an addition; every device writes under its own identity, so no server, lock or consensus is needed; a part of a file is read or changed by touching only the objects that part lives in.

The format is not designed for workloads of many small writes in quick succession, such as databases, logs or build directories. Every change is a durable commit of pages and a slot, so a file written on its own costs a commit, while a batch of files costs one commit for all of them; an integrating application that writes many files at once uses the batch calls. The format does not provide real-time collaboration or a total order of changes across devices: concurrent changes to one file are kept as conflict copies, and a device sees another device's changes when its storage has delivered them. The format has no root-key rotation and no device or hardware key slots; a vault whose root key must be retired is migrated into a new vault.

## Limits and scaling

Fixed limits of the format and the implementation:

| Item | Limit |
|---|---|
| File content | Any bytes; no type restriction. Previews and thumbnails are extras for the formats the probe recognises, and a file of any other format is stored the same way |
| Entry kinds | Regular files, directories, symbolic links, hard links, FIFOs, sockets, block and character devices; special files carry no content |
| File size | File length is stored as an unsigned 64-bit byte count |
| One read | At most 8 MiB per `read_at` call; a larger request is `RequestTooLarge` |
| Names | At most 255 bytes after NFC normalisation; not empty, no `/`, no NUL, not `.` or `..` |
| Symbolic link targets | At most 1,024 bytes |
| Attributes | Permission bits up to `0o7777`, owner and group, modification, access and creation times in nanoseconds; extended attributes are not stored |
| Entries per directory | No limit; the children index key (parent, name, child) is at most 288 bytes; listings are paged, at most 1,000 entries per page |
| One batch | Uploads and deletions are split into commits of at most 1,000 entries, each commit visible whole |
| Writers | One identity per device, with a label of at most 64 bytes; at most 2³² commits per identity |
| Credentials | Up to two password slots and a recovery-key slot, eight slots in all; Argon2id parameters up to 512 MiB of memory, ten passes and sixteen lanes |
| Device state | At most 64 MiB on disk, of which pending pages at most 16 MiB |
| Thumbnails | Caller-supplied JPEG or PNG, at most 64 KiB and 1,024 pixels on a side, at most four per file |

Scaling behaviour:

- **Directory size.** The index is a copy-on-write B+tree, so unlocking, resolving a path, opening a file and listing a page of a directory cost a number of page reads that grows with the height of the tree, not with the number of entries. A directory of a hundred thousand files costs one page read more to list than a directory of a thousand. Listing is streamed in pages, so the cost of a listing is proportional to the pages actually consumed.
- **Directory volume.** The bytes a directory's files occupy do not affect listing or opening. Content blocks are separate from the index; reading or editing a file touches only the blocks that hold the requested range, and a large file is cut into blocks of at most 8 MiB.
- **What grows with the vault.** Operations that walk the whole index grow with its page count: the maintenance audit, reclamation and compaction. The first merge of two writers' views after they diverged grows with the number of entries that differ, not with the vault size. Tombstones of deleted entries accumulate until a single writer compacts them.
- **Object count on storage.** The number of objects is one per 8 MiB of content plus one per 32 KiB index page; small files share blocks, so the object count stays far below the file count.

## Known limitations

Design-level limitations:

- Multi-writer reclamation requires user confirmation, and that confirmation cannot prove that other devices have no unuploaded offline changes. The activity record does not show superseded operations, and no history survives reclamation.
- Delayed reclamation requires repeated runs. An active device can retain space until it publishes a newer view or is retired. If a commit arrives after the grace period, pages or content it needs may already be gone.
- Deletion records accumulate until explicitly purged. Synced storage retains them until the visible data is copied into a new vault.
- Every unlock runs Argon2id, and every `cmvlt` command unlocks the vault completely. There are no device slots; an integrating application should keep an unlocked session alive within its process.
- Header replacement has no cross-device compare-and-swap, so when two devices change the password concurrently only one new password takes effect. The root key is unchanged, no data is lost, and the recovery key keeps working.
- A device opening the vault for the first time cannot detect a completely hidden unknown writer. Replay of writers it has already seen is detected by local anchors.
- On a synchronised folder, a file written on its own occupies a block of its own and so reveals its size class (exact to 4 KiB below 64 KiB), and the block count approaches the count of such files. On immediately consistent storage, compaction merges them.
- When two devices concurrently delete the holder of the same hard link, two entries with identical content may remain. No data is lost.
- When the same writer state is copied to two devices that then write at the same time, the shared slots have a race window. The later publisher switches to a new identity and republishes; no change set is lost.
- New versions produced by partial writes have no preview or thumbnail, and no preview is recorded for linearised PDFs, ZIP files with appended data, or fragmented MP4 files with more than 4,096 top-level boxes. The caller refreshes the preview and regenerates the thumbnail; readers fall back to prefetching the head and tail.

Implementation limitations:

- `crymomount migrate` and `crymomount protect` import hard links path by path: the bytes match, but after one path is modified the others no longer follow. Hard links created inside the mount afterwards are stored as aliases of one entry.
- Extended attributes are not preserved across the mount. Several concurrent copies into the mount on macOS can fail with an extended-attribute error even though the content is verified identical; the same behaviour occurs with the system NFS server, so after a failed copy each item should be checked individually rather than assumed correct from matching content.
- There is no dedicated tool for migrating a vault into a new vault, which is the only remedy for a root key suspected to be compromised.

## Versioning

Three version numbers are managed independently:

| Number | Where | Current value |
|---|---|---|
| Vault format | `FORMAT` in `crates/crymovault/src/header.rs`, stored in the vault header | 1 |
| Mount cache snapshot | `SNAP_VERSION` in `crates/crymomount/src/state/snapshot.rs`, stored in the write cache | 1 |
| Package version | `Cargo.toml` of each crate | see the crate manifests |

An incompatible change to the format bumps the format number, and a vault written with another format number is refused. No migration between format numbers is provided: a vault in an older format is rebuilt by exporting its files and creating a new vault. The byte-level layout of the current format is in [FORMAT.md](FORMAT.md); the cache compatibility rules are in [MOUNT.md](MOUNT.md).

## Risks

- **Responsibility for an own format.** A design error directly affects user data. The mitigations are composing only standard primitives, publishing the specification, and arranging an external audit. No external audit has been performed yet; the fixed vectors are self-generated regression vectors plus standard known-answer tests at the primitive level.
- **Multi-writer merging and reclamation are the main source of complexity.** A wrong deletion is irreversible. Reclamation stays conservative, and relaxing any condition requires fault-injection and multi-device tests.
- **A published format is hard to change.** The format keeps a version number, algorithm identifiers, slot types and extension fields for that reason.
- **Verification boundaries.** Fault injection is not a physical power loss, and the out-of-order arrival and concurrent reclamation of real backends must be verified separately on those backends.
