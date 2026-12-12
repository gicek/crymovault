# CrymoMount

CrymoMount (`crymomount`) mounts a CrymoVault on macOS over a local NFSv3 server. Programs read and write through the mount point; a local encrypted write cache absorbs changes that are not committed yet, and the cache is published into the vault by an idle thread and at unmount. A stable write acknowledged to the NFS client and a publication into the vault are two different durability boundaries, and this document describes both.

The vault format itself is specified in [FORMAT.md](FORMAT.md); the goals and threat model are in [DESIGN.md](DESIGN.md). Build and test commands are in the repository [README](../README.md).

## Architecture

```text
programs using the directory
   │ POSIX calls (open / read / write / rename / fsync …)
   ▼
macOS kernel NFSv3 client ── TCP 127.0.0.1:<random port> ──► crymomount process
   (mount_nfs is run by crymomount as the current user)          ├─ nfs3/: XDR, ONC RPC, MOUNT and all 22 NFSv3 procedures
                                                             ├─ Session (state/): mounted tree, write cache, commit, sync
                                                             ├─ idle thread: checkpoint, commit, push attributes and deletions, rewrite the data file, maintenance
                                                             └─ serve loop: watches the kernel mount table; when the mount is gone, syncs and exits
                                                                   │ core API (put_files_at, begin_planned_stream, edit, replace, remove_many …)
                                                                   ▼
                                                             CrymoVault library → storage (local directory / synced folder)

another client ── uses the core API directly; manages protected directories by running crymomount --json
```

| Part | Code | Responsibility |
|---|---|---|
| Command line | `crates/crymomount/src/cli.rs`, `out.rs` | `protect`, `unprotect`, `mount`, `unmount`, `status`, `cache discard`; the low-level `migrate` and `rollback`; the `--json` machine interface |
| NFS service | `nfs.rs`, `nfs3/` | Starts the server, runs `mount_nfs`, drives the idle thread, watches for the unmount. The protocol layer is written in the crate itself over synchronous `std::net`; no tokio and no third-party NFS crate |
| Session | `state/` (`mod.rs`, `tree.rs`, `dirty.rs`, `data.rs`, `journal.rs`, `snapshot.rs`, `commit.rs`, `settle.rs`, `merge.rs`) | The mounted tree (nodes keyed by path in a `BTreeMap`, each with a stable `fileid`), the write cache, commits, the sync at unmount, the merge at mount |
| Migration and protection | `migrate.rs`, `protect.rs` | Import and verification, the switch, the directory registry, the mount-point guard, export |

Every NFS request and every step of the idle thread take the same session lock, one at a time. The idle thread takes the lock per step, so client requests get through between steps; batch limits bound the work of each step, and the time the lock is held depends on storage latency.

Keys live only in process memory. The write-cache key is derived from the root key as `HKDF(root key, vault id, "cmv/mount-cache")`; no local file holds any key.

## NFSv3 backend

### Procedures

A file handle `nfs_fh3` is `fileid (8 bytes, big-endian) ‖ HMAC-SHA256(mount key, fileid)[..24]`, 32 bytes in all; the mount key is generated at random for each mount. A handle of another length is `NFS3ERR_BADHANDLE`; a handle whose MAC does not verify, or whose `fileid` no longer exists, is `NFS3ERR_STALE`. The root directory has `fileid` 1; file ids are allocated monotonically, stay stable for the life of the mount, survive renames, and are shared by all names of a hard-linked file.

| Procedure | Behaviour |
|---|---|
| NULL | Heartbeat; answered for anyone |
| GETATTR | A full `fattr3`: type (reg / dir / lnk / blk / chr / sock / fifo), `mode`, `nlink`, `uid` / `gid`, `size`, `used` (size rounded up to 512), `rdev`, `fsid` (random, fixed for the mount), `fileid`, nanosecond `atime` / `mtime` / `ctime` |
| SETATTR | `size` truncates or extends; `mode`; `uid` / `gid`; `atime` and `mtime` set independently (`SET_TO_SERVER_TIME` takes the time of the call); with `guard.ctime` the current `ctime` is compared first and a mismatch is `NFS3ERR_NOT_SYNC` |
| LOOKUP | The name goes through `clean()`: NFC normalisation, `..` and NUL rejected, more than 255 bytes is `NAMETOOLONG` |
| ACCESS | Computed from the entry's owner permission bits (the only admitted uid is the mount user, who owns every entry) |
| READLINK / READ | The link target / the bytes; a read past the end is short and sets `eof`; `count` is clamped to 128 KiB |
| WRITE | `UNSTABLE` goes into the cache and is answered `UNSTABLE`; `DATA_SYNC` and `FILE_SYNC` are answered `FILE_SYNC` once the cache sync succeeded, and with an error when it failed; a `stable_how` above `FILE_SYNC` is `INVAL`; replies carry the attributes before and after |
| CREATE | `UNCHECKED` / `GUARDED` / `EXCLUSIVE`; the verifier of an `EXCLUSIVE` create is kept on the node, so a retransmission gets the same answer |
| MKDIR / SYMLINK / MKNOD | With mode / uid / gid; a symlink target is stored as given; MKNOD creates fifos, sockets and block / character devices (the kind and `rdev` are kept); any other type is `NFS3ERR_BADTYPE` |
| REMOVE / RMDIR | Removes one name (a hard-linked file loses one link); a non-empty directory is `NOTEMPTY` |
| RENAME | Replacing, across directories; a directory may replace only an empty directory; moving a directory into itself is refused |
| LINK | One more name for the same `fileid`; `nlink` goes up by one; directories cannot be linked |
| READDIR / READDIRPLUS | Entries in `fileid` order with the `fileid` as the cookie (`.` and `..` take cookies 1 and 2), so a listing in pages neither skips nor repeats an entry while names come and go; a page asks the tree only for the entries that fit after the cookie (estimated by the smallest entry on the wire) and never sorts the whole directory; `cookieverf` is constant for the mount; a page that cannot hold one entry is `NFS3ERR_TOOSMALL` |
| FSSTAT | The real capacity and free space of the volume holding the write-cache directory; file counts are fixed values |
| FSINFO | `rtmax` / `wtmax` / `rtpref` / `wtpref` 128 KiB, `rtmult` / `wtmult` 4096, `dtpref` 64 KiB, `maxfilesize` 2^63 − 1, `time_delta` 1 ns, properties `LINK`, `SYMLINK`, `HOMOGENEOUS`, `CANSETTIME` |
| PATHCONF | `linkmax` 32767, `name_max` 255, `no_trunc`, chown not restricted, case sensitive, case preserving |
| COMMIT | Syncs the data file, the journal and the confirmed journal end; a success returns the write verifier |

MOUNT protocol: NULL; MNT is accepted once and only for the path `/<token>/<name>` (any other path is `NOENT`, a second MNT is always `ACCES`); DUMP and EXPORT return empty lists; UMNT marks the mount as unmounted only when its path is this mount's token path; UMNTALL is ignored (the serve loop checks the kernel mount table anyway, so no local process can end the mount with one request). The kernel uses MOUNT version 3 for MNT and version 1 for UMNT; both are accepted. A panic while handling a request becomes `NFS3ERR_IO` for that request; the process does not terminate. A procedure number above 21, an NFS version other than 3, or an unknown program is rejected at the RPC layer (`PROC_UNAVAIL`, `PROG_MISMATCH`, `PROG_UNAVAIL`); once the session is being torn down every request is `NFS3ERR_STALE`.

Connection and record limits: at most 64 connections at once (`MAX_CONNECTIONS`); a connection beyond that is closed unanswered; an `accept` error pauses 100 ms and continues rather than ending the listener. One RPC record is at most 1 MiB + 4 KiB (`MAX_RECORD`) in at most 64 fragments (`MAX_FRAGMENTS`); a record beyond either limit disconnects the peer.

With `CRYMOMOUNT_NFS_DEBUG` set, every RPC's program, procedure, uid, result and duration go to stderr (no names, no content).

### Mount and unmount

```text
bind 127.0.0.1:0 → port P; generate a 128-bit random token T
/sbin/mount_nfs -o vers=3,tcp,port=P,mountport=P,locallocks,nfc,soft,intr,deadtimeout=60,actimeo=1,rsize=131072,wsize=131072 localhost:/T/<directory name> <mount point>
```

| Option | Effect |
|---|---|
| `port` = `mountport` | One port for both programs; no rpcbind |
| `locallocks` | `flock` / `fcntl` / `lockf` are handled on the client; full semantics between processes on this machine; no NLM / NSM |
| `nfc` | Names are normalised to NFC, matching `clean()` |
| `soft,intr,deadtimeout=60` | Calls fail instead of hanging forever when the server process dies |
| `actimeo=1` | Attribute cache of one second |
| `rsize` / `wsize` 128 KiB | Match FSINFO |

- The export path ends in the mount point's own directory name: macOS shows an NFS volume by the last component of what it was mounted from. When the name is empty, contains `/` or NUL, or starts with `.`, `vault` is used instead.
- `mount_nfs`, `umount` and `lsof` are run from fixed locations (`/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`), and the child processes do not inherit `CMV_PASSWORD`. The environment variable `CRYMOMOUNT_NFS_OPTIONS` replaces the options after the port ones; it is for experiments only.
- The mount point may be a read-only directory (the `0555` guard does not prevent the mount). A mount point that is not empty (`.DS_Store` does not count) is refused.
- **Unmount detection**: the serve loop reads the kernel mount table every 250 ms (`getmntinfo(MNT_NOWAIT)`: is `localhost:/T/<name>` still mounted on this directory?) and also stops on a UMNT of this mount's token path. It never `stat`s the mount point, which would be a request to this very server and would be misread as an unmount while the server is busy; a mount table that cannot be read counts as still mounted.
- **SIGTERM / SIGINT** (shutdown, logout): the process runs `umount` on its own mount point, then commits the write cache as at any unmount, then exits.
- **Forced unmount** (`mount` clearing a dead mount, `unmount --force`, a resumed `protect`) is done only on CrymoMount's own mounts (`is_own_mount`): the file system type from `statfs` is `nfs` and the source has the shape `localhost:/<32 lowercase hex digits>/<one component>` (`nfs::is_own_source`). The token is used once and never written to disk, so a dead mount left by a killed CrymoMount is recognised by this shape. Anything else mounted on the directory, including another local NFS export, is reported and left alone.

### Access control

1. The server listens on `127.0.0.1` only.
2. **The real boundary is the one-shot MNT token plus the HMAC handles.** MNT is accepted once and only for the token path; the root handle is handed out in that one reply, and every later procedure must present a `fileid ‖ HMAC` handle, which cannot be forged. The token is visible in the kernel mount table (the output of `mount`), but once the mount is up the token no longer yields a root handle, and DUMP / EXPORT never reveal it.
3. The AUTH_SYS `uid` of every RPC must be the mount user; otherwise the call is refused at the RPC layer with `AUTH_ERROR`. The uid of AUTH_SYS is declared by the caller, not authenticated: this rule filters access from other accounts that arrives through the kernel NFS client (which fills in the real uid), and does not constrain a process that builds its own RPCs. The kernel itself calls as root for NULL probes, MNT and the first attribute calls of a mount, so uid 0 is admitted (root is outside the threat model). NULL is answered for anyone.

Boundary: processes of the same user can still forge RPCs (the threat model does not defend against malware of the same user on an unlocked device), and root is not defended against.

## Write cache

The local write cache lives in `~/.crymovault/<vault id>.mount/` (for `mount --vault` the default is beside the state file; `--cache` changes it). The device state file must be outside the cache directory, and the cache, the vault and the mount point must not contain one another. Every cache file is encrypted with XChaCha20-Poly1305 under the write-cache key or a key derived from it; nothing is written in plaintext:

| File | Content | Written |
|---|---|---|
| `cache.<generation>.data` | The pending bytes. Each `write` appends one or more records (plaintext at most 1 MiB each): `ciphertext length (u32 BE) \| nonce (24) \| ciphertext`, AAD `CMVMDATA1 \| vault id \| generation (u64 BE) \| offset (u64 BE)`; records in an append range opened after a recovery carry that range's 16-byte random identifier at the end of the AAD. The key is `HKDF(write-cache key, data_scope, "cmv/mount-cache/data")`, where `data_scope` is a 16-byte random identifier kept in the snapshot body. Append-only; never rewritten in place | Created on the first write; rewritten into the next generation by the idle thread when the rewrite condition holds, the old file renamed to `.data.dead` and deleted in the background (a `.dead` file left by a crash is deleted at the next load) |
| `cache.<generation>.journal` | The operation journal: one record `(time of the call in ns, change)` per change, CBOR-encoded and encrypted as `ciphertext length (u32 BE) \| nonce (24) \| ciphertext`. Changes are file / directory / link / special-file creation, renames, deletions, truncation, attributes, the byte ranges of writes, the state a commit step left a file in (`Op::Commit`) and the vault entry of a hard link (`Op::LinkId`). AAD `CMVMJRNL1 \| vault id \| generation \| offset`; the key is `HKDF(write-cache key, snapshot nonce, "cmv/mount-cache/journal")`, so every snapshot starts a journal under its own key | Appended on every call; directory operations `fsync` the file before replying (see "durability"), everything else waits for COMMIT, a stable write or a checkpoint |
| `cache.<generation>.seal` | The confirmed end of the journal, 48 bytes: a random 24-byte nonce, the encrypted big-endian u64 offset and the 16-byte tag. The key is `HKDF(write-cache key, snapshot nonce, "cmv/mount-cache/journal-end")`; the AAD is the file name, generation included | Initialised to zero before a new snapshot is published; replaced atomically whenever there are journal records to confirm |
| `cache.snap` | The checkpoint of the whole tree: `CMVMOUNT1 \| version (u8 = 1) \| vault id (16) \| nonce (24) \| ciphertext`, with the whole header as AAD. The body holds the nodes, the entries removed in this mount, hard links and their vault entries, the next `fileid`, the data-file generation, `data_scope`, the append ranges and the journal generation that continues it | See the timing below; every successful write starts a new journal generation |

A snapshot of another vault, with a version other than 1, or whose header does not authenticate is refused.

The snapshot is written (`Session::checkpoint_idle`) once the journal since the last snapshot exceeds 16 MiB (`SNAPSHOT_JOURNAL_BYTES`) or 200,000 records (`SNAPSHOT_JOURNAL_RECORDS`), or once the tree has been quiet for 10 s (`SNAPSHOT_QUIET_MS`, with at least 10 s between two quiet snapshots). It is also written after the merge at mount time and after a rewrite of the data file. Nothing is written while the tree is unchanged.

Rules:

- **Durability**: a stable write, a client COMMIT, the idle checkpoint and the publication into the vault all go through the same cache sync. The data file is synced first, then the journal; then the old and the new receipt are both registered in the locked device state file, the 48-byte seal is replaced atomically and its directory synced, and finally only the new receipt is kept in the device state. A failure at any step returns an error and may be retried. When there are no new records the seal is not rewritten. Ordinary `fsync` is used; what a power loss preserves depends on the volume's and the device's flush guarantees.
- **Directory operations are durable before the reply**: RENAME, REMOVE, RMDIR, MKDIR, SYMLINK, MKNOD, LINK and GUARDED / EXCLUSIVE CREATE `fsync` the data file and the journal file before returning (only the files; the seal is not rewritten and the device receipts are not touched, so the confirmed end does not move). UNCHECKED CREATE, SETATTR (size, mode, owner, times) and UNSTABLE WRITE are only journaled and are synced by COMMIT, a stable write or the checkpoint. RFC 1813 has these procedures stable on reply and macOS sends no COMMIT for directories, so an application's atomic save (write a temporary file, `fsync`, rename) would otherwise lose the rename on a power loss; UNCHECKED CREATE is the exception because the COMMIT of the file's content syncs it along, and `cp -R` issues three of them per file.
- **Replay**: the authenticated snapshot selects the generation and the seal is verified. The confirmed offset must be zero or the end of an authenticated record; when the journal is missing, truncated, has a damaged length field or a record that fails authentication before that position, the mount is refused and the current generation is kept. Records past the confirmed end are replayed in order; at a short write, an invalid length, a failed authentication, an undecodable record, or a write whose data records are missing or damaged, the journal ends there and the rest is cut off (nothing past the confirmed end was acknowledged to the client, and neither file is `fsync`ed before a confirmation, so a torn tail after a power loss must not refuse the mount or `unprotect` forever). A complete record that cannot be applied keeps the journal intact and fails the mount. Changing generations publishes the next generation's zero-offset seal first, then the snapshot atomically, then removes the old generation.
- **Boundary**: one device state tracks one active cache. The device receipts are checked before the replay; a cache without receipts in the device state is refused. While a cache waits to be recovered, pointing `--cache` at another, empty directory is refused as well. Generation changes and the cleanup after a publication use the same two-phase confirmation: during the transition both the old and the new outcome on disk are accepted, after it only the final state. A device state and a cache restored together to a matching older backup cannot be told apart locally. Receipts only detect a mismatch; they cannot rebuild missing data. When the snapshot is missing but generation files or a snapshot temporary file remain, the cleanup goes ahead only when the device receipts allow an empty cache; a device that has never tracked a cache leaves the files in place. A snapshot path that is a symbolic link is refused. On a receipt mismatch both `mount` and `unprotect` fail with `cache_mismatch` and point at `crymomount cache discard <dir>`: after the user has confirmed that everything written through the mount is in the vault, it resets the device receipts to those of an empty cache and then deletes the cache files (files left by a crash in between are cleaned up by the next mount). It requires the directory to be unmounted and the local state not to be in use; without `--yes` it asks for `yes` at the terminal, and under `--json`, `--password-stdin` or without a terminal `--yes` is mandatory.
- **Record ownership**: every snapshot uses its own journal key, and every new cache and every rewritten data file uses a new random identifier. An ordinary snapshot keeps the data identifier, so the data file need not be rewritten. A replay authenticates the journal and the writes it references; the data ranges the snapshot already has are authenticated when their content is read. Swapping same-position records between two independent caches fails authentication. When an existing data file is remounted, the current file end and a fresh random identifier are first recorded in the authenticated snapshot's `append_ranges`, and only then may records be appended; a tree without a data file simply refreshes `data_scope`. Two mounts recovered from the same copy can therefore read their common prefix, and records appended after the fork fail authentication on the other side. Ranges are kept by increasing start offset; a range that was opened at the same end without appending replaces the last entry, and a rewrite of the data file clears them. The device identity still has to be used exclusively.
- **Spans**: memory holds only the span table, never the pending bytes, so a file's size is limited only by the space on the cache volume. A SETATTR or WRITE that would grow a file by more than the cache volume currently has free (`statvfs`) is `NFS3ERR_NOSPC`; a `._` side file this mount keeps in memory that would exceed 16 MiB (`INLINE_SIDECAR_MAX`) is `NFS3ERR_FBIG` (sizes come from the client, so they are never allocated whole up front). Sequential writes are merged into the previous span, so a file copied sequentially is a single span; the snapshot also keeps the append ranges actually written after each recovery, and each span carries a file offset and a chain start in the data file. When a span's chain is followed, the records skipped on the way to the target are authenticated too, because their lengths determine the position that is read; later reads along the same chain reuse the verified position.
- **Rewrite condition**: the data file is rewritten when its dead bytes (overwritten, truncated, committed) reach 64 MiB (`DATA_REWRITE_MIN`) and at least four times the live bytes.
- **Local `._` side files never enter the data file**: see "Extended attributes and `._` side files".

### Dirty state of a file

| Field | Meaning |
|---|---|
| `base` | The vault content the changes are relative to: `content_version` and size; a new file has none |
| `keep` | The length of the `base` prefix still visible; a truncation only lowers it and neither reads nor changes the vault. `keep ≤ base.size`, `keep ≤ len` |
| `spans` | New byte ranges `{start, len, at, skip, tail}`: position, length, the chain's first record and the offset into it, and the chain's end. Sorted by position, disjoint; a write only appends to the data file and cuts the spans it covers, without reading the vault or copying existing bytes |
| `len` | The visible length; an extending `truncate` changes only this |
| `landing` | The version and cut position a vault write is about to produce (see "Crash detection") |
| `batch`, `stream_ticket`, `finish_cut` | The credentials of a packed or streamed upload in flight, and the cut a finishing stream commits to; journaled so a crash can tell what landed |
| `streamed` | How far a streamed upload has been fed; memory only, never in the snapshot or the journal |

Reading a position: a span's byte if one covers it; otherwise the vault's byte when below `keep`; otherwise zero (a hole).

### Commit

A commit writes the part of `[0, cut)` that is not the base's own content into the vault. `cut`: while a file is still being written, it stops before the first hole and a block is committed only once a full one is there (`COMMIT_BYTES` = block capacity − 64 KiB = 8,320,896 bytes); a finishing commit (idle commit, unmount) goes to `len`, uploading holes as zeros. Four cases by file:

| Case | Condition | Action |
|---|---|---|
| Small files, batched | A new file below `COMMIT_BYTES` that has not started streaming; or a changed vault file up to 1 MiB (`SMALL_REWRITE`) with no pending `landing` whose name in the vault still points at it and whose vault version is still the base | Packed across directories with `Vault::put_planned`, at most 200 files and 16 MiB per batch (`BATCH_FILES` / `BATCH_BYTES`), small files sharing blocks; the node's pending attributes go into the entry with the upload |
| Large new file | No `base` and at least one block to send | Streamed with `Vault::begin_planned_stream`, one block whenever a full one is there, committed once at the end |
| Whole-file overwrite | A vault file truncated to zero and written again (`keep == 0`) whose name in the vault still points at the same entry | Replaced as a new version of the same entry by target id and base version; the entry id, hard links and multi-device version merging are preserved and the whole result becomes visible with one commit |
| Partial edit | Everything else | `Vault::edit` block by block, uploading only the changed ranges: each range `[s, e)` replaces `[s, min(e, base.size))` of the base; when `cut == len < base.size`, the base's tail is dropped |

- When a new file's name is held in the vault by another entry (one this mount removed or moved and has not synced yet), it is uploaded under a temporary name `.crymomount-<random>` and moved into place by the sync; otherwise `put_files` would replace that entry's content.
- A write below the streamed position, or a truncation below it, invalidates the stream; the file is sent again from the start.
- After a commit: with `cut == len` the file is clean; otherwise `base` becomes the new version with size `max(base.size, cut)`, `keep = max(keep, cut)`, and only the spans past `cut` remain.
- Before a file (or batch) is committed only its missing ancestor directories are created, the whole set in one `Vault::mkdirs`.

### Crash detection

After each commit step lands, the journal records an `Op::Commit` (the file's new state and vault id); a packed upload syncs once per batch. Before a partial edit, `landing = {the version Vault::next_version will produce, cut}` is journaled and synced, and only then is the vault written. At the next mount or the next commit:

| Version in the vault | Verdict |
|---|---|
| Equals `landing.version` | The write landed: advance by `cut`, do not write it again |
| Equals `base.version` | It did not happen: redo it |
| Neither | Changed elsewhere; see the next section |

A packed upload writes each file's upload credentials into the encrypted journal and syncs them first. At remount every credential is checked: an upload that completed only gets its local confirmation; one that did not is taken over before the next change or publication. When a retry is ambiguous the cache is kept and an error returned. A streamed upload persists its credentials before it starts and, before finishing, the byte offset it commits to; after an interruption the file advances by that range when the completion can be confirmed, otherwise the stream is cancelled by its registration id and the file is re-sent from the cache. A same-named entry uploaded independently is left alone. The pending-sync markers of the data file and the journal are cleared only after their sync succeeded.

### A file changed elsewhere

When the vault version is neither `base` nor `landing`, the file was changed outside this mount (another device, `cmvlt`, another client). The local spans are laid over the new content in place (bytes this mount wrote win, everything else is the other side's) and `base` becomes the new version; a file this mount never truncated follows the new length, one it truncated keeps the truncation. Three consecutive mismatches (`REBASE_ATTEMPTS`) are an error. A whole-file overwrite is unaffected: the result is this mount's content in full. A file deleted in the vault while it has uncommitted changes here is an error at commit time and is left to the merge at mount (see "Merge at mount").

### The idle thread

Only the idle thread commits; closing a file does not (NFSv3 has no close). Each round runs `Session::IDLE_STEPS` in order, each step under its own hold of the session lock. When a step filled its batch (200 files committed, 1,000 attributes pushed, a batch of deletions pushed with more left, a reclaim not finished), the next round follows after a pause as long as the round itself (`idle_pause`: at least 5 ms `IDLE_YIELD_MS`, at most 500 ms), so the client gets about half of the session time and the backlog drains at the commit rate; a round with nothing to do is followed by a 500 ms pause (`IDLE_TICK_MS`). Any step that fails is retried in the next round; nothing leaves the write cache.

This table is the single source for the idle constants:

| Step | Condition | Limit per round |
|---|---|---|
| 1. Checkpoint | When the tree changed: sync the data file and the journal; write the snapshot at the times given under "Write cache" | None |
| 2. Idle commit | Nothing in the tree was written for 3 s (`IDLE_COMMIT_MS`); or a file was not written for 30 s (`IDLE_MAX_WAIT_MS`). A file with a hole (being preallocated) keeps waiting. Right after the commit, the remaining attributes of that batch are pushed | 200 files (`BATCH_FILES`) |
| 3. Push attributes | The tree is quiet for 3 s (no write, no metadata call, nothing waiting to be committed); only entries whose content is in the vault, directories included | 1,000 entries (`IDLE_ATTRS`) |
| 4. Push deletions | As above; together with the renames around them (see "Sync") | 2,000 entries (`IDLE_REMOVALS`) |
| 5. Rewrite the data file | The rewrite condition under "Write cache" | One rewrite |
| 6. Maintenance | The tree is quiet for 10 s (`MAINTAIN_QUIET_MS`); no deletions pending; the last attribute push was not a full batch; the library's counters say it is due (`Vault::maintain_if_due`) | At most 4,000 objects deleted per round (`RECLAIM_BATCH_OBJECTS`); an unfinished reclaim continues in the next round on the same generation |

Maintenance (compaction and reclaim; the rules are in [FORMAT.md](FORMAT.md)):

- When storage is not immediately consistent (the vault was not opened with `--not-synced`), or another device writes to the vault through such storage, nothing runs: space is freed by `cmvlt optimize`. When a reclaim is asked for there, it reports `Unsupported`; when a writer is not completely readable, `Incomplete`; when the vault has other writers, `NeedsConsent`: the mount does not consent on the user's behalf and prints a hint on stderr to use `cmvlt activity` and `cmvlt reclaim --consent`. After any of these three, and after a failure, no new attempt is made for 60 s (`MAINTAIN_RETRY_MS`).
- The result and a failure are each one line on stderr, counts only.
- With `CRYMOMOUNT_TIMING` set, commits, snapshots, pushes, rewrites and maintenance print their durations to stderr.

### Unmount

The unmount (`Session::finish`) syncs once when this session changed anything (next section), then deletes the write cache, then runs one maintenance pass on the vault (a batched reclaim is finished here in one go); the tree is not reloaded, and the process exits. A failed maintenance does not fail the unmount. `kill -9` skips all of this; the write cache is left for the next mount (or `unprotect`) to commit.

### Sync

Pushes what the tree has and the vault lacks:

- **Order**: create directories (missing ancestors as one `Vault::mkdirs`) → commit file contents → create symbolic links, special files, hard links → renames → deletions → attributes.
- **Deletions** remove only the entries explicitly recorded in the tree (`removed`: by `unlink`, `rmdir` and replacing `rename`); other vault entries the tree does not show are left alone. Temporary `.crymomount-` names left by a crash that nothing in the tree refers to are deleted too. Entries to delete are judged deepest first: a directory is deleted only when every child the vault shows in it is also being deleted, so a directory that gained an entry elsewhere stays; then the whole set goes to `Vault::remove_many`, merged into a few commits. The entry places needed for this come from one parallel walk by `Vault::places`; the place table is reused between idle rounds as long as the vault view is unchanged or was changed only by this mount's deletions (same `Vault::revision`, or no other writer's commit taken in and no rename this round); it is rebuilt after a rename, an upload, maintenance or a change taken in from elsewhere.
- **Renames**: when the target name is held by an entry to be deleted, same kinds (file / link over file / link, directory over an empty directory) are done in one commit with `Vault::replace`; different kinds delete the holder first and then rename; a holder directory whose entries are still moving out is waited for; a cycle of mutual waits parks one entry under a temporary name, each entry at most once; when the target name is held by an entry that another writer added during the mount, that entry is renamed to `<name> (conflict xxxx)`, as the merge at mount does; the number of passes is bounded (an overrun is an error and the cache is left intact); a rename whose target was deleted elsewhere is skipped.
- **Hard links**: aliases made in the tree are created with `Vault::link`; when a holder is deleted, its content is inherited by the alias with the smallest entry id, matching the vault's rule.
- **Attributes**: only those set through this mount are pushed (chmod, utimes, chown, an explicit atime); nothing is inferred from "differs from the vault", so a chmod made elsewhere is not overwritten with the mount's older value. The vault shows an explicit modification time only when it is later than the current content version, so writing content after `utimes` shows the write time.
- **Never committed**: `local_only` entries (`.DS_Store`, `._.DS_Store`, `._` side files created by this mount) are skipped.
- The sync can stop halfway and be redone: every step is journaled as it lands, and redoing a rename or deletion is harmless.

### Merge at mount

When a snapshot exists, the whole tree is first read from the vault as it is now, then the snapshot (with the replayed journal, minus this mount's `._` side files) is laid over it:

- Snapshot entries are matched to their vault position by vault id; a clean entry takes the vault's current size, permission bits and times (unless it has unsynced attributes of its own); a dirty file keeps its pending spans (a version mismatch is handled as in "A file changed elsewhere").
- Vault entries the snapshot does not know are placed at their vault path, following a parent this mount moved.
- A directory this mount deleted that gained content elsewhere stays and is no longer deleted.
- When both sides want the same path: two directories merge; otherwise one side is renamed to `<name> (conflict xxxx)`.
- A file this mount changed that the vault no longer has keeps its pending bytes as a new file `<name>.recovered-edits` (the unchanged part of its content went with the deletion).
- Right after the merge a new snapshot is written, and the journal continues from the merged tree.

### Local file hygiene

- `~/.crymovault` is `0700` (tightened when found wider); the snapshot, journal, data file, seal, registry and migration state files are created `0600`.
- When deleting a backup, an export or a vault directory fails, only the tree's top path, the number of items left and the error are reported, never the name of the item that refused.
- `CMV_PASSWORD` is removed from the process environment once read, so child processes do not inherit it; `--password-stdin` never touches the environment.
- A vault id from the registry is validated with `Id::decode` before it is used in a path.
- Logs and diagnostics carry only counts and durations, never names, content or keys.

## POSIX semantics

### Supported

| Semantics | Behaviour |
|---|---|
| Random reads and writes, append, truncate, sparse files | Into the write cache; holes left by an extending `ftruncate` read as zeros and are uploaded as zeros |
| `open` flags | `O_EXCL` → CREATE `EXCLUSIVE` (idempotent on retransmission); `O_TRUNC` → SETATTR size = 0; `O_APPEND` offsets are computed by the client |
| Replacing `rename` | Atomic saves (write a temporary file, rename it over the old one) work as usual; the sync does them with `Vault::replace` in one commit |
| Delete while open | The client renames the file to `.nfsXXXX` and deletes it after the close; such names are ordinary names here |
| Rename or replace while open | The client works by handle; the server finds the node by `fileid`, independent of the path |
| Permission bits | The entry's `mode`; defaults when unset are 0644 for files, 0755 for directories, 0777 for symbolic links and 0600 for special files; ACCESS is computed from the mode, and the server is the only judge |
| Owner | `uid` / `gid` go into the vault; `chown` is unrestricted |
| Times | `atime`, `mtime` and `ctime` are independent with nanosecond precision; `utimensat` sets each separately, `UTIME_NOW` takes the time of the call and `UTIME_OMIT` leaves it; without an explicit atime the modification time is shown, and reading does not update atime; `ctime` is the time of the last metadata change |
| Symbolic links | Targets are stored as given and never followed (at most 1,024 bytes) |
| Hard links | `link` / `nlink`; content and attributes are shared; the vault stores alias entries, so after a remount they are still several names of one entry |
| Special files | Fifos, sockets and block / character devices keep their kind and device number in the vault; reads and writes happen in the kernel locally |
| File locks | `locallocks`: `flock` / `fcntl` / `lockf` are complete between processes on this machine; no cross-machine locks |
| `mmap` | Through the client's page cache, written back as WRITE |
| `fsync` / `close` | `fsync` makes the write cache durable; `close` does not commit, the idle thread commits in batches |
| Names | Stored NFC-normalised (the client's `nfc` option and `clean()` agree); one name is at most 255 bytes, else `ENAMETOOLONG`; case sensitive and case preserving |
| `statfs` | The real space of the volume holding the write-cache directory; `st_blocks` from the size, `st_blksize` 4096 |
| Error codes | A local I/O error keeps its own code (a full cache volume is `ENOSPC`); a vault error is `EIO`; a procedure the server does not implement is rejected at the RPC layer |

### Extended attributes and `._` side files

**Extended attributes are not preserved** (the same rule as `protect`'s import): Finder tags, colours, custom icons and the download quarantine attribute do not survive a remount. NFSv3 has no extended attributes, and the macOS client writes them as AppleDouble files `._<name>` in the same directory. The mount's rules:

- These files are **accepted** and can be read and written normally while the mount is up.
- **`._` files created by this mount are never committed** (`local_only`: the name starts with `._`, it is not a directory, and it has no vault entry): they do not block the idle commit's "quiet" judgement and are gone after a remount. Their content is kept in memory and deduplicated by content (`InlinePool`, up to 256 MiB of distinct content; beyond that, new side files go into the data file; one side file is at most 16 MiB, beyond that `FBIG`); they are not written to the data file and not journaled, and they are dropped when a snapshot is loaded (so a crash and a normal remount give the same result). A side file renamed to an ordinary name moves into the data file and is committed as usual. A `._` entry already in the vault (an ordinary file imported by `protect`) remains an ordinary file.
- **Pairing rules** (enforced by the server): RENAME `a` → `b` also renames `._a` to `._b` (over any existing `._b`); RENAME over `b` from a source without `._a` deletes the replaced `._b` along with `b`; REMOVE `a` does **not** delete `._a` (the kernel deletes `._a` itself right after `a`; deleting it first leaves the client with a handle it thinks is valid and makes `rm -rf` fail with `Stale NFS file handle`); renaming a directory moves the subtree whole, so pairs stay paired; LINK does not copy `._` files. When the client then issues the same operation on the `._` file itself and gets `NOENT`, it treats it as success. An orphaned `._` file is visible and deletable like any other.
- **`.DS_Store`** (and `._.DS_Store`): readable and writable in the mount, kept only in the tree and the snapshot, never committed, gone after a remount. Refusing it makes Finder fail a whole folder copy (-8062).
- The server cannot stop the client from writing side files: `noappledouble` and `nouserxattr` have no effect on NFS mounts, and refusing to create `._` files makes `cp` report an error for every file and copies files with extended attributes as 0 bytes.
- Known limitation: with several `cp -R` running into the mount at once, about one file in a thousand reports "could not copy extended attributes: Attribute not found"; the content is unaffected. The same happens against Apple's own nfsd; it is a race in the client's emulation of extended attributes.

### Unsupported

| Item | Note |
|---|---|
| Extended attributes | See above |
| File change notifications, Finder volume icon | NFS does not provide them |
| Cross-machine file locks (NLM / NSM) | Not needed for a local mount |
| Per-program authorization | The NFS server only sees a uid; see "Access control" |

### Limitations

- The read path opens a vault file reader anew for every NFS READ.
- The mount is case sensitive, unlike the default macOS volume (case insensitive); a program that relies on case insensitivity behaves differently here.
- Names are stored and shown in NFC; the original bytes of a name are not preserved.
- Importing a directory splits hard links into independent files (see "Special items"); only hard links created through the mount become aliases in the vault.
- Opening-file detection uses `lsof +D`, which is slow on large directories.
- Importing requires every program using the directory to be closed for the whole run.
- With `--vault-at` pointing at a synced folder, several devices may mount the same vault at once; this is only warned about, not prevented.

## Coexistence with other clients

- **One writer per device**: the mount process holds the local state lock; the same vault on the same device cannot be opened for writing by CrymoMount and by another client (or `cmvlt`) at the same time, as the same writer identity would fork. `unprotect` requires the directory to be unmounted for this reason.
- **Several devices on one vault** (`--vault-at` pointing at a synced folder): concurrent changes produce conflict copies by the format's merge rules, which appear in the mount as `<name> (conflict xxxx)`; a file changed elsewhere during the mount is overlaid as in "A file changed elsewhere", never overwritten. `protect` warns about a synced location (`synced_location`) but does not refuse it.
- The mounted tree is loaded from the vault at mount time and not reloaded during the mount: additions, renames and deletions made elsewhere become visible only after a remount, through the merge at mount, and the kernel's caches are not invalidated proactively.
- Reclaim on a vault with several writers waits for the user's consent (see the maintenance step of "The idle thread").

## One-step protect and unprotect

The user names only the directory to protect; the vault location, the state file, the write cache and the migration work directory are implementation details recorded in the registry.

```text
crymomount protect   <dir>    # once: create the vault, migrate, mount
crymomount mount     <dir>    # every time after: only the password
crymomount unmount   <dir>    # unmount and wait for the write cache to be committed
crymomount unprotect <dir>    # turn encryption off: restore a plain directory, clean up the vault when allowed
```

The low-level commands `mount --vault <vault> <empty dir>`, `migrate --source … --work …` and `rollback --work …` remain for scripts and `make check-mount`.

### The directory registry

`~/.crymovault/mounts.cbor` (`version` 1) records every protected directory by its canonical absolute path. An entry holds: the vault path (`vault`), the vault id (`vault_id`), whether the vault was created in the default managed location (`managed`), `not_synced`, whether the directory was empty (`empty`), the stage, the export path (`export`) and the writer heads at export time (`export_heads`), a retirement receipt (`retiring`: the source vault's device and inode numbers and the SHA-256 digest of the final plaintext) and the directory's original permission bits (`dir_mode`). Every change re-reads the file under the exclusive lock of `~/.crymovault/mounts.lock` and replaces it whole (temporary file and rename). It holds no key; what it reveals (which directories are protected, where the vaults are) is on the same level as the local state file.

| Stage | Meaning |
|---|---|
| `creating` | The vault path is chosen; the vault may be half created |
| `key_pending` | The recovery key is being delivered; until it is confirmed this initialisation can be abandoned |
| `publishing` | The recovery key is confirmed and the header is being published exclusively; on resume, when the header is on disk, the same credentials carry on into migration |
| `migrating` | Import, verify, switch, mount and compare; abandoning puts the backup back |
| `cleaning` | The comparison matched and the plaintext backup is being deleted; no way back from here |
| `protected` | Protected |
| `exporting` | `unprotect` is writing the export directory; the vault is untouched |
| `swapped` | The export is verified and is being moved into place or the final directory is being re-checked; once cleanup is approved, the source vault's identity and the plaintext digest are recorded |

The derived files live under `~/.crymovault/` by vault id: `<id>.cbor` (device state), `<id>.pages` (page cache), `<id>.mount/` (write cache), `<id>.migrate/` (migration work directory with `migrate.cbor`).

Rules:

- `mount <dir>` accepts only `protected` entries; an unregistered directory is told to run `protect` first, and an unfinished protect or unprotect is told to rerun the corresponding command.
- Only one protect or unprotect runs on a directory at a time: it takes the exclusive lock of `~/.crymovault/dir-<first 8 bytes of SHA-256(path), hex>.lock` at the start (released when the process exits), and a second one fails at once with "another CrymoMount process is working on this directory".
- A vault in the default location is opened as `not_synced` (which allows maintenance during the mount); a vault under `--vault-at` is only when `--not-synced` is also given.

### Protect steps

If killed halfway, running `crymomount protect <dir>` again continues from the recorded stage.

| Stage | What it does | After an interruption |
|---|---|---|
| 0. Checks | **Before anything is created**: every item of "Migration of an existing directory → Preconditions", plus: the directory is not the home directory or `/`, and does not overlap `~/.crymovault`, the vault location or another registered directory; without a terminal and without `--recovery-key-out` (and not `--json`) the command refuses. Hard links are reported (`hard_links`), the loss of extended attributes is noted (`xattr`), and a synced location is noted (`synced_location`) | Redone |
| 1. Create the vault | The password is asked twice. Default location on macOS: `~/Library/Application Support/CrymoVault/Vaults/<directory name>-<8 random hex digits>/` (the name without leading dots; the vault id is not known before creation, hence the random suffix); `--vault-at <parent>` puts it elsewhere. The entry is registered as `creating`, the header is prepared in memory and the new device state locked, the vault id recorded, and the stage becomes `key_pending` | The half-made vault is deleted and recreated. When it already has a header, it is first opened with the password just typed to verify the objects belong to it; when that password differs, a terminal is asked explicitly for the password of the previous attempt (that vault holds no files); under `--json`, `--password-stdin` or `CMV_PASSWORD` nothing is asked and the error says to run `crymomount unprotect` with the previous password first |
| 2. Recovery key | At an interactive terminal: the key is printed and its last group must be typed back (three tries); with `--recovery-key-out <file>`: written to a new file (`0600`, not inside the directory, must not exist); with `--json`: a `recovery_key` event is sent and the caller writes back `confirm`. After confirmation the stage becomes `publishing`, the header is published exclusively and the initial view committed, and the stage becomes `migrating`. **Reason**: step 6 deletes the plaintext; after that a forgotten password without a recovery key means the data cannot be recovered | When the header is published the same vault continues; without a header the vault is initialised again and a new key delivered; an existing key output file is left alone |
| 3. Import, verify, delta | Steps 1 to 3 of "Migration of an existing directory". An empty directory (one holding only `.DS_Store` counts as empty) skips steps 3 to 5: it is registered `protected` and mounted directly | As in the migration table |
| 4. Switch | Migration step 4; if new files appear in the directory before the mount, the command stops | As in the migration table |
| 5. Mount and compare | During the comparison the NFS server rejects mutations with `NFS3ERR_ROFS` and pauses idle work. Each file is read through the mount and checked against the backup and the imported hash. A mismatch or incomplete check brings down the mount and preserves the vault, cache, registry and backup | Rerun to compare again. A dead CrymoMount mount is cleared after checking for a live owner |
| 6. Delete the backup | The comparison records the verified entries. The registry records the writer heads and enters `cleaning`. Cleanup checks the backup again, saves the cleaning phase and removes only matching entries. NFS writes become available after the registry records `protected` | Unlock and check the vault id, completeness and writer heads before continuing. A disagreement stops cleanup |

On completion the output says that the backup was deleted but that deletion does not guarantee the plaintext is gone from the disk (see "The real boundary of the plaintext backup"), and recommends turning on FileVault, deleting local snapshots, and excluding or cleaning the original directory in backup and cloud sync tools.

**Abandoning**. During initialisation (`creating`, `key_pending`, `publishing`) or an empty migration, `crymomount unprotect <dir>` removes the initial vault after checking its ownership. For a nonempty migration it requires the matching job, restores the original directory and permissions, and removes the registration. The `abandoned` event reports `retained_vault`. The vault and local state, including the write cache, remain available because either side can hold unique data. Keep them until the copies have been reconciled. From `cleaning` onward, unprotect finishes cleanup and exports the vault.

### Unprotect steps

The directory must be unmounted. The export and cleanup run in this order so that neither an incomplete view nor a directory changed after an interruption can lose data.

1. Lock the directory registry and the device state, unlock the vault and check its id. Discover every known writer completely, publish the local write cache, then refresh and record the set of writer heads. When a writer is unreadable or still has unfinished files, stop; the source vault stays where it is.
2. Create a private export directory (`0700`) next to the original location under a random name (`<name>.crymo-export-<random id>`); regular files are created `0600`. Files are written and hard links created first, then directory permissions and times are restored bottom-up. Every item is checked by name, kind, mode, modification time, content and hard-link identity, and the stage is recorded as `swapped`. When the staged directory is missing and the original location is still empty, the export is redone; when the original location holds content that cannot be verified, the scene is left as it is, and moving the questionable copy aside allows a retry.
3. Rename the export exclusively onto the final location, sync the parent directory, refresh and compare the writer heads, verify the final plaintext item by item again, and restore the original root permission bits. A vault outside the default location, a vault with several writers, an older entry without the managed record, or a vault whose exclusive access cannot be proven is retained; the completion event's `retained_vault` gives its path. When another local instance has the vault open, the command fails with `vault_in_use` and can be rerun once that instance has closed it.
4. Only a locally managed single-writer vault is cleaned up automatically. The source vault directory is held under an exclusive lock for the whole operation. After the header, the object paths and every object's authentication data are verified, the registry records the SHA-256 digest of the final plaintext and the source directory's device and inode numbers. The source vault is renamed exclusively to a sibling retirement location (`.crymo-retiring-<vault id>`) and the parent synced. After an interruption, the final directory is checked against the recorded digest and the retirement directory's identity against the record, then the authenticated objects are removed one by one, and finally the header and the local state. The state lock file stays in place, so a waiter that already opened it keeps sharing one inode with later comers.

The registry keeps the local paths of the protected directory and the vault, the stage, and the commit references and digests used for verification; never file content or keys. Completeness is bounded by the writers the current device can discover; for an external synced backend the caller still decides how long to retain the source vault.

## Migration of an existing directory

The mount covers the original content, so the content has to be moved into the vault before the mount. Requirements: no data loss, resumable after a stop, every step reversible, an atomic switch. `protect` steps 3 and 4 use this flow; the low-level commands `migrate` and `rollback` expose it directly.

### Preconditions

Any unmet item stops the command before it starts and is reported:

- No process has a file open in the directory (`lsof +D`); otherwise the programs are listed (`in_use`).
- The vault location has free space of at least the directory's file bytes × 1.1 + 64 MiB (block padding and metadata pages); the original location has room for the backup (a rename on the same file system takes no extra space).
- The directory holds no item that cannot be imported (see the table below); otherwise all of them are listed (`unsupported_items`).
- No two names in one directory differ only in Unicode normalisation form (the vault stores NFC, so they would become one entry); otherwise they are listed in pairs (`name_clash`) for the user to rename. This cannot occur on APFS; it can on other file systems.
- The target directory is not a mount point and is not inside the vault location (it would import itself).

### Steps

The work directory holds `migrate.cbor` (version 1). It records the original directory and mount point device and inode numbers, the backup path, and verified entry identities, modes and modification times. Reopening a migration syncs its work directory before relying on a saved phase. Resuming cleanup also syncs the registry directory before removing backup entries. CrymoMount refuses to resume a job without the original directory identity because the current path may refer to a different directory.

| Step | What it does | After an interruption |
|---|---|---|
| 1. Import | Directories are created by depth first; files go up in batches across directories (at most 1,000 files or 64 MiB per `put_files_at`), small files sharing blocks; then symbolic links are created; finally `set_attrs` writes the permission bits and modification times of files and directories in batches (links get only their time, directories deepest first). Relative paths and empty directories are kept; each file's size, modification time, mode and SHA-256 are recorded. A non-empty vault is refused at the start | Imported files are skipped and the rest continues; attributes are set again as a whole |
| 2. Verify | Every file is read back from the vault and compared with the original by hash; links are compared by kind and target, directories by kind; mismatching modes and times are set again | Redone |
| 3. Delta | In the same pass as the verification: files whose size, modification time or hash changed are imported and verified again; files, links and directories deleted from the original are deleted from the vault too (deepest first) | Redone |
| 4. Switch | Rename the original exclusively to a sibling `<name>.crymo-backup-<random id>`, sync the parent, create an empty read-only mount point and sync the parent again | Resume against the recorded original directory identity. An ambiguous state stops the operation |
| 5. Compare after mounting | Read through the mount point and compared with the backup item by item: hashes, link targets, modes and times | A mismatch preserves both copies |
| 6. Delete the backup | The comparison records the verified entries. The registry records the writer heads and enters `cleaning`. Cleanup checks the backup again, saves the cleaning phase and removes only matching entries. NFS writes become available after the registry records `protected` | Unlock and check the vault id, completeness and writer heads before continuing. A disagreement stops cleanup |

**Rollback**. Before cleanup, `rollback` restores the original directory with an exclusive rename. It can remove only the recorded empty, unmounted placeholder. A retry recognizes the original directory even if the job save failed after the rename. A missing or substituted original stops recovery.

### Special items

| Item | Handling |
|---|---|
| Symbolic links | Imported as links; the target is stored as given and never followed, including targets outside the directory. A target that is not UTF-8, empty, or longer than 1,024 bytes makes the link non-importable |
| Hard links | Each path is imported as an independent file and the paths are reported (`hard_links`); only hard links created through the mount become aliases in the vault |
| Sockets, named pipes, device files | Not importable: listed and the command stops. They are not skipped, because protect deletes the plaintext backup at the end and a skipped item would be lost |
| Unreadable files (permissions) | Stop; nothing is skipped silently |
| Names | A name that is not UTF-8 stops the command; two names in one directory that differ only in normalisation form stop it at the preconditions (`name_clash`), and are checked again before import, verification and cleanup |
| `.DS_Store` | Regular Finder metadata files are omitted. A directory, symlink or other item with this name stops import |
| Files starting with `._` | Imported as ordinary files |
| Extended attributes | Not preserved; noted once at the start (`xattr`), not listed per file |

### The real boundary of the plaintext backup

Keep the original directory and backup idle until protection finishes. CrymoMount checks for open files before import and cleanup, and refuses incomplete scans. It walks the backup through directory handles, checks regular file hashes and symlink targets, and removes directories only when empty. A scan cannot exclude a concurrent process opening or changing a file between the last check and removal. If cleanup stops, plaintext may remain in the backup.

`protect` tells the user plainly on completion:

- Deleting the backup does not guarantee the plaintext is gone from the disk: APFS copy-on-write, local Time Machine snapshots, system snapshots and SSD wear levelling can all keep old data; cloud sync and backups may already hold copies.
- Recommendations: turn on FileVault; delete local snapshots after the migration (`tmutil`); exclude or clean the original directory in cloud sync and backup tools.
- Related files outside the directory are out of scope. Replacing such files with symbolic links into the mounted directory is unreliable: a program's "write a temporary file, then rename" replaces the link with an ordinary plaintext file. Data that can be moved into the directory by a configuration setting should be; the rest has to be documented.

### Protection of the mount point

While nothing is mounted, the original location is an empty read-only directory (`0555`): a program that starts before the vault is mounted gets "permission denied" instead of silently writing plaintext. The mode is set at the switch in protect and before every `mount <dir>`; the directory's original permission bits are recorded in the registry and restored by unprotect after the export is swapped in. Boundary: a program of the same user can chmod it back; this guards against accidental writes, not against a malicious program. Making the directory root-owned or immutable would need elevated privileges or would get in the way of the mount, so neither is done.

## Machine interface

For an integrating application that runs `crymomount` as a child process. Two global options:

- `--password-stdin`: the password is the first line of stdin and never passes through the environment (other processes of the same user can read another process's environment).
- `--json`: every report is one JSON object per line on stdout, the `event` field tells them apart, and no text for people is printed. A failed write of an ordinary progress event does not stop the process; a new vault's header is published only after the recovery key has been delivered and confirmed.

| Event | Fields | When |
|---|---|---|
| `stage` | `stage`: `checking`, `creating`, `importing`, `verifying`, `switching`, `mounting`, `comparing`, `cleaning`, `exporting` | protect / unprotect enters a stage |
| `progress` | `stage`, `done`, `total` (file counts) | After every import batch; every 100 files during verification and comparison |
| `note` | `kind`: `hard_links` (with `items`), `xattr`, `synced_location` | After the checks passed, for things the user should know |
| `recovery_key` | `key` | Before the new header is published (when `--recovery-key-out` is not given); the caller shows it to the user and, once confirmed, writes a line `confirm` to stdin; any other input stops the command (a rerun creates a new vault) |
| `mounted` / `unmounted` | `dir` | The mount is usable / the mount has ended and the write cache is committed |
| `protected` | `dir`, `empty` | protect finished (the plaintext is deleted); the process then keeps serving the mount |
| `unprotected` / `abandoned` | `dir` (+ `retained_vault` when a source vault was kept) | unprotect finished / an unfinished protect was abandoned |
| `cache` / `cache_discarded` | `dir`, `files`, `bytes` (the latter only `dir`, `files`) | `cache discard` reports the cache files and bytes it will delete / has deleted them |
| `folder` | `dir`, `stage` (registry stage name), `mounted`, `in_use` | One line per registered directory from `status`; `mounted` without `in_use` is a dead mount whose CrymoMount process is gone |
| `error` | `code`, `message`, `items` (an empty list when there is nothing to list) | A failure; the process then exits with status 1 |

`error.code`:

| code | Meaning |
|---|---|
| `wrong_password` | Wrong password |
| `unsupported_format` | The vault's format version is not supported |
| `vault_in_use` | The local state is held by another process |
| `in_use` | Programs have files open in the directory (`items` lists the programs) |
| `unsupported_items` | The directory holds items that cannot be imported (`items` lists the paths) |
| `name_clash` | Names in one directory differ only in Unicode normalisation form (`items` lists the paths in pairs) |
| `mismatch` | Copies or recorded identities disagree. Preserve both copies and inspect the differences before resuming |
| `check_incomplete` | The comparison after mounting did not finish: the mount is down, the backup and the registry entry remain; rerun protect to finish |
| `cache_mismatch` | The write cache and this device's receipts disagree (the cache or the device state was restored from a backup, or the cache is damaged): see the boundary item under "Write cache" and `cache discard` |
| `failed` | Anything else |

Exit status: 0 on success, 1 on any reported failure, 2 on a command-line usage error.

Subcommands:

- `status`: `in_use` probes the local state lock with a shared lock (`state_in_use`): a CrymoMount process has the vault open. Concurrent `status` runs do not count each other as holders, and the probe does not make a concurrent `unprotect` or `mount` fail with `vault_in_use`. A lock that cannot be checked counts as held.
- `unmount <dir> [--force]`: runs `umount` only on CrymoMount's own mount (`--force` adds `-f`); when the mount is busy it reports `in_use` with the programs using it; then it waits until the mount process has committed the write cache and released the vault (at most 120 s).
- `mount <dir>`: a dead mount found on the directory is forcibly unmounted first; a mount process that receives SIGTERM commits before it exits.
- `cache discard <dir> [--yes]`: the directory must be unmounted. It first reports the cache files and bytes it will delete (`cache` event); without `--yes` it asks for `yes` at the terminal (an error under `--json`, `--password-stdin` or without a terminal); then it locks the local state file, resets the device receipts to those of an empty cache, deletes the cache files and sends `cache_discarded`. Changes written through the mount that the vault does not have yet are lost with it.

## Authorization

CrymoMount provides encryption at rest: while locked, the disk, backups and cloud storage hold only ciphertext; once unlocked and mounted, every program of the same user can read the mounted directory, with the same reach it had over the original plaintext directory. Other users on the machine are refused by the uid check of "Access control".

Per-program authorization would require the identity of the calling process, which an NFS server does not receive (it sees only a uid). Even with it, debugging and code injection by programs of the same user, child processes started by an authorized program, and root would not be stopped.

## Testing constraints

- Program-level checks use the temporary test application `scripts/mount-harness.py`, which writes into the mount point of a temporary directory or a temporary vault, and verifies only by walking the mounted directory and comparing it with a manifest kept outside it; the script refuses the real `~/.claude` path. `make check-mount` (`scripts/check-mount.py`) runs it against a CrymoMount mount and exercises protect, mount and unprotect end to end; it is macOS only and not part of `make test`.
- `CRYMOMOUNT_TEST_AFTER_COMPARE` (`stop` or `hang`), `CRYMOMOUNT_TEST_STOP_AT_SWAPPED` and `CRYMOMOUNT_TEST_STOP_AT_RETIREMENT` (debug builds only) exist for `make check-mount` to inject interruptions; each only stops the flow before anything is deleted.
- Tests never touch the user's own directories or `~/.crymovault`; they use temporary directories and in-memory stores.
