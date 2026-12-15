# CrymoVault Format and Storage Contract

This document is the normative byte-level format of a CrymoVault vault and the contract the library expects from storage. **The code follows this document.** The design rationale, threat model and known limitations are in [DESIGN.md](DESIGN.md); the library API for integrators is in [INTEGRATION.md](INTEGRATION.md); the mount tool's architecture and contract are in [MOUNT.md](MOUNT.md); the frozen format vectors are described in [crates/crymovault/golden/README.md](../crates/crymovault/golden/README.md).

The only supported format is **format 1**: the header carries `format = 1`, content block headers carry version 1, and metadata envelopes carry version 1. A header with any other format number is rejected with `UnsupportedFormat(n)`.

## Notation

- `‖` is concatenation. All integers are big-endian; `u8`, `u16`, `u32`, `u64` are fixed-width integers.
- `HKDF(ikm, salt, info)` is HKDF-SHA256 with a 32-byte output.
- `XC20P(k, n, m, aad)` is XChaCha20-Poly1305 with a 24-byte nonce and a 16-byte tag.
- `ID` is 16 bytes. In object names an ID is written as lowercase Base32 without padding (26 characters).
- `stamp = {hlc: u64, device: 16 bytes}` is a hybrid-logical-clock timestamp (see the entry merge rules).
- CBOR is used only for the vault header, block manifests and local device state. Metadata records use the fixed binary encoding described under record encoding.

## Storage layout

```text
<vault root>/
  main.crymovault             # vault header (overwritable)
  main.crymovault.bak         # exists only while the header is being replaced: the previous header
  c/<slot ID>                 # writer bootstrap slots: exactly 4,096 bytes, two per writer, overwritten alternately
  o/<first 2 chars>/<ID>      # metadata pages: exactly 32,768 bytes, immutable
  b/<first 2 chars>/<ID>      # content blocks: one of 224 valid lengths (4 KiB to 8 MiB), immutable
  g/<generation, 16 hex>[…]   # reclamation control objects (marker, plan, deletion chunks, done), immutable
```

**Write discipline.** Apart from the header (and its `.bak` during replacement) and the writer slots, every object is created atomically, written once and never overwritten. Modifying a file means new segments in new blocks plus new metadata pages; content blocks are always written before the metadata that references them.

What the storage provider can observe: the number and kind of objects (header, slots, pages, blocks, control objects), the length class of every block (a file that occupies a block by itself therefore exposes its size class), the vault's total size, the number of writers (slot count / 2), request ranges, the timing of accesses and writes, and correlations between the objects an access touches. Names, hierarchy, node roles, references, the number of files and their individual sizes (files are packed together in blocks) and application timestamps are all inside ciphertext. The leakage budget is discussed in [DESIGN.md](DESIGN.md).

### Storage contract (`ObjectStore`)

| Method | Requirement |
|---|---|
| `get` / `get_range` | Whole read / range read. A range that runs past the end returns the remaining bytes; a range starting at the end returns empty. |
| `put` | Whole-object write; a reader sees either the complete new object or the old one. Creates intermediate directories. Rewriting the same path with the same bytes must succeed. Used only for the header, `.bak` and the slots. |
| `create_exclusive` | First publication of the header. Readers see either absence or the complete content. If the name is already taken, the existing object is kept, even when the bytes are identical, and `AlreadyExists` is returned. The backend must provide an atomic conditional create; the default implementation returns `ReadOnly`. |
| `create_immutable` | Atomic creation: an existing object with different bytes is never overwritten (`Unauthentic`); a retry with the same bytes succeeds; a strict prefix left by an interrupted attempt is completed by the retry (object IDs are allocated by a single serialized writer, so only that writer can have started the object). Emulating this with GET + PUT is forbidden; an adapter that cannot provide it must fail closed (`ReadOnly`) rather than fall back to an unconditional write. |
| `list` | Every object under a prefix, recursively (used for recovery and reclamation candidates). |
| `list_bounded(prefix, limit)` | A complete prefix listing; exceeding `limit` is an error, returning a truncated result is forbidden; the provider enforces the budget while listing and allocating. Unsupported adapters fail closed. |
| `delete` | Deleting a missing object counts as success. |
| `present` | Whether an object exists, without reading its body. An adapter that cannot answer without downloading the body fails closed (`ReadOnly`). |
| `barrier` | Makes everything written before durable, as far as the storage can promise; a remote store that is durable on return does nothing (the default is a no-op). Call sites: commit publication after all pages are created and after the slot is written; reclamation before the plan is written and before the done marker is written; header replacement after `.bak` is written and after the new header is written. |
| `consistent_listing` | Declares that a listing started after a write returned always shows that write: true for a directly connected service or a local directory no sync client fills; a synced folder must answer false (the default is false). |
| `get_page` / `scan_page` | Internal hooks: fetch a whole page by digest, for the local page cache (see the cache section); the defaults read the store directly. |

- A read of a missing object returns `NotFound(path)` whose payload is the **complete canonical path** the caller requested (reclamation uses it to tell whether the missing object is a canonical page or block). Network failures, timeouts and authorization failures return `Store` and must not be disguised as a missing object.
- A failure may mean "written but reported as an error"; the library is designed for that. It must never mean "reported success but not written".
- **Conformance suite.** `crymovault::conformance::check` (behind the `testkit` feature) checks, on an empty test location: `NotFound` with the full path; writing and reading back objects of two sizes; range reads (middle, past the end, at the end); first exclusive creation (a repeated creation keeps the original); immutable creation (same-byte retry, different bytes rejected without modification, strict prefix completed); whole-object replacement by `put`; recursive listing; bounded listing (complete within the limit, error without truncation beyond it); deletion and repeated deletion. Whole-object visibility, exactly one winner when two devices create the same object, and immediate listing consistency cannot be observed by a single client and must be verified by the integrator per storage backend. `MemStore` and `LocalStore` pass the suite in `make test`; four violations (truncating a large write, overwriting an immutable object, truncating a bounded listing, `NotFound` without the full path) each have a counterexample test.

## Keys

```text
root (32 random bytes, fixed for the life of the vault)
  K_content = HKDF(root, vault_id, "cmv/content")          derives block keys
  K_mac     = HKDF(root, vault_id, "cmv/mac")              header MAC
  K_object  = HKDF(root, vault_id, "cmv/metadata")         metadata pages
  K_slot    = HKDF(root, vault_id, "cmv/bootstrap")        writer bootstrap slots
  K_local   = HKDF(root, vault_id, "cmv/local-changes")    locally saved change sets, drafts and retired-version registry
  K_maint   = HKDF(root, vault_id, "cmv/maintenance")      reclamation control objects
```

- Derivation labels are fixed strings that never change with the format number.
- **No key rotation.** `root` is generated at creation and never changes; changing the password only re-wraps it. To retire a key that may have leaked, migrate the data to a new vault.
- **Block IDs.** Block IDs are random 128-bit values and every block key additionally carries a per-block random salt. A vault has no lifetime block budget: at 2^40 blocks the birthday bound on two blocks sharing an ID is below about 2^-49.

### Key slots

| Kind | KEK |
|---|---|
| `password` | `Argon2id(NFC(password), salt 16 bytes, m_kib, t, p)` → 32 bytes |
| `recovery` | `HKDF(recovery key 32 bytes, vault_id, "cmv/recovery")` |

- Slot content: `wrapped = XC20P(KEK, nonce, root, aad = vault_id ‖ slot_id)`, where `slot_id` is 8 random bytes. The wrapped ciphertext is exactly 48 bytes.
- Argon2id defaults: `m = 131072 KiB, t = 3, p = 1`. Tests use `m = 64 KiB, t = 1, p = 1`.
- **Resource limits** are checked before any KDF runs: header body at most 1 MiB; at most 8 slots; at most 2 password slots; each password slot's Argon2 parameters at most 512 MiB / t = 10 / p = 16; the sum of m × t over all password slots at most 512 MiB × 10; slot kind and presence of KDF parameters must agree; slot IDs must be unique.

## Vault header `main.crymovault`

The creator first generates the header, vault ID and recovery key in memory and checks the main and backup headers. After the caller has delivered the recovery key and locked the device state, first publication must go through `create_exclusive` to compete for the single entry point, followed by a durability barrier and the initial commit. If the header has landed but the first commit has not completed, the vault can be unlocked with the credentials delivered earlier and writing continues.

```text
magic "CMVAULT1" (8) ‖ u32 body_len ‖ body (CBOR) ‖ mac (32)
mac = HMAC-SHA256(K_mac, magic ‖ u32 body_len ‖ body)
```

| Offset | Length | Field |
|---|---:|---|
| `[0,8)` | 8 | ASCII `CMVAULT1` (the header layout's magic, independent of the format number) |
| `[8,12)` | 4 | CBOR body length L, u32 |
| `[12,12+L)` | L | body |
| `[12+L,44+L)` | 32 | MAC |

The body is a map with string keys, written in the order `format, vault_id, epoch, slots`:

| Field | Type | Meaning |
|---|---|---|
| `format` | u16 | 1 |
| `vault_id` | 16 bytes | |
| `epoch` | u64 | Header epoch: 1 at creation, incremented on every header replacement (overflow is `RequestTooLarge`). The device state remembers the highest epoch it unlocked, to detect an old header put back by storage. |
| `slots` | list | `{id, kind, kdf, nonce, wrapped}`; `kind` is the text `Password` or `Recovery`; `kdf = {m_kib, t, p, salt}` for password slots only, null for recovery slots |

CBOR rules: byte arrays are encoded as CBOR arrays of unsigned integers (the serde default), not as byte strings; exactly one complete value is accepted; duplicate keys are forbidden in any nested map; nesting is limited to 64 levels; unknown fields may be ignored, known fields must be valid; CBOR tags are rejected. Writers emit the shortest integer encodings and a deterministic field order.

- **Unlock.** Parse the CBOR first; if `format` ≠ 1, report `UnsupportedFormat(format)` before parsing the remaining fields. Then check the resource limits. Try each slot of the matching kind with the credential; once `root` is unwrapped, verify the MAC with a constant-time comparison, reporting `HeaderTampered` on mismatch. If no slot opens, report `WrongPassword`. When a vault is opened, a header whose MAC verifies but whose `epoch` is lower than the value recorded in the local device state is `RollbackDetected` (storage history put back the header from before a password change, together with the replaced password slot); a higher value is written to the device state before continuing. A first open without device state has nothing to compare against.
- **Fallback.** If the main header is missing or unparseable and `.bak` exists, `.bak` is used. `WrongPassword`, `UnsupportedFormat` and `HeaderTampered` do not fall back: a tampered main header must not be masked by the backup.
- **Header replacement** (password change). Read the current header; if it differs from the bytes this session authenticated, report `HeaderChanged`. Otherwise write it to `.bak`, write the new header, read it back and compare (`HeaderChanged` on difference), and finally delete `.bak` (leaving it would keep the old password slot). This is not a compare-and-swap: there is a window between the check and the write, and the read-back can only detect a concurrent write that landed before it. `root` does not change, so a race only decides which password slot remains. A failed read-back does not clean up `.bak` and must not be taken to mean the new header was not written.
- **Password change.** The password slot is rewritten with a new salt, `epoch` is incremented, `root` and the recovery key are unchanged. A session unlocked with the recovery key may set a new password directly.

## Content blocks `b/…`

### Block lengths

The set of valid block lengths is V = {N : N is a multiple of 4,096, 4,096 ≤ N ≤ 8,388,608, Padmé(N) = N, and the last sub-chunk's ciphertext is longer than 16 bytes}; it has 224 members. Padmé(L) rounds L up to a multiple of 2^(E−S) with E = ⌊log₂ L⌋ and S = ⌊log₂ E⌋ + 1.

| Block length range | Class spacing | Maximum rounding overhead |
|---|---|---|
| 4 to 64 KiB | 4 KiB | 4 KiB |
| 64 to 128 KiB | 4 KiB | 6.25% |
| 128 KiB to 8 MiB | 4 to 128 KiB (doubles with every doubling of length) | 3.125% |
| 8 MiB | full block | 0 |

Readers reject lengths outside V (`Corrupt`) and writers never produce them, so a length reveals nothing beyond its class.

### Layout

```text
block header (128 bytes, plaintext): magic "CMVK" ‖ u8 version=1 ‖ u8 alg ‖ u16 length (in 4 KiB units) ‖ 16-byte key salt ‖ 104 zero bytes
sub-chunks 0 … n−1: AEAD(block_key, nonce_i, plaintext, aad = complete 128-byte block header ‖ block ID)
```

| Offset | Length | Field |
|---|---:|---|
| `[0,4)` | 4 | ASCII `CMVK` |
| `[4,5)` | 1 | version = 1 |
| `[5,6)` | 1 | alg: AES-256-GCM = 1 (default for new blocks), ChaCha20-Poly1305 = 2 |
| `[6,8)` | 2 | block length N ÷ 4,096 (1 to 2,048) |
| `[8,24)` | 16 | block key salt (CSPRNG, or derived from an upload allocation) |
| `[24,128)` | 104 | zero |
| `[128+i×65535, …)` | 65,535 (shorter for the last sub-chunk) | ciphertext of sub-chunk i |

- Sub-chunk count n = ⌈(N − 128) / 65,535⌉; the last sub-chunk's ciphertext is N − 128 − (n − 1) × 65,535 bytes (the shortest in V is 3,968 bytes). Plaintext capacity C(N) = N − 128 − 16n. A full block has n = 128 and C = 8,386,432 (`CAPACITY`).
- `block_key = HKDF(K_content, block key salt, "cmv/block" ‖ block ID)`. Block ID and salt come from the CSPRNG together, or are derived together by an upload allocation's HMAC (see uploads). A reader takes the salt from the block header before authentication; if a sub-chunk fails to authenticate, the salt was wrong. **Invariant:** no code path may write new content under a block ID that has already been used; every block therefore has a distinct key and a nonce never repeats under one key. The salt is a second line of defence: should a block ID ever repeat by accident, the two blocks still have different keys and no nonce is reused under the same key.
- `nonce_i = u64 i ‖ u8 last ‖ 0x00 0x00 0x00`, where `last` is 1 only for i = n − 1, so a block truncated at a sub-chunk boundary cannot pass as a complete shorter block.
- Plaintext layout: `data ‖ zero padding ‖ block manifest ‖ u32 manifest length`. The padding sits between the data and the manifest and is encrypted together with the data.
- **Writers take the shortest length.** A block is sealed when it reaches full capacity; the last block of a write takes the shortest N in V that holds "data + manifest + 4-byte manifest length".
- **Reading.** Fetch the complete 128-byte block header first and require the magic, version, algorithm and block length to match the authenticated block reference in the metadata and the reserved bytes to be zero; then authenticate the requested sub-chunks. The block header is additional authenticated data of every sub-chunk, so altering the length makes every sub-chunk fail. The request range is computed from the length in the reference; if the store returns fewer bytes, report `Truncated`; a sub-chunk authentication failure is `Unauthentic`. During recovery the block header is used only to choose a candidate geometry and is trusted only after authentication.
- A range read authenticates only the complete sub-chunks it requests; truncation of an unread tail may go undetected. Reading a complete logical file, verifying a logical file's content, and authenticating a complete physical object are three different operations.

### Block manifest

Every block's plaintext ends with a CBOR array listing who owns each run of data in the block, so files can be rebuilt from blocks when metadata is lost (see recovery from blocks):

| Kind | Record |
|---|---|
| 0 file content | `[0, entry ID (bstr), full path at write time, version vector [[device ID (bstr), count], …], file size, offset in file, offset in block, length, write time ms]` |
| 2 complete layout | `[2, entry ID, path at write time, version vector, file size, [[block ID (bstr), offset in block, length], …], write time ms]` |
| 3 thumbnail | `[3, entry ID, version vector, thumbnail size, offset in thumbnail, offset in block, length, write time ms]`; carries no path and is skipped by recovery |

- Any other kind (including 1) is `Corrupt`. The array lengths of kinds 0 / 2 / 3 are 9 / 7 / 8.
- The manifest length is at most C(N) − 4; a reader authenticates the last sub-chunk first, then fetches the complete manifest by its length. A run's length is non-zero; block offset + length does not exceed `CAPACITY` (checked again against the C(N) of the containing block on read); file offset + length does not exceed the file size; the lengths of a layout's segments sum to the file size; a version vector may not repeat a device.
- **Reservation.** For every run it adds, the packer first reserves manifest space using the record length with every number at its widest; data is written only up to that reservation.
- **Complete layouts** are written into the last block of a partial edit, a streaming upload and a compaction that keeps some segments in place: the unchanged parts still live in old blocks, whose records cannot reconstruct the new version.
- The path is the one at write time; later renames and moves do not touch the block.

### Segments and packing

- A file's content is a sequence of **segments** `Segment {block: BlockRef {id, alg, units}, offset: u32, len: u32}` that concatenate to the file; `units` is the block length in 4 KiB units. The segment lengths must sum to the content size, otherwise `Corrupt` / `ContentMismatch`. A segment whose `units` is not in V, or whose offset + len exceeds that block's capacity, decodes as `Corrupt`.
- One write (the files of one `put_files_at` call, one partial edit, one streaming upload session, one compaction round) shares one packer, `BlockWriter`: content is written into the current block in order; when it fills, the block is sealed and uploaded and a new one opened. Large files span several blocks; small files and the tails of large files share blocks.
- When the writer hands back segments, the last block does not yet have its length (`units = 0`); `finish` returns the length of every block, and the caller fills them in via `Closed::place` before writing metadata. Encoding a segment with `units = 0` is an error, so it never reaches the vault.
- Full blocks are sealed and uploaded concurrently in the background (`VaultConfig::upload_parallelism`, default 4); `finish` waits for every upload. If the writer is dropped before finishing (failure or cancellation), queued blocks are not uploaded and in-flight uploads complete before the drop returns: after the call returns there is no background write.

## Metadata objects

### Envelope

An immutable metadata page `o/<first two Base32 chars>/<random ID>` is 32,768 bytes (`PAGE_SIZE`); a writer bootstrap slot `c/<random ID>` is 4,096 bytes (`SLOT_SIZE`). Both use the same envelope, with S being the respective size:

| Offset | Length | Field |
|---|---:|---|
| `[0,4)` | 4 | ASCII `CMVO` (envelope magic) |
| `[4,5)` | 1 | version = 1 |
| `[5,8)` | 3 | zero |
| `[8,32)` | 24 | XChaCha20-Poly1305 nonce |
| `[32,S)` | S − 32 | ciphertext (S − 48 bytes of plaintext + 16-byte tag) |

- Pages are 32 KiB; a slot holds a single head and stays at 4 KiB.
- Plaintext: `kind(u8) | payload_len(u32) | payload | zero padding`; the payload is at most S − 53 bytes (page 32,715; slot 4,043). `kind` is encrypted: 1 leaf, 2 branch, 3 commit, 5 slot (4 is reserved and unused). Non-zero padding, reserved bits and extra fields are forbidden.
- Keys: pages use `K_object`, slots use `K_slot`. AAD: `"cmv/object" or "cmv/slot" | vault_id(16) | object_id(16) | complete 32-byte page header`.
- Every new envelope uses a fresh random nonce; a retry reuses the ciphertext unchanged. `PageRef = object_id(16) | SHA-256(complete ciphertext page)(32)`; references come from an authenticated parent node or commit. A read issues one range request of at most S + 1 bytes, accepts exactly S bytes, then verifies the digest, the AEAD, the role and the fields.
- The ID and ciphertext are persisted before the first upload attempt; the same ID with different bytes is rejected. Names and plaintext digests play no part in object addressing.

### COW query index

A general byte-keyed B+tree; the vault's four indexes are described under the four roots of a commit. Keys are 1 to 288 bytes, values 0 to 1,024 bytes, packed into pages by encoded size; the tree height is at most 32.

- Leaf: `u16 count | repeated(u16 key_len | key | u16 value_len | value)`. Branch: `u8 level | u16 count | repeated(u16 max_key_len | max_key | PageRef | records(u64))`. Root: `IndexRoot = PageRef | level(u8) | records(u64)`; level 0 is a single leaf, the children of a level 1 branch are leaves. An empty tree is None; a non-empty root and every child have a count greater than zero.
- Counts are bounded by the smallest encoding: a leaf holds at most 6,542 items, a branch at most 554. When reading a node, the total `records` must equal the referenced count, the order must be strictly ascending, the maximum key must match the parent's boundary, and no key may cross the boundary.
- **Splitting.** Inserts and updates split on byte overflow and re-seal only the affected path. The split point is computed from the encoded length of each item alone; when the overflow comes from appending at the end (sequential writes) the left page is filled as far as possible and the rest goes right; otherwise the halves are balanced by bytes.
- **Rebalancing.** Deletion is a COW logical deletion that rebalances by bytes, merges adjacent children, removes empty nodes and collapses a single-child root; updating an existing key with a shorter value checks that child the same way and merges it with a neighbour when it drops below half a page. A separator key may grow after a deletion, so deletions also propagate every split child. Deleting a missing key returns the original root without allocating.
- **Drafts.** An edit first produces in-memory plaintext drafts updated in place; before commit, `Index::seal` encrypts the final tree once, leaf to root, and unreachable drafts are dropped. Drafts are not written to device state and a batch holding drafts cannot be published; sealing a draft reference that does not belong to the batch is `Corrupt`.
- **Batch budget.** A `Batch` holds at most 16 MiB of pages (512 pages); one commit may draft at most half of that (`COMMIT_BUDGET`, 256 pages). Pages pending publication are saved with the device state, at most 16 MiB, within a quarter of the 64 MiB state limit.
- **Diff** (`Index::diff`): expands level by level from the top; a page referenced on both sides is dropped without being read; the rest are merged into one round of parallel reads. The amount read is proportional to the difference and the number of round trips equals the tree height.
- **Prefetch** (`Index::prefetch`): given several trees and the keys to be visited in each, reads the path pages to those keys level by level in parallel.
- **Range paging** returns at most 1,000 items per call; a cursor is bound to an immutable root, the original half-open range and the last key; using it across roots or queries returns `StaleVersion`. Each call uses at most eight concurrent tasks over a shared queue and returns results in original order. A missing or unauthenticated page that the query needs fails the whole call; results with a missing subtree are never returned.

### Commits and the per-writer hash chain

- **Commit:** `writer(16) | seq(u64) | maintenance_generation(u64) | observed_hlc(u64) | u8 root_count | repeated(u8 present | optional IndexRoot) | u8 annex_len | annex`, with at most 16 roots. The annex is at most 255 bytes (the vault stores the committing writer's own member record there). The writer must not be the root ID, `seq` must be in 1 to 2^32.
- **Head:** every writer identity's head is `writer | slots | seq | commit | previous`: the newest commit and a reference to the one before it. The first commit has no predecessor; every later one must have one; the predecessor may neither be the root ID nor equal the commit itself. Each identity may make at most 2^32 commits; at the limit the device continues under a new identity.
- **Succession** is judged from the head bytes: when `old.seq + 1 == new.seq`, `new.previous` must equal `old.commit`; equal sequence numbers require identical heads; an older anchor is accepted only as long as the sequence number does not go backwards (history is not stored; the storage provider has no key and can only hide or replay, never forge a longer chain). A sequence number going backwards is `RollbackDetected`.

### Two slots and isolating discovery

- **Slot:** `writer(16) | slot0(16) | slot1(16) | seq(u64) | commit PageRef | prev(u8: 0 none / 1 present) | [prev PageRef]`, bound to the containing slot ID through the AAD. The two slot IDs must differ and neither may be the root ID. The first publication writes the same head to both slots; afterwards the slots are updated alternately. The two slots protect the previous state; they are not a majority vote.
- **Discovery:** `list_bounded("c/", 8192)` fetches the complete control listing; `o/` is not listed. A slot version is only a file directly under `c/` whose name starts with a canonical 26-character slot ID (a suffix appended by the provider, such as a sync conflict copy, needs no trust because the slot ID is bound in the AAD). Every other name (`.DS_Store`, `._*`, `@eaDir/`, `#recycle/`, anything in a subdirectory) is a foreign object: counted, never read. Every visible version is authenticated and checked for succession; a fork cannot be hidden by picking the highest sequence number.
- **Result** `View`: healthy heads, structured issues, the foreign-object count and `is_complete`. A missing pair, bad ciphertext, identity conflict, fork, rollback or missing commit isolates only the affected writer; healthy writers stay readable. All older anchors are kept; only healthy writers whose succession verified advance. The caller persists the full `anchors()` set and must not rebuild it from healthy heads. A failed or over-budget control listing, or invalid caller anchors, fails the whole call, and a failed call keeps the previous view and anchors. Discovery checks only the control chain (slots, commit pages) and tolerates missing index root pages; the chosen view's root pages are verified when the view is read.
- `is_complete` describes this discovery only; it is not a dependency audit, a membership verdict or a reclamation credential. Upper layers must display an incomplete state, must not treat absence as deletion and must not make destructive decisions from it.

### Durable publication

`WriterState` holds no keys and no plaintext: the identity, the latest head and the complete pending ciphertext intent.

1. `prepare` records every page ID and ciphertext in the device state first.
2. `publish` creates the immutable pages with at most 8 concurrent tasks and issues one `barrier` after all succeed (which also makes content blocks written before durable).
3. Re-check the shared slots, verify the commit and its succession, PUT the slot and read it back with a bounded read, issue another `barrier`, and finally persist completion.

- A write that landed but reported an error, a missing dependency, or a mid-way failure keeps the original intent, sequence number and bytes, which are resent unchanged on recovery. A failed state save stops the writer (`StateRequired`); the persisted state must be reloaded. On reopen every page of the pending intent is authenticated; a missing dependency does not prevent opening, and a full verification precedes publication.
- Shared slots have no compare-and-swap: copying the same writer state to two devices and using both is forbidden; a device that loses its state can only rejoin under a new identity.

## The vault

`crymovault::Vault`: created with `Vault::prepare_create` followed by `PreparedVault::publish`; opened with `Vault::unlock` (`Access::Read` or `Access::Write`). Device state is injected through `StateFile` (`FileState` or `MemoryState`); device settings through `VaultConfig`.

### The four roots of a commit

Every commit carries exactly four roots, in order: the **entry index, children index, content layout index, writers index**. A commit stores the complete merged state as its writer sees it (a materialized view): the first three hold the merged entries and their derivations; the writers index records the newest commit of every other writer this view has merged (its coverage set) together with their member records. The committer's own member record is in the annex, so a single-writer vault has no writers index to read.

### Entries and merge rules

| Field | Meaning |
|---|---|
| `id` | 16 bytes; the root directory is all zeros and is not stored as an entry. A new entry's ID = the HLC at creation (8 bytes, strictly increasing within a writer) ‖ 8 random bytes, so entries created together are adjacent in the index. The `stamp` of the entry's first place equals the HLC in its ID (`new_entry` obtains both at once); any later rename or move has a strictly larger stamp (except compaction's hidden entries). |
| `kind` | file / directory / symlink / fifo / socket / block device / character device, fixed at creation; only files have content versions |
| `place` | `{parent, name, stamp}`: parent directory ID, NFC-normalized name (1 to 255 bytes, no `/` or `\0`, not `.` or `..`), and the stamp of the last change of place |
| `created_ns` | creation time (nanoseconds; all times in records are nanoseconds); preserved across replacement, edits, renames and moves; omitted once the entry is deleted and has no content version (merge takes the maximum) |
| `contents` | files only: content versions none of which supersedes another, newest `stamp` first; each is `{versions, stamp, size, mtime_ns, origin, preview, thumbnail}`, with segments kept in the layout index. `preview` is what upload detected from these bytes (see previews); `thumbnail` is the thumbnail the application supplied and the segments holding it (see thumbnails); a layout-only version written by compaction copies both from its source (a thumbnail stored in a compacted block moves with it). `origin` appears only on a **layout-only version** written by compaction or thumbnail replacement: the version vector of the version whose bytes it carries unchanged (moving a layout-only version keeps its `origin`); its `stamp` takes the source's `hlc` and the compactor's device ID, so display time and version order do not change |
| `tombstone` | deletion record `{stamp, seen}`, where `seen` is the content version vector seen at deletion |
| `link` | symlinks only: the target, 1 to 1,024 bytes of UTF-8 without NUL, stored verbatim (not normalized, never followed by the library), written once at creation |
| `mode` | optional `{value, stamp}`: permission bits (≤ `0o7777`); when absent the consumer applies a default for the kind |
| `mtime` | optional `{value, stamp}`: an explicitly set modification time. Display: for a file, this value when its `stamp` is newer than the current content version, otherwise the content version's `mtime_ns`; for directories and other kinds, this value when present, otherwise `created_ns` |
| `atime` | optional `{value, stamp}`: an explicitly set access time; reading a file does not update it (`noatime` semantics). Display: this value when present, otherwise the displayed modification time |
| `owner` | optional `{(uid, gid), stamp}`; when absent the consumer uses the current user. Plain numbers across devices |
| `rdev` | block and character devices: `u64` device number, written once at creation |
| `alias_of` | hard links: the holder's ID, see hard links below |

- `hlc` = physical milliseconds `<< 16` ‖ a 16-bit logical counter; locally generated as `max(now << 16, largest seen hlc + 1)`. Every commit carries `observed_hlc` (the largest value observed and generated); a refresh folds the upper bound of the selected authenticated commits into local persistent state before merging and before any later local write, without scanning entries. A physical time beyond 48 bits of milliseconds or an exhausted logical counter is rejected with `RequestTooLarge`; the clock never wraps.
- `versions` is a version vector: how many times each writer has written content to this entry. A new content write takes the element-wise maximum of every version vector seen and increments its own element.
- Displayed `ctime` = the physical milliseconds (converted to nanoseconds) of the newest among the stamps of the place, `mode`, `mtime`, `atime`, `owner` and the current content version. `nlink`: directories 2; files 1 + the number of undeleted aliases pointing at their holder; other kinds 1.

**Merging** is an element-wise union (commutative, associative, idempotent):

- **Place:** the larger `place.stamp` wins (compare `hlc`, then the `device` bytes), taken together with `prior`. A concurrent rename loses one side's name, never data.
- **Content:** the versions of both sides are combined and those superseded by another version are removed. A supersedes B when their version vectors differ and `B.versions ≤ A.versions` element-wise; when the vectors are equal, when `A.stamp ≥ B.stamp`. Two copies with equal version vector and equal stamp are the same version and merge field by field: for preview and thumbnail, a present value beats an absent one; when both are present the larger encoded bytes win (two copies can differ only in these two fields: one of them had the value filled in after the original write). More than one remaining version means concurrent modification and all are kept. **Layout-only versions** are then pruned by one more rule: a layout-only version is removed when a remaining version V satisfies `origin ≤ V.versions`, that is V saw the same bytes and wrote on from them, or V is a layout-only version of another source whose source supersedes this one's source, or V has the same source and a larger `stamp`. Both steps are functions of the whole set, independent of merge order; compaction therefore never produces conflict copies.
- **Attributes:** `mode`, `mtime`, `atime` and `owner` each take the larger `stamp`, independently of one another; `link`, `rdev` and `alias_of` are written once by the creator, and if copies differ the larger byte string wins.
- **Deletion:** deletion records take the larger `stamp` and the element-wise maximum of `seen`; content versions covered by the deletion record (≤ `seen`) are removed. A file counts as deleted if and only if it has a deletion record and every content version is ≤ `seen` (deleting while a modification was unseen keeps the file: the modification wins). A layout-only version takes part in the comparison through its `origin` (`origin ≤ seen` also counts as covered), so compaction never brings back a deleted file. Directories, symlinks and special files are deleted as soon as they have a deletion record (see the display rules).
- **Upload allocation:** when two records carry the same allocation seed, the larger `blocks` wins; when the seeds differ, this record's allocation is kept; once a content version exists, the allocation is cleared.

**Hard links** (alias entries): one ordinary entry holds the content; every other name is an alias entry whose `alias_of` points at the holder, written once at creation and immutable.

- Only files can be linked, and only the current version of a file whose upload is complete (`Vault::link`, otherwise `InvalidName`). Linking an alias resolves to the holder first; the index holds no chains.
- An alias has no content versions, `upload`, `mode`, `mtime`, `atime` or `owner`; all are taken from the holder. Reads, writes, edits and attribute changes through an alias act on the holder.
- **Deleting the holder:** in the same commit, the holder's content versions and `mode` / `mtime` / `atime` / `owner` are copied to the undeleted alias with the smallest ID (writing it a layout record referencing the same blocks; no block is retired), the remaining aliases are repointed at it, and the holder receives a deletion record. Two devices deleting the same holder concurrently may each choose a different heir; after merging, both aliases hold the content (no data is lost; there is one extra file with the same content, see [DESIGN.md](DESIGN.md)).
- **Holder already deleted** (the commit did not finish, or it was deleted elsewhere and this device has not seen the content): the alias shows as a 0-byte file and reads fail; the next local write to it (upload replacing it, an edit or an attribute change) turns it into an ordinary entry.

### Record encoding

Big-endian, no optional encodings, no trailing bytes. Shape constraints are checked before encoding and after decoding.

**Entries** (key: `entry(16) | part(u8)`): the stored form is cut into 1,024-byte parts numbered consecutively from 0; every part but the last is exactly 1,024 bytes; at most 255 parts. The concatenation has three forms, selected by the first byte `form`:

- `form = 0`, full record:
  ```text
  kind(u8: 0 file / 1 directory / 2 symlink / 3 fifo / 4 socket / 5 block device / 6 character device)
  | parent(16) | name_len(u8) | name | place_hlc(u64) | place_device(16) | created_ns(u64)
  | link(u8) | [len(u16) | target]
  | rdev(u8) | [rdev(u64)]
  | mode(u8) | [mode(u16) | stamp_hlc | stamp_device]
  | mtime(u8) | [mtime_ns(u64) | stamp_hlc | stamp_device]
  | atime(u8) | [atime_ns(u64) | stamp_hlc | stamp_device]
  | owner(u8) | [uid(u32) | gid(u32) | stamp_hlc | stamp_device]
  | content_count(u8) | repeated(versions | stamp_hlc(u64) | stamp_device(16) | size(u64) | mtime_ns(u64) | origin(u8) | [versions] | preview(u8) | [preview] | thumbnail(u8) | [thumbnail])
  | tombstone(u8) | [stamp_hlc | stamp_device | seen_versions]
  | prior(u8) | [prior_parent(16) | name_len(u8) | name]
  | shown(u8) | [shown_parent(16)]
  | upload(u8) | [seed(16) | blocks(u32)]
  | alias(u8) | [holder(16)]
  ```
  `versions = count(u16) | repeated(device(16) | count(u64))`, devices strictly ascending, counts greater than zero. Shape constraints: content versions only on files; every version's vector is non-empty; the first version is the current one; `link` if and only if the entry is a symlink; `rdev` if and only if it is a device; `mode` ≤ `0o7777`; `upload` only on a file without content versions, with `blocks` greater than zero; an alias only on a file, without content, `upload`, `mode`, `mtime`, `atime` or `owner`, and never pointing at itself or the root. `prior` is the parent directory and name before the most recent move; `shown` is the directory this view lists the entry under (derived; not merged).
- `form = 1`, conflict-copy alias: `entry(16)`; a conflict copy's ID points at the entry it displays; it may not point at the root or itself.
- `form = 2`, compact form of a deleted entry: `kind(u8) | tombstone_hlc(u64) | tombstone_device(16) | seen(versions)`. It decodes to a record without a name, with the minimum place stamp (hlc 0, device all zeros) and every other field empty, so under the merge rules above merging it with a full record yields the other side's fields plus the combined deletion record, and merging it with another compact form stays compact, in any order. Only records exactly equal to such a decoding are written in this form. When it is written is described under tombstone compaction.

**Children** (key: `parent(16) | name | 0x00 | entry(16)`, at most 288 bytes):

```text
kind(u8: 0 file / 1 directory / 2 file being uploaded / 3 symlink / 4 fifo / 5 socket / 6 block device / 7 character device / 8 alias)
| size(u64) | mtime_ns(u64) | created_ns(u64) | stamp_hlc(u64) | stamp_device(16) | mode(u16)
| atime(u8) | [atime_ns(u64)] | owner(u8) | [uid(u32) | gid(u32)] | rdev(u64) | [holder(16), aliases only]
```

- `mode` of `0xFFFF` means not set; any other value is ≤ `0o7777`. `rdev` is 0 for non-devices. A symlink's `size` is the byte length of its target (`lstat` semantics). `mtime_ns` is the displayed time.
- An alias's size, times, permission bits and owner are placeholders; a reader looks up the holder's record through `holder` (a change of the holder's content does not require rewriting the alias's child value). A conflict copy carries the entry's `mode`, `atime` and `owner`.
- Only displayed entries are listed, under their `shown` directory; the children of one directory form a key range ordered by name bytes.
- Reserved key ranges: under the parent ID of all `0xFF`, the range named `rejected` registers entries whose move was rejected. Under the parent ID of all `0xFD` is the **alias index**: key `0xFD…(16) | Base32 of the holder ID | 0x00 | alias ID`, value = the alias's child value; written when the alias is displayed and removed when it has a deletion record; used to compute `nlink` and to find the heir when a holder is deleted. The parent ID of all `0xFE` is the parent of compaction's entries being uploaded, listed under no directory.

**Content layout** (key: `entry(16) | version(16) | chunk(u32)`, where version = the first 16 bytes of `SHA-256("cmv/version" ‖ entry ‖ for each element of the version vector: device(16) ‖ count(u64))`): a list of segments, each `block_id(16) | alg(u8) | units(u16) | offset(u32) | len(u32)` (27 bytes), at most 37 per record; chunks numbered consecutively from 0; the segment lengths sum to the content size. Every content version of an entry (including conflict versions) has a layout; a zero-byte file has no layout record in the index (a change set records it as a layout of length 0).

**Writers index** (key: `writer(16)`, excluding the committer itself): `seq(u64) | commit PageRef(48) | member`.

**Member record:** `label_len(u8) | label | retired_at(u64) | eventual_at(u64)`; the label is UTF-8, at most 64 bytes, may be empty. `eventual_at` is the sequence number of the identity's newest commit published through storage that does not declare `consistent_listing`, 0 when it has published none; the committing writer sets it in its annex record, and copies merge by taking the larger value. A member **writes late** while it is active and `eventual_at` is not below the sequence number the coverage set holds for it: its newest commit known went through such storage, so its next one may show up late. `retired_at` is 0 for an active identity; otherwise it is the sequence number of that identity's newest commit at the moment the user retired it (see retiring under writers and members). A commit's own annex record always has `retired_at = 0`.

### Views and merging

- A view V is covered by V′ when V′'s coverage set (or V′ itself) holds V's writer at a sequence number ≥ V's. Reads consider only the uncovered **maximal views**; normally there is exactly one and it is read directly.
- With several maximal views, one is taken as the base and the others are merged in one at a time: diff the entry indexes, merge differing entries field by field, copy the layouts of added versions from the other view's layout index and remove the layouts of pruned versions, then update the children, conflict-copy aliases and `shown` incrementally. Only after all of a view's differences are merged is its coverage set folded in by maximum.
- **Members:** members merge by union. A label is written once and the larger value wins if copies differ. `retired_at` takes the larger value of the two copies; then, if the merged coverage set holds that writer at a sequence number greater than `retired_at`, the identity has written since it was retired and `retired_at` becomes 0 (revival). Revival is decided from the coverage set alone, so every device reaches the same result in any merge order.
- **Base view:** when the writer's own view is maximal it must be the base (its next commit replaces its previous view and must contain it completely); otherwise the maximal view with the most coverage (largest sum of sequence numbers, ties broken by the smallest writer ID). A read-only device performs the same merge in memory, so readers and writers see the same result.
- **Publishing in batches:** when the number of unsealed pages during a merge reaches `COMMIT_BUDGET`, the part merged so far is published as a commit before continuing; a partial commit does not add the other view to its coverage set.
- **View selection and the reclamation plan:** when the newest known reclamation plan `P` (generation `G`) exists, a writer's newest commit whose generation is below `G` and whose sequence number is above the head `P` records (or that `P` does not know) is unsafe; the head recorded in `P` is used instead, and that writer republishes its changes. Readers and the reclaimer apply the same rule.

### Display rules

- A file is displayed unless deleted. A directory is displayed unless deleted; a deleted directory is still displayed while it has displayed children (content put into it or modified concurrently makes it reappear).
- An entry is listed under its parent directory; if the parent record is missing (which does not happen in a consistent vault), it hangs under that ID and is unreachable.
- **Cycles:** when the parent chain returns to the entry itself, the move in the cycle with the newest place stamp (ties broken by the largest ID) is rejected: the entry returns to its `prior` parent; if `prior` is also inside its own subtree (or absent), it goes to the root directory. Only the parent is rolled back, not the name.
- **Same name:** among displayed entries with the same key name in one directory, a completed file or directory precedes an entry being uploaded; next, the one with the newest place stamp (ties broken by the smallest ID) keeps the plain name. The others are displayed as `name (conflict <device that placed it>)`; if the group has more than one loser from the same device, each is marked with its entry ID instead. The displayed name depends only on the same-name group, not on paging or read order.
- **Conflict copies:** every non-current content version of a file is listed in the same directory as `name (conflict <device that wrote the version>)` (the stem is truncated at a character boundary with the extension preserved so the total is ≤ 255 bytes); it can be read, renamed, moved, deleted and edited.
- **Settling:** before renaming, moving, deleting, overwriting, editing or setting attributes on a file with conflicts or one of its copies, the conflict is settled: the original entry keeps the current version with a version vector that covers every seen version; every other version becomes a new entry (named as its copy, keeping its creation time). The operation then acts on the entry that represents the target.

### Writes

- **Commit budget:** the number of drafts is the number of commit pages; uploads, deletions and merges proceed item by item and publish before continuing once the drafts reach `COMMIT_BUDGET` (256 pages). Every commit becomes visible as a whole. Writes never delete physical objects; see maintenance for reclamation.
- **Directories** `Vault::mkdirs`: creates a batch of directories in order; later ones may be placed inside directories created earlier in the same call (the parent given as `DirParent::Made(position)`). All names are validated first: a taken name or a name repeated within the call is `AlreadyExists`, a reference to a position not yet created is `NotFound`, both returned before anything is published. `mkdir` is the single-item form.
- **Move** `Vault::rename`: a directory cannot be moved into itself or a descendant; an existing entry of the target name returns `AlreadyExists`.
- **Replacing rename** `Vault::replace`: when the target name is taken, deleting the occupant (the item of the same-name group that keeps the plain name) and the move happen in the **same commit**, so no view ever sees the name missing. A file or symlink may only replace a file or symlink, a directory only an empty directory, otherwise `InvalidName`; a replaced file with conflict versions is settled first and the other versions remain as copies.
- **Deletion** `Vault::remove_many`: a directory is deleted with everything below it; items are combined into as few commits as the budget allows, children before parents, so an interruption leaves only part of a subtree, which can be continued after reopening; entries that no longer exist are skipped. Files inside a deleted subtree are deleted with all versions; when only one displayed version of a conflicting file is selected, the file is settled first and the selected one deleted (in a separate commit); when all displayed versions are selected, the whole entry is deleted. `remove` is the single-item form (an error if the entry does not exist). The root directory cannot be deleted. Deletions and the occupant removed by a replacing rename go through the same function: a file with surviving hard links hands its content to the heir, otherwise the departing content versions are registered (see manual reclamation on synced directories).
- **Attributes** `Vault::set_attrs`: the only interface for setting permission bits, modification time, access time (nanoseconds) and owner; a batch of entries is combined into as few commits as the budget allows; a conflict copy is settled first, a hard link acts on its holder.
- **Other kinds:** `Vault::symlink` creates a symlink and `read_link` reads it (`open_file` fails on it); `Vault::mknod` creates fifos, sockets, block devices and character devices (`rdev` is meaningful only for devices); `Vault::link` creates a hard link.
- **Commit confirmation:** after publishing, `g/` is listed once; if a reclamation generation newer than this commit's base exists, the change set stays unconfirmed and the device refreshes immediately and republishes on the view the plan keeps (if the plan is not yet written, this waits for the next refresh).

### Uploads

Principle: leftover data must be visible and deletable. `Vault::put_files_at(Vec<(parent, Upload)>)` shares one packer across directories (`put_files` is the single-directory special case, `put_file` the single-file one); within one call a name may appear only once per directory, otherwise `AlreadyExists` and nothing is written. Files are uploaded in groups of at most 1,000 files and 128 directories (every directory's children require editing at least one page, and the registration must fit in one batch), each group in three steps:

1. **Registration:** generate one allocation `Allocation {seed: 16 random bytes, blocks}` for the group, `blocks = ⌈total bytes / (CAPACITY/2)⌉ + file count + 1` (a block closes only when its data and manifest fill it: data closes at most one block per half capacity, and manifest records at most one per file); create one entry being uploaded, carrying the allocation, per file (also when replacing an existing file: the registration is a separate entry); publish. No block is written before the registration commit is confirmed. If registration coincides with a reclamation whose plan is not yet written, it stops with `StaleVersion` (no block written, the incomplete entries visible) and the caller retries.
2. **Writing blocks:** block i takes `HMAC-SHA256(seed, "cmv/allocation" | i(u32))`: the first 16 bytes are the block ID, the last 16 bytes the block key salt (a block resumed after an interruption is byte-identical and passes immutable creation); exceeding the allocation fails. A sealed block is published through `ObjectStore::create_immutable`; an existing object with different content returns an error and is kept.
3. **Completion:** a new file receives its content in its registered entry and the allocation is cleared; a replacement writes the content into the original file and deletes the registered entry. The new content's version vector covers the versions seen at registration: versions other devices wrote after registration remain as conflict copies. If the registered entry has been deleted meanwhile (cancelled on another device), that file's content is not written. The change set records which record completed which registered entry, and a re-merge skips the same way.

- **Claiming a name** (shared by `put_files_at` and `begin_upload`): the upload goes to the file displayed under that name (a hard link to its holder; a conflicting file is settled first); a name occupied by a directory, symlink or special file is `AlreadyExists`; all incomplete registrations of the same name are kept. Independent uploads may coexist on the same writer, so path and writer alone cannot identify which upload to withdraw.
- **Resumable uploads:** the caller persists an encrypted `UploadTicket` before publishing. The ticket binds the vault, writer, registration ID, parent directory and name, and the reserved content stamp; a replacement additionally binds the addressed entry, the hard-link holder and the base versions. After the writer has refreshed and reconciled pending commits, every registration and target is checked. Completion is confirmed only when the matching registration and content stamp can both be verified. A vanished target, a changed place or version, a changed writer or incomplete discovery return an error and keep the local pending data.
- **Taking over a registration:** when `retry_upload` finds a registered but unfinished attempt, it generates a new registration ID and records the previous one. The new ticket is synced locally first; then one metadata commit withdraws the previous registration and creates the new one. Every actual write uses a fresh random allocation; a single registration's seed never changes. A new file's completed ID is the last registration ID; replacing an existing file keeps the holder's ID. Batch completion is bounded by the page budget, so after a failed call some files of the group may already be complete.
- **Previews:** `put_files_at` and streaming uploads probe every file while writing blocks, and the completion commit writes the result into the new content version (see previews).
- **Thumbnails:** `Upload.thumbnail` is validated and cleaned before registration (an invalid one is rejected with `InvalidRange` and nothing is written); its bytes are packed into the same group of blocks directly after the file content; the allocation counts file count plus thumbnail count and total bytes including thumbnails. A streaming upload uses `UploadSession::finish_with_thumbnail`, which writes the thumbnail after the complete layout.
- **With attributes:** `Upload.attrs` (`UploadAttrs`: mode, mtime, atime, owner; `None` keeps the default) is written into the entry record by the completion commit, for new files and replacements alike; an out-of-range mode is `InvalidRange`. Streaming uploads carry no attributes.
- **Streaming upload:** `Vault::begin_upload(parent, name, size_hint)` registers once (one entry being uploaded, allocation sized from `size_hint`) and returns an `UploadSession`; `write` packs bytes into blocks, `finish` completes in one commit (the last block's manifest carries the complete layout), `cancel` deletes the registered entry. The session does not borrow the vault; the integrator keeps it next to the vault. **The allocation only grows:** before a write that may run past the published block count, an allocation with the same `seed` and a larger `blocks` (at least the number needed and at least double the previous count) is published in a separate commit; block IDs derive from the seed and index, so growing never reuses an ID. The manifest's run records take the file size known at write time (the larger of `size_hint` and the bytes written so far), so every block of a file that grows past its estimate remains recoverable from blocks.
- **Entries being uploaded:** `Listing.incomplete = true`; they can be renamed, moved and deleted; reading or editing returns `UploadIncomplete`.
- **Cancellation and interruption:** when the caller cancels with `Cancelled`, this registration and the still incomplete entries are deleted immediately and the blocks already written are freed by the next reclamation. An upload stopped for any other reason (data source error, lost connection, process abort) leaves the incomplete entry visible, to be deleted by the user by ID or explicitly taken over by a caller holding that upload's ticket. A data source shorter than the declared length is `Store`, not a cancellation.
- **Progress and cancellation interface:** the library provides no callbacks. Data comes from the caller's `Read` (which must be `Send`); the amount read is the progress. To cancel, let it return `std::io::Error::other(crymovault::Cancelled)`.

### Partial edits

`Vault::edit(node, base, splices)`; usage for integrators is in [INTEGRATION.md](INTEGRATION.md).

- **The only operation is replacing a range** `Splice {start, end, len, data}`: replace the file's `[start, end)` with `len` bytes. Append: `start = end = size`; insert: `start = end`; delete: `len = 0`; overwrite: `end − start = len`. Several splices use coordinates of the **file before the edit**, ascending by start and non-overlapping (equal starts in the order given); violating this or running past the end is `InvalidRange` and nothing is written; if every splice is a no-op nothing is written.
- **Version check:** `base` is the content version read when the offsets were computed (`Vault::content_version`); if it is not the current version, `StaleVersion` is returned and nothing is written.
- **Pure deletion** (no new bytes): one commit and no block; the new version's segments are the old ones with the deleted ranges cut out. No complete layout is written, so if all metadata is lost, recovery returns to the version before the deletion.
- **With new bytes:** the three upload steps apply. Registration: an entry being uploaded, carrying an allocation for the new bytes, is created in the target's directory under the target's name (published together with the settling of any conflict); blocks are written; completion gives the target a new version (version vector = element-wise maximum of the seen versions, this writer incremented) and deletes the registered entry. Stopping midway leaves a visible, deletable incomplete entry while the file keeps its old version; cancellation leaves no entry.
  - **Splicing:** while each run of new bytes is written, every block reserves manifest room for the new version's complete layout (old segment count + two cuts per splice + the runs of new bytes), and the layout is attached to the last block's manifest. The old segment list is cut from the last splice backwards and the new segments spliced in; adjacent segments that are contiguous in the same block are merged. The allocation is `Allocation::for_upload(number of splices with new bytes, number of new bytes)`.
  - **Whole rewrite:** when the layout's maximum length exceeds a quarter of `CAPACITY`, or the edited file would have more than 16 pieces averaging at most 1 MiB each, the whole file is written into new blocks as the sequence "unchanged ranges (read 4 MiB at a time) + new bytes"; the whole file then has run records and no complete layout is needed. The allocation is `Allocation::for_upload(number of writes, new size)`.
- The new version's segments must sum to the new size, otherwise `Corrupt` and no commit. Every write produces at least one block (the shortest is 4 KiB); clients with many small changes should batch them.
- **Reclamation protection:** the new blocks are protected by the registered allocation before they are written; the unchanged old blocks are protected by the views that still reference them. If the old version is deleted on another device before completion and reclamation has already removed its blocks, the re-merge uses the plan's block deletion index as evidence to drop this version (the deletion came first) and the file stays deleted.

### Writers and members

Users do not register devices or declare them lost; member records and identity changes are handled by the software. An identity has one piece of lifecycle state, set by the user: it may be **retired** once its changes are merged, which takes it out of the reclamation consent (see consent) and nothing else. It is a member as long as some view covers it, retired or not. The reclamation protocol depends on no device's cooperation.

- **Access:** with `Access::Write` the device writes under its own writer identity; its first commit is published at creation or on the device's first write. `Access::Read` creates no writer identity and publishes nothing.
- **Joining:** an identity's first commit is its registration; its annex carries its member record (`DeviceState::set_label`, at most 64 bytes). Opening read-only, or opening for writing without ever writing, does not register. Members merge as described under views and merging.
- **Retiring:** `Vault::retire_writer(writer)` marks another identity as retired in one commit: the writers index record of that identity gets `retired_at` = the sequence number the current coverage set holds for it. The call refuses this device's own identity (`InvalidName`), an identity the view does not hold (`NotFound`), a read-only session (`ReadOnly`), and an identity whose head on storage at the last discovery is newer than the coverage set (`StaleVersion`: refresh and repeat, so that nothing it wrote is left unmerged). Retiring is a judgement about the device, not about the data: the identity's bootstrap slots and the pages the protected set keeps for every head stay, and its entries and content versions are ordinary data of the view. A retired identity that publishes again (the device was not gone after all) is revived by the member merge rule above, and the user may retire it again after merging its changes.
- **Opening:** first recover this device's unfinished publication, then discover the control area; after a successful discovery the trusted anchors advance, and a failed merge keeps the previous view. A commit this device published that storage does not yet show is used directly from the locally recorded head.
- **Refresh is not re-entrant:** `refresh` is a single-level loop of discover → select view → merge → publish, at most 4 rounds. If, during publication, the identity is found to have been continued elsewhere, or this device itself wrote a reclamation plan, the loop restarts from discovery; no convergence after 4 rounds is `StaleVersion`.
- **Change sets:** the local changes carried by each commit (the complete records of changed entries and the segments of content versions this device created) are encrypted into the device state before the commit is prepared, tagged "writer + seq", and cleared after confirmation. Encoding: `count(u32) | repeated(entry(16) | len(u32) | entry stored form | made(u8) | repeated(version index(u8) | len(u32) | segments)) | completion_count(u32) | repeated(entry(16) | incomplete(16)) | created_count(u32) | repeated(entry(16))`. `made` lists explicitly which versions have a complete layout (a zero-byte file is a layout of length 0); replay does not infer this from non-empty segments. `created` lists the entries the changes created (each must have a record in the set); every other record changes an entry that was in the view already. A change set references no old index page on storage and can be merged onto any view. On open or refresh, unfinished publication is recovered first, then saved change sets are checked for publication; unpublished ones are re-merged after the merge and published; records already present in the view are not counted again.
- **Switching identity:** when storage holds a head of this identity that the device state does not know (restored from a backup, or the state copied to another device), or discovery reports the identity unreadable (fork, damaged or missing slot), the device writes under a new identity from then on and re-merges and republishes its change set on the newest view. **Self-healing:** a pending intent whose publication fails while discovery reports this identity's slot missing or damaged also switches identity. When two copies of one state run at once, the race window before publication cannot be closed on storage without atomic compare: the later publisher notices in its pre-check or read-back and resends its change set under a new identity; if both cross at exactly the same time the fork is isolated and both switch identity.
- **Isolation:** a view that cannot be read (writers index undecryptable, own member record missing) is isolated as `DiscoveryFailure::ViewRejected`; the other views are read as usual.
- **Stale views:** when the view a session holds has been reclaimed, reads and writes return `StaleVersion` (the missing object is a canonical page or block); the integrator refreshes and retries.
- **Interface:** `Vault::members()` reports identity, label, newest known sequence number, whether it is this device's identity and whether it is retired, for diagnostics, provenance hints and the retiring decision. Removing a vault from a device only requires discarding its device state; retiring its identity afterwards is optional.

### Activity

`Vault::activity(limit) -> ActivityReport`: the time of each writer identity's most recent change, and the last change of each of the most recent `limit` entries, ordered by HLC newest first. Everything is derived from the stamps entries already carry (`activity.rs`); nothing is logged and no object is added. The cost is one traversal of the entry index and the children index, comparable to listing every directory; it is called only when the user looks and the result is not cached.

An entry's last change is the item below with the largest stamp; on equal stamps content precedes place and place precedes attributes (attributes uploaded with content share its stamp):

| Source | `Change` |
|---|---|
| Deletion record (entry counts as deleted) | `Deleted` |
| Newest content version, version vector total 1 | `Added` |
| Newest content version, version vector total greater than 1 | `Modified` |
| Place, stamp equal to the HLC in the ID | `Added` |
| Place, newer stamp | `Moved` |
| Newest of permission bits, modification time, access time, owner | `Attributes` |

- **Excluded:** entries not displayed (hidden, or in a deleted directory) unless deleted themselves; file entries that never had content and are not hard links (a deletion record with an empty `seen`: a registered entry created and deleted when replacing a file, or a withdrawn upload).
- **Writer attribution:** the device ID in the stamp is the writer identity. A layout-only version keeps its source's HLC with the compactor as device, so `Added` / `Modified` is decided from the source's version vector alone and `writer` is empty.
- **Name and place:** a displayed entry uses its listed name (with a conflict mark when applicable) and the path of its directory; a deleted full record uses its last name and parent, with an empty directory when the parent is no longer displayed; the compact form has no name.
- **Writers** `WriterActivity`: identity, label, whether it is this device, whether it is retired, newest known sequence number, the time of its newest change still traceable in the vault (the maximum stamp over places, non-compaction content versions, deletion records and attributes; empty when everything has been superseded), and the number of entries whose last change is its own.
- `complete` mirrors discovery's `is_complete`: an incomplete report may miss changes and the integrator must say so.

## Maintenance

Maintenance has these paths; none relaxes the deletion conditions of reclamation:

| Path | Entry point | Storage requirement | What it deletes |
|---|---|---|---|
| Reclamation (with compaction) | `maintain` / `maintain_if_due` / `maintain_with_consent` | `consistent_listing` | Pages and blocks no view references; low-fill blocks are compacted into new blocks first |
| Manual reclamation on synced directories | `reclaim_retired` | any (designed for synced directories) | Whole blocks this device itself retired that the current view no longer references |
| Delayed reclamation | `sweep` / `optimize` | any | Pages and blocks no view and no active member's newest view needs, one grace period after they were first seen so |
| Removing deletion records | `purge_deletions` | `consistent_listing` | The records of deleted entries shown nowhere, and with them the pages and blocks only they kept |
| Tombstone compaction | `compact_deletions` | any | No objects; only shrinks the records of deleted entries |

### Trigger

`Vault::maintain_if_due()` is the policy entry point every integrator shares: the device state keeps four counters, and when any reaches its `VaultConfig` threshold one `maintain(true)` runs; otherwise nothing happens and storage is not touched. Nothing runs either when the store's listing is not consistent. Call sites: `cmvlt` after a successful write command; the mount tool as described in [MOUNT.md](MOUNT.md).

| Counter | Incremented by | `VaultConfig` field | Default |
|---|---|---|---|
| pages | metadata pages written by this device's commits | `maintain_after_pages` | 64 (about 2 MiB) |
| retired | content versions this device removed from entries | `maintain_after_retired` | 1 |
| solo blocks | blocks left by this device's writes that are shorter than 8 MiB and hold exactly one complete file | `maintain_after_solo_blocks` | 8 |
| solo bytes | data bytes in those blocks | `maintain_after_solo_bytes` | 1 MiB |

- **Reset:** only when this run made a new generation's plan from the current view, reclaimed successfully (`Reclaimed`) and left nothing to compact: pages and retired go to zero; the two solo counters are set to the solo blocks remaining in the view (0 when the remainder reaches the threshold but cannot be compacted). Completing a previous generation, `Incomplete`, `Reclaiming`, or blocks still awaiting compaction do not reset.
- The counters are only a "time to look" heuristic, not a fact about storage; losing them merely delays a run.
- **Deletion in batches:** `VaultConfig::reclaim_batch_objects` (default 0, unlimited) caps the objects one call deletes: at the cap the call returns `Reclaiming`, writes no done marker and resets no counter; the next call continues deleting the same generation (progress is in memory only; after a crash deletion starts over and already deleted objects are skipped quickly). Integrators that hold a lock while maintaining use it to bound the length of a round (the mount tool sets 4,000).

### Consent

Reclamation runs automatically when this device holds the vault's only **active** writer identity. When the view holds other active writer identities, reclamation (including compaction) and manual reclamation on synced directories require the user's confirmation. Readers register no identity and do not count as writers; a retired identity does not count either, until it is revived by writing again.

- `maintain(true)` and `maintain_if_due()` return `NeedsConsent` when other active writers exist: nothing is compacted, no marker written, nothing deleted. When due, `maintain_if_due` returns this result without running discovery (it reads only `g/<G>.done` once to check for an unfinished generation) and does not reset the counters. The audit `maintain(false)` runs as usual.
- **Confirmation:** `Vault::reclaim_consent()` returns every active writer identity in the current view other than this device with its newest known sequence number (`ReclaimConsent`); the integrator obtains it while showing the user `Vault::activity`. After refreshing, `maintain_with_consent(&consent)` continues only if the writer set and sequence numbers in the consent **exactly** match the current view, otherwise it returns `NeedsConsent` (a writer wrote after the user looked, a new writer joined, or a retired one was revived). Text form (`to_token` / `from_token`): `<writer Base32>:<seq>` joined by commas, or `none` when there are no other writers.
- **An announced generation** is completed as usual: a generation whose marker and plan are written but whose deletions are unfinished is continued by `maintain(true)` / `maintain_if_due` on any writable device without consent.
- Consent is only the user's judgement that "the other devices are done"; the plans, announcements, protected sets and evidence below are not relaxed by it and do not rely on it for safety.

### Reclamation

`Vault::maintain(reclaim)` (`false` audits only); implemented in `maintenance.rs`. It deletes only objects no view references and moves no data; low-fill blocks are rewritten by the same round's compaction first.

- **Preconditions:** no other writers, or valid consent; the store declares `consistent_listing`, otherwise `Unsupported` is returned (data is safe, space is not freed). `Unsupported` is also returned while a member writes late (see the member record): no plan can speak for a commit that shows up after it, so space is reclaimed with a delay instead. A device that itself wrote that way and now reaches the vault through complete listings publishes one commit first, which clears its own mark. A generation already planned is finished in any case. No plan is made (`Incomplete`) when the current view is incomplete, discovery reported problems, or a writer known to the anchors or to the previous plan cannot be found on storage. Discovery for planning uses this device's trusted anchors and the heads recorded by the previous plan.
- **Result** `MaintenanceStatus`: `Unsupported`, `Incomplete`, `Audited`, `Reclaimed`, `Reclaiming`, `NeedsConsent`. The report also carries the generation, the objects and bytes the plan reclaims, the number deleted by this call, and the blocks and bytes compacted.
- **Control objects** (`g/`, each created once, first creator wins): encrypted under `K_maint` as `nonce(24) | ciphertext`, AAD = `"cmv/maintenance" | vault_id | path`.

  | Path | Plaintext |
  |---|---|
  | `g/<G as 16 hex digits>` marker | `G(u64)`. One creator per generation, so reclamation is serialized |
  | `g/<G>.<plan ID>.d<i as 8 hex digits>` deletion chunk | `count(u32) | repeated(kind(u8: 0 metadata page / 1 content block) | id(16))`, at most 50,000 per chunk |
  | `g/<G>.plan` plan | `G(u64) | plan ID(16) | count(u32) | repeated(writer(16) | seq(u64) | commit PageRef(48)) (writers ascending) | chunks(u32) | objects(u64) | bytes(u64) | reclaimed_present(u8) | [IndexRoot] | purged(u64) | origin_present(u8) | [4 × (root_present(u8) | [IndexRoot]): entries, children, layout, writers] | absorbed_count(u32) | repeated(writer(16) | seq(u64)) (writers ascending)` |
  | `g/<G>.done` done | `G(u64)`. After reclamation completes, control objects older than `G` are deleted |

- **Planning:** create the marker → list every canonical-path object under `o/` and `b/` as candidates (foreign objects and non-UTF-8 names are never touched) → rediscover every writer with the anchors → compute the protected set → candidates outside the protected set form the deletion list. The chunks and the deletion index are written first, one `barrier`, then the plan last.
- **Protected set:** every writer's newest head's commit page, the four index root pages and every page of its writers index, retired identities included (discovery reads every head before any view is known); every selected view's commit page, root pages and writers index; every index page of every maximal view, every block their layouts reference, the blocks holding content versions' thumbnails, and the allocation blocks of their undeleted entries being uploaded; every reachable page of the previous plan's deletion index. A plan with an origin protects the origin as its only view, in place of the selected and maximal views. Old commit pages are not protected.
- **Lineage:** besides the heads it keeps, a plan says what became of the views older than its generation. `purged` is the newest generation whose plan removed deletion records (this one included; 0 when none has; never above `G`). `origin`, when present, is a whole view: the entries, children and layout roots of everything merged when the plan was made, and a writers index holding a record for every member (the planner's own included) with the commit of it the origin holds. A plan with an origin keeps no head, and its `purged` equals `G`; decoding rejects anything else. `absorbed` lists the writers whose commits up to `seq` are in an origin of this plan or an earlier one; no absorbed writer is also a kept head.
- **Selection under a plan:** a head whose commit names a generation ≥ `G`, or that is at or before the head the plan keeps for its writer, is read. Otherwise a head at or before its writer's absorbed `seq` is not read at all (everything in it is in the views of generation `G`), and its writer's saved change set counts as landed. Any other head is set aside: the plan's kept head of that writer is read in its place, or nothing, and the writer publishes its changes again. Under a plan with an origin, the origin is one more view: every view of generation ≥ `G` includes it (a commit names generation `G` only when its view was read under plan `G`: a device that knows a newer plan than its view was read under refreshes before publishing, `StaleVersion`), and it is maximal only while no such commit exists.
- **A plan after an origin:** a plan without an origin keeps the heads read under the plan before it and carries that plan's `purged` and its absorbed writers that are not among the new heads. It is not made while the origin is still maximal: the generation's own run publishes a commit on the origin before it deletes anything, and a run that stopped before that is finished first.
- **Announcement:** readers learn the generation from commits (`maintenance_generation`) and read the plan once, only when the generation changes, caching it in device state. Before deleting, the reclaimer checks whether storage holds a commit with generation ≥ `G` and publishes one on the view the plan keeps if not; "this device knows the plan" is no substitute.
- **The writers' handshake:** see commit confirmation under writes. When the marker exists but the plan is not yet written, a writable device with consistent listing and a problem-free discovery makes the plan for that generation itself and restarts its refresh; other devices wait.
- **Deletion evidence:** the plan's `reclaimed` is a general COW index keyed by the block IDs this generation authorizes for deletion (16 bytes) with empty values, sealed and uploaded in drafts of at most half a `Batch`; absent when the generation deletes no block. It covers this generation only: a plan inherits nothing from the plan before it, and decoding rejects an index that names more blocks than the plan deletes objects. Once the plan is published, the record tells a device one generation behind which of its blocks are gone, without waiting for physical deletion. The index registers no metadata pages; generation cleanup does not delete pages reachable from the newest plan's root, and the pages of older plans' indexes are reclaimed like ordinary metadata.
- **Block evidence on re-merge:** a change set is tagged with the generation it was made in (`generation`; a change set that absorbs an earlier unconfirmed one keeps the lower of the two). It is re-merged without asking storage whether a block still exists (absence is not deletion). When the newest generation is at most one above the tag, the newest plan's index is the whole evidence: a version this device created is dropped only when the index lists one of its blocks, and a missing or damaged evidence page fails the re-merge and keeps the change set; it must not be taken as "not deleted". After a re-merge the change set carries the newest generation.
- **Drafts:** when the newest generation is more than one above the tag, the evidence for the generations between is gone, so no content version this device created with blocks is published from that change set: an entry keeps the versions the vault has (a new file whose registration is still there stays incomplete), a thumbnail is left out, and the other changes (names, moves, deletions, attributes, registrations) are re-merged as usual. The versions held back are moved into the device state's `drafts` before the change set is replaced: each as a copy of its entry's record holding only that version and its segments. A version whose upload was cancelled elsewhere is not kept. Drafts are never merged into a view and never published; `Vault::save_status()` reports, from the device state alone, `pending` (a commit saved here and not on storage), `unconfirmed` (a change set not yet confirmed) and the number of `drafts`. `Vault::drafts()` lists them (ID = the version's node ID, entry, name, size, modification time), `Vault::open_draft(id)` reads one through the ordinary authenticated block reads (a reclaimed block is `StaleVersion`), and `Vault::discard_drafts(ids)` forgets them. Drafts that would push the device state over its size limit are not kept.
- **A pending commit** whose pages have been reclaimed is discarded (its sequence number is not consumed) and the change set is republished.
- **Control-area resource budget:** every control object is read with a bounded `get_range(0, limit + 1)` and an over-limit object returns `RequestTooLarge` before authentication. Ciphertext limit = plaintext limit + 40 bytes; plaintext limits: marker / done 8; plan `351 + 8192 × 96`; deletion chunk `4 + 50000 × 17`. A plan holds at most 8,192 kept heads, 8,192 absorbed writers and 1,024 chunks; the object count and chunk count must satisfy the ceiling relation; decoding rejects invalid kinds, trailing data and over-limit counts. The `g/` handshake and cleanup use `list_bounded("g/", 16384)`, which includes foreign objects; exceeding the limit fails completely without truncation.
- **Residue:** the reclaimer's own announcing commit supersedes a few pages of its previous commit, which are left for the next reclamation; over repeated rounds the object count stays bounded.

### Compaction

`maintain(true)` compacts low-fill blocks before making the plan; once the compaction commit is published the old blocks are unreferenced and the same round's plan deletes them. An audit only reports the blocks and bytes it would compact; delayed-mode compaction is available through `optimize`.

- **Candidates:** two classes among the blocks referenced by the current view's layout index and thumbnails (a thumbnail's bytes count as live bytes of its content version):
  1. **Sparse blocks:** (live bytes + live segment count × 256) is below `compact_below_percent` of the block's own capacity C(N) (default 50%; 0 disables compaction). The 256 bytes estimate one manifest record per segment, since the manifest is rewritten with the data; at 50% every round writes at most half of what it frees, so compaction never amplifies storage.
  2. **Solo blocks:** shorter than 8 MiB, referenced by exactly one content version, and that version lives in this one block (a complete file written on its own). When the view holds `maintain_after_solo_blocks` of them or `maintain_after_solo_bytes` bytes in them, all become candidates.

  Both classes are taken together, fewest live bytes first. Blocks referenced by a version that cannot be rewritten (entry not displayed, deleted, not a file, being uploaded) are skipped.
- **Per-round limits:** output `compact_batch_blocks` blocks (default 4); at most 1,000 content versions (one registration commit, the same limit as an upload group); fewer than two candidates means no compaction.
- **Operation** follows the upload protocol: one registration (one entry being uploaded per affected content version, with the reserved parent ID of all `0xFE`, listed under no directory; reclamation protects its allocation as usual); the segments in candidate blocks are packed into new blocks while segments in other blocks are referenced unchanged (a version that keeps segments gets its complete layout in the last new block's manifest); one completion: every version receives a layout-only version (identical bytes, `origin` = the source's version vector or the source's own `origin`, `stamp` = the source's `hlc` + the compactor's device, `mtime_ns` and preview copied; a thumbnail in a candidate block is rewritten into a new block, otherwise referenced unchanged).
- **Concurrency:** if another device edits or deletes the file at the same time, its operation wins under the merge rules and the compacted version disappears with its new blocks in the next reclamation round.
- **Interruption:** the compactor generates this round's entry IDs and saves them in device state before registering; after an interruption the next round withdraws them first, so no forgotten entry being uploaded holds blocks.

### Manual reclamation on synced directories

`maintain` deletes nothing on a synced directory. This manual path reclaims only whole blocks occupied by content versions this device itself retired and that the current view no longer references.

- **Precondition:** only one device writes and reclaims, this device holds the complete current metadata, and every other device has finished syncing. This is the caller's declaration (`RetiredReclaim::DeleteAsOnlyWriter`, `cmvlt reclaim --retired --single-writer`); the library cannot prove it from a listing and does not relax strongly consistent reclamation because of it. When the view holds other writer identities, `DeleteAsOnlyWriter` returns `NeedsConsent` and deletes no block; `Vault::reclaim_retired_with_consent(&consent)` (`cmvlt reclaim --retired --consent <token>`) is required, with the same rules as consent above. An incomplete view or unrecoverable pending changes delete no block in that round. Not exposed through an integrating application's user interface.
- **Registration:** only when `VaultConfig::register_retired` is on (default off; `cmvlt` turns it on) and the store's listing is not consistent. When a local write makes a content version already in an entry's `contents` leave (deletion, replacement, partial edit, conflict-copy deletion, recursive directory deletion; one registration point), its layout is read and verified before being unstaged and recorded with block IDs deduplicated; empty versions are not recorded. Records are keyed by entry ID + version vector; repeated registrations merge; no file name is recorded. The records are written in the **same** state save as the commit's change set, and the commit is published only after the save succeeds; one operation saves once. If the save would exceed the 64 MiB state limit, none of this operation's records are made (the unrecorded counter grows by their number), the logical change proceeds, and no half registry is left.
- **Not registered:** allocations of uploads in progress, cancelled uploads, layouts unstaged while merging other writers, and versions that left before the registration mechanism was on.
- **Clearing:** after `maintain(true)` completes a reclamation, records of versions that have left the view are cleared; their blocks are then reclaimed by `maintain`.
- **Eligible:** after a refresh, a version becomes a deletion candidate only once the published view no longer holds it in the entry's `contents`; while it is still there it is not deleted, no matter how long it waits. A record is not bound to a commit; after an identity switch a deletion published by the new identity counts the same.
- **Deletion:** candidates minus the live blocks reported by `Reach::view` (the layout blocks and thumbnail blocks of live content versions in every maximal view, including conflict versions, plus the allocation blocks of entries being uploaded). Only canonical whole `b/` objects are deleted; nothing is truncated, modified or reused as a block ID. Every reclamation refreshes and rebuilds the protected set anew.
- **Progress:** every candidate block is `Pending` or `DeleteStarted`. A `Pending` block whose `present` is false is kept (absence does not prove the cloud copy is gone); `DeleteStarted` is written to device state before deletion begins. A failed deletion keeps the block and ends the round. After reopening with `DeleteStarted`, the protected set is rebuilt first: a block referenced again returns to `Pending`; one still unreferenced whose `present` is false counts as done without counting its bytes. Blocks already listed by a strongly consistent plan's block deletion index (`deleted_among`) are removed from the queue without counting bytes.
- **Interface:** `Vault::reclaim_retired(RetiredReclaim::Audit | DeleteAsOnlyWriter)` and `Vault::reclaim_retired_with_consent(&consent)` return a `RetiredReclaimReport`: `status` (`Incomplete` / `Audited` / `Reclaimed` / `NeedsConsent`; never `Unsupported`) and `u64` counts `registered`, `unrecorded`, `unconfirmed`, `protected_blocks`, `absent_blocks`, `reclaimable_blocks`, `reclaimable_bytes`, `deleted_blocks`, `deleted_bytes` (a block in several records is counted once). `Vault::retired_report()` reads the registry counts only, without discovery or deletion. No cloud object is added and no cloud layout changed.
- **Limits:** a deleted block can no longer be recovered from block manifests; whether the cloud quota is released is up to the sync client. A modification another device made offline that references these blocks is outside this path's guarantees; a sync client may deliver the block deletion before the deletion record to a read-only device, which then briefly sees the old entry but cannot read its content (`StaleVersion`, gone after a refresh).

### Removing deletion records

`Vault::purge_deletions(consent)` is a reclamation whose plan carries an origin without the records of the deleted entries that are shown nowhere: those not displayed, a directory only when the children index holds nothing under it. A deleted upload registration is one of them (its allocation keeps no block once deleted). Their records and the layouts of the versions they still held leave the entries and layout indexes; the pages and blocks only they referenced are deleted by the same plan. `MaintenanceReport::purged` counts the records. Requires `consistent_listing` and the same consent as reclamation.

- **Order:** refresh, consent, compaction, marker; then a second refresh, so the view holds every commit confirmed before the marker (a commit published after the marker is not confirmed to its writer). Only if that refresh is complete, leaves no unconfirmed change set and still stands under the generation known before, the records are removed from a copy of the view, the pages are sealed and uploaded in batches of at most half a `Batch`, a writers index of every member is built, and the plan is written with the origin. Otherwise the generation gets a plan without one. The uploaded pages are ordinary candidates until a plan names them.
- **Why it is safe:** deletion records exist so that an older view, merged later, cannot bring the entry back. Under a plan with an origin no older view is merged: each is absorbed (not read) or set aside (republished from a change set). What remains is change sets that were never published.
- **Change sets from before a purge:** when the plan's `purged` is above a change set's `generation`, a record for an entry the view does not hold is applied only if the change set created that entry and every directory above it that the view lacks is itself created by the change set; reserved parent IDs count as present. Any other such record is dropped: the entry was deleted, and the deletion stands. Content versions made here for a dropped record are kept as drafts, unless the plan's deletion index lists one of their blocks.
- **Another device's plan:** a device that finds the marker without a plan may write the plan itself (the writers' handshake); that plan has no origin. `purge_deletions` then finishes that generation and, if purgeable records remain, runs one more generation of its own under the same consent.
- **Limits:** a device state restored from a backup taken before the purge replays its change set under the same rule. A device that modified an entry while offline and returns after the entry was deleted and purged loses the modification from the vault (content stays readable as a draft while its blocks exist).

### Delayed reclamation

`Vault::sweep(delete)` reclaims without a plan, on any storage: it is the reclamation of vaults on storage without complete listings and of vaults in which a member writes late. No control object is written and no view is replaced.

- **Unneeded objects:** list every canonical-path object under `o/` and `b/` first, then discover every writer; the run stops with `Incomplete` if discovery is incomplete or its heads have changed since refresh. Kept: what discovery reads of every head; every page and block of every view readers merge (as in the protected set of a plan); every page and block of the newest view of every active member, maximal or not, including one the latest plan set aside or absorbed; the allocation blocks of undeleted uploads; the latest plan's origin and deletion index. Every other listed object is unneeded.
- **Marks:** the device state's `sweep` holds the unneeded objects by the time this device first saw them so: an array of `{seen_ms, pages, blocks}`, the IDs as byte strings of 16 bytes each, ascending. An object that is needed at a later run leaves the marks; a mark dated after the device's clock counts from now. At most 1,000,000 objects are marked; the rest wait for a later run.
- **Deleting:** with `delete`, an object unneeded now whose mark is at least `VaultConfig::sweep_grace_ms` old (7 days by default) is deleted; while another device writes to the vault the period is never less than 24 hours, whatever the configuration says. The marks are saved before the first deletion, and `reclaim_batch_objects` bounds one call (`Reclaiming` when more is due). With a positive grace period an object is deleted only when two runs of one device, a grace period apart on that device's clock, both found it unneeded, and every run between did too.
- **Publishing first:** a deleting run on a device whose view holds more than its newest commit (views it merged, or another writer's view) publishes that view first, so its own newest view does not keep what it replaced.
- **Why the grace period:** a device builds a commit on pages of the view it last read, and on such storage the commit may become visible long after. The grace period must exceed that delay: the time a sync client may hold a commit back. Blocks are covered separately: an upload's allocation is published and confirmed before its first block is written.
- **Fresh views:** the writer keeps its side of that bound. The device state's `view_ms` is the time discovery began for the view used by a pending publication. On storage without complete listings a view read more than 12 hours ago (or dated after the device's clock) is read again before a write, and no commit is published on it (`StaleVersion`; the caller refreshes and retries). A commit prepared on such a view and not yet published is dropped at the next refresh and made again from the unconfirmed change set. A commit therefore refers to pages that were needed at most 12 hours before it left the device, half the shortest grace period.
- **Limit:** a device whose commit, once written, takes longer than the grace period to arrive (a sync client that holds it back that long) may publish a view that refers to deleted pages. Other devices then report that writer as unreadable (`ViewRejected`) and go on with the remaining views; any changes still unconfirmed on the writer can be rebased from its state.
- **Result** `SweepReport`: `status` (`Incomplete`, `Audited`, `Reclaimed`, `Reclaiming`), `waiting` / `waiting_bytes`, `due` / `due_bytes`, `deleted` / `deleted_bytes`, `next_due_ms`.

### One entry point

`Vault::optimize(options)` is what a clean-up command calls on any storage, and `Vault::reclaims_with_delay()` tells which of the two it will be. Where space is reclaimed at once it runs `maintain(true)` with the consent in `options` (and `purge_deletions` when `options.purge`). Otherwise it compacts blocks (only when this device is the sole active writer or the consent matches) and runs `sweep(true)`; `options.purge` is ignored there. `Vault::optimize_if_due()` is the policy entry point: `maintain_if_due()` where space is reclaimed at once; elsewhere it runs only with `VaultConfig::sweep_automatically` (off by default), when the page or retired counter reached its threshold or a mark has come due. A deleting sweep resets those two counters.

### Moving to a new vault

`crymovault::migrate::migrate(source, target, options, progress)` copies what the source shows into another vault through the public interface of both: directories, files (64 files or 256 MiB per upload call, so small files share blocks), conflict copies as the files they are listed as, symbolic links, special files and hard links, with permission bits, owners, modification and access times and thumbnails. Creation times are the target's own. Deleted entries, replaced versions, deletion records and the member list are not copied, which is what makes it the way to shed them on storage where they cannot be removed in place.

- **Resuming:** directories are merged. Completed files match by size and modification time, symbolic links by target, hard links by holder, and device nodes by device number. Conflicting destinations return `AlreadyExists`. An unfinished destination upload can be replaced. Both vault views must be complete.
- **Verification:** with `MigrateOptions::verify` every copied or already present file is read back from the target and compared with the source by SHA-256 (`ContentMismatch`).
- **Report** `MigrationReport`: `directories`, `files`, `bytes`, `links`, `hard_links`, `already_there`, `incomplete` (unfinished uploads of the source, and hard links to them, are left out), `verified`. Command line: `cmvlt migrate --to <DIR>`.

### Tombstone compaction

When an entry is deleted, its record stays in the entry index with its deletion record, blocking late old views from resurrecting the file. `Vault::compact_deletions()` replaces the full record of a deleted entry with the compact form (`form = 2`, see record encoding): the name, place, times, attributes, content versions, `prior`, `shown` and `upload` leave the vault.

- **Conditions:** discovery after refresh is complete (otherwise `DeletionCompaction::Incomplete`); the view holds no writer identity other than this device (otherwise `OtherWriters {writers}` and nothing changes). Per entry: it counts as deleted, is not displayed (no `shown`) and has no upload allocation; a directory additionally must have no children in the children index.
- **Why single-writer only:** another writer may still hold the full record and bring back a concurrent modification that resurrects the entry, and whether each device still has the compacted-away place would make the displayed result differ between devices. Compaction preserves the deletion mark; block reclamation and existing backups are managed separately.
- Commits are batched by the commit budget; returns `Compacted {entries, commits}`; old pages are reclaimed as usual. Requires neither `consistent_listing` nor consent.
- `Vault::deletions()` reports read-only statistics: `deleted` (entries counting as deleted), `compact` (already in compact form), `compactable` (full records compactable now), `compactable_bytes` / `compacted_bytes` (their encoded bytes now and after compaction), `other_writers`. Command line: `cmvlt deletions [compact]`.

## Cache

| Tier | Content | Limit | Eviction |
|---|---|---|---|
| In-memory page cache | ciphertext of immutable `o/` objects | 16 MiB (512 pages) per open vault | least recently used |
| Decoded node cache (`index::NODE_CACHE`) | decoded metadata nodes, keyed by page reference (ID + digest) | 1,024 nodes | least recently used |
| Local page cache (`VaultConfig::page_cache`) | `o/` page ciphertext, across sessions | 64 MiB (2,048 pages) per vault | least recently used |

- Immutable objects are written once and never overwritten, so cache entries never expire; every read is still authenticated against the referencing digest. Draft pages are taken from the batch's drafts. The header, bootstrap slots, content blocks and reclamation control objects enter no cache tier, so every unlock finds the newest commits on storage and a cache hit can only be a page those commits still reference.
- **Local page cache:** `page_cache` names a directory dedicated to this vault (default `None`, unused; `cmvlt` places it next to the state file as `<state file>.pages/`). One file per page, named by page ID, byte-identical to the storage object; written as a temporary `.tmp-<random>` file plus rename without fsync; leftover temporary files are removed when the directory is opened. Eviction order is established from file modification times at open and follows this run's access order afterwards. Pages read and pages written by this device both enter the cache.
- **Reads:** the single entry point for page reads, `Context::read`, goes through `ObjectStore::get_page(path, digest)` and consults memory, the local directory and storage in that order. A local copy is used only when it is 32,768 bytes long and the SHA-256 of the whole page equals the referenced digest; otherwise the copy is deleted and the page read from storage. A page read from storage enters the cache only when its digest matches. Authentication is still done by the AEAD.
- **Full walks do not populate:** reclamation and compaction walk the whole view (`Index::walk_map`) through `ObjectStore::scan_page`: memory and local copies are used but their eviction order is untouched; pages read from storage enter no tier; decoded nodes do not enter the node cache. Leaf records are decoded on the worker threads reading leaves (at most 8); entries spanning leaves are stitched in key order on the main thread before decoding.
- **With reclamation:** pages this device deletes during reclamation are removed from the local cache at the same time; pages deleted by other devices stay until evicted. Page IDs are never reused and write protection comes from reclamation generations, not from old pages being unreadable. A session that does not refresh for a long time may keep listing a consistent old snapshot and only get `StaleVersion` when it reads a deleted block or refreshes.
- When the directory is unusable (not a directory, not writable, disk full), only the memory cache is used and reads and writes proceed as usual.

## Local device state

`DeviceState` (CBOR, ≤ 64 MiB, unknown fields rejected):

| Field | Content |
|---|---|
| `schema` | layout number of this record, currently 1; a larger value (a file written by a newer build) is rejected as a whole rather than read field by field |
| `vault` | vault ID |
| `header_epoch` | the highest header epoch unlocked, see the vault header |
| `anchors` | the trusted anchor set; advances only after a complete successful discovery |
| `writer` | writer state: identity, newest head, pending ciphertext intent |
| `hlc` | the hybrid logical clock |
| `label` | the device name (written into the member record on joining) |
| `changes` | the unconfirmed change set: `{writer, seq, generation, sealed}`, where `generation` is the maintenance generation the changes were made in and `sealed` is a CBOR byte string of any length |
| `drafts` | content versions made here that were held back from publication (byte string; see reclamation) |
| `sweep` | objects seen unneeded by a delayed reclamation, by first sighting |
| `view_ms` | discovery start time for the view a publication was prepared on, in device-clock milliseconds |
| `plan` | the newest known reclamation plan |
| `retired` | the registry of content versions that left entries (byte string) |
| `maintain` | the four maintenance trigger counters |
| `compacting` | the entry IDs of this identity's possibly unfinished compaction or thumbnail round, being uploaded |
| `mount_receipts` | optional pair of 32-byte receipts of the mount tool's local write cache; equal in the stable state, the old and new value during a replacement (see [MOUNT.md](MOUNT.md)) |

- **Holds no keys and no plaintext metadata.** The change set is encrypted under `K_local` with XC20P as `nonce(24) | ciphertext`, AAD = `"cmv/local-changes" | vault_id | writer | seq`. Drafts are a change set in the same encoding under the same key, AAD = `"cmv/drafts" | vault_id`. The retired-version registry uses the same key with its own AAD `"cmv/retired" | vault_id`: plaintext CBOR `{schema = 1, unrecorded count, record array}`, each record holding an entry ID, a version vector, deduplicated block IDs with progress (`Pending` / `DeleteStarted`); unknown fields, duplicate (entry, version vector) pairs, duplicate block IDs and invalid progress values are rejected; no file names. Missing fields open as empty values.
- `FileState::open(path)` takes an OS file lock (`<path>.lock`, a sidecar that is never deleted) so that only one process opens a given state: `lock_state` takes an exclusive lock, waiting at most 200 ms before reporting `StateInUse`; `state_in_use` probes with a momentary shared lock without creating the file, and probes do not count as holders. Writes are atomic (temporary file + file sync + rename + parent directory sync).
- A device must not copy its state to several paths and write them independently. Losing the state loses only this device's pending changes and registry; it does not authorize scanning or guessing block ownership.

## Reading files

`Vault::open_file` returns a `FileReader` (`Read + Seek`, `read_at`); `Vault::open_read_only_file` returns a `ReadOnlyFile` with authentication information and a download plan, for application integration:

- The version is fixed at open: later refreshes and edits do not change the handle; a handle holds no lease against reclamation, so a reclaimed object may return `NotFound`.
- `read_at(offset, len)`: at most `MAX_READ_SIZE` = 8 MiB per call; a larger request returns `RequestTooLarge` before touching storage (even at EOF); at or beyond EOF it returns empty; near the end it returns short data; a zero-length read returns empty. `verify` checks every segment of the logical file and does not promise authentication of a physical object's unused tail.
- `info()`: `FileInfo {node, size, mtime_ms, created_ms, version, algorithms, object_count, ciphertext_bytes}`, with no content I/O and no name. `version = SHA-256("cmv/read-plan\0" ‖ vault_id ‖ node ‖ size:u64 ‖ segment_count:u64 ‖ segments)`, each segment `block_id ‖ alg:u8 ‖ units:u16 ‖ offset:u32 ‖ len:u32`; it identifies the content layout bound to the vault and node and is not a plaintext hash.
- `read_plan()`: `objects` sorted by path, each with path, size (the block length from the reference) and the union of `ByteRange`s (including the 128-byte block header and the complete sub-chunks each segment covers, the last sub-chunk at its actual length, overlapping and adjacent ranges merged); an empty file has no objects. `mappings` has one item per segment (logical_start, len, path, object_size, block_offset); `cached_plaintext_ranges` accepts only whole-segment coverage as evidence. `objects_for(start, len)` gives the ciphertext needed for the logical range `[start, start + len)`: each object's block header and the complete sub-chunks the range touches (merged), so a parser can fetch the ranges a preview names in one concurrent round before starting. A cached object does not mean it authenticated; `verify` is still required after the download completes.
- On lock, the caller releases the vault, every handle and any plaintext buffers it holds; the core never writes plaintext to disk and does not retain the password or recovery key passed in.

## Previews

Implemented in `preview.rs`. The optional `preview` field of a content version holds what a reader can know without reading the whole file: which byte ranges a parser starts from, the duration, the pixel dimensions. It is inferred from the bytes only; no media is decoded.

```text
preview = format(u8) | duration(u8) | [ms(u64)] | pixels(u8) | [width(u32) | height(u32)]
        | count(u8) | repeated(role(u8) | offset(u64) | len(u64))
```

| format | Recognition (leading bytes) | Recorded |
|---|---|---|
| 1 ISO BMFF | bytes 4 to 8 are `ftyp` | duration (`mvhd` within the first 64 KiB of `moov`, `duration × 1000 ÷ timescale`; not recorded when all ones means unknown); role 1 the `moov` box, role 2 the top-level `meta` box (box header included) |
| 2 ZIP | `PK\x03\x04` or `PK\x05\x06` | role 3 the central directory; role 4 the end record to the end of file (from the ZIP64 end record on, for ZIP64) |
| 3 PDF | `%PDF-` | role 5 the last cross-reference section to the end of file |
| 4 JPEG | `FF D8 FF` | pixel dimensions (the first frame header SOF0 to SOF15, excluding C4, C8, CC; as stored, EXIF orientation not applied) |
| 5 PNG | the signature followed by a 13-byte IHDR | pixel dimensions |

- **Shape constraints** (checked before encoding and after decoding): at least one item; duration only for format 1; pixel dimensions only for 4 and 5 with width and height greater than zero; at most 5 ranges with strictly ascending roles belonging to the format, `len > 0` and `offset + len ≤` the content size. An unknown format, role or flag byte is `Corrupt`.
- **Recorded only when the structure verifies end to end**, otherwise nothing is recorded; an absent preview is always valid and readers fall back to prefetching the head and tail.
  - BMFF: top-level boxes are contiguous and end exactly at the end of file (a box of size 0 may only be the last and may not be `moov` / `meta`); a box's length is at least its header; at most one `moov` and one `meta`; at most 4,096 steps.
  - ZIP: search backwards from the end for an end record and take the last one whose comment ends exactly at the end of file and that passes these checks: single disk; when a field overflows, a ZIP64 locator immediately precedes it and the ZIP64 end record it points to lies within the retained tail and immediately precedes the locator; the central directory immediately precedes the end record (or the ZIP64 end record). Archives with prepended data (self-extracting) are not recorded.
  - PDF: the file ends with `%%EOF` (followed only by whitespace), preceded by `startxref` and a decimal offset; the offset lies within the retained tail and before `startxref`, and points at an `xref` table or an `n g obj` object. Linearized files (whose tail offset points at the first-page cross-reference table near the start) are therefore not recorded.
  - JPEG: not recorded when SOS or EOI is met before a frame header, or the frame header's height is 0 (given by DNL).
- **Probing:** the probe requests one range at a time and only moves forward (rereading at most 128 bytes), requesting the tail (the last 128 KiB) last; the upload data stream and random reads of a stored version share the same logic and produce the same result. ZIP and PDF retain the tail during upload; the other formats drop data once recognized.
- **When present:** on versions written by `put_files_at` and streaming uploads; a layout-only version from compaction copies its source's. Versions written by partial edits have none. `Vault::refresh_preview(node)` probes a version without a preview and publishes the result (one commit changing only this version's `preview`); if the version has no thumbnail and the file carries one, it is set in the same commit (see thumbnails); nothing is committed when a preview exists or none can be detected.
- **Reading:** `Vault::preview(node)` (current version or conflict copy), `ReadOnlyFile::preview()` (the version at open). Ranges are in that version's byte coordinates.

## Thumbnails

Implemented in `thumbnail.rs`. A JPEG or PNG generated by the application with the platform decoder and handed to the vault, attached to the content version it depicts (like a preview). The core does not decode images.

```text
thumbnail = format(u8: 4 JPEG / 5 PNG) | width(u16) | height(u16) | size(u32) | count(u8) | segments(27 bytes × count)
```

- **Shape constraints:** width and height 1 to 1,024; `size` 1 to 65,536; 1 to 4 segments whose lengths sum to `size`. Segments are encoded as in the layout index.
- **Cleaning** (on receipt; an invalid image is rejected with `InvalidRange`): a JPEG is walked marker by marker from SOI to EOI (the stuffing `FF 00` and RST markers inside scan data belong to the data); only the segments needed for decoding plus APP2 `ICC_PROFILE` and APP14 `Adobe` are kept; other APPn segments (EXIF, GPS, XMP, JFIF) and comments are dropped, as are bytes after EOI; a frame header must precede the first scan and the dimensions are taken from it. A PNG is walked from IHDR to IEND; only IHDR, PLTE, tRNS, IDAT, IEND, sRGB, gAMA, cHRM and iCCP are kept (chunks copied whole, CRCs left to the decoder), everything after IEND is dropped, and IDAT must be present. After cleaning the image is at most 64 KiB with a longest side of at most 1,024.
- **Storage:** the bytes are packed into content blocks (manifest kind 3) and the segments are recorded in the entry record, never in 32 KiB pages (page counts would roughly reveal the number of images). The reclamation protected set, the synced-directory registry and compaction all treat a thumbnail's segments as references of its content version.
- **Thumbnails embedded in files:** the probe extracts a thumbnail already present in the file in the same pass, and the first one that passes cleaning is used when the application supplies none.
  - JPEG: when the marker walk meets APP1 `Exif\0\0`, the whole segment is read; following the TIFF byte order (`II` / `MM`) from IFD0 to IFD1, the bytes at JPEGInterchangeFormat (0x0201) with JPEGInterchangeFormatLength (0x0202), which must start with `FF D8` inside the segment, are taken.
  - ZIP: local file headers are read from offset 0 (at most 256, 94 bytes each); an entry named `docProps/thumbnail.jpeg`, `docProps/thumbnail.jpg`, `docProps/thumbnail.png`, `Thumbnails/thumbnail.png`, `preview-web.jpg`, `preview.jpg` or `QuickLook/Thumbnail.jpg`, unencrypted, stored or deflated, with a compressed size of at most 256 KiB is read (deflate is decompressed with `miniz_oxide`, output capped at 256 KiB); the walk stops at the central directory, at an entry whose lengths follow the data (flag bit 3) or at ZIP64 lengths; the end record is read from the tail as usual.
  - At most 4 per file, in order found; if none passes, there is no thumbnail. Upload allocations assume every file may gain one extra thumbnail (64 KiB).
- **When supplied:** at upload (`Upload.thumbnail`, `UploadSession::finish_with_thumbnail`); for existing files with `Vault::set_thumbnails(Vec<(Id, Vec<u8>)>)`, which runs one batch through the upload protocol: one hidden entry being uploaded with parent ID `0xFE` per item holds the allocation, blocks are written, and one completion sets the thumbnail on the version and deletes the hidden entries; the entry IDs are saved to device state before registration and a run that stops midway is withdrawn by the next compaction or thumbnail run. A version that already has a thumbnail keeps it (`false` is returned); a version replaced or deleted before completion is not set.
- **Replacement:** `Vault::replace_thumbnails` uses the same hidden registration and completion. It checks the expected file version and thumbnail reference before registration and at completion, skipping conflicts. It publishes a layout-only version as in compaction with the same file segments, preview and times, referencing the new thumbnail. The old layout follows normal retirement. No file bytes move.
- **Per version:** a new version written by a partial edit has no thumbnail; conflict copies, hard-link heirs and layout-only versions carry their own version's thumbnail. If two devices set different images on the same version, the merge rules keep the larger encoded bytes and reclamation frees the loser's block.
- **Reading:** `Vault::thumbnail(node)` → `(Thumbnail, bytes)`, an authenticated read; no block is read when there is none.
- **Re-merge:** a thumbnail in a change set whose block the newest plan's deletion index lists (reclaimed before it was ever published) is dropped and the version is published without it; so is a thumbnail whose change set is more than one generation behind.

## Recovery from blocks

`Recovery::scan`, `cmvlt recover`. Needs only the vault header and the password (or recovery key) and reads no metadata page:

1. Open the header; list `b/`; for every block read the block header (algorithm and length) and the manifest; a block whose object length disagrees with its header, or that cannot be read, is recorded as unreadable.
2. Collect candidate versions per entry: every complete layout (all listed blocks present, lengths summing to the file size); and for every version vector, the run records (joined end to end by file offset; where a range has several copies the newest write time wins; missing bytes are counted in `missing`).
3. Consider only complete candidates and drop versions superseded by another complete candidate; among copies of one version take the newest write time. Export all that remain (more than one means devices modified concurrently), newest first; when none is complete, report how many bytes the newest one is missing and export nothing.
4. A version produced by a partial edit has run records only for its new content and can be assembled only from its layout; if the block holding the layout is lost, recovery returns to the previous complete version and never stitches two versions together.

Limits: paths and names are those at write time; thumbnails and previews are not recovered (manifest kind 3 is skipped); symlinks, special files, hard links, permission bits, owners and set times exist only in metadata and cannot be recovered; directories themselves are not in blocks, so empty directories cannot be recovered; files deleted but not yet reclaimed, and the blocks completed by an interrupted upload, are recovered too. `cmvlt recover` never overwrites an existing file, appends `(recovered <entry> <n>)` on name collisions, opens each level through directory handles and refuses symlinked directories, and publishes a file only after it is fully decrypted and synced.

## Local storage `LocalStore`

- On macOS exFAT and FAT, a local writer may remove the adjacent AppleDouble file when creating a vault directory, staging a replacement or filling an empty immutable object. Only the exact 4096-byte macOS layout containing solely provenance, blank Finder information and an empty resource fork qualifies. This is best effort during creation. Discovery and reclamation retain their foreign-object rules.

- **Paths:** object operations are anchored to the trusted root directory handle opened first; each lower directory is opened with NOFOLLOW; the final read uses NOFOLLOW + NONBLOCK and accepts only regular files. Relative paths may not be absolute or contain empty, `.` or `..` components; control aliases may not contain `/`. Creation, rename and deletion go through parent directory handles, and a later replacement of the root path does not change the instance's anchor; a replaced root requires a new instance.
- `create_exclusive` publishes the first header through a temporary file in the same directory, written completely and synced, then an exclusive (no-replace) rename, then a sync of the parent directory. The file system must support exclusive renames.
- On first use the local store takes a shared file lock on the root directory handle; different state files on the same directory are bound by it too. Unprotecting may delete automatically only when an exclusive lock on the root directory can be taken.
- `create_immutable`: open or create the final file name, take an exclusive `flock`, and decide inside the lock: an empty file or a strict prefix is completed by appending, identical content is only synced, anything else is rejected without modification; then the file and directory are synced (this works on exFAT and other file systems without `RENAME_EXCL` or hard links).
- `list_bounded` budgets every directory entry (including filtered `.tmp-` temporary files and directories) and a traversal depth of at most 32; exceeding either is an error, never truncation.
- **Durability:** an object is `fsync`ed and then published atomically; the full drive flush happens once per `barrier` on the root directory (`store::sync_file`: `F_FULLFSYNC` on macOS, falling back to `fsync` only on `ENOTSUP` / `EOPNOTSUPP` / `EINVAL`). The directory entry of an object's directory (`o/xx`, `b/xx`, `c`, …) is fully flushed once when it is created or when this process first writes into it. Device state and downloads use a temporary file with `fsync`, rename and a full flush of the parent directory; the state file's parent directory is likewise confirmed once per process. This guarantees the flushes the storage protocol supports and does not promise power-loss durability on a NAS.
- **Mount write cache:** the mount tool answers an NFS stable write or COMMIT only after persisting the data, the journal and the device receipt of the confirmed end; the cache's authentication scope and recovery rules are in [MOUNT.md](MOUNT.md).
- `consistent_listing` defaults to false; the caller declares it with `with_consistent_listing` only after confirming the directory is not filled by a sync client (`cmvlt --not-synced`).
- `present` uses `fstatat` without opening the file: a regular file at the canonical path, or an iCloud legacy placeholder `.<name>.icloud` in the same directory, both count as present; `delete` removes both. A dataless file under optimized storage is still a directory entry, and deleting it does not pull its body back to the device.

## Errors

| Error | Meaning |
|---|---|
| `WrongPassword` | the credential opens no slot |
| `HeaderChanged` | produced only by header replacement (password change): the header changed after this session unlocked it, or the header read back after writing is not this session's; unlock again and retry. Reads, writes and refreshes do not read the header, so a password change on another device does not affect an open session |
| `UnsupportedFormat(n)` | the header parses but its format number is not 1 |
| `HeaderTampered` | the header MAC does not verify |
| `Unauthentic` | any AEAD or digest check failed, or an immutable object already exists with different bytes |
| `Truncated` | an object is shorter than expected |
| `ContentMismatch` | segment lengths do not sum to the file size, or a recovered file is missing bytes |
| `RollbackDetected` | a writer's sequence number went backwards or adjacent heads do not chain; or the header epoch is lower than the device state records |
| `StaleVersion` | the base version of a partial edit is no longer current; or the session's view was reclaimed, a cursor was used across roots, an upload registration coincided with reclamation, or a refresh did not converge; refresh and retry |
| `InvalidRange` | an invalid partial-edit range, or permission bits out of range |
| `NotFound` / `AlreadyExists` / `InvalidName` | paths and names |
| `UploadIncomplete` | the file's upload has not completed |
| `Corrupt` | structural parsing failed; when opening device state, also a state file written by a newer build (larger `schema`). The remedy for device state is to delete it; the device rejoins under a new identity |
| `Store` | a storage error |
| `StateInUse` | the device state is held by another process (the `.lock` next to the state file) |
| `ReadOnly` | a read-only session or read-only store refused a write |
| `RequestTooLarge` | a single read, a control object or the state exceeds its limit |
| `StateRequired` | the writer stopped after a failed state save; the persisted state must be reloaded |
| `Cancelled` | the caller's data source aborted with `crymovault::Cancelled` |

**External error contract:** `Error::code()` returns a payload-free `ErrorCode`; `Display` returns fixed English text without paths, names, parameters or raw storage text; `Debug` prints only the code name. Payloads are reserved for Rust callers, and integrators must not write payloads, entries or secrets to diagnostic logs. `cmvlt` prints fixed English text for I/O, external and argument-parsing errors too and never echoes input; the names and content of `ls` / `get` / `activity`, the preview of `preview` and the image of `thumbnail get` are user data the user asked for and are output verbatim.

## CrymoPack version 1

This independent single-file format uses the extension `.crymopack`. It does not change the vault format. Integers are unsigned big-endian. Byte ranges below exclude the end offset. Strings in cryptographic inputs are literal ASCII without a terminator. All random fields use fresh independent bytes from the operating system.

### Header

| Offset | Bytes | Value |
|---|---:|---|
| 0 | 8 | `CRYMPACK` |
| 8 | 2 | Version 1 |
| 10 | 2 | Flags, zero |
| 12 | 16 | Random package ID |
| 28 | 16 | Random password salt |
| 44 | 24 | Random wrapping nonce |
| 68 | 60 | Wrapped secret, including the 16-byte tag |

Reject a short header, unknown version or nonzero flags before key derivation. The password is nonempty NFC UTF-8, at most 1,024 bytes after normalization. Derive the 32-byte wrapping key with Argon2id v0x13, 131,072 KiB, three passes, one lane and the header salt. Open the wrapped secret with XC20P, the wrapping nonce and bytes [0,68) as AAD. Its plaintext is a random 32-byte package key, the padded index length `L: u64` and four zero bytes. Reject any other encoding. A failed tag cannot distinguish a wrong password from a modified header.

### Index and payload

Each record is a random 24-byte nonce followed by XC20P ciphertext and its 16-byte tag. Derive separate keys with HKDF(package key, package ID, label). Use the entire 128-byte header as `H`.

| Record | Label | AAD | Plaintext length |
|---|---|---|---:|
| Index at byte 128 | `crymopack/v1/index` | H | L |
| Payload frame i, numbered from zero | `crymopack/v1/data` | H ‖ u64(i) | 65,536 |

The index starts with an entry count (u32, 1 to 200,000). Entry IDs run from 1 in record order. ID 0 is the implicit root. Each entry encodes these fields in order.

| Field | Type | Constraint |
|---|---|---|
| Parent | u32 | Root or an earlier directory |
| Kind | u8 | 1 file, 2 directory |
| Size | u64 | File bytes, zero for directories |
| Modified | u64 | Unix milliseconds, all ones if unknown |
| Name length | u16 | 1 to 255 bytes |
| Name | UTF-8 | One NFC component |

Reject NUL, slash, backslash, colon, `.`, `..`, duplicate names under one parent and paths deeper than 128 components. Never resolve names as host paths. The index ends with the minimum zero padding to a multiple of 4,096 bytes. Validate L before allocation (positive, aligned, at most 32 MiB). Reject invalid counts, noncanonical padding and arithmetic overflow.

Concatenate file bytes in entry order, omitting directories. Zero-pad only the final partial frame. For a total of S file bytes, N = ceil(S / 65,536), including N = 0 for S = 0. Frame i starts at `168 + L + 65,576 × i`. The file must end exactly at `168 + L + 65,576 × N`. Reject lengths above 2^63 − 1. Validate the index and exact file length before listing. Authenticate every touched frame before returning its requested slice. Check final padding when reading the last frame. Full verification authenticates every frame, including those outside a selection.
