# Frozen format vectors

Public fixed vectors for the current format: vault format 1, block header version 1,
metadata envelope version 1 (32 KiB pages, 4 KiB bootstrap slots, variable block length
from 4 KiB to 8 MiB). The format contract is [docs/FORMAT.md](../../../docs/FORMAT.md); the
generation and review workflow is in [CONTRIBUTING.md](../../../CONTRIBUTING.md).

Every input is a public, hand-made test value. **Never use any of these keys, passwords or
IDs for real data.** The vectors are not the output of an independent implementation and
do not stand for a cryptographic review; they freeze what this implementation produces so
that a change to the encoding is noticed.

- **Comparison.** `make test-core` reads the checked-in bytes and compares them
  (`src/golden.rs`, `tests/golden.rs`, `tests/foundation.rs`); `SHA256SUMS` is compared
  too. Tests never regenerate what they compare against.
- **Generation.** `make golden` writes candidates to `target/golden/` (the ignored test in
  `src/golden.rs`). Review the changed files and the reason for each change, then copy
  them here by hand, update `SHA256SUMS`, and record the change in `CHANGELOG.md`.

## Public inputs

- Vault ID: 16 bytes of `02`; root key: 32 bytes of `01`.
- Password `public golden password`; Argon2id with 64 KiB memory, t = 1, p = 1; salt 16
  bytes of `03`. Password slot ID 8 bytes of `04`, nonce 24 bytes of `05`.
- Recovery key: 32 bytes of `0b` (its text form is the unpadded Base32); recovery slot ID
  8 bytes of `0c`, nonce 24 bytes of `0d`.
- Header epoch 1; block key salt 16 bytes of `0e`.

## Files

| File | Content | How it is assembled |
|---|---|---|
| `header.bin` | Complete header with a password slot and a recovery slot | CBOR and MAC assembled field by field |
| `invalid-header-other-format.bin` | Header with `format = 2` (every other field identical, MAC valid): rejected with `UnsupportedFormat(2)`; any format number other than the current one is refused | Same |
| `invalid-header-kdf.bin` | Header with `m_kib = 524,289` (MAC valid): rejected with `Corrupt` before the KDF runs | Same |
| `aes-0.bin` / `aes-127.bin` / `chacha-0.bin` / `chacha-127.bin` | Chunk 0 and chunk 127 ciphertexts of a full block (block header length 2,048 units, salt 16 bytes of `0e`) with block ID 16 bytes of `09`; plaintext is ASCII `fixture` followed by zeros | Computed directly from the block-key derivation and the nonce rule |
| `aes-12k.bin` / `chacha-12k.bin` | A complete 12 KiB block (3 units) with the same block ID and salt: block header version 1, salt and length, a single chunk (12,160 bytes of ciphertext, last-chunk flag 1); plaintext is ASCII `fixture` followed by zeros | Same |
| `manifest.cbor` | Block manifest: one run record for entry 16 bytes of `1e`, path `/fixture`, size 7, version {`06`…: 1}, with a complete layout (block `09`…, offset 0, length 7), written_ms 42 | The library's manifest encoder |
| `leaf-payload.bin` | Leaf body: the single record ASCII `fixture` → `value` | Bytes |
| `leaf.bin` | The sealed leaf (32,768 bytes), ID 16 bytes of `15`, nonce 24 bytes of `16` | The library's envelope (fixed nonce) |
| `commit.bin` | Commit 1 of writer 16 bytes of `03` (generation 0, observed_hlc = 42), with one root being the leaf above (level 0, 1 record) and empty extra fields; ID 16 bytes of `19`, nonce 24 bytes of `1a` | Body assembled by hand, sealed by the library |
| `slot0.bin` / `slot1.bin` | The writer's two slots (4,096 bytes each; IDs 16 bytes of `1b` / `1c`, nonces 24 bytes of `1d` / `1e`), head pointing at the commit above, no predecessor | Head assembled by hand, sealed by the library |
| `marker.bin` | Reclamation marker for generation 1, `g/0000000000000001` (nonce followed by ciphertext; plaintext is the generation as 8 big-endian bytes), nonce 24 bytes of `1f` | The library's reclamation control-object envelope (fixed nonce) |
| `reclaimed-index.bin` / `plan.bin` | The generation’s block deletion index (single key: block ID `09`…, empty value; page ID `20`…, nonce `21`…) and the plan for generation 1 (ID `22`…, nonce `23`…; one writer, one deleted block, the index root above) | Bodies assembled by hand, sealed by the library |
| `entry-record.bin` / `entry-alias.bin` / `entry-uploading.bin` / `child-value.bin` / `writer-record.bin` | An entry record (with a content version without origin mark, preview or thumbnail; a tombstone; the previous place; the display place; mode bits 0o644; an explicit modification time of 11 and access time of 12, both in nanoseconds; owner 501:20), a conflict-copy alias, an uploading entry (allocation seed 16 bytes of `0d`, 3 blocks), a child value, and a writer index value (covering seq 42, label `Golden Mac`) | The library's record encoder |
| `entry-compact.bin` | A deleted entry in compact form (form 2): a file with ID 16 bytes of `14`, tombstone stamp 21, seen `{03…: 7, 04…: 2}`; only the kind and the tombstone | The library's record encoder |
| `entry-preview.bin` | A file entry with a preview: ID 16 bytes of `16`, name `clip.mp4`, otherwise the entry of `entry-record.bin` without its tombstone; the content version's preview is ISO BMFF, duration 15,000 ms, `moov` in the last 70,000 bytes | The library's record encoder |
| `entry-thumbnail.bin` | A file entry with a preview and a thumbnail: ID 16 bytes of `18`, name `IMG_0001.png`, content 2,000,000 bytes, preview PNG 4032×3024; thumbnail JPEG 320×240, 12,000 bytes, split across two blocks (block `19`…, a full block, offset 8,380,000, and block `1a`…, 16 units, offset 0; 6,000 bytes each) | The library's record encoder |
| `manifest-thumbnail.cbor` | Block manifest: one run record for a 5-byte thumbnail (offset 7 within the block) of entry 16 bytes of `1e`, version {`06`…: 1}, written_ms 42 | The library's manifest encoder |
| `entry-symlink.bin` / `child-value-symlink.bin` | A symbolic-link entry (ID 16 bytes of `0c`, name `latest`, target `../sessions/active.jsonl`) and its child value | The library's record encoder |
| `entry-hard-link.bin` / `child-value-hard-link.bin` | A hard-link entry (ID 16 bytes of `0e`, name `café (link).mkv`, `alias_of` pointing at the entry record above) and its child value (kind 8, with the target ID) | The library's record encoder |
| `entry-fifo.bin` | A FIFO entry (ID 16 bytes of `10`, name `pipe`, mode bits 0o600) | The library's record encoder |
| `entry-device.bin` / `child-value-device.bin` | A character-device entry (ID 16 bytes of `12`, name `null`, `rdev = 0x03000002`, owner 0:0) and its child value | The library's record encoder |

The tests also check that the header opens with both the password and the recovery key
and re-encodes byte for byte, that a tampered MAC is rejected, that the leaf and the
reclamation marker open with the header's keys and not with another root key, and that a
writer made of these pages is discovered and its roots can be queried.
