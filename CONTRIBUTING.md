# Contributing

Thank you for working on CrymoVault. This document covers building and testing, the
repository layout, and the rules that keep the format, the cryptography and the
dependencies in a known state.

## Building and testing

Everything runs from the repository root through the `Makefile`; `make help` lists the
targets. Target names are `<action>[-<crate>]`: without a suffix a target covers the whole
workspace, and the suffixes `core` (the `crymovault` library), `crymopack`, `cmvlt` and `crymomount` select one
crate. The toolchain comes from `rust-toolchain.toml` through `rustup`. The full gate also
needs `cargo-deny` (`cargo install cargo-deny`); the macOS-only verification scripts need
Python 3.

| Target | What it does |
|---|---|
| `make build` | Build the workspace (debug) |
| `make release`, `make release-cmvlt`, `make release-crymomount` | Release binaries in `target/release/` |
| `make fmt`, `make fmt-check` | Format the sources; check formatting |
| `make lint` | Format check, then clippy and rustdoc with warnings denied for every crate (`lint-core`, `lint-crymopack`, `lint-cmvlt`, `lint-crymomount` for one) |
| `make doc`, `make doc-open` | Build the API documentation with warnings denied; `doc-open` opens it |
| `make deny` | `cargo deny check`: advisories, bans, licenses, sources |
| `make test` | The cargo tests of every crate (`test-core`, `test-crymopack`, `test-cmvlt`, `test-crymomount` for one) |
| `make test-core` | `crymovault` unit, integration and doc tests, all features |
| `make ci` | The full gate: `lint`, `test`, `deny`; what CI runs on macOS |
| `make ci-linux` | The Linux subset of the gate: libraries and `cmvlt` |
| `make verify-edit-formats` | Partial edits of real document formats through `cmvlt edit` (`scripts/check-edit-formats.py`; macOS only, uses `textutil` and QuickLook) |
| `make verify-mount` | Migrate, mount, protect and unprotect end to end on a real mount (`scripts/check-mount.py` with `scripts/mount-harness.py`; macOS only, uses the system NFS client) |
| `make verify-mount-faults` | Fill a temporary APFS disk image to test ENOSPC, retry the migration and compare the plaintext and decrypted file on a clone made before detach (macOS with APFS temporary storage) |
| `make bench-core` | Library benchmarks (`index`, `discovery`, `vault`, `native`; plain programs with `harness = false`) |
| `make bench-cmvlt` | `cmvlt bench crypto`, `kdf`, `list`, `seek` (in memory) |
| `make golden` | Write format-vector candidates to `target/golden/` for review |
| `make fuzz FUZZ=<target>` | Run one cargo-fuzz target (needs a nightly toolchain and `cargo-fuzz`) |
| `make clean` | Remove `target/` |

Each crate tests on its own: `make test-core` is the loop while working on the library,
`make test-crymomount` needs macOS, and `make ci` is run before a change is proposed. Everything
generated goes under `target/` (Cargo artifacts, format-vector candidates in `target/golden/`,
script outputs); nothing there is committed.

CI (`.github/workflows/ci.yml`) runs `make ci` on macOS and `make ci-linux` on Ubuntu. A run
passes when the result lines say `test result: ok` and
`advisories ok, bans ok, licenses ok, sources ok`.

The migration tests run child processes against temporary jobs. They interrupt filesystem operations and inject sync errors during the switch, comparison, cleanup and rollback. The mount harness kills and restarts the CLI at reported stages. The live disk image check exercises cold recovery with host caches still present. Physical power loss needs separate hardware testing.

Run the additional checks when your change touches their area:

| Change | Run as well |
|---|---|
| Uploads, block manifests, partial edits | `make verify-edit-formats` |
| Anything under `crates/crymomount` | `make verify-mount` |
| Migration persistence or cleanup | `make verify-mount-faults` |
| Preview probing | `make fuzz FUZZ=preview` for a while |
| Thumbnail cleaning | `make fuzz FUZZ=thumbnail` |
| Header parsing | `make fuzz FUZZ=header` |
| NFSv3 / ONC RPC parsing | `make fuzz FUZZ=nfs3_rpc` |

## Repository layout

| Path | Content |
|---|---|
| `Cargo.toml`, `Cargo.lock` | Workspace manifest with every dependency pinned to an exact version; the lockfile is committed |
| `crates/crymovault` | The library: `crypto.rs` (the only module calling RustCrypto), `header.rs`, `block/`, `object.rs`, `index.rs`, `entry.rs`, `vault/`, `publish.rs`, `maintenance.rs`, `recovery.rs`, `preview.rs`, `thumbnail.rs`, `store.rs` (`ObjectStore`, `MemStore`, `LocalStore`, `CountingStore`, `FaultStore`), `clock.rs` (`Clock`, `ManualClock`), `golden.rs` |
| `crates/crymopack` | Package reader, writer and frozen v1 sample in `tests/v1.crymopack`. `make golden` writes a randomized candidate to `target/golden/sample.crymopack` |
| `crates/crymovault/tests` | Cross-module behaviour tests |
| `crates/crymovault/benches` | Library benchmarks: `index`, `discovery`, `vault`, and `native`, which compares file operations through the vault on a local directory with `std::fs` |
| `crates/crymovault/golden` | Frozen format vectors and `SHA256SUMS` ([README](crates/crymovault/golden/README.md)) |
| `crates/cmvlt` | The command-line tool and its tests |
| `crates/crymomount` | CrymoMount: NFSv3 server, write cache and state, migration, protect / unprotect |
| `fuzz` | cargo-fuzz targets, a workspace of its own ([README](fuzz/README.md)) |
| `scripts` | macOS-only verification scripts run by `make verify-edit-formats` and `make verify-mount` |
| `docs` | [FORMAT](docs/FORMAT.md) (normative byte-level format and storage contract), [DESIGN](docs/DESIGN.md), [INTEGRATION](docs/INTEGRATION.md), [MOUNT](docs/MOUNT.md) |
| `deny.toml` | cargo-deny configuration: license allow-list, crates.io only |

## Tests

- Add tests at the lowest effective layer: a unit test inside the module when the behaviour
  is local, a test in `crates/crymovault/tests/` when it crosses modules, a `cmvlt` or
  `crymomount` test when it concerns the command-line behaviour.
- Tests use `MemStore` or a temporary directory only. They never read or write the user's
  home directory or `~/.crymovault`, and they never touch real user data.
- Every bug fix comes with the regression test that reproduces it.

The test strategy has four parts:

| Part | What it checks |
|---|---|
| Frozen format vectors | `crates/crymovault/golden/` fixes the byte-level encoding of the header, content chunks, pages, commits, slots, maintenance objects and records. Tests compare the checked-in bytes and `SHA256SUMS`; they never regenerate them |
| Primitive known-answer tests | `crypto.rs` checks the primitives against published vectors (HKDF from RFC 5869, ChaCha20-Poly1305 from RFC 8439, XChaCha20-Poly1305 from the CFRG draft) |
| Fault injection | `FaultStore` fails or drops the acknowledgement of chosen operations, `CountingStore` counts requests and simulates latency, `ManualClock` drives time. Together they cover failures before a write, lost acknowledgements after a successful write, retries, range boundaries, authentication failures, concurrent merges and reclamation |
| Multi-writer models | Several in-memory devices write to one `MemStore` concurrently, including randomised operation sequences, and the tests assert that every merge order converges to the same tree and that no object a current view references is reclaimed |

Real-format partial edits and the NFS mount have their own macOS-only checks (above).

## API documentation

The public API is documented with rustdoc; `missing_docs` is enabled in the library
crates and the gate denies rustdoc warnings, so every public item needs a doc comment and
every intra-doc link must resolve. Write doc comments for the caller: what the item means,
units and limits, what `None` means, which errors are returned and when, and what must
happen before or after. The crate-level documentation in `crates/crymovault/src/lib.rs`
carries a runnable example that `cargo test` executes as a doctest; add doctests to new
entry points when a short example says more than prose. Point at `docs/FORMAT.md`,
`docs/DESIGN.md` or `docs/INTEGRATION.md` for the longer story rather than repeating it.

## Format changes

`docs/FORMAT.md` is normative: the code follows it. A change to the on-disk format
updates `docs/FORMAT.md`, the code, the tests, the frozen vectors and `CHANGELOG.md` in the
same change. Review the candidates `make golden` writes to `target/golden/` and copy the
changed files into `crates/crymovault/golden/` by hand, together with `SHA256SUMS`.

An incompatible change bumps the format number in the header; the library opens exactly
one format and rejects every other number with `UnsupportedFormat`. Changes that relax
when an object may be deleted are documented in `docs/FORMAT.md` with their reasoning and
come with the matching fault-injection or multi-device test.

## Dependencies

- Declare every dependency in `[workspace.dependencies]` of the root `Cargo.toml` with an
  exact version (`=x.y.z`); member crates reference it with `workspace = true`.
- Update `THIRD_PARTY_NOTICES.md` in the same change that adds, removes or upgrades a
  direct dependency.
- Dependencies come from crates.io only, with a license on the allow-list in `deny.toml`
  (permissive licenses only, no copyleft). `cargo deny check` enforces both.
- Design references are public specifications and papers only; do not consult the source
  code of other vault implementations with copyleft licenses.

## Cryptography

- Standard primitives only: AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, Argon2id,
  HKDF-SHA256, HMAC-SHA256, SHA-256. No new constructions and no hand-written algorithm
  implementations; every call goes through `crypto.rs` into RustCrypto.
- Nonce discipline: a content chunk's nonce is built from its index within the block and
  the last-chunk flag, and is used only under a block key derived from the content key and
  a fresh random block ID. Block IDs are never reused and no block is ever modified in
  place. Random nonces are used only with XChaCha20-Poly1305 (24 bytes).
- Write once, never overwrite: apart from the vault header (and its `.bak` while it is
  being replaced) and each writer's two bootstrap slots, every object is created
  atomically and written once. Content blocks are written before the metadata that
  references them.
- Keys are held in `Zeroizing` containers. The local state file stores no key. Logs and
  diagnostics never contain passwords, keys, file names or file content; the library's
  error `Display` is a fixed phrase without payload.

## Commits

One change per commit, in the form `<type>(<scope>): <summary>` (for example
`fix(vault): reject truncated slots`). A commit carries its code, tests and documentation,
including the `CHANGELOG.md` line; there are no separate bookkeeping commits. Documentation
describes the current state and does not record dates or decision history.

## Reporting problems

Open an issue with the commit, platform, a minimal reproduction, the expected result and
the exit code or message you got. Reproduce with synthetic files only. Never include
passwords, recovery keys, file contents, private paths or a device state file; the device
state and write cache may hold data of other files. For anything that looks like a
security problem, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
