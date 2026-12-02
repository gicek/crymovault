# Instructions for coding agents

These rules apply to the whole repository. `CLAUDE.md` includes this file.

## Scope and documents

CrymoVault is a Rust workspace: the library `crymovault` (`crates/crymovault`), the CLI
`cmvlt` (`crates/cmvlt`) and the macOS mount tool CrymoMount (`crymomount`,
`crates/crymomount`). The library and `cmvlt` target macOS and Linux; CrymoMount is macOS
only. Write CrymoMount for the product and `crymomount` for the crate, binary and commands.

| Document | Holds |
|---|---|
| `README.md` | Introduction, features, requirements, quick start, CLI overview, document index, license |
| `docs/FORMAT.md` | Byte-level format and storage contract. **Normative: the code follows it** |
| `docs/DESIGN.md` | Goals, threat model, design rationale, known limitations |
| `docs/INTEGRATION.md` | Library integration guide (storage adapters, read / write / partial-edit API) |
| `docs/MOUNT.md` | CrymoMount architecture and contract |
| `CONTRIBUTING.md` | Build, test, layout, conventions; `SECURITY.md`: reporting policy |
| `crates/crymovault/golden/README.md` | Frozen format vectors; `fuzz/README.md`: fuzz targets |
| `THIRD_PARTY_NOTICES.md` | Direct dependencies with versions and licenses |
| `CHANGELOG.md` | One line per user-visible change, under `Unreleased` until a release |

Read FORMAT, DESIGN and INTEGRATION (and MOUNT for `crymomount`) before changing the format,
the API or the architecture. When documents disagree, FORMAT wins; fix the others in the
same change. Features outside the current scope (hardware or device key slots, root-key
rotation, FFI or app integration, other vault formats, per-program mount authorization)
need an approved design before any code.

## Fixed names and layout

- Workspace at the root; members `crates/crymovault`, `crates/cmvlt`, `crates/crymomount`.
  `crymovault` and `crymomount` are published to crates.io; `cmvlt` has `publish = false`.
  Frozen vectors in `crates/crymovault/golden/`; fuzz targets in `fuzz/` (own workspace).
- Build with the root `Makefile` only (`make help`). Cargo artifacts go to `target/`,
  script and benchmark output to subdirectories of `target/`; it is disposable and never committed. Do not
  add other output directories.
- `Cargo.lock` is committed; every dependency is pinned with `=x.y.z` in the root
  `Cargo.toml` `[workspace.dependencies]`.

## Build and test

- `make ci` is the gate: rustfmt check, clippy and rustdoc with `-D warnings`, all tests,
  cargo-deny. CI runs it on macOS and the library / `cmvlt` subset on Ubuntu. Success means
  `test result: ok` and `advisories ok, bans ok, licenses ok, sources ok`.
- After changing uploads, block manifests or partial edits: `make verify-edit-formats`
  (macOS). After changing `crymomount`: `make verify-mount` (macOS). After changing preview,
  thumbnail, header or NFS parsing: `make fuzz FUZZ=<preview|thumbnail|header|nfs3_rpc>`
  for a while.
- Add tests at the lowest effective layer: unit tests in the module first, cross-module
  behaviour in `crates/crymovault/tests/`. Tests use `MemStore` or temporary directories
  only; never the user's home directory or `~/.crymovault`. Mount checks use synthetic data only.

## Format and cryptography

- Standard primitives only: AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, Argon2id,
  HKDF-SHA256, HMAC-SHA256, SHA-256, all through `crypto.rs` and RustCrypto. No new
  constructions, no hand-written algorithm code.
- Nonce discipline: chunk nonces come from the chunk index and the last-chunk flag, under
  a block key derived from the content key and a fresh random block ID. Never reuse a
  block ID, never modify a block in place. Random nonces only for XChaCha20-Poly1305.
- Write once: except the header (and its `.bak` during replacement) and each writer's two
  bootstrap slots, objects are created atomically and never overwritten. Write content
  blocks before the metadata that references them.
- Reclamation stays conservative: a change that deletes more needs its reasoning in
  `docs/FORMAT.md` and a fault-injection or multi-device test.
- A format change updates `docs/FORMAT.md`, code, tests, golden vectors and `CHANGELOG.md`
  together; an incompatible change bumps the format number. No root-key rotation; the
  remedy is migrating to a new vault.
- Keys live in `Zeroizing`; the local state file stores no key. Logs and diagnostics never
  contain passwords, keys, names or content. `cmvlt` prints names and content only for
  `ls`, `get`, `activity`, `preview` and `thumbnail get`; the recovery key only in `create`.
- Clock and storage are injected (`Clock`, `ObjectStore`) so failure paths are testable
  (`ManualClock`, `MemStore`, `CountingStore`, `FaultStore`).

## Security

- No keys or tokens in the repository; test vaults and state files go to temporary dirs.
- New dependencies: exact version, crates.io only, license on the `deny.toml` allow-list,
  `THIRD_PARTY_NOTICES.md` updated in the same change. No GPL or other copyleft code.
- Design references are public specifications and papers only; do not read the source of
  copyleft-licensed vault implementations.

## Documentation and collaboration

- The public API is documented with rustdoc: `missing_docs` is on and the gate denies
  rustdoc warnings. Every new public item gets a doc comment written for the caller, and
  the crate-level doctest in `lib.rs` must keep running.

- Documents describe the current state: no dates, no decision history, no roadmap, no
  validation status, no machine-specific numbers. Rationale is one sentence of reasoning.
- Fix root causes; do not silence errors, weaken security boundaries or stack local
  patches. Keep security goals and verified results clearly separate.
- Do not commit unless asked. One change per commit, `<type>(<scope>): <summary>`, with
  code, tests, documentation and the CHANGELOG line together.
- Scope, format or architecture changes need an approved design before implementation.
- When a request is ambiguous or confidence is low, list the options and ask.
