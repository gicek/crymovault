# Third-party notices

This file lists the direct dependencies of the workspace. Each one is declared with an
exact version in `[workspace.dependencies]` of the root `Cargo.toml`; the resolved
dependency graph is fixed by `Cargo.lock`, and `cargo deny check` (part of `make test`)
verifies that every license in the graph is on the allow-list in `deny.toml` and that
every crate comes from crates.io.

CrymoVault itself is licensed under MIT OR Apache-2.0. All dependencies are under
permissive licenses; there is no copyleft code in the product.

## Rust crates (source: crates.io)

| Crate | Version | License | Purpose |
|---|---|---|---|
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT | Content encryption (AES-256-GCM) |
| chacha20poly1305 | 0.11.0 | Apache-2.0 OR MIT | Content encryption (ChaCha20-Poly1305); key slots and encrypted metadata pages (XChaCha20-Poly1305) |
| argon2 | 0.6.0 | MIT OR Apache-2.0 | Password key derivation (Argon2id) |
| hkdf | 0.13.0 | MIT OR Apache-2.0 | Subkey derivation (HKDF-SHA256) |
| hmac | 0.13.0 | MIT OR Apache-2.0 | Header MAC (HMAC-SHA256) |
| sha2 | 0.11.0 | MIT OR Apache-2.0 | SHA-256 for content headers and digests |
| zeroize | 1.9.0 | Apache-2.0 OR MIT | Clearing keys and secrets from memory after use |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | System randomness for keys, nonces and IDs |
| ciborium | 0.2.2 | Apache-2.0 | CBOR encoding of the header and metadata |
| serde | 1.0.229 | MIT OR Apache-2.0 | Serialization framework used by ciborium |
| data-encoding | 2.11.1 | MIT | Base32 for object names and the recovery key |
| unicode-normalization | 0.1.25 | MIT OR Apache-2.0 | NFC normalization of file names and passwords |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | Error types |
| clap | 4.6.7 | MIT OR Apache-2.0 | Command-line parsing (`cmvlt` and `crymomount`) |
| rpassword (with rtoolbox 0.0.6) | 7.5.4 | Apache-2.0 | Hidden terminal input of passwords and recovery keys (`cmvlt` and `crymomount`) |
| rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Handle-relative file operations (`openat`, `linkat`) that confine recovery output to its directory and prevent symlink escapes |
| libc | 0.2.189 | MIT OR Apache-2.0 | `gethostname` for the default device name in `cmvlt`; `mkfifo` when `crymomount` exports named pipes |
| miniz_oxide (with adler2 2.0.1) | 0.9.1 | MIT OR Zlib OR Apache-2.0 | Inflating deflate-compressed thumbnail entries inside Office, ODF and iWork packages, with a bounded output size |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | Temporary directories in tests; atomic writes of local state and objects; temporary files for downloads in `cmvlt` |

Transitive dependencies are those resolved in `Cargo.lock`; all of their licenses are on
the allow-list and checked by cargo-deny.

## Fuzzing workspace

`fuzz/` is a separate Cargo workspace used only during development with a nightly
toolchain. Its dependencies, `libfuzzer-sys` (MIT OR Apache-2.0 OR NCSA) and the crates it
pulls in (`arbitrary`, `cc`), do not enter the product `Cargo.lock` and are not
distributed with any binary.
