# CrymoVault

[![CI](https://github.com/gicek/crymovault/actions/workflows/ci.yml/badge.svg)](https://github.com/gicek/crymovault/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/crymovault.svg)](https://crates.io/crates/crymovault)
[![docs.rs](https://docs.rs/crymovault/badge.svg)](https://docs.rs/crymovault)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

CrymoVault is an encrypted vault format with random access and partial writes. File
content is stored in immutable encrypted blocks; names, the directory tree and file
attributes are stored in an authenticated, encrypted index. Reading a part of a file, or
changing a part of it, touches only the objects that part lives in. The storage behind a
vault never sees names, structure or content, and several devices can write to the same
vault without coordinating.

This repository holds the Rust libraries `crymovault` and `crymopack`, the command-line tool `cmvlt` and the
macOS mount tool CrymoMount (`crymomount`). The current vault format is format 1.

**Status.** There is no stable release yet and no external cryptographic audit has been
performed. Keep independent backups of anything you put in a vault.

## Components

| Component | Crate | What it does |
|---|---|---|
| `crymovault` | `crates/crymovault` | The format and its implementation: keys and header, content blocks, the encrypted metadata index, multi-writer merging, uploads and partial edits, maintenance and reclamation, previews and thumbnails, recovery from blocks, storage and clock abstractions with test doubles |
| CrymoPack | `crates/crymopack` | Creates and reads independent, password-protected `.crymopack` files with authenticated random access |
| `cmvlt` | `crates/cmvlt` | Command-line client: create, unlock, read, write, inspect, maintain and recover vaults on a local directory; built-in benchmarks |
| CrymoMount | `crates/crymomount` | Serves a vault as a directory on macOS through a built-in NFSv3 server, with an encrypted local write cache, migration of existing directories and one-step protect / unprotect |

Use `cargo add crymovault` for vaults or `cargo add crymopack` for encrypted packages.
Install CrymoMount on macOS with `cargo install crymomount`.
`cmvlt` is not published; build it from this repository with `make release-cmvlt`.

## Features

- AES-256-GCM or ChaCha20-Poly1305 content encryption with a fresh derived key per block;
  no block is ever rewritten in place.
- Password and recovery-key slots in front of one root key (Argon2id for the password);
  changing the password rewraps the root key only.
- Encrypted copy-on-write index for names, tree and attributes; every page is
  authenticated, and only the pages on the path to an entry are read.
- Random reads that fetch only the chunks covering the requested range; partial edits
  (append, insert, overwrite, replace, delete, truncate) that upload only the new bytes.
- Uncoordinated multi-device writing: per-writer commit chains, deterministic merging,
  conflict copies instead of lost updates, rollback detection.
- Maintenance that compacts the index and reclaims unreferenced blocks without deleting
  anything another device's view may still need.
- Previews (format, duration, pixel size and the byte ranges a reader starts from) and
  cleaned thumbnails stored alongside a file's content.
- Recovery of files from the content blocks alone when the metadata is lost.
- Symbolic links, hard links, FIFOs, device nodes, permission bits, timestamps and
  ownership in the index, for a faithful mount.
- Pluggable storage (`ObjectStore`) and clock (`Clock`) so an integrating application can
  put a vault on any object store and test every failure path.

## Intended use

CrymoVault is designed for personal and small-team files kept on storage the owner does
not control: synchronised folders, network shares and object stores. It fits best where
files are written once and read many times, changed occasionally, and reached from several
devices that are not online at the same time. It is not designed for workloads of many
small writes in quick succession, such as databases or logs, and it does not provide
real-time collaboration. The fixed limits of the format (names, sizes, attributes, batch
sizes, credentials) and how operations scale with directory size and vault size are
documented in [docs/DESIGN.md](docs/DESIGN.md#limits-and-scaling).

## Requirements

- A Rust toolchain installed through `rustup`; the exact version and components come from
  `rust-toolchain.toml`.
- `make`.
- `cargo-deny`, for the full test gate (`cargo install cargo-deny`).
- Both libraries and `cmvlt` build and run on macOS and Linux. `crymomount` is macOS only; it uses
  the system NFS client.
- The macOS-only checks under `scripts/` need Python 3.

## Quick start

Build `cmvlt` and try a vault in a temporary directory. When `create` asks for a password,
choose one and store the recovery key it prints; it is shown only once.

```sh
make release-cmvlt
CMVLT="$PWD/target/release/cmvlt"
demo="$(mktemp -d)"
mkdir "$demo/vault"
printf 'hello\n' > "$demo/input.txt"

"$CMVLT" -v "$demo/vault" --state "$demo/device.cbor" create
"$CMVLT" -v "$demo/vault" --state "$demo/device.cbor" put "$demo/input.txt" /note.txt
"$CMVLT" -v "$demo/vault" --state "$demo/device.cbor" get /note.txt "$demo/output.txt"
cmp "$demo/input.txt" "$demo/output.txt"
```

`cmp` prints nothing when the files match. The example keeps the vault and the device
state file in separate paths; without `--state`, the state file lives in `~/.crymovault/`.

## Command-line overview

Every `cmvlt` command that opens a vault needs `-v <dir>` (`--vault`); there is no default
directory. `bench` and `probe` do not open a vault. `cmvlt <command> --help` lists the
arguments of each command, and `cmvlt --help` ends with the exit-code table below.

| Purpose | Commands |
|---|---|
| Browse and inspect | `ls`, `stat`, `info`, `preview`, `thumbnail get`, `probe` |
| Write and arrange | `put`, `get`, `edit`, `mkdir`, `mv`, `rm`, `thumbnail set` |
| Devices and space | `members`, `retire`, `activity`, `optimize`, `reclaim`, `deletions [compact]`, `drafts` |
| Move to a new vault | `migrate --to <DIR>` |
| Keys and recovery | `passwd`, `recover`, `--recovery` (unlock with the recovery key) |
| Benchmarks | `bench crypto`, `bench kdf`, `bench list`, `bench seek` |
| Mount on macOS | `crymomount --help` (installed with `cargo install crymomount`, or built with `make release-crymomount`) |

Global options: `-v`/`--vault <DIR>`, `--state <FILE>` (device state; metadata pages are
cached beside it), `--recovery`, `--not-synced`. The environment variables `CMV_PASSWORD`,
`CMV_NEW_PASSWORD` and `CMV_RECOVERY_KEY` replace the prompts.

`--not-synced` declares that directory listings are complete. Use it only on a directory
that no sync client manages. On eligible storage, `optimize` reclaims space immediately
and `--purge` also removes deletion records. On synced storage, run `optimize` again after
the grace period (`--grace-days`, default 7). Choose a period longer than the maximum sync
delay across your devices.

An interrupted batch upload resumes file by file. `passwd` rewraps the root
key only; if you suspect the root key itself has leaked, move the data into a new vault.

A device joins a vault under a name that `members` and `activity` show to every member:
`CMV_DEVICE_NAME` if set, else the computer name (on macOS, the name in System Settings),
else the host name. `create`, and the first use of a new state file, print the name that
will be written on stderr. A device that will not write again, such as a replaced computer
whose vault lives on an external drive, is retired with `retire <writer>`: it stops counting
for `reclaim --consent`, nothing is deleted, and it is revived by itself if it writes again.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failure; the message on stderr says what |
| 2 | Invalid command arguments |
| 3 | Wrong password or recovery key, or data that failed authentication |
| 4 | This device's state file is in use by another `cmvlt` or `crymomount` |
| 5 | The vault uses a format this version does not open |
| 6 | The vault changed under the command; run it again |

`crymomount protect <dir>` creates a vault, moves the directory's files in, mounts the vault in
place and then deletes the verified plaintext backup. Keep the source and backup idle
until protection finishes. The mount rejects writes during verification. If the copies
disagree, CrymoMount keeps both. Try it on a directory you can rebuild first. The
import splits hard links into separate files, and extended attributes and Finder metadata
are not kept; `protect` prints a note for each. `crymomount unprotect`, `migrate`, `rollback`,
`status`, `unmount` and `cache discard` are described in `crymomount --help`; the conditions
for abandoning a migration, unprotecting and keeping an external vault are in the
[mount contract](docs/MOUNT.md). `crymomount` exits with 1 on any error.

## API documentation

The library's API reference is its rustdoc, published for every release on
[docs.rs](https://docs.rs/crymovault). Build and open it locally with `make doc`
(equivalent to `cargo doc --workspace --no-deps --all-features --open`). The crate-level page of `crymovault` lists the entry
points and holds a runnable example; every public item is documented, and the build fails
on a missing or broken doc.

## Documentation

| Reader | Where to look |
|---|---|
| Users | [Design, threat model and limits](docs/DESIGN.md) · [Mount contract](docs/MOUNT.md) · [Security policy](SECURITY.md) |
| Integrators | [Integration guide](docs/INTEGRATION.md) · [Format and storage contract](docs/FORMAT.md) · [Frozen format vectors](crates/crymovault/golden/README.md) |
| Contributors | [Contributing](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Fuzz targets](fuzz/README.md) |
| Everyone | [Changelog](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions. Third-party components and their
licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
