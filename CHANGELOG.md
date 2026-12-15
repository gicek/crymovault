# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1] - 2026-12-15

### Fixed

- On macOS, local vault writes remove newly generated provenance-only AppleDouble files on exFAT and FAT.

## [0.4.0] - 2026-12-14

### Added

- `crymopack` creates, verifies and reads password-protected packages without exposing vault keys.

## [0.3.3] - 2026-12-14

### Added

- `Vault::replace_thumbnails` updates existing pictures in batches without rewriting file bytes and skips stale requests.

### Fixed

- CrymoMount retries directory syncs before resuming migration and backup cleanup after an interrupted save.
- CrymoMount refuses writes during migration checks and preserves both copies when they disagree.
- CrymoMount verifies backup identity and contents before cleanup and retains the vault when abandoning a nonempty migration.
- CrymoMount refuses incomplete open-file scans and non-regular items named `.DS_Store` during import.

### Changed

- **Breaking change for CrymoMount Rust callers.** `Migrate::verify_mount` and `Migrate::verify_mount_with` now require `&mut self` to persist verified backup entries. Bind the migration with `let mut` or pass `&mut Migrate`.

## [0.3.2] - 2026-12-10

### Added

- `Vault::set_sweep_grace_ms` and `Vault::set_sweep_automatically` change the delayed-reclamation settings of an open vault.

## [0.3.1] - 2026-12-10

### Fixed

- serde moves to 1.0.230; 1.0.229 was yanked from crates.io.

## [0.3.0] - 2026-12-10

### Added

- `optimize` reclaims space immediately on eligible storage or after a grace period on synced storage.
- `optimize --purge` removes deletion records during immediate reclamation.
- `drafts` lists, exports and discards unpublished file versions retained on this device.
- `migrate` copies visible entries between vaults, with resume and optional content verification.
- `Vault::save_status` reports pending publication, unconfirmed changes and local drafts.

### Changed

- Format 1 now uses per-generation deletion evidence and records each writer’s most recent synced-storage commit. To move an older development vault, export it with its original build and import the files into a new vault.

## [0.2.0] - 2026-12-02

### Changed

- The command-line client `cmv` is renamed `cmvlt` (crate, binary and `make` targets). It is
  not published to crates.io. The `CMV_*` environment variables are unchanged.
- The device state directory shared by `cmvlt` and CrymoMount moves from `~/.cmv/` to
  `~/.crymovault/`. Existing state is not migrated: move the files over, or let each device
  join again.
- The mount tool `cmount` is renamed CrymoMount, with the crate and binary `crymomount`; its
  `CMOUNT_*` environment variables are now `CRYMOMOUNT_*`. CrymoMount is published to
  crates.io.

## [0.1.1] - 2026-12-02

### Fixed

- `crymovault`: the crate builds on docs.rs again; it no longer requests the removed
  nightly rustdoc feature `doc_auto_cfg`.

## [0.1.0] - 2026-12-02

### Added

- `crymovault`: the vault format (format 1) and its Rust implementation: password and
  recovery-key slots, immutable content blocks with per-block derived keys, an encrypted
  copy-on-write metadata index, per-writer commit chains with uncoordinated multi-device
  merging, retirement of writer identities that will not write again, streamed and batch
  uploads, partial edits, maintenance (compaction and reclamation), tombstone compaction,
  previews, thumbnails, a local page cache and recovery of files from content blocks when
  the metadata is lost.
- `cmv`: a command-line client for creating, unlocking, reading, writing, inspecting,
  maintaining and recovering vaults, with built-in benchmarks.
- `cmount` (CrymoMount): serves a vault as a directory on macOS over a built-in NFSv3 server,
  with an encrypted local write cache, migration of existing directories and one-step
  protect / unprotect.

[Unreleased]: https://github.com/gicek/crymovault/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/gicek/crymovault/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/gicek/crymovault/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/gicek/crymovault/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/gicek/crymovault/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/gicek/crymovault/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/gicek/crymovault/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/gicek/crymovault/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/gicek/crymovault/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/gicek/crymovault/releases/tag/v0.1.0
