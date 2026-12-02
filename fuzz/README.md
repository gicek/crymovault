# Fuzz targets

One cargo-fuzz target for each input that is parsed before it can be authenticated:

| Target | What it feeds | Entry point |
|---|---|---|
| `preview` | A file's bytes to the preview probe, which reads ranges of an untrusted file to work out its format, duration or pixel size and the byte ranges a reader starts from | `crymovault::preview::inspect` |
| `thumbnail` | A thumbnail image handed in by an application, which is parsed and stripped of EXIF, GPS and other metadata before it is stored | `crymovault::thumbnail::clean` |
| `header` | The vault header's CBOR, which is decoded (with bounds) before its MAC can be checked | `crymovault::header::decode` |
| `nfs3_rpc` | ONC RPC records as they arrive from the local NFS client, before any file handle is authenticated (macOS only; the target is a no-op elsewhere) | `crymomount::nfs3::rpc::parse_call` |

## Running

Fuzzing needs a nightly toolchain and `cargo-fuzz`:

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run preview -- -max_total_time=300
```

or, from the repository root:

```sh
make fuzz FUZZ=preview
```

Replace `preview` with `thumbnail`, `header` or `nfs3_rpc`. Run the relevant target for a
while after changing the parser it covers.

This directory is a Cargo workspace of its own, so `libfuzzer-sys` and the crates it pulls
in stay out of the product `Cargo.lock`. The corpus and crash artifacts (`corpus/`,
`artifacts/`) are not committed.
