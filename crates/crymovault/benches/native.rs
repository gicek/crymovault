//! Compares the vault's file operations on a local directory with the same operations done
//! with `std::fs` on another local directory: writing many small files and one large file,
//! sequential and random reads, listing, stat, a partial edit and deletion. The vault runs on
//! [`LocalStore`] with a [`FileState`], as an application would; the native side writes plain
//! files, once without and once with `fsync`, since the vault syncs what it writes. Not a KDF
//! benchmark (test parameters). Prints one JSON line per operation with the two times and the
//! ratio; a ratio of 1.0 means the vault took as long as the native operation.
//!
//! Run with `cargo bench -p crymovault --bench native`; `CMV_BENCH_SMALL_FILES` and
//! `CMV_BENCH_LARGE_MIB` override the sizes.
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crymovault::{FileState, Id, KdfParams, LocalStore, Splice, SystemClock, Upload, UploadAttrs, Vault, VaultConfig};

const SMALL_SIZE: usize = 4096;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|value| value.parse().ok()).unwrap_or(default)
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn report(op: &str, vault: Duration, native: Duration, native_fsync: Option<Duration>) {
    let ratio = ms(vault) / ms(native).max(0.001);
    match native_fsync {
        Some(synced) => println!(
            "{{\"op\":\"{op}\",\"vault_ms\":{:.2},\"native_ms\":{:.2},\"native_fsync_ms\":{:.2},\"ratio\":{ratio:.2},\"ratio_fsync\":{:.2}}}",
            ms(vault),
            ms(native),
            ms(synced),
            ms(vault) / ms(synced).max(0.001)
        ),
        None => println!(
            "{{\"op\":\"{op}\",\"vault_ms\":{:.2},\"native_ms\":{:.2},\"ratio\":{ratio:.2}}}",
            ms(vault),
            ms(native)
        ),
    }
}

/// Deterministic bytes that do not compress.
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.extend_from_slice(&seed.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn random_offsets(count: usize, size: u64, len: u64) -> Vec<u64> {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    (0..count)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % (size - len)
        })
        .collect()
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let started = Instant::now();
    let out = f();
    (out, started.elapsed())
}

fn main() -> crymovault::Result<()> {
    let small_files = env_usize("CMV_BENCH_SMALL_FILES", 1000);
    let large_mib = env_usize("CMV_BENCH_LARGE_MIB", 64);
    let large_size = large_mib * 1024 * 1024;
    let work = tempfile::tempdir()?;
    let native_root = work.path().join("native");
    let native_small = native_root.join("small");
    fs::create_dir_all(&native_small)?;
    let native_fsync = work.path().join("native-fsync");
    let native_fsync_small = native_fsync.join("small");
    fs::create_dir_all(&native_fsync_small)?;

    let clock = Arc::new(SystemClock);
    let store = Arc::new(LocalStore::new(work.path().join("vault")));
    let (state, device) = FileState::open(work.path().join("state.cmv"))?;
    let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
    let (mut vault, _) = Vault::prepare_create(store, "pw", config)?.publish(clock, state, device)?;
    let small_dir = vault.mkdir(Id::ROOT, "small")?;

    println!(
        "{{\"setup\":{{\"small_files\":{small_files},\"small_size\":{SMALL_SIZE},\"large_mib\":{large_mib},\"work\":\"tmp\"}}}}"
    );

    // Many small files, one at a time (an application saving files as they arrive).
    let small = noise(SMALL_SIZE, 1);
    let names: Vec<String> = (0..small_files).map(|i| format!("file-{i:05}.bin")).collect();
    let (ids, vault_one_by_one) = timed(|| -> crymovault::Result<Vec<Id>> {
        names.iter().map(|name| vault.put_file(small_dir, name, SMALL_SIZE as u64, &small[..])).collect()
    });
    let ids = ids?;
    let (_, native_one_by_one) = timed(|| -> std::io::Result<()> {
        for name in &names {
            fs::write(native_small.join(name), &small)?;
        }
        Ok(())
    });
    let (_, native_fsync_one_by_one) = timed(|| -> std::io::Result<()> {
        for name in &names {
            let mut file = fs::File::create(native_fsync_small.join(name))?;
            file.write_all(&small)?;
            file.sync_all()?;
        }
        Ok(())
    });
    report("write_small_each", vault_one_by_one, native_one_by_one, Some(native_fsync_one_by_one));

    // The same files as one batch (a bulk import).
    let batch_dir = vault.mkdir(Id::ROOT, "batch")?;
    let (batch, vault_batch) = timed(|| {
        let uploads = names
            .iter()
            .map(|name| Upload {
                name: name.clone(),
                size: SMALL_SIZE as u64,
                reader: Box::new(&small[..]),
                attrs: UploadAttrs::default(),
                thumbnail: None,
            })
            .collect();
        vault.put_files(batch_dir, uploads)
    });
    batch?;
    report("write_small_batch", vault_batch, native_one_by_one, Some(native_fsync_one_by_one));

    // One large file.
    let large = noise(large_size, 2);
    let (big, vault_large) = timed(|| vault.put_file(Id::ROOT, "large.bin", large_size as u64, &large[..]));
    let big = big?;
    let native_large_path = native_root.join("large.bin");
    let (_, native_large) = timed(|| fs::write(&native_large_path, &large));
    let (_, native_fsync_large) = timed(|| -> std::io::Result<()> {
        let mut file = fs::File::create(native_fsync.join("large.bin"))?;
        file.write_all(&large)?;
        file.sync_all()
    });
    report("write_large", vault_large, native_large, Some(native_fsync_large));

    // Sequential read of the large file.
    let (read_back, vault_seq) = timed(|| -> crymovault::Result<Vec<u8>> {
        let mut reader = vault.open_file(big)?;
        let mut out = Vec::with_capacity(large_size);
        reader.read_to_end(&mut out)?;
        Ok(out)
    });
    assert_eq!(read_back?, large, "the vault returned other bytes");
    let (native_read, native_seq) = timed(|| fs::read(&native_large_path));
    assert_eq!(native_read?.len(), large_size);
    report("read_large_sequential", vault_seq, native_seq, None);

    // Random 4 KiB reads in the large file.
    let offsets = random_offsets(1000, large_size as u64, SMALL_SIZE as u64);
    let (_, vault_random) = timed(|| -> crymovault::Result<()> {
        let mut reader = vault.open_file(big)?;
        for &offset in &offsets {
            let bytes = reader.read_at(offset, SMALL_SIZE as u64)?;
            assert_eq!(bytes, &large[offset as usize..offset as usize + SMALL_SIZE]);
        }
        Ok(())
    });
    let (_, native_random) = timed(|| -> std::io::Result<()> {
        let file = fs::File::open(&native_large_path)?;
        let mut buf = vec![0; SMALL_SIZE];
        for &offset in &offsets {
            file.read_exact_at(&mut buf, offset)?;
        }
        Ok(())
    });
    report("read_random_4k", vault_random, native_random, None);

    // Reading every small file whole.
    let (_, vault_small_reads) = timed(|| -> crymovault::Result<()> {
        for &id in &ids {
            let mut reader = vault.open_file(id)?;
            let mut out = Vec::with_capacity(SMALL_SIZE);
            reader.read_to_end(&mut out)?;
        }
        Ok(())
    });
    let (_, native_small_reads) = timed(|| -> std::io::Result<()> {
        for name in &names {
            fs::read(native_small.join(name))?;
        }
        Ok(())
    });
    report("read_small_each", vault_small_reads, native_small_reads, None);

    // Listing the directory with size and mtime for every entry.
    let (listed, vault_list) = timed(|| vault.list(small_dir));
    assert_eq!(listed?.len(), small_files);
    let (_, native_list) = timed(|| -> std::io::Result<usize> {
        let mut count = 0;
        for entry in fs::read_dir(&native_small)? {
            let entry = entry?;
            let _ = entry.metadata()?.len();
            count += 1;
        }
        Ok(count)
    });
    report("list_dir", vault_list, native_list, None);

    // Path lookup and stat of every small file.
    let (_, vault_stat) = timed(|| -> crymovault::Result<()> {
        for name in &names {
            let id = vault.resolve(&format!("/small/{name}"))?;
            vault.stat(id)?;
        }
        Ok(())
    });
    let (_, native_stat) = timed(|| -> std::io::Result<()> {
        for name in &names {
            fs::metadata(native_small.join(name))?;
        }
        Ok(())
    });
    report("stat_each", vault_stat, native_stat, None);

    // A 4 KiB overwrite in the middle of the large file.
    let patch = noise(SMALL_SIZE, 3);
    let middle = (large_size / 2) as u64;
    let (edited, vault_edit) = timed(|| -> crymovault::Result<()> {
        let base = vault.content_version(big)?;
        vault.edit(big, &base, vec![Splice::bytes(middle, middle + SMALL_SIZE as u64, &patch)])
    });
    edited?;
    let (_, native_edit) = timed(|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).open(&native_large_path)?;
        file.seek(SeekFrom::Start(middle))?;
        file.write_all(&patch)
    });
    let (_, native_fsync_edit) = timed(|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).open(native_fsync.join("large.bin"))?;
        file.seek(SeekFrom::Start(middle))?;
        file.write_all(&patch)?;
        file.sync_all()
    });
    report("edit_4k_in_large", vault_edit, native_edit, Some(native_fsync_edit));
    let mut reader = vault.open_file(big)?;
    assert_eq!(reader.read_at(middle, SMALL_SIZE as u64)?, patch, "the edit did not land");

    // Deleting every small file one at a time.
    let (removed, vault_delete) = timed(|| -> crymovault::Result<()> {
        for &id in &ids {
            vault.remove(id)?;
        }
        Ok(())
    });
    removed?;
    let (_, native_delete) = timed(|| -> std::io::Result<()> {
        for name in &names {
            fs::remove_file(native_small.join(name))?;
        }
        Ok(())
    });
    report("delete_small_each", vault_delete, native_delete, None);

    // The same deletion as one batch.
    let batch_ids: Vec<Id> = vault.list(batch_dir)?.into_iter().map(|entry| entry.id).collect();
    let (removed, vault_delete_batch) = timed(|| vault.remove_many(&batch_ids));
    removed?;
    report("delete_small_batch", vault_delete_batch, native_delete, None);
    Ok(())
}
