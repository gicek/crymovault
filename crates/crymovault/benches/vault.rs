//! Measures the first-screen cost of a vault as it grows: a new device unlocks and lists the
//! root while everything else sits deep in one folder; then the same with two writers' views to
//! merge, each having changed a few entries the other has not seen; then a writer's reopen with
//! that merge, one small write and an audit. Not a KDF benchmark (test parameters). Prints one
//! JSON line per measurement.
//!
//! Run with `cargo bench -p crymovault --bench vault`.
use std::sync::Arc;
use std::time::{Duration, Instant};

use crymovault::{Access, DeviceState, MemoryState, Vault};
use crymovault::{CountingStore, Id, KdfParams, ManualClock, MemStore, ObjectStore, Secret, Upload, VaultConfig};

fn main() -> crymovault::Result<()> {
    let config = VaultConfig { kdf: KdfParams::TEST, ..VaultConfig::default() };
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    for files in [1_000usize, 10_000, 100_000] {
        let inner = Arc::new(MemStore::new(clock.clone()));
        let state = MemoryState::new();
        let (mut vault, _) = Vault::prepare_create(inner.clone(), "pw", config.clone())?.publish(
            clock.clone(),
            state.clone(),
            DeviceState::new(),
        )?;
        for top in ["Documents", "Music", "Photos", "Videos"] {
            vault.mkdir(Id::ROOT, top)?;
        }
        let archive = vault.mkdir(vault.resolve("Photos")?, "Archive")?;
        let started = Instant::now();
        for chunk in 0..files.div_ceil(5_000) {
            let uploads: Vec<Upload> = (0..5_000.min(files - chunk * 5_000))
                .map(|i| Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: format!("IMG_{chunk:03}_{i:05}.jpg"),
                    size: 1,
                    reader: Box::new(&b"j"[..]),
                })
                .collect();
            vault.put_files(archive, uploads)?;
        }
        let build_ms = started.elapsed().as_secs_f64() * 1000.0;
        let objects = inner.list("o/")?.len();
        let single = first_screen(&inner, &clock, config.clone(), files, objects, build_ms, "one_view")?;
        // A second writer joins (its first commit adopts the whole view), then both change ten
        // entries without seeing each other.
        let mut other = Vault::unlock(
            inner.clone(),
            clock.clone(),
            &Secret::Password("pw"),
            config.clone(),
            MemoryState::new(),
            DeviceState::new(),
            Access::Write,
        )?;
        other.mkdir(Id::ROOT, "Shared")?;
        let ten = |tag: &str| -> Vec<Upload> {
            (0..10)
                .map(|i| Upload {
                    thumbnail: None,
                    attrs: crymovault::UploadAttrs::default(),
                    name: format!("{tag}_{i}.jpg"),
                    size: 1,
                    reader: Box::new(&b"j"[..]),
                })
                .collect()
        };
        vault.put_files(archive, ten("a"))?;
        other.put_files(other.resolve("Photos/Archive")?, ten("b"))?;
        let merged = first_screen(&inner, &clock, config.clone(), files, objects, build_ms, "two_views")?;
        println!("{{\"files\":{files},\"merge_extra_reads\":{}}}", merged as i64 - single as i64);
        // The first writer reopens: it merges the other view, then publishes one small change
        // with the merge.
        drop(vault);
        let store = Arc::new(CountingStore::new(inner.clone(), Duration::ZERO));
        let started = Instant::now();
        let mut vault = Vault::unlock(
            store.clone() as Arc<dyn ObjectStore>,
            clock.clone(),
            &Secret::Password("pw"),
            config.clone(),
            state.clone(),
            state.saved().expect("saved device state"),
            Access::Write,
        )?;
        let unlock = store.counts();
        vault.mkdir(Id::ROOT, "Merged")?;
        let total = store.counts();
        assert_eq!(vault.list(vault.resolve("Photos/Archive")?)?.len(), files + 20);
        // One small write: its requests, the maintenance handshake among them.
        store.reset();
        vault.mkdir(Id::ROOT, "One more")?;
        let write = store.counts();
        // Maintenance: an audit reads every page of the current views (background work).
        store.reset();
        let started_audit = Instant::now();
        let audit = vault.maintain(false)?;
        let audited = store.counts();
        println!(
            "{{\"files\":{files},\"write\":{{\"reads\":{},\"lists\":{},\"writes\":{}}},\"audit\":{{\"reads\":{},\"lists\":{},\"ms\":{:.0},\"reclaimable_objects\":{}}}}}",
            write.gets + write.ranges,
            write.lists,
            write.puts,
            audited.gets + audited.ranges,
            audited.lists,
            started_audit.elapsed().as_secs_f64() * 1000.0,
            audit.objects
        );
        println!(
            "{{\"files\":{files},\"writer_merge\":{{\"unlock_reads\":{},\"commit_reads\":{},\"commit_writes\":{},\"ms\":{:.1}}}}}",
            unlock.gets + unlock.ranges,
            total.gets + total.ranges - unlock.gets - unlock.ranges,
            total.puts,
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

/// A new read-only device unlocks and lists the root; prints the cost and returns the reads
/// without latency.
fn first_screen(
    inner: &Arc<MemStore>,
    clock: &Arc<ManualClock>,
    config: VaultConfig,
    files: usize,
    objects: usize,
    build_ms: f64,
    views: &str,
) -> crymovault::Result<u64> {
    let mut reads = 0;
    {
        for (model, delay) in [("no_latency", Duration::ZERO), ("30ms_per_request", Duration::from_millis(30))] {
            let store = Arc::new(CountingStore::new(inner.clone(), delay));
            let started = Instant::now();
            let vault = Vault::unlock(
                store.clone() as Arc<dyn ObjectStore>,
                clock.clone(),
                &Secret::Password("pw"),
                config.clone(),
                MemoryState::new(),
                DeviceState::new(),
                Access::Read,
            )?;
            let root = vault.list(Id::ROOT)?;
            assert!(root.len() >= 4);
            let counts = store.counts();
            if delay.is_zero() {
                reads = counts.gets + counts.ranges;
            }
            println!(
                "{{\"files\":{files},\"views\":\"{views}\",\"model\":\"{model}\",\"unlock_and_list_root_ms\":{:.1},\"reads\":{},\"lists\":{},\"bytes_read\":{},\"metadata_objects\":{objects},\"build_ms\":{build_ms:.0}}}",
                started.elapsed().as_secs_f64() * 1000.0,
                counts.gets + counts.ranges,
                counts.lists,
                counts.bytes_read
            );
        }
    }
    Ok(reads)
}
