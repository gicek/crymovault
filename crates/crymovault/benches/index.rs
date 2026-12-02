//! Measures the encrypted page index on its own, not a whole vault unlock or merge: build
//! time and object count for sorted bulk loads of 10k to 1M records, then the reads and
//! latency of the first page and of random 100-record scans. Prints one JSON line per size.
//!
//! Run with `cargo bench -p crymovault --bench index`.
use std::sync::Arc;
use std::time::{Duration, Instant};

use crymovault::internal::{Context, Index};
use crymovault::{CountingStore, Id, ManualClock, MemStore, ObjectStore, crypto};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for count in [10_000u64, 100_000, 1_000_000] {
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public benchmark root", b"", b"index"));
        let store = CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), Duration::ZERO);
        let index = Index::new(&context, &store);
        let start = Instant::now();
        // The sink is a test fixture; production callers must journal every allocation first.
        let root = index
            .build_sorted((0..count).map(|n| (n.to_be_bytes().to_vec(), vec![7; 32])), |p| {
                store.put(&p.reference.path(), &p.bytes)
            })?
            .unwrap();
        let build_ms = start.elapsed().as_secs_f64() * 1000.0;
        let objects = store.counts().puts;
        store.reset();
        let start = Instant::now();
        let first = index.scan(Some(root), &[], None, None, 100)?;
        assert_eq!(first.records.len(), 100);
        let first_ms = start.elapsed().as_secs_f64() * 1000.0;
        let first_counts = store.counts();
        let mut samples = Vec::new();
        let mut max_gets = 0;
        for iteration in 0..30u64 {
            store.reset();
            let offset = (iteration * 7919) % (count - 100);
            let start = Instant::now();
            let page = index.scan(Some(root), &offset.to_be_bytes(), None, None, 100)?;
            assert_eq!(page.records.len(), 100);
            assert_eq!(page.records[0].0, offset.to_be_bytes());
            samples.push(start.elapsed().as_secs_f64() * 1000.0);
            max_gets = max_gets.max(store.counts().gets + store.counts().ranges);
            assert_eq!(store.counts().lists, 0);
        }
        assert!(first_counts.gets + first_counts.ranges <= root.level as u64 + 6);
        samples.sort_by(f64::total_cmp);
        println!(
            "{{\"records\":{count},\"root_level\":{},\"objects\":{objects},\"encrypted_bytes\":{},\"build_ms\":{build_ms:.3},\"first_page_ms\":{first_ms:.3},\"first_page_reads\":{},\"first_page_bytes\":{},\"query_p50_ms\":{:.3},\"query_p95_ms\":{:.3},\"max_query_reads\":{max_gets},\"object_pool_lists\":0}}",
            root.level,
            objects * 4096,
            first_counts.gets + first_counts.ranges,
            first_counts.bytes_read,
            samples[15],
            samples[28]
        );
    }
    Ok(())
}
