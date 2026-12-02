//! Measures the request overhead of discovery and publication alone (no KDF, content or
//! merge): writes per commit as a writer's history grows, reads of a cold discovery and of one
//! resuming from anchors, and the cost of a publication, plus the same at a modelled 20 ms per
//! request. Prints one JSON line per case.
//!
//! Run with `cargo bench -p crymovault --bench discovery`.
use crymovault::internal::{Batch, Context, Journal, Publisher, WriterState, discover};
use crymovault::{CountingStore, Id, ManualClock, MemStore, ObjectStore, Result, crypto};
use std::sync::Arc;
use std::time::{Duration, Instant};
struct BenchmarkJournal;
impl Journal for BenchmarkJournal {
    fn save(&mut self, _state: &WriterState) -> Result<()> {
        Ok(())
    }
}
fn main() -> Result<()> {
    // Powers of two are the cheapest appends (one leaf page); the others show the average.
    for history in [16u64, 255, 256, 1000, 4095, 4096, 20000] {
        let context = Context::new(Id([2; 16]), crypto::hkdf(b"public benchmark", b"", b"discovery"));
        let store = CountingStore::new(MemStore::new(Arc::new(ManualClock::new(0))), Duration::ZERO);
        let mut publisher = Publisher::new(&context, &store, Box::new(BenchmarkJournal), WriterState::new(&context))?;
        publisher.prepare(vec![], Batch::new())?;
        publisher.publish()?;
        let old = discover(&context, &store, &[])?.anchors();
        let (mut puts, mut max_puts) = (store.counts().puts, 0);
        for _ in 1..history {
            store.reset();
            publisher.prepare(vec![], Batch::new())?;
            publisher.publish()?;
            puts += store.counts().puts;
            max_puts = max_puts.max(store.counts().puts);
        }
        println!(
            "{{\"history\":{history},\"operation\":\"history_writes\",\"average_puts_per_commit\":{:.2},\"max_puts\":{max_puts},\"metadata_objects\":{}}}",
            puts as f64 / history as f64,
            store.list("o/")?.len()
        );
        for (mode, anchors) in
            [("cold", vec![]), ("anchor1", old), ("current", discover(&context, &store, &[])?.anchors())]
        {
            store.reset();
            let started = Instant::now();
            let view = discover(&context, &store, &anchors)?;
            assert!(view.is_complete());
            let counts = store.counts();
            println!(
                "{{\"history\":{history},\"operation\":\"{mode}\",\"reads\":{},\"gets\":{},\"ranges\":{},\"lists\":{},\"elapsed_ms\":{:.3}}}",
                counts.gets + counts.ranges,
                counts.gets,
                counts.ranges,
                counts.lists,
                started.elapsed().as_secs_f64() * 1000.0
            );
        }
        store.reset();
        publisher.prepare(vec![], Batch::new())?;
        publisher.publish()?;
        let counts = store.counts();
        println!(
            "{{\"history\":{history},\"operation\":\"prepare_publish\",\"reads\":{},\"puts\":{},\"lists\":{}}}",
            counts.gets + counts.ranges,
            counts.puts,
            counts.lists
        );
    }
    // Public latency model, not real NAS evidence. Same 16-commit case at 20ms/request.
    let context = Context::new(Id([2; 16]), crypto::hkdf(b"public", b"", b"latency"));
    let raw = Arc::new(MemStore::new(Arc::new(ManualClock::new(0))));
    let state = {
        let mut writer = Publisher::new(&context, &raw, Box::new(BenchmarkJournal), WriterState::new(&context))?;
        for _ in 0..16 {
            writer.prepare(vec![], Batch::new())?;
            writer.publish()?;
        }
        writer.state().clone()
    };
    let store = CountingStore::new(raw, Duration::from_millis(20));
    let start = Instant::now();
    assert!(discover(&context, &store, &[])?.is_complete());
    println!(
        "{{\"model\":\"20ms_per_request\",\"operation\":\"cold_discovery\",\"elapsed_ms\":{:.3}}}",
        start.elapsed().as_secs_f64() * 1000.0
    );
    let mut writer = Publisher::new(&context, &store, Box::new(BenchmarkJournal), state)?;
    store.reset();
    let start = Instant::now();
    writer.prepare(vec![], Batch::new())?;
    writer.publish()?;
    println!(
        "{{\"model\":\"20ms_per_request\",\"operation\":\"prepare_publish\",\"elapsed_ms\":{:.3},\"reads\":{},\"puts\":{}}}",
        start.elapsed().as_secs_f64() * 1000.0,
        store.counts().gets + store.counts().ranges,
        store.counts().puts
    );
    Ok(())
}
