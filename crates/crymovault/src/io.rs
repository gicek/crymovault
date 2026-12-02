//! Bounded I/O execution, independent of a provider's synchronous/async implementation.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::object::PAGE_SIZE;
use crate::{Error, ObjectStore, Result};

pub(crate) const PARALLELISM: usize = 8;

/// Runs `operation` on every item with at most `PARALLELISM` in flight, results in item order.
/// Workers take the next item as soon as they finish one, so a slow request delays only its
/// own result (a home NAS has long tails). No detached work survives the call.
pub(crate) fn map<T: Sync, R: Send>(items: &[T], operation: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if items.len() <= 1 {
        return items.iter().map(operation).collect();
    }
    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..PARALLELISM.min(items.len()) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else { break };
                    let result = operation(item);
                    *results[index].lock().expect("result slot") = Some(result);
                }
            });
        }
    });
    results.into_iter().map(|slot| slot.into_inner().expect("result slot").expect("every item ran")).collect()
}

/// One bounded range request. Oversized objects cannot allocate unbounded page buffers.
pub(crate) fn read_page<S: ObjectStore + ?Sized>(store: &S, path: &str) -> Result<Vec<u8>> {
    read_sized(store, path, PAGE_SIZE)
}

/// [`read_page`] for a writer's bootstrap slot ([`crate::object::SLOT_SIZE`]).
pub(crate) fn read_slot<S: ObjectStore + ?Sized>(store: &S, path: &str) -> Result<Vec<u8>> {
    read_sized(store, path, crate::object::SLOT_SIZE)
}

fn read_sized<S: ObjectStore + ?Sized>(store: &S, path: &str, size: usize) -> Result<Vec<u8>> {
    let bytes = store.get_range(path, 0, size as u64 + 1)?;
    if bytes.len() < size {
        return Err(Error::Truncated);
    }
    if bytes.len() != size {
        return Err(Error::Corrupt("metadata page length".into()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    #[test]
    fn execution_overlaps_but_never_exceeds_eight_workers_and_keeps_order() {
        let barrier = Barrier::new(PARALLELISM);
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let items: Vec<_> = (0..24).collect();
        let results = map(&items, |item| {
            let count = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(count, Ordering::SeqCst);
            barrier.wait();
            // Everyone must still be active at the measurement barrier.
            barrier.wait();
            active.fetch_sub(1, Ordering::SeqCst);
            item * 2
        });
        assert_eq!(peak.load(Ordering::SeqCst), PARALLELISM);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(results, items.iter().map(|item| item * 2).collect::<Vec<_>>());
    }

    #[test]
    fn a_slow_item_does_not_hold_back_the_other_workers() {
        // Item 0 waits until all the other items have run; with batches of eight it would
        // wait forever for items 8.. that only start after it finishes.
        let finished = AtomicUsize::new(0);
        let items: Vec<usize> = (0..20).collect();
        let results = map(&items, |item| {
            if *item == 0 {
                let started = std::time::Instant::now();
                while finished.load(Ordering::SeqCst) < items.len() - 1 {
                    assert!(started.elapsed() < std::time::Duration::from_secs(5), "head-of-line blocking");
                    std::thread::yield_now();
                }
            } else {
                finished.fetch_add(1, Ordering::SeqCst);
            }
            *item
        });
        assert_eq!(results, items);
    }
}
