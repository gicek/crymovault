//! Injected wall clock (HLC stamps and garbage-collection grace periods).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The wall clock the library reads for hybrid logical clock stamps and for the grace
/// periods of garbage collection. A vault takes one as an `Arc<dyn Clock>`:
/// [`SystemClock`] in production, [`ManualClock`] in tests.
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

/// The operating system's clock. Reads 0 when the system time is before the Unix epoch.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
}

/// A clock tests move by hand.
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock that reads `start_ms` milliseconds since the Unix epoch until it is advanced.
    pub fn new(start_ms: u64) -> ManualClock {
        ManualClock(AtomicU64::new(start_ms))
    }

    /// Moves the clock forward by `ms` milliseconds; it never moves back. Callable from any
    /// thread.
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn wall_ms() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }

    #[test]
    fn system_clock_reads_the_wall_clock_in_milliseconds() {
        let before = wall_ms();
        let read = SystemClock.now_ms();
        let after = wall_ms();
        assert!(before <= read && read <= after);
        assert!(read > 1_600_000_000_000, "milliseconds, not seconds");
        assert!(read.abs_diff(wall_ms()) < 1_000);
    }

    #[test]
    fn system_clock_does_not_go_backwards_across_calls() {
        let mut last = SystemClock.now_ms();
        for _ in 0..1_000 {
            let now = SystemClock.now_ms();
            assert!(now >= last);
            last = now;
        }
    }

    #[test]
    fn manual_clock_starts_at_the_given_value_and_stays_there_until_advanced() {
        let clock = ManualClock::new(1_700_000_000_000);
        assert_eq!(clock.now_ms(), 1_700_000_000_000);
        assert_eq!(clock.now_ms(), 1_700_000_000_000);
        assert_eq!(ManualClock::new(0).now_ms(), 0);
    }

    #[test]
    fn manual_clock_advance_adds_milliseconds_and_zero_is_a_no_op() {
        let clock = ManualClock::new(10);
        clock.advance(5);
        assert_eq!(clock.now_ms(), 15);
        clock.advance(0);
        assert_eq!(clock.now_ms(), 15);
        clock.advance(1_000);
        assert_eq!(clock.now_ms(), 1_015);
    }

    #[test]
    fn manual_clock_never_moves_back() {
        let clock = ManualClock::new(100);
        let mut last = clock.now_ms();
        for step in [0, 1, 0, 7, 1_000, 0] {
            clock.advance(step);
            let now = clock.now_ms();
            assert!(now >= last);
            assert_eq!(now - last, step);
            last = now;
        }
    }

    #[test]
    fn manual_clock_is_shared_through_an_arc_and_as_a_dyn_clock() {
        let manual = Arc::new(ManualClock::new(1));
        let shared: Arc<dyn Clock> = manual.clone();
        let other = manual.clone();
        manual.advance(2);
        assert_eq!(shared.now_ms(), 3);
        assert_eq!(other.now_ms(), 3);
        other.advance(4);
        assert_eq!(manual.now_ms(), 7);
        assert_eq!(shared.now_ms(), 7);
    }

    #[test]
    fn manual_clock_advances_from_several_threads_add_up() {
        let clock = Arc::new(ManualClock::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let clock = clock.clone();
                std::thread::spawn(move || (0..1_000).for_each(|_| clock.advance(1)))
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(clock.now_ms(), 8_000);
    }
}
