use std::cell::RefCell;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;

/// Thread-safe, lock-free progress tracker shared between a background worker thread
/// (including `rayon` parallel workers) and the GUI render loop.
#[derive(Debug, Default)]
pub struct ProgressTracker {
    /// Progress in basis points (`0..=10_000`, representing `0.00%` .. `100.00%`).
    percent_bps: AtomicU16,
    completed_units: AtomicU64,
    total_units: AtomicU64,
}

impl ProgressTracker {
    pub const fn new() -> Self {
        Self {
            percent_bps: AtomicU16::new(0),
            completed_units: AtomicU64::new(0),
            total_units: AtomicU64::new(0),
        }
    }

    /// Sets progress directly from `(completed, total)` units (`0.00%` .. `100.00%`).
    pub fn set_units(&self, completed: u64, total: u64) {
        self.completed_units.store(completed, Ordering::Relaxed);
        self.total_units.store(total, Ordering::Relaxed);
        let bps = if total == 0 {
            0
        } else {
            let clamped = completed.min(total);
            ((u128::from(clamped) * 10_000u128) / u128::from(total)) as u16
        };
        self.percent_bps.store(bps.min(10_000), Ordering::Relaxed);
    }

    /// Maps a sub-stage progress `(done, total)` linearly into `[start_bps, end_bps]`.
    pub fn set_stage_units(&self, start_bps: u16, end_bps: u16, done: u64, total: u64) {
        self.completed_units.store(done, Ordering::Relaxed);
        self.total_units.store(total, Ordering::Relaxed);
        let span = end_bps.saturating_sub(start_bps);
        let add = if total == 0 {
            span
        } else {
            let clamped = done.min(total);
            ((u128::from(clamped) * u128::from(span)) / u128::from(total)) as u16
        };
        let bps = start_bps.saturating_add(add).min(10_000);
        self.percent_bps.store(bps, Ordering::Relaxed);
    }

    /// Sets progress directly in basis points (`0..=10_000`).
    pub fn set_percent_bps(&self, bps: u16) {
        self.percent_bps.store(bps.min(10_000), Ordering::Relaxed);
    }

    pub fn percent_bps(&self) -> u16 {
        self.percent_bps.load(Ordering::Relaxed)
    }

    pub fn fraction(&self) -> f32 {
        f32::from(self.percent_bps()) / 10_000.0
    }

    pub fn percent_f32(&self) -> f32 {
        f32::from(self.percent_bps()) / 100.0
    }
}

thread_local! {
    static THREAD_PROGRESS_TRACKER: RefCell<Option<Arc<ProgressTracker>>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous thread-local [`ProgressTracker`] on drop.
pub struct ThreadProgressGuard {
    prev: Option<Arc<ProgressTracker>>,
}

impl Drop for ThreadProgressGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        THREAD_PROGRESS_TRACKER.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Installs `tracker` as the active progress sink for the current worker thread.
pub fn install_thread_progress_tracker(tracker: Arc<ProgressTracker>) -> ThreadProgressGuard {
    let prev = THREAD_PROGRESS_TRACKER.with(|slot| slot.borrow_mut().replace(tracker));
    ThreadProgressGuard { prev }
}

/// Returns a clone of the current thread's [`ProgressTracker`] (for fanning out across `rayon` threads).
pub fn current_progress_tracker() -> Option<Arc<ProgressTracker>> {
    THREAD_PROGRESS_TRACKER.with(|slot| slot.borrow().clone())
}

pub fn report_progress_units(completed: u64, total: u64) {
    THREAD_PROGRESS_TRACKER.with(|slot| {
        if let Some(ref tracker) = *slot.borrow() {
            tracker.set_units(completed, total);
        }
    });
}

pub fn report_progress_stage(start_bps: u16, end_bps: u16, done: u64, total: u64) {
    THREAD_PROGRESS_TRACKER.with(|slot| {
        if let Some(ref tracker) = *slot.borrow() {
            tracker.set_stage_units(start_bps, end_bps, done, total);
        }
    });
}

pub fn report_progress_bps(bps: u16) {
    THREAD_PROGRESS_TRACKER.with(|slot| {
        if let Some(ref tracker) = *slot.borrow() {
            tracker.set_percent_bps(bps);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_tracker_updates_and_restores_on_drop() {
        let tracker = Arc::new(ProgressTracker::new());
        assert_eq!(tracker.percent_bps(), 0);
        {
            let _guard = install_thread_progress_tracker(Arc::clone(&tracker));
            report_progress_units(1, 4);
            assert_eq!(tracker.percent_bps(), 2500);
            report_progress_stage(5000, 9000, 2, 4);
            assert_eq!(tracker.percent_bps(), 7000);
            report_progress_bps(10_000);
            assert_eq!(tracker.percent_bps(), 10_000);
        }
        // Outside guard, reporting is a safe no-op
        report_progress_bps(1234);
        assert_eq!(tracker.percent_bps(), 10_000);
    }
}
