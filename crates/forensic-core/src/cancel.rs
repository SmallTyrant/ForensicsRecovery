use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

thread_local! {
    static THREAD_CANCEL_FLAG: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous thread-local cooperative cancellation flag on drop.
pub struct ThreadCancelGuard {
    prev: Option<Arc<AtomicBool>>,
}

impl Drop for ThreadCancelGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        THREAD_CANCEL_FLAG.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Installs `flag` as the cooperative cancellation token for the current worker thread.
pub fn install_thread_cancel_flag(flag: Arc<AtomicBool>) -> ThreadCancelGuard {
    let prev = THREAD_CANCEL_FLAG.with(|slot| slot.borrow_mut().replace(flag));
    ThreadCancelGuard { prev }
}

/// Returns a clone of the current thread's cancellation flag (useful when fanning out across `rayon` threads).
pub fn current_cancel_flag() -> Option<Arc<AtomicBool>> {
    THREAD_CANCEL_FLAG.with(|slot| slot.borrow().clone())
}

/// Returns `true` if the current thread's registered cancellation flag has been signaled.
pub fn is_thread_cancelled() -> bool {
    THREAD_CANCEL_FLAG.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    })
}

/// Returns `Err(io::ErrorKind::Interrupted)` if the active worker thread has been cancelled.
pub fn check_io_interrupted() -> io::Result<()> {
    if is_thread_cancelled() {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "operation cancelled by user",
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_cancel_guard_triggers_interrupted_and_clears_on_drop() {
        assert!(check_io_interrupted().is_ok());
        let flag = Arc::new(AtomicBool::new(false));
        {
            let _guard = install_thread_cancel_flag(Arc::clone(&flag));
            assert!(check_io_interrupted().is_ok());
            flag.store(true, Ordering::Relaxed);
            let err = check_io_interrupted().err();
            assert!(err.is_some_and(|e| e.kind() == io::ErrorKind::Interrupted));
        }
        assert!(check_io_interrupted().is_ok());
    }
}
