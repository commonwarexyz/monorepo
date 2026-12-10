// A compare-exchange whose failure ordering is SeqCst is refused like a SeqCst access.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    match a.compare_exchange(0, 1, Ordering::AcqRel, Ordering::SeqCst) {
        Ok(v) => v,
        Err(v) => v,
    }
}
