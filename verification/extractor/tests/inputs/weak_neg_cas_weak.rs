// compare_exchange_weak may fail spuriously: it has no weak operation.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> bool {
    a.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_ok()
}
