// An atomic method without a weak operation is refused.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.fetch_max(3, Ordering::Relaxed)
}
