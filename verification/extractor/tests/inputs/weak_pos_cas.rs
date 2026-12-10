// A compare-exchange takes both orderings, each from its own constant.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    match a.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed) {
        Ok(v) => v,
        Err(v) => v,
    }
}
