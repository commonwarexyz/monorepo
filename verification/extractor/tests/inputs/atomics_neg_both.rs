// A function listed under both weak and atomic_cells has no one memory for its accesses.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.fetch_add(1, Ordering::Relaxed)
}
