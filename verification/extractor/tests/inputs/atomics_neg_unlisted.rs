// A crate with the weak switch lists every function with atomic accesses under weak or under
// atomic_cells. f is under neither, so its access is refused rather than put on one memory.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.fetch_add(1, Ordering::Relaxed)
}
