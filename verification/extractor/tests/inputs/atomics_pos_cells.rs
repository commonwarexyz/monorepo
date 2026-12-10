// A function listed under atomic_cells keeps its atomic accesses as operations on cells,
// although the crate has the weak switch.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.fetch_add(1, Ordering::Relaxed)
}
