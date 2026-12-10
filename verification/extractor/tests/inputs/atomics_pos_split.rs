// One crate, two memories: the counter of f is on the weak memory, the one of g a cell.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64, b: &AtomicU64) -> u64 {
    a.fetch_add(1, Ordering::Relaxed) + g(b)
}

pub fn g(b: &AtomicU64) -> u64 {
    b.fetch_add(1, Ordering::Relaxed)
}
