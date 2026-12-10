// An atomic is a handle to a cell: every operation on it is an effect, and a copy of the
// handle names the same cell.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(counter: &AtomicU64) -> u64 {
    let seen = counter.fetch_add(1, Ordering::SeqCst);
    seen + counter.load(Ordering::SeqCst)
}
