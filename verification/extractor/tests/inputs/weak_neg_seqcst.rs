// A SeqCst access has no rule beside weaker orderings on one location: refused.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.load(Ordering::SeqCst)
}
