// An ordering the caller passes is not a compile-time constant: refused.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64, o: Ordering) -> u64 {
    a.load(o)
}
