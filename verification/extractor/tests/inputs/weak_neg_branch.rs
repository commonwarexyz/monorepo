// An ordering chosen by a branch is computed: refused.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64, c: bool) -> u64 {
    let o = if c { Ordering::Relaxed } else { Ordering::Acquire };
    a.load(o)
}
