// An atomic operation used as a function value is refused: its ordering is no constant of
// the body that names it.
use std::sync::atomic::{AtomicU64, Ordering};

fn call_it<F: Fn(&AtomicU64, Ordering) -> u64>(g: F, a: &AtomicU64) -> u64 {
    g(a, Ordering::Relaxed)
}

pub fn f(a: &AtomicU64) -> u64 {
    call_it(AtomicU64::load, a)
}
