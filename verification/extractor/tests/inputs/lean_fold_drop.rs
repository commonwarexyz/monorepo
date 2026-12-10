// fold takes the iterator by value and drops it at its end, so a Take drops the elements it did
// not reach there. Every B counts its drop on the counter all of them share in the Lean run.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct B(pub AtomicUsize);

impl Drop for B {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn fold_taken(v: Vec<B>, n: usize) -> usize {
    v.into_iter().take(n).fold(0, |a, b| a + b.0.load(Ordering::Relaxed))
}

pub fn f() {}
