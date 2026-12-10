// Vec::drain takes the range out of the vector at once, and the Drain drops the removed elements
// at the end of its statement, in order. Every B counts its drop on the counter all of them share
// in the Lean run.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct B(pub AtomicUsize);

impl Drop for B {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

// The vector left by the drain of a..=b, which panics past the end.
pub fn keep_ends(v: &mut Vec<u64>, a: usize, b: usize) -> usize {
    v.drain(a..=b);
    v.len()
}

// The drain of a.. drops the elements it removed at the end of its statement, and the vector
// drops the rest at the end of cut.
pub fn cut(mut v: Vec<B>, a: usize) -> usize {
    v.drain(a..);
    v.len()
}

pub fn f() {}
