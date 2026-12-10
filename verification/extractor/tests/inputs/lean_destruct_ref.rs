// consume drops its T. At T = &B a reference is dropped, which runs nothing in Rust. Lean
// writes &B as B, so the call binds the destructor of B to the one that runs nothing.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct B(pub AtomicUsize);

impl Drop for B {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn consume<T>(t: T) {
    drop(t);
}

pub fn f(b: &B) {
    consume(b);
}
