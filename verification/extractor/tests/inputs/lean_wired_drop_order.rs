// A struct with a Drop impl drops its fields after its own drop, each through the
// destructor of its type: here the Drop impl of B, which runs code.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct B(pub AtomicUsize);

impl Drop for B {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct A {
    pub b: B,
}

impl Drop for A {
    fn drop(&mut self) {}
}

pub fn f(a: A) {
    drop(a);
}
