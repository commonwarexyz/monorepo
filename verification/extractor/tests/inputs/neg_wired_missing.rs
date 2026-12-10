// As lean_wired_drop_order, without the Drop impl of B among the roots: the destructor of A
// cannot resolve the destructor of its field.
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
