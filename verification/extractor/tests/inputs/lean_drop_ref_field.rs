// A reference as a field, or as the element of a Vec, is dropped with nothing to run: the
// destructor of S drops only b, and a Vec<&B> is dropped without a drop of its elements.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct B {
    pub v: u32,
    pub c: AtomicUsize,
}

impl Drop for B {
    fn drop(&mut self) {
        self.c.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct S<'a> {
    pub b: B,
    pub r: &'a B,
}

pub fn drop_s(s: S) -> u32 {
    s.r.v
}

pub fn drop_refs(v: Vec<&B>) -> usize {
    v.len()
}

pub fn f() {}
