// An erased function given a shared reference to an atomic inside a struct: it could change it.
use std::sync::atomic::AtomicUsize;

pub struct Holder<'a> {
    pub a: &'a AtomicUsize,
}

pub fn observe(_h: Holder<'_>) {}

pub fn f(a: &AtomicUsize) {
    observe(Holder { a });
}
