// A generated struct listed under no_drop, whose field has a drop that runs code.
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Bomb<'a>(&'a AtomicUsize);

impl Drop for Bomb<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub struct Holder<'a> {
    pub b: Bomb<'a>,
}

pub fn f(a: &AtomicUsize) {
    let _h = Holder { b: Bomb(a) };
}
