// A callable returned by a function, called with a value that it changes before it panics.
// Rust drops the value as the call left it: P 5. A closure that leaves the body that makes it
// takes no lent: refused.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its id to the log: the log v becomes 10 v + id.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub fn make() -> impl FnOnce(&mut D) {
    |d: &mut D| {
        d.id = 5;
        panic!("boom")
    }
}

pub fn f(log: &'static AtomicUsize) {
    let g = make();
    let mut v = D { log, id: 2 };
    g(&mut v)
}
