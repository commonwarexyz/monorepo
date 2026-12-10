// A closure that keeps a mutable borrow, given to a callable that takes lent over its &mut
// arguments. Its Lean value is a callable with state: refused.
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

pub fn reset_slot<F: FnOnce(&mut D)>(log: &'static AtomicUsize, reset: F) {
    let mut v = D { log, id: 2 };
    reset(&mut v)
}

pub fn f(log: &'static AtomicUsize) -> usize {
    let mut n = 0;
    reset_slot(log, |d: &mut D| {
        n += 1;
        d.id = 5;
        panic!("boom")
    });
    n
}
