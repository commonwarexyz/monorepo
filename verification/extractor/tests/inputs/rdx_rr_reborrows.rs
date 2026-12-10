// A drop and replace through a reference whose old value panics when it drops: Rust moves the
// new value in through the reference, then drops the owner with it.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::cell::RefCell;

/// A value whose drop appends its id to the log: the log v becomes 10 v + id. The one with id 9
/// panics after that.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom")
        }
    }
}

/// A write through two reborrows of a guard: an old part that panics (9) leaves the new part in
/// the cell.
pub fn f(c: &RefCell<(bool, Option<D>)>, log: &'static AtomicUsize) {
    let mut s = c.borrow_mut();
    let r = &mut *s;
    let q = &mut r.1;
    *q = Some(D { log, id: 2 });
}

/// A write through two reborrows of a local: the new part lands in x, and x drops it. P 92.
pub fn g(log: &'static AtomicUsize) {
    let mut x = (false, Some(D { log, id: 9 }));
    let r = &mut x;
    let q = &mut r.1;
    *q = Some(D { log, id: 2 });
}
