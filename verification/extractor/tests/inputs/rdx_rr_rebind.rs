// A drop and replace through a reference that a loop binds again, whose old value panics when
// it drops: Rust moves the new value in through the reference, then drops the owner with it.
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

/// The loop borrows the part behind a RefMut again on each turn. An old part that panics (9)
/// leaves the new part in the cell.
pub fn f(c: &RefCell<(bool, Option<D>)>, n: usize, log: &'static AtomicUsize) {
    let mut s = c.borrow_mut();
    let d = &mut *s;
    let mut r = &mut d.1;
    let mut i = 0;
    while i < n {
        r = &mut d.1;
        i += 1;
    }
    *r = Some(D { log, id: 2 });
}
