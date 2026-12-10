// A drop and replace through a reference that is a reborrow on one branch and a move of the
// borrow on the other, whose old value panics when it drops: Rust moves the new value in
// through the reference, then drops the owner with it.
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

/// Both branches reach the part behind a RefMut. An old part that panics (9) leaves the new part
/// in the cell.
pub fn f(c: &RefCell<(bool, Option<D>)>, branch: bool, log: &'static AtomicUsize) {
    let mut s = c.borrow_mut();
    let q = &mut s.1;
    let r = if branch { &mut *q } else { q };
    *r = Some(D { log, id: 2 });
}
