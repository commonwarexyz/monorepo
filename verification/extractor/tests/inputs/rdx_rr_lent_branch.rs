// A drop and replace through a reborrow that control flow picks, in a callee that takes the
// drops of its caller's unwind edge as lent: its unwind edge drops the caller's guard with the
// new part.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::cell::{RefCell, RefMut};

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

/// Either branch borrows the part behind the guard it borrows.
pub fn put(s: &mut RefMut<'_, (bool, Option<D>)>, branch: bool, log: &'static AtomicUsize) {
    let d = &mut **s;
    let r = if branch { &mut d.1 } else { &mut d.1 };
    *r = Some(D { log, id: 2 });
}

/// A guard lent to that callee: an old part that panics (9) leaves the new part in the cell.
pub fn f(c: &RefCell<(bool, Option<D>)>, branch: bool, log: &'static AtomicUsize) {
    let mut s = c.borrow_mut();
    put(&mut s, branch, log);
}
