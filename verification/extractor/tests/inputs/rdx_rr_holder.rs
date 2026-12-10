// A drop and replace through a reference whose old value panics when it drops: Rust moves the
// new value in through the reference, then drops the owner with it.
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

/// A guard in a field of a struct, with a count beside it.
pub struct Holder<'a> {
    pub g: RefMut<'a, (bool, Option<D>)>,
    pub n: usize,
}

/// The part behind the guard field of a local struct: the struct drops the guard with the new
/// part, which stays in the cell.
pub fn f(c: &RefCell<(bool, Option<D>)>, log: &'static AtomicUsize) {
    let mut h = Holder { g: c.borrow_mut(), n: 0 };
    h.n = 1;
    h.g.1 = Some(D { log, id: 2 });
}
