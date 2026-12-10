// A drop and replace through a reborrow of a part of a &mut parameter that control flow picks,
// whose old value panics when it drops, while a local of the body still holds a value to drop.
use core::sync::atomic::{AtomicUsize, Ordering};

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

/// Either branch borrows the part of the caller's pair. An old part that panics (9) leaves the
/// new part in the pair, and g drops 5.
pub fn f(c: &mut (bool, Option<D>), branch: bool, log: &'static AtomicUsize) {
    let g = D { log, id: 5 };
    let r = if branch { &mut c.1 } else { &mut c.1 };
    *r = Some(D { log, id: 2 });
    drop(g);
}
