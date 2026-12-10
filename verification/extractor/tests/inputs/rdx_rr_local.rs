// A drop and replace through a reference whose old value panics when it drops: Rust moves the
// new value in through the reference, then drops the owner with it.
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

/// A local reached through a reference that a local holds: the new part lands in x, and x drops
/// it. P 92.
pub fn f(log: &'static AtomicUsize) {
    let mut x = (false, Some(D { log, id: 9 }));
    let r = &mut x;
    r.1 = Some(D { log, id: 2 });
}
