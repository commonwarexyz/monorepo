// A callable called twice at a root, where it is a callable with state: the first call changes
// the value to 3, the second to 9 and panics. Rust drops the value with 9: P 9. The drops lent to
// a callable with state see its state alone: refused.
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

pub fn twice<F: FnMut(&mut D)>(log: &'static AtomicUsize, mut g: F) {
    let mut v = D { log, id: 2 };
    g(&mut v);
    g(&mut v)
}

pub fn f(log: &'static AtomicUsize) {
    twice(log, |d: &mut D| {
        if d.id == 2 {
            d.id = 3
        } else {
            d.id = 9;
            panic!("boom")
        }
    })
}
