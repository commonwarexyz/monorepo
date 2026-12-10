// A callable in an Option. Rust drops the value as the call left it: P 5. The callable type is
// named inside another type of the signature, so its Lean value takes no lent: refused.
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

pub fn via_opt<F: FnOnce(&mut D)>(log: &'static AtomicUsize, o: Option<F>) {
    let mut v = D { log, id: 2 };
    if let Some(g) = o {
        g(&mut v)
    }
}

pub fn f(log: &'static AtomicUsize) {
    via_opt(log, Some(|d: &mut D| {
        d.id = 5;
        panic!("boom")
    }))
}
