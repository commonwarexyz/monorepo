// A closure stored in a field of a value the lent giver takes. Rust drops the value as the call
// left it: P 5. The callable type is named inside another type of the signature, so its Lean
// value takes no lent: the call through the field is refused.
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

pub struct Holder<F> {
    pub f: F,
}

pub fn via_field<F: FnOnce(&mut D)>(log: &'static AtomicUsize, h: Holder<F>) {
    let mut v = D { log, id: 2 };
    (h.f)(&mut v)
}

pub fn f(log: &'static AtomicUsize) {
    via_field(log, Holder { f: |d: &mut D| {
        d.id = 5;
        panic!("boom")
    } })
}
