// A trait method at a type parameter: the impl is not known here, so the callee cannot take
// the caller's drops as lent, and the caller's unwind drops a value the call writes back.
use core::sync::atomic::{AtomicUsize, Ordering};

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

pub trait Fill {
    fn fill(&mut self, log: &'static AtomicUsize);
}

pub struct S {
    pub d: D,
}

impl Fill for S {
    fn fill(&mut self, log: &'static AtomicUsize) {
        self.d = D { log, id: 2 };
        panic!("boom");
    }
}

fn fill_it<F: Fill>(mut x: F, log: &'static AtomicUsize) {
    x.fill(log);
}

pub fn f(log: &'static AtomicUsize) {
    fill_it(S { d: D { log, id: 1 } }, log);
}
