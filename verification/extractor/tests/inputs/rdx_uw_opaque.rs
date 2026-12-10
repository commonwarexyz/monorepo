// A callee whose body is not generated (the test config makes module ext opaque): it cannot
// take the caller's drops as lent.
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

pub struct S {
    pub d: D,
}

pub mod ext {
    pub fn set(s: &mut super::S, log: &'static core::sync::atomic::AtomicUsize) {
        s.d = super::D { log, id: 2 };
        panic!("boom");
    }
}

pub fn f(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 1 } };
    ext::set(&mut s, log);
}
