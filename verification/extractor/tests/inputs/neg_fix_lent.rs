// A function that changes a value it borrows by &mut and then calls itself, and panics at the
// bottom: sync_lent lends it its caller's drops, which its fixed point does not thread, refused.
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

fn deeper(s: &mut S, log: &'static AtomicUsize, n: usize) {
    s.d = D { log, id: n + 2 };
    if n == 0 {
        panic!("boom");
    }
    deeper(s, log, n - 1);
}

pub fn f(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 1 } };
    deeper(&mut s, log, 2);
}
