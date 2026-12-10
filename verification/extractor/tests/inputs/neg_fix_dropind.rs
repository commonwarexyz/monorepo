// A Drop impl that calls a function which makes and drops a smaller value of its own type:
// the drop and the function reach each other, refused.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct D {
    pub log: &'static AtomicUsize,
    pub n: usize,
}

fn smaller(log: &'static AtomicUsize, n: usize) {
    if n > 1 {
        let _x = D { log, n: n - 1 };
    }
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.n, Ordering::Relaxed);
        smaller(self.log, self.n);
    }
}

pub fn f(log: &'static AtomicUsize) {
    let _d = D { log, n: 3 };
}
