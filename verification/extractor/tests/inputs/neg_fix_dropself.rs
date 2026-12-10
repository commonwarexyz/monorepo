// A Drop impl that makes and drops a smaller value of its own type: the destructor reaches
// itself through the body of drop, refused.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct D {
    pub log: &'static AtomicUsize,
    pub n: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.n, Ordering::Relaxed);
        if self.n > 1 {
            let _x = D { log: self.log, n: self.n - 1 };
        }
    }
}

pub fn f(log: &'static AtomicUsize) {
    let _d = D { log, n: 3 };
}
