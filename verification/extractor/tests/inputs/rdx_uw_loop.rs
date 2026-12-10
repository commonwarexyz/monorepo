// A panic inside a loop: the value made in the iteration and the one from before the loop drop.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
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

fn check(k: usize, at: usize) {
    if k == at {
        panic!("boom");
    }
}

pub fn f(log: &'static AtomicUsize, at: usize) {
    let _a = D { log, id: 1 };
    let mut k = 0;
    while k < 3 {
        let _b = D { log, id: 2 + k };
        check(k, at);
        k += 1;
    }
}
