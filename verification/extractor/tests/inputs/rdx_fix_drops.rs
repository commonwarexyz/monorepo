// Functions that call themselves with values that have destructors. down drops a value
// between its two nested calls and panics at the depth at. pass moves a value into each nested
// call, which drops it when that level returns.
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

pub fn down(log: &'static AtomicUsize, n: usize, at: usize) -> usize {
    let a = D { log, id: n + 1 };
    if n == at {
        panic!("at");
    }
    if n == 0 {
        return 0;
    }
    let x = down(log, n - 1, at);
    drop(a);
    let _b = D { log, id: 7 };
    x + down(log, n - 1, at) + 1
}

pub fn pass(d: D, n: usize) {
    if n == 0 {
        return;
    }
    let e = D { log: d.log, id: n + 1 };
    pass(e, n - 1);
}

pub fn f(log: &'static AtomicUsize, at: usize) {
    let _z = D { log, id: 9 };
    down(log, 2, at);
}

pub fn g(log: &'static AtomicUsize) {
    pass(D { log, id: 1 }, 3);
}
