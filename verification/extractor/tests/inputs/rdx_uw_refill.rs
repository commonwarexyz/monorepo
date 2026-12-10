// A drop and replace of a part of a value the body borrows by &mut, whose old value panics in
// its drop: rustc's cleanup block moves the new value in before the unwind goes on, so the
// lender drops the borrowed value with the new part.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id. The drop of number 3 panics after it logged.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 3 {
            panic!("bomb");
        }
    }
}

pub struct S {
    pub d: D,
}

pub struct T {
    pub s: S,
}

fn set(s: &mut S, log: &'static AtomicUsize) {
    s.d = D { log, id: 2 };
}

pub fn f(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 3 } };
    set(&mut s, log);
}

async fn set_async<W: Future<Output = ()>>(s: &mut S, log: &'static AtomicUsize, w: W) {
    s.d = D { log, id: 2 };
    w.await;
}

pub async fn g<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut s = S { d: D { log, id: 3 } };
    set_async(&mut s, log, w).await;
}

fn set_whole(s: &mut S, log: &'static AtomicUsize) {
    *s = S { d: D { log, id: 2 } };
}

pub fn h(log: &'static AtomicUsize) {
    let mut s = S { d: D { log, id: 3 } };
    set_whole(&mut s, log);
}

fn set_nested(t: &mut T, log: &'static AtomicUsize) {
    t.s.d = D { log, id: 2 };
}

pub fn k(log: &'static AtomicUsize) {
    let mut t = T { s: S { d: D { log, id: 3 } } };
    set_nested(&mut t, log);
}

fn outer(t: &mut T, log: &'static AtomicUsize) {
    set(&mut t.s, log);
}

pub fn m(log: &'static AtomicUsize) {
    let mut t = T { s: S { d: D { log, id: 3 } } };
    outer(&mut t, log);
}
