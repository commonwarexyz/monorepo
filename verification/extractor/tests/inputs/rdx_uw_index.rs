// A drop and replace through a borrow of an element of an array, in a body that runs the
// drops it was lent (a function that sync_lent names, an async fn that borrows by &mut): the old
// part panics in its drop, rustc's cleanup block moves the new part in, and the lender drops the
// borrowed value with it. The table names the element through the index local of the borrow.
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

pub struct W {
    pub d: D,
}

pub struct S {
    pub blobs: [W; 2],
}

fn make(log: &'static AtomicUsize) -> S {
    S { blobs: [W { d: D { log, id: 4 } }, W { d: D { log, id: 3 } }] }
}

fn set_at(s: &mut S, i: usize, log: &'static AtomicUsize) {
    let t = &mut s.blobs[i];
    t.d = D { log, id: 2 };
}

pub fn f(log: &'static AtomicUsize) {
    let mut s = make(log);
    set_at(&mut s, 1, log);
}

async fn set_at_async<Y: Future<Output = ()>>(s: &mut S, i: usize, log: &'static AtomicUsize, y: Y) {
    let t = &mut s.blobs[i];
    y.await;
    t.d = D { log, id: 2 };
}

pub async fn g<Y: Future<Output = ()>>(log: &'static AtomicUsize, y: Y) {
    let mut s = make(log);
    set_at_async(&mut s, 1, log, y).await;
}

fn set_at_field(s: &mut S, i: usize, log: &'static AtomicUsize) {
    s.blobs[i].d = D { log, id: 2 };
}

pub fn h(log: &'static AtomicUsize) {
    let mut s = make(log);
    set_at_field(&mut s, 1, log);
}

fn set_at_twice(s: &mut S, log: &'static AtomicUsize) {
    let t = &mut s.blobs[0];
    t.d = D { log, id: 5 };
    let u = &mut s.blobs[1];
    u.d = D { log, id: 2 };
}

pub fn k(log: &'static AtomicUsize) {
    let mut s = make(log);
    set_at_twice(&mut s, log);
}

fn set_in_loop(s: &mut S, log: &'static AtomicUsize) {
    for i in 0..2 {
        let t = &mut s.blobs[i];
        t.d = D { log, id: 5 - 3 * i };
    }
}

pub fn m(log: &'static AtomicUsize) {
    let mut s = make(log);
    set_in_loop(&mut s, log);
}

pub struct G {
    pub rows: [[W; 2]; 2],
}

fn set_in_grid(g: &mut G, i: usize, j: usize, log: &'static AtomicUsize) {
    let t = &mut g.rows[i][j];
    t.d = D { log, id: 2 };
}

pub fn n(log: &'static AtomicUsize) {
    let mut g = G {
        rows: [[W { d: D { log, id: 6 } }, W { d: D { log, id: 7 } }], [W { d: D { log, id: 3 } }, W { d: D { log, id: 8 } }]],
    };
    set_in_grid(&mut g, 1, 0, log);
}

