// The drop of a Vec, an array and a VecDeque of values whose drop runs code. Each element drops
// with a call of its own (ptr::drop_in_place of a slice): when the drop of one panics, the later
// ones still drop and the panic goes on after the last. A second panic aborts the process.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::VecDeque;

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id. Then it panics when id is 9.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom");
        }
    }
}

/// A Vec of two values, dropped at the end of the function.
pub fn vec_two(log: &'static AtomicUsize, a: usize, b: usize) {
    let mut v = Vec::new();
    v.push(D { log, id: a });
    v.push(D { log, id: b });
}

/// An array of two values, dropped at the end of the function.
pub fn array_two(log: &'static AtomicUsize, a: usize, b: usize) {
    let _x = [D { log, id: a }, D { log, id: b }];
}

/// A deque of three values, dropped at the end of the function.
pub fn deque_three(log: &'static AtomicUsize, a: usize, b: usize, c: usize) {
    let mut q = VecDeque::new();
    q.push_back(D { log, id: a });
    q.push_back(D { log, id: b });
    q.push_back(D { log, id: c });
}

/// A Vec of two Vecs: [[a, b], [c]].
pub fn vec_nested(log: &'static AtomicUsize, a: usize, b: usize, c: usize) {
    let mut first = Vec::new();
    first.push(D { log, id: a });
    first.push(D { log, id: b });
    let mut second = Vec::new();
    second.push(D { log, id: c });
    let mut v = Vec::new();
    v.push(first);
    v.push(second);
}

/// A struct whose first field is a Vec: the field after it drops after a panic in the Vec.
pub struct Held {
    pub v: Vec<D>,
    pub d: D,
}

/// Held { v: [a, b], d: c }.
pub fn vec_in_struct(log: &'static AtomicUsize, a: usize, b: usize, c: usize) {
    let mut v = Vec::new();
    v.push(D { log, id: a });
    v.push(D { log, id: b });
    let _h = Held { v, d: D { log, id: c } };
}

pub fn f() {}
