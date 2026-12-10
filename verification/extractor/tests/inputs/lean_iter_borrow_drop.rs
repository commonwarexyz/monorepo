// first_it drops the iterator it is given. A borrowing iterator (slice::Iter, vec_deque::Iter)
// has no drop glue, so the call binds its destructor to the one that runs nothing, and its Lean
// type is its own: no other goal can reach that binding at a value that drops a B.
use std::collections::VecDeque;
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct B {
    pub v: u32,
    pub c: AtomicUsize,
}

impl Drop for B {
    fn drop(&mut self) {
        self.c.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn first_it<I: Iterator>(mut it: I) -> Option<I::Item> {
    it.next()
}

pub fn entry_deque(q: &VecDeque<B>) -> u32 {
    match first_it(q.iter()) {
        Some(b) => b.v,
        None => 0,
    }
}

pub fn entry_slice(v: &Vec<B>) -> u32 {
    match first_it(v.iter()) {
        Some(b) => b.v,
        None => 0,
    }
}

pub fn entry_for(v: &Vec<B>) -> u32 {
    let mut s = 0;
    for b in v {
        if b.v > 3 {
            break;
        }
        s += b.v;
    }
    s
}

pub fn f() {}
