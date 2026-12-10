// Filter drops each item its predicate rejects. An item of an iterator over references is a
// reference, whose drop runs nothing, while Lean writes it as its referent: the call binds the
// destructor of the item to the one that runs nothing (discards.rs, Self::Item). Items owned by
// the iterator are dropped when rejected, and in the loop when kept.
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

pub fn filter_refs(v: Vec<&B>) -> u32 {
    let mut n = 0;
    for b in v.into_iter().filter(|b| b.v > 1) {
        n += b.v;
    }
    n
}

pub fn filter_slice(v: &Vec<B>) -> u32 {
    let mut n = 0;
    for b in v.iter().filter(|b| b.v > 1) {
        n += b.v;
    }
    n
}

pub fn filter_owned(v: Vec<B>) -> u32 {
    let mut n = 0;
    for b in v.into_iter().filter(|b| b.v > 1) {
        n += b.v;
    }
    n
}

pub fn f() {}
