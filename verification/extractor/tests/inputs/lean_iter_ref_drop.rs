// first_into takes a bound on IntoIterator, as the hand class IntoIterator.Pinned, and drops the
// iterator it makes with the items not yet taken. At &Vec<B> and &VecDeque<B> rustc chose the
// impls for references, whose iterators borrow: no B is dropped. Lean writes &Vec<B> as Vec B,
// so each call binds IntoIterator.Pinned.ofRef. first_owned iterates by value and drops the B
// it takes and the ones it leaves.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::VecDeque;

pub struct B(pub AtomicUsize);

impl Drop for B {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn first_into<'a>(xs: impl IntoIterator<Item = &'a B>) -> usize {
    match xs.into_iter().next() {
        Some(b) => b.0.load(Ordering::Relaxed),
        None => 0,
    }
}

pub fn entry_vec(v: &Vec<B>) -> usize {
    first_into(v)
}

pub fn entry_deque(q: &VecDeque<B>) -> usize {
    first_into(q)
}

pub fn first_owned(v: Vec<B>) -> usize {
    match v.into_iter().next() {
        Some(b) => b.0.load(Ordering::Relaxed),
        None => 0,
    }
}

pub fn f() {}
