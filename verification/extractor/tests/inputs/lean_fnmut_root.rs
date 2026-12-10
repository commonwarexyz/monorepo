// A root's callable with state: each call sees the state the call before left, a helper that
// gets the callable by value gives it back, and its destructor runs once, at the end of the
// function that owns it last.
use std::collections::BTreeMap;

fn twice<F: FnMut(u64) -> u64>(mut g: F) -> u64 {
    let a = g(1);
    let b = g(2);
    a.wrapping_add(b)
}

// Two calls in a helper that owns the callable.
pub fn pass_on<F: FnMut(u64) -> u64>(g: F) -> u64 {
    twice(g)
}

// The callable decides in key order which entries stay.
pub fn retain_by(m: &mut BTreeMap<u64, u64>, mut keep: impl FnMut(&u64, &u64) -> bool) -> usize {
    m.retain(|k, v| keep(k, v));
    m.len()
}

pub fn f() {}
