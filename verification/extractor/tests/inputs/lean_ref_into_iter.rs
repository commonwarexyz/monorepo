// A for loop over a shared reference to a collection runs the impl of IntoIterator for &C,
// whose iterator borrows the elements: it neither moves nor drops them. Lean writes &C as C,
// where its search finds the impl by value, so the head of each call binds the impl for &C.
use std::collections::{BTreeMap, VecDeque};

pub fn sum_vec(v: &Vec<u64>) -> u64 {
    let mut s = 0;
    for x in v {
        s += *x;
    }
    s
}

pub fn sum_deque(q: &VecDeque<u64>) -> u64 {
    let mut s = 0;
    for x in q {
        s += *x;
    }
    s
}

pub fn sum_slice(v: &[u64]) -> u64 {
    let mut s = 0;
    for x in v {
        s += *x;
    }
    s
}

pub fn sum_map(m: &BTreeMap<u64, u64>) -> u64 {
    let mut s = 0;
    for (_, v) in m {
        s += *v;
    }
    s
}

pub fn sum_opt(o: &Option<u64>) -> u64 {
    let mut s = 0;
    for x in o {
        s += *x;
    }
    s
}

pub fn sum_chain(a: &Vec<u64>, b: &Vec<u64>) -> u64 {
    let mut s = 0;
    for x in a.iter().chain(b) {
        s += *x;
    }
    s
}

pub fn f() {}
