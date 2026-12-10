// A loop over the mutable iterator of a slice or a deque. Each item is a reference into the
// collection. A write through it goes back into the iterator, and the iterator gives the
// collection back.
use std::collections::VecDeque;

pub fn f(a: &mut [u64; 2], d: &mut VecDeque<u64>) {
    for x in a.iter_mut() {
        *x += 1;
    }
    for x in d.iter_mut() {
        *x += 2;
    }
}
