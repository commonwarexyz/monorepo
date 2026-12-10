// rustc chose the impl of IntoIterator for &mut VecDeque<u64>, whose iterator lends mutable
// references into the deque. Lean writes the reference as the deque, and no model stands for
// that impl.
use std::collections::VecDeque;

pub fn count<I: IntoIterator>(xs: I) -> usize {
    let mut n = 0;
    for _ in xs {
        n += 1;
    }
    n
}

pub fn f(q: &mut VecDeque<u64>) -> usize {
    count(q)
}
