// VecDeque::with_capacity at u64: the model states its size.
use std::collections::VecDeque;

pub fn f(n: usize) -> VecDeque<u64> {
    VecDeque::with_capacity(n)
}
