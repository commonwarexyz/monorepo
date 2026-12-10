// VecDeque::with_capacity at Box<u8>, which Lean writes as U8: the model would size the
// allocation by one byte per element.
use std::collections::VecDeque;

pub fn f(n: usize) -> VecDeque<Box<u8>> {
    VecDeque::with_capacity(n)
}
