// VecDeque::push_back of a zero-sized element: Rust panics at a length of usize::MAX.
use std::collections::VecDeque;

pub fn f(q: &mut VecDeque<()>) {
    q.push_back(())
}
