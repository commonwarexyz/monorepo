// VecDeque::push_back of a type parameter, which a caller could make zero-sized.
use std::collections::VecDeque;

pub fn f<T>(q: &mut VecDeque<T>, x: T) {
    q.push_back(x)
}
