// Extend::extend of a filtered iterator. The model of extend takes the iterator through an
// instance of Commonware.Std.IntoItems that Lean's search picks, and that instance drops the
// exhausted iterator: the call binds the destructor of its argument by name.
use std::collections::VecDeque;

pub struct B {
    pub v: Vec<u8>,
}

impl B {
    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }
}

pub fn f(chunks: impl IntoIterator<Item = B>) -> VecDeque<B> {
    let iter = chunks.into_iter().filter(|b| !b.is_empty());
    let mut bufs = VecDeque::new();
    bufs.extend(iter);
    bufs
}
