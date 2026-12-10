// An item of a mutable iterator is read through a shared reborrow before it is changed, as
// IoBufsMut::chunk_mut reads remaining_mut of each chunk.
use std::collections::VecDeque;

pub struct B {
    v: u64,
}

impl B {
    fn rem(&self) -> u64 {
        self.v
    }
}

pub fn f(d: &mut VecDeque<B>) -> u64 {
    let mut t = 0;
    for b in d.iter_mut() {
        if b.rem() > 0 {
            b.v += 1;
        }
        t += b.rem();
    }
    t
}
