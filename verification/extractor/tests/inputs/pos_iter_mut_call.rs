// Each item of a mutable iterator goes to a callable that changes it in place, as
// IoBufsMut::for_each_chunk_mut does. The call passes the item and gets the new value back.
use std::collections::VecDeque;

pub struct W {
    a: [u64; 2],
    d: VecDeque<u64>,
}

fn each(w: &mut W, mut g: impl FnMut(&mut u64)) {
    for x in w.a.iter_mut() {
        g(x);
    }
    for x in w.d.iter_mut() {
        g(x);
    }
}

pub fn f(w: &mut W) {
    each(w, |x| *x += 1);
}
