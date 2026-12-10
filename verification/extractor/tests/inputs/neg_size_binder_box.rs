// Pair<Box<u8>> and Pair<u8> are both Pair U8 in Lean: no size of that Lean type is the size of
// both, so the call cannot bind the binder of alloc and is refused.
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}

fn alloc<T>(n: usize) -> Vec<Pair<T>> {
    Vec::with_capacity(n)
}

pub fn f(n: usize) -> usize {
    alloc::<Box<u8>>(n).len()
}
