// A generic definition sizes a vector by its type parameter, and takes that size as a binder.
// The caller gives it Box<u8>, whose Lean type U8 is also the one of u8: no size of that Lean
// type is the size of both, so the call is refused.
fn alloc<T>(n: usize) -> Vec<T> {
    Vec::with_capacity(n)
}

pub fn f(n: usize) -> Vec<Box<u8>> {
    alloc::<Box<u8>>(n)
}
