// Pair<Box<u8>> and Pair<u8> are one Lean type: the call cannot bind the size and is refused.
pub fn f(n: usize) -> usize {
    xsize_a::alloc::<Box<u8>>(n).len()
}
