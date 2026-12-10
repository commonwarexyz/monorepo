// A call of a function of another crate binds the size that its binder takes: Pair<u64>,
// 16 bytes.
pub fn f(n: usize) -> usize {
    xsize_a::alloc::<u64>(n).len()
}
