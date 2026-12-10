// Pair<u64> takes 16 bytes. A capacity of 2^59 asks for 2^63 bytes, past isize::MAX, where
// Rust panics. At 8 bytes, the size of u64, it would not.
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}

fn alloc<T>(n: usize) -> Vec<Pair<T>> {
    Vec::with_capacity(n)
}

pub fn f(n: usize) -> usize {
    alloc::<u64>(n).len()
}
