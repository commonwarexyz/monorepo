// The element type of the vector depends on T: alloc takes its size as a binder, outer passes
// the binder on, and f binds it to the size rustc lays Pair<u64> out with, 16 bytes (exact.rs
// size_need).
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}

fn alloc<T>(n: usize) -> Vec<Pair<T>> {
    Vec::with_capacity(n)
}

fn outer<T>(n: usize) -> Vec<Pair<T>> {
    alloc::<T>(n)
}

pub fn f(n: usize) -> usize {
    outer::<u64>(n).len()
}
