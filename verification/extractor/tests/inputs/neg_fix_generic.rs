// A generic function that calls itself: its fixed point is written for a function without
// type parameters, so the extractor refuses it.
pub fn walk<T: Copy>(t: T, n: u64) -> u64 {
    if n == 0 { 1 } else { walk(t, n - 1) }
}

pub fn f(n: u64) -> u64 {
    walk(7u8, n)
}
