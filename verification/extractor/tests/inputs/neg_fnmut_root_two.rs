// A root with two callables with state. One variant 'lend threads one.
pub fn f<F: FnMut() -> u64, G: FnMut() -> u64>(mut g: F, mut h: G) -> u64 {
    g() + h()
}
