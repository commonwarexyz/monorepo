// A callable with state that takes three arguments.
pub fn f<F: FnMut(u64, u64, u64) -> u64>(mut g: F) -> u64 {
    g(1, 2, 3)
}
