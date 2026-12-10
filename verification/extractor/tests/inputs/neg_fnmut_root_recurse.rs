// A root that hands its callable with state to itself.
pub fn f<F: FnMut(u64) -> u64>(mut g: F, n: u64) -> u64 {
    if n == 0 {
        g(0)
    } else {
        f(g, n - 1)
    }
}
