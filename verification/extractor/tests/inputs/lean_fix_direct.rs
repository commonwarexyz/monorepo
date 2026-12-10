// A function that calls itself: the least fixed point of its body (assemble.rs fixed_point).
// It panics when the depth passes 3, so the panic of a nested call is the outcome of the outer.
pub fn f(n: u64, depth: u64) -> u64 {
    if depth > 3 {
        panic!("too deep");
    }
    if n == 0 {
        0
    } else {
        f(n - 1, depth + 1) + 2
    }
}
