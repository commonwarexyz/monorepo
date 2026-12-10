// A root that calls its FnMut parameter once per element: the state goes through every call in
// order, and the callable comes back with its final state after the result.
pub fn f<F: FnMut(u64) -> bool>(xs: &[u64], mut keep: F) -> u64 {
    let mut n = 0u64;
    for x in xs {
        if keep(*x) {
            n += 1;
        }
    }
    n
}
