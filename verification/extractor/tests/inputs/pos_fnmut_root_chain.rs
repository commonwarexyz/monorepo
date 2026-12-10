// A helper gets the root's callable with state by value and captures it in a closure for
// Option::map. The helper's variant 'lend makes the closure's variant 'lend.
fn helper<F: FnMut(u64) -> u64>(mut g: F, o: Option<u64>) -> Option<u64> {
    o.map(|x| g(x))
}

pub fn f<F: FnMut(u64) -> u64>(g: F, o: Option<u64>) -> Option<u64> {
    helper(g, o)
}
