// A root hands its callable with state to a model by value. Only an extracted function's variant
// 'lend takes it.
pub fn f<F: FnMut(u64) -> u64>(o: Option<u64>, g: F) -> Option<u64> {
    o.map(g)
}
