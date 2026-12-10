// A closure captures an Fn root's callable by a shared reference. Only a capture by &mut makes
// the closure keep the callable as its state.
pub fn f<F: Fn(u64) -> u64>(g: F, o: Option<u64>) -> Option<u64> {
    o.map(|x| g(x))
}
