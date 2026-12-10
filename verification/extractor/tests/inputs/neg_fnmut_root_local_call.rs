// A closure that keeps the root's callable with state is called in the root itself. A call
// through a reference to a value that keeps a mutable borrow could replace that value.
pub fn f<F: FnMut(u64) -> u64>(mut g: F) -> u64 {
    let mut c = |x: u64| g(x);
    let a = c(1);
    a + g(2)
}
