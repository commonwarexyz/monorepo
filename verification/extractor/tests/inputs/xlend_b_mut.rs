// A closure that keeps a mutable borrow given to the root of another crate: its FnSt goes to the
// root, which gives it back, and the caller reads the borrowed place back from it.
pub fn f(v: &mut Vec<u8>) -> u8 {
    xlend_a::fill(|| {
        v.push(1);
        2
    })
}
