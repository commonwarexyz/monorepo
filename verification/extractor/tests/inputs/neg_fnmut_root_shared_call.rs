// An Fn root's callable called through a shared reference that is reborrowed for each call.
pub fn f<F: Fn() -> u64>(g: F) -> u64 {
    let r = &g;
    r() + r()
}
