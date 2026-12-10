// A Drain forgotten inside an Option: its destructor, which moves the tail of the vector back,
// never runs, and the Lean view of the vector would have the tail. The handle is used in a way
// the borrow pass does not follow, so the body is refused.
pub fn f(v: &mut Vec<u32>) -> usize {
    let d = v.drain(..1);
    core::mem::forget(Some(d));
    v.len()
}
