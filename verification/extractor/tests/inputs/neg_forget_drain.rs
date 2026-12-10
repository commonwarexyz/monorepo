// A Drain handed to mem::forget: Rust skips its destructor, so the vector stays cut off at the
// start of the drained range and its tail is leaked. Lends gives the borrowed vector back as the
// destructor leaves it, which is not that, so the call is refused.
pub fn f(v: &mut Vec<u32>) -> usize {
    let d = v.drain(..1);
    core::mem::forget(d);
    v.len()
}
