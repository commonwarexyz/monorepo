// mem::forget of a Drain through a local that holds the function item: the call of a function used
// as a value has the Lean type of its signature, which gives nothing back for the borrowed vector.
pub fn f(v: &mut Vec<u32>) -> usize {
    let g = core::mem::forget::<std::vec::Drain<'_, u32>>;
    g(v.drain(..1));
    v.len()
}
