// The drain is dropped at once and nothing ever writes it. Making it already changes the
// vector, so the vector is read back from the handle right after the call.
pub fn f(v: &mut Vec<u64>) -> usize {
    v.drain(1..3);
    v.len()
}
