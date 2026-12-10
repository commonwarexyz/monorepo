//! From<&[T]> for Vec<T>, an impl of alloc that no hand instance models: its stub leaves from
//! uninterpreted. Refused at the use (overlap.rs resolve).
pub fn f(s: &[u8]) -> usize {
    Vec::from(s).len()
}
