//! A slice indexed by a RangeInclusive: rustc chooses core's generic impl of Index for [T], which
//! no hand instance models at that index type (they cover usize and the other ranges). Its stub
//! leaves index uninterpreted: refused at the use (overlap.rs resolve).
pub fn f(s: &[u8]) -> usize {
    s[0..=1].len()
}
