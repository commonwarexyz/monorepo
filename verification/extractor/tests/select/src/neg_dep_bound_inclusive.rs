//! The impl of neg_dep_slice_inclusive reached through the where clause of a generic function:
//! the call of first at [u8] binds it for the bound of S. Refused at that call (overlap.rs
//! resolve).
use std::ops::{Index, RangeInclusive};

fn first<S: Index<RangeInclusive<usize>> + ?Sized>(s: &S) -> &S::Output {
    &s[0..=1]
}

pub fn f(s: &[u8]) -> usize {
    first(s).len()
}
