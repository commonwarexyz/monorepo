//! Bytes::slice of a range type that is not one of the five std ranges.
use bytes::Bytes;
use std::ops::{Bound, RangeBounds};
pub struct Window(usize);
impl RangeBounds<usize> for Window {
    fn start_bound(&self) -> Bound<&usize> { Bound::Included(&self.0) }
    fn end_bound(&self) -> Bound<&usize> { Bound::Unbounded }
}
pub fn f(inner: &Bytes, w: Window) -> Bytes {
    inner.slice(w)
}
