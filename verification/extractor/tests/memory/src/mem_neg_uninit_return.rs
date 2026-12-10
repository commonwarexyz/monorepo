//! A region that the body returns: its borrow outlives the body.
use bytes::buf::UninitSlice;
pub fn f(buf: &mut [u8]) -> &mut UninitSlice {
    UninitSlice::new(buf)
}
