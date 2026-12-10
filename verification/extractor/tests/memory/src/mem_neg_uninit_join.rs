//! One local that holds the region of either of two calls: the end of one borrow would run on
//! the path of the other.
use bytes::buf::UninitSlice;
pub fn f(a: &mut [u8], b: &mut [u8], src: &[u8], c: bool) {
    let s = if c { UninitSlice::new(a) } else { UninitSlice::new(b) };
    s.copy_from_slice(src);
}
