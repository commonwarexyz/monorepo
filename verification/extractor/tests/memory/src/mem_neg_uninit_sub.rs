//! UninitSlice::new of a part of a slice: the end has no rule to write the part back.
use bytes::buf::UninitSlice;
pub fn f(buf: &mut [u8], src: &[u8]) {
    let s = UninitSlice::new(&mut buf[1..]);
    s.copy_from_slice(src);
}
