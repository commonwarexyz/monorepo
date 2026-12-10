//! UninitSlice::new over a slice that is read again: the end of the borrow writes the bytes
//! back before the read.
use bytes::buf::UninitSlice;
pub fn f(buf: &mut [u8], src: &[u8]) -> u8 {
    let s = UninitSlice::new(&mut *buf);
    s.copy_from_slice(src);
    buf[0]
}
