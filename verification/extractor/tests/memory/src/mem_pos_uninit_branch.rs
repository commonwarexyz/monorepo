//! A region used on one branch only: on the other the borrow ends where the branch leaves.
use bytes::buf::UninitSlice;
pub fn f(buf: &mut [u8], src: &[u8], c: bool) -> usize {
    let s = UninitSlice::new(&mut *buf);
    if c {
        s.copy_from_slice(src);
    }
    buf.len()
}
