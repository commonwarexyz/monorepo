//! UninitSlice::new inside a loop: each borrow ends in its own iteration.
use bytes::buf::UninitSlice;
pub fn f(buf: &mut [u8], src: &[u8], n: usize) -> usize {
    let mut i = 0;
    while i < n {
        let s = UninitSlice::new(&mut *buf);
        s.copy_from_slice(src);
        i += 1;
    }
    buf.len()
}
