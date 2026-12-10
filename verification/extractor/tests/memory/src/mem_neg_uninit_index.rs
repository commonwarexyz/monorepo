//! A write-only region indexed by an inclusive range has no row.
use bytes::buf::UninitSlice;
pub fn f(p: *mut u8, n: usize, src: &[u8]) {
    let s = unsafe { UninitSlice::from_raw_parts_mut(p, n) };
    s[..=1].copy_from_slice(src);
}
