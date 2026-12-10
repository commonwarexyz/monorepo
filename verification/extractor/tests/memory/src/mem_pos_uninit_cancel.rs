//! UninitSlice::new whose region goes into a future that takes the lent of f, under drops from
//! rustc: a drop of the future of f while it waits hands the cleanups of the lender of buf the
//! bytes of the region, then ends the borrow.
use bytes::buf::UninitSlice;
async fn fill(s: &mut UninitSlice, src: &[u8]) {
    s.copy_from_slice(src);
}
pub async fn f(buf: &mut [u8], src: &[u8]) {
    fill(UninitSlice::new(buf), src).await
}
