//! UninitSlice::new whose region goes into a future: the borrow ends after the await.
use bytes::buf::UninitSlice;
async fn fill(s: &mut UninitSlice, src: &[u8]) {
    s.copy_from_slice(src);
}
pub async fn f(buf: &mut [u8], src: &[u8]) {
    fill(UninitSlice::new(buf), src).await
}
