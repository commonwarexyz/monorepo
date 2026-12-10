//! UninitSlice::new whose region goes into a future that borrows another value by &mut, so it
//! takes the lent of f, under drops from rustc: the lent that f gives it hands the cleanups of
//! the lender of buf the bytes of the region, then ends the borrow.
use bytes::buf::UninitSlice;
async fn fill(o: &mut u8, s: &mut UninitSlice, src: &[u8]) {
    *o += 1;
    s.copy_from_slice(src);
}
pub async fn f(buf: &mut [u8], o: &mut u8, src: &[u8]) {
    fill(o, UninitSlice::new(buf), src).await
}
