//! UninitSlice::new whose region is held across an await of a future that borrows nothing, under
//! drops from rustc: the cleanups of the await hand the lender of buf the bytes of the region,
//! then end the borrow.
use bytes::buf::UninitSlice;
async fn ready() {}
pub async fn f(buf: &mut [u8], src: &[u8]) {
    let s = UninitSlice::new(buf);
    ready().await;
    s.copy_from_slice(src);
}
