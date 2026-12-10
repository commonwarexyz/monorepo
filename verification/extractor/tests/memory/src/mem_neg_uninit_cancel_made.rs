//! UninitSlice::new between where a future that takes the lent of f is made and its await, under
//! drops from rustc: refused at the await. The lent of the future is built where the future is
//! made, and the region does not exist there.
use bytes::buf::UninitSlice;
async fn bump(o: &mut u8) {
    *o += 1;
}
pub async fn f(buf: &mut [u8], o: &mut u8, src: &[u8]) {
    let fut = bump(o);
    let s = UninitSlice::new(buf);
    fut.await;
    s.copy_from_slice(src);
}
