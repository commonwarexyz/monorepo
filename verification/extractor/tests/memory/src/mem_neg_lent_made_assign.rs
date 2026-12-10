//! A value of f assigned between where a future that takes the lent of f is made and its await,
//! under drops from rustc: refused at the await. The lent is built where the future is made, so
//! it would drop the value that the assignment replaced.
pub struct D(pub u8);
impl Drop for D {
    fn drop(&mut self) {
        self.0 = 0;
    }
}
async fn bump(o: &mut u8) {
    *o += 1;
}
pub async fn f(o: &mut u8, d: D) {
    let mut g = d;
    let fut = bump(o);
    g = D(4);
    fut.await;
    let _ = g.0;
}
