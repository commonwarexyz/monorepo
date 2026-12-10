// The slice parameter of an async fn is re-pointed at another parameter. Writes after that land
// in the other slice, and the caller's buf would come back with them.
pub async fn f(mut buf: &mut [u8], other: &mut [u8]) -> usize {
    buf[0] = 1;
    buf = other;
    buf[0] = 2;
    buf.len()
}
