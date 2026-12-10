// Only the second half of split_at_mut is used, so it is the reborrow &mut buf[mid..].
pub fn f(buf: &mut [u8], mid: usize, v: u8) -> usize {
    let (_, tail) = buf.split_at_mut(mid);
    if let Some(x) = tail.first_mut() {
        *x = v;
    }
    mid
}
