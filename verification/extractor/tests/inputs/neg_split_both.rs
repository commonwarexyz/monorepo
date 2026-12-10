// Both halves of split_at_mut are used: two references into one argument.
pub fn f(buf: &mut [u8], mid: usize) -> usize {
    let (head, tail) = buf.split_at_mut(mid);
    head[0] = 1;
    tail[0] = 2;
    mid
}
