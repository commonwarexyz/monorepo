// The slice parameter is re-pointed at a window of another slice, not of its own referent.
pub fn f(mut dst: &mut [u8], other: &mut [u8]) -> usize {
    dst = &mut other[1..];
    dst[0] = 2;
    dst.len()
}
