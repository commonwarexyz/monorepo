// The slice parameter is re-pointed at another parameter. Writes after that land in the
// other slice, and the caller's dst would come back with them.
pub fn f(mut dst: &mut [u8], other: &mut [u8]) -> usize {
    dst[0] = 1;
    dst = other;
    dst[0] = 2;
    dst.len()
}
