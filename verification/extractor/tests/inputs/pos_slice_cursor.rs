// A mutable slice parameter that is re-pointed at its own tail in a loop, as a cursor that
// copies chunks into it does. Every write lands in the slice the caller passed.
pub fn f(mut src: &[u8], mut dst: &mut [u8]) {
    while !dst.is_empty() {
        if src.is_empty() {
            return;
        }
        let len = src.len().min(dst.len());
        dst[..len].copy_from_slice(&src[..len]);
        dst = &mut dst[len..];
        src = &src[len..];
    }
}
