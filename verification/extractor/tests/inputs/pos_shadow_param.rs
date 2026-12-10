// The local buf shadows the parameter buf. Each gets a Lean name of its own, so the
// write-back of the parameter does not hide the reference the code reads after it.
pub mod ext {
    pub fn view(b: &mut [u8]) -> &mut [u8] {
        b
    }
}

pub fn f(buf: &mut [u8]) -> usize {
    let buf = ext::view(buf);
    buf[0] = 1;
    buf.len()
}
