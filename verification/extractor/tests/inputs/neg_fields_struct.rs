// A section of the field table names no struct of its crate.
pub struct Buf {
    len: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len
}
