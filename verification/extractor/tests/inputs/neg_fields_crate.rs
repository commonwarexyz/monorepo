// A section of the field table names a crate that the run does not extract, so no run would
// check it.
pub struct Buf {
    len: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len
}
