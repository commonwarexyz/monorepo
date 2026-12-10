// Two entries of the field table name the same field.
pub struct Buf {
    len: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len
}
