// An entry of the field table names a field the struct does not have.
pub struct Buf {
    len: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len
}
