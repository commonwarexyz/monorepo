// A line of the field table that is no entry: the field name is not quoted.
pub struct Buf {
    len: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len
}
