// Two fields of the struct get the same proof-side name.
pub struct Buf {
    len: u8,
    cap: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len + b.cap
}
