// A section that leaves out a field of its struct: the order of the Lean structure would be
// partly the table's and partly the Rust one.
pub struct Buf {
    len: u8,
    cap: u8,
}

pub fn f(b: &Buf) -> u8 {
    b.len + b.cap
}
