// A data type without type arguments is one Lean type of its own, so its size is that of one
// Rust type, whatever its fields translate to.
pub struct WrapBox {
    pub b: Box<u8>,
}

pub fn f(n: usize) -> Vec<WrapBox> {
    Vec::with_capacity(n)
}
