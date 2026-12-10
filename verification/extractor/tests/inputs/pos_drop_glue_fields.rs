// The drop glue of a struct runs the drop of each field whose drop runs code, in declaration
// order, and skips the others.
pub struct D(pub u8);

impl Drop for D {
    fn drop(&mut self) {}
}

pub struct S {
    pub a: D,
    pub n: u8,
    pub b: Option<D>,
}

pub fn f(s: S) -> u8 {
    s.n
}
