// A drop of a local type whose Drop impl is not extracted: its destructor is wired to the
// instance of that impl, which no generated file declares.
pub struct D(pub u8);

impl Drop for D {
    fn drop(&mut self) {}
}

pub fn f(d: D) -> u8 {
    d.0
}
