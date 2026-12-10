// The impl Trait result of a generated function whose hidden type has a Drop impl: the drop
// of the result runs that code, so it stays.
pub struct D(pub u8);

impl Drop for D {
    fn drop(&mut self) {}
}

fn make(x: u8) -> impl Sized {
    D(x)
}

pub fn f(x: u8) -> u8 {
    let _d = make(x);
    7
}
