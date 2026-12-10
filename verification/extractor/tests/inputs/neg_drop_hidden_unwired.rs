// The impl Trait result of a generated function is its hidden type: a drop of it runs the Drop
// impl of D, which must be extracted, as for a drop of a D.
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
