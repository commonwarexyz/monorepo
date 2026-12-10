// A hand model that owns a value of an associated type of its type parameter: the value is owned
// as much as a value of the parameter itself.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub mod ext {
    pub trait Has {
        type Inner;
    }
    pub struct Holder;
    impl Has for Holder {
        type Inner = super::Loud;
    }
    pub fn keep<H: Has>(_x: H::Inner) {}
}

pub fn f(l: Loud) {
    ext::keep::<ext::Holder>(l)
}
