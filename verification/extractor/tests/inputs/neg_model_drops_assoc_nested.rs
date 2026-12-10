// A hand model that owns a value of an associated type of its type parameter inside a data type:
// Option<H::Inner> owns the value as much as H::Inner does.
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
    pub fn keep<H: Has>(_x: Option<H::Inner>) {}
}

pub fn f(l: Loud) {
    ext::keep::<ext::Holder>(Some(l))
}
