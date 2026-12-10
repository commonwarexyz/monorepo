// The associated type at a generic caller: <H as Has>::Inner does not normalize in the body of g,
// which is extracted once for every H, so the rule holds there whatever its callers choose.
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

pub fn g<H: ext::Has>(x: H::Inner) {
    ext::keep::<H>(x)
}

pub fn f(l: Loud) {
    g::<ext::Holder>(l)
}
