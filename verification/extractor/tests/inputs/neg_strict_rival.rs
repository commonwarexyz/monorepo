// rustc chose impl<T: Copy> Tr for Foo<T> at Foo<&L>, a reference being Copy. Lean's goal is
// Tr (Foo L), where the hand model of impl Tr for Foo<L> applies too (models StrictModel.lean).
// The two impls are coherent: L is not Copy.
pub mod ext {
    pub trait Tr {
        fn go(&self) -> u8;
    }
    pub struct Foo<T>(pub T);
    pub struct L;
    impl<T: Copy> Tr for Foo<T> {
        fn go(&self) -> u8 {
            1
        }
    }
    impl Tr for Foo<L> {
        fn go(&self) -> u8 {
            2
        }
    }
}

pub fn f(x: ext::Foo<&ext::L>) -> u8 {
    ext::Tr::go(&x)
}
