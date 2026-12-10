// rustc chose impl<T: Copy> Tr for Foo<T> at Foo<&L>. Lean's goal is Tr (Foo L), where only
// the hand model of that impl applies (models StrictModel.lean). No row of NAMED says that the
// model stands for the impl, so the use is refused.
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
}

pub fn f(x: ext::Foo<&ext::L>) -> u8 {
    ext::Tr::go(&x)
}
