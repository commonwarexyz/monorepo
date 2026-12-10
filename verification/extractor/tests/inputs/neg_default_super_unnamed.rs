// The default body of a calls base of the supertrait Base at Self. X replaces a, so Y's
// instance sets a from the default body and binds the instance of Base at Y by name. rustc
// chose impl Base for Y in the module ext, which an opaque pattern cuts off: no generated
// instance stands for it, so it is refused.
pub trait Base {
    fn base(&self) -> u64;
}

pub trait T: Base {
    fn a(&self) -> u64 {
        self.base() + 1
    }
}

pub mod ext {
    pub struct Y;

    impl super::Base for Y {
        fn base(&self) -> u64 {
            2
        }
    }
}

pub struct X;

impl Base for X {
    fn base(&self) -> u64 {
        1
    }
}

impl T for X {
    fn a(&self) -> u64 {
        0
    }
}

impl T for ext::Y {}

pub fn f() -> u64 {
    ext::Y.a() + X.a()
}
