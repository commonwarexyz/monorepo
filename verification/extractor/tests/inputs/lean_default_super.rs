// The default body of a calls base of the supertrait Base at Self. X replaces a, so a is a
// field of the class. The instances of Y and W<Y> set it from the generated default body,
// each binding the instance of Base that rustc chose at its type by name: impl Base for Y,
// and impl<B: Base> Base for W<B>, which takes the instance at Y in turn.
pub trait Base {
    fn base(&self) -> u64;
}

pub trait T: Base {
    fn a(&self) -> u64 {
        self.base() + 1
    }
}

pub struct X;

pub struct Y;

pub struct W<B>(pub B);

impl Base for X {
    fn base(&self) -> u64 {
        1
    }
}

impl Base for Y {
    fn base(&self) -> u64 {
        2
    }
}

impl<B: Base> Base for W<B> {
    fn base(&self) -> u64 {
        self.0.base() * 10
    }
}

impl T for X {
    fn a(&self) -> u64 {
        0
    }
}

impl T for Y {}

impl<B: Base> T for W<B> {}

fn twice<S: T>(s: &S) -> u64 {
    s.a() * 2
}

pub fn f() -> (u64, u64, u64) {
    (twice(&Y), twice(&X), twice(&W(Y)))
}
