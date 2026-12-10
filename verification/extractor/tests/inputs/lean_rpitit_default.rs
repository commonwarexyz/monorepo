//! A provided method with a hidden result type: an impl that replaces it gives the field its
//! own type, an impl that keeps the default takes the class's uninterpreted default. Rust:
//! f() = 22.

pub trait Src {
    fn base(&self) -> u64;

    fn items(&self) -> impl Iterator<Item = u64> {
        0..3
    }
}

pub struct A;

pub struct B;

impl Src for A {
    fn base(&self) -> u64 {
        1
    }
}

impl Src for B {
    fn base(&self) -> u64 {
        2
    }

    fn items(&self) -> impl Iterator<Item = u64> {
        10..12
    }
}

pub fn f() -> u64 {
    let mut t = 0;
    for x in B.items() {
        t += x;
    }
    t + A.base()
}
