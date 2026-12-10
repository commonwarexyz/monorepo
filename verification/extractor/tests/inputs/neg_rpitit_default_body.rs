//! A provided method with a hidden result type whose default body is generated: the class has
//! no field for it, since an instance could not give the default body's type. A call through
//! the class is refused where it is made.

pub trait Src {
    fn base(&self) -> u32;

    fn items(&self) -> impl Iterator<Item = u32> {
        0..3
    }
}

pub struct A;

pub struct B;

impl Src for A {
    fn base(&self) -> u32 {
        1
    }
}

impl Src for B {
    fn base(&self) -> u32 {
        2
    }

    fn items(&self) -> impl Iterator<Item = u32> {
        10..12
    }
}

pub fn f() -> u32 {
    let mut t = 0;
    for x in B.items() {
        t += x;
    }
    t + A.base()
}
