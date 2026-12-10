//! An inline const block over Self in a provided method that no impl replaces: a function over
//! any instance of the class. Rust: f() = 9_61.

pub trait Width: Sized {
    const SIZE: usize;

    fn plus(&self) -> u64 {
        let v = const { Self::SIZE + 1 };
        v as u64
    }
}

pub struct A;

pub struct B;

impl Width for A {
    const SIZE: usize = 8;
}

impl Width for B {
    const SIZE: usize = 60;
}

pub fn f() -> u64 {
    A.plus() * 100 + B.plus()
}
