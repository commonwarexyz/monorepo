//! An inline const block over Self in the default body of a provided method that an impl
//! replaces (B), so that the class has a field for it with a default: the block is a definition
//! over the whole instance <Self as Width>, which a default body may not ask for (it calls only
//! the fields declared before its own). Refused with its location.

pub trait Width: Sized {
    const SIZE: usize;

    fn wide(&self) -> u64 {
        let v = const { Self::SIZE * 2 };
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

    fn wide(&self) -> u64 {
        Self::SIZE as u64 * 2
    }
}

pub fn f() -> u64 {
    A.wide() + B.wide()
}
