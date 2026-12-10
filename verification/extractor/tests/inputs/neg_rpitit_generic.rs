//! A hidden result type that depends on a type parameter of the method has no field in the
//! class: a call through the class is refused where it is made.

pub trait Src {
    fn items_of<T: Copy + Into<u32>>(&self, t: T) -> impl Iterator<Item = u32>;
}

pub struct B;

impl Src for B {
    fn items_of<T: Copy + Into<u32>>(&self, t: T) -> impl Iterator<Item = u32> {
        0..t.into()
    }
}

pub fn count<S: Src>(s: &S) -> u32 {
    let mut n = 0;
    for _ in s.items_of(3u8) {
        n += 1;
    }
    n
}

pub fn f() -> u32 {
    count(&B)
}
