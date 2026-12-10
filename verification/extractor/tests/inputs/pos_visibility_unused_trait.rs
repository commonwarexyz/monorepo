// A trait of this crate that no extracted code uses, with an impl whose method only the
// coverage table runs: the generated files declare no class for it, and visibility.txt lists
// none.
pub trait Other {
    fn h(&self) -> u8;
}

pub struct B;

impl Other for B {
    fn h(&self) -> u8 {
        2
    }
}

pub fn f() -> u8 {
    1
}
