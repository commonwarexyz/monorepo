// A trait method whose hidden result type depends on a type parameter of the method has no
// field in the generated class. The instance of an impl leaves it out.
pub mod ext {
    pub trait Src {
        fn items<X: Copy>(&self, x: X) -> impl Iterator<Item = u8>;
        fn n(&self) -> u8;
    }
}
use ext::Src;
pub struct A;
impl Src for A {
    fn items<X: Copy>(&self, _x: X) -> impl Iterator<Item = u8> {
        std::iter::empty()
    }
    fn n(&self) -> u8 {
        1
    }
}
fn get<T: Src>(t: &T) -> u8 {
    t.n()
}
pub fn f(a: &A) -> u8 {
    get(a)
}
