// A call through the class of a trait method that the class has no field for.
pub mod ext {
    pub trait Src {
        fn items<X: Copy>(&self, x: X) -> impl Iterator<Item = u8>;
    }
}
pub fn f<T: ext::Src>(t: &T) -> Option<u8> {
    t.items(0u8).next()
}
