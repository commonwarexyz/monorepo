// A closure in a method of a trait impl sizes a vector by a type parameter of the impl. Its
// maker is the field of an instance, which no call binds, so the size is refused. A closure
// that a function makes takes that function's binders (lean_size_async).
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}
pub struct Maker<T>(pub core::marker::PhantomData<T>);
impl<T> ext::Alloc for Maker<T> {
    fn alloc(&self, n: usize) -> usize {
        let make = |k: usize| Vec::<Pair<T>>::with_capacity(k).len();
        make(n)
    }
}
pub mod ext {
    pub trait Alloc {
        fn alloc(&self, n: usize) -> usize;
    }
}

pub fn f(n: usize) -> usize {
    ext::Alloc::alloc(&Maker::<u64>(core::marker::PhantomData), n)
}
