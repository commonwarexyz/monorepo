// An adapter with a Drop impl of its own could change the borrowed place when it is dropped,
// so the place is not the referent in its field.
pub mod ext {
    pub struct Lim<T> {
        pub inner: T,
    }

    impl<T> Drop for Lim<T> {
        fn drop(&mut self) {}
    }

    pub fn lim<T>(inner: T) -> Lim<T> {
        Lim { inner }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>) {
    let mut h = ext::lim(x);
    ext::fill(&mut h);
}
