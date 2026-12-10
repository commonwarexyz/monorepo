// A wrapper around a mutable slice.
pub mod ext {
    pub struct Lim<T> {
        pub inner: T,
    }

    pub fn lim<T>(inner: T) -> Lim<T> {
        Lim { inner }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(buf: &mut [u8]) {
    let mut h = ext::lim(buf);
    ext::fill(&mut h);
}
