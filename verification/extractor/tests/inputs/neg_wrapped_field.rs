// The reference sits inside an Option in the adapter, so no field holds it as it was passed.
pub mod ext {
    pub struct Opt<T> {
        pub inner: Option<T>,
    }

    pub fn opt<T>(t: T) -> Opt<T> {
        Opt { inner: Some(t) }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>) {
    let mut h = ext::opt(x);
    ext::fill(&mut h);
}
