// Two fields of one struct, each borrowed by one wrapper inside another.
pub mod ext {
    pub struct Lim<T> {
        pub inner: T,
    }

    pub struct Ch<A, B> {
        pub a: A,
        pub b: B,
    }

    pub fn lim<T>(inner: T) -> Lim<T> {
        Lim { inner }
    }

    pub fn ch<A, B>(a: A, b: B) -> Ch<A, B> {
        Ch { a, b }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub struct S {
    pub v: Vec<u64>,
    pub w: Vec<u64>,
}

pub fn f(s: &mut S) -> usize {
    let mut h = ext::lim(ext::ch(&mut s.w, &mut s.v));
    ext::fill(&mut h);
    s.v.len() + 2 * s.w.len()
}
