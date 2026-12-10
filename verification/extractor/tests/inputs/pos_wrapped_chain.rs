// A value that wraps mutable references at type parameters of data types without a Drop impl
// is a handle on every place it borrows (bytes Limit<Chain<Limit<&mut A>, &mut B>>). After each
// write to the handle, each place is read back from the field that holds its reference.
pub mod ext {
    pub struct Lim<T> {
        pub inner: T,
        pub n: usize,
    }

    pub struct Ch<A, B> {
        pub a: A,
        pub b: B,
    }

    pub fn lim<T>(inner: T, n: usize) -> Lim<T> {
        Lim { inner, n }
    }

    pub fn ch<A, B>(a: A, b: B) -> Ch<A, B> {
        Ch { a, b }
    }

    pub fn fill<T>(t: &mut T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>, y: &mut Vec<u64>) {
    let mut h = ext::lim(ext::ch(ext::lim(x, 3), y), 5);
    ext::fill(&mut h);
}
