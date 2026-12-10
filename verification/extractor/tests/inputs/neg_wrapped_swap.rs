// A generated callee typed for the wrapper replaces its reference with another argument.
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
}

pub fn swap_in<T>(l: &mut ext::Lim<T>, t: T) -> T {
    std::mem::replace(&mut l.inner, t)
}

pub fn f(x: &mut Vec<u64>, y: &mut Vec<u64>) {
    let mut h = ext::lim(x);
    let _old = swap_in(&mut h, y);
}
