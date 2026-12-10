// A generated callee typed for the wrapper swaps the two references it holds.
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

pub fn flip<'a>(c: &mut ext::Ch<&'a mut Vec<u64>, &'a mut Vec<u64>>) {
    std::mem::swap(&mut c.a, &mut c.b);
}

pub fn f(x: &mut Vec<u64>, y: &mut Vec<u64>) {
    let mut h = ext::ch(x, y);
    flip(&mut h);
}
