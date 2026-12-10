// A callee that takes a value wrapping references by value and returns nothing could keep the
// references somewhere the caller cannot see.
pub mod ext {
    pub struct Lim<T> {
        pub inner: T,
    }

    pub fn lim<T>(inner: T) -> Lim<T> {
        Lim { inner }
    }

    pub fn eat<T>(t: T) {
        let _ = t;
    }
}

pub fn f(x: &mut Vec<u64>) {
    let h = ext::lim(x);
    ext::eat(h);
}
