// A type listed under no_drop that holds a value without a destructor: its drop runs nothing.
pub mod ext {
    pub struct Holder<T> {
        pub value: T,
    }
}

pub fn f(h: ext::Holder<Vec<u64>>) -> u64 {
    let _ = &h;
    42
}
