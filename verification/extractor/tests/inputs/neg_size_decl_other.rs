// The model takes the size of Option<T>, which is no type parameter of the function: no call can
// bind it, and the call is refused.
pub mod ext {
    pub struct Table<T>(pub Option<T>);
    impl<T> Table<T> {
        pub fn grow(_n: usize) {}
    }
}

pub fn f() {
    ext::Table::<u64>::grow(3);
}
