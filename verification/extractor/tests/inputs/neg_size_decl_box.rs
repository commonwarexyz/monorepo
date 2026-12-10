// Box<u8> and u8 are both U8 in Lean: no size of the Lean type is the size of both, so the call
// is refused.
pub mod ext {
    pub struct Table<T>(pub Option<T>);
    impl<T> Table<T> {
        pub fn grow(_n: usize) {}
    }
}

pub fn f() {
    ext::Table::<Box<u8>>::grow(3);
}
