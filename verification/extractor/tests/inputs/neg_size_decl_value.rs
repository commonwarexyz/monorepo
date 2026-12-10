// A call through the function item would skip the binding of the size: the item is refused as
// a value.
pub mod ext {
    pub struct Table<T>(pub Option<T>);
    impl<T> Table<T> {
        pub fn grow(_n: usize) {}
    }
}

pub fn f() {
    let g = ext::Table::<u64>::grow;
    g(3);
}
