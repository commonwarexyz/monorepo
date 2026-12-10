// The hand model of Table::grow takes the size of T (models SizeModel.lean). Each call binds it
// to the size rustc lays the argument out with: 8 for u64, 4 for (u8, u16).
pub mod ext {
    pub struct Table<T>(pub Option<T>);
    impl<T> Table<T> {
        pub fn grow(_n: usize) {}
    }
}

pub fn f() {
    ext::Table::<u64>::grow(3);
    ext::Table::<(u8, u16)>::grow(3);
}
