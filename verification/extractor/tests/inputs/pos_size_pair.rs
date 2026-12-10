// The hand model of Map::with_capacity takes the size of the pair (K, V) (models SizeModel.lean),
// as the table of a map whose entries are (K, V) does. Each call binds it to the size rustc lays
// the tuple out with: 16 for (u64, u32), 2 for (u8, u8). A generic caller takes it as a binder.
pub mod ext {
    pub struct Map<K, V>(pub Option<(K, V)>);
    impl<K, V> Map<K, V> {
        pub fn with_capacity(_n: usize) {}
    }
}

pub fn generic<K, V>() {
    ext::Map::<K, V>::with_capacity(3);
}

pub fn f() {
    ext::Map::<u64, u32>::with_capacity(3);
    ext::Map::<u8, u8>::with_capacity(3);
    generic::<u64, u64>();
}
