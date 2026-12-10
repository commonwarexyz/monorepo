// The hand model takes the size of (K × Option V) (models SizeModel.lean): a tuple whose parts
// are not all type parameters of the function, so no call can bind it.
pub mod ext {
    pub struct Map<K, V>(pub Option<(K, V)>);
    impl<K, V> Map<K, V> {
        pub fn with_capacity(_n: usize) {}
    }
}

pub fn f() {
    ext::Map::<u64, u32>::with_capacity(3);
}
