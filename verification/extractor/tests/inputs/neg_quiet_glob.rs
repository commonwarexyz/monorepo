// A type with a Drop impl of its own matches quiet_drop by a pattern only. Its destructor
// would be skipped without a reason that names it.
pub mod ext {
    pub struct Buf {
        pub len: u64,
    }

    impl Drop for Buf {
        fn drop(&mut self) {
            self.len = 0;
        }
    }
}

pub fn f(b: ext::Buf) -> u64 {
    b.len
}
