// A quiet_drop entry for a type whose Drop impl writes through a pointer must list that
// destructor in its field destructors.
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
