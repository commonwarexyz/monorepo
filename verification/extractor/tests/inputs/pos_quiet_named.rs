// A type with a Drop impl of its own that quiet_drop names with a reason: its drop is
// assumed to release memory only, and the model runs no code for it.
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
