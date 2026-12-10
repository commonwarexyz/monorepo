// A Weak gives back its count and never drops the value, so a destructor of the value is
// not reached through it.
pub mod ext {
    pub struct Loud {
        pub hits: u64,
    }

    impl Drop for Loud {
        fn drop(&mut self) {
            self.hits = 0;
        }
    }

    pub struct Holder {
        pub weak: std::sync::Weak<Loud>,
        pub len: u64,
    }
}

pub fn f(h: ext::Holder) -> u64 {
    h.len
}
