// A lock holds a value of a local data type. That type gets a Cell instance, and so does every
// local type inside it.
pub mod ext {
    use std::cell::UnsafeCell;

    pub struct Mutex<T> {
        value: UnsafeCell<T>,
    }

    impl<T> Mutex<T> {
        pub fn new(value: T) -> Self {
            Self { value: UnsafeCell::new(value) }
        }

        pub fn replace(&self, value: T) -> T {
            unsafe { std::ptr::replace(self.value.get(), value) }
        }
    }
}

pub enum Phase {
    Idle,
    Busy(u64, u8),
    Done(Result<u32, bool>),
}

pub struct Window<T> {
    pub start: u64,
    pub items: Vec<T>,
    pub phase: Phase,
}

pub fn f(m: &ext::Mutex<Window<u16>>) -> u64 {
    let old = m.replace(Window { start: 1, items: Vec::new(), phase: Phase::Idle });
    old.start
}
