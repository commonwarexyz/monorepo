// Data types of a crate that the cases xcell_b_* import (tests/run.sh, two crates). Its roots
// name Slot and Plain in full, so both are generated without a function.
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

pub struct Slot<F> {
    pub state: ext::Mutex<Option<F>>,
    pub key: Option<usize>,
}

pub struct Plain<T> {
    pub value: T,
}
