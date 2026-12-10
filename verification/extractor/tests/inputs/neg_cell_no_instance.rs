// A lock may not hold a type of another crate whose model has no Cell instance.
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

pub fn f(m: &ext::Mutex<std::time::Duration>) -> u64 {
    m.replace(std::time::Duration::ZERO).as_secs()
}
