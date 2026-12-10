// A lock may not hold a closure: a cell of the world holds first-order data only.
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

pub struct Job<F> {
    pub run: F,
}

pub fn f<F: FnOnce() -> u64>(m: &ext::Mutex<Job<F>>, g: F) -> u64 {
    let old = m.replace(Job { run: g });
    (old.run)()
}
