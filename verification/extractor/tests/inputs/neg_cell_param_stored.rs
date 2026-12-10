// A data type that stores a value of its type parameter in a field of its own asks for the
// instance of the parameter: a lock may not hold it over a future.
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
    pub state: Option<F>,
    pub key: Option<usize>,
}

pub fn f<F: std::future::Future<Output = u64>>(m: &ext::Mutex<Slot<F>>, s: Slot<F>) -> Slot<F> {
    m.replace(s)
}
