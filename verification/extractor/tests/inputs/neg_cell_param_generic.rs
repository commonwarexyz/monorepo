// A generic definition has no Cell instance for a type parameter whose value the cell stores.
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

pub struct Window<T> {
    pub start: u64,
    pub items: Vec<T>,
}

pub fn f<T>(m: &ext::Mutex<Window<T>>, w: Window<T>) -> Window<T> {
    m.replace(w)
}
