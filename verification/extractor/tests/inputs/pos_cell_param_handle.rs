// A data type that keeps a value of its type parameter only under the handle of another cell
// stores the handle: its Cell instance asks for no instance of the parameter, so a lock may
// hold it over a future.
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

pub fn f<F: std::future::Future<Output = u64>>(m: &ext::Mutex<Slot<F>>, s: Slot<F>) -> Slot<F> {
    m.replace(s)
}
