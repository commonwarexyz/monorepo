// A data type of another crate that stores a value of its parameter does not live in a cell
// over a future: the Cell instance that crate wrote for it asks for the parameter's instance.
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

pub fn f<F: std::future::Future<Output = u64>>(
    m: &ext::Mutex<xcell_a::Plain<F>>,
    s: xcell_a::Plain<F>,
) -> xcell_a::Plain<F> {
    m.replace(s)
}
