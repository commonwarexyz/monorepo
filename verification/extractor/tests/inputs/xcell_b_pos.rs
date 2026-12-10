// A data type of another crate lives in a cell over a future: the Cell instance that crate
// wrote for it asks for no instance of the parameter (reqs.txt of xcell_a).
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
    m: &ext::Mutex<xcell_a::Slot<F>>,
    s: xcell_a::Slot<F>,
) -> xcell_a::Slot<F> {
    m.replace(s)
}
