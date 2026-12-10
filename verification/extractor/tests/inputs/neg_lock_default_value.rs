// Default::default of a lock taken as a function item: its value cannot live in a cell.
pub mod ext {
    use std::cell::UnsafeCell;
    pub struct Mutex<T> {
        value: UnsafeCell<T>,
    }
    impl<T> Mutex<T> {
        pub fn replace(&self, value: T) -> T {
            unsafe { std::ptr::replace(self.value.get(), value) }
        }
    }
    impl<T: Default> Default for Mutex<T> {
        fn default() -> Self {
            Self { value: UnsafeCell::new(T::default()) }
        }
    }
}
fn make<R, G: FnOnce() -> R>(g: G) -> R {
    g()
}
pub fn f() -> ext::Mutex<std::time::Duration> {
    make(<ext::Mutex<std::time::Duration> as Default>::default)
}
