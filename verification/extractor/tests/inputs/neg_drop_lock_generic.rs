// A lock whose value runs code at its drop goes to a generic sink that drops it.
pub mod ext {
    use std::cell::UnsafeCell;
    pub struct Mutex<T> {
        value: UnsafeCell<T>,
    }
    impl<T> Mutex<T> {
        pub fn new(value: T) -> Self {
            Self { value: UnsafeCell::new(value) }
        }
    }
}
pub struct Loud(pub u8);
impl Drop for Loud {
    fn drop(&mut self) {}
}
fn sink<T>(_t: T) {}
pub fn f(m: ext::Mutex<Loud>) -> u8 {
    sink(m);
    0
}
