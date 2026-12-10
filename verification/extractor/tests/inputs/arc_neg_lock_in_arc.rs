// A counted Arc drops its content at the last drop, so the drop of the Arc reaches a lock
// inside the content. The model of this lock drops nothing, so its value may not drop code.
use std::sync::Arc;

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

pub struct Batch {
    pub state: ext::Mutex<Loud>,
}

pub fn f(b: Arc<Batch>) -> u8 {
    let _ = b;
    0
}
