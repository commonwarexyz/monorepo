// Dropping a lock drops its value. The model of a lock is a handle to a cell and drops
// nothing, so a lock whose value has a destructor that can run code may not be dropped.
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

pub fn f(m: ext::Mutex<Loud>) -> u8 {
    let _ = m;
    0
}
