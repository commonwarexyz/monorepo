// A lock may not hold a type that contains itself: the Cell pattern has no recursive encoder.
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

pub struct Node {
    pub value: u64,
    pub next: Option<Box<Node>>,
}

pub fn f(m: &ext::Mutex<Node>) -> u64 {
    m.replace(Node { value: 1, next: None }).value
}
