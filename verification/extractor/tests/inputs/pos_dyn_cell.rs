// A lock may hold a stored future: with dyn_futures, a dyn Future of the crate is data of its
// code, captures and answers (Core/DynFut.lean), so a type that holds one has a Cell instance.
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

use core::future::Future;
use core::pin::Pin;

pub struct Slot {
    pub fut: Option<Pin<Box<dyn Future<Output = u64>>>>,
    pub id: u64,
}

pub fn f(m: &ext::Mutex<Slot>, x: u64) -> u64 {
    let old = m.replace(Slot { fut: Some(Box::pin(async move { x + 1 })), id: 2 });
    old.id
}
