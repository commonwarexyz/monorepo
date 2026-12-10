// A std model gets a vector of guards. No hand instance of Destruct says that a drop of a
// guard runs its drop model, so where the vector is dropped the model would skip it.
pub mod ext {
    use std::cell::Cell;

    pub struct Mutex {
        value: Cell<u64>,
    }

    pub struct Guard<'a> {
        lock: &'a Mutex,
    }

    impl Mutex {
        pub fn lock(&self) -> Guard<'_> {
            Guard { lock: self }
        }
    }

    impl Guard<'_> {
        pub fn set(&mut self, value: u64) {
            self.lock.value.set(value);
        }
    }

    impl Drop for Guard<'_> {
        fn drop(&mut self) {}
    }

    pub fn keep(_guards: Vec<Guard<'_>>) {}
}

pub fn f(m: &ext::Mutex) {
    let mut guard = m.lock();
    guard.set(1);
    let mut held = Vec::new();
    held.push(guard);
    drop(held);
}
