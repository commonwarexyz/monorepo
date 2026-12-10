// The guard's Destruct instance is its drop model, but the vector goes to code of another
// crate, whose model may keep it where no drop runs.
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
    ext::keep(held);
}
