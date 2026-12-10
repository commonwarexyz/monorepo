// The guard's Destruct instance is its drop model, but a closure captures it. A Lean
// function value has no destructor, so a model that drops the closure would not run it.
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

pub fn f(m: &ext::Mutex) -> impl FnOnce() + '_ {
    let mut guard = m.lock();
    guard.set(1);
    move || drop(guard)
}
