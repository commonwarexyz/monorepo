// A std model drops a value it does not keep through core.marker.Destruct. The hand models
// declare that instance for the guard as its drop model, so a vector of guards runs the drop
// of each guard where Rust does. The generated file states that equation for Lean to check.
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
