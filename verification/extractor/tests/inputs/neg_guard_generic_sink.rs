// The guard goes to a generated generic function that forgets whatever it gets.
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
}

fn sink<T>(t: T) {
    std::mem::forget(t);
}

pub fn f(m: &ext::Mutex) {
    let mut guard = m.lock();
    guard.set(1);
    sink(guard);
}
