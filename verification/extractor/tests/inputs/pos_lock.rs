// A lock guard is a value: reads and writes go through it, and its drop is a model of its
// own, which is where the lock is released.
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
        pub fn get(&self) -> u64 {
            self.lock.value.get()
        }

        pub fn set(&mut self, value: u64) {
            self.lock.value.set(value);
        }
    }

    impl Drop for Guard<'_> {
        fn drop(&mut self) {}
    }
}

pub fn f(m: &ext::Mutex) -> u64 {
    let mut guard = m.lock();
    let old = guard.get();
    guard.set(old + 1);
    old
}
