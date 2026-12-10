// The guard is forgotten, so its drop never runs. The model of a lock stores what was
// written through a guard at the drop of that guard, so it would lose this write.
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

pub fn f(m: &ext::Mutex) {
    let mut guard = m.lock();
    guard.set(1);
    std::mem::forget(guard);
}
