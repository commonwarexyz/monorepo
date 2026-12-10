// The guard is forgotten inside a wrapper struct, so its drop never runs.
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

pub struct Wrap<'a>(ext::Guard<'a>);

pub fn f(m: &ext::Mutex) {
    let mut guard = m.lock();
    guard.set(1);
    core::mem::forget(Wrap(guard));
}
