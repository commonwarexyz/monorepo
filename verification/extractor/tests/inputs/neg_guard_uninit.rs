// The guard is moved into MaybeUninit inside an enum, which never runs its drop.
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
    let _kept = std::mem::MaybeUninit::new(Some((0u8, guard)));
}
