// A guard moves into a closure that a call returns. A closure that is dropped without a call
// drops the guard, and the translation of a closure has no destructor: refused. An async body
// is followed instead (pos_guard_capture).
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
    }

    impl Drop for Guard<'_> {
        fn drop(&mut self) {}
    }
}

async fn pause() {}

fn hold(guard: ext::Guard<'_>) -> impl Fn() -> u64 + '_ {
    move || guard.get()
}

pub fn f(m: &ext::Mutex) -> u64 {
    let guard = m.lock();
    let read = hold(guard);
    read()
}
