// A lock guard is held while the function waits. If the future is dropped there, Rust runs
// the drop of the guard and releases the lock. The await owes that drop: a drop of the future
// there runs it, and on completion it runs at the end of the scope.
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

pub async fn f(m: &ext::Mutex) -> u64 {
    let guard = m.lock();
    pause().await;
    guard.get()
}
