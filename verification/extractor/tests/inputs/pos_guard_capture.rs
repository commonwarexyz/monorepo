// A guard moves into an async body. A drop of the unpolled future drops what it captured, so
// the body starts owing the drop of the guard, and owes it again at its own await.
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

async fn hold(guard: ext::Guard<'_>) -> u64 {
    pause().await;
    guard.get()
}

pub async fn f(m: &ext::Mutex) -> u64 {
    let guard = m.lock();
    hold(guard).await
}
