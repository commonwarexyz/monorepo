// The guard is held across the await on one path only. A drop of the future there drops it
// when its drop flag is up, as Rust's drop elaboration does.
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

fn release(guard: ext::Guard<'_>) -> u64 {
    guard.get()
}

pub async fn f(m: &ext::Mutex, early: bool) -> u64 {
    let guard = m.lock();
    let mut out = 0;
    if early {
        out = release(guard);
    }
    pause().await;
    out
}
