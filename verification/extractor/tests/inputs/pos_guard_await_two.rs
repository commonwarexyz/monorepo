// Two guards are held across one await. A drop of the future runs both drops in the order
// of the drop path of the await: the guard declared last first.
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

pub async fn f(a: &ext::Mutex, b: &ext::Mutex) -> u64 {
    let first = a.lock();
    let second = b.lock();
    pause().await;
    first.get() + second.get()
}
