// A future that holds a guard is boxed behind a trait object, whose drop the translation
// does not run. The guard is no ticket, so its drop would be lost.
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

    impl Drop for Guard<'_> {
        fn drop(&mut self) {}
    }
}

use std::future::Future;
use std::pin::Pin;

async fn hold(guard: ext::Guard<'_>) -> u64 {
    drop(guard);
    1
}

pub async fn f(m: &ext::Mutex) -> u64 {
    let fut = hold(m.lock());
    let boxed: Pin<Box<dyn Future<Output = u64> + '_>> = Box::pin(fut);
    boxed.await
}
