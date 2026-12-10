// A cache of in-flight fetches. Slot k holds the fetch of key k while it is in flight, the
// number of waiters that joined it, and its value once it ran. A waiter dropped before it ran
// leaves the fetch, and the last one to leave drops the fetch unpolled. Each fetch captures a
// Noisy, which logs when its body ends or when the fetch is dropped unpolled.
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use futures::future::{BoxFuture, FutureExt as _};
use parking_lot::Mutex;

/// The state of one key.
pub struct Slot<'a> {
    pub fetch: Option<BoxFuture<'a, u64>>,
    pub waiters: usize,
    pub value: Option<u64>,
}

/// One waiter of the fetch of key. Dropped while armed, it leaves the fetch.
pub struct Waiter<'a, 'b> {
    cache: &'b Mutex<Vec<Slot<'a>>>,
    key: usize,
    armed: bool,
}

/// Joins the fetch of key, or starts one that returns 100 + id.
pub fn join<'a, 'b>(cache: &'b Mutex<Vec<Slot<'a>>>, key: usize, log: &'a AtomicUsize, id: usize) -> Waiter<'a, 'b> {
    let mut slots = cache.lock();
    if slots[key].fetch.is_none() && slots[key].value.is_none() {
        let noisy = Noisy { log, id };
        let fetch = async move {
            let noisy = noisy;
            100 + noisy.id as u64
        };
        slots[key].fetch = Some(fetch.boxed());
    }
    slots[key].waiters += 1;
    Waiter { cache, key, armed: true }
}

impl Waiter<'_, '_> {
    /// Runs the fetch if no other waiter took it, else reads the value it stored.
    pub async fn wait(mut self) -> u64 {
        let fetch = self.cache.lock()[self.key].fetch.take();
        let v = match fetch {
            Some(fetch) => {
                let v = fetch.await;
                self.cache.lock()[self.key].value = Some(v);
                v
            }
            None => self.cache.lock()[self.key].value.unwrap_or(0),
        };
        self.armed = false;
        self.cache.lock()[self.key].waiters -= 1;
        v
    }
}

impl Drop for Waiter<'_, '_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut slots = self.cache.lock();
        slots[self.key].waiters -= 1;
        if slots[self.key].waiters == 0 {
            let fetch = slots[self.key].fetch.take();
            drop(slots);
            drop(fetch);
        }
    }
}

/// Two waiters join the fetch of key 0, and the first is cancelled before its first poll: the
/// second runs the fetch. One waiter joins the fetch of key 1 and leaves: the fetch is dropped
/// unpolled.
pub async fn f<'a>(cache: &Mutex<Vec<Slot<'a>>>, log: &'a AtomicUsize) -> u64 {
    let a = join(cache, 0, log, 1);
    let b = join(cache, 0, log, 2);
    let cancelled = a.wait();
    drop(cancelled);
    let v = b.wait().await;
    let c = join(cache, 1, log, 3);
    drop(c);
    v
}
