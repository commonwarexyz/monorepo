// A future that is dropped before its first poll drops what it captured and nothing else.
// start builds the Bomb only when it runs, inside the body of f.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct Bomb(pub AtomicUsize);

impl Drop for Bomb {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

async fn inner<F: core::future::Future<Output = ()>>(b: Bomb, other: F) {
    other.await;
    drop(b);
}

fn start<F: core::future::Future<Output = ()>>(c: AtomicUsize, other: F) -> impl core::future::Future<Output = ()> {
    inner(Bomb(c), other)
}

pub async fn f<F: core::future::Future<Output = ()>>(c: AtomicUsize, other: F) {
    start(c, other).await;
}
