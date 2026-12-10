// A boxed future stored in a lock and awaited later. Each future captures a Noisy, which logs
// when the body of the future ends, or when the future is dropped before its first poll.
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use futures::future::{BoxFuture, FutureExt as _};
use parking_lot::Mutex;

/// A lock that holds at most one stored future.
pub type Slot<'a> = Mutex<Option<BoxFuture<'a, u64>>>;

/// Stores a future that returns x + id. The future it replaces is dropped unpolled.
pub fn store<'a>(slot: &Slot<'a>, log: &'a AtomicUsize, id: usize, x: u64) {
    let noisy = Noisy { log, id };
    let fut = async move {
        let noisy = noisy;
        x + noisy.id as u64
    };
    let old = core::mem::replace(&mut *slot.lock(), Some(fut.boxed()));
    drop(old);
}

/// Stores a future made with Box::pin and an unsizing coercion.
pub fn store_pinned<'a>(slot: &Slot<'a>, log: &'a AtomicUsize, id: usize, x: u64) {
    let noisy = Noisy { log, id };
    let fut: BoxFuture<'a, u64> = Box::pin(async move {
        let noisy = noisy;
        x * 2 + noisy.id as u64
    });
    *slot.lock() = Some(fut);
}

/// Takes the stored future out of the lock and awaits it.
pub async fn f(slot: &Slot<'_>) -> u64 {
    let fut = slot.lock().take();
    match fut {
        Some(fut) => fut.await,
        None => 0,
    }
}
