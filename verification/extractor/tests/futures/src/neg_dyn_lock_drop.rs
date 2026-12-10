// A lock dropped with a stored future in it. Rust drops the future with the lock, and the model of
// a lock runs nothing at its drop, so the drop is refused.
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use futures::future::{BoxFuture, FutureExt as _};
use parking_lot::Mutex;

pub fn f(log: &AtomicUsize) {
    let noisy = Noisy { log, id: 1 };
    let fut = async move {
        let noisy = noisy;
        noisy.id as u64
    };
    let lock: Mutex<Option<BoxFuture<'_, u64>>> = Mutex::new(Some(fut.boxed()));
    drop(lock);
}
