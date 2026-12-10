// A Release store is the weak store with the release ordering.
use std::sync::atomic::{AtomicU8, Ordering};

pub fn f(a: &AtomicU8) {
    a.store(1, Ordering::Release)
}
