// An atomic made through From is Atomic::new of the value (core/src/sync/atomic.rs).
use std::sync::atomic::AtomicU64;

pub fn f() -> AtomicU64 {
    AtomicU64::from(3)
}
