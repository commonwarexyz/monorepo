// An atomic made through Default is Atomic::new of zero, or of false for bool
// (core/src/sync/atomic.rs: Self::new(Default::default()) and Self::new(false)).
use std::sync::atomic::{AtomicBool, AtomicU64};

pub fn f() -> AtomicU64 {
    AtomicU64::default()
}

pub fn g() -> AtomicBool {
    AtomicBool::default()
}
