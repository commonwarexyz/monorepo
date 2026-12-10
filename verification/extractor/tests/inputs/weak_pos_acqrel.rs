// An AcqRel swap is the weak swap with the acquire-release ordering.
use std::sync::atomic::{AtomicUsize, Ordering};

pub fn f(a: &AtomicUsize) -> usize {
    a.swap(2, Ordering::AcqRel)
}
