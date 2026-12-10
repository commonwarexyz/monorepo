// A SeqCst access in a function that seqcst_sites lists is emitted with the SeqCst ordering.
use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &AtomicU64) -> u64 {
    a.load(Ordering::SeqCst)
}
