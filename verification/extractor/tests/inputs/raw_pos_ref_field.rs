// A reference made from a raw pointer is a Ref, and a use of a field reads it with Ref.get.
use std::sync::atomic::{AtomicUsize, Ordering};
pub struct Record { pub refs: AtomicUsize, pub n: u64 }
pub fn f(p: *const Record) -> usize {
    let r = unsafe { &*p };
    r.refs.fetch_add(1, Ordering::Relaxed)
}
