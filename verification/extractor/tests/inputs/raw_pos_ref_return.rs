// A function that returns a reference made from a raw pointer returns a Ref, and its callers
// read it with Ref.get where they use it.
use std::sync::atomic::{AtomicUsize, Ordering};
pub struct Record { pub refs: AtomicUsize }
#[derive(Clone, Copy)]
pub struct Owner(*mut Record);
impl Owner {
    unsafe fn record<'a>(self) -> &'a Record {
        unsafe { &*self.0 }
    }
    unsafe fn refs<'a>(self) -> &'a AtomicUsize {
        &unsafe { self.record() }.refs
    }
}
pub fn f(o: Owner) -> usize {
    unsafe { o.refs() }.fetch_add(1, Ordering::Relaxed)
}
