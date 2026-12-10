// Box::into_raw of a Box::new is the row boxIntoRaw, with the tag and layout of the type.
use std::sync::atomic::AtomicUsize;
pub struct Record { pub refs: AtomicUsize, pub n: u64 }
pub fn f(n: u64) -> *mut Record {
    Box::into_raw(Box::new(Record { refs: AtomicUsize::new(1), n }))
}
