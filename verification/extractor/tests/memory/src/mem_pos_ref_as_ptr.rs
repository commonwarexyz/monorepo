//! as_ptr of a Bytes reached through a reference made from a raw pointer: the reference is
//! read with Ref.get before the row uses it.
use bytes::Bytes;

pub struct Rec {
    b: Bytes,
}

pub fn f(b: Bytes) -> usize {
    let p = Box::into_raw(Box::new(Rec { b }));
    // SAFETY: p was made by Box::into_raw just before and is never freed here.
    let r = unsafe { &*p };
    r.b.as_ptr().addr()
}
