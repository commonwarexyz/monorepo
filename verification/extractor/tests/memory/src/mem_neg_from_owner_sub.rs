//! from_owner of a local type whose as_ref returns a part of the slice it makes.
use bytes::Bytes;
use std::ptr::NonNull;

pub struct Tail {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the view is read-only.
unsafe impl Send for Tail {}

impl AsRef<[u8]> for Tail {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        let s = unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) };
        &s[1..]
    }
}

pub fn f(ptr: NonNull<u8>, len: usize) -> Bytes {
    Bytes::from_owner(Tail { ptr, len })
}
