//! from_owner of a local type whose as_ref ends in from_raw_parts: the companion as_ref_at
//! gives Bytes.fromOwner the address of the view.
use bytes::Bytes;
use std::ptr::NonNull;

pub struct View {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the view is read-only.
unsafe impl Send for View {}

impl AsRef<[u8]> for View {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

pub fn f(ptr: NonNull<u8>, len: usize) -> Bytes {
    Bytes::from_owner(View { ptr, len })
}
