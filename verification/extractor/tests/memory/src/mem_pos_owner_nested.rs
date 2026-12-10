//! An owner whose destructor drops a Bytes it holds (a nested from_owner Bytes in Rust when
//! inner is one): the table runs the owner's generated destructor, and the Bytes it drops runs
//! the uninterpreted drop of ownerDropsNested, never undefined behaviour.
use bytes::Bytes;
use std::ptr::NonNull;

pub struct Wrap {
    inner: Bytes,
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the view is read-only.
unsafe impl Send for Wrap {}

impl AsRef<[u8]> for Wrap {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

pub fn f(inner: Bytes, ptr: NonNull<u8>, len: usize) -> Bytes {
    Bytes::from_owner(Wrap { inner, ptr, len })
}
