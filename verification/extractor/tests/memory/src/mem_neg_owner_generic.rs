//! A generic owner type. rustc lays out and drops each instantiation as a type of its own, and
//! the table finds an owner's destructor by the tag of its type: one entry for Wrap<T> would
//! decode every instantiation under one tag. So from_owner of a generic owner is refused.
use bytes::Bytes;
use std::ptr::NonNull;

pub struct Wrap<T> {
    extra: T,
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the view is read-only.
unsafe impl<T: Send> Send for Wrap<T> {}

impl<T> AsRef<[u8]> for Wrap<T> {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl<T> Wrap<T> {
    pub fn extra(&self) -> &T {
        &self.extra
    }
}

pub fn f(extra: u64, ptr: NonNull<u8>, len: usize) -> Bytes {
    Bytes::from_owner(Wrap { extra, ptr, len })
}
