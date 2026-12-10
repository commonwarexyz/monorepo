//! Two owner types: the table decodes each by its tag, and any other tag runs the
//! uninterpreted drop.
use bytes::Bytes;
use std::ptr::NonNull;

pub struct First {
    ptr: NonNull<u8>,
    len: usize,
}

pub struct Second {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the views are read-only.
unsafe impl Send for First {}
// SAFETY: the views are read-only.
unsafe impl Send for Second {}

impl AsRef<[u8]> for First {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsRef<[u8]> for Second {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

pub fn f(ptr: NonNull<u8>, len: usize, first: bool) -> Bytes {
    if first {
        Bytes::from_owner(First { ptr, len })
    } else {
        Bytes::from_owner(Second { ptr, len })
    }
}
