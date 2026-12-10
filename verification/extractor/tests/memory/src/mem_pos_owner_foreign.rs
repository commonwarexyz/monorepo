//! A Bytes that the caller made by from_owner over a type of its own, dropped here next to one
//! this crate makes: the drop runs the destructor that the crate's table gives the tag, and the
//! table hands a tag it does not decode to the table it is built over, which the crate's
//! instance takes as callerOwners.
use bytes::Bytes;
use std::ptr::NonNull;

pub struct Mine {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the view is read-only.
unsafe impl Send for Mine {}

impl AsRef<[u8]> for Mine {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the caller of f gives a live region of len bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

pub fn f(theirs: Bytes, ptr: NonNull<u8>, len: usize) -> (Bytes, usize) {
    let mine = Bytes::from_owner(Mine { ptr, len });
    let n = theirs.len();
    drop(theirs);
    (mine, n)
}
