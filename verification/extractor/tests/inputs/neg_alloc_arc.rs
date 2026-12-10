// An Arc over an allocator of its own: the last Arc frees through Loud::deallocate. Refused at
// the type.
#![feature(allocator_api)]
use std::alloc::{AllocError, Allocator, Global, Layout};
use std::ptr::NonNull;

/// An allocator whose deallocate panics.
pub struct Loud;

unsafe impl Allocator for Loud {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        Global.allocate(layout)
    }
    unsafe fn deallocate(&self, _ptr: NonNull<u8>, _layout: Layout) {
        panic!("Loud::deallocate")
    }
}

use std::sync::Arc;

pub fn f(a: Arc<u64, Loud>) -> u64 {
    *a
}
