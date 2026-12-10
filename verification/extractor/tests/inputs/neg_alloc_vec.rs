// A Vec over an allocator of its own: Rust allocates through Loud at the push and frees through
// it at the end. Lean would write the vector as an Array. Refused at the type.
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

pub fn f(mut v: Vec<u8, Loud>) -> usize {
    v.push(1);
    v.len()
}
