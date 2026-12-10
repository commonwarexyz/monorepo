// A Box over an allocator of its own: Rust frees it through Loud::deallocate, which panics.
// Lean would write the box as its content and return the value. Refused at the type.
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

pub fn f(b: Box<u64, Loud>) -> u64 {
    let v = *b;
    v
}
