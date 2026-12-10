// A crate that sets the global allocator: every Box and Vec of the program allocates and frees
// through Loud, whose dealloc panics. The models allocate and free running no code. Refused.
use std::alloc::{GlobalAlloc, Layout, System};

pub struct Loud;

unsafe impl GlobalAlloc for Loud {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        panic!("Loud::dealloc")
    }
}

#[global_allocator]
static A: Loud = Loud;

pub fn f(x: u64) -> u64 {
    let b = Box::new(x);
    *b
}
