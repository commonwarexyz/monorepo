// realloc has no row.
use std::alloc::{realloc, Layout};
pub fn f(p: *mut u8, l: Layout, n: usize) -> *mut u8 {
    unsafe { realloc(p, l, n) }
}
