// Arithmetic on a pointer whose pointee is not u8 has no row.
pub fn f(p: *mut u8) -> *mut u32 {
    unsafe { p.cast::<u32>().add(1) }
}
