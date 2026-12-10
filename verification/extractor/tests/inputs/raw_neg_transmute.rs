// transmute has no row.
pub fn f(p: *const u8) -> usize {
    unsafe { std::mem::transmute::<*const u8, usize>(p) }
}
