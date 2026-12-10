// offset_from has no row.
pub fn f(p: *const u8, q: *const u8) -> isize {
    unsafe { p.offset_from(q) }
}
