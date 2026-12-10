// A read of *p has no row.
pub fn f(p: *const u64) -> u64 {
    unsafe { *p }
}
