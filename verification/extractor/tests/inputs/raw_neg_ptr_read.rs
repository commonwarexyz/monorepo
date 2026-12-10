// A typed read through a raw pointer has no row.
pub fn f(p: *const u64) -> u64 {
    unsafe { std::ptr::read(p) }
}
