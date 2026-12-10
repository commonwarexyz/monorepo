// ptr::copy has no row.
pub fn f(p: *const u8, q: *mut u8, n: usize) {
    unsafe { std::ptr::copy(p, q, n) };
}
