// A copy between two raw regions has no row.
pub fn f(p: *const u8, q: *mut u8, n: usize) {
    unsafe { std::ptr::copy_nonoverlapping(p, q, n) };
}
