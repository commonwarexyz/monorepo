// wrapping_add on a pointer has no row.
pub fn f(p: *const u8, n: usize) -> *const u8 {
    p.wrapping_add(n)
}
