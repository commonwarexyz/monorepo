// An int-to-pointer cast with provenance has no row.
pub fn f(n: usize) -> *const u8 {
    std::ptr::with_exposed_provenance(n)
}
