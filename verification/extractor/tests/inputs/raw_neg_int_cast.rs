// n as *const T is an int-to-pointer cast with provenance.
pub fn f(n: usize) -> *const u8 {
    n as *const u8
}
