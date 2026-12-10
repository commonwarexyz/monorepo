// as_ptr of a &'static [u8] of the signature is the row staticSlice.
pub fn f(s: &'static [u8]) -> *const u8 {
    s.as_ptr()
}
