// Vec<Box<u8>> and Vec<u8> have one Lean type, but a reserve of 2^62 more elements panics only
// for the boxes (8 bytes each). The model sizes the request by the Lean type, so it is rejected.
pub fn f(v: &mut Vec<Box<u8>>) {
    v.reserve(1 << 62);
}
