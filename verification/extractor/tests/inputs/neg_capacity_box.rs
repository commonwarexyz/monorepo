// Box<u8> and u8 have one Lean type and different sizes: 2^62 elements of Box<u8> pass
// isize::MAX bytes and Rust panics, while 2^62 bytes do not.
pub fn f(n: usize) -> usize {
    let v: Vec<Box<u8>> = Vec::with_capacity(n);
    v.len()
}
