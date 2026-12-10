// Vec indexing at usize, a slice indexed at a range, an array at a range: each impl rustc
// chose is bound by name (table NAMED) and computes as Rust does.
pub fn f(v: Vec<u8>, s: &[u8], a: [u8; 4]) -> u8 {
    v[1] + s[1..][0] + a[..2][1]
}
