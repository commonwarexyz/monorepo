// as_ptr of a slice value has no row unless it is the source of one copy.
pub fn f(v: &Vec<u8>) -> usize {
    let s: &[u8] = v.as_ref();
    s.as_ptr().addr()
}
