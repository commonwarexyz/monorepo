//! A generic function that takes a FlatMap whose inner type its caller chooses, and calls next:
//! rustc selects core's impl of Iterator for FlatMap at that inner type, which is refused there
//! (exact.rs flat_map_impl), while the call of flat_map in f is accepted.
fn first<U: Iterator<Item = u8>, F: FnMut(u8) -> U>(
    mut it: std::iter::FlatMap<std::ops::Range<u8>, U, F>,
) -> Option<u8> {
    it.next()
}

pub fn f() -> Option<u8> {
    first((0..2u8).flat_map(|x| x..x + 1))
}
