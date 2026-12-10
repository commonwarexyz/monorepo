//! Iterator::flat_map whose inner iterator is a Map over a range (Std/Flatten.lean), as the one
//! of Tail::cursor: an empty inner iterator first, then the items 10, 20 and 21.
pub fn f() -> Option<usize> {
    let mut it = (0..3usize).flat_map(|i| (0..i).map(move |j| 10 * i + j));
    it.next();
    it.next();
    it.next()
}
