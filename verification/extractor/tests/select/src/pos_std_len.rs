//! ExactSizeIterator::len of a range: the provided method of the hand class (Std/ExactSize.lean),
//! whose instance at Range<usize> takes the instance of Iterator rustc chose.
pub fn f(a: usize, b: usize) -> usize {
    (a..b).len()
}
