//! Bytes::slice of a RangeInclusive ends after its end, with the overflow panic of b + 1.
use bytes::Bytes;
pub fn f(inner: &Bytes, a: usize, b: usize) -> Bytes {
    inner.slice(a..=b)
}
