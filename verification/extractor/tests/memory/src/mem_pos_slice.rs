//! Bytes::slice of a Range is Bytes.slice with the resolved first and stop.
use bytes::Bytes;
pub fn f(inner: &Bytes, offset: usize, len: usize) -> Bytes {
    inner.slice(offset..offset + len)
}
