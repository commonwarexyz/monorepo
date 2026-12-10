//! Bytes::slice_ref has no row.
use bytes::Bytes;
pub fn f(inner: &Bytes, sub: &[u8]) -> Bytes {
    inner.slice_ref(sub)
}
