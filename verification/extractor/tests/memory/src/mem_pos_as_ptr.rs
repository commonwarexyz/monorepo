//! as_ptr through the Deref of a Bytes is Bytes.asPtr, which reads nothing.
use bytes::Bytes;
pub fn f(inner: &Bytes) -> usize {
    inner.as_ptr().addr()
}
