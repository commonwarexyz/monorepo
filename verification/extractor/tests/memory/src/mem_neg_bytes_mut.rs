//! A BytesMut method without a row: only with_capacity, extend_from_slice and freeze have one.
use bytes::BytesMut;

pub fn f(b: BytesMut) -> usize {
    b.capacity()
}
