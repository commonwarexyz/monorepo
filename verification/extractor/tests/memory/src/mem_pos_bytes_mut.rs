//! A BytesMut that is filled and frozen, as IoBufs copies spanning chunks into one Bytes.
use bytes::{Bytes, BytesMut};

pub fn f(a: &[u8], b: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out.freeze()
}
