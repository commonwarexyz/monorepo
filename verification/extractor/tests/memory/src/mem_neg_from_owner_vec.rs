//! from_owner of a type of another crate has no as_ref the extractor can follow.
use bytes::Bytes;
pub fn f(v: Vec<u8>) -> Bytes {
    Bytes::from_owner(v)
}
