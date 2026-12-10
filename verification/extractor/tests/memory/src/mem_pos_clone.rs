//! Clone and From<Vec<u8>> of Bytes are their rows.
use bytes::Bytes;
pub fn f(v: Vec<u8>) -> (Bytes, Bytes) {
    let b = Bytes::from(v);
    (b.clone(), b)
}
