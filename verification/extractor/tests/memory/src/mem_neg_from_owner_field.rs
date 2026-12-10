//! from_owner of a local type whose as_ref returns a field: no from_raw_parts to follow.
use bytes::Bytes;

pub struct Held {
    data: Vec<u8>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

pub fn f(data: Vec<u8>) -> Bytes {
    Bytes::from_owner(Held { data })
}
