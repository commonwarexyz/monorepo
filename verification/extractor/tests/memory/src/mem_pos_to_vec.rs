//! From<Bytes> for Vec<u8>: the bytes, then the drop of the Bytes, whose owner destructor
//! comes from the OwnerDrops instance.
use bytes::Bytes;

pub fn f(b: Bytes) -> Vec<u8> {
    Vec::from(b)
}
