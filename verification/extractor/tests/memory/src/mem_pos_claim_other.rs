//! OwnedBytes::claim of a view of another type: Err with the view.
use bytes::Bytes;
use commonware_codec::buf::OwnedBytes;

pub fn f(v: u64) -> Result<Bytes, u64> {
    <Bytes as OwnedBytes>::claim(v)
}
