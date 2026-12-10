//! OwnedBytes::claim of a view whose type is the owner's: Ok with the view.
use bytes::Bytes;
use commonware_codec::buf::OwnedBytes;

pub fn f(b: Bytes) -> Result<Bytes, Bytes> {
    <Bytes as OwnedBytes>::claim(b)
}
