//! OwnedBytes::claim at a type parameter: the answer depends on the instantiation.
use bytes::Bytes;
use commonware_codec::buf::OwnedBytes;

pub fn f<T: OwnedBytes>(b: Bytes) -> Result<T, Bytes> {
    T::claim(b)
}
