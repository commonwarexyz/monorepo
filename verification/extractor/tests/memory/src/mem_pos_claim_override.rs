//! OwnedBytes::claim of an impl that overrides it: an ordinary call of that method.
use bytes::Bytes;
use commonware_codec::buf::OwnedBytes;
use core::any::Any;

pub struct Mine(pub u64);

impl OwnedBytes for Mine {
    fn from_bytes(bytes: Bytes) -> Self {
        Self(bytes.len() as u64)
    }

    fn claim<V: Any>(view: V) -> Result<Self, V> {
        Err(view)
    }
}

pub fn f(m: Mine) -> Result<Mine, Mine> {
    Mine::claim(m)
}
