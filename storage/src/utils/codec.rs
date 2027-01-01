//! Test values that track storage decoding and buffer ownership.

use bytes::{BufMut, Bytes};
use commonware_codec::{Buf, Error, FixedSize, Read, Write, util::at_least};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// A fixed-size byte view for checking shared decoding.
#[derive(Clone, Debug)]
pub(crate) struct View {
    pub(crate) bytes: Bytes,
    source: usize,
}

impl View {
    pub(crate) fn new(value: u64) -> Self {
        Self {
            bytes: Bytes::copy_from_slice(&value.to_be_bytes()),
            source: 0,
        }
    }

    pub(crate) fn assert_shared(&self) {
        assert_eq!(self.bytes.as_ptr() as usize, self.source);
    }
}

impl FixedSize for View {
    const SIZE: usize = u64::SIZE;
}

impl Write for View {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.bytes);
    }
}

impl Read for View {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        at_least(buf, Self::SIZE)?;
        let source = buf.chunk().as_ptr() as usize;
        Ok(Self {
            bytes: buf.copy_to_bytes(Self::SIZE),
            source,
        })
    }
}

/// Count attempts to decode a value, even when the caller drops it immediately.
#[derive(Clone, Debug)]
pub(crate) struct ReplayValue(pub(crate) u8);

impl FixedSize for ReplayValue {
    const SIZE: usize = 1024;
}

impl Write for ReplayValue {
    fn write(&self, buf: &mut impl BufMut) {
        [self.0; Self::SIZE].write(buf);
    }
}

impl Read for ReplayValue {
    type Cfg = Arc<AtomicUsize>;

    fn read_cfg(buf: &mut impl Buf, decodes: &Self::Cfg) -> Result<Self, Error> {
        decodes.fetch_add(1, Ordering::Relaxed);
        Ok(Self(<[u8; Self::SIZE]>::read_cfg(buf, &())?[0]))
    }
}
