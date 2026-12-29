//! Tagged single-scheme wire types for [Proof] and [Certificate].
//!
//! Because every Simplex subject maps deterministically to exactly one scheme (WOTS+C for
//! in-horizon `Notarize`, Deterministic QUASI for in-horizon `Finalize`/`Nullify`, or stateless
//! fallback beyond the horizon), mixed-scheme certificates are unrepresentable.

use crate::simplex::scheme::composite::TaggedRef;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadSize, Write,
};
use commonware_utils::max;

/// Tagged per-vote signature carrying a WOTS+C, Deterministic QUASI, or fallback signature.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Proof<W, Q, F> {
    /// WOTS+C vote signature (valid only for in-horizon `Notarize`).
    Wots(W),
    /// Deterministic QUASI vote signature (valid only for in-horizon `Finalize` or `Nullify`).
    Quasi(Q),
    /// Stateless fallback signature (valid only beyond the one-time view horizon).
    Fallback(F),
}

impl<W: Write, Q: Write, F: Write> Write for Proof<W, Q, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Wots(value) => {
                0u8.write(buf);
                value.write(buf);
            }
            Self::Quasi(value) => {
                1u8.write(buf);
                value.write(buf);
            }
            Self::Fallback(value) => {
                2u8.write(buf);
                value.write(buf);
            }
        }
    }
}

impl<W: EncodeSize, Q: EncodeSize, F: EncodeSize> EncodeSize for Proof<W, Q, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Wots(value) => value.encode_size(),
            Self::Quasi(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<W: MaxEncodeSize, Q: MaxEncodeSize, F: MaxEncodeSize> MaxEncodeSize for Proof<W, Q, F> {
    const MAX_ENCODE_SIZE: usize = 1 + max(
        W::MAX_ENCODE_SIZE,
        max(Q::MAX_ENCODE_SIZE, F::MAX_ENCODE_SIZE),
    );
}

impl<W: Read, Q: Read<Cfg = W::Cfg>, F: Read<Cfg = W::Cfg>> Read for Proof<W, Q, F> {
    type Cfg = W::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => W::read_cfg(buf, cfg).map(Self::Wots),
            1 => Q::read_cfg(buf, cfg).map(Self::Quasi),
            2 => F::read_cfg(buf, cfg).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

impl<W: FixedSize, Q: FixedSize, F: FixedSize> ReadSize for Proof<W, Q, F>
where
    Self: Read,
{
    fn peek_size(buf: &impl Buf, _: &Self::Cfg) -> Result<usize, Error> {
        let width = match *buf.chunk().first().ok_or(Error::EndOfBuffer)? {
            0 => W::SIZE,
            1 => Q::SIZE,
            2 => F::SIZE,
            tag => return Err(Error::InvalidEnum(tag)),
        };
        width.checked_add(1).ok_or(Error::EndOfBuffer)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, W, Q, F> arbitrary::Arbitrary<'a> for Proof<W, Q, F>
where
    W: arbitrary::Arbitrary<'a>,
    Q: arbitrary::Arbitrary<'a>,
    F: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=2u8)? {
            0 => u.arbitrary().map(Self::Wots),
            1 => u.arbitrary().map(Self::Quasi),
            _ => u.arbitrary().map(Self::Fallback),
        }
    }
}

/// Tagged quorum certificate carrying exactly one scheme's certificate (or light certificate).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Certificate<W, Q, F> {
    /// WOTS+C quorum certificate (in-horizon `Notarization`).
    Wots(W),
    /// Deterministic QUASI quorum certificate (in-horizon `Finalization` or `Nullification`).
    Quasi(Q),
    /// Stateless fallback quorum certificate (beyond the one-time view horizon).
    Fallback(F),
}

impl<W: Write, Q: Write, F: Write> Write for Certificate<W, Q, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Wots(value) => {
                0u8.write(buf);
                value.write(buf);
            }
            Self::Quasi(value) => {
                1u8.write(buf);
                value.write(buf);
            }
            Self::Fallback(value) => {
                2u8.write(buf);
                value.write(buf);
            }
        }
    }
}

impl<W: EncodeSize, Q: EncodeSize, F: EncodeSize> EncodeSize for Certificate<W, Q, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Wots(value) => value.encode_size(),
            Self::Quasi(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<W: Read<Cfg = usize>, Q: Read<Cfg = usize>, F: Read<Cfg = usize>> Read
    for Certificate<W, Q, F>
{
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => W::read_cfg(buf, max).map(Self::Wots),
            1 => Q::read_cfg(buf, max).map(Self::Quasi),
            2 => F::read_cfg(buf, max).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, W, Q, F> arbitrary::Arbitrary<'a> for Certificate<W, Q, F>
where
    W: arbitrary::Arbitrary<'a>,
    Q: arbitrary::Arbitrary<'a>,
    F: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=2u8)? {
            0 => u.arbitrary().map(Self::Wots),
            1 => u.arbitrary().map(Self::Quasi),
            _ => u.arbitrary().map(Self::Fallback),
        }
    }
}

impl<W, Q, F> Proof<W, Q, F> {
    pub(super) const fn as_tagged_ref(&self) -> TaggedRef<'_, W, Q, F> {
        match self {
            Self::Wots(v) => TaggedRef::Notarize(v),
            Self::Quasi(v) => TaggedRef::Quasi(v),
            Self::Fallback(v) => TaggedRef::Fallback(v),
        }
    }
}

impl<W, Q, F> Certificate<W, Q, F> {
    pub(super) const fn as_tagged_ref(&self) -> TaggedRef<'_, W, Q, F> {
        match self {
            Self::Wots(v) => TaggedRef::Notarize(v),
            Self::Quasi(v) => TaggedRef::Quasi(v),
            Self::Fallback(v) => TaggedRef::Fallback(v),
        }
    }
}
