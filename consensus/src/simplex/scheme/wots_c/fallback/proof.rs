//! A vote carries one signature. A quorum may include both kinds of vote.

use super::{Route, shared};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadSize, Write,
};
use commonware_cryptography::certificate::Signers;
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig},
};
use commonware_utils::max;
use core::num::NonZeroU32;

/// The tag selects a decoder. Assigned verification checks WOTS+C slots against the signed view.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Proof<W, F> {
    /// A vote signed under the registered WOTS+C roots.
    Wots(W),
    /// A vote signed with the registered fallback key.
    Fallback(F),
}

impl<W: Write, F: Write> Write for Proof<W, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Wots(value) => {
                0u8.write(buf);
                value.write(buf);
            }
            Self::Fallback(value) => {
                1u8.write(buf);
                value.write(buf);
            }
        }
    }
}

impl<W: EncodeSize, F: EncodeSize> EncodeSize for Proof<W, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Wots(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<W: MaxEncodeSize, F: MaxEncodeSize> MaxEncodeSize for Proof<W, F> {
    const MAX_ENCODE_SIZE: usize = 1 + max(W::MAX_ENCODE_SIZE, F::MAX_ENCODE_SIZE);
}

impl<W: Read, F: Read<Cfg = W::Cfg>> Read for Proof<W, F> {
    type Cfg = W::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => W::read_cfg(buf, cfg).map(Self::Wots),
            1 => F::read_cfg(buf, cfg).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

impl<W: FixedSize, F: FixedSize> ReadSize for Proof<W, F>
where
    Self: Read,
{
    fn peek_size(buf: &impl Buf, _: &Self::Cfg) -> Result<usize, Error> {
        let width = match *buf.chunk().first().ok_or(Error::EndOfBuffer)? {
            0 => W::SIZE,
            1 => F::SIZE,
            tag => return Err(Error::InvalidEnum(tag)),
        };
        width.checked_add(1).ok_or(Error::EndOfBuffer)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, W: arbitrary::Arbitrary<'a>, F: arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a>
    for Proof<W, F>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        if u.arbitrary()? {
            u.arbitrary().map(Self::Wots)
        } else {
            u.arbitrary().map(Self::Fallback)
        }
    }
}

/// A quorum certificate grouped by signing path.
///
/// [Self::Hybrid] combines WOTS+C and fallback votes from distinct signers.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Certificate<W, F> {
    /// Pure WOTS+C quorum certificate.
    Wots(W),
    /// Pure stateless fallback quorum certificate.
    Fallback(F),
    /// Mixed WOTS+C and stateless fallback quorum certificate.
    Hybrid(W, F),
}

impl<W, F> Certificate<W, F> {
    /// Returns the WOTS+C part if present.
    pub const fn wots(&self) -> Option<&W> {
        match self {
            Self::Wots(w) | Self::Hybrid(w, _) => Some(w),
            Self::Fallback(_) => None,
        }
    }

    /// Returns the fallback part if present.
    pub const fn fallback(&self) -> Option<&F> {
        match self {
            Self::Fallback(f) | Self::Hybrid(_, f) => Some(f),
            Self::Wots(_) => None,
        }
    }

    /// Splits this certificate into its optional WOTS+C and fallback parts.
    pub const fn parts(&self) -> (Option<&W>, Option<&F>) {
        match self {
            Self::Wots(w) => (Some(w), None),
            Self::Fallback(f) => (None, Some(f)),
            Self::Hybrid(w, f) => (Some(w), Some(f)),
        }
    }

    /// Consumes this certificate into its optional WOTS+C and fallback parts.
    pub fn into_parts(self) -> (Option<W>, Option<F>) {
        match self {
            Self::Wots(w) => (Some(w), None),
            Self::Fallback(f) => (None, Some(f)),
            Self::Hybrid(w, f) => (Some(w), Some(f)),
        }
    }

    /// Combines optional WOTS+C and fallback parts into a certificate.
    ///
    /// # Panics
    ///
    /// Panics if both parts are `None`.
    pub fn from_parts(wots: Option<W>, fallback: Option<F>) -> Self {
        match (wots, fallback) {
            (Some(w), None) => Self::Wots(w),
            (None, Some(f)) => Self::Fallback(f),
            (Some(w), Some(f)) => Self::Hybrid(w, f),
            (None, None) => panic!("certificate must have at least one part"),
        }
    }
}

impl<W: Write, F: Write> Write for Certificate<W, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Wots(w) => {
                0u8.write(buf);
                w.write(buf);
            }
            Self::Fallback(f) => {
                1u8.write(buf);
                f.write(buf);
            }
            Self::Hybrid(w, f) => {
                2u8.write(buf);
                w.write(buf);
                f.write(buf);
            }
        }
    }
}

impl<W: EncodeSize, F: EncodeSize> EncodeSize for Certificate<W, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Wots(w) => w.encode_size(),
            Self::Fallback(f) => f.encode_size(),
            Self::Hybrid(w, f) => w.encode_size() + f.encode_size(),
        }
    }
}

impl<W: Read<Cfg = usize>, F: Read<Cfg = usize>> Read for Certificate<W, F> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => W::read_cfg(buf, max).map(Self::Wots),
            1 => F::read_cfg(buf, max).map(Self::Fallback),
            2 => Ok(Self::Hybrid(W::read_cfg(buf, max)?, F::read_cfg(buf, max)?)),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, W: arbitrary::Arbitrary<'a>, F: arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a>
    for Certificate<W, F>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=2u8)? {
            0 => u.arbitrary().map(Self::Wots),
            1 => u.arbitrary().map(Self::Fallback),
            _ => Ok(Self::Hybrid(u.arbitrary()?, u.arbitrary()?)),
        }
    }
}

impl Route {
    /// Returns whether a certificate's slots and signer bitmaps satisfy this route.
    pub(super) fn accepts_certificate<V: Variant, E: EpochConfig>(
        self,
        participants: NonZeroU32,
        wots: Option<&consensus::Certificate<V, E>>,
        fallback: Option<&Signers>,
    ) -> bool {
        if let Some(c) = wots
            && !c.signatures().iter().all(|s| self.accepts_wots(s.slot))
        {
            return false;
        }
        shared::has_quorum(
            participants,
            wots.map(consensus::Certificate::signers),
            fallback,
        )
    }
}
