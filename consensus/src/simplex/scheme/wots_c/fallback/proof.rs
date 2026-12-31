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

/// One quorum grouped by signature type. Each part lists signatures in ascending
/// signer order. The two signer bitmaps must be disjoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Certificate<W, F> {
    /// Signatures and optional membership evidence under the registered roots.
    pub wots: Option<W>,
    /// Signatures and optional membership evidence under the fallback keys.
    pub fallback: Option<F>,
}

impl<W: Write, F: Write> Write for Certificate<W, F> {
    fn write(&self, buf: &mut impl BufMut) {
        self.wots.write(buf);
        self.fallback.write(buf);
    }
}

impl<W: EncodeSize, F: EncodeSize> EncodeSize for Certificate<W, F> {
    fn encode_size(&self) -> usize {
        self.wots.encode_size() + self.fallback.encode_size()
    }
}

impl<W: Read<Cfg = usize>, F: Read<Cfg = usize>> Read for Certificate<W, F> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        Ok(Self {
            wots: Option::<W>::read_cfg(buf, max)?,
            fallback: Option::<F>::read_cfg(buf, max)?,
        })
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
