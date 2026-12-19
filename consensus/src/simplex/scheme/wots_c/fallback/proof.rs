//! A vote carries one signature. A quorum may include both kinds of vote.

use super::Route;
use bytes::BufMut;
use commonware_codec::{
    Buf, Codec, EncodeSize, Error, MaxEncodeSize, Read, ReadExt, Write, types::lazy::Lazy,
};
use commonware_cryptography::certificate::{AssemblyError, AttestationSignature, Signers};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig},
};
use commonware_utils::{Faults, N3f1, max};

/// The tag selects a decoder. The signed view determines whether the tag is valid.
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
            _ => Err(Error::Invalid("wots_c::fallback::Proof", "unknown scheme")),
        }
    }
}

impl<W, F> AttestationSignature for Proof<W, F>
where
    W: Codec<Cfg = ()> + MaxEncodeSize,
    F: Codec<Cfg = ()> + MaxEncodeSize,
{
    fn read_lazy(buf: &mut impl Buf) -> Result<Lazy<Self>, Error> {
        Self::read(buf).map(Lazy::new)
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

/// A single quorum, grouped by signature type in ascending signer order.
/// Each present part has its own signer bitmap. The two sets must be disjoint.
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

// The same membership check applies to full and light proofs. A duplicate
// across bitmaps must fail even if the remaining signers still form a quorum.
pub(super) fn quorum(
    participants: usize,
    wots: Option<&Signers>,
    fallback: Option<&Signers>,
) -> Result<(), AssemblyError> {
    let required = N3f1::quorum(participants);
    let found = match (wots, fallback) {
        (Some(a), Some(b)) => Signers::new(participants as u32, a.iter().chain(b.iter()))?.count(),
        (Some(s), None) | (None, Some(s)) => s.count(),
        (None, None) => 0,
    };
    if found < required as usize {
        return Err(AssemblyError::InsufficientAttestations(
            required,
            found as u32,
        ));
    }
    Ok(())
}

impl Route {
    pub(super) fn accepts_certificate<V: Variant, E: EpochConfig>(
        self,
        participants: usize,
        wots: Option<&consensus::Certificate<V, E>>,
        fallback: Option<&Signers>,
    ) -> bool {
        if let Some(c) = wots
            && (c.signers.len() != participants
                || !c.signatures.iter().all(|s| self.accepts_wots(s.slot)))
        {
            return false;
        }
        if let Some(s) = fallback
            && (s.len() != participants || !self.accepts_fallback())
        {
            return false;
        }
        quorum(participants, wots.map(|c| &c.signers), fallback).is_ok()
    }
}
