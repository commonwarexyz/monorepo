//! Tagged single-scheme wire types for [Proof] and [Certificate].
//!
//! Because every Simplex subject maps deterministically to exactly one scheme (Salted Sugar-QUASI
//! for in-horizon `Notarize`, Deterministic QUASI for in-horizon `Finalize`/`Nullify`, or
//! stateless fallback beyond the horizon), mixed-scheme certificates are unrepresentable.

use super::Route;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadSize, Write,
};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochConfig},
    sugar::Variant as SugarVariant,
};
use commonware_utils::max;
use core::num::NonZeroU32;

/// Tagged per-vote signature carrying a Salted Sugar-QUASI, Deterministic QUASI, or fallback
/// signature.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Proof<S, Q, F> {
    /// Salted Sugar-QUASI vote signature (valid only for in-horizon `Notarize`).
    Sugar(S),
    /// Deterministic QUASI vote signature (valid only for in-horizon `Finalize` or `Nullify`).
    Quasi(Q),
    /// Stateless fallback signature (valid only beyond the one-time view horizon).
    Fallback(F),
}

impl<S: Write, Q: Write, F: Write> Write for Proof<S, Q, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Sugar(value) => {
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

impl<S: EncodeSize, Q: EncodeSize, F: EncodeSize> EncodeSize for Proof<S, Q, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Sugar(value) => value.encode_size(),
            Self::Quasi(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<S: MaxEncodeSize, Q: MaxEncodeSize, F: MaxEncodeSize> MaxEncodeSize for Proof<S, Q, F> {
    const MAX_ENCODE_SIZE: usize = 1 + max(
        S::MAX_ENCODE_SIZE,
        max(Q::MAX_ENCODE_SIZE, F::MAX_ENCODE_SIZE),
    );
}

impl<S: Read, Q: Read<Cfg = S::Cfg>, F: Read<Cfg = S::Cfg>> Read for Proof<S, Q, F> {
    type Cfg = S::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => S::read_cfg(buf, cfg).map(Self::Sugar),
            1 => Q::read_cfg(buf, cfg).map(Self::Quasi),
            2 => F::read_cfg(buf, cfg).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

impl<S: FixedSize, Q: FixedSize, F: FixedSize> ReadSize for Proof<S, Q, F>
where
    Self: Read,
{
    fn peek_size(buf: &impl Buf, _: &Self::Cfg) -> Result<usize, Error> {
        let width = match *buf.chunk().first().ok_or(Error::EndOfBuffer)? {
            0 => S::SIZE,
            1 => Q::SIZE,
            2 => F::SIZE,
            tag => return Err(Error::InvalidEnum(tag)),
        };
        width.checked_add(1).ok_or(Error::EndOfBuffer)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, S, Q, F> arbitrary::Arbitrary<'a> for Proof<S, Q, F>
where
    S: arbitrary::Arbitrary<'a>,
    Q: arbitrary::Arbitrary<'a>,
    F: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=2u8)? {
            0 => u.arbitrary().map(Self::Sugar),
            1 => u.arbitrary().map(Self::Quasi),
            _ => u.arbitrary().map(Self::Fallback),
        }
    }
}

/// Tagged quorum certificate carrying exactly one scheme's certificate (or light certificate).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Certificate<S, Q, F> {
    /// Salted Sugar-QUASI quorum certificate (in-horizon `Notarization`).
    Sugar(S),
    /// Deterministic QUASI quorum certificate (in-horizon `Finalization` or `Nullification`).
    Quasi(Q),
    /// Stateless fallback quorum certificate (beyond the one-time view horizon).
    Fallback(F),
}

impl<S: Write, Q: Write, F: Write> Write for Certificate<S, Q, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Sugar(value) => {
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

impl<S: EncodeSize, Q: EncodeSize, F: EncodeSize> EncodeSize for Certificate<S, Q, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Sugar(value) => value.encode_size(),
            Self::Quasi(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<S: Read<Cfg = usize>, Q: Read<Cfg = usize>, F: Read<Cfg = usize>> Read
    for Certificate<S, Q, F>
{
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => S::read_cfg(buf, max).map(Self::Sugar),
            1 => Q::read_cfg(buf, max).map(Self::Quasi),
            2 => F::read_cfg(buf, max).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, S, Q, F> arbitrary::Arbitrary<'a> for Certificate<S, Q, F>
where
    S: arbitrary::Arbitrary<'a>,
    Q: arbitrary::Arbitrary<'a>,
    F: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=2u8)? {
            0 => u.arbitrary().map(Self::Sugar),
            1 => u.arbitrary().map(Self::Quasi),
            _ => u.arbitrary().map(Self::Fallback),
        }
    }
}

impl Route {
    /// Enforces exact subject-to-variant matching and exact per-slot binding on a Salted
    /// Sugar-QUASI certificate.
    pub(super) fn accepts_sugar_certificate<S: SugarVariant, ES: EpochConfig>(
        self,
        participants: NonZeroU32,
        cert: &quasi_consensus::Certificate<S, ES>,
    ) -> bool {
        matches!(self, Self::Sugar(slot)
            if cert.signers.len() == participants.get() as usize
                && cert.signatures.iter().all(|s| s.slot == slot))
    }

    /// Enforces exact subject-to-variant matching and exact per-slot binding on a Deterministic
    /// QUASI certificate.
    pub(super) fn accepts_quasi_certificate<Q: QuasiVariant, EQ: EpochConfig>(
        self,
        participants: NonZeroU32,
        cert: &quasi_consensus::Certificate<Q, EQ>,
    ) -> bool {
        matches!(self, Self::Quasi(slot)
            if cert.signers.len() == participants.get() as usize
                && cert.signatures.iter().all(|s| s.slot == slot))
    }

    /// Enforces exact subject-to-variant matching on a stateless fallback certificate.
    pub(super) const fn accepts_fallback_certificate(
        self,
        participants: NonZeroU32,
        signers_len: usize,
    ) -> bool {
        matches!(self, Self::Fallback) && signers_len == participants.get() as usize
    }
}
