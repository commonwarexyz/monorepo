//! Wire types for three-tier Simplex QUASI votes and certificates.
//!
//! Each vote carries one tagged signature ([Proof]):
//! - tag 0: Tier-1 aligned `Notarize` (WOTS+C or Salted Sugar-QUASI)
//! - tag 1: Tier-1 aligned Deterministic QUASI `Finalize` / `Nullify`
//! - tag 2: Tier-2 Counter WOTS+C
//! - tag 3: Tier-3 stateless fallback
//!
//! Each quorum certificate carries one tagged variant ([Certificate]):
//! - tag 0: Pure Tier-1 aligned `Notarize` certificate
//! - tag 1: Pure Tier-1 aligned Deterministic QUASI certificate
//! - tag 2: Pure `Overflow` certificate (Counter WOTS+C and/or stateless fallback)
//! - tag 3: Hybrid Tier-1 `Notarize` + `Overflow` certificate
//! - tag 4: Hybrid Tier-1 Deterministic QUASI + `Overflow` certificate

use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadSize, Write,
};
use commonware_cryptography::certificate::{AssemblyError, Signers};
use commonware_utils::{Faults, N3f1, max};
use core::num::NonZeroU32;

/// A tagged vote carrying one signature from the active tier.
///
/// The signed subject's view and role determine which tags are valid.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Proof<N, Q, CW, F> {
    /// Tier-1 aligned `Notarize` vote (views `1 ..= H1`).
    Notarize(N),
    /// Tier-1 aligned Deterministic QUASI `Finalize` or `Nullify` vote (views `1 ..= H1`).
    Quasi(Q),
    /// Tier-2 Counter WOTS+C vote (any view when Tier-1 keys are unavailable or past `H1`).
    Counter(CW),
    /// Tier-3 stateless fallback vote (any view when one-time keys are unavailable or exhausted).
    Fallback(F),
}

impl<N: Write, Q: Write, CW: Write, F: Write> Write for Proof<N, Q, CW, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Notarize(value) => {
                0u8.write(buf);
                value.write(buf);
            }
            Self::Quasi(value) => {
                1u8.write(buf);
                value.write(buf);
            }
            Self::Counter(value) => {
                2u8.write(buf);
                value.write(buf);
            }
            Self::Fallback(value) => {
                3u8.write(buf);
                value.write(buf);
            }
        }
    }
}

impl<N: EncodeSize, Q: EncodeSize, CW: EncodeSize, F: EncodeSize> EncodeSize
    for Proof<N, Q, CW, F>
{
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Notarize(value) => value.encode_size(),
            Self::Quasi(value) => value.encode_size(),
            Self::Counter(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<N: MaxEncodeSize, Q: MaxEncodeSize, CW: MaxEncodeSize, F: MaxEncodeSize> MaxEncodeSize
    for Proof<N, Q, CW, F>
{
    const MAX_ENCODE_SIZE: usize = 1 + max(
        max(N::MAX_ENCODE_SIZE, Q::MAX_ENCODE_SIZE),
        max(CW::MAX_ENCODE_SIZE, F::MAX_ENCODE_SIZE),
    );
}

impl<N: Read, Q: Read<Cfg = N::Cfg>, CW: Read<Cfg = N::Cfg>, F: Read<Cfg = N::Cfg>> Read
    for Proof<N, Q, CW, F>
{
    type Cfg = N::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => N::read_cfg(buf, cfg).map(Self::Notarize),
            1 => Q::read_cfg(buf, cfg).map(Self::Quasi),
            2 => CW::read_cfg(buf, cfg).map(Self::Counter),
            3 => F::read_cfg(buf, cfg).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

impl<N: FixedSize, Q: FixedSize, CW: FixedSize, F: FixedSize> ReadSize for Proof<N, Q, CW, F>
where
    Self: Read,
{
    fn peek_size(buf: &impl Buf, _: &Self::Cfg) -> Result<usize, Error> {
        let width = match *buf.chunk().first().ok_or(Error::EndOfBuffer)? {
            0 => N::SIZE,
            1 => Q::SIZE,
            2 => CW::SIZE,
            3 => F::SIZE,
            tag => return Err(Error::InvalidEnum(tag)),
        };
        width.checked_add(1).ok_or(Error::EndOfBuffer)
    }
}

#[cfg(feature = "arbitrary")]
impl<
    'a,
    N: arbitrary::Arbitrary<'a>,
    Q: arbitrary::Arbitrary<'a>,
    CW: arbitrary::Arbitrary<'a>,
    F: arbitrary::Arbitrary<'a>,
> arbitrary::Arbitrary<'a> for Proof<N, Q, CW, F>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=3u8)? {
            0 => u.arbitrary().map(Self::Notarize),
            1 => u.arbitrary().map(Self::Quasi),
            2 => u.arbitrary().map(Self::Counter),
            _ => u.arbitrary().map(Self::Fallback),
        }
    }
}

/// A tagged quorum certificate carrying a pure Tier-1 certificate, a pure overflow certificate,
/// or a hybrid Tier-1 + overflow certificate when some signers lacked Tier-1 keys.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Certificate<N, Q, O> {
    /// Pure Tier-1 aligned `Notarize` quorum certificate (views `1 ..= H1`).
    Notarize(N),
    /// Pure Tier-1 aligned Deterministic QUASI `Finalize` or `Nullify` certificate (views `1 ..= H1`).
    Quasi(Q),
    /// Pure overflow certificate (Counter WOTS+C and/or stateless fallback, any view).
    Overflow(O),
    /// Hybrid Tier-1 `Notarize` + overflow certificate (views `1 ..= H1`).
    HybridNotarize(N, O),
    /// Hybrid Tier-1 Deterministic QUASI + overflow certificate (views `1 ..= H1`).
    HybridQuasi(Q, O),
}

impl<N: Write, Q: Write, O: Write> Write for Certificate<N, Q, O> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Notarize(c) => {
                0u8.write(buf);
                c.write(buf);
            }
            Self::Quasi(c) => {
                1u8.write(buf);
                c.write(buf);
            }
            Self::Overflow(c) => {
                2u8.write(buf);
                c.write(buf);
            }
            Self::HybridNotarize(n, o) => {
                3u8.write(buf);
                n.write(buf);
                o.write(buf);
            }
            Self::HybridQuasi(q, o) => {
                4u8.write(buf);
                q.write(buf);
                o.write(buf);
            }
        }
    }
}

impl<N: EncodeSize, Q: EncodeSize, O: EncodeSize> EncodeSize for Certificate<N, Q, O> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Notarize(c) => c.encode_size(),
            Self::Quasi(c) => c.encode_size(),
            Self::Overflow(c) => c.encode_size(),
            Self::HybridNotarize(n, o) => n.encode_size() + o.encode_size(),
            Self::HybridQuasi(q, o) => q.encode_size() + o.encode_size(),
        }
    }
}

impl<N: Read<Cfg = usize>, Q: Read<Cfg = usize>, O: Read<Cfg = usize>> Read
    for Certificate<N, Q, O>
{
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => N::read_cfg(buf, max).map(Self::Notarize),
            1 => Q::read_cfg(buf, max).map(Self::Quasi),
            2 => O::read_cfg(buf, max).map(Self::Overflow),
            3 => Ok(Self::HybridNotarize(
                N::read_cfg(buf, max)?,
                O::read_cfg(buf, max)?,
            )),
            4 => Ok(Self::HybridQuasi(
                Q::read_cfg(buf, max)?,
                O::read_cfg(buf, max)?,
            )),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, N: arbitrary::Arbitrary<'a>, Q: arbitrary::Arbitrary<'a>, O: arbitrary::Arbitrary<'a>>
    arbitrary::Arbitrary<'a> for Certificate<N, Q, O>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=4u8)? {
            0 => u.arbitrary().map(Self::Notarize),
            1 => u.arbitrary().map(Self::Quasi),
            2 => u.arbitrary().map(Self::Overflow),
            3 => Ok(Self::HybridNotarize(u.arbitrary()?, u.arbitrary()?)),
            _ => Ok(Self::HybridQuasi(u.arbitrary()?, u.arbitrary()?)),
        }
    }
}

// Verifies that every present bitmap has exact committee length, is non-empty, is pairwise
// disjoint across tiers, and combines to an N3f1 quorum.
pub(crate) fn quorum_three(
    participants: NonZeroU32,
    tier1: Option<&Signers>,
    counter: Option<&Signers>,
    fallback: Option<&Signers>,
) -> Result<(), AssemblyError> {
    let required = N3f1::quorum(participants);
    let n = participants.get() as usize;
    let mut parts = [None; 3];
    let mut num_parts = 0usize;
    for part in [tier1, counter, fallback].into_iter().flatten() {
        if part.len() != n || part.count() == 0 {
            return Err(AssemblyError::InsufficientAttestations(required, 0));
        }
        parts[num_parts] = Some(part);
        num_parts += 1;
    }
    let found = match num_parts {
        0 => return Err(AssemblyError::InsufficientAttestations(required, 0)),
        1 => parts[0].expect("one part present").count(),
        _ => Signers::new(
            participants.get(),
            parts[..num_parts].iter().flatten().flat_map(|s| s.iter()),
        )?
        .count(),
    };
    if found < required as usize {
        return Err(AssemblyError::InsufficientAttestations(
            required,
            found as u32,
        ));
    }
    Ok(())
}
