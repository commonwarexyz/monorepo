//! Wire types for Simplex QUASI votes and certificates.
//!
//! Each vote ([Proof]) and quorum certificate ([Certificate]) starts with a one-byte tag.
//!
//! ```text
//! tag  Proof     Certificate
//! ---  --------  --------------
//! 0    Notarize  Notarize
//! 1    Decision  Decision
//! 2    Fallback  Fallback
//! 3              HybridNotarize
//! 4              HybridDecision
//! ```

use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadSize, Write,
};
use commonware_utils::max;

/// The one-time part of a vote batch, full certificate, or light certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OneTime<N, D> {
    /// `Notarize` one-time part (WOTS+C or Salted Sugar-QUASI).
    Notarize(N),
    /// Deterministic QUASI `Finalize` or `Nullify` one-time part.
    Decision(D),
}

/// A vote signature tagged with the signing path that produced it.
///
/// The signed subject's view and role determine which variants are valid.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Proof<N, D, F> {
    /// One-time `Notarize` vote (WOTS+C or Salted Sugar-QUASI).
    Notarize(N),
    /// One-time Deterministic QUASI `Finalize` or `Nullify` vote.
    Decision(D),
    /// Stateless fallback vote (valid at any nonzero view in the configured epoch).
    Fallback(F),
}

impl<N: Write, D: Write, F: Write> Write for Proof<N, D, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Notarize(value) => {
                0u8.write(buf);
                value.write(buf);
            }
            Self::Decision(value) => {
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

impl<N: EncodeSize, D: EncodeSize, F: EncodeSize> EncodeSize for Proof<N, D, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Notarize(value) => value.encode_size(),
            Self::Decision(value) => value.encode_size(),
            Self::Fallback(value) => value.encode_size(),
        }
    }
}

impl<N: MaxEncodeSize, D: MaxEncodeSize, F: MaxEncodeSize> MaxEncodeSize for Proof<N, D, F> {
    const MAX_ENCODE_SIZE: usize = 1 + max(
        max(N::MAX_ENCODE_SIZE, D::MAX_ENCODE_SIZE),
        F::MAX_ENCODE_SIZE,
    );
}

impl<N: Read, D: Read<Cfg = N::Cfg>, F: Read<Cfg = N::Cfg>> Read for Proof<N, D, F> {
    type Cfg = N::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => N::read_cfg(buf, cfg).map(Self::Notarize),
            1 => D::read_cfg(buf, cfg).map(Self::Decision),
            2 => F::read_cfg(buf, cfg).map(Self::Fallback),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

impl<N: FixedSize, D: FixedSize, F: FixedSize> ReadSize for Proof<N, D, F>
where
    Self: Read,
{
    fn peek_size(buf: &impl Buf, _: &Self::Cfg) -> Result<usize, Error> {
        let width = match *buf.chunk().first().ok_or(Error::EndOfBuffer)? {
            0 => N::SIZE,
            1 => D::SIZE,
            2 => F::SIZE,
            tag => return Err(Error::InvalidEnum(tag)),
        };
        width.checked_add(1).ok_or(Error::EndOfBuffer)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, N: arbitrary::Arbitrary<'a>, D: arbitrary::Arbitrary<'a>, F: arbitrary::Arbitrary<'a>>
    arbitrary::Arbitrary<'a> for Proof<N, D, F>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=2u8)? {
            0 => u.arbitrary().map(Self::Notarize),
            1 => u.arbitrary().map(Self::Decision),
            _ => u.arbitrary().map(Self::Fallback),
        }
    }
}

/// A quorum certificate grouped by signing path.
///
/// Hybrid variants combine one-time votes with fallback votes from distinct signers.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Certificate<N, D, F> {
    /// Pure one-time `Notarize` quorum certificate (WOTS+C or Salted Sugar-QUASI).
    Notarize(N),
    /// Pure one-time Deterministic QUASI `Finalize` or `Nullify` certificate.
    Decision(D),
    /// Pure stateless fallback quorum certificate (valid at any nonzero view in the configured
    /// epoch).
    Fallback(F),
    /// Mixed one-time `Notarize` and stateless fallback certificate.
    HybridNotarize(N, F),
    /// Mixed one-time Deterministic QUASI and stateless fallback certificate.
    HybridDecision(D, F),
}

/// Optional one-time and fallback parts of a [Certificate].
pub(super) type CertificateParts<N, D, F> = (Option<OneTime<N, D>>, Option<F>);

impl<N, D, F> Certificate<N, D, F> {
    /// Returns the one-time `Notarize` part if present.
    pub const fn notarize(&self) -> Option<&N> {
        match self {
            Self::Notarize(n) | Self::HybridNotarize(n, _) => Some(n),
            Self::Decision(_) | Self::Fallback(_) | Self::HybridDecision(_, _) => None,
        }
    }

    /// Returns the one-time Deterministic QUASI decision part if present.
    pub const fn decision(&self) -> Option<&D> {
        match self {
            Self::Decision(d) | Self::HybridDecision(d, _) => Some(d),
            Self::Notarize(_) | Self::Fallback(_) | Self::HybridNotarize(_, _) => None,
        }
    }

    /// Returns the stateless fallback part if present.
    pub const fn fallback(&self) -> Option<&F> {
        match self {
            Self::Fallback(f) | Self::HybridNotarize(_, f) | Self::HybridDecision(_, f) => Some(f),
            Self::Notarize(_) | Self::Decision(_) => None,
        }
    }

    /// Splits this certificate into its optional one-time and fallback parts.
    pub(super) const fn parts(&self) -> CertificateParts<&N, &D, &F> {
        match self {
            Self::Notarize(n) => (Some(OneTime::Notarize(n)), None),
            Self::Decision(d) => (Some(OneTime::Decision(d)), None),
            Self::Fallback(f) => (None, Some(f)),
            Self::HybridNotarize(n, f) => (Some(OneTime::Notarize(n)), Some(f)),
            Self::HybridDecision(d, f) => (Some(OneTime::Decision(d)), Some(f)),
        }
    }

    /// Consumes this certificate into its optional one-time and fallback parts.
    pub(super) fn into_parts(self) -> CertificateParts<N, D, F> {
        match self {
            Self::Notarize(n) => (Some(OneTime::Notarize(n)), None),
            Self::Decision(d) => (Some(OneTime::Decision(d)), None),
            Self::Fallback(f) => (None, Some(f)),
            Self::HybridNotarize(n, f) => (Some(OneTime::Notarize(n)), Some(f)),
            Self::HybridDecision(d, f) => (Some(OneTime::Decision(d)), Some(f)),
        }
    }

    /// Combines optional one-time and fallback parts into a certificate.
    ///
    /// # Panics
    ///
    /// Panics if both parts are `None`.
    pub(super) fn from_parts(one_time: Option<OneTime<N, D>>, fallback: Option<F>) -> Self {
        match (one_time, fallback) {
            (Some(OneTime::Notarize(n)), None) => Self::Notarize(n),
            (Some(OneTime::Decision(d)), None) => Self::Decision(d),
            (None, Some(f)) => Self::Fallback(f),
            (Some(OneTime::Notarize(n)), Some(f)) => Self::HybridNotarize(n, f),
            (Some(OneTime::Decision(d)), Some(f)) => Self::HybridDecision(d, f),
            (None, None) => panic!("certificate must have at least one part"),
        }
    }
}

impl<N: Write, D: Write, F: Write> Write for Certificate<N, D, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Notarize(c) => {
                0u8.write(buf);
                c.write(buf);
            }
            Self::Decision(c) => {
                1u8.write(buf);
                c.write(buf);
            }
            Self::Fallback(c) => {
                2u8.write(buf);
                c.write(buf);
            }
            Self::HybridNotarize(n, f) => {
                3u8.write(buf);
                n.write(buf);
                f.write(buf);
            }
            Self::HybridDecision(d, f) => {
                4u8.write(buf);
                d.write(buf);
                f.write(buf);
            }
        }
    }
}

impl<N: EncodeSize, D: EncodeSize, F: EncodeSize> EncodeSize for Certificate<N, D, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Notarize(c) => c.encode_size(),
            Self::Decision(c) => c.encode_size(),
            Self::Fallback(c) => c.encode_size(),
            Self::HybridNotarize(n, f) => n.encode_size() + f.encode_size(),
            Self::HybridDecision(d, f) => d.encode_size() + f.encode_size(),
        }
    }
}

impl<N: Read<Cfg = usize>, D: Read<Cfg = usize>, F: Read<Cfg = usize>> Read
    for Certificate<N, D, F>
{
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => N::read_cfg(buf, max).map(Self::Notarize),
            1 => D::read_cfg(buf, max).map(Self::Decision),
            2 => F::read_cfg(buf, max).map(Self::Fallback),
            3 => Ok(Self::HybridNotarize(
                N::read_cfg(buf, max)?,
                F::read_cfg(buf, max)?,
            )),
            4 => Ok(Self::HybridDecision(
                D::read_cfg(buf, max)?,
                F::read_cfg(buf, max)?,
            )),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, N: arbitrary::Arbitrary<'a>, D: arbitrary::Arbitrary<'a>, F: arbitrary::Arbitrary<'a>>
    arbitrary::Arbitrary<'a> for Certificate<N, D, F>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=4u8)? {
            0 => u.arbitrary().map(Self::Notarize),
            1 => u.arbitrary().map(Self::Decision),
            2 => u.arbitrary().map(Self::Fallback),
            3 => Ok(Self::HybridNotarize(u.arbitrary()?, u.arbitrary()?)),
            _ => Ok(Self::HybridDecision(u.arbitrary()?, u.arbitrary()?)),
        }
    }
}
