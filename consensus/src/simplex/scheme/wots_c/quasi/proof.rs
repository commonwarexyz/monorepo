//! One tag selects the entire proof for a vote, full certificate or light certificate.

use super::super::proof_size;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, Read, ReadExt, ReadSize, Write,
    util::read_fixed_vec,
};
use commonware_cryptography::certificate::{Signers, individual};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{self, EpochConfig, VoteSignature, quasi::Share},
};
use commonware_utils::{bitmap::BitMap, max};

/// The signed epoch, view and phase determine which variant a peer may send.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Proof<W, D, F> {
    /// Full-message signatures on a proposal to notarize.
    Wots(W),
    /// A finalization or timeout in the assigned window.
    Decision(D),
    /// Stateless signatures beyond the last assigned view.
    Fallback(F),
}

impl<W: Write, D: Write, F: Write> Write for Proof<W, D, F> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Wots(w) => {
                0u8.write(buf);
                w.write(buf);
            }
            Self::Decision(d) => {
                1u8.write(buf);
                d.write(buf);
            }
            Self::Fallback(f) => {
                2u8.write(buf);
                f.write(buf);
            }
        }
    }
}

impl<W: EncodeSize, D: EncodeSize, F: EncodeSize> EncodeSize for Proof<W, D, F> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Wots(w) => w.encode_size(),
            Self::Decision(d) => d.encode_size(),
            Self::Fallback(f) => f.encode_size(),
        }
    }
}

impl<W: MaxEncodeSize, D: MaxEncodeSize, F: MaxEncodeSize> MaxEncodeSize for Proof<W, D, F> {
    const MAX_ENCODE_SIZE: usize = 1 + max(
        W::MAX_ENCODE_SIZE,
        max(D::MAX_ENCODE_SIZE, F::MAX_ENCODE_SIZE),
    );
}

impl<W: Read, D: Read<Cfg = W::Cfg>, F: Read<Cfg = W::Cfg>> Read for Proof<W, D, F> {
    type Cfg = W::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => W::read_cfg(buf, cfg).map(Self::Wots),
            1 => D::read_cfg(buf, cfg).map(Self::Decision),
            2 => F::read_cfg(buf, cfg).map(Self::Fallback),
            _ => Err(Error::Invalid("wots_c::quasi::Proof", "unknown proof tag")),
        }
    }
}

impl<W: FixedSize, D: FixedSize, F: FixedSize> ReadSize for Proof<W, D, F>
where
    Self: Read,
{
    fn peek_size(buf: &impl Buf, _: &Self::Cfg) -> Result<usize, Error> {
        proof_size(buf, &[W::SIZE, D::SIZE, F::SIZE])
    }
}

/// A complete vote for individual evidence and the share retained in a certificate.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SignedDecision<V: Variant, E: EpochConfig, Q: EpochConfig> {
    /// Signs the complete proposal or timeout under the odd WOTS+C slot.
    pub vote: VoteSignature<V, E>,
    /// Authenticates the signer's coordinate under decision key `vote.slot / 2`.
    pub share: Share<V, Q>,
}

impl<V: Variant, E: EpochConfig, Q: EpochConfig> Write for SignedDecision<V, E, Q> {
    fn write(&self, buf: &mut impl BufMut) {
        self.vote.write(buf);
        self.share.write(buf);
    }
}

impl<V: Variant, E: EpochConfig, Q: EpochConfig> FixedSize for SignedDecision<V, E, Q> {
    const SIZE: usize = VoteSignature::<V, E>::SIZE + Share::<V, Q>::SIZE;
}

impl<V: Variant, E: EpochConfig, Q: EpochConfig> Read for SignedDecision<V, E, Q> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            vote: VoteSignature::read(buf)?,
            share: Share::read(buf)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig, Q: EpochConfig> arbitrary::Arbitrary<'_>
    for SignedDecision<V, E, Q>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            vote: u.arbitrary()?,
            share: u.arbitrary()?,
        })
    }
}

/// A compact quorum in bitmap order. Its shared slot lets a prover select
/// the row without receiving the subject. A verifier checks both.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Decision<V: Variant, Q: EpochConfig> {
    /// Zero-based decision key number, shared by all signers.
    pub slot: u32,
    /// Roster positions represented in this certificate.
    pub signers: Signers,
    /// One coordinate and path per set bit, in ascending order.
    pub shares: Vec<Share<V, Q>>,
}

impl<V: Variant, Q: EpochConfig> Decision<V, Q> {
    pub(super) fn max_size(n: u32) -> usize {
        u32::SIZE + BitMap::<1>::max_encode_size(n.into()) + n as usize * Share::<V, Q>::SIZE
    }
}

impl<V: Variant, Q: EpochConfig> Write for Decision<V, Q> {
    fn write(&self, buf: &mut impl BufMut) {
        self.slot.write(buf);
        self.signers.write(buf);
        for share in &self.shares {
            share.write(buf);
        }
    }
}

impl<V: Variant, Q: EpochConfig> EncodeSize for Decision<V, Q> {
    fn encode_size(&self) -> usize {
        u32::SIZE + self.signers.encode_size() + self.shares.len() * Share::<V, Q>::SIZE
    }
}

impl<V: Variant, Q: EpochConfig> Read for Decision<V, Q> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        let slot = u32::read(buf)?;
        if slot as usize >= Q::SLOTS {
            return Err(Error::Invalid("wots_c::quasi::Decision", "unknown slot"));
        }

        // The bitmap fixes the share count. Check the remaining bytes before allocation.
        let signers = Signers::read_cfg(buf, max)?;
        let shares = read_fixed_vec(buf, signers.count(), &())?;
        Ok(Self {
            slot,
            signers,
            shares,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, Q: EpochConfig> arbitrary::Arbitrary<'_> for Decision<V, Q> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let slot = u.int_in_range(0..=(Q::SLOTS - 1) as u32)?;
        let signers = Signers::arbitrary(u)?;
        let shares = (0..signers.count())
            .map(|_| u.arbitrary())
            .collect::<Result<_, _>>()?;
        Ok(Self {
            slot,
            signers,
            shares,
        })
    }
}

/// A full verifier needs only the selected quorum and its signed subject.
pub type Certificate<V, E, Q, S> =
    Proof<consensus::Certificate<V, E>, Decision<V, Q>, individual::Certificate<S>>;
