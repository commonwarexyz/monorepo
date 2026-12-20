//! Fixed-width signature envelopes and independently verifiable forest manifests.
//!
//! Every signature carries the 32-byte [`ForestId`] of the forest that produced
//! it. Replacement forests travel as self-contained [`Manifest`] records signed
//! by the validator's registered SLH-DSA authority key.

use super::{Authority, ForestId, Proof, Roots};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error, FixedSize, Read, ReadExt, Write, util::read_fixed_vec,
};
use commonware_cryptography::{Hasher, Sha256, Signer, certificate::Signers};
use commonware_cryptography_wots_c::{
    Variant,
    consensus::{EpochConfig, VoteSignature},
};
use commonware_utils::Participant;
use std::sync::Arc;

/// Signature domain for SLH-DSA manifest authentication.
pub(super) const MANIFEST: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_MANIFEST";

/// Hash domain for computing a canonical [`ForestId`].
const ID: &[u8] = b"_COMMONWARE_CONSENSUS_WOTS_FOREST";

/// Canonical wire version for [`Manifest`] and [`ForestId`] derivation.
const VERSION: u8 = 1;

/// Signed replacement forest roots for one member of an authenticated roster.
///
/// Generation-zero roots travel in the committee [`super::Registration`], so
/// decoding a [`Manifest`] rejects `serial == 0`. Rival manifests issued by a
/// faulty authority are distinguished by [`Manifest::id`], never by `serial`.
#[derive(Clone, Debug)]
pub struct Manifest<E: EpochConfig, V: Variant = super::DefaultVariant> {
    pub(super) context: ForestId,
    pub(super) issuer: Participant,
    pub(super) serial: u32,
    pub(super) roots: Arc<Roots<E, V>>,
    pub(super) signature: Proof,
}

pub(super) fn forest_id<E: EpochConfig, V: Variant>(
    context: ForestId,
    issuer: Participant,
    serial: u32,
    roots: &Roots<E, V>,
) -> ForestId {
    Sha256::hash(&[
        ID,
        &[VERSION],
        context.as_ref(),
        &issuer.get().to_be_bytes(),
        &serial.to_be_bytes(),
        &roots.encode(),
    ])
}

impl<E: EpochConfig, V: Variant> Manifest<E, V> {
    /// The version and catalog precede any geometry-dependent fields.
    pub(super) fn read_context(input: &mut impl Buf) -> Result<ForestId, Error> {
        if u8::read(input)? != VERSION {
            return Err(Error::Invalid("Manifest", "unknown version"));
        }
        ForestId::read(input)
    }

    pub(super) fn sign(
        authority: &Authority,
        context: ForestId,
        issuer: Participant,
        serial: u32,
        roots: Arc<Roots<E, V>>,
    ) -> Self {
        let id = forest_id(context, issuer, serial, &roots);
        Self {
            context,
            issuer,
            serial,
            roots,
            signature: authority.sign(MANIFEST, id.as_ref()),
        }
    }

    /// Returns the canonical [`ForestId`] named by signatures under this forest.
    ///
    /// The ID commits to the catalog context, issuer index, serial and root
    /// list, and is independent of the SLH-DSA signature bytes.
    pub fn id(&self) -> ForestId {
        forest_id(self.context, self.issuer, self.serial, &self.roots)
    }

    /// Returns the roster position of the validator that owns this forest.
    pub const fn issuer(&self) -> Participant {
        self.issuer
    }

    /// Returns the validator's local issuance serial (always `>= 1` on the wire).
    ///
    /// Two authenticated IDs for one issuer and serial prove equivocation.
    /// Both IDs remain usable for historical verification.
    pub const fn serial(&self) -> u32 {
        self.serial
    }
}

impl<E: EpochConfig, V: Variant> FixedSize for Manifest<E, V> {
    const SIZE: usize = 1 + ForestId::SIZE + 2 * u32::SIZE + Roots::<E, V>::SIZE + Proof::SIZE;
}

impl<E: EpochConfig, V: Variant> Write for Manifest<E, V> {
    fn write(&self, out: &mut impl BufMut) {
        VERSION.write(out);
        self.context.write(out);
        self.issuer.get().write(out);
        self.serial.write(out);
        self.roots.write(out);
        self.signature.write(out);
    }
}

impl<E: EpochConfig, V: Variant> Read for Manifest<E, V> {
    type Cfg = ();

    fn read_cfg(input: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let context = Self::read_context(input)?;
        let issuer = Participant::new(u32::read(input)?);
        let serial = u32::read(input)?;
        if serial == 0 {
            return Err(Error::Invalid(
                "Manifest",
                "initial roots come from the roster",
            ));
        }
        Ok(Self {
            context,
            issuer,
            serial,
            roots: Arc::new(Roots::read(input)?),
            signature: Proof::read(input)?,
        })
    }
}

/// Fixed-width one-time signature carrying the [`ForestId`] of its signing forest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature<E: EpochConfig, V: Variant = super::DefaultVariant> {
    /// Authenticated forest ID used by the signer.
    pub forest: ForestId,
    /// Underlying WOTS+C one-time signature and subtree authentication path.
    pub vote: VoteSignature<V, E>,
}

impl<E: EpochConfig, V: Variant> FixedSize for Signature<E, V> {
    const SIZE: usize = ForestId::SIZE + VoteSignature::<V, E>::SIZE;
}

impl<E: EpochConfig, V: Variant> Write for Signature<E, V> {
    fn write(&self, out: &mut impl BufMut) {
        self.forest.write(out);
        self.vote.write(out);
    }
}

impl<E: EpochConfig, V: Variant> Read for Signature<E, V> {
    type Cfg = ();

    fn read_cfg(input: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self {
            forest: ForestId::read(input)?,
            vote: VoteSignature::read(input)?,
        })
    }
}

/// Quorum certificate pairing a signer bitmap with one [`Signature`] per set bit.
///
/// Signatures appear in ascending [`Participant`] order matching `signers` and
/// may reference different forest generations across signers. Decoding rejects
/// an empty bitmap and bounds the bitmap length by the committee size `max`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate<E: EpochConfig, V: Variant = super::DefaultVariant> {
    /// Bitmap of participating signers in the committee roster.
    pub signers: Signers,
    /// Individual signatures in ascending roster order, one per bit set in `signers`.
    pub signatures: Vec<Signature<E, V>>,
}

impl<E: EpochConfig, V: Variant> EncodeSize for Certificate<E, V> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.len() * Signature::<E, V>::SIZE
    }
}

impl<E: EpochConfig, V: Variant> Write for Certificate<E, V> {
    fn write(&self, out: &mut impl BufMut) {
        self.signers.write(out);
        for signature in &self.signatures {
            signature.write(out);
        }
    }
}

impl<E: EpochConfig, V: Variant> Read for Certificate<E, V> {
    type Cfg = usize;

    fn read_cfg(input: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        let signers = Signers::read_cfg(input, max)?;
        let count = signers.count();
        if count == 0 {
            return Err(Error::Invalid("Certificate", "empty bitmap"));
        }
        let signatures = read_fixed_vec(input, count, &())?;
        Ok(Self {
            signers,
            signatures,
        })
    }
}
