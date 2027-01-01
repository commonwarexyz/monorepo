//! Shared stateless fallback proof and quorum helpers for one-time Simplex signing schemes.
//!
//! Schemes that pair one-time keys with a stateless fallback key attach [Proof] to light
//! certificates whenever a certificate includes a fallback signature.

use crate::simplex::{
    scheme::{CertificateVerifier, Namespace},
    types::Subject,
};
use bytes::BufMut;
use commonware_codec::{Buf, Encode, EncodeSize, Error, MaxEncodeSize, Read, Write, varint::UInt};
use commonware_cryptography::{
    Digest, Hasher, PublicKey,
    certificate::{Attestation, Attester, Signers, Verification, individual},
};
use commonware_parallel::Strategy;
use commonware_utils::{Faults, N3f1, Widen, iter::NonEmpty, ordered::BiMap};
use core::num::NonZeroU32;
use rand_core::CryptoRng;
use std::collections::BTreeSet;

/// Stateless individual signing scheme used as the always-on fallback path.
pub(super) mod stateless {
    use super::{Namespace, Subject};
    use commonware_cryptography::{Signer, impl_certificate_individual};
    use commonware_utils::{Array, Faults, ordered::BiMap};
    use core::num::NonZeroU32;

    /// Fault model for one part of a composite certificate.
    ///
    /// Each part needs at least one signature, and the enclosing scheme requires
    /// a single `N3f1` quorum across both disjoint signer sets.
    pub struct Part;

    impl Faults for Part {
        fn max_faults(n: NonZeroU32) -> u32 {
            n.get() - 1
        }
    }

    impl_certificate_individual!(
        "Fallback", Subject<'a, D>, Namespace, Part, K, K: Signer
    );

    impl<P: Array, K: Signer> Scheme<P, K> {
        /// Returns the ordered `(identity, fallback key)` roster.
        pub(in crate::simplex::scheme) const fn roster(&self) -> &BiMap<P, K::PublicKey> {
            &self.generic.participants
        }
    }
}

/// Commits to the ordered `(identity, fallback key)` pairs under `domain`.
pub fn roster_commitment<H: Hasher>(
    domain: &[u8],
    roster: &BiMap<impl PublicKey, impl PublicKey>,
) -> H::Digest {
    H::hash(&[domain, &roster.encode()])
}

/// Checks that each present signer bitmap matches `participants` and is
/// non-empty, that both bitmaps are disjoint, and that their union reaches an
/// `N3f1` quorum.
pub fn has_quorum(
    participants: NonZeroU32,
    primary: Option<&Signers>,
    fallback: Option<&Signers>,
) -> bool {
    let n: usize = Widen::widen(participants.get());
    let required: usize = Widen::widen(N3f1::quorum(participants));
    let valid = |s: &Signers| s.len() == n && s.count() > 0;
    match (primary, fallback) {
        (None, None) => false,
        (Some(s), None) | (None, Some(s)) => valid(s) && s.count() >= required,
        (Some(a), Some(b)) => {
            valid(a)
                && valid(b)
                && Signers::new(participants.get(), a.iter().chain(b.iter()))
                    .is_ok_and(|merged| merged.count() >= required)
        }
    }
}

/// Verifies pending one-time votes first, skipping pending fallback votes when
/// the quorum is already met, and reports every pending vote on failure.
#[allow(clippy::too_many_arguments)]
pub(super) fn optimistic_assemble<'a, S, R, D, I, J>(
    scheme: &S,
    rng: &mut R,
    subject: Subject<'_, D>,
    participants: NonZeroU32,
    pending: I,
    verified: J,
    is_fallback: impl Fn(&S::Signature) -> bool,
    strategy: &impl Strategy,
) -> Result<S::Certificate, Verification<S>>
where
    S: CertificateVerifier<D> + Attester,
    R: CryptoRng,
    D: Digest,
    I: IntoIterator<Item = Attestation<S>>,
    J: IntoIterator<Item = &'a Attestation<S>>,
{
    let verified: Vec<_> = verified.into_iter().collect();

    // Verify one-time and undecodable votes first. Pending fallback votes can
    // stay unchecked if these and the verified votes already form a quorum.
    let (pending_fallback, pending_rest): (Vec<_>, Vec<_>) = pending
        .into_iter()
        .partition(|att| att.signature.get().is_some_and(&is_fallback));
    let mut result = if pending_rest.is_empty() {
        Verification::new(Vec::new(), Vec::new())
    } else {
        scheme.verify_attestations::<_, D, _>(rng, subject, pending_rest, strategy)
    };

    // Return early if the verified votes already form a quorum without fallback votes.
    let quorum: usize = Widen::widen(N3f1::quorum(participants));
    if !pending_fallback.is_empty()
        && result.invalid.is_empty()
        && verified.len() + result.verified.len() >= quorum
    {
        let combined = result
            .verified
            .iter()
            .cloned()
            .chain(verified.iter().copied().cloned());
        if let Some(all) = NonEmpty::try_new(combined)
            && let Ok(certificate) = scheme.assemble(all, strategy)
        {
            return Ok(certificate);
        }
    }

    // Verify pending fallback votes when the quorum needs them or an earlier
    // vote failed, so Err reports a result for every pending vote.
    if !pending_fallback.is_empty() {
        let fb = scheme.verify_attestations::<_, D, _>(rng, subject, pending_fallback, strategy);
        result.verified.extend(fb.verified);
        if !fb.invalid.is_empty() {
            let mut invalid: BTreeSet<_> = result.invalid.into_iter().collect();
            invalid.extend(fb.invalid);
            result.invalid = invalid.into_iter().collect();
        }
    }

    // Assemble only if every pending vote is valid.
    if !result.invalid.is_empty() {
        return Err(result);
    }
    let Some(all) = NonEmpty::try_new(
        result
            .verified
            .iter()
            .cloned()
            .chain(verified.into_iter().cloned()),
    ) else {
        return Err(result);
    };
    scheme.assemble(all, strategy).map_err(|_| result)
}

/// Fallback votes and the ordered roster to check against a checkpoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Proof<P: PublicKey, F: PublicKey> {
    roster: BiMap<P, F>,
    certificate: individual::Certificate<F::Signature>,
}

impl<P: PublicKey, F: PublicKey> Proof<P, F> {
    /// Pairs the fallback roster with its signatures.
    ///
    /// Returns `None` if the bitmap has the wrong width, is empty, or does not match the
    /// signature count.
    pub fn new(
        roster: BiMap<P, F>,
        certificate: individual::Certificate<F::Signature>,
    ) -> Option<Self> {
        let count = certificate.signers().count();
        if certificate.signers().len() != roster.len()
            || count == 0
            || count != certificate.signatures().len()
        {
            return None;
        }
        Some(Self {
            roster,
            certificate,
        })
    }

    /// Returns the ordered validator identities and fallback keys carried by this proof.
    pub const fn roster(&self) -> &BiMap<P, F> {
        &self.roster
    }

    /// Returns the fallback signatures carried by this proof.
    pub const fn certificate(&self) -> &individual::Certificate<F::Signature> {
        &self.certificate
    }

    /// Returns an upper bound on the encoded size of a proof for at most
    /// `participants` members.
    pub fn max_encode_size(participants: u32) -> usize {
        let n: usize = Widen::widen(participants);
        let prefix = UInt::<u32>::MAX_ENCODE_SIZE;
        let keys = prefix.saturating_add(n.saturating_mul(P::SIZE));
        let values = prefix.saturating_add(n.saturating_mul(F::SIZE));
        keys.saturating_add(values).saturating_add(
            individual::Certificate::<F::Signature>::max_encode_size(participants),
        )
    }

    /// Checks the roster against `roster_digest` and verifies the fallback votes
    /// under it.
    pub fn verify<H: Hasher, D: Digest>(
        &self,
        roster_domain: &[u8],
        roster_digest: &H::Digest,
        fallback_ns: &Namespace,
        subject: Subject<'_, D>,
    ) -> bool {
        roster_commitment::<H>(roster_domain, &self.roster) == *roster_digest
            && self
                .certificate
                .verify::<stateless::Part, _>(&self.roster, fallback_ns, subject)
    }
}

impl<P: PublicKey, F: PublicKey> Write for Proof<P, F> {
    fn write(&self, buf: &mut impl BufMut) {
        self.roster.write(buf);
        self.certificate.write(buf);
    }
}

impl<P: PublicKey, F: PublicKey> EncodeSize for Proof<P, F> {
    fn encode_size(&self) -> usize {
        self.roster.encode_size() + self.certificate.encode_size()
    }
}

impl<P: PublicKey, F: PublicKey> Read for Proof<P, F> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        let roster = BiMap::read_cfg(buf, &((..=*max).into(), (), ()))?;
        let certificate = individual::Certificate::read_cfg(buf, max)?;
        if certificate.signers().len() != roster.len() {
            return Err(Error::Invalid(
                "simplex::scheme::fallback::Proof",
                "signer bitmap width must match roster",
            ));
        }
        Ok(Self {
            roster,
            certificate,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<P: PublicKey, F: PublicKey> arbitrary::Arbitrary<'_> for Proof<P, F>
where
    P: for<'a> arbitrary::Arbitrary<'a>,
    F: for<'a> arbitrary::Arbitrary<'a>,
    F::Signature: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let certificate: individual::Certificate<F::Signature> = u.arbitrary()?;
        let n = certificate.signers().len();
        let mut pairs = Vec::with_capacity(n);
        let mut seen_p = BTreeSet::new();
        let mut seen_f = BTreeSet::new();
        while pairs.len() < n {
            let p: P = u.arbitrary()?;
            let f: F = u.arbitrary()?;
            if seen_p.insert(p.clone()) && seen_f.insert(f.clone()) {
                pairs.push((p, f));
            } else if u.is_empty() {
                return Err(arbitrary::Error::NotEnoughData);
            }
        }
        let roster = BiMap::try_from(pairs).expect("unique pairs must build a BiMap");
        Ok(Self {
            roster,
            certificate,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Participant;
    use bytes::BytesMut;
    use commonware_codec::Decode;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_math::algebra::Random as _;
    use commonware_utils::{NZU32, TestRng};

    /// A quorum check without bitmaps fails at the maximum committee size.
    #[test]
    fn quorum_without_bitmaps_fails() {
        assert!(!has_quorum(NZU32!(u32::MAX), None, None));
    }

    /// Checks that [Proof::new] rejects wrong bitmap widths, empty signer sets,
    /// and mismatched signature counts while accepting well-formed inputs.
    #[test]
    fn proof_new_rejects_mismatched_bitmap_and_signatures() {
        // Use one signature throughout to isolate bitmap width and cardinality checks.
        let mut rng = TestRng::new(7);
        let keys: Vec<_> = (0..3)
            .map(|_| ed25519::PrivateKey::random(&mut rng))
            .collect();
        let roster: BiMap<ed25519::PublicKey, ed25519::PublicKey> = BiMap::try_from(
            keys.iter()
                .map(|k| (k.public_key(), k.public_key()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let sig = keys[0].sign(b"test", b"msg");

        // Reject a signer bitmap whose width does not match the roster length on both construction
        // and wire decoding.
        let wrong_width = individual::Certificate::new(
            Signers::new(2, [Participant::new(0)]).unwrap(),
            vec![sig.clone().into()],
        );
        assert!(Proof::new(roster.clone(), wrong_width.clone()).is_none());
        let mut wrong_wire = BytesMut::new();
        roster.write(&mut wrong_wire);
        wrong_width.write(&mut wrong_wire);
        assert!(matches!(
            Proof::<ed25519::PublicKey, ed25519::PublicKey>::decode_cfg(wrong_wire.freeze(), &3),
            Err(Error::Invalid("simplex::scheme::fallback::Proof", _))
        ));

        // Reject an empty signer bitmap.
        let empty_signers = individual::Certificate::new(Signers::new(3, []).unwrap(), Vec::new());
        assert!(Proof::new(roster.clone(), empty_signers).is_none());

        // Reject a signature list whose length does not match the signer count.
        let wrong_count = individual::Certificate::new(
            Signers::new(3, [Participant::new(0), Participant::new(1)]).unwrap(),
            vec![sig.clone().into()],
        );
        assert!(Proof::new(roster.clone(), wrong_count).is_none());

        // Accept a matching roster, bitmap, and signature list.
        let valid = individual::Certificate::new(
            Signers::new(3, [Participant::new(0)]).unwrap(),
            vec![sig.into()],
        );
        let proof = Proof::new(roster.clone(), valid).unwrap();
        assert_eq!(proof.roster(), &roster);
        assert_eq!(proof.certificate().signatures().len(), 1);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::Proof;
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::conformance_tests;
        use commonware_cryptography::ed25519;

        conformance_tests! {
            CodecConformance<Proof<ed25519::PublicKey, ed25519::PublicKey>> => 64,
        }
    }
}
