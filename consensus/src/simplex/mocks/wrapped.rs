use crate::{
    simplex::elector::{self, Input, Terms},
    types::Round,
};
use bytes::Bytes;
use commonware_codec::{Encode, Read, types::lazy::Lazy};
use commonware_cryptography::{
    Digest, Hasher as _,
    certificate::{
        self, AssemblyError, Attestation, Attester, Membership, Roster, StatefulSigner,
        Verification, Verifier,
    },
    sha256::Sha256,
};
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::{NZU64, Participant, iter::NonEmpty, modulo, non_empty, test_rng};
use rand_core::CryptoRng;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    Honest,
    CorruptSignature,
    RecoveryFailure,
}

#[derive(Clone, Debug)]
pub struct Scheme<S> {
    inner: S,
    behavior: Behavior,
}

#[derive(Clone, Debug)]
pub struct Elector<E, S> {
    inner: E,
    _phantom: std::marker::PhantomData<S>,
}

#[derive(Clone, Debug, Default)]
pub struct Config<L>(pub L);

impl<S> Scheme<S> {
    pub const fn new(inner: S, behavior: Behavior) -> Self {
        Self { inner, behavior }
    }

    fn to_inner_attestation(attestation: &Attestation<Self>) -> Attestation<S>
    where
        S: Attester,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature.clone(),
        }
    }

    fn into_inner_attestation(attestation: Attestation<Self>) -> Attestation<S>
    where
        S: Attester,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature,
        }
    }

    fn from_inner_attestation(attestation: Attestation<S>) -> Attestation<Self>
    where
        S: Attester,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature,
        }
    }

    fn apply_behavior<D: Digest>(
        &self,
        subject: <S as Verifier>::Subject<'_, D>,
        attestation: Attestation<S>,
    ) -> Attestation<Self>
    where
        S: Attester,
    {
        let signature = match self.behavior {
            Behavior::Honest | Behavior::RecoveryFailure => attestation.signature,
            Behavior::CorruptSignature => {
                let signature = attestation
                    .signature
                    .get()
                    .expect("a fresh signature must decode");
                Self::corrupt_signature(&self.inner, subject, attestation.signer, signature)
            }
        };

        Attestation {
            signer: attestation.signer,
            signature,
        }
    }

    fn corrupt_signature<D>(
        inner: &S,
        subject: <S as Verifier>::Subject<'_, D>,
        signer: Participant,
        signature: &<S as Attester>::Signature,
    ) -> Lazy<<S as Attester>::Signature>
    where
        S: Attester,
        D: Digest,
    {
        let encoded = signature.encode().to_vec();
        let bit_len = encoded.len() * 8;

        // Hash the signer and signature bytes to derive a deterministic starting
        // point for the single-bit flip search.
        let digest = Sha256::hash(&[&signer.encode(), &encoded]);

        // Start from a deterministic but non-trivial bit so tests do not always
        // mutate the same low-order bit first.
        let start = modulo(digest.as_ref(), NZU64!(bit_len as u64)) as usize;

        // Search all single-bit mutations, wrapping around from `start`, until
        // we find one that still decodes as a signature but fails verification.
        (0..bit_len)
            .find_map(|offset| {
                let flip = (start + offset) % bit_len;
                let byte = flip / 8;
                let bit = flip % 8;
                let mut corrupted = encoded.clone();
                corrupted[byte] ^= 1 << bit;

                // `Lazy` lets us reject undecodable byte patterns before asking
                // the wrapped scheme whether the mutated attestation verifies.
                let lazy = Lazy::deferred(&mut Bytes::from(corrupted), ());
                let attestation = Attestation {
                    signer,
                    signature: lazy.clone(),
                };
                (lazy.get().is_some()
                    && !inner.verify_attestation(
                        &mut test_rng(),
                        subject.clone(),
                        &attestation,
                        &Sequential,
                    ))
                .then_some(lazy)
            })
            .expect("expected at least one invalid but decodable signature mutation")
    }
}

impl<S, L> elector::Config<Scheme<S>> for Config<L>
where
    S: Roster,
    L: elector::Config<S>,
{
    type Elector = Elector<L::Elector, S>;

    fn build(
        self,
        participants: &commonware_utils::ordered::Set<<Scheme<S> as Roster>::Name>,
    ) -> Self::Elector {
        Elector {
            inner: self.0.build(participants),
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<S, E> elector::Elector<Scheme<S>> for Elector<E, S>
where
    S: Roster,
    E: elector::Elector<S>,
{
    type Mode = E::Mode;

    fn terms(&self) -> Terms {
        self.inner.terms()
    }

    fn elect(&self, round: Round, input: Input<'_, Scheme<S>, Self>) -> Participant {
        self.inner.elect(round, input)
    }
}

impl<S> Verifier for Scheme<S>
where
    S: Verifier,
{
    type Subject<'a, D: Digest> = S::Subject<'a, D>;
    type Faults = S::Faults;
    type Certificate = S::Certificate;

    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl commonware_parallel::Strategy,
    ) -> bool
    where
        R: rand_core::CryptoRng,
        D: Digest,
    {
        self.inner
            .verify_certificate(rng, subject, certificate, strategy)
    }

    fn verify_certificates<'a, R, D>(
        &self,
        rng: &mut R,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl commonware_parallel::Strategy,
    ) -> Vec<bool>
    where
        R: rand_core::CryptoRng,
        D: Digest,
    {
        self.inner.verify_certificates(rng, certificates, strategy)
    }

    #[commonware_macros::stability(ALPHA)]
    fn lacks_evidence(&self, certificate: &Self::Certificate) -> bool {
        self.inner.lacks_evidence(certificate)
    }

    fn max_certificate_size(participants: u32) -> usize {
        S::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.certificate_codec_config()
    }
}

impl<S> Roster for Scheme<S>
where
    S: Roster,
{
    type Name = S::Name;

    fn me(&self) -> Option<Membership> {
        self.inner.me()
    }

    fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
        self.inner.participants()
    }
}

impl<S: StatefulSigner> StatefulSigner for Scheme<S> {
    fn sign_after<D: Digest>(
        &self,
        subject: Self::Subject<'_, D>,
        finalized: u64,
    ) -> Option<Attestation<Self>> {
        self.inner
            .sign_after(subject.clone(), finalized)
            .map(|a| self.apply_behavior(subject, a))
    }

    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64> {
        self.inner.apply_signature(signature)
    }
}

impl<S> Attester for Scheme<S>
where
    S: Attester,
{
    type Signature = S::Signature;

    fn verify_attestation<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl commonware_parallel::Strategy,
    ) -> bool
    where
        R: rand_core::CryptoRng,
        D: Digest,
    {
        self.inner.verify_attestation(
            rng,
            subject,
            &Self::to_inner_attestation(attestation),
            strategy,
        )
    }

    fn verify_attestations<R, D, I>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl commonware_parallel::Strategy,
    ) -> Verification<Self>
    where
        R: rand_core::CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let verification = self.inner.verify_attestations(
            rng,
            subject,
            attestations.into_iter().map(Self::into_inner_attestation),
            strategy,
        );

        Verification::new(
            verification
                .verified
                .into_iter()
                .map(Self::from_inner_attestation)
                .collect(),
            verification.invalid,
        )
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl commonware_parallel::Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: rand_core::CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        certificate::optimistic_assemble::<Self, _, D, _, _>(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        strategy: &impl commonware_parallel::Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>,
    {
        let result = self.inner.assemble(
            non_empty![@attestations.into_iter().map(Self::into_inner_attestation)],
            strategy,
        );
        if self.behavior == Behavior::RecoveryFailure {
            return result.and(Err(AssemblyError::RecoveryFailed));
        }
        result
    }

    #[commonware_macros::stability(ALPHA)]
    fn requires_external_evidence() -> bool {
        S::requires_external_evidence()
    }

    fn is_attributable() -> bool {
        S::is_attributable()
    }

    fn is_batchable() -> bool {
        S::is_batchable()
    }

    fn is_shrinkable<D: Digest>(
        &self,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
    ) -> bool {
        self.inner.is_shrinkable(subject, certificate)
    }

    fn shrink<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: Self::Certificate,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> (Self::Certificate, Vec<Participant>)
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        J: IntoIterator<Item = &'a Attestation<Self>>,
    {
        let verified: Vec<_> = verified
            .into_iter()
            .map(Self::to_inner_attestation)
            .collect();
        self.inner.shrink(
            rng,
            subject,
            certificate,
            pending.into_iter().map(Self::into_inner_attestation),
            verified.iter(),
            strategy,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            scheme::{bls12381_multisig, ed25519},
            types::{Finalization, Finalize, Proposal},
        },
        types::{Epoch, View},
    };
    use commonware_codec::Decode as _;
    use commonware_cryptography::{
        bls12381::primitives::variant::MinPk,
        certificate::{ConstantProvider, Provider as _, indexed},
        ed25519::PublicKey as Ed25519PublicKey,
        sha256::Digest as Sha256Digest,
    };

    mod both {
        use super::*;

        commonware_cryptography::impl_certificate_indexed!(
            Epoch;
            Ed25519 => ed25519::Scheme<Ed25519PublicKey>,
            Multisig => bls12381_multisig::Scheme<Ed25519PublicKey, MinPk>,
        );
    }

    /// Checks that a wrapped scheme inherits epoch-driven decoding automatically through its
    /// certificate's `ScopeCfg`, without forwarding any hook on `Verifier`.
    #[test]
    fn test_wrapped_scheme_decodes_by_scope() {
        let mut rng = test_rng();
        let left = ed25519::fixture(&mut rng, b"wrapped", 4);
        let right = bls12381_multisig::fixture::<MinPk, _>(&mut rng, b"wrapped", 4);
        let schedule = indexed::Index::new();
        schedule.set(Epoch::new(0), both::Kind::Ed25519);
        schedule.set(Epoch::new(1), both::Kind::Multisig);
        let cfg = both::Provider::new(
            schedule,
            ConstantProvider::<_, Epoch>::new(left.verifier),
            ConstantProvider::<_, Epoch>::new(right.verifier),
        )
        .certificate_codec_config_unbounded();

        // Finalize a proposal of epoch 1 with the second scheme and decode it wrapped.
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(1)),
            View::new(0),
            Sha256::hash(&[b"payload"]),
        );
        let finalizes: Vec<_> = right
            .schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        let finalization =
            Finalization::from_finalizes(&right.schemes[0], non_empty![@&finalizes], &Sequential)
                .unwrap();
        let encoded = finalization.encode();
        let decoded =
            Finalization::<Scheme<both::Verifier>, Sha256Digest>::decode_cfg(encoded.clone(), &cfg)
                .unwrap();
        assert_eq!(decoded.encode(), encoded);
    }
}
