//! Mocks for certificate signing schemes and the tests every `Aggregator` implementation shares.

#[commonware_macros::stability(ALPHA)]
use super::{
    Aggregator, Claim, Term, Verifier, list_signatures, listed_codec_config, max_listed_size,
    stage_listed,
};
use super::{AssemblyError, Attestation, Membership, Scheme, Signers, Subject, Verification};
use crate::ed25519::{PrivateKey, PublicKey as Ed25519PublicKey};
#[commonware_macros::stability(ALPHA)]
use crate::{Digest, sha256::Digest as Sha256Digest};
use bytes::Bytes;
#[commonware_macros::stability(ALPHA)]
use commonware_codec::{Decode, Encode, FixedSize, Read, types::lazy::Lazy};
#[commonware_macros::stability(ALPHA)]
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_utils::{
    Array, Participant,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    sequence::U64,
    sync::Mutex,
};
#[commonware_macros::stability(ALPHA)]
use commonware_utils::{NZUsize, non_empty, test_rng};
use core::fmt;
use rand_core::CryptoRng;
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    vec::Vec,
};

/// A fixture containing identities, identity private keys, per-participant
/// signing schemes, and a single verifier scheme.
#[derive(Clone, Debug)]
pub struct Fixture<S> {
    /// A sorted vector of participant public identity keys.
    pub participants: Vec<Ed25519PublicKey>,
    /// A sorted vector of participant private identity keys (matching order with `participants`).
    pub private_keys: Vec<PrivateKey>,
    /// A vector of per-participant scheme instances (matching order with `participants`).
    pub schemes: Vec<S>,
    /// A single scheme verifier.
    pub verifier: S,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SignedSubject {
    namespace: Vec<u8>,
    message: Bytes,
}

impl SignedSubject {
    fn new<S: Subject>(subject: S, derived: &S::Namespace) -> Self {
        Self {
            namespace: Subject::namespace(&subject, derived).to_vec(),
            message: Subject::message(&subject),
        }
    }
}

#[derive(Debug, Default)]
struct SignerSignatures {
    by: HashMap<u64, SignedSubject>,
    by_subject: HashMap<SignedSubject, u64>,
}

#[derive(Debug, Default)]
struct Signatures {
    /// The counter is global so each signature ID is unique across all signers. A per-signer
    /// counter would let two signers share the same ID for different subjects, making
    /// a forged attestation (with a swapped signer field) pass verification.
    next: u64,
    by_signer: HashMap<Participant, SignerSignatures>,
}

impl Signatures {
    const fn next(&mut self) -> u64 {
        let current = self.next;
        self.next = self.next.checked_add(1).expect("signature overflow");
        current
    }
}

#[derive(Debug, Default)]
struct Certificates {
    next: u64,
    by: HashMap<u64, (SignedSubject, Signers)>,
    by_artifact: HashMap<(SignedSubject, Signers), u64>,
}

impl Certificates {
    const fn next(&mut self) -> u64 {
        let current = self.next;
        self.next = self.next.checked_add(1).expect("certificate overflow");
        current
    }
}

#[derive(Debug, Default)]
struct Inner {
    signatures: Signatures,
    certificates: Certificates,
}

/// Shared state for mock schemes created by the same test fixture.
#[derive(Clone, Default)]
pub struct Shared(Arc<Mutex<Inner>>);

/// Generic mock certificate implementation.
///
/// Signatures and certificates are cheap synthetic IDs. Verification succeeds only
/// if the corresponding subject was previously recorded in shared state.
pub struct Generic<
    P,
    N,
    const ATTRIBUTABLE: bool = true,
    const BATCHABLE: bool = true,
    const ALLOW_INVALID: bool = true,
> where
    P: Array,
    N: super::Namespace,
{
    me: Option<Membership>,
    participants: Set<P>,
    namespace: N,
    shared: Shared,
}

impl<P, N, const ATTRIBUTABLE: bool, const BATCHABLE: bool, const ALLOW_INVALID: bool> fmt::Debug
    for Generic<P, N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
where
    P: Array,
    N: super::Namespace,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generic")
            .field("me", &self.me)
            .field("participants", &self.participants)
            .finish_non_exhaustive()
    }
}

impl<P, N, const ATTRIBUTABLE: bool, const BATCHABLE: bool, const ALLOW_INVALID: bool> Clone
    for Generic<P, N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
where
    P: Array,
    N: super::Namespace,
{
    fn clone(&self) -> Self {
        Self {
            me: self.me,
            participants: self.participants.clone(),
            namespace: self.namespace.clone(),
            shared: self.shared.clone(),
        }
    }
}

impl<P, N, const ATTRIBUTABLE: bool, const BATCHABLE: bool, const ALLOW_INVALID: bool>
    Generic<P, N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
where
    P: Array,
    N: super::Namespace,
{
    fn invalid<T: Default>(reason: &str) -> T {
        if ALLOW_INVALID {
            T::default()
        } else {
            panic!("invalid mock certificate request: {reason}");
        }
    }

    fn assembly_error(error: AssemblyError) -> AssemblyError {
        if ALLOW_INVALID {
            error
        } else {
            panic!("invalid mock certificate request: {error}");
        }
    }

    /// Creates a signer bound to the provided participant index.
    pub fn signer(
        namespace: &[u8],
        participants: Set<P>,
        me: Participant,
        shared: Shared,
    ) -> Option<Self> {
        participants.key(me)?;
        Some(Self {
            me: Some(Membership::Signer(me)),
            participants,
            namespace: N::derive(namespace),
            shared,
        })
    }

    /// Creates a verifier sharing the provided state.
    pub fn verifier(namespace: &[u8], participants: Set<P>, shared: Shared) -> Self {
        Self {
            me: None,
            participants,
            namespace: N::derive(namespace),
            shared,
        }
    }

    /// Creates a verifier that shares the provided state and reports the membership of
    /// `name`, or returns `None` if `name` is not a participant.
    pub fn member(
        namespace: &[u8],
        participants: Set<P>,
        name: &P,
        shared: Shared,
    ) -> Option<Self> {
        let index = participants.index(name)?;
        Some(Self {
            me: Some(Membership::Member(index)),
            participants,
            namespace: N::derive(namespace),
            shared,
        })
    }

    /// Returns the scheme's own [`Membership`] in the participant set, if any.
    pub const fn me(&self) -> Option<Membership> {
        self.me
    }

    /// Returns the ordered participant set.
    pub const fn participants(&self) -> &Set<P> {
        &self.participants
    }

    /// Signs a subject and returns a cheap synthetic signature ID.
    ///
    /// Re-signing the same subject from the same signer reuses the existing
    /// synthetic signature so the mock behaves like deterministic schemes.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: Scheme<Signature = U64>,
    {
        let signer = self.me?.signer()?;
        let signed_subject = SignedSubject::new(subject, &self.namespace);

        let mut inner = self.shared.0.lock();
        inner.signatures.by_signer.entry(signer).or_default();
        let existing = inner.signatures.by_signer[&signer]
            .by_subject
            .get(&signed_subject)
            .copied();
        let signature = existing.unwrap_or_else(|| {
            let sig = inner.signatures.next();
            let entries = inner.signatures.by_signer.get_mut(&signer).unwrap();
            entries.by.insert(sig, signed_subject.clone());
            entries.by_subject.insert(signed_subject, sig);
            sig
        });

        Some(Attestation {
            signer,
            signature: U64::new(signature).into(),
        })
    }

    /// Verifies a single mock attestation.
    pub fn verify_attestation<S>(
        &self,
        subject: impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Scheme<Signature = U64>,
    {
        if self.participants.key(attestation.signer).is_none() {
            return Self::invalid("attestation signer missing from participant set");
        }

        let Some(signature) = attestation.signature.get() else {
            return Self::invalid("attestation signature missing");
        };
        self.matches_signature(attestation.signer, subject, signature)
            || Self::invalid("attestation not found or subject mismatched")
    }

    fn matches_signature(
        &self,
        signer: Participant,
        subject: impl Subject<Namespace = N>,
        signature: &U64,
    ) -> bool {
        // Subject callbacks can consult this same ledger.
        let expected = SignedSubject::new(subject, &self.namespace);
        let inner = self.shared.0.lock();
        inner
            .signatures
            .by_signer
            .get(&signer)
            .and_then(|entries| entries.by.get(&u64::from(signature)))
            .is_some_and(|stored| stored == &expected)
    }

    /// Verifies attestations one-by-one and returns verified attestations and invalid signers.
    pub fn verify_attestations<S, R, I>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
    ) -> Verification<S>
    where
        S: Scheme<Signature = U64>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let mut invalid = BTreeSet::new();
        let mut verified = Vec::new();

        for attestation in attestations {
            if self.verify_attestation(subject.clone(), &attestation) {
                verified.push(attestation);
            } else {
                invalid.insert(attestation.signer);
            }
        }

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a non-empty stream of attestations into a mock certificate.
    pub fn assemble<S, I>(&self, attestations: NonEmpty<I>) -> Result<U64, AssemblyError>
    where
        S: Scheme<Signature = U64>,
        I: Iterator<Item = Attestation<S>>,
    {
        let mut signers = Vec::new();
        let mut signed_subject = None;
        let mut inner = self.shared.0.lock();

        for attestation in attestations {
            self.participants.key(attestation.signer).ok_or_else(|| {
                Self::assembly_error(AssemblyError::UnknownSigner(attestation.signer))
            })?;

            let signature = attestation.signature.get().ok_or_else(|| {
                Self::assembly_error(AssemblyError::MalformedSignature(attestation.signer))
            })?;
            let signature = u64::from(signature);
            let entry = inner
                .signatures
                .by_signer
                .get(&attestation.signer)
                .ok_or_else(|| {
                    Self::assembly_error(AssemblyError::MalformedSignature(attestation.signer))
                })?
                .by
                .get(&signature)
                .ok_or_else(|| {
                    Self::assembly_error(AssemblyError::MalformedSignature(attestation.signer))
                })?
                .clone();

            if let Some(existing) = &signed_subject {
                if existing != &entry {
                    return Err(Self::assembly_error(AssemblyError::MalformedSignature(
                        attestation.signer,
                    )));
                }
            } else {
                signed_subject = Some(entry);
            }

            signers.push(attestation.signer);
        }

        let signers =
            Signers::try_from((&self.participants, signers)).map_err(Self::assembly_error)?;
        let signers = signers.require(self.participants.quorum::<S::Faults>())?;

        let subject = signed_subject.expect("non-empty attestations establish a signed subject");
        let stored = (subject.clone(), signers.clone());
        let artifact = (subject, signers);
        let certificate = inner
            .certificates
            .by_artifact
            .get(&artifact)
            .copied()
            .unwrap_or_else(|| {
                let certificate = inner.certificates.next();
                inner.certificates.by.insert(certificate, stored);
                inner.certificates.by_artifact.insert(artifact, certificate);
                certificate
            });

        Ok(U64::new(certificate))
    }

    /// Verifies a mock certificate.
    pub fn verify_certificate<R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &U64,
    ) -> bool
    where
        R: CryptoRng,
    {
        let expected_subject = SignedSubject::new(subject, &self.namespace);
        let certificate = u64::from(certificate);
        let inner = self.shared.0.lock();
        inner
            .certificates
            .by
            .get(&certificate)
            .is_some_and(|(subject, _)| subject == &expected_subject)
            || Self::invalid("certificate not found or subject mismatched")
    }

    /// Returns the signers of a certificate this ledger assembled, or `None` for an unknown one.
    #[commonware_macros::stability(ALPHA)]
    pub fn certificate_signers(&self, certificate: &U64) -> Option<Signers> {
        let inner = self.shared.0.lock();
        inner
            .certificates
            .by
            .get(&u64::from(certificate))
            .map(|(_, signers)| signers.clone())
    }

    /// Verifies a batch of certificates one-by-one.
    pub fn verify_certificates<'a, R, T, I>(&self, rng: &mut R, certificates: NonEmpty<I>) -> bool
    where
        R: rand_core::CryptoRng,
        T: Subject<Namespace = N>,
        I: Iterator<Item = (T, &'a U64)>,
    {
        for (subject, certificate) in certificates {
            if !self.verify_certificate(rng, subject, certificate) {
                return false;
            }
        }
        true
    }

    /// Returns whether this scheme is attributable.
    pub const fn is_attributable() -> bool {
        ATTRIBUTABLE
    }

    /// Returns whether this scheme supports batch verification.
    pub const fn is_batchable() -> bool {
        BATCHABLE
    }

    /// Lists the signatures of attestations over any subjects, in input order.
    ///
    /// Like real schemes, signatures are not checked against the ledger.
    #[commonware_macros::stability(ALPHA)]
    pub fn aggregate<'a, S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Vec<Lazy<U64>>, AssemblyError>
    where
        S: Scheme<Signature = U64>,
        I: Iterator<Item = &'a Attestation<S>>,
    {
        list_signatures(&self.participants, attestations).map_err(Self::assembly_error)
    }

    /// Verifies attestations and aggregates over any subjects one-by-one against the ledger, and
    /// returns one verdict per claim.
    ///
    /// Listed signatures equal to their term's known attestation are not verified again.
    #[commonware_macros::stability(ALPHA)]
    pub fn verify_aggregates<'a, S, D>(&self, claims: &[Claim<'_, 'a, S, D>]) -> Vec<bool>
    where
        S: Aggregator<Signature = U64, Aggregate = Vec<Lazy<U64>>>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        claims
            .iter()
            .map(|claim| {
                stage_listed(&self.participants, claim, |signer, subject, signature| {
                    self.participants.key(signer).is_some()
                        && self.matches_signature(signer, subject.clone(), signature)
                }) || Self::invalid("aggregate claim invalid")
            })
            .collect()
    }

    /// Returns the maximum encoded size of an aggregate over at most `terms` terms.
    #[commonware_macros::stability(ALPHA)]
    pub fn max_aggregate_size(terms: u32) -> usize {
        max_listed_size(terms, U64::SIZE)
    }

    /// Returns the configuration that decodes an aggregate over at most `terms` terms.
    #[commonware_macros::stability(ALPHA)]
    pub fn aggregate_codec_config(terms: u32) -> <Vec<Lazy<U64>> as Read>::Cfg {
        listed_codec_config(terms)
    }

    /// Returns the codec bound for certificates produced by this participant set.
    pub const fn certificate_codec_config(&self) {}

    /// Returns the unbounded codec configuration.
    pub const fn certificate_codec_config_unbounded() {}
}

/// Implements a mock mock certificate scheme for a concrete subject and namespace.
///
/// This follows the same binding pattern as the other certificate macros: the protocol
/// supplies the subject type, namespace type, and fault model, and the macro emits a
/// local `Scheme` wrapper plus a `fixture(...)` helper for tests.
///
/// # Example
/// ```ignore
/// use commonware_cryptography::impl_certificate_mock;
/// use commonware_utils::N3f1;
///
/// impl_certificate_mock!(Subject<'a, D>, Namespace, N3f1);
/// ```
#[macro_export]
macro_rules! impl_certificate_mock {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        /// Generates a test fixture with Ed25519 identities and a mock scheme.
        pub fn fixture<R>(
            rng: &mut R,
            namespace: &[u8],
            n: u32,
        ) -> $crate::certificate::mocks::Fixture<Scheme<$crate::ed25519::PublicKey>>
        where
            R: rand_core::CryptoRng,
        {
            fixture_with::<true, true, true, R>(rng, namespace, n)
        }

        /// Generates a test fixture with explicit mock certificate behavior flags.
        pub fn fixture_with<
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
            R,
        >(
            rng: &mut R,
            namespace: &[u8],
            n: u32,
        ) -> $crate::certificate::mocks::Fixture<
            Scheme<$crate::ed25519::PublicKey, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>,
        >
        where
            R: rand_core::CryptoRng,
        {
            assert!(n > 0);

            let associated = $crate::ed25519::certificate::mocks::participants(rng, n);
            let participants = associated.keys().clone();
            let participants_vec: ::std::vec::Vec<_> = participants.clone().into();
            let private_keys: ::std::vec::Vec<_> = participants_vec
                .iter()
                .map(|public_key| {
                    associated
                        .get_value(public_key)
                        .expect("participant key must have an associated private key")
                        .clone()
                })
                .collect();

            let shared = $crate::certificate::mocks::Shared::default();
            let schemes = participants_vec
                .iter()
                .enumerate()
                .map(|(idx, _)| {
                    Scheme::signer(
                        namespace,
                        participants.clone(),
                        commonware_utils::Participant::new(idx as u32),
                        shared.clone(),
                    )
                    .expect("scheme signer must be a participant")
                })
                .collect();
            let verifier = Scheme::verifier(namespace, participants, shared);

            $crate::certificate::mocks::Fixture {
                participants: participants_vec,
                private_keys,
                schemes,
                verifier,
            }
        }

        /// Ledger-backed mock signing scheme wrapper.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool = true,
            const BATCHABLE: bool = true,
            const ALLOW_INVALID: bool = true,
        > {
            generic: $crate::certificate::mocks::Generic<
                N,
                $namespace,
                ATTRIBUTABLE,
                BATCHABLE,
                ALLOW_INVALID,
            >,
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<N>,
                me: commonware_utils::Participant,
                shared: $crate::certificate::mocks::Shared,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::certificate::mocks::Generic::signer(
                        namespace,
                        participants,
                        me,
                        shared,
                    )?,
                })
            }

            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<N>,
                shared: $crate::certificate::mocks::Shared,
            ) -> Self {
                Self {
                    generic: $crate::certificate::mocks::Generic::verifier(
                        namespace,
                        participants,
                        shared,
                    ),
                }
            }

            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<N>,
                name: &N,
                shared: $crate::certificate::mocks::Shared,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::certificate::mocks::Generic::member(
                        namespace,
                        participants,
                        name,
                        shared,
                    )?,
                })
            }

            /// Encoding configuration that allows unbounded certificate decoding from trusted local
            /// storage.
            pub const fn certificate_codec_config_unbounded()
            -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg
            {
                $crate::certificate::mocks::Generic::<
                    N,
                    $namespace,
                    ATTRIBUTABLE,
                    BATCHABLE,
                    ALLOW_INVALID,
                >::certificate_codec_config_unbounded()
            }

            $crate::cfg_aggregator! {
                /// Returns the signers of a certificate this scheme's ledger assembled, or `None` for
                /// an unknown one.
                #[allow(dead_code)]
                pub fn certificate_signers(
                    &self,
                    certificate: &commonware_utils::sequence::U64,
                ) -> Option<$crate::certificate::Signers> {
                    self.generic.certificate_signers(certificate)
                }
            }
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > $crate::certificate::UnboundedCodec
            for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            fn certificate_codec_config_unbounded()
            -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg
            {
                Self::certificate_codec_config_unbounded()
            }
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > $crate::certificate::Verifier for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = commonware_utils::sequence::U64;

            fn verify_certificate<R, D>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_certificate(rng, subject, certificate)
            }

            fn verify_certificates<'a, R, D>(
                &self,
                rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                _strategy: &impl commonware_parallel::Strategy,
            ) -> ::std::vec::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                // A mock that is not batchable verifies each certificate once.
                if !BATCHABLE {
                    return certificates
                        .iter()
                        .cloned()
                        .map(|(subject, certificate)| {
                            self.generic.verify_certificate(rng, subject, certificate)
                        })
                        .collect();
                }

                $crate::certificate::bisect(certificates, |range| {
                    let range = commonware_utils::iter::NonEmpty::try_new(range.iter().cloned())
                        .expect("bisection ranges are non-empty");
                    self.generic.verify_certificates(rng, range)
                })
            }

            fn max_certificate_size(_participants: u32) -> usize {
                <Self::Certificate as commonware_codec::FixedSize>::SIZE
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {
                self.generic.certificate_codec_config()
            }
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > $crate::certificate::Roster for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            type Name = N;

            fn me(&self) -> Option<$crate::certificate::Membership> {
                self.generic.me()
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > $crate::certificate::Scheme for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            type Signature = commonware_utils::sequence::U64;

            fn sign<D: $crate::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<$crate::certificate::Attestation<Self>> {
                self.generic.sign(subject)
            }

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &$crate::certificate::Attestation<Self>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_attestation(subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
            {
                self.generic.verify_attestations(rng, subject, attestations)
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                pending: I,
                verified: J,
                strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::Verification<Self>>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                I::IntoIter: ExactSizeIterator,
                J: IntoIterator<Item = &'a $crate::certificate::Attestation<Self>>,
            {
                $crate::certificate::optimistic_assemble::<Self, _, D, _, _>(
                    self, rng, subject, pending, verified, strategy,
                )
            }

            fn assemble<I>(
                &self,
                attestations: commonware_utils::iter::NonEmpty<I>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::AssemblyError>
            where
                I: Iterator<Item = $crate::certificate::Attestation<Self>>,
            {
                self.generic.assemble::<Self, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::certificate::mocks::Generic::<
                    N,
                    $namespace,
                    ATTRIBUTABLE,
                    BATCHABLE,
                    ALLOW_INVALID,
                >::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::certificate::mocks::Generic::<
                    N,
                    $namespace,
                    ATTRIBUTABLE,
                    BATCHABLE,
                    ALLOW_INVALID,
                >::is_batchable()
            }
        }

        $crate::cfg_aggregator! {
            impl<
                N: commonware_utils::Array,
                const ATTRIBUTABLE: bool,
                const BATCHABLE: bool,
                const ALLOW_INVALID: bool,
            > $crate::certificate::Aggregator for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
            {
                type Aggregate = $crate::certificate::__private::Vec<
                    commonware_codec::types::lazy::Lazy<commonware_utils::sequence::U64>,
                >;

                fn aggregate<'a, I>(
                    &self,
                    attestations: commonware_utils::iter::NonEmpty<I>,
                ) -> Result<Self::Aggregate, $crate::certificate::AssemblyError>
                where
                    I: Iterator<Item = &'a $crate::certificate::Attestation<Self>>,
                {
                    self.generic.aggregate::<Self, _>(attestations)
                }

                fn verify_aggregates<R, D>(
                    &self,
                    _rng: &mut R,
                    claims: &[$crate::certificate::Claim<'_, '_, Self, D>],
                    _strategy: &impl commonware_parallel::Strategy,
                ) -> $crate::certificate::__private::Vec<bool>
                where
                    R: rand_core::CryptoRng,
                    D: $crate::Digest,
                {
                    self.generic.verify_aggregates(claims)
                }

                fn max_aggregate_size(terms: u32) -> usize {
                    $crate::certificate::mocks::Generic::<
                        N,
                        $namespace,
                        ATTRIBUTABLE,
                        BATCHABLE,
                        ALLOW_INVALID,
                    >::max_aggregate_size(terms)
                }

                fn aggregate_codec_config(
                    terms: u32,
                ) -> <Self::Aggregate as commonware_codec::Read>::Cfg {
                    $crate::certificate::mocks::Generic::<
                        N,
                        $namespace,
                        ATTRIBUTABLE,
                        BATCHABLE,
                        ALLOW_INVALID,
                    >::aggregate_codec_config(terms)
                }
            }
        }
    };
}

/// Returns `terms` with `known[i].1` attached to term `known[i].0`.
#[commonware_macros::stability(ALPHA)]
fn with_known<'a, S: Scheme>(
    terms: &[Term<'a, S, Sha256Digest>],
    known: &[(usize, &'a Attestation<S>)],
) -> Vec<Term<'a, S, Sha256Digest>> {
    let mut terms = terms.to_vec();
    for (index, attestation) in known {
        terms[*index].known = Some(*attestation);
    }
    terms
}

/// Returns an attestation signature that fails to decode.
#[commonware_macros::stability(ALPHA)]
pub fn malformed<S: Scheme>() -> Lazy<S::Signature> {
    Lazy::deferred(&mut Bytes::from_static(&[0u8]), ())
}

/// Signing schemes, a verifier, and distinct subjects for one [`Aggregator`].
#[commonware_macros::stability(ALPHA)]
pub struct Suite<'s, S, T> {
    /// Signing schemes of at least three participants.
    pub schemes: &'s [S],
    /// A verifier over the same participants.
    pub verifier: &'s S,
    /// Returns subject `i`. Distinct indices give distinct subjects, all signable together.
    pub subject: fn(usize) -> T,
    /// Whether signatures are unique and aggregates subtract known attestations.
    pub unique: bool,
}

#[commonware_macros::stability(ALPHA)]
impl<S, T> Suite<'_, S, T>
where
    S: Aggregator + for<'a> Verifier<Subject<'a, Sha256Digest> = T>,
    T: Subject,
{
    /// Runs every shared test.
    pub fn run(&self) {
        assert!(self.schemes.len() >= 3);
        self.valid();
        self.mixed();
        self.discharge();
        self.shared_subject();
        self.codec();
        self.assembly_errors();
        self.empty();
    }

    fn sign(&self, signer: usize, subject: usize) -> Attestation<S> {
        self.schemes[signer]
            .sign::<Sha256Digest>((self.subject)(subject))
            .expect("signer must sign")
    }

    /// Returns one attestation per signer, signer `i` signing subject `i`.
    fn attestations(&self) -> Vec<Attestation<S>> {
        (0..self.schemes.len()).map(|i| self.sign(i, i)).collect()
    }

    fn terms<'a>(&self, attestations: &'a [Attestation<S>]) -> Vec<Term<'a, S, Sha256Digest>> {
        attestations
            .iter()
            .enumerate()
            .map(|(i, attestation)| Term {
                signer: attestation.signer,
                subject: (self.subject)(i),
                known: None,
            })
            .collect()
    }

    fn aggregate<'a>(
        &self,
        attestations: impl IntoIterator<Item = &'a Attestation<S>>,
    ) -> S::Aggregate
    where
        S: 'a,
    {
        self.verifier
            .aggregate(non_empty![@attestations])
            .expect("aggregate must assemble")
    }

    fn verify(
        &self,
        claims: &[Claim<'_, '_, S, Sha256Digest>],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        self.verifier
            .verify_aggregates(&mut test_rng(), claims, strategy)
    }

    fn verify_one(&self, terms: &[Term<'_, S, Sha256Digest>], aggregate: &S::Aggregate) -> bool {
        let verdicts = self.verify(&[Claim::Aggregate { terms, aggregate }], &Sequential);
        assert_eq!(verdicts.len(), 1);
        verdicts[0]
    }

    /// Aggregates over every signer, over one signer, and verified by a signer all pass.
    fn valid(&self) {
        let attestations = self.attestations();
        let terms = self.terms(&attestations);
        let aggregate = self.aggregate(&attestations);
        assert!(self.verify_one(&terms, &aggregate));
        assert_eq!(
            self.schemes[0].verify_aggregates(
                &mut test_rng(),
                &[Claim::Aggregate {
                    terms: &terms,
                    aggregate: &aggregate,
                }],
                &Sequential,
            ),
            vec![true]
        );

        let single = self.aggregate(&attestations[1..2]);
        assert!(self.verify_one(&terms[1..2], &single));

        // Additive aggregates do not depend on term order, while lists do.
        let mut reversed = terms.clone();
        reversed.reverse();
        assert_eq!(self.verify_one(&reversed, &aggregate), self.unique);
    }

    /// A batch mixing valid and invalid attestations and aggregates returns each claim's verdict.
    fn mixed(&self) {
        let n = self.schemes.len();
        let attestations = self.attestations();
        let terms = self.terms(&attestations);
        let aggregate = self.aggregate(&attestations);
        let single = self.aggregate(&attestations[1..2]);

        let mut swapped = terms.clone();
        swapped[1].subject = (self.subject)(n);
        let mut unknown = terms.clone();
        unknown[0].signer = Participant::from_usize(n);
        let duplicate = vec![
            terms[0].clone(),
            Term {
                signer: terms[0].signer,
                subject: (self.subject)(1),
                known: None,
            },
        ];
        let pair = self.aggregate(&attestations[..2]);
        let outsider = Attestation {
            signer: Participant::from_usize(n),
            signature: attestations[0].signature.clone(),
        };

        let claims = [
            Claim::Attestation {
                subject: (self.subject)(0),
                attestation: &attestations[0],
            },
            Claim::Attestation {
                subject: (self.subject)(1),
                attestation: &attestations[0],
            },
            Claim::Aggregate {
                terms: &terms,
                aggregate: &aggregate,
            },
            Claim::Aggregate {
                terms: &swapped,
                aggregate: &aggregate,
            },
            Claim::Aggregate {
                terms: &unknown,
                aggregate: &aggregate,
            },
            Claim::Aggregate {
                terms: &duplicate,
                aggregate: &pair,
            },
            Claim::Aggregate {
                terms: &[],
                aggregate: &single,
            },
            Claim::Attestation {
                subject: (self.subject)(0),
                attestation: &outsider,
            },
            Claim::Aggregate {
                terms: &terms[1..2],
                aggregate: &single,
            },
            Claim::Aggregate {
                terms: &terms[..2],
                aggregate: &aggregate,
            },
        ];
        let expected = vec![
            true, false, true, false, false, false, false, false, true, false,
        ];
        assert_eq!(self.verify(&claims, &Sequential), expected);
        let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
        assert_eq!(self.verify(&claims, &rayon), expected);

        // Claims keep their verdicts in any order.
        let reversed: Vec<_> = claims.iter().rev().cloned().collect();
        let mut expected_reversed = expected;
        expected_reversed.reverse();
        assert_eq!(self.verify(&reversed, &Sequential), expected_reversed);

        // A malformed attestation signature fails only its claim.
        let malformed = Attestation {
            signer: attestations[0].signer,
            signature: malformed::<S>(),
        };
        assert_eq!(
            self.verify(
                &[
                    Claim::Attestation {
                        subject: (self.subject)(0),
                        attestation: &malformed,
                    },
                    claims[0].clone(),
                ],
                &Sequential,
            ),
            vec![false, true]
        );
    }

    /// Known attestations discharge terms only when they are the terms' signatures.
    fn discharge(&self) {
        let n = self.schemes.len();
        let attestations = self.attestations();
        let terms = self.terms(&attestations);
        let aggregate = self.aggregate(&attestations);

        // Some or all terms known.
        let some = with_known(&terms, &[(0, &attestations[0]), (2, &attestations[2])]);
        assert!(self.verify_one(&some, &aggregate));
        let all: Vec<_> = (0..n).map(|i| (i, &attestations[i])).collect();
        let all = with_known(&terms, &all);
        assert!(self.verify_one(&all, &aggregate));

        // A known signature by the right signer over another subject never discharges the term.
        // Lists verify the listed signature instead, which is valid here.
        let other = self.sign(0, n + 1);
        assert_eq!(
            self.verify_one(&with_known(&terms, &[(0, &other)]), &aggregate),
            !self.unique
        );

        // A forged signature in the aggregate fails whether its own term or another is known.
        let mut forged: Vec<_> = attestations.iter().collect();
        forged[0] = &other;
        let forged = self.aggregate(forged);
        assert!(!self.verify_one(&with_known(&terms, &[(0, &attestations[0])]), &forged));
        assert!(!self.verify_one(&with_known(&terms, &[(1, &attestations[1])]), &forged));
        assert!(!self.verify_one(
            &with_known(&terms, &[(0, &other)]),
            &self.aggregate(&attestations[1..2])
        ));

        // A known attestation by another signer, or a malformed one, fails the claim.
        assert!(!self.verify_one(&with_known(&terms, &[(0, &attestations[1])]), &aggregate));
        let malformed = Attestation {
            signer: attestations[0].signer,
            signature: malformed::<S>(),
        };
        assert!(!self.verify_one(&with_known(&terms, &[(0, &malformed)]), &aggregate));

        // An aggregate missing a known term fails.
        let partial = self.aggregate(&attestations[1..]);
        assert!(!self.verify_one(&all, &partial));

        // A failing claim with known terms does not fail its neighbors.
        let known_forged = with_known(&terms, &[(0, &attestations[0])]);
        assert_eq!(
            self.verify(
                &[
                    Claim::Aggregate {
                        terms: &known_forged,
                        aggregate: &forged,
                    },
                    Claim::Aggregate {
                        terms: &some,
                        aggregate: &aggregate,
                    },
                    Claim::Aggregate {
                        terms: &all,
                        aggregate: &aggregate,
                    },
                ],
                &Sequential,
            ),
            vec![false, true, true]
        );
    }

    /// Aggregates where two signers sign the same subject and a third signs another behave
    /// consistently across no-known, partial-known, and forged-term cases.
    fn shared_subject(&self) {
        let attestations = [self.sign(0, 0), self.sign(1, 0), self.sign(2, 1)];
        let terms = [
            Term {
                signer: attestations[0].signer,
                subject: (self.subject)(0),
                known: None,
            },
            Term {
                signer: attestations[1].signer,
                subject: (self.subject)(0),
                known: None,
            },
            Term {
                signer: attestations[2].signer,
                subject: (self.subject)(1),
                known: None,
            },
        ];
        let aggregate = self.aggregate(&attestations);

        // No-known, partial-known, and all-known all pass.
        assert!(self.verify_one(&terms, &aggregate));
        assert!(self.verify_one(&with_known(&terms, &[(0, &attestations[0])]), &aggregate));
        assert!(self.verify_one(&with_known(&terms, &[(1, &attestations[1])]), &aggregate));
        assert!(self.verify_one(&with_known(&terms, &[(2, &attestations[2])]), &aggregate));
        assert!(self.verify_one(
            &with_known(&terms, &[(0, &attestations[0]), (1, &attestations[1])]),
            &aggregate,
        ));
        assert!(self.verify_one(
            &with_known(
                &terms,
                &[
                    (0, &attestations[0]),
                    (1, &attestations[1]),
                    (2, &attestations[2]),
                ],
            ),
            &aggregate,
        ));

        // A forged signature on one of the shared-subject terms fails for no-known and partial-known.
        let wrong = self.sign(1, 2);
        let forged = self.aggregate([&attestations[0], &wrong, &attestations[2]]);
        assert!(!self.verify_one(&terms, &forged));
        assert!(!self.verify_one(&with_known(&terms, &[(0, &attestations[0])]), &forged));
        assert!(!self.verify_one(&with_known(&terms, &[(1, &attestations[1])]), &forged));
        assert!(!self.verify_one(&with_known(&terms, &[(2, &attestations[2])]), &forged));
    }

    /// Aggregates round trip through their codec within the advertised bounds.
    fn codec(&self) {
        let n = self.schemes.len();
        let attestations = self.attestations();
        let terms = self.terms(&attestations);
        let mut previous = 0;
        for count in 1..=n {
            let bound = u32::try_from(count).unwrap();
            let aggregate = self.aggregate(&attestations[..count]);
            let encoded = aggregate.encode();
            let max = S::max_aggregate_size(bound);
            assert!(encoded.len() <= max);
            assert!(max >= previous);
            previous = max;

            let decoded =
                S::Aggregate::decode_cfg(encoded.clone(), &S::aggregate_codec_config(bound))
                    .unwrap();
            assert_eq!(decoded, aggregate);
            assert!(self.verify_one(&terms[..count], &decoded));

            // Lists bound their length by the number of terms.
            if !self.unique {
                assert!(
                    S::Aggregate::decode_cfg(encoded, &S::aggregate_codec_config(bound - 1))
                        .is_err()
                );
            }
        }
    }

    /// Aggregation rejects unknown and duplicate signers and malformed signatures.
    fn assembly_errors(&self) {
        let n = self.schemes.len();
        let attestations = self.attestations();
        let unknown = Attestation {
            signer: Participant::from_usize(n),
            signature: attestations[0].signature.clone(),
        };
        assert_eq!(
            self.verifier
                .aggregate(non_empty![&attestations[0], &unknown]),
            Err(AssemblyError::UnknownSigner(unknown.signer))
        );
        assert_eq!(
            self.verifier.aggregate(non_empty![
                &attestations[1],
                &attestations[0],
                &attestations[1]
            ]),
            Err(AssemblyError::DuplicateSigner(attestations[1].signer))
        );
        // A lazy iterator's size hint can exceed any possible signature list.
        let repeated =
            NonEmpty::try_new(core::iter::repeat_n(&attestations[0], usize::MAX)).unwrap();
        assert_eq!(
            self.verifier.aggregate(repeated),
            Err(AssemblyError::DuplicateSigner(attestations[0].signer))
        );
        let malformed = Attestation {
            signer: attestations[2].signer,
            signature: malformed::<S>(),
        };
        assert_eq!(
            self.verifier
                .aggregate(non_empty![&attestations[0], &malformed]),
            Err(AssemblyError::MalformedSignature(malformed.signer))
        );
    }

    /// An empty batch has no verdicts.
    fn empty(&self) {
        assert!(self.verify(&[], &Sequential).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::{Certificates, Shared, Signatures};
    use crate::{
        certificate::{
            AssemblyError, Attestation, Lazy, Membership, Roster as _, Scheme as _, Verifier as _,
        },
        ed25519::PublicKey as Ed25519PublicKey,
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode};
    use commonware_parallel::Sequential;
    use commonware_utils::{
        N3f1, Participant, non_empty, ordered::Quorum as _, sequence::U64, test_rng,
    };

    #[derive(Clone, Copy, Debug)]
    pub struct TestSubject<'a> {
        message: &'a [u8],
    }

    impl crate::certificate::Subject for TestSubject<'_> {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, namespace: &'a Self::Namespace) -> &'a [u8] {
            namespace
        }

        fn message(&self) -> Bytes {
            self.message.to_vec().into()
        }
    }

    impl_certificate_mock!(TestSubject<'a>, Vec<u8>, N3f1);

    #[test]
    fn attestation_round_trip_verifies() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let attestation = fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");

        assert!(fixture.verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            subject,
            &attestation,
            &Sequential,
        ));
        assert!(!fixture.verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            TestSubject { message: b"vote-2" },
            &attestation,
            &Sequential,
        ));
    }

    #[test]
    fn repeated_signing_reuses_same_mock_signature() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };

        let first = fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let second = fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let other = fixture.schemes[0]
            .sign::<Sha256Digest>(TestSubject { message: b"vote-2" })
            .expect("signer must produce an attestation");

        assert_eq!(first, second);
        assert_ne!(first, other);
    }

    #[test]
    #[should_panic(expected = "signature overflow")]
    fn signature_overflow_panics() {
        let mut signatures = Signatures {
            next: u64::MAX,
            ..Default::default()
        };

        let _ = signatures.next();
    }

    #[test]
    #[should_panic(expected = "certificate overflow")]
    fn certificate_overflow_panics() {
        let mut certificates = Certificates {
            next: u64::MAX,
            ..Default::default()
        };

        let _ = certificates.next();
    }

    #[test]
    fn configurable_properties_follow_type_flags() {
        assert!(Scheme::<Ed25519PublicKey>::is_attributable());
        assert!(Scheme::<Ed25519PublicKey>::is_batchable());

        assert!(!Scheme::<Ed25519PublicKey, false, false>::is_attributable());
        assert!(!Scheme::<Ed25519PublicKey, false, false>::is_batchable());
    }

    #[test]
    fn signer_and_verifier_expose_expected_metadata() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject {
            message: b"metadata",
        };
        let cloned = fixture.schemes[0].clone();

        assert_eq!(fixture.verifier.me(), None);
        assert_eq!(cloned.me(), Some(Membership::Signer(Participant::new(0))));
        assert_eq!(fixture.verifier.participants().len(), 4);
        assert_eq!(fixture.verifier.certificate_codec_config(), ());
        assert_eq!(
            Scheme::<Ed25519PublicKey>::certificate_codec_config_unbounded(),
            ()
        );
        assert!(
            Scheme::<Ed25519PublicKey>::signer(
                b"mock-scheme",
                fixture.verifier.participants().clone(),
                Participant::new(99),
                Shared::default(),
            )
            .is_none()
        );
        assert!(fixture.verifier.sign::<Sha256Digest>(subject).is_none());
        assert!(cloned.sign::<Sha256Digest>(subject).is_some());
        assert!(format!("{cloned:?}").contains("participants"));
    }

    #[test]
    fn verify_attestation_rejects_malformed_and_foreign_attestations() {
        let mut rng = test_rng();
        let scheme_fixture = fixture(&mut rng, b"mock-scheme", 4);
        let foreign_fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let attestation = scheme_fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let mut invalid_signer = attestation;
        invalid_signer.signer = Participant::new(99);
        let mut truncated = Bytes::from_static(&[0u8, 1, 2]);
        let missing_signature = Attestation::<Scheme<Ed25519PublicKey>> {
            signer: Participant::new(2),
            signature: Lazy::deferred(&mut truncated, ()),
        };
        let foreign = foreign_fixture.schemes[3]
            .sign::<Sha256Digest>(subject)
            .expect("foreign signer must produce an attestation");

        assert!(
            !scheme_fixture
                .verifier
                .verify_attestation::<_, Sha256Digest>(
                    &mut rng,
                    subject,
                    &invalid_signer,
                    &Sequential,
                )
        );
        assert!(
            !scheme_fixture
                .verifier
                .verify_attestation::<_, Sha256Digest>(
                    &mut rng,
                    subject,
                    &missing_signature,
                    &Sequential,
                )
        );
        assert!(
            !scheme_fixture
                .verifier
                .verify_attestation::<_, Sha256Digest>(&mut rng, subject, &foreign, &Sequential,)
        );
    }

    #[test]
    fn signer_swapped_attestation_is_rejected() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let attestation_a = fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let attestation_b = fixture.schemes[1]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let mut forged = attestation_a.clone();
        forged.signer = Participant::new(1);

        assert_ne!(
            attestation_a.signature.get(),
            attestation_b.signature.get(),
            "different signers signing the same subject must receive distinct synthetic IDs"
        );

        assert!(
            !fixture.verifier.verify_attestation::<_, Sha256Digest>(
                &mut rng,
                subject,
                &forged,
                &Sequential,
            ),
            "swapping signer on an attestation must fail verification"
        );
    }

    #[test]
    fn verify_attestations_partitions_valid_and_invalid_inputs() {
        let mut rng = test_rng();
        let scheme_fixture = fixture(&mut rng, b"mock-scheme", 4);
        let foreign_fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let valid_a = scheme_fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let valid_b = scheme_fixture.schemes[1]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");
        let mut truncated = Bytes::from_static(&[9u8, 9, 9]);
        let missing_signature = Attestation::<Scheme<Ed25519PublicKey>> {
            signer: Participant::new(2),
            signature: Lazy::deferred(&mut truncated, ()),
        };
        let foreign = foreign_fixture.schemes[3]
            .sign::<Sha256Digest>(subject)
            .expect("foreign signer must produce an attestation");

        let verification = scheme_fixture
            .verifier
            .verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject,
                [valid_a.clone(), missing_signature, foreign, valid_b.clone()],
                &Sequential,
            );

        assert_eq!(verification.verified, vec![valid_a, valid_b]);
        assert_eq!(
            verification.invalid,
            vec![Participant::new(2), Participant::new(3)]
        );
    }

    #[test]
    fn verify_attestations_empty_returns_empty_partition() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let verification = fixture.verifier.verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            subject,
            std::iter::empty(),
            &Sequential,
        );

        assert!(verification.verified.is_empty());
        assert!(verification.invalid.is_empty());
    }

    #[test]
    fn certificate_round_trip_verifies() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject {
            message: b"certificate-subject",
        };
        let attestations: Vec<_> = fixture.schemes[..3]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let certificate = fixture
            .verifier
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let encoded = certificate.encode();
        let decoded =
            U64::decode_cfg(encoded, &fixture.verifier.certificate_codec_config()).unwrap();

        assert!(fixture.verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &decoded,
            &Sequential,
        ));
        assert!(!fixture.verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: b"other-subject",
            },
            &decoded,
            &Sequential,
        ));
    }

    /// A member reports its membership, cannot sign, and verifies a quorum certificate, while a
    /// key outside the committee yields no member.
    #[test]
    fn member_reports_membership_without_signing() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let participants = fixture.verifier.participants().clone();
        let shared = fixture.verifier.generic.shared.clone();
        let subject = TestSubject {
            message: b"certificate-subject",
        };

        // A key outside the committee yields no member.
        let outsider =
            crate::ed25519::certificate::mocks::participants(&mut rng, 1).keys()[0].clone();
        assert!(
            <Scheme<Ed25519PublicKey>>::member(
                b"mock-scheme",
                participants.clone(),
                &outsider,
                shared.clone()
            )
            .is_none()
        );

        // A member reports its membership but cannot sign. Verifiers report no membership, and
        // each signer reports the index it signs at.
        let index = Participant::new(2);
        let key = participants.key(index).unwrap().clone();
        let member =
            <Scheme<Ed25519PublicKey>>::member(b"mock-scheme", participants, &key, shared).unwrap();
        assert_eq!(member.me(), Some(Membership::Member(index)));
        assert_eq!(member.me().unwrap().index(), index);
        assert_eq!(member.me().unwrap().signer(), None);
        assert!(member.sign::<Sha256Digest>(subject).is_none());
        assert_eq!(fixture.verifier.me(), None);
        for (i, scheme) in fixture.schemes.iter().enumerate() {
            let signer = Participant::from_usize(i);
            assert_eq!(scheme.me(), Some(Membership::Signer(signer)));
            assert_eq!(scheme.me().unwrap().index(), signer);
        }

        // A member verifies a certificate assembled by a quorum of signers.
        let attestations: Vec<_> = fixture.schemes[..3]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let certificate = fixture.schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        assert!(member.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn repeated_assembly_reuses_the_same_certificate() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject {
            message: b"certificate-subject",
        };
        let attestations: Vec<_> = fixture.schemes[..3]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(subject).unwrap())
            .collect();

        let first = fixture
            .verifier
            .assemble(non_empty![@attestations.clone()], &Sequential)
            .unwrap();
        let second = fixture
            .verifier
            .assemble(
                non_empty![@attestations.iter().cloned().rev().collect::<Vec<_>>()],
                &Sequential,
            )
            .unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn certificate_decode_round_trip_uses_unit_config() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"bound" };
        let attestations: Vec<_> = fixture.schemes[..3]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let certificate = fixture
            .verifier
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let encoded = certificate.encode();

        assert_eq!(
            encoded.len(),
            Scheme::<Ed25519PublicKey>::max_certificate_size(
                u32::try_from(fixture.schemes.len()).unwrap()
            )
        );
        assert_eq!(
            U64::decode_cfg(encoded, &fixture.verifier.certificate_codec_config()).unwrap(),
            certificate
        );
    }

    #[test]
    fn certificates_report_their_signers() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let sign = |index: usize| {
            fixture.schemes[index]
                .sign::<Sha256Digest>(subject)
                .unwrap()
        };
        let quorum = fixture
            .verifier
            .assemble(non_empty![sign(0), sign(1), sign(3)], &Sequential)
            .unwrap();
        let all = fixture
            .verifier
            .assemble(non_empty![sign(0), sign(1), sign(2), sign(3)], &Sequential)
            .unwrap();

        let signers = fixture.verifier.certificate_signers(&quorum).unwrap();
        assert_eq!(
            signers.iter().collect::<Vec<_>>(),
            [0, 1, 3].map(Participant::new)
        );
        assert_eq!(
            fixture.verifier.certificate_signers(&all).unwrap().count(),
            4
        );
        assert!(
            fixture
                .verifier
                .certificate_signers(&U64::new(u64::MAX))
                .is_none()
        );
    }

    #[test]
    fn certificate_assembly_requires_matching_subjects_and_quorum() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };

        assert_eq!(
            fixture.verifier.assemble(
                non_empty![
                    fixture.schemes[0].sign::<Sha256Digest>(subject).unwrap(),
                    fixture.schemes[1].sign::<Sha256Digest>(subject).unwrap(),
                ],
                &Sequential,
            ),
            Err(AssemblyError::InsufficientAttestations(3, 2))
        );

        assert_eq!(
            fixture.verifier.assemble(
                non_empty![
                    fixture.schemes[0].sign::<Sha256Digest>(subject).unwrap(),
                    fixture.schemes[1].sign::<Sha256Digest>(subject).unwrap(),
                    fixture.schemes[2]
                        .sign::<Sha256Digest>(TestSubject { message: b"vote-2" })
                        .unwrap(),
                ],
                &Sequential,
            ),
            Err(AssemblyError::MalformedSignature(Participant::new(2)))
        );
    }

    #[test]
    fn strict_certificate_assembly_allows_subquorum_input() {
        let mut rng = test_rng();
        let fixture = fixture_with::<true, true, false, _>(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };

        assert_eq!(
            fixture.verifier.assemble(
                non_empty![
                    fixture.schemes[0].sign::<Sha256Digest>(subject).unwrap(),
                    fixture.schemes[1].sign::<Sha256Digest>(subject).unwrap(),
                ],
                &Sequential,
            ),
            Err(AssemblyError::InsufficientAttestations(3, 2))
        );
    }

    #[test]
    fn certificate_assembly_rejects_duplicate_signers() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject {
            message: b"duplicate-signer",
        };
        let attestation = fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");

        let certificate = fixture.verifier.assemble(
            non_empty![
                attestation.clone(),
                attestation,
                fixture.schemes[1].sign::<Sha256Digest>(subject).unwrap(),
            ],
            &Sequential,
        );

        assert_eq!(
            certificate,
            Err(AssemblyError::DuplicateSigner(Participant::new(0))),
            "duplicate signers should be rejected by mock assembly",
        );
    }

    #[test]
    fn certificate_verification_rejects_mismatched_subject_and_batch_failures() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject_a = TestSubject { message: b"vote-a" };
        let subject_b = TestSubject { message: b"vote-b" };
        let attestations_a: Vec<_> = fixture.schemes[..3]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(subject_a).unwrap())
            .collect();
        let attestations_b: Vec<_> = fixture.schemes[..3]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(subject_b).unwrap())
            .collect();
        let certificate_a = fixture
            .verifier
            .assemble(non_empty![@attestations_a], &Sequential)
            .unwrap();
        let certificate_b = fixture
            .verifier
            .assemble(non_empty![@attestations_b], &Sequential)
            .unwrap();
        let missing = U64::new(u64::MAX);
        assert!(!fixture.verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject_a,
            &certificate_b,
            &Sequential,
        ));
        assert!(!fixture.verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject_b,
            &missing,
            &Sequential,
        ));
        assert_eq!(
            fixture.verifier.verify_certificates::<_, Sha256Digest>(
                &mut rng,
                &[(subject_a, &certificate_a), (subject_b, &certificate_b)],
                &Sequential,
            ),
            [true, true]
        );
        assert_eq!(
            fixture.verifier.verify_certificates::<_, Sha256Digest>(
                &mut rng,
                &[(subject_a, &certificate_a), (subject_b, &missing)],
                &Sequential,
            ),
            [true, false]
        );
    }

    #[test]
    #[should_panic(expected = "invalid mock certificate request")]
    fn strict_invalid_requests_panic() {
        let mut rng = test_rng();
        let fixture = fixture_with::<true, false, false, _>(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };
        let attestation = fixture.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("signer must produce an attestation");

        let _ = fixture.verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            TestSubject { message: b"vote-2" },
            &attestation,
            &Sequential,
        );
    }

    #[test]
    #[should_panic(expected = "invalid mock certificate request")]
    fn strict_invalid_assembly_requests_panic() {
        let mut rng = test_rng();
        let fixture = fixture_with::<true, true, false, _>(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"vote-1" };

        let _ = fixture.verifier.assemble(
            non_empty![
                fixture.schemes[0].sign::<Sha256Digest>(subject).unwrap(),
                fixture.schemes[1]
                    .sign::<Sha256Digest>(TestSubject { message: b"vote-2" })
                    .unwrap(),
                fixture.schemes[2].sign::<Sha256Digest>(subject).unwrap(),
            ],
            &Sequential,
        );
    }

    #[commonware_macros::stability(ALPHA)]
    mod aggregator {
        use crate::{
            certificate::{
                Aggregator, Attestation, Claim, Roster as _, Scheme as _, Term,
                mocks::{Suite, malformed},
            },
            ed25519::PublicKey,
            sha256::Digest as Sha256Digest,
        };
        use bytes::Bytes;
        use commonware_parallel::Sequential;
        use commonware_utils::{N3f1, non_empty, sequence::U64, test_rng};

        #[derive(Clone, Debug)]
        pub struct TestSubject {
            message: Bytes,
            verifier: Option<Scheme<PublicKey>>,
        }

        impl crate::certificate::Subject for TestSubject {
            type Namespace = Vec<u8>;

            fn namespace<'a>(&self, namespace: &'a Self::Namespace) -> &'a [u8] {
                namespace
            }

            fn message(&self) -> Bytes {
                if let Some(verifier) = &self.verifier {
                    // A subject may consult the same ledger to encode a prior certificate.
                    assert!(verifier.generic.shared.0.try_lock().is_some());
                }
                self.message.clone()
            }
        }

        impl_certificate_mock!(TestSubject, Vec<u8>, N3f1);

        fn subject(index: usize) -> TestSubject {
            TestSubject {
                message: Bytes::from(format!("subject {index}")),
                verifier: None,
            }
        }

        #[test]
        fn aggregate_builds_messages_outside_the_ledger_lock() {
            let mut rng = test_rng();
            let fixture = fixture(&mut rng, b"mock-scheme", 4);
            let vote = fixture.schemes[0].sign::<Sha256Digest>(subject(0)).unwrap();
            let claim = Claim::Attestation {
                subject: TestSubject {
                    verifier: Some(fixture.verifier.clone()),
                    ..subject(0)
                },
                attestation: &vote,
            };
            assert_eq!(
                fixture.verifier.verify_aggregates::<_, Sha256Digest>(
                    &mut rng,
                    &[claim],
                    &Sequential
                ),
                [true]
            );
        }

        type Fixture<const ALLOW_INVALID: bool> =
            crate::certificate::mocks::Fixture<Scheme<PublicKey, true, true, ALLOW_INVALID>>;

        fn sign_all<const ALLOW_INVALID: bool>(
            fixture: &Fixture<ALLOW_INVALID>,
        ) -> Vec<Attestation<Scheme<PublicKey, true, true, ALLOW_INVALID>>> {
            fixture
                .schemes
                .iter()
                .enumerate()
                .map(|(i, scheme)| scheme.sign::<Sha256Digest>(subject(i)).unwrap())
                .collect()
        }

        #[test]
        fn aggregator_suite() {
            let fixture = fixture(&mut test_rng(), b"mock-scheme", 5);
            Suite {
                schemes: &fixture.schemes,
                verifier: &fixture.verifier,
                subject,
                unique: false,
            }
            .run();

            // A member that does not sign verifies the same aggregates.
            let member = Scheme::member(
                b"mock-scheme",
                fixture.verifier.participants().clone(),
                &fixture.participants[0],
                fixture.verifier.generic.shared.clone(),
            )
            .unwrap();
            Suite {
                schemes: &fixture.schemes,
                verifier: &member,
                subject,
                unique: false,
            }
            .run();
        }

        /// A malformed or unrecorded listed signature fails its aggregate, whether or not its
        /// term is known.
        #[test]
        fn aggregate_rejects_bad_listed_signature() {
            let mut rng = test_rng();
            let fixture = fixture(&mut rng, b"mock-scheme", 4);
            let attestations = sign_all(&fixture);
            let mut terms: Vec<Term<'_, _, Sha256Digest>> = attestations
                .iter()
                .enumerate()
                .map(|(i, attestation)| Term {
                    signer: attestation.signer,
                    subject: subject(i),
                    known: None,
                })
                .collect();
            let verifier = &fixture.verifier;
            let verify =
                |rng: &mut _,
                 terms: &[Term<'_, Scheme<PublicKey>, Sha256Digest>],
                 aggregate: &<Scheme<PublicKey> as Aggregator>::Aggregate| {
                    verifier.verify_aggregates(
                        rng,
                        &[Claim::Aggregate { terms, aggregate }],
                        &Sequential,
                    )[0]
                };
            let aggregate = verifier.aggregate(non_empty![@&attestations]).unwrap();
            assert!(verify(&mut rng, &terms, &aggregate));

            let mut unrecorded = aggregate.clone();
            unrecorded[1] = U64::new(u64::MAX).into();
            assert!(!verify(&mut rng, &terms, &unrecorded));
            let mut bad = aggregate;
            bad[1] = malformed::<Scheme<PublicKey>>();
            assert!(!verify(&mut rng, &terms, &bad));
            terms[1].known = Some(&attestations[1]);
            assert!(!verify(&mut rng, &terms, &bad));
            assert!(!verify(&mut rng, &terms, &unrecorded));
        }

        /// Another signer's recorded signature over the same subject does not verify for a term.
        #[test]
        fn aggregate_rejects_swapped_signer() {
            let mut rng = test_rng();
            let fixture = fixture(&mut rng, b"mock-scheme", 4);
            let first = fixture.schemes[0].sign::<Sha256Digest>(subject(0)).unwrap();
            let second = fixture.schemes[1].sign::<Sha256Digest>(subject(0)).unwrap();
            let terms = [Term::<'_, _, Sha256Digest> {
                signer: first.signer,
                subject: subject(0),
                known: None,
            }];
            let verifier = &fixture.verifier;
            let swapped = verifier
                .aggregate(non_empty![&Attestation {
                    signer: first.signer,
                    signature: second.signature,
                }])
                .unwrap();
            assert_eq!(
                verifier.verify_aggregates(
                    &mut rng,
                    &[Claim::Aggregate {
                        terms: &terms,
                        aggregate: &swapped,
                    }],
                    &Sequential,
                ),
                vec![false]
            );
        }

        #[test]
        #[should_panic(expected = "invalid mock certificate request")]
        fn strict_invalid_aggregate_panics() {
            let mut rng = test_rng();
            let fixture = fixture_with::<true, true, false, _>(&mut rng, b"mock-scheme", 4);
            let attestations = sign_all(&fixture);
            let _ = fixture
                .verifier
                .aggregate(non_empty![&attestations[0], &attestations[0]]);
        }

        #[test]
        #[should_panic(expected = "invalid mock certificate request")]
        fn strict_invalid_verify_aggregates_panics() {
            let mut rng = test_rng();
            let fixture = fixture_with::<true, true, false, _>(&mut rng, b"mock-scheme", 4);
            let attestations = sign_all(&fixture);
            let aggregate = fixture
                .verifier
                .aggregate(non_empty![@&attestations])
                .unwrap();
            let terms = [Term::<'_, _, Sha256Digest> {
                signer: attestations[0].signer,
                subject: subject(1),
                known: None,
            }];
            let _ = fixture.verifier.verify_aggregates(
                &mut rng,
                &[Claim::Aggregate {
                    terms: &terms,
                    aggregate: &aggregate,
                }],
                &Sequential,
            );
        }
    }
}
