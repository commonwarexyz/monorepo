//! Mocks for certificate schemes and shared tests for ordered signature lists.

use super::{
    AssemblyError, Attestation, Attester, Membership, Signer, Signers, Subject, Term, Verification,
    individual::Bundle,
};
#[commonware_macros::stability(ALPHA)]
use super::{Bundler, Claim, Verifier};
#[commonware_macros::stability(ALPHA)]
use crate::sha256::Digest as Sha256Digest;
use crate::{
    Digest,
    ed25519::{PrivateKey, PublicKey as Ed25519PublicKey},
};
use bytes::Bytes;
#[commonware_macros::stability(ALPHA)]
use commonware_codec::{Decode, Encode, FixedSize, types::lazy::Lazy};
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
    fn new<S: Subject>(subject: &S, derived: &S::Namespace) -> Self {
        Self {
            namespace: subject.namespace(derived).to_vec(),
            message: subject.message(),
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
    randomized: bool,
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
            randomized: self.randomized,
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
            randomized: false,
        })
    }

    /// Creates a verifier sharing the provided state.
    pub fn verifier(namespace: &[u8], participants: Set<P>, shared: Shared) -> Self {
        Self {
            me: None,
            participants,
            namespace: N::derive(namespace),
            shared,
            randomized: false,
        }
    }

    /// Returns this scheme issuing a new signature each time it signs, even for one subject.
    ///
    /// Every issued signature verifies. A faulty holder of a key can do this wherever signing
    /// draws randomness that the verifier does not check.
    pub const fn randomized(mut self) -> Self {
        self.randomized = true;
        self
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
            randomized: false,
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
    /// synthetic signature so the mock behaves like deterministic schemes, unless the
    /// scheme is [randomized](Self::randomized).
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: Signer<Signature = U64>,
    {
        let signer = self.me?.signer()?;
        let signed_subject = SignedSubject::new(&subject, &self.namespace);

        let mut inner = self.shared.0.lock();
        inner.signatures.by_signer.entry(signer).or_default();
        let existing = inner.signatures.by_signer[&signer]
            .by_subject
            .get(&signed_subject)
            .copied()
            .filter(|_| !self.randomized);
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
        subject: &impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Attester<Signature = U64>,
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

    /// Checks whether the ledger issued this signature ID for `signer` and `subject`.
    fn matches_signature(
        &self,
        signer: Participant,
        subject: &impl Subject<Namespace = N>,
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
        S: Attester<Signature = U64>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let mut invalid = BTreeSet::new();
        let mut verified = Vec::new();

        for attestation in attestations {
            if self.verify_attestation(&subject, &attestation) {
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
        S: Attester<Signature = U64>,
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
        let artifact = (subject, signers);
        let certificate = inner
            .certificates
            .by_artifact
            .get(&artifact)
            .copied()
            .unwrap_or_else(|| {
                let certificate = inner.certificates.next();
                inner.certificates.by.insert(certificate, artifact.clone());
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
        let expected_subject = SignedSubject::new(&subject, &self.namespace);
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
    pub fn bundle<'a, S, I>(&self, attestations: NonEmpty<I>) -> Result<Bundle<U64>, AssemblyError>
    where
        S: Attester<Signature = U64>,
        I: Iterator<Item = &'a Attestation<S>>,
    {
        Bundle::assemble(&self.participants, attestations).map_err(Self::assembly_error)
    }

    /// Checks each signature against the ledger unless the caller already verified it.
    pub fn verify_bundle<'a, S, D>(&self, terms: &[Term<'a, S, D>], bundle: &Bundle<U64>) -> bool
    where
        S: Attester<Signature = U64>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        bundle.verify(&self.participants, terms, |signer, subject, signature| {
            self.matches_signature(signer, subject, signature)
        }) || Self::invalid("bundle claim invalid")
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

            /// Returns this scheme issuing a new signature each time it signs, even for one
            /// subject.
            #[allow(dead_code, reason = "only suites that model a faulty signer need it")]
            pub fn randomized(self) -> Self {
                Self {
                    generic: self.generic.randomized(),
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
                // Use the inherent const function on the generated scheme.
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
        > $crate::certificate::Attester for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            type Signature = commonware_utils::sequence::U64;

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
                self.generic.verify_attestation(&subject, attestation)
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

            fn is_shrinkable<D: $crate::Digest>(
                &self,
                _subject: Self::Subject<'_, D>,
                _certificate: &Self::Certificate,
            ) -> bool {
                false
            }

            fn shrink<'a, R, D, I, J>(
                &self,
                _rng: &mut R,
                _subject: Self::Subject<'_, D>,
                certificate: Self::Certificate,
                _pending: I,
                _verified: J,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> (
                Self::Certificate,
                $crate::certificate::__private::Vec<commonware_utils::Participant>,
            )
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                J: IntoIterator<Item = &'a $crate::certificate::Attestation<Self>>,
            {
                (certificate, $crate::certificate::__private::Vec::new())
            }
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > $crate::certificate::Signer for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            fn sign<D: $crate::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<$crate::certificate::Attestation<Self>> {
                self.generic.sign(subject)
            }
        }

        impl<
            N: commonware_utils::Array,
            const ATTRIBUTABLE: bool,
            const BATCHABLE: bool,
            const ALLOW_INVALID: bool,
        > $crate::certificate::Bundler for Scheme<N, ATTRIBUTABLE, BATCHABLE, ALLOW_INVALID>
        {
            $crate::impl_certificate_individual!(@bundler);
        }
    };
}

/// Returns `terms` with `known[i].1` attached to term `known[i].0`.
#[commonware_macros::stability(ALPHA)]
fn with_known<'a, S: Attester>(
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
pub fn malformed<S: Attester<Signature: FixedSize>>() -> Lazy<S::Signature> {
    let mut bytes = if S::Signature::SIZE == 0 {
        Bytes::from_static(&[0])
    } else {
        Bytes::new()
    };
    Lazy::deferred(&mut bytes, ())
}

/// Tests for [`Bundler`] implementations that list one signature per term in order.
///
/// The suite checks that reversing the terms invalidates the list and that the
/// decoder rejects lists longer than the supplied term limit.
#[commonware_macros::stability(ALPHA)]
pub struct Suite<'s, S, T> {
    /// Signing schemes of at least three participants.
    pub schemes: &'s [S],
    /// A verifier over the same participants.
    pub verifier: &'s S,
    /// Returns subject `i`. Distinct indices give distinct subjects, all signable together.
    pub subject: fn(usize) -> T,
}

#[commonware_macros::stability(ALPHA)]
impl<S, T> Suite<'_, S, T>
where
    S: Signer
        + Bundler<Bundle = Bundle<<S as Attester>::Signature>>
        + for<'a> Verifier<Subject<'a, Sha256Digest> = T>,
    S::Signature: FixedSize,
    T: Subject,
{
    /// Runs the signature list tests.
    pub fn run(&self) {
        assert!(self.schemes.len() >= 3);
        let attestations = self.attestations();
        self.valid(&attestations);
        self.mixed(&attestations);
        self.discharge(&attestations);
        self.malformed_list(&attestations);
        self.shared_subject();
        self.codec(&attestations);
        self.assembly_errors(&attestations);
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

    fn bundle<'a>(&self, attestations: impl IntoIterator<Item = &'a Attestation<S>>) -> S::Bundle
    where
        S: 'a,
    {
        self.verifier
            .bundle(non_empty![@attestations])
            .expect("bundle must assemble")
    }

    fn verify(
        &self,
        claims: &[Claim<'_, '_, S, Sha256Digest>],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        self.verifier
            .verify_claims(&mut test_rng(), claims, strategy)
    }

    fn verify_one(&self, terms: &[Term<'_, S, Sha256Digest>], bundle: &S::Bundle) -> bool {
        self.verifier
            .verify_bundle(&mut test_rng(), terms, bundle, &Sequential)
    }

    /// A verifier or signer can check bundles with one or all signers.
    fn valid(&self, attestations: &[Attestation<S>]) {
        let mut terms = self.terms(attestations);
        let bundle = self.bundle(attestations);
        assert!(self.verify_one(&terms, &bundle));
        assert_eq!(
            self.schemes[0].verify_claims(
                &mut test_rng(),
                &[Claim::Bundle {
                    terms: &terms,
                    bundle: &bundle,
                }],
                &Sequential,
            ),
            vec![true]
        );

        let single = self.bundle(&attestations[1..2]);
        assert!(self.verify_one(&terms[1..2], &single));

        // Signatures in a list follow term order.
        terms.reverse();
        assert!(!self.verify_one(&terms, &bundle));
    }

    /// A batch mixing valid and invalid attestations and bundles returns each claim's verdict.
    fn mixed(&self, attestations: &[Attestation<S>]) {
        let n = self.schemes.len();
        let terms = self.terms(attestations);
        let bundle = self.bundle(attestations);
        let single = self.bundle(&attestations[1..2]);

        let mut swapped = terms.clone();
        swapped[1].subject = (self.subject)(n);
        let mut unknown = terms.clone();
        unknown[0].signer = Participant::from_usize(self.verifier.participants().len());
        let duplicate = vec![
            terms[0].clone(),
            Term {
                signer: terms[0].signer,
                subject: (self.subject)(1),
                known: None,
            },
        ];
        let pair = self.bundle(&attestations[..2]);
        let outsider = Attestation {
            signer: Participant::from_usize(self.verifier.participants().len()),
            signature: attestations[0].signature.clone(),
        };
        let malformed = Attestation {
            signer: attestations[0].signer,
            signature: malformed::<S>(),
        };

        // A malformed signature must not invalidate the same signer's valid claim.
        let mut claims = [
            Claim::Attestation {
                subject: (self.subject)(0),
                attestation: &malformed,
            },
            Claim::Attestation {
                subject: (self.subject)(0),
                attestation: &attestations[0],
            },
            Claim::Attestation {
                subject: (self.subject)(1),
                attestation: &attestations[0],
            },
            Claim::Bundle {
                terms: &terms,
                bundle: &bundle,
            },
            Claim::Bundle {
                terms: &swapped,
                bundle: &bundle,
            },
            Claim::Bundle {
                terms: &unknown,
                bundle: &bundle,
            },
            Claim::Bundle {
                terms: &duplicate,
                bundle: &pair,
            },
            Claim::Bundle {
                terms: &[],
                bundle: &single,
            },
            Claim::Attestation {
                subject: (self.subject)(0),
                attestation: &outsider,
            },
            Claim::Bundle {
                terms: &terms[1..2],
                bundle: &single,
            },
            Claim::Bundle {
                terms: &terms[..2],
                bundle: &bundle,
            },
        ];
        let mut expected = [
            false, true, false, true, false, false, false, false, false, true, false,
        ];
        assert_eq!(self.verify(&claims, &Sequential), expected);
        let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
        assert_eq!(self.verify(&claims, &rayon), expected);

        // Claims keep their verdicts in any order.
        claims.reverse();
        expected.reverse();
        assert_eq!(self.verify(&claims, &Sequential), expected);
    }

    /// Known attestations discharge terms only when they are the terms' signatures.
    fn discharge(&self, attestations: &[Attestation<S>]) {
        let n = self.schemes.len();
        let terms = self.terms(attestations);
        let bundle = self.bundle(attestations);

        // Some or all terms known.
        let some = with_known(&terms, &[(0, &attestations[0]), (2, &attestations[2])]);
        assert!(self.verify_one(&some, &bundle));
        let all: Vec<_> = (0..n).map(|i| (i, &attestations[i])).collect();
        let all = with_known(&terms, &all);
        assert!(self.verify_one(&all, &bundle));

        // A forged signature in the bundle fails whether its own term or another is known.
        let other = self.sign(0, n + 1);
        let mut forged: Vec<_> = attestations.iter().collect();
        forged[0] = &other;
        let forged = self.bundle(forged);
        assert!(!self.verify_one(&with_known(&terms, &[(0, &attestations[0])]), &forged));
        assert!(!self.verify_one(&with_known(&terms, &[(1, &attestations[1])]), &forged));

        // A known attestation by another signer, or a malformed one, fails the claim.
        assert!(!self.verify_one(&with_known(&terms, &[(0, &attestations[1])]), &bundle));
        let malformed = Attestation {
            signer: attestations[0].signer,
            signature: malformed::<S>(),
        };
        assert!(!self.verify_one(&with_known(&terms, &[(0, &malformed)]), &bundle));

        // A bundle missing a known term fails.
        let partial = self.bundle(&attestations[1..]);
        assert!(!self.verify_one(&all, &partial));

        // A failing claim with known terms does not fail its neighbors.
        let known_forged = with_known(&terms, &[(0, &attestations[0])]);
        assert_eq!(
            self.verify(
                &[
                    Claim::Bundle {
                        terms: &known_forged,
                        bundle: &forged,
                    },
                    Claim::Bundle {
                        terms: &some,
                        bundle: &bundle,
                    },
                    Claim::Bundle {
                        terms: &all,
                        bundle: &bundle,
                    },
                ],
                &Sequential,
            ),
            vec![false, true, true]
        );
    }

    /// A malformed listed signature fails even when the known signature has identical bytes.
    fn malformed_list(&self, attestations: &[Attestation<S>]) {
        let terms = self.terms(&attestations[..2]);
        let bad = Attestation {
            signer: attestations[1].signer,
            signature: malformed::<S>(),
        };
        let bundle = Bundle::new(vec![
            attestations[0].signature.clone(),
            bad.signature.clone(),
        ]);
        assert!(!self.verify_one(&terms, &bundle));
        for known in [&attestations[1], &bad] {
            assert!(!self.verify_one(&with_known(&terms, &[(1, known)]), &bundle));
        }

        // An earlier wrong signature must not affect the neighboring claim.
        let partial = Bundle::new(vec![attestations[1].signature.clone(), malformed::<S>()]);
        let claims = [
            Claim::Bundle {
                terms: &terms,
                bundle: &partial,
            },
            Claim::Attestation {
                subject: (self.subject)(2),
                attestation: &attestations[2],
            },
        ];
        assert_eq!(self.verify(&claims, &Sequential), [false, true]);
    }

    /// Sharing a subject preserves the verdict for every subset of known attestations.
    fn shared_subject(&self) {
        let subjects = [0, 0, 1];
        let attestations = [0, 1, 2].map(|i| self.sign(i, subjects[i]));
        let bundle = self.bundle(&attestations);
        let wrong = self.sign(1, 2);
        let forged = self.bundle([&attestations[0], &wrong, &attestations[2]]);

        for mask in 0..8 {
            let terms = [0, 1, 2].map(|i| Term {
                signer: attestations[i].signer,
                subject: (self.subject)(subjects[i]),
                known: (mask & (1 << i) != 0).then_some(&attestations[i]),
            });
            assert!(self.verify_one(&terms, &bundle), "known mask {mask:03b}");
            assert!(!self.verify_one(&terms, &forged), "known mask {mask:03b}");
        }
    }

    /// Bundles round trip through their codec within the advertised bounds.
    fn codec(&self, attestations: &[Attestation<S>]) {
        let n = self.schemes.len();
        let terms = self.terms(attestations);
        let mut previous = 0;
        for count in 1..=n {
            let bound = u32::try_from(count).unwrap();
            let bundle = self.bundle(&attestations[..count]);
            let encoded = bundle.encode();
            assert_eq!(encoded, bundle.signatures().encode());
            let max = S::max_bundle_size(bound);
            assert!(encoded.len() <= max);
            assert!(max >= previous);
            previous = max;

            let decoded =
                S::Bundle::decode_cfg(encoded.clone(), &S::bundle_codec_config(bound)).unwrap();
            assert_eq!(decoded, bundle);
            assert!(self.verify_one(&terms[..count], &decoded));

            // Lists bound their length by the number of terms.
            assert!(S::Bundle::decode_cfg(encoded, &S::bundle_codec_config(bound - 1)).is_err());
        }
    }

    /// Bundle assembly rejects unknown or duplicate signers and malformed signatures.
    fn assembly_errors(&self, attestations: &[Attestation<S>]) {
        let n = self.verifier.participants().len();
        let unknown = Attestation {
            signer: Participant::from_usize(n),
            signature: attestations[0].signature.clone(),
        };
        assert_eq!(
            self.verifier.bundle(non_empty![&attestations[0], &unknown]),
            Err(AssemblyError::UnknownSigner(unknown.signer))
        );
        assert_eq!(
            self.verifier.bundle(non_empty![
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
            self.verifier.bundle(repeated),
            Err(AssemblyError::DuplicateSigner(attestations[0].signer))
        );
        let malformed = Attestation {
            signer: attestations[2].signer,
            signature: malformed::<S>(),
        };
        assert_eq!(
            self.verifier
                .bundle(non_empty![&attestations[0], &malformed]),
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
            AssemblyError, Attestation, Attester as _, Lazy, Membership, Roster as _, Signer as _,
            Verifier as _,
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
    fn a_randomized_signer_never_repeats_a_signature() {
        let mut rng = test_rng();
        let fixture = fixture(&mut rng, b"mock-scheme", 4);
        let subject = TestSubject { message: b"again" };
        let sign = |scheme: &Scheme<_>| scheme.sign::<Sha256Digest>(subject).unwrap();
        assert_eq!(sign(&fixture.schemes[0]), sign(&fixture.schemes[0]));

        let faulty = fixture.schemes[0].clone().randomized();
        let signatures = [sign(&fixture.schemes[0]), sign(&faulty), sign(&faulty)];
        assert_ne!(signatures[0], signatures[1]);
        assert_ne!(signatures[1], signatures[2]);
        for signature in &signatures {
            assert!(fixture.verifier.verify_attestation::<_, Sha256Digest>(
                &mut rng,
                subject,
                signature,
                &Sequential,
            ));
        }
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

    mod bundler {
        use crate::{
            certificate::{
                Attestation, Attester as _, Bundler, Claim, Roster as _, Signer as _, Term,
                individual::Bundle, mocks::Suite,
            },
            ed25519::PublicKey,
            sha256::Digest as Sha256Digest,
        };
        use bytes::Bytes;
        use commonware_parallel::Sequential;
        use commonware_utils::{N3f1, non_empty, sequence::U64, test_rng};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        #[derive(Clone, Debug)]
        pub struct TestSubject {
            message: Bytes,
            verifier: Option<Scheme<PublicKey>>,
            calls: Arc<AtomicUsize>,
        }

        impl crate::certificate::Subject for TestSubject {
            type Namespace = Vec<u8>;

            fn namespace<'a>(&self, namespace: &'a Self::Namespace) -> &'a [u8] {
                namespace
            }

            fn message(&self) -> Bytes {
                self.calls.fetch_add(1, Ordering::Relaxed);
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
                calls: Arc::default(),
            }
        }

        #[test]
        fn bundle_builds_only_unknown_messages_outside_the_ledger_lock() {
            let mut rng = test_rng();
            let fixture = fixture(&mut rng, b"mock-scheme", 4);
            let verifier = &fixture.verifier;

            // Both signers sign the same subject. Only the first vote has been verified.
            let votes =
                [0, 1].map(|i| fixture.schemes[i].sign::<Sha256Digest>(subject(0)).unwrap());
            assert!(verifier.verify_attestation::<_, Sha256Digest>(
                &mut rng,
                subject(0),
                &votes[0],
                &Sequential
            ));
            let bundle = verifier.bundle(non_empty![@&votes]).unwrap();
            let terms = [0, 1].map(|i| Term::<'_, _, Sha256Digest> {
                signer: votes[i].signer,
                subject: TestSubject {
                    verifier: Some(verifier.clone()),
                    ..subject(0)
                },
                known: (i == 0).then_some(&votes[i]),
            });

            // A cached term skips even the message callback. Its neighbor still needs one.
            assert!(verifier.verify_bundle(&mut rng, &terms, &bundle, &Sequential));
            assert_eq!(terms[0].subject.calls.load(Ordering::Relaxed), 0);
            assert_eq!(terms[1].subject.calls.load(Ordering::Relaxed), 1);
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
        fn bundler_suite() {
            let fixture = fixture(&mut test_rng(), b"mock-scheme", 5);
            Suite {
                schemes: &fixture.schemes,
                verifier: &fixture.verifier,
                subject,
            }
            .run();

            // A member that does not sign verifies the same bundles.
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
            }
            .run();
        }

        /// An unrecorded signature must still be checked when a genuine one is known.
        #[test]
        fn bundle_rejects_unrecorded_signature() {
            let mut rng = test_rng();
            let fixture = fixture(&mut rng, b"mock-scheme", 4);
            let vote = fixture.schemes[0].sign::<Sha256Digest>(subject(0)).unwrap();
            let bundle = Bundle::new(vec![U64::new(u64::MAX).into()]);
            for known in [None, Some(&vote)] {
                let terms = [Term::<'_, _, Sha256Digest> {
                    signer: vote.signer,
                    subject: subject(0),
                    known,
                }];
                assert!(
                    !fixture
                        .verifier
                        .verify_bundle(&mut rng, &terms, &bundle, &Sequential)
                );
            }
        }

        /// Another signer's recorded signature over the same subject does not verify for a term.
        #[test]
        fn bundle_rejects_swapped_signer() {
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
                .bundle(non_empty![&Attestation {
                    signer: first.signer,
                    signature: second.signature,
                }])
                .unwrap();
            assert_eq!(
                verifier.verify_claims(
                    &mut rng,
                    &[Claim::Bundle {
                        terms: &terms,
                        bundle: &swapped,
                    }],
                    &Sequential,
                ),
                vec![false]
            );
        }

        #[test]
        #[should_panic(expected = "invalid mock certificate request")]
        fn strict_invalid_bundle_panics() {
            let mut rng = test_rng();
            let fixture = fixture_with::<true, true, false, _>(&mut rng, b"mock-scheme", 4);
            let attestations = sign_all(&fixture);
            let _ = fixture
                .verifier
                .bundle(non_empty![&attestations[0], &attestations[0]]);
        }

        #[test]
        #[should_panic(expected = "invalid mock certificate request")]
        fn strict_invalid_verify_claims_panics() {
            let mut rng = test_rng();
            let fixture = fixture_with::<true, true, false, _>(&mut rng, b"mock-scheme", 4);
            let attestations = sign_all(&fixture);
            let bundle = fixture.verifier.bundle(non_empty![@&attestations]).unwrap();
            let terms = [Term::<'_, _, Sha256Digest> {
                signer: attestations[0].signer,
                subject: subject(1),
                known: None,
            }];
            let _ = fixture.verifier.verify_claims(
                &mut rng,
                &[Claim::Bundle {
                    terms: &terms,
                    bundle: &bundle,
                }],
                &Sequential,
            );
        }
    }
}
