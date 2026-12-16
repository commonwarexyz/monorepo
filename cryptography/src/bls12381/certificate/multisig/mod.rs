//! BLS12-381 multi-signature signing scheme implementation.
//!
//! This module provides both the generic BLS12-381 multisig implementation and a macro to generate
//! protocol-specific wrappers.
//!
//! # Proof of Possession
//!
//! Before constructing a scheme, callers must verify a proof of possession (PoP) for every BLS
//! public key in the participant map. Without it, aggregate certificate verification is vulnerable
//! to rogue-key attacks. Verify each PoP during participant registration with
//! [`verify_proof_of_possession`](crate::bls12381::primitives::ops::verify_proof_of_possession),
//! then construct schemes only from the validated participant set.

#[cfg(feature = "mocks")]
pub mod mocks;

#[commonware_macros::stability(ALPHA)]
use crate::{
    Digest,
    certificate::{Aggregator, Item, distinct_terms},
};
use crate::{
    bls12381::primitives::{
        group::Private,
        ops::{self, aggregate, batch},
        variant::Variant,
    },
    certificate::{
        AssemblyError, Attestation, Namespace, Scheme, Signers, Subject, Verification, Verifier,
    },
};
#[cfg(not(feature = "std"))]
#[commonware_macros::stability(ALPHA)]
use alloc::vec;
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, vec::Vec};
use bytes::BufMut;
#[commonware_macros::stability(ALPHA)]
use bytes::Bytes;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, Read, ReadExt, Write, types::lazy::Lazy,
};
#[commonware_macros::stability(ALPHA)]
use commonware_math::algebra::Additive;
use commonware_parallel::Strategy;
use commonware_utils::{
    Array, Participant, Widen,
    iter::NonEmpty,
    non_empty,
    ordered::{BiMap, Quorum, Set},
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::collections::BTreeSet;

/// Generic BLS12-381 multi-signature implementation.
///
/// This struct contains the core cryptographic operations without protocol-specific
/// context types. It can be reused across different protocols by wrapping it with
/// protocol-specific trait implementations via the macro.
#[derive(Clone, Debug)]
pub struct Generic<P: Array, V: Variant, N: Namespace> {
    /// Participants' names and BLS signing keys.
    ///
    /// Every signing key must have a verified proof of possession.
    pub participants: BiMap<P, V::Public>,
    /// Key used for generating signatures.
    pub signer: Option<(Participant, Private)>,
    /// Pre-computed namespace(s) for this subject type.
    pub namespace: N,
}

impl<P: Array, V: Variant, N: Namespace> Generic<P, V, N> {
    /// Creates a new scheme instance with the provided key material.
    ///
    /// Participants have both an identity key and a signing key. The identity key
    /// is used for participant set ordering and indexing, while the signing key is used for
    /// signing and verification.
    ///
    /// Returns `None` if the provided private key does not match any signing key
    /// in the participant set.
    ///
    /// # Security
    ///
    /// This function does not verify proofs of possession. The caller must verify a PoP for every
    /// BLS public key in `participants` before constructing the scheme. See the [module-level
    /// documentation](crate::bls12381::certificate::multisig) for details.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, V::Public>,
        private_key: Private,
    ) -> Option<Self> {
        let public_key = ops::compute_public::<V>(&private_key);
        let signer = participants
            .values()
            .iter()
            .position(|p| p == &public_key)
            .map(|index| (Participant::from_usize(index), private_key))?;

        Some(Self {
            participants,
            signer: Some(signer),
            namespace: N::derive(namespace),
        })
    }

    /// Builds a verifier that can authenticate signatures and certificates.
    ///
    /// Participants have both an identity key and a signing key. The identity key
    /// is used for participant set ordering and indexing, while the signing key is used for
    /// verification.
    ///
    /// # Security
    ///
    /// This function does not verify proofs of possession. The caller must verify a PoP for every
    /// BLS public key in `participants` before constructing the scheme. See the [module-level
    /// documentation](crate::bls12381::certificate::multisig) for details.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, V::Public>) -> Self {
        Self {
            participants,
            signer: None,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the ordered set of identity keys.
    pub const fn participants(&self) -> &Set<P> {
        self.participants.keys()
    }

    /// Returns the index this instance signs at, or `None` if it cannot sign.
    pub fn signer_index(&self) -> Option<Participant> {
        self.signer.as_ref().map(|(index, _)| *index)
    }

    /// Signs a subject and returns the attestation.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: Scheme<Signature = V::Signature>,
    {
        let (index, private_key) = self.signer.as_ref()?;

        let signature = ops::sign_message::<V>(
            private_key,
            subject.namespace(&self.namespace),
            &subject.message(),
        );

        Some(Attestation {
            signer: *index,
            signature: signature.into(),
        })
    }

    /// Verifies a single attestation from a signer.
    pub fn verify_attestation<S>(
        &self,
        subject: impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Scheme<Signature = V::Signature>,
    {
        let Some(public_key) = self.participants.value(attestation.signer.into()) else {
            return false;
        };
        let Some(sig) = attestation.signature.get() else {
            return false;
        };

        ops::verify_message::<V>(
            public_key,
            subject.namespace(&self.namespace),
            &subject.message(),
            sig,
        )
        .is_ok()
    }

    /// Batch-verifies attestations and returns verified attestations and invalid signers.
    pub fn verify_attestations<S, R, I>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: Scheme<Signature = V::Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
        I::IntoIter: Send,
    {
        let (filtered, failures) =
            strategy.map_partition_collect_vec(attestations.into_iter(), |attestation| {
                let signer = attestation.signer;
                let value = self
                    .participants
                    .value(signer.into())
                    .and_then(|public_key| {
                        attestation
                            .signature
                            .get()
                            .cloned()
                            .map(|signature| (attestation, (*public_key, signature)))
                    });
                (signer, value)
            });
        let mut invalid: BTreeSet<_> = failures.into_iter().collect();
        let (candidates, entries): (Vec<_>, Vec<_>) = filtered.into_iter().unzip();

        // If there are no candidates to verify, return before doing any work.
        if candidates.is_empty() {
            return Verification::new(candidates, invalid.into_iter().collect());
        }

        // Verify attestations and return any invalid ones.
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        let entries = non_empty![@entries];
        let invalid_indices = batch::verify_same_message::<_, V, _>(
            rng,
            namespace,
            message.as_ref(),
            entries,
            strategy,
        );

        // Mark invalid attestations.
        for idx in invalid_indices {
            invalid.insert(candidates[idx].signer);
        }

        // Collect the verified attestations.
        let verified = candidates
            .into_iter()
            .filter(|attestation| !invalid.contains(&attestation.signer))
            .collect();

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a certificate from a non-empty collection of attestations.
    pub fn assemble<S, I>(&self, attestations: NonEmpty<I>) -> Result<Certificate<V>, AssemblyError>
    where
        S: Scheme<Signature = V::Signature>,
        I: Iterator<Item = Attestation<S>>,
    {
        // Collect the signers and signatures.
        let mut entries = Vec::new();
        for Attestation { signer, signature } in attestations {
            self.participants
                .value(signer.into())
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            let signature = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, signature));
        }

        // Produce signers and aggregate signature.
        let (signers, signatures): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let signers = Signers::try_from((self.participants.keys(), signers))?
            .require(self.participants.quorum::<S::Faults>())?;
        let signatures = non_empty![@signatures.iter()];
        let signature = aggregate::combine_signatures::<V, _>(signatures);

        Ok(Certificate {
            signers,
            signature: Lazy::from(signature),
        })
    }

    /// Checks the quorum required by `S` and verifies the aggregate signature.
    pub fn verify_certificate<S, R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V>,
    ) -> bool
    where
        S: Verifier,
        R: CryptoRng,
    {
        // If the certificate signers length does not match the participant set, return false.
        if certificate.signers.len() != self.participants.len() {
            return false;
        }

        // If the certificate does not meet the quorum, return false.
        if certificate.signers.count() < Widen::widen(self.participants.quorum::<S::Faults>()) {
            return false;
        }

        // Malformed signatures can skip per-signer group operations.
        let Some(signature) = certificate.signature.get() else {
            return false;
        };

        // Aggregate the public keys.
        let mut agg_public = aggregate::PublicKey::<V>::zero();
        for signer in certificate.signers.iter() {
            let Some(public_key) = self.participants.value(signer.into()) else {
                return false;
            };

            agg_public.add(public_key);
        }

        // Verify the aggregate signature.
        aggregate::verify_same_message::<V>(
            &agg_public,
            subject.namespace(&self.namespace),
            &subject.message(),
            signature,
        )
        .is_ok()
    }

    pub const fn is_attributable() -> bool {
        true
    }

    pub const fn is_batchable() -> bool {
        true
    }

    /// Returns the maximum encoded certificate size for at most `participants` participants.
    pub fn max_certificate_size(participants: u32) -> usize {
        Signers::max_encode_size(participants) + V::Signature::SIZE
    }

    pub const fn certificate_codec_config(&self) -> <Certificate<V> as Read>::Cfg {
        self.participants.len()
    }

    pub const fn certificate_codec_config_unbounded() -> <Certificate<V> as Read>::Cfg {
        u32::MAX as usize
    }

    /// Sums attestations over any subjects into an aggregate.
    #[commonware_macros::stability(ALPHA)]
    pub fn aggregate<'a, S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Lazy<aggregate::Signature<V>>, AssemblyError>
    where
        S: Scheme<Signature = V::Signature>,
        I: Iterator<Item = &'a Attestation<S>>,
    {
        let mut signers =
            Signers::try_from((self.participants.keys(), core::iter::empty::<Participant>()))?;
        let mut signature = aggregate::Signature::zero();
        for attestation in attestations {
            signers.insert(attestation.signer)?;
            signature.add(
                attestation
                    .signature
                    .get()
                    .ok_or(AssemblyError::MalformedSignature(attestation.signer))?,
            );
        }
        Ok(Lazy::from(signature))
    }

    /// Verifies attestations and aggregates over any subjects with one randomly weighted batch,
    /// returning one verdict per item.
    ///
    /// Known terms are subtracted from their aggregate before the batch, so they cost no
    /// pairing.
    #[commonware_macros::stability(ALPHA)]
    pub fn verify_aggregates<'a, S, R, D>(
        &self,
        rng: &mut R,
        items: &[Item<'_, 'a, S, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Aggregator<Signature = V::Signature, Aggregate = Lazy<aggregate::Signature<V>>>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        R: CryptoRng,
        D: Digest,
    {
        enum Prepared<'n, V: Variant> {
            Settled(bool),
            Claim {
                signature: V::Signature,
                terms: Vec<(V::Public, &'n [u8], Bytes)>,
            },
        }

        // Decoding signatures and building messages dominate preparation, so items prepare in
        // parallel.
        let prepared = strategy.map_collect_vec(items, |item| -> Prepared<'_, V> {
            match item {
                Item::Attestation {
                    subject,
                    attestation,
                } => {
                    let Some(signature) = attestation.signature.get() else {
                        return Prepared::Settled(false);
                    };
                    let Some(&public) = self.participants.value(attestation.signer.into()) else {
                        return Prepared::Settled(false);
                    };
                    Prepared::Claim {
                        signature: *signature,
                        terms: vec![(
                            public,
                            subject.namespace(&self.namespace),
                            subject.message(),
                        )],
                    }
                }
                Item::Aggregate { terms, aggregate } => {
                    if !distinct_terms(self.participants.keys(), terms) {
                        return Prepared::Settled(false);
                    }
                    let Some(mut remainder) = aggregate.get().map(|signature| *signature.inner())
                    else {
                        return Prepared::Settled(false);
                    };
                    // Wire decoding rejects the identity signature; reject it here too before any
                    // subtraction so in-memory and decoded aggregates agree for every known mask.
                    if remainder == V::Signature::zero() {
                        return Prepared::Settled(false);
                    }
                    let mut remaining = Vec::with_capacity(terms.len());
                    for term in terms.iter() {
                        let Some(known) = term.known else {
                            let Some(&public) = self.participants.value(term.signer.into()) else {
                                return Prepared::Settled(false);
                            };
                            remaining.push((
                                public,
                                term.subject.namespace(&self.namespace),
                                term.subject.message(),
                            ));
                            continue;
                        };
                        if known.signer != term.signer {
                            return Prepared::Settled(false);
                        }
                        let Some(known) = known.signature.get() else {
                            return Prepared::Settled(false);
                        };
                        remainder -= known;
                    }

                    // Every term was discharged, so the aggregate must equal the known signatures.
                    if remaining.is_empty() {
                        return Prepared::Settled(remainder == V::Signature::zero());
                    }
                    Prepared::Claim {
                        signature: remainder,
                        terms: remaining,
                    }
                }
            }
        });

        let mut verdicts = vec![false; items.len()];
        let mut positions = Vec::with_capacity(items.len());
        let term_count = prepared
            .iter()
            .map(|item| match item {
                Prepared::Settled(_) => 0,
                Prepared::Claim { terms, .. } => terms.len(),
            })
            .sum();
        let mut flat_terms = Vec::<batch::Term<'_, V>>::with_capacity(term_count);
        let mut pending =
            Vec::<(V::Signature, core::ops::Range<usize>)>::with_capacity(items.len());
        for (position, prepared) in prepared.iter().enumerate() {
            match prepared {
                Prepared::Settled(valid) => verdicts[position] = *valid,
                Prepared::Claim { signature, terms } => {
                    verdicts[position] = true;
                    positions.push(position);
                    let start = flat_terms.len();
                    flat_terms.extend(terms.iter().map(|(public, namespace, message)| {
                        batch::Term {
                            public: *public,
                            namespace,
                            message: message.as_ref(),
                        }
                    }));
                    pending.push((*signature, start..flat_terms.len()));
                }
            }
        }
        if !pending.is_empty() {
            let entries: Vec<batch::Claim<'_, V>> = pending
                .into_iter()
                .map(|(signature, range)| batch::Claim {
                    signature,
                    terms: &flat_terms[range],
                })
                .collect();
            for index in batch::verify_claims(rng, &entries, strategy) {
                verdicts[positions[index]] = false;
            }
        }
        verdicts
    }

    /// Returns the encoded size of an aggregate, which does not depend on its terms.
    #[commonware_macros::stability(ALPHA)]
    pub const fn max_aggregate_size(_terms: u32) -> usize {
        aggregate::Signature::<V>::SIZE
    }
}

/// Certificate formed by an aggregated BLS12-381 signature plus the signers that
/// contributed to it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate<V: Variant> {
    /// Bitmap of participant indices that contributed signatures.
    pub signers: Signers,
    /// Aggregated BLS signature covering all signatures in this certificate.
    pub signature: Lazy<aggregate::Signature<V>>,
}

impl<V: Variant> Write for Certificate<V> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signers.write(writer);
        self.signature.write(writer);
    }
}

impl<V: Variant> EncodeSize for Certificate<V> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signature.encode_size()
    }
}

impl<V: Variant> Read for Certificate<V> {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, Error> {
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(Error::Invalid(
                "cryptography::bls12381::certificate::multisig::Certificate",
                "Certificate contains no signers",
            ));
        }

        let signature = Lazy::<aggregate::Signature<V>>::read(reader)?;

        Ok(Self { signers, signature })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for Certificate<V>
where
    V::Signature: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signers = Signers::arbitrary(u)?;
        let signature = aggregate::Signature::arbitrary(u)?;
        Ok(Self {
            signers,
            signature: Lazy::from(signature),
        })
    }
}

/// Generates a BLS12-381 multisig signing scheme wrapper for a specific protocol.
///
/// This macro creates a complete wrapper struct with constructors, `Scheme` trait
/// implementation, and a `fixture` function for testing when this crate's `mocks` feature is
/// enabled.
///
/// # Parameters
///
/// - `$subject`: The subject type used as `Scheme::Subject<'a, D>`. Use `'a` and `D`
///   in the subject type to bind to the GAT lifetime and digest type parameters.
///
/// - `$namespace`: The namespace type that implements [`Namespace`].
///   This type pre-computes and stores any protocol-specific namespace bytes derived from
///   a base namespace. The scheme calls `$namespace::derive(base)` at construction time
///   to create the namespace, then passes it to `Subject::namespace()` during signing
///   and verification. For simple protocols with only a base namespace, `Vec<u8>` can be used directly.
///   For protocols with multiple message types, a custom struct can pre-compute all variants.
///
/// - `$faults`: The [`Faults`](commonware_utils::Faults) implementation used to compute certificate
///   quorums.
///
/// # Security
///
/// The generated constructors do not verify proofs of possession. Before constructing a scheme,
/// callers must verify a PoP for every BLS public key in the participant map. Otherwise, aggregate
/// certificate verification is vulnerable to rogue-key attacks.
///
/// # Example
/// ```ignore
/// // For non-generic subject types with a single namespace:
/// impl_certificate_bls12381_multisig!(MySubject, Vec<u8>, commonware_utils::N3f1);
///
/// // For protocols with generic subject types:
/// impl_certificate_bls12381_multisig!(
///     Subject<'a, D>,
///     Namespace,
///     commonware_utils::N3f1,
/// );
/// ```
#[macro_export]
macro_rules! impl_certificate_bls12381_multisig {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::cfg_mocks! {
            /// Generates a test fixture with Ed25519 identities and BLS12-381 multisig schemes.
            ///
            /// Returns a [`commonware_cryptography::certificate::mocks::Fixture`] whose keys and
            /// scheme instances share a consistent ordering.
            pub fn fixture<V, R>(
                rng: &mut R,
                namespace: &[u8],
                n: u32,
            ) -> $crate::certificate::mocks::Fixture<Scheme<$crate::ed25519::PublicKey, V>>
            where
                V: $crate::bls12381::primitives::variant::Variant,
                R: rand_core::CryptoRng,
            {
                $crate::bls12381::certificate::multisig::mocks::fixture::<_, V, _>(
                    rng,
                    namespace,
                    n,
                    Scheme::signer,
                    Scheme::verifier,
                )
            }
        }

        /// BLS12-381 multi-signature signing scheme wrapper.
        ///
        /// Every participant BLS public key must have a verified proof of possession before this
        /// scheme is constructed.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > {
            /// Verification state, plus the signing material of a signer.
            generic: $crate::bls12381::certificate::multisig::Generic<N, V, $namespace>,
            /// Index of the local participant name for an instance built with [`Self::member`].
            member: Option<commonware_utils::Participant>,
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > Scheme<N, V> {
            /// Creates a new scheme instance with the provided key material.
            ///
            /// # Security
            ///
            /// This function does not verify proofs of possession. The caller must verify a PoP
            /// for every BLS public key in `participants` before constructing the scheme.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<N, V::Public>,
                private_key: $crate::bls12381::primitives::group::Private,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::bls12381::certificate::multisig::Generic::signer(
                        namespace,
                        participants,
                        private_key,
                    )?,
                    member: None,
                })
            }

            /// Builds a verifier that can authenticate signatures and certificates.
            ///
            /// A participant without signing material should use [`Self::member`] instead, so the
            /// scheme reports its membership.
            ///
            /// # Security
            ///
            /// This function does not verify proofs of possession. The caller must verify a PoP
            /// for every BLS public key in `participants` before constructing the scheme.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<N, V::Public>,
            ) -> Self {
                Self {
                    generic: $crate::bls12381::certificate::multisig::Generic::verifier(
                        namespace,
                        participants,
                    ),
                    member: None,
                }
            }

            /// Builds a committee member that verifies like [`Self::verifier`] but also knows
            /// its own place in the participant set.
            ///
            /// The instance cannot sign, and [`Roster::me`] returns [`Membership::Member`] at
            /// the position of `name` in the participant set. Returns `None` if `name` is not a
            /// participant.
            ///
            /// # Security
            ///
            /// This function does not verify proofs of possession. The caller must verify a PoP
            /// for every BLS public key in `participants` before constructing the scheme.
            ///
            /// [`Roster::me`]: commonware_cryptography::certificate::Roster::me
            /// [`Membership::Member`]: commonware_cryptography::certificate::Membership::Member
            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<N, V::Public>,
                name: &N,
            ) -> Option<Self> {
                let member =
                    commonware_utils::ordered::Quorum::index(participants.keys(), name)?;
                Some(Self {
                    generic: $crate::bls12381::certificate::multisig::Generic::verifier(
                        namespace,
                        participants,
                    ),
                    member: Some(member),
                })
            }

            /// Encoding configuration that allows unbounded certificate decoding from trusted local
            /// storage.
            pub const fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::bls12381::certificate::multisig::Generic::<N, V, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::UnboundedCodec for Scheme<N, V> {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::bls12381::certificate::multisig::Generic::<N, V, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::Verifier for Scheme<N, V> {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::bls12381::certificate::multisig::Certificate<V>;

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
                self.generic
                    .verify_certificate::<Self, _>(rng, subject, certificate)
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::bls12381::certificate::multisig::Generic::<N, V, $namespace>::max_certificate_size(participants)
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {
                self.generic.certificate_codec_config()
            }
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::Roster for Scheme<N, V> {
            type Name = N;

            fn me(&self) -> Option<$crate::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map($crate::certificate::Membership::Signer)
                    .or(self.member.map($crate::certificate::Membership::Member))
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::Scheme for Scheme<N, V> {
            type Signature = V::Signature;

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
                self.generic
                    .verify_attestation(subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                I::IntoIter: Send
            {
                self.generic
                    .verify_attestations(rng, subject, attestations, strategy)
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
                I::IntoIter: ExactSizeIterator + Send,
                J: IntoIterator<Item = &'a $crate::certificate::Attestation<Self>>,
                J::IntoIter: Send,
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
                I: Iterator<Item = $crate::certificate::Attestation<Self>> + Send,
            {
                self.generic.assemble::<Self, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::bls12381::certificate::multisig::Generic::<N, V, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::bls12381::certificate::multisig::Generic::<N, V, $namespace>::is_batchable()
            }
        }

        #[cfg(not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED
        )))] // ALPHA
        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::Aggregator for Scheme<N, V> {
            type Aggregate = commonware_codec::types::lazy::Lazy<
                $crate::bls12381::primitives::ops::aggregate::Signature<V>,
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
                rng: &mut R,
                items: &[$crate::certificate::Item<'_, '_, Self, D>],
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::__private::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_aggregates(rng, items, strategy)
            }

            fn max_aggregate_size(terms: u32) -> usize {
                $crate::bls12381::certificate::multisig::Generic::<N, V, $namespace>::max_aggregate_size(terms)
            }

            fn aggregate_codec_config(
                _terms: u32,
            ) -> <Self::Aggregate as commonware_codec::Read>::Cfg {
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Signer as _,
        bls12381::primitives::{
            group::{Private, Scalar},
            ops::compute_public,
            variant::{MinPk, MinSig, Variant},
        },
        certificate::{
            Aggregator as _, Attestation, Membership, Roster as _, Scheme as _, Scoped, Term,
            UnboundedCodec, mocks::Suite,
        },
        ed25519::{self, PrivateKey as Ed25519PrivateKey},
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode};
    use commonware_math::algebra::{CryptoGroup, Random};
    use commonware_parallel::Sequential;
    use commonware_utils::{
        Faults, N3f1, Participant, TryCollect, ordered::BiMap, sequence::FixedBytes, test_rng,
    };
    use scheme::Scheme;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const NAMESPACE: &[u8] = b"test-bls12381-multisig";
    const MESSAGE: &[u8] = b"test message";

    /// Test context type for generic scheme tests.
    #[derive(Clone, Debug)]
    pub struct TestSubject {
        pub message: Bytes,
    }

    impl Subject for TestSubject {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            derived
        }

        fn message(&self) -> Bytes {
            self.message.clone()
        }
    }

    // Use the macro to generate the test scheme. The tests build schemes from keys of their own, so
    // its fixture goes unused.
    #[allow(dead_code)]
    mod scheme {
        use super::TestSubject;
        use commonware_utils::N3f1;

        impl_certificate_bls12381_multisig!(TestSubject, Vec<u8>, N3f1);
    }

    /// Returns `n` consensus keys and the participants they form.
    fn setup_keys<V: Variant>(
        rng: &mut impl CryptoRng,
        n: u32,
    ) -> (Vec<Private>, BiMap<ed25519::PublicKey, V::Public>) {
        // Generate identity keys (ed25519) and consensus keys (BLS)
        let identity_keys: Vec<_> = (0..n)
            .map(|_| Ed25519PrivateKey::random(&mut *rng))
            .collect();
        let consensus_keys: Vec<Private> = (0..n).map(|_| Private::random(&mut *rng)).collect();

        // Build BiMap of identity public keys -> consensus public keys
        let participants = identity_keys
            .iter()
            .zip(consensus_keys.iter())
            .map(|(id_sk, cons_sk)| (id_sk.public_key(), compute_public::<V>(cons_sk)))
            .try_collect()
            .unwrap();

        (consensus_keys, participants)
    }

    fn setup_signers<V: Variant>(
        rng: &mut impl CryptoRng,
        n: u32,
    ) -> (
        Vec<Scheme<ed25519::PublicKey, V>>,
        Scheme<ed25519::PublicKey, V>,
    ) {
        let (consensus_keys, participants) = setup_keys::<V>(rng, n);

        let signers = consensus_keys
            .into_iter()
            .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
            .collect();

        let verifier = Scheme::verifier(NAMESPACE, participants);

        (signers, verifier)
    }

    #[test]
    fn test_is_attributable() {
        assert!(Generic::<ed25519::PublicKey, MinPk, Vec<u8>>::is_attributable());
        assert!(Scheme::<ed25519::PublicKey, MinPk>::is_attributable());
        assert!(Generic::<ed25519::PublicKey, MinSig, Vec<u8>>::is_attributable());
        assert!(Scheme::<ed25519::PublicKey, MinSig>::is_attributable());
    }

    #[test]
    fn test_is_batchable() {
        assert!(Generic::<ed25519::PublicKey, MinPk, Vec<u8>>::is_batchable());
        assert!(Scheme::<ed25519::PublicKey, MinPk>::is_batchable());
        assert!(Generic::<ed25519::PublicKey, MinSig, Vec<u8>>::is_batchable());
        assert!(Scheme::<ed25519::PublicKey, MinSig>::is_batchable());
    }

    fn test_sign_vote_roundtrip<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let scheme = &schemes[0];

        let attestation = scheme
            .sign::<Sha256Digest>(TestSubject {
                message: Bytes::from_static(MESSAGE),
            })
            .unwrap();
        assert!(scheme.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &attestation,
            &Sequential,
        ));
    }

    #[test]
    fn test_sign_vote_roundtrip_variants() {
        test_sign_vote_roundtrip::<MinPk>();
        test_sign_vote_roundtrip::<MinSig>();
    }

    fn test_verifier_cannot_sign<V: Variant>() {
        let mut rng = test_rng();
        let (_, verifier) = setup_signers::<V>(&mut rng, 4);
        assert!(
            verifier
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE)
                })
                .is_none()
        );
    }

    #[test]
    fn test_verifier_cannot_sign_variants() {
        test_verifier_cannot_sign::<MinPk>();
        test_verifier_cannot_sign::<MinSig>();
    }

    /// A member reports its membership, cannot sign, and verifies a quorum certificate, while a
    /// key outside the committee yields no member.
    fn test_member_reports_membership_without_signing<V: Variant>() {
        let mut rng = test_rng();
        let (consensus_keys, participants) = setup_keys::<V>(&mut rng, 4);
        let schemes: Vec<_> = consensus_keys
            .into_iter()
            .map(|sk| Scheme::<_, V>::signer(NAMESPACE, participants.clone(), sk).unwrap())
            .collect();
        let verifier = Scheme::<_, V>::verifier(NAMESPACE, participants.clone());
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };

        // A key outside the committee yields no member.
        let outsider = Ed25519PrivateKey::random(&mut rng).public_key();
        assert!(Scheme::<_, V>::member(NAMESPACE, participants.clone(), &outsider).is_none());

        // A member reports its membership but cannot sign. Verifiers report no membership, and
        // each signer reports the index it signs at.
        let index = Participant::new(2);
        let key = participants.keys().key(index).unwrap().clone();
        let member = Scheme::member(NAMESPACE, participants, &key).unwrap();
        assert_eq!(member.me(), Some(Membership::Member(index)));
        assert_eq!(member.me().unwrap().signer(), None);
        assert!(member.sign::<Sha256Digest>(subject.clone()).is_none());
        assert_eq!(verifier.me(), None);
        for scheme in &schemes {
            let Some(Membership::Signer(signer)) = scheme.me() else {
                panic!("signer must report signing membership");
            };
            let attestation = scheme.sign::<Sha256Digest>(subject.clone()).unwrap();
            assert_eq!(attestation.signer, signer);
        }

        // A member verifies a certificate assembled by a quorum of signers.
        let attestations: Vec<_> = schemes
            .iter()
            .take(Widen::widen(N3f1::quorum(schemes.len())))
            .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
            .collect();
        let certificate = schemes[0]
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
    fn test_member_reports_membership_without_signing_variants() {
        test_member_reports_membership_without_signing::<MinPk>();
        test_member_reports_membership_without_signing::<MinSig>();
    }

    fn test_verify_attestations_filters_invalid<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 5);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            attestations.clone(),
            &Sequential,
        );
        assert!(result.invalid.is_empty());
        assert_eq!(result.verified.len(), quorum);

        // Corrupt one attestation's signer index.
        let mut attestations_corrupted = attestations.clone();
        attestations_corrupted[0].signer = Participant::new(999);
        let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            attestations_corrupted,
            &Sequential,
        );
        assert_eq!(result.invalid, vec![Participant::new(999)]);
        assert_eq!(result.verified.len(), quorum - 1);

        // Corrupt one attestation's signature.
        let mut attestations_corrupted = attestations;
        attestations_corrupted[0].signature = attestations_corrupted[1].signature.clone();
        let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            attestations_corrupted,
            &Sequential,
        );
        assert_eq!(result.invalid.len(), 1);
        assert_eq!(result.verified.len(), quorum - 1);
    }

    #[test]
    fn test_verify_attestations_filters_invalid_variants() {
        test_verify_attestations_filters_invalid::<MinPk>();
        test_verify_attestations_filters_invalid::<MinSig>();
    }

    fn test_assemble_certificate<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        assert_eq!(certificate.signers.count(), quorum);
    }

    #[test]
    fn test_assemble_certificate_variants() {
        test_assemble_certificate::<MinPk>();
        test_assemble_certificate::<MinSig>();
    }

    fn test_assemble_certificate_sorts_signers<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);

        // Get indices and sort them to create attestations in guaranteed reverse order
        let mut indexed: Vec<_> = (0..3)
            .map(|i| (schemes[i].me().unwrap().index(), i))
            .collect();
        indexed.sort_by_key(|(idx, _)| *idx);

        // Create attestations in reverse sorted order (guaranteed non-sorted)
        let attestations = vec![
            schemes[indexed[2].1]
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap(),
            schemes[indexed[1].1]
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap(),
            schemes[indexed[0].1]
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap(),
        ];

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Verify signers are sorted by signer index
        let expected: Vec<_> = indexed.iter().map(|(idx, _)| *idx).collect();
        assert_eq!(certificate.signers.iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn test_assemble_certificate_sorts_signers_variants() {
        test_assemble_certificate_sorts_signers::<MinPk>();
        test_assemble_certificate_sorts_signers::<MinSig>();
    }

    fn test_verify_certificate<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE)
            },
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn test_verify_certificate_variants() {
        test_verify_certificate::<MinPk>();
        test_verify_certificate::<MinSig>();
    }

    fn test_verify_certificate_detects_corruption<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Valid certificate passes
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &certificate,
            &Sequential,
        ));

        // Corrupted certificate fails
        let mut corrupted = certificate;
        corrupted.signature = Lazy::from(aggregate::Signature::zero());
        assert!(!verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &corrupted,
            &Sequential,
        ));
    }

    #[test]
    fn test_verify_certificate_detects_corruption_variants() {
        test_verify_certificate_detects_corruption::<MinPk>();
        test_verify_certificate_detects_corruption::<MinSig>();
    }

    fn test_certificate_codec_roundtrip<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let encoded = certificate.encode();
        assert_eq!(
            encoded.len(),
            Scheme::<ed25519::PublicKey, V>::max_certificate_size(
                u32::try_from(schemes.len()).unwrap()
            )
        );
        let decoded = Certificate::<V>::decode_cfg(encoded.clone(), &schemes.len())
            .expect("decode certificate");
        assert_eq!(decoded, certificate);

        // The storage configuration, named on the type or through the trait, reads it too.
        for cfg in [
            Scheme::<ed25519::PublicKey, V>::certificate_codec_config_unbounded(),
            <Scheme<ed25519::PublicKey, V> as UnboundedCodec>::certificate_codec_config_unbounded(),
        ] {
            let decoded =
                Certificate::<V>::decode_cfg(encoded.clone(), &cfg).expect("decode certificate");
            assert_eq!(decoded, certificate);
        }
    }

    #[test]
    fn test_certificate_codec_roundtrip_variants() {
        test_certificate_codec_roundtrip::<MinPk>();
        test_certificate_codec_roundtrip::<MinSig>();
    }

    fn test_certificate_rejects_sub_quorum<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let expected = N3f1::quorum(schemes.len());
        let found = expected - 1;
        let found_count = usize::try_from(found).expect("quorum exceeds usize::MAX");

        let attestations: Vec<_> = schemes
            .iter()
            .take(found_count)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::InsufficientAttestations(expected, found))
        );
    }

    #[test]
    fn test_certificate_rejects_sub_quorum_variants() {
        test_certificate_rejects_sub_quorum::<MinPk>();
        test_certificate_rejects_sub_quorum::<MinSig>();
    }

    fn test_certificate_rejects_invalid_signer<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let quorum =
            usize::try_from(N3f1::quorum(schemes.len())).expect("quorum exceeds usize::MAX");

        let mut attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        // Corrupt signer index to be out of range
        attestations[0].signer = Participant::new(999);

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::UnknownSigner(Participant::new(999)))
        );
    }

    #[test]
    fn test_certificate_rejects_invalid_signer_variants() {
        test_certificate_rejects_invalid_signer::<MinPk>();
        test_certificate_rejects_invalid_signer::<MinSig>();
    }

    fn test_certificate_rejects_malformed_signature<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let quorum =
            usize::try_from(N3f1::quorum(schemes.len())).expect("quorum exceeds usize::MAX");

        let mut attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let signer = attestations[0].signer;
        let mut malformed = Bytes::from_static(&[0u8]);
        attestations[0].signature = Lazy::deferred(&mut malformed, ());

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::MalformedSignature(signer))
        );
    }

    #[test]
    fn test_certificate_rejects_malformed_signature_variants() {
        test_certificate_rejects_malformed_signature::<MinPk>();
        test_certificate_rejects_malformed_signature::<MinSig>();
    }

    fn test_verify_certificate_rejects_sub_quorum<V: Variant>() {
        // Collect three genuine votes from a committee of four.
        let mut rng = test_rng();
        let (keys, participants) = setup_keys::<V>(&mut rng, 4);
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        let attestations: Vec<_> = keys
            .into_iter()
            .take(3)
            .map(|key| {
                Scheme::<_, V>::signer(NAMESPACE, participants.clone(), key)
                    .unwrap()
                    .sign::<Sha256Digest>(subject.clone())
                    .unwrap()
            })
            .collect();

        // Match the aggregate to each bitmap so only the quorum can reject two votes.
        let scheme = Scheme::<_, V>::verifier(NAMESPACE, participants.clone());
        let verifier = Generic::<_, V, Vec<u8>>::verifier(NAMESPACE, participants);
        for (count, expected) in [(3, true), (2, false)] {
            let votes = &attestations[..count];
            let signatures = votes.iter().map(|vote| vote.signature.get().unwrap());
            let certificate = Certificate {
                signers: Signers::new(4, votes.iter().map(|vote| vote.signer)).unwrap(),
                signature: aggregate::combine_signatures::<V, _>(non_empty![@signatures]).into(),
            };
            assert_eq!(
                scheme.verify_certificate::<_, Sha256Digest>(
                    &mut rng,
                    subject.clone(),
                    &certificate,
                    &Sequential,
                ),
                expected
            );
            assert_eq!(
                verifier.verify_certificate::<Scoped<Scheme<ed25519::PublicKey, V>>, _>(
                    &mut rng,
                    subject.clone(),
                    &certificate,
                ),
                expected
            );
        }
    }

    #[test]
    fn test_verify_certificate_rejects_sub_quorum_variants() {
        test_verify_certificate_rejects_sub_quorum::<MinPk>();
        test_verify_certificate_rejects_sub_quorum::<MinSig>();
    }

    fn test_verify_certificate_rejects_signers_size_mismatch<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let participants_len = schemes.len();

        let attestations: Vec<_> = schemes
            .iter()
            .take(3)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let mut certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Make the signers bitmap size larger than participants
        let signers: Vec<Participant> = certificate.signers.iter().collect();
        certificate.signers =
            Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap();

        assert!(!verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn test_verify_certificate_rejects_signers_size_mismatch_variants() {
        test_verify_certificate_rejects_signers_size_mismatch::<MinPk>();
        test_verify_certificate_rejects_signers_size_mismatch::<MinSig>();
    }

    fn test_verify_several_certificates<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let messages: Vec<Bytes> = [b"msg1".as_slice(), b"msg2".as_slice(), b"msg3".as_slice()]
            .into_iter()
            .map(Bytes::copy_from_slice)
            .collect();
        let mut certificates = Vec::new();

        for msg in &messages {
            let attestations: Vec<_> = schemes
                .iter()
                .take(quorum)
                .map(|s| {
                    s.sign::<Sha256Digest>(TestSubject {
                        message: msg.clone(),
                    })
                    .unwrap()
                })
                .collect();
            certificates.push(
                schemes[0]
                    .assemble(non_empty![@attestations], &Sequential)
                    .unwrap(),
            );
        }

        let mut certs_iter = messages.iter().zip(&certificates).map(|(msg, cert)| {
            (
                TestSubject {
                    message: msg.clone(),
                },
                cert,
            )
        });

        assert!(certs_iter.all(|(subject, certificate)| {
            verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject,
                certificate,
                &Sequential,
            )
        }));
    }

    #[test]
    fn test_verify_several_certificates_variants() {
        test_verify_several_certificates::<MinPk>();
        test_verify_several_certificates::<MinSig>();
    }

    fn test_verify_several_certificates_detects_failure<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len() as u32) as usize;

        let messages: Vec<Bytes> = [b"msg1".as_slice(), b"msg2".as_slice()]
            .into_iter()
            .map(Bytes::copy_from_slice)
            .collect();
        let mut certificates = Vec::new();

        for msg in &messages {
            let attestations: Vec<_> = schemes
                .iter()
                .take(quorum)
                .map(|s| {
                    s.sign::<Sha256Digest>(TestSubject {
                        message: msg.clone(),
                    })
                    .unwrap()
                })
                .collect();
            certificates.push(
                schemes[0]
                    .assemble(non_empty![@attestations], &Sequential)
                    .unwrap(),
            );
        }

        // Corrupt second certificate
        certificates[1].signature = Lazy::from(aggregate::Signature::zero());

        let mut certs_iter = messages.iter().zip(&certificates).map(|(msg, cert)| {
            (
                TestSubject {
                    message: msg.clone(),
                },
                cert,
            )
        });

        assert!(!certs_iter.all(|(subject, certificate)| {
            verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject,
                certificate,
                &Sequential,
            )
        }));
    }

    /// A batch with one invalid certificate verifies each certificate exactly once.
    ///
    /// ```text
    ///   batch          [ c0, c1 (invalid), c2, c3 ]
    ///   verifications     1   1             1   1     = 4
    ///   result         [ true, false, true, true ]
    /// ```
    ///
    /// The counting scheme built inside this test uses only its signer and verifier
    /// constructors.
    #[allow(dead_code)]
    #[test]
    fn test_verify_certificates_verifies_each_once() {
        /// Counts message preparation, which one certificate verification does once.
        static CALLS: AtomicUsize = AtomicUsize::new(0);

        #[derive(Clone, Copy, Debug)]
        pub struct CountingSubject {
            message: &'static [u8],
        }

        impl Subject for CountingSubject {
            type Namespace = Vec<u8>;

            fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
                derived
            }

            fn message(&self) -> Bytes {
                CALLS.fetch_add(1, Ordering::Relaxed);
                Bytes::from_static(self.message)
            }
        }

        impl_certificate_bls12381_multisig!(CountingSubject, Vec<u8>, N3f1);

        let mut rng = test_rng();
        let (consensus_keys, participants) = setup_keys::<MinSig>(&mut rng, 4);
        let schemes: Vec<_> = consensus_keys
            .into_iter()
            .map(|sk| Scheme::<_, MinSig>::signer(NAMESPACE, participants.clone(), sk).unwrap())
            .collect();
        let verifier = Scheme::<_, MinSig>::verifier(NAMESPACE, participants);
        let certify = |message: &'static [u8]| {
            let attestations: Vec<_> = schemes
                .iter()
                .map(|scheme| {
                    scheme
                        .sign::<Sha256Digest>(CountingSubject { message })
                        .unwrap()
                })
                .collect();
            schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap()
        };

        // Four certificates, the second one over another message than its subject.
        let messages: [&'static [u8]; 4] = [b"one", b"two", b"three", b"four"];
        let mut certificates: Vec<_> = messages.iter().map(|message| certify(message)).collect();
        certificates[1] = certify(b"other");
        let batch: Vec<_> = messages
            .iter()
            .zip(&certificates)
            .map(|(message, certificate)| (CountingSubject { message }, certificate))
            .collect();

        // Each certificate is verified once and gets its own result.
        CALLS.store(0, Ordering::Relaxed);
        let verified =
            verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &batch, &Sequential);
        assert_eq!(verified, [true, false, true, true]);
        assert_eq!(CALLS.load(Ordering::Relaxed), batch.len());
    }

    #[test]
    fn test_verify_several_certificates_detects_failure_variants() {
        test_verify_several_certificates_detects_failure::<MinPk>();
        test_verify_several_certificates_detects_failure::<MinSig>();
    }

    fn test_assemble_certificate_rejects_duplicate_signers<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);

        let mut attestations: Vec<_> = schemes
            .iter()
            .take(3)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        // Add a duplicate of the last attestation
        let duplicate = attestations.last().unwrap().clone();
        let signer = duplicate.signer;
        attestations.push(duplicate);

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::DuplicateSigner(signer))
        );
    }

    #[test]
    fn test_assemble_certificate_rejects_duplicate_signers_min_pk() {
        test_assemble_certificate_rejects_duplicate_signers::<MinPk>();
    }

    #[test]
    fn test_assemble_certificate_rejects_duplicate_signers_min_sig() {
        test_assemble_certificate_rejects_duplicate_signers::<MinSig>();
    }

    fn test_scheme_clone_and_verifier<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);

        // Clone a signer
        let signer = schemes[0].clone();
        assert!(
            signer
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE)
                })
                .is_some(),
            "cloned signer should retain signing capability"
        );

        // A verifier cannot produce votes
        assert!(
            verifier
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE)
                })
                .is_none(),
            "verifier must not sign votes"
        );
    }

    #[test]
    fn test_scheme_clone_and_verifier_variants() {
        test_scheme_clone_and_verifier::<MinPk>();
        test_scheme_clone_and_verifier::<MinSig>();
    }

    fn test_certificate_decode_validation<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);
        let participants_len = schemes.len();
        let participant_count =
            u32::try_from(participants_len).expect("participant count exceeds u32::MAX");

        let attestations: Vec<_> = schemes
            .iter()
            .take(3)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Well-formed certificate decodes successfully
        let encoded = certificate.encode();
        let decoded =
            Certificate::<V>::decode_cfg(encoded, &participants_len).expect("decode certificate");
        assert_eq!(decoded, certificate);

        // Certificate with no signers is rejected
        let empty = Certificate::<V> {
            signers: Signers::new(participant_count, std::iter::empty::<Participant>()).unwrap(),
            signature: certificate.signature.clone(),
        };
        assert!(Certificate::<V>::decode_cfg(empty.encode(), &participants_len).is_err());

        // Certificate containing more signers than the participant set is rejected
        let mut signers = certificate.signers.iter().collect::<Vec<_>>();
        signers.push(Participant::from_usize(participants_len));
        let extended = Certificate::<V> {
            signers: Signers::new(participant_count + 1, signers).unwrap(),
            signature: certificate.signature,
        };
        assert!(Certificate::<V>::decode_cfg(extended.encode(), &participants_len).is_err());
    }

    #[test]
    fn test_certificate_decode_validation_variants() {
        test_certificate_decode_validation::<MinPk>();
        test_certificate_decode_validation::<MinSig>();
    }

    fn test_verify_certificate_rejects_unknown_signer<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let participants_len = schemes.len();

        let attestations: Vec<_> = schemes
            .iter()
            .take(3)
            .map(|s| {
                s.sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .unwrap()
            })
            .collect();

        let mut certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Add an unknown signer (out of range)
        let mut signers: Vec<Participant> = certificate.signers.iter().collect();
        signers.push(Participant::from_usize(participants_len));
        certificate.signers =
            Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap();

        assert!(!verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn test_verify_certificate_rejects_unknown_signer_variants() {
        test_verify_certificate_rejects_unknown_signer::<MinPk>();
        test_verify_certificate_rejects_unknown_signer::<MinSig>();
    }

    fn test_verify_attestations_rejects_malleability<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers::<V>(&mut rng, 4);

        let attestation1 = schemes[0]
            .sign::<Sha256Digest>(TestSubject {
                message: Bytes::from_static(MESSAGE),
            })
            .unwrap();
        let attestation2 = schemes[1]
            .sign::<Sha256Digest>(TestSubject {
                message: Bytes::from_static(MESSAGE),
            })
            .unwrap();

        let verification = schemes[0].verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            vec![attestation1.clone(), attestation2.clone()],
            &Sequential,
        );
        assert!(verification.invalid.is_empty());
        assert_eq!(verification.verified.len(), 2);

        let random_scalar = Scalar::random(&mut rng);
        let delta = V::Signature::generator() * &random_scalar;
        let forged_attestation1: Attestation<Scheme<ed25519::PublicKey, V>> = Attestation {
            signer: attestation1.signer,
            signature: (*attestation1.signature.get().unwrap() - &delta).into(),
        };
        let forged_attestation2: Attestation<Scheme<ed25519::PublicKey, V>> = Attestation {
            signer: attestation2.signer,
            signature: (*attestation2.signature.get().unwrap() + &delta).into(),
        };

        let forged_sum = *forged_attestation1.signature.get().unwrap()
            + forged_attestation2.signature.get().unwrap();
        let valid_sum =
            *attestation1.signature.get().unwrap() + attestation2.signature.get().unwrap();
        assert_eq!(forged_sum, valid_sum, "signature sums should be equal");

        let verification = schemes[0].verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            vec![forged_attestation1, forged_attestation2],
            &Sequential,
        );
        assert!(
            !verification.invalid.is_empty(),
            "forged attestations should be detected"
        );
    }

    #[test]
    fn test_verify_attestations_rejects_malleability_variants() {
        test_verify_attestations_rejects_malleability::<MinPk>();
        test_verify_attestations_rejects_malleability::<MinSig>();
    }

    #[test]
    fn test_opaque_participant_names() {
        // Generate signing keys paired with opaque FixedBytes<32> participant names.
        let mut rng = test_rng();
        let keys: Vec<Private> = (0..4).map(|_| Private::random(&mut rng)).collect();
        let participants: BiMap<FixedBytes<32>, <MinSig as Variant>::Public> = keys
            .iter()
            .enumerate()
            .map(|(i, sk)| {
                let mut label = [0u8; 32];
                label[0] = i as u8;
                (FixedBytes::new(label), compute_public::<MinSig>(sk))
            })
            .try_collect()
            .unwrap();

        // Construct signer schemes and verify member lookup by opaque name.
        let schemes: Vec<Scheme<FixedBytes<32>, MinSig>> = keys
            .into_iter()
            .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
            .collect();
        let member = Scheme::<FixedBytes<32>, MinSig>::member(
            NAMESPACE,
            participants,
            &FixedBytes::new([0u8; 32]),
        );
        assert!(member.is_some());

        // Sign, assemble, and verify a certificate with a quorum of opaque-named signers.
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        let attestations = NonEmpty::try_new(
            schemes[..3]
                .iter()
                .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap()),
        )
        .unwrap();
        let cert = schemes[0].assemble(attestations, &Sequential).unwrap();
        assert!(schemes[0].verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &cert,
            &Sequential,
        ));
    }

    fn subject(index: usize) -> TestSubject {
        TestSubject {
            message: Bytes::from(format!("subject {index}")),
        }
    }

    fn aggregator_suite<V: Variant>() {
        let (schemes, verifier) = setup_signers::<V>(&mut test_rng(), 5);
        Suite {
            schemes: &schemes,
            verifier: &verifier,
            subject,
            unique: true,
        }
        .run();
    }

    #[test]
    fn test_aggregator_suite() {
        aggregator_suite::<MinPk>();
        aggregator_suite::<MinSig>();
    }

    /// Malformed aggregates fail, and errors that cancel across two aggregates are caught by the
    /// batch's random weights.
    fn aggregates_reject_malformed_and_cancelling<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers::<V>(&mut rng, 4);
        let attestations: Vec<_> = schemes
            .iter()
            .enumerate()
            .map(|(i, scheme)| scheme.sign::<Sha256Digest>(subject(i)).unwrap())
            .collect();
        let terms: Vec<Term<'_, _, Sha256Digest>> = attestations
            .iter()
            .enumerate()
            .map(|(i, attestation)| Term {
                signer: attestation.signer,
                subject: subject(i),
                known: None,
            })
            .collect();
        let aggregate = verifier.aggregate(non_empty![@&attestations]).unwrap();

        let malformed = Lazy::deferred(
            &mut Bytes::from(vec![0xFF; aggregate::Signature::<V>::SIZE]),
            (),
        );
        assert_eq!(
            verifier.verify_aggregates(
                &mut rng,
                &[Item::Aggregate {
                    terms: &terms,
                    aggregate: &malformed,
                }],
                &Sequential,
            ),
            vec![false]
        );

        let delta = V::Signature::generator() * &Scalar::random(&mut rng);
        let inner = *aggregate.get().unwrap().inner();
        let high = Lazy::<aggregate::Signature<V>>::deferred(&mut (inner + &delta).encode(), ());
        let low = Lazy::<aggregate::Signature<V>>::deferred(&mut (inner - &delta).encode(), ());
        let items = [
            Item::Aggregate {
                terms: &terms,
                aggregate: &high,
            },
            Item::Aggregate {
                terms: &terms,
                aggregate: &low,
            },
            Item::Aggregate {
                terms: &terms,
                aggregate: &aggregate,
            },
        ];
        assert_eq!(
            verifier.verify_aggregates(&mut rng, &items, &Sequential),
            vec![false, false, true]
        );
    }

    #[test]
    fn test_aggregates_reject_malformed_and_cancelling() {
        aggregates_reject_malformed_and_cancelling::<MinPk>();
        aggregates_reject_malformed_and_cancelling::<MinSig>();
    }

    fn setup_cancelling_signers<V: Variant>(
        rng: &mut impl CryptoRng,
    ) -> (
        Vec<Scheme<ed25519::PublicKey, V>>,
        Scheme<ed25519::PublicKey, V>,
    ) {
        let identity_keys: Vec<_> = (0..3)
            .map(|_| Ed25519PrivateKey::random(&mut *rng).public_key())
            .collect();
        let sk0 = Private::random(&mut *rng);
        let sk1 = Private::random(&mut *rng);
        let sk2 = sk1.expose(|s| Private::new(Scalar::zero() - s));
        let consensus_keys = [sk0, sk1, sk2];
        let participants: BiMap<ed25519::PublicKey, V::Public> = identity_keys
            .into_iter()
            .zip(consensus_keys.iter().map(compute_public::<V>))
            .try_collect()
            .unwrap();

        // Every key has a valid proof of possession.
        for sk in &consensus_keys {
            let pk = compute_public::<V>(sk);
            let pop = ops::sign_proof_of_possession::<V>(sk, NAMESPACE);
            ops::verify_proof_of_possession::<V>(&pk, NAMESPACE, &pop).unwrap();
        }

        let schemes: Vec<_> = consensus_keys
            .into_iter()
            .map(|sk| {
                Scheme::<ed25519::PublicKey, V>::signer(NAMESPACE, participants.clone(), sk)
                    .unwrap()
            })
            .collect();
        let verifier = Scheme::<ed25519::PublicKey, V>::verifier(NAMESPACE, participants);
        (schemes, verifier)
    }

    fn splitting_zero_accepts_two_transcripts<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_cancelling_signers::<V>(&mut rng);
        let signers: Vec<_> = schemes
            .iter()
            .map(|scheme| scheme.me().unwrap().index())
            .collect();

        // The aggregate carries only the honest signature. The other two keys have valid PoPs,
        // but their contributions cancel whenever they are listed for the same subject.
        let honest = schemes[0].sign::<Sha256Digest>(subject(0)).unwrap();
        let aggregate = verifier.aggregate(non_empty![&honest]).unwrap();
        let aggregate =
            Lazy::<aggregate::Signature<V>>::decode_cfg(aggregate.encode(), &()).unwrap();

        for (subjects, expected) in [
            ([0, 1, 1], true),
            ([0, 2, 2], true),
            ([0, 1, 2], false),
            ([1, 2, 2], false),
        ] {
            let terms: [Term<'_, _, Sha256Digest>; 3] = core::array::from_fn(|i| Term {
                signer: signers[i],
                subject: subject(subjects[i]),
                known: None,
            });

            assert_eq!(
                verifier.verify_aggregates(
                    &mut rng,
                    &[Item::Aggregate {
                        terms: &terms,
                        aggregate: &aggregate,
                    }],
                    &Sequential,
                ),
                [expected],
                "subjects {subjects:?}",
            );
        }
    }

    #[test]
    fn test_splitting_zero_min_pk() {
        splitting_zero_accepts_two_transcripts::<MinPk>();
    }

    #[test]
    fn test_splitting_zero_min_sig() {
        splitting_zero_accepts_two_transcripts::<MinSig>();
    }

    /// Cancelling keys (P and -P, both with valid PoPs) must yield identical verdicts across every
    /// subset of known terms, and an identity aggregate must be rejected for every mask.
    fn aggregates_known_invariance_with_cancelling_keys<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_cancelling_signers::<V>(&mut rng);
        let delta = V::Signature::generator() * &Scalar::random(&mut rng);

        // Check both shapes: (1) cancelling pair on subject(1) + honest on subject(0),
        // (2) all three on subject(0).
        for subjects in [[0usize, 1, 1], [0, 0, 0]] {
            let attestations: Vec<_> = schemes
                .iter()
                .zip(subjects)
                .map(|(scheme, s)| scheme.sign::<Sha256Digest>(subject(s)).unwrap())
                .collect();
            for (att, s) in attestations.iter().zip(subjects) {
                assert!(verifier.verify_attestation::<_, Sha256Digest>(
                    &mut rng,
                    subject(s),
                    att,
                    &Sequential
                ));
            }
            let assembled = verifier.aggregate(non_empty![@&attestations]).unwrap();
            let decoded = Lazy::<aggregate::Signature<V>>::decode_cfg(
                assembled.encode(),
                &Scheme::<ed25519::PublicKey, V>::aggregate_codec_config(3),
            )
            .unwrap();
            let inner = *decoded.get().unwrap().inner();
            let corrupted =
                Lazy::<aggregate::Signature<V>>::deferred(&mut (inner + &delta).encode(), ());

            let base_terms: Vec<Term<'_, _, Sha256Digest>> = attestations
                .iter()
                .zip(subjects)
                .map(|(att, s)| Term {
                    signer: att.signer,
                    subject: subject(s),
                    known: None,
                })
                .collect();
            let verify = |rng: &mut _, terms: &[Term<'_, _, Sha256Digest>], aggregate| {
                verifier.verify_aggregates(
                    rng,
                    &[Item::Aggregate { terms, aggregate }],
                    &Sequential,
                )[0]
            };
            let expected_valid = verify(&mut rng, &base_terms, &decoded);
            assert!(expected_valid);
            assert!(!verify(&mut rng, &base_terms, &corrupted));

            for mask in 0u8..8 {
                let mut terms = base_terms.clone();
                for (i, term) in terms.iter_mut().enumerate() {
                    if (mask >> i) & 1 == 1 {
                        term.known = Some(&attestations[i]);
                    }
                }
                assert_eq!(
                    verify(&mut rng, &terms, &decoded),
                    expected_valid,
                    "subjects={subjects:?} mask={mask:#05b} valid aggregate verdict must match no-known"
                );
                assert!(
                    !verify(&mut rng, &terms, &corrupted),
                    "subjects={subjects:?} mask={mask:#05b} corrupted aggregate must fail"
                );
            }
        }

        // An in-memory identity aggregate (sum of cancelling pair on one subject) must be rejected
        // for every subset of known terms.
        let pair_atts = [
            schemes[1].sign::<Sha256Digest>(subject(1)).unwrap(),
            schemes[2].sign::<Sha256Digest>(subject(1)).unwrap(),
        ];
        let identity_agg = verifier.aggregate(non_empty![@&pair_atts]).unwrap();
        assert_eq!(*identity_agg.get().unwrap().inner(), V::Signature::zero());
        let pair_terms: Vec<Term<'_, _, Sha256Digest>> = pair_atts
            .iter()
            .map(|att| Term {
                signer: att.signer,
                subject: subject(1),
                known: None,
            })
            .collect();
        for mask in 0u8..4 {
            let mut terms = pair_terms.clone();
            for (i, term) in terms.iter_mut().enumerate() {
                if (mask >> i) & 1 == 1 {
                    term.known = Some(&pair_atts[i]);
                }
            }
            assert!(
                !verifier.verify_aggregates(
                    &mut rng,
                    &[Item::Aggregate {
                        terms: &terms,
                        aggregate: &identity_agg,
                    }],
                    &Sequential,
                )[0],
                "identity aggregate must fail for mask={mask:#04b}"
            );
        }
    }

    #[test]
    fn test_aggregates_known_invariance_with_cancelling_keys() {
        aggregates_known_invariance_with_cancelling_keys::<MinPk>();
        aggregates_known_invariance_with_cancelling_keys::<MinSig>();
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::bls12381::primitives::variant::MinSig;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate<MinSig>>,
        }
    }
}
