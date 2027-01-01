//! BLS12-381 threshold signature scheme implementation.
//!
//! This module provides both the generic BLS12-381 threshold implementation and a macro to generate
//! protocol-specific wrappers.
//!
//! The macro generates two types. The scheme knows the committee. The certificate verifier
//! knows the group key alone, which stays constant across reshares, so it verifies the
//! certificates of every committee that shares the key:
//!
//! ```text
//!   generated type        built from                          Verifier  Roster  Signer
//!   Scheme                participants, polynomial (, share)  yes       yes     yes
//!   CertificateVerifier   group key                           yes       no      no
//! ```
//!
//! Unlike multi-signature schemes, threshold signatures:
//! - Use partial signatures that can be combined to form a threshold signature
//! - Require a quorum of signatures to recover the full signature
//! - Are **non-attributable**: partial signatures can be forged by holders of enough other partials
//!
//! For a fixed, securely generated sharing, threshold unforgeability implies that, except with
//! negligible probability, a coalition producing a fresh certificate in the standard corruption and
//! partial-signing model has a transcript containing exposed shares or valid responses for the exact
//! subject covering a quorum of distinct participants. Those shares and responses suffice to compute
//! valid partials for that quorum. This is not a public proof of knowledge or a guarantee about a
//! later recipient.
//!
//! Certificate verification does not validate the partials supplied to assembly. Invalid partials
//! can have cancelling interpolation errors, even with exactly a quorum of inputs. A valid
//! certificate therefore authenticates quorum authorization without proving input validity or
//! identifying which participants signed.

#[cfg(feature = "mocks")]
pub mod mocks;

use crate::{
    bls12381::primitives::{
        group::Share,
        ops::{self, batch, threshold},
        sharing::Sharing,
        variant::{PartialSignature, Variant},
    },
    certificate::{
        AssemblyError, Attestation, Attester, Namespace, Signer, Signers, Subject, Verification,
    },
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, vec::Vec};
use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, ReadExt, Write, types::lazy::Lazy};
use commonware_parallel::Strategy;
use commonware_utils::{
    Array, Faults, Participant,
    iter::NonEmpty,
    non_empty,
    ordered::{Quorum, Set},
};
use core::fmt::Debug;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::collections::BTreeSet;

/// Generic BLS12-381 threshold signature implementation.
///
/// This enum contains the core cryptographic operations without protocol-specific
/// context types. It can be reused across different protocols by wrapping it with
/// protocol-specific trait implementations via the macro.
///
/// An instance plays one of the following roles: a signer (with its share) or
/// a verifier (with evaluated public polynomial). [`GenericCertificateVerifier`]
/// checks recovered certificates without either.
#[derive(Clone, Debug)]
pub enum Generic<P: Array, V: Variant, N: Namespace> {
    Signer {
        /// Participants in the committee.
        participants: Set<P>,
        /// The public polynomial, used for the group identity, and partial signatures.
        polynomial: Sharing<V>,
        /// Local share used to generate partial signatures.
        share: Share,
        /// Pre-computed namespace(s) for this subject type.
        namespace: N,
    },
    Verifier {
        /// Participants in the committee.
        participants: Set<P>,
        /// The public polynomial, used for the group identity, and partial signatures.
        polynomial: Sharing<V>,
        /// Pre-computed namespace(s) for this subject type.
        namespace: N,
    },
}

impl<P: Array, V: Variant, N: Namespace> Generic<P, V, N> {
    /// Constructs a signer instance with a private share and evaluated public polynomial
    /// compatible with the specified fault model.
    ///
    /// The participant identity keys are used for committee ordering and indexing.
    /// The polynomial can be evaluated to obtain public verification keys for partial
    /// signatures produced by committee members.
    ///
    /// * `namespace`: base namespace for domain separation
    /// * `participants`: ordered set of participant identity keys
    /// * `polynomial`: public polynomial for threshold verification
    /// * `share`: local threshold share for signing
    ///
    /// Returns `None` if the share's public key does not match any participant.
    ///
    /// # Panics
    ///
    /// Panics if the polynomial's participant count or degree does not match the
    /// committee and fault model, or if the share index does not identify a committee
    /// participant.
    pub fn signer<M: Faults>(
        namespace: &[u8],
        participants: Set<P>,
        polynomial: Sharing<V>,
        share: Share,
    ) -> Option<Self> {
        assert_eq!(
            polynomial.total().get() as usize,
            participants.len(),
            "polynomial total must equal participant len"
        );
        assert_eq!(
            polynomial.required(),
            participants.quorum::<M>(),
            "polynomial threshold must equal quorum"
        );
        #[cfg(feature = "std")]
        polynomial.precompute_partial_publics();
        let partial_public = polynomial
            .partial_public(share.index)
            .expect("share index must match participant indices");
        if partial_public == share.public::<V>() {
            Some(Self::Signer {
                participants,
                polynomial,
                share,
                namespace: N::derive(namespace),
            })
        } else {
            None
        }
    }

    /// Produces a verifier for the specified fault model that can authenticate signatures
    /// but does not hold signing state.
    ///
    /// The participant identity keys are used for committee ordering and indexing.
    /// The polynomial can be evaluated to obtain public verification keys for partial
    /// signatures produced by committee members.
    ///
    /// * `namespace`: base namespace for domain separation
    /// * `participants`: ordered set of participant identity keys
    /// * `polynomial`: public polynomial for threshold verification
    ///
    /// # Panics
    ///
    /// Panics if the polynomial's participant count or degree does not match the committee
    /// and fault model.
    pub fn verifier<M: Faults>(
        namespace: &[u8],
        participants: Set<P>,
        polynomial: Sharing<V>,
    ) -> Self {
        assert_eq!(
            polynomial.total().get() as usize,
            participants.len(),
            "polynomial total must equal participant len"
        );
        assert_eq!(
            polynomial.required(),
            participants.quorum::<M>(),
            "polynomial threshold must equal quorum"
        );
        #[cfg(feature = "std")]
        polynomial.precompute_partial_publics();

        Self::Verifier {
            participants,
            polynomial,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the ordered set of participant public identity keys in the committee.
    pub const fn participants(&self) -> &Set<P> {
        match self {
            Self::Signer { participants, .. } => participants,
            Self::Verifier { participants, .. } => participants,
        }
    }

    /// Returns the public identity of the committee (constant across reshares).
    pub fn identity(&self) -> &V::Public {
        match self {
            Self::Signer { polynomial, .. } => polynomial.public(),
            Self::Verifier { polynomial, .. } => polynomial.public(),
        }
    }

    /// Returns the local share if this instance can generate partial signatures.
    pub const fn share(&self) -> Option<&Share> {
        match self {
            Self::Signer { share, .. } => Some(share),
            _ => None,
        }
    }

    /// Returns the evaluated public polynomial for validating partial signatures produced by committee members.
    const fn polynomial(&self) -> &Sharing<V> {
        match self {
            Self::Signer { polynomial, .. } => polynomial,
            Self::Verifier { polynomial, .. } => polynomial,
        }
    }

    /// Returns the pre-computed namespace.
    const fn namespace(&self) -> &N {
        match self {
            Self::Signer { namespace, .. } => namespace,
            Self::Verifier { namespace, .. } => namespace,
        }
    }

    /// Returns the index this instance signs at, or `None` if it cannot sign.
    pub const fn signer_index(&self) -> Option<Participant> {
        match self {
            Self::Signer { share, .. } => Some(share.index),
            _ => None,
        }
    }

    /// Signs a subject and returns the attestation.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: Signer<Signature = V::Signature>,
    {
        let share = self.share()?;

        let signature = threshold::sign_message::<V>(
            share,
            subject.namespace(self.namespace()),
            &subject.message(),
        )
        .value;

        Some(Attestation {
            signer: share.index,
            signature: Lazy::encoded(signature),
        })
    }

    /// Verifies a single attestation from a signer.
    pub fn verify_attestation<S>(
        &self,
        subject: impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Attester<Signature = V::Signature>,
    {
        let Ok(evaluated) = self.polynomial().partial_public(attestation.signer) else {
            return false;
        };
        let Some(signature) = attestation.signature.get() else {
            return false;
        };

        ops::verify_message::<V>(
            &evaluated,
            subject.namespace(self.namespace()),
            &subject.message(),
            signature,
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
        S: Attester<Signature = V::Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let (partials, failures) =
            strategy.map_partition_collect_vec(attestations, |attestation| {
                let index = attestation.signer;
                let partial = attestation
                    .signature
                    .get()
                    .map(|&value| PartialSignature::<V> { index, value });
                (index, partial)
            });
        let mut invalid: BTreeSet<_> = failures.into_iter().collect();
        let polynomial = self.polynomial();
        if let Some(partials) = NonEmpty::try_new(partials.iter())
            && let Err(errs) = threshold::batch_verify_same_message::<_, V, _>(
                rng,
                polynomial,
                subject.namespace(self.namespace()),
                &subject.message(),
                partials,
                strategy,
            )
        {
            for partial in errs {
                invalid.insert(partial.index);
            }
        }

        let verified = partials
            .into_iter()
            .filter(|partial| !invalid.contains(&partial.index))
            .map(|partial| Attestation {
                signer: partial.index,
                signature: partial.value.into(),
            })
            .collect();

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a candidate certificate from a non-empty collection of attestations.
    ///
    /// Checks encoding, signer bounds, uniqueness, and quorum, but does not verify partials.
    /// Call [`Self::verify_certificate`] before accepting a result assembled from unverified inputs.
    pub fn assemble<S, I>(
        &self,
        attestations: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> Result<Certificate<V>, AssemblyError>
    where
        S: Attester<Signature = V::Signature>,
        I: Iterator<Item = Attestation<S>>,
    {
        // Decode each partial signature under its attestation's claimed signer.
        let partials = strategy.try_map_collect_vec(attestations, |attestation| {
            let index = attestation.signer;
            attestation
                .signature
                .get()
                .map(|&value| PartialSignature::<V> { index, value })
                .ok_or(AssemblyError::MalformedSignature(index))
        })?;

        // Enforce signer bounds, uniqueness, and quorum before recovering the certificate.
        let quorum = self.polynomial();
        Signers::try_from((quorum, partials.iter().map(|partial| partial.index)))?;

        // Recover the certificate only after these structural preconditions hold.
        let signature = threshold::recover(quorum, partials.iter(), strategy)
            .map_err(|_| AssemblyError::RecoveryFailed)?;
        Ok(Certificate::new(signature))
    }

    /// Verifies a certificate.
    pub fn verify_certificate<R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V>,
    ) -> bool
    where
        R: CryptoRng,
    {
        verify_certificate(self.identity(), self.namespace(), subject, certificate)
    }

    /// Verifies multiple certificates in a batch.
    pub fn verify_certificates<'a, R, T, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        T: Subject<Namespace = N>,
        I: Iterator<Item = (T, &'a Certificate<V>)>,
    {
        verify_certificates(
            self.identity(),
            self.namespace(),
            rng,
            certificates,
            strategy,
        )
    }

    pub const fn is_attributable() -> bool {
        false
    }

    pub const fn is_batchable() -> bool {
        true
    }

    pub const fn certificate_codec_config(&self) {}

    pub const fn certificate_codec_config_unbounded() {}
}

/// Verifies a certificate with the group key `identity`.
fn verify_certificate<V: Variant, N: Namespace>(
    identity: &V::Public,
    namespace: &N,
    subject: impl Subject<Namespace = N>,
    certificate: &Certificate<V>,
) -> bool {
    let Some(signature) = certificate.get() else {
        return false;
    };
    ops::verify_message::<V>(
        identity,
        subject.namespace(namespace),
        &subject.message(),
        signature,
    )
    .is_ok()
}

/// Verifies multiple certificates with the group key `identity` in a batch.
fn verify_certificates<'a, V, N, R, T, I>(
    identity: &V::Public,
    namespace: &N,
    rng: &mut R,
    certificates: NonEmpty<I>,
    strategy: &impl Strategy,
) -> bool
where
    V: Variant,
    N: Namespace,
    R: CryptoRng,
    T: Subject<Namespace = N>,
    I: Iterator<Item = (T, &'a Certificate<V>)>,
{
    let mut entries: Vec<_> = Vec::new();

    for (subject, certificate) in certificates {
        let Some(signature) = certificate.get() else {
            return false;
        };
        let namespace = subject.namespace(namespace);
        let message = subject.message();
        entries.push((namespace, message, *signature));
    }

    batch::verify_same_signer::<_, V, _>(
        rng,
        identity,
        non_empty![@entries
            .iter()
            .map(|(ns, msg, sig)| (*ns, msg.as_ref(), *sig))],
        strategy,
    )
    .is_ok()
}

/// Generic verifier of recovered BLS12-381 threshold certificates.
///
/// It holds the group key of a committee and nothing of the committee itself. The group key
/// stays constant across reshares, so one instance verifies the certificates of every
/// committee that shares it. It verifies a certificate as [`Generic`] does:
///
/// ```text
///   holds                      Generic          GenericCertificateVerifier
///   group key                  yes              yes
///   participants, polynomial   yes              no
///   share                      a signer only    no
/// ```
#[derive(Clone, Debug)]
pub struct GenericCertificateVerifier<V: Variant, N: Namespace> {
    /// Public identity of the committee (constant across reshares).
    identity: V::Public,
    /// Pre-computed namespace(s) for this subject type.
    namespace: N,
}

impl<V: Variant, N: Namespace> GenericCertificateVerifier<V, N> {
    /// Creates a verifier of the certificates recovered under `identity`.
    ///
    /// * `namespace`: base namespace for domain separation
    /// * `identity`: public identity of the committee (constant across reshares)
    pub fn new(namespace: &[u8], identity: V::Public) -> Self {
        Self {
            identity,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the public identity of the committee (constant across reshares).
    pub const fn identity(&self) -> &V::Public {
        &self.identity
    }

    /// Verifies a certificate.
    pub fn verify_certificate<R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<V>,
    ) -> bool
    where
        R: CryptoRng,
    {
        verify_certificate(&self.identity, &self.namespace, subject, certificate)
    }

    /// Verifies multiple certificates in a batch.
    pub fn verify_certificates<'a, R, T, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        T: Subject<Namespace = N>,
        I: Iterator<Item = (T, &'a Certificate<V>)>,
    {
        verify_certificates(&self.identity, &self.namespace, rng, certificates, strategy)
    }
}

/// Certificate for BLS12-381 threshold signatures.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate<V: Variant> {
    /// The recovered threshold signature.
    pub signature: Lazy<V::Signature>,
}

impl<V: Variant> Certificate<V> {
    /// Creates a new certificate from a recovered signature.
    pub fn new(signature: V::Signature) -> Self {
        Self {
            signature: Lazy::encoded(signature),
        }
    }

    /// Attempts to get the decoded signature.
    ///
    /// Returns `None` if the signature fails to decode.
    // `Lazy::get` is only `const` under some feature combinations, so this
    // cannot be `const` without breaking the default build.
    #[allow(clippy::missing_const_for_fn)]
    pub fn get(&self) -> Option<&V::Signature> {
        self.signature.get()
    }
}

impl<V: Variant> Write for Certificate<V> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signature.write(writer);
    }
}

impl<V: Variant> Read for Certificate<V> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let signature = Lazy::<V::Signature>::read(reader)?;
        Ok(Self { signature })
    }
}

impl<V: Variant> FixedSize for Certificate<V> {
    const SIZE: usize = V::Signature::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for Certificate<V>
where
    V::Signature: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            signature: Lazy::from(u.arbitrary::<V::Signature>()?),
        })
    }
}

/// Generates a BLS12-381 threshold signing scheme wrapper for a specific protocol.
///
/// The generated `Scheme` implements [`crate::certificate::Signer`]. The `mocks` feature
/// also generates a `fixture` function for tests. The generated `CertificateVerifier`
/// checks certificates with the group key alone and needs no committee roster.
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
/// - `$faults`: The [`Faults`] implementation used to compute certificate quorums.
///
/// # Example
/// ```ignore
/// // For non-generic subject types with a single namespace:
/// impl_certificate_bls12381_threshold!(MySubject, Vec<u8>, commonware_utils::N3f1);
///
/// // For protocols with generic subject types:
/// impl_certificate_bls12381_threshold!(
///     Subject<'a, D>,
///     Namespace,
///     commonware_utils::N3f1,
/// );
/// ```
#[macro_export]
macro_rules! impl_certificate_bls12381_threshold {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::cfg_mocks! {
            /// Generates a test fixture with Ed25519 identities and BLS12-381 threshold schemes.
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
                $crate::bls12381::certificate::threshold::mocks::fixture::<_, V, _>(
                    rng,
                    namespace,
                    n,
                    Scheme::signer,
                    Scheme::verifier,
                )
            }
        }

        /// BLS12-381 threshold signature scheme wrapper.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > {
            /// Verification state, plus the signing material of a signer.
            generic: $crate::bls12381::certificate::threshold::Generic<N, V, $namespace>,
            /// Index of the local participant name for an instance built with [`Self::member`].
            member: Option<commonware_utils::Participant>,
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > Scheme<N, V> {
            /// Creates a new signer instance with a private share and evaluated public polynomial
            /// compatible with the configured fault model.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<N>,
                polynomial: $crate::bls12381::primitives::sharing::Sharing<V>,
                share: $crate::bls12381::primitives::group::Share,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::bls12381::certificate::threshold::Generic::signer::<$faults>(
                        namespace,
                        participants,
                        polynomial,
                        share,
                    )?,
                    member: None,
                })
            }

            /// Creates a verifier for the configured fault model that can authenticate partial
            /// signatures.
            ///
            /// A participant without signing material should use [`Self::member`] instead, so the
            /// scheme reports its membership.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<N>,
                polynomial: $crate::bls12381::primitives::sharing::Sharing<V>,
            ) -> Self {
                Self {
                    generic: $crate::bls12381::certificate::threshold::Generic::verifier::<$faults>(
                        namespace,
                        participants,
                        polynomial,
                    ),
                    member: None,
                }
            }

            /// Creates a committee member that verifies like [`Self::verifier`] but also knows
            /// its own place in the participant set.
            ///
            /// The instance cannot sign, and [`Roster::me`] returns [`Membership::Member`] at
            /// the position of `name` in the participant set. Returns `None` if
            /// `name` is not a participant.
            ///
            /// # Panics
            ///
            /// Panics if `name` is a participant and the polynomial's participant count or
            /// degree does not match the committee and the configured fault model.
            ///
            /// [`Roster::me`]: commonware_cryptography::certificate::Roster::me
            /// [`Membership::Member`]: commonware_cryptography::certificate::Membership::Member
            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<N>,
                polynomial: $crate::bls12381::primitives::sharing::Sharing<V>,
                name: &N,
            ) -> Option<Self> {
                let member = commonware_utils::ordered::Quorum::index(&participants, name)?;
                Some(Self {
                    generic: $crate::bls12381::certificate::threshold::Generic::verifier::<$faults>(
                        namespace,
                        participants,
                        polynomial,
                    ),
                    member: Some(member),
                })
            }

            /// Returns the public identity of the committee (constant across reshares).
            pub fn identity(&self) -> &V::Public {
                self.generic.identity()
            }

            /// Returns the local share if this instance can generate partial signatures.
            pub const fn share(&self) -> Option<&$crate::bls12381::primitives::group::Share> {
                self.generic.share()
            }

            /// Encoding configuration that allows unbounded certificate decoding from trusted local
            /// storage.
            pub const fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::bls12381::certificate::threshold::Generic::<N, V, $namespace>::certificate_codec_config_unbounded()
            }
        }

        /// Verifier of the certificates of [`Scheme`], built from the group key alone.
        ///
        /// The group key stays constant across reshares, so one instance verifies the
        /// certificates of every committee that shares it. It knows no committee:
        ///
        /// ```text
        ///   type                  Verifier  Roster  Signer
        ///   Scheme                yes       yes     yes
        ///   CertificateVerifier   yes       no      no
        /// ```
        ///
        /// It is a lightweight verifier that only checks recovered certificates. It names no
        /// participant and verifies no partial signature.
        #[derive(Clone, Debug)]
        pub struct CertificateVerifier<V: $crate::bls12381::primitives::variant::Variant> {
            /// The group key and the namespace certificates are verified under.
            generic: $crate::bls12381::certificate::threshold::GenericCertificateVerifier<V, $namespace>,
        }

        impl<V: $crate::bls12381::primitives::variant::Variant> CertificateVerifier<V> {
            /// Creates a verifier of the certificates recovered under `identity`.
            ///
            /// * `namespace`: base namespace for domain separation
            /// * `identity`: public identity of the committee (constant across reshares)
            pub fn new(namespace: &[u8], identity: V::Public) -> Self {
                Self {
                    generic: $crate::bls12381::certificate::threshold::GenericCertificateVerifier::new(
                        namespace,
                        identity,
                    ),
                }
            }

            /// Returns the public identity of the committee (constant across reshares).
            pub const fn identity(&self) -> &V::Public {
                self.generic.identity()
            }
        }

        impl<V: $crate::bls12381::primitives::variant::Variant> $crate::certificate::UnboundedCodec for CertificateVerifier<V> {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {}
        }

        impl<V: $crate::bls12381::primitives::variant::Variant> $crate::certificate::Verifier for CertificateVerifier<V> {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::bls12381::certificate::threshold::Certificate<V>;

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
                    .verify_certificate(rng, subject, certificate)
            }

            fn verify_certificates<'a, R, D>(
                &self,
                rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::__private::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                $crate::certificate::bisect(certificates, |range| {
                    let range = commonware_utils::iter::NonEmpty::try_new(range.iter().cloned())
                        .expect("bisection ranges are non-empty");
                    self.generic.verify_certificates(rng, range, strategy)
                })
            }

            fn max_certificate_size(_participants: u32) -> usize {
                <Self::Certificate as commonware_codec::FixedSize>::SIZE
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {}
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::UnboundedCodec for Scheme<N, V> {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::bls12381::certificate::threshold::Generic::<N, V, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            N: commonware_utils::Array,
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::Verifier for Scheme<N, V> {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::bls12381::certificate::threshold::Certificate<V>;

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
                    .verify_certificate(rng, subject, certificate)
            }

            fn verify_certificates<'a, R, D>(
                &self,
                rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::__private::Vec<bool>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                $crate::certificate::bisect(certificates, |range| {
                    let range = commonware_utils::iter::NonEmpty::try_new(range.iter().cloned())
                        .expect("bisection ranges are non-empty");
                    self.generic.verify_certificates(rng, range, strategy)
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
        > $crate::certificate::Attester for Scheme<N, V> {
            type Signature = V::Signature;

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
                strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::AssemblyError>
            where
                I: Iterator<Item = $crate::certificate::Attestation<Self>>,
            {
                self.generic.assemble::<Self, _>(attestations, strategy)
            }

            fn is_attributable() -> bool {
                $crate::bls12381::certificate::threshold::Generic::<N, V, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::bls12381::certificate::threshold::Generic::<N, V, $namespace>::is_batchable()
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
            V: $crate::bls12381::primitives::variant::Variant,
        > $crate::certificate::Signer for Scheme<N, V> {
            fn sign<D: $crate::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<$crate::certificate::Attestation<Self>> {
                self.generic.sign(subject)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Signer as _,
        bls12381::{
            dkg::feldman_desmedt as dkg,
            primitives::{
                ops::threshold::sign_message,
                sharing::Mode,
                variant::{MinPk, MinSig, Variant},
            },
        },
        certificate::{Membership, Roster as _, UnboundedCodec, Verifier as _},
        ed25519::{self, PrivateKey as Ed25519PrivateKey},
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode, types::lazy::Lazy};
    use commonware_math::algebra::{Additive, Random};
    use commonware_parallel::Sequential;
    use commonware_utils::{
        N3f1, N5f1, NZU32, Participant, TryCollect, Widen, ordered::Set, test_rng,
    };
    use scheme::Scheme;

    const NAMESPACE: &[u8] = b"test-bls12381-threshold";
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

        impl_certificate_bls12381_threshold!(TestSubject, Vec<u8>, N3f1);
    }

    #[allow(clippy::type_complexity)]
    fn setup_signers<V: Variant>(
        rng: &mut impl CryptoRng,
        n: u32,
    ) -> (
        Vec<Scheme<ed25519::PublicKey, V>>,
        Scheme<ed25519::PublicKey, V>,
        Sharing<V>,
    ) {
        // Generate identity keys (ed25519)
        let identity_keys: Vec<_> = (0..n)
            .map(|_| Ed25519PrivateKey::random(&mut *rng))
            .collect();
        let participants: Set<ed25519::PublicKey> = identity_keys
            .iter()
            .map(|sk| sk.public_key())
            .try_collect()
            .unwrap();

        // Generate threshold polynomial and shares using DKG
        let (polynomial, shares) =
            dkg::deal_anonymous::<V, N3f1>(&mut *rng, Mode::NonZeroCounter, NZU32!(n));

        let signers = shares
            .into_iter()
            .map(|share| {
                Scheme::signer(NAMESPACE, participants.clone(), polynomial.clone(), share).unwrap()
            })
            .collect();

        let verifier = Scheme::verifier(NAMESPACE, participants, polynomial.clone());

        (signers, verifier, polynomial)
    }

    fn test_sign_vote_roundtrip<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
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
        let (_, verifier, _) = setup_signers::<V>(&mut rng, 4);
        assert!(
            verifier
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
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
        let (schemes, verifier, polynomial) = setup_signers::<V>(&mut rng, 4);
        let participants = verifier.participants().clone();
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };

        // A key outside the committee yields no member.
        let outsider = Ed25519PrivateKey::random(&mut rng).public_key();
        assert!(
            Scheme::member(
                NAMESPACE,
                participants.clone(),
                polynomial.clone(),
                &outsider
            )
            .is_none()
        );

        // A member reports its membership but cannot sign. Verifiers report no membership, and
        // each signer reports the index it signs at.
        let index = Participant::new(2);
        let key = participants.key(index).unwrap().clone();
        let member = Scheme::member(NAMESPACE, participants, polynomial, &key).unwrap();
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
            .take(Widen::widen(member.participants().quorum::<N3f1>()))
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
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 5);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;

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
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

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

        // Verify the assembled certificate
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn test_assemble_certificate_variants() {
        test_assemble_certificate::<MinPk>();
        test_assemble_certificate::<MinSig>();
    }

    fn test_verify_certificate<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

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
                message: Bytes::from_static(MESSAGE),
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
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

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
        let corrupted = Certificate::new(V::Signature::zero());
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
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;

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
        let decoded = Certificate::<V>::decode(encoded.clone()).expect("decode certificate");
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
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let expected = schemes[0].participants().quorum::<N3f1>();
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

    fn test_certificate_rejects_duplicate_signers<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = Widen::widen(schemes[0].participants().quorum::<N3f1>());
        let mut attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|scheme| {
                scheme
                    .sign::<Sha256Digest>(TestSubject {
                        message: Bytes::from_static(MESSAGE),
                    })
                    .unwrap()
            })
            .collect();
        let duplicate = attestations[0].signer;
        attestations.push(attestations[0].clone());

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::DuplicateSigner(duplicate))
        );
    }

    #[test]
    fn test_certificate_rejects_duplicate_signers_variants() {
        test_certificate_rejects_duplicate_signers::<MinPk>();
        test_certificate_rejects_duplicate_signers::<MinSig>();
    }

    fn test_certificate_rejects_unknown_signer<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = Widen::widen(schemes[0].participants().quorum::<N3f1>());
        let mut attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|scheme| {
                scheme
                    .sign::<Sha256Digest>(TestSubject {
                        message: Bytes::from_static(MESSAGE),
                    })
                    .unwrap()
            })
            .collect();
        let unknown_signer = Participant::from_usize(schemes.len());
        let mut unknown = attestations[0].clone();
        unknown.signer = unknown_signer;
        attestations.push(unknown);

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::UnknownSigner(unknown_signer))
        );
    }

    #[test]
    fn test_certificate_rejects_unknown_signer_variants() {
        test_certificate_rejects_unknown_signer::<MinPk>();
        test_certificate_rejects_unknown_signer::<MinSig>();
    }

    fn test_certificate_rejects_malformed_signature<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = Widen::widen(schemes[0].participants().quorum::<N3f1>());
        let mut attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|scheme| {
                scheme
                    .sign::<Sha256Digest>(TestSubject {
                        message: Bytes::from_static(MESSAGE),
                    })
                    .unwrap()
            })
            .collect();
        let malformed_signer = attestations[0].signer;
        let mut malformed = Bytes::from_static(&[0u8]);
        attestations[0].signature = Lazy::deferred(&mut malformed, ());

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::MalformedSignature(malformed_signer))
        );
    }

    #[test]
    fn test_certificate_rejects_malformed_signature_variants() {
        test_certificate_rejects_malformed_signature::<MinPk>();
        test_certificate_rejects_malformed_signature::<MinSig>();
    }

    fn test_verify_certificates_batch<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

        let messages: [Bytes; 3] = [
            Bytes::from_static(b"msg1"),
            Bytes::from_static(b"msg2"),
            Bytes::from_static(b"msg3"),
        ];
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

        let batch: Vec<_> = messages
            .into_iter()
            .zip(&certificates)
            .map(|(message, cert)| (TestSubject { message }, cert))
            .collect();
        assert_eq!(
            verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &batch, &Sequential),
            [true, true, true]
        );
    }

    #[test]
    fn test_verify_certificates_batch_variants() {
        test_verify_certificates_batch::<MinPk>();
        test_verify_certificates_batch::<MinSig>();
    }

    fn test_verify_certificates_batch_detects_failure<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;

        let messages: [Bytes; 2] = [Bytes::from_static(b"msg1"), Bytes::from_static(b"msg2")];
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
        certificates[1] = Certificate::new(V::Signature::zero());

        let batch: Vec<_> = messages
            .into_iter()
            .zip(&certificates)
            .map(|(message, cert)| (TestSubject { message }, cert))
            .collect();
        assert_eq!(
            verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &batch, &Sequential),
            [true, false]
        );
    }

    #[test]
    fn test_verify_certificates_batch_detects_failure_variants() {
        test_verify_certificates_batch_detects_failure::<MinPk>();
        test_verify_certificates_batch_detects_failure::<MinSig>();
    }

    fn test_certificate_verifier<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, polynomial) = setup_signers::<V>(&mut rng, 4);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;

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

        // Create a certificate-only verifier using the identity from the polynomial
        let identity = polynomial.public();
        let cert_verifier = scheme::CertificateVerifier::<V>::new(NAMESPACE, *identity);

        assert_eq!(cert_verifier.identity(), identity);

        // It verifies a certificate, alone and in a batch, as the scheme does.
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        assert!(cert_verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject.clone(),
            &certificate,
            &Sequential,
        ));
        assert_eq!(
            cert_verifier.verify_certificates::<_, Sha256Digest>(
                &mut rng,
                &[(subject.clone(), &certificate)],
                &Sequential,
            ),
            [true]
        );

        // It rejects a certificate over another message, and one under another group key.
        let other = TestSubject {
            message: Bytes::from_static(b"other message"),
        };
        assert!(!cert_verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            other.clone(),
            &certificate,
            &Sequential,
        ));
        assert_eq!(
            cert_verifier.verify_certificates::<_, Sha256Digest>(
                &mut rng,
                &[(subject.clone(), &certificate), (other, &certificate)],
                &Sequential,
            ),
            [true, false]
        );
        let (unrelated, _, _) = setup_signers::<V>(&mut rng, 4);
        let stranger = scheme::CertificateVerifier::<V>::new(NAMESPACE, *unrelated[0].identity());
        assert!(!stranger.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &certificate,
            &Sequential,
        ));

        // It decodes and bounds certificates as the scheme does.
        type Verifier<V> = scheme::CertificateVerifier<V>;
        assert_eq!(
            Verifier::<V>::max_certificate_size(4),
            Scheme::<ed25519::PublicKey, V>::max_certificate_size(4)
        );
        for cfg in [
            cert_verifier.certificate_codec_config(),
            <Verifier<V> as UnboundedCodec>::certificate_codec_config_unbounded(),
        ] {
            let decoded = Certificate::<V>::decode_cfg(certificate.encode(), &cfg);
            assert_eq!(decoded.unwrap(), certificate);
        }
    }

    #[test]
    fn test_certificate_verifier_variants() {
        test_certificate_verifier::<MinPk>();
        test_certificate_verifier::<MinSig>();
    }

    #[test]
    fn test_is_not_attributable() {
        assert!(!Generic::<ed25519::PublicKey, MinPk, Vec<u8>>::is_attributable());
        assert!(!Scheme::<ed25519::PublicKey, MinPk>::is_attributable());
        assert!(!Generic::<ed25519::PublicKey, MinSig, Vec<u8>>::is_attributable());
        assert!(!Scheme::<ed25519::PublicKey, MinSig>::is_attributable());
    }

    #[test]
    fn test_is_batchable() {
        assert!(Generic::<ed25519::PublicKey, MinPk, Vec<u8>>::is_batchable());
        assert!(Scheme::<ed25519::PublicKey, MinPk>::is_batchable());
        assert!(Generic::<ed25519::PublicKey, MinSig, Vec<u8>>::is_batchable());
        assert!(Scheme::<ed25519::PublicKey, MinSig>::is_batchable());
    }

    fn test_verifier_accepts_votes<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);

        let vote = schemes[1]
            .sign::<Sha256Digest>(TestSubject {
                message: Bytes::from_static(MESSAGE),
            })
            .unwrap();
        assert!(verifier.verify_attestation::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &vote,
            &Sequential,
        ));
    }

    #[test]
    fn test_verifier_accepts_votes_variants() {
        test_verifier_accepts_votes::<MinPk>();
        test_verifier_accepts_votes::<MinSig>();
    }

    fn test_scheme_clone_and_verifier<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, verifier, _) = setup_signers::<V>(&mut rng, 4);

        // Clone a signer
        let signer = schemes[0].clone();
        assert!(
            signer
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .is_some(),
            "signer should produce votes"
        );

        // A verifier cannot produce votes
        assert!(
            verifier
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .is_none(),
            "verifier should not produce votes"
        );
    }

    #[test]
    fn test_scheme_clone_and_verifier_variants() {
        test_scheme_clone_and_verifier::<MinPk>();
        test_scheme_clone_and_verifier::<MinSig>();
    }

    fn signer_shares_must_match_participant_indices<V: Variant>() {
        let mut rng = test_rng();

        // Generate identity keys (ed25519)
        let identity_keys: Vec<_> = (0..4)
            .map(|_| Ed25519PrivateKey::random(&mut rng))
            .collect();
        let participants: Set<ed25519::PublicKey> = identity_keys
            .iter()
            .map(|sk| sk.public_key())
            .try_collect()
            .unwrap();

        let (polynomial, mut shares) =
            dkg::deal_anonymous::<V, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(4));
        shares[0].index = Participant::new(999);
        Scheme::<ed25519::PublicKey, V>::signer(
            NAMESPACE,
            participants,
            polynomial,
            shares[0].clone(),
        );
    }

    #[test]
    #[should_panic(expected = "share index must match participant indices")]
    fn test_signer_shares_must_match_participant_indices_min_pk() {
        signer_shares_must_match_participant_indices::<MinPk>();
    }

    #[test]
    #[should_panic(expected = "share index must match participant indices")]
    fn test_signer_shares_must_match_participant_indices_min_sig() {
        signer_shares_must_match_participant_indices::<MinSig>();
    }

    fn make_participants<R: rand_core::CryptoRng>(rng: &mut R, n: u32) -> Set<ed25519::PublicKey> {
        (0..n)
            .map(|_| Ed25519PrivateKey::random(&mut *rng).public_key())
            .try_collect()
            .expect("participants are unique")
    }

    fn signer_validates_polynomial_degree<V: Variant>() {
        let mut rng = test_rng();
        let participants = make_participants(&mut rng, 4);

        // For four participants, N5f1 produces a degree 3 polynomial while this
        // N3f1 scheme requires degree 2.
        let (polynomial, shares) =
            dkg::deal_anonymous::<V, N5f1>(&mut rng, Mode::NonZeroCounter, NZU32!(4));

        Scheme::<ed25519::PublicKey, V>::signer(
            NAMESPACE,
            participants,
            polynomial,
            shares[0].clone(),
        );
    }

    #[test]
    #[should_panic(expected = "polynomial threshold must equal quorum")]
    fn test_signer_validates_polynomial_degree_min_pk() {
        signer_validates_polynomial_degree::<MinPk>();
    }

    #[test]
    #[should_panic(expected = "polynomial threshold must equal quorum")]
    fn test_signer_validates_polynomial_degree_min_sig() {
        signer_validates_polynomial_degree::<MinSig>();
    }

    fn verifier_validates_polynomial_degree<V: Variant>() {
        let mut rng = test_rng();
        let participants = make_participants(&mut rng, 4);

        // For four participants, N5f1 produces a degree 3 polynomial while this
        // N3f1 scheme requires degree 2.
        let (polynomial, _) =
            dkg::deal_anonymous::<V, N5f1>(&mut rng, Mode::NonZeroCounter, NZU32!(4));

        Scheme::<ed25519::PublicKey, V>::verifier(NAMESPACE, participants, polynomial);
    }

    #[test]
    #[should_panic(expected = "polynomial threshold must equal quorum")]
    fn test_verifier_validates_polynomial_degree_min_pk() {
        verifier_validates_polynomial_degree::<MinPk>();
    }

    #[test]
    #[should_panic(expected = "polynomial threshold must equal quorum")]
    fn test_verifier_validates_polynomial_degree_min_sig() {
        verifier_validates_polynomial_degree::<MinSig>();
    }

    fn signer_polynomial_threshold_must_equal_quorum<V: Variant>() {
        let mut rng = test_rng();
        let participants = make_participants(&mut rng, 5);
        // Create a polynomial with threshold 4, but quorum of 5 participants is 4
        // so this should succeed. Let's use threshold 2 to make it fail.
        // quorum(5) = 4, but polynomial.required() = 2, so this should panic
        let (polynomial, shares) =
            dkg::deal_anonymous::<V, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(2));
        Scheme::<ed25519::PublicKey, V>::signer(
            NAMESPACE,
            participants,
            polynomial,
            shares[0].clone(),
        );
    }

    #[test]
    #[should_panic(expected = "polynomial total must equal participant len")]
    fn test_signer_polynomial_threshold_must_equal_quorum_min_pk() {
        signer_polynomial_threshold_must_equal_quorum::<MinPk>();
    }

    #[test]
    #[should_panic(expected = "polynomial total must equal participant len")]
    fn test_signer_polynomial_threshold_must_equal_quorum_min_sig() {
        signer_polynomial_threshold_must_equal_quorum::<MinSig>();
    }

    fn verifier_polynomial_threshold_must_equal_quorum<V: Variant>() {
        let mut rng = test_rng();
        let participants = make_participants(&mut rng, 5);
        // Create a polynomial with threshold 2, but quorum of 5 participants is 4
        // quorum(5) = 4, but polynomial.required() = 2, so this should panic
        let (polynomial, _) =
            dkg::deal_anonymous::<V, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(2));
        Scheme::<ed25519::PublicKey, V>::verifier(NAMESPACE, participants, polynomial);
    }

    #[test]
    #[should_panic(expected = "polynomial total must equal participant len")]
    fn test_verifier_polynomial_threshold_must_equal_quorum_min_pk() {
        verifier_polynomial_threshold_must_equal_quorum::<MinPk>();
    }

    #[test]
    #[should_panic(expected = "polynomial total must equal participant len")]
    fn test_verifier_polynomial_threshold_must_equal_quorum_min_sig() {
        verifier_polynomial_threshold_must_equal_quorum::<MinSig>();
    }

    fn certificate_decode_rejects_length_mismatch<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;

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
        let mut encoded = certificate.encode();
        encoded.truncate(encoded.len() - 1);
        assert!(V::Signature::decode(encoded).is_err());
    }

    #[test]
    fn test_certificate_decode_rejects_length_mismatch_variants() {
        certificate_decode_rejects_length_mismatch::<MinPk>();
        certificate_decode_rejects_length_mismatch::<MinSig>();
    }

    fn sign_vote_partial_matches_share<V: Variant>() {
        let mut rng = test_rng();
        let (schemes, _, _) = setup_signers::<V>(&mut rng, 4);
        let scheme = &schemes[0];

        let signature = scheme
            .sign::<Sha256Digest>(TestSubject {
                message: Bytes::from_static(MESSAGE),
            })
            .unwrap();

        // Verify the partial signature matches what we'd get from direct signing
        let share = scheme.share().expect("expected signer");

        let expected = sign_message::<V>(share, NAMESPACE, MESSAGE);

        assert_eq!(signature.signer, share.index);
        assert_eq!(signature.signature.get().unwrap(), &expected.value);
    }

    #[test]
    fn test_sign_vote_partial_matches_share_variants() {
        sign_vote_partial_matches_share::<MinPk>();
        sign_vote_partial_matches_share::<MinSig>();
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate<MinSig>>,
        }
    }
}
