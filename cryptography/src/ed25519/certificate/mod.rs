//! Ed25519 signing scheme implementation.
//!
//! This module provides both the generic Ed25519 implementation and a macro to generate
//! protocol-specific wrappers.

#[cfg(feature = "mocks")]
pub mod mocks;

use super::{PrivateKey, PublicKey, Signature as Ed25519Signature};
use crate::{
    BatchEntry, BatchVerifier as _, Signer as _, Verifier as _,
    certificate::{AssemblyError, Attestation, Namespace, Scheme, Signers, Subject, Verification},
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, Read, ReadRangeExt, Write, types::lazy::Lazy,
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Participant, Widen,
    iter::NonEmpty,
    ordered::{Quorum, Set},
};
use core::fmt;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc};

/// Generic Ed25519 signing scheme implementation.
///
/// This struct contains the core cryptographic operations without protocol-specific
/// context types. It can be reused across different protocols (simplex, aggregation, etc.)
/// by wrapping it with protocol-specific trait implementations via the macro.
#[derive(Clone, Debug)]
pub struct Generic<N: Namespace> {
    /// Participants in the committee.
    pub participants: Set<PublicKey>,
    /// Key used for generating signatures.
    pub signer: Option<(Participant, PrivateKey)>,
    /// Pre-computed namespace(s) for this subject type.
    pub namespace: N,
}

impl<N: Namespace> Generic<N> {
    /// Creates a new generic Ed25519 scheme instance.
    pub fn signer(
        namespace: &[u8],
        participants: Set<PublicKey>,
        private_key: PrivateKey,
    ) -> Option<Self> {
        let signer = participants
            .index(&private_key.public_key())
            .map(|index| (index, private_key))?;

        Some(Self {
            participants,
            signer: Some(signer),
            namespace: N::derive(namespace),
        })
    }

    /// Builds a verifier that can authenticate signatures without generating them.
    pub fn verifier(namespace: &[u8], participants: Set<PublicKey>) -> Self {
        Self {
            participants,
            signer: None,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the index this instance signs at, or `None` if it cannot sign.
    pub fn signer_index(&self) -> Option<Participant> {
        self.signer.as_ref().map(|(index, _)| *index)
    }

    /// Signs a subject and returns the signer index and signature.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: Scheme<Signature = Ed25519Signature>,
    {
        let (index, private_key) = self.signer.as_ref()?;

        let signature = private_key.sign(subject.namespace(&self.namespace), &subject.message());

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
        S: Scheme<Signature = Ed25519Signature>,
    {
        let Some(public_key) = self.participants.key(attestation.signer) else {
            return false;
        };
        let Some(signature) = attestation.signature.get() else {
            return false;
        };

        public_key.verify(
            subject.namespace(&self.namespace),
            &subject.message(),
            signature,
        )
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
        S: Scheme<Signature = Ed25519Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();

        let attestations = attestations.into_iter();
        let mut invalid = BTreeSet::new();
        let mut candidates = Vec::with_capacity(attestations.size_hint().0);

        for attestation in attestations {
            let Some(public_key) = self.participants.key(attestation.signer) else {
                invalid.insert(attestation.signer);
                continue;
            };
            if attestation.signature.get().is_none() {
                invalid.insert(attestation.signer);
                continue;
            }
            candidates.push((attestation, public_key));
        }

        if !candidates.is_empty()
            && !PublicKey::verify_batch(
                rng,
                &candidates,
                |_, (attestation, public_key)| BatchEntry {
                    namespace,
                    message: &message,
                    public_key,
                    signature: attestation.signature.get().expect("validated signature"),
                },
                strategy,
            )
        {
            // Batch failed: fall back to per-signer verification to isolate faulty attestations.
            for (attestation, public_key) in &candidates {
                let signature = attestation.signature.get().expect("validated signature");
                if !public_key.verify(namespace, &message, signature) {
                    invalid.insert(attestation.signer);
                }
            }
        }

        let verified = candidates
            .into_iter()
            .filter(|(attestation, _)| !invalid.contains(&attestation.signer))
            .map(|(attestation, _)| attestation)
            .collect();

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a certificate from a non-empty collection of attestations.
    pub fn assemble<S, I>(&self, attestations: NonEmpty<I>) -> Result<Certificate, AssemblyError>
    where
        S: Scheme<Signature = Ed25519Signature>,
        I: Iterator<Item = Attestation<S>>,
    {
        // Cap the initial reservation at the committee size because the caller controls
        // the iterator's size hint.
        let attestations = attestations.into_iter();
        let mut entries =
            Vec::with_capacity(attestations.size_hint().0.min(self.participants.len()));

        // Collect each signer and its decoded signature in one pass over the attestations.
        for Attestation { signer, signature } in attestations {
            self.participants
                .key(signer)
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            let signature = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, signature));
        }

        // Sort by signer index so the signatures follow the bitmap's iteration order.
        entries.sort_by_key(|(signer, _)| *signer);

        // Reject duplicate signers and require a quorum of distinct participants.
        let signers = Signers::try_from((
            &self.participants,
            entries.iter().map(|(signer, _)| *signer),
        ))?
        .require(self.participants.quorum::<S::Faults>())?;

        // Store decoded signatures. Keeping a deferred Lazy would also keep its input
        // buffer alive for the lifetime of the certificate.
        let signatures = entries
            .into_iter()
            .map(|(_, signature)| Lazy::from(signature))
            .collect();

        Ok(Certificate::new(signers, signatures))
    }

    /// Stages a certificate and returns the subject's namespace and message.
    ///
    /// Returns `None` if the certificate structure or a signature encoding is invalid.
    /// Earlier signatures may already have been staged.
    fn stage_certificate<'a, S: Scheme>(
        &'a self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate,
        mut stage: impl FnMut(&'a PublicKey, &'a Ed25519Signature),
    ) -> Option<(&'a [u8], Bytes)> {
        if certificate.signers().len() != self.participants.len()
            || certificate.signers().count() != certificate.signatures().len()
            || certificate.signers().count() < Widen::widen(self.participants.quorum::<S::Faults>())
        {
            return None;
        }

        for (signer, signature) in certificate.signers().iter().zip(certificate.signatures()) {
            stage(self.participants.key(signer)?, signature.get()?);
        }

        Some((subject.namespace(&self.namespace), subject.message()))
    }

    /// Verifies a certificate using batch verification.
    pub fn verify_certificate<S, R>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Scheme,
        R: CryptoRng,
    {
        let mut entries = Vec::with_capacity(certificate.signatures().len());
        let Some((namespace, message)) =
            self.stage_certificate::<S>(subject, certificate, |public_key, signature| {
                entries.push((public_key, signature));
            })
        else {
            return false;
        };

        PublicKey::verify_batch(
            rng,
            &entries,
            |_, (public_key, signature)| BatchEntry {
                namespace,
                message: &message,
                public_key,
                signature,
            },
            strategy,
        )
    }

    /// Verifies multiple certificates in a batch.
    pub fn verify_certificates<'a, S, R, T, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Scheme,
        T: Subject<Namespace = N>,
        R: CryptoRng,
        I: Iterator<Item = (T, &'a Certificate)>,
    {
        // Each certificate stages at most one signature per participant.
        let per_certificate = self.participants.len();
        let certificates = certificates.into_iter();
        let mut messages = Vec::with_capacity(certificates.size_hint().0);
        let mut entries =
            Vec::with_capacity(certificates.size_hint().0.saturating_mul(per_certificate));
        for (subject, certificate) in certificates {
            let index = messages.len();
            let Some(message) =
                self.stage_certificate::<S>(subject, certificate, |public_key, signature| {
                    entries.push((index, public_key, signature));
                })
            else {
                return false;
            };
            messages.push(message);
        }

        PublicKey::verify_batch(
            rng,
            &entries,
            |_, (index, public_key, signature)| BatchEntry {
                namespace: messages[*index].0,
                message: &messages[*index].1,
                public_key,
                signature,
            },
            strategy,
        )
    }

    pub const fn is_attributable() -> bool {
        true
    }

    pub const fn is_batchable() -> bool {
        true
    }

    /// Returns an upper bound on the encoded certificate size for at most `participants`
    /// participants.
    pub fn max_certificate_size(participants: u32) -> usize {
        crate::certificate::max_individual_certificate_size(participants, Ed25519Signature::SIZE)
    }

    pub const fn certificate_codec_config(&self) -> <Certificate as commonware_codec::Read>::Cfg {
        self.participants.len()
    }

    pub const fn certificate_codec_config_unbounded() -> <Certificate as commonware_codec::Read>::Cfg
    {
        u32::MAX as usize
    }
}

/// Immutable payload shared by a [`Certificate`] and its clones.
// One Arc allocation holds both fields because they share a lifetime. Cloning a
// certificate increments just one reference count.
#[derive(PartialEq, Eq, Hash)]
struct Inner {
    /// Bitmap of participant indices that contributed signatures.
    signers: Signers,

    /// One Ed25519 signature per set bit, in ascending signer index order.
    signatures: Vec<Lazy<Ed25519Signature>>,
}

/// Certificate carrying a signer bitmap and one Ed25519 signature per signer.
///
/// A certificate is a handle to an immutable payload. Cloning creates a new handle in `O(1)`,
/// and clones share the results of lazy signature decoding. Equality and hashing depend only
/// on the signer bitmap and signatures.
///
/// ```text
///   Certificate -+            +-> signer bitmap
///                +-> payload -+
///   clone -------+            +-> lazy signatures
/// ```
///
/// [`Self::new`] and decoding require at least one signer and one signature per signer.
// This module is BETA and certificate::individual is ALPHA, so this type cannot alias
// certificate::individual::Certificate.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate {
    inner: Arc<Inner>,
}

impl Certificate {
    /// Pairs signatures with signers in the order of [`Signers::iter`].
    ///
    /// # Panics
    ///
    /// Panics if there are no signers or the number of signatures differs from the signer count.
    pub fn new(signers: Signers, signatures: Vec<Lazy<Ed25519Signature>>) -> Self {
        let count = signers.count();
        assert!(
            count > 0 && count == signatures.len(),
            "expected at least one signer and one signature per signer"
        );
        Self::from_parts(signers, signatures)
    }

    /// Skips the count checks in [`Self::new`]. For a valid certificate, the caller must supply
    /// at least one signer and exactly one signature per signer.
    fn from_parts(signers: Signers, signatures: Vec<Lazy<Ed25519Signature>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                signers,
                signatures,
            }),
        }
    }

    /// Returns the bitmap of participant indices that contributed signatures.
    pub fn signers(&self) -> &Signers {
        &self.inner.signers
    }

    /// Returns the signatures in signer index order.
    pub fn signatures(&self) -> &[Lazy<Ed25519Signature>] {
        &self.inner.signatures
    }
}

// Show signers and signatures as fields of Certificate. A derive would expose the inner field.
impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("signers", &self.inner.signers)
            .field("signatures", &self.inner.signatures)
            .finish()
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Certificate {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signers = Signers::arbitrary(u)?;
        let signatures = (0..signers.count())
            .map(|_| u.arbitrary::<Ed25519Signature>().map(Lazy::from))
            .collect::<arbitrary::Result<Vec<_>>>()?;

        // Counts match by construction, but arbitrary bitmaps can have no signers.
        Ok(Self::from_parts(signers, signatures))
    }
}

impl Write for Certificate {
    fn write(&self, writer: &mut impl BufMut) {
        self.inner.signers.write(writer);
        self.inner.signatures.write(writer);
    }
}

impl EncodeSize for Certificate {
    fn encode_size(&self) -> usize {
        self.inner.signers.encode_size() + self.inner.signatures.encode_size()
    }
}

impl Read for Certificate {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, Error> {
        // Decode the signer bitmap and require at least one signer.
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(Error::Invalid(
                "cryptography::ed25519::certificate::Certificate",
                "Certificate contains no signers",
            ));
        }

        // Require one encoded signature per set bit.
        let signatures = Vec::<Lazy<Ed25519Signature>>::read_range(reader, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(Error::Invalid(
                "cryptography::ed25519::certificate::Certificate",
                "Signers and signatures counts differ",
            ));
        }

        // The decoder has already checked both counts required by Self::new.
        Ok(Self::from_parts(signers, signatures))
    }
}

/// Generates an Ed25519 signing scheme wrapper for a specific protocol.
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
/// # Example
/// ```ignore
/// // For non-generic subject types with a single namespace:
/// impl_certificate_ed25519!(MySubject, Vec<u8>, commonware_utils::N3f1);
///
/// // For protocols with generic subject types:
/// impl_certificate_ed25519!(Subject<'a, D>, Namespace, commonware_utils::N3f1);
/// ```
#[macro_export]
macro_rules! impl_certificate_ed25519 {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        $crate::cfg_mocks! {
            /// Generates a test fixture with Ed25519 identities and signing schemes.
            ///
            /// Returns a [`commonware_cryptography::certificate::mocks::Fixture`] whose keys and
            /// scheme instances share a consistent ordering.
            pub fn fixture<R>(
                rng: &mut R,
                namespace: &[u8],
                n: u32,
            ) -> $crate::certificate::mocks::Fixture<Scheme>
            where
                R: rand_core::CryptoRng,
            {
                $crate::ed25519::certificate::mocks::fixture(
                    rng,
                    namespace,
                    n,
                    Scheme::signer,
                    Scheme::verifier,
                )
            }
        }

        /// Ed25519 signing scheme wrapper.
        #[derive(Clone, Debug)]
        pub struct Scheme {
            /// Verification state, plus the signing material of a signer.
            generic: $crate::ed25519::certificate::Generic<$namespace>,
            /// Index of the local identity key for an instance built with [`Self::member`].
            member: Option<commonware_utils::Participant>,
        }

        impl Scheme {
            /// Creates a new scheme instance with the provided key material.
            ///
            /// Participants use the same key for both identity and signing.
            ///
            /// If the provided private key does not match any signing key in the participant set,
            /// the instance will act as a verifier (unable to generate signatures).
            ///
            /// Returns `None` if the provided private key does not match any participant
            /// in the participant set.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<$crate::ed25519::PublicKey>,
                private_key: $crate::ed25519::PrivateKey,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::ed25519::certificate::Generic::signer(
                        namespace,
                        participants,
                        private_key,
                    )?,
                    member: None,
                })
            }

            /// Builds a verifier that can authenticate signatures without generating them.
            ///
            /// Participants use the same key for both identity and signing.
            ///
            /// A participant without signing material should use [`Self::member`] instead, so the
            /// scheme reports its membership.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<$crate::ed25519::PublicKey>,
            ) -> Self {
                Self {
                    generic: $crate::ed25519::certificate::Generic::verifier(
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
            /// the position of `public_key` in the participant set. Returns `None` if
            /// `public_key` is not a participant.
            ///
            /// [`Roster::me`]: commonware_cryptography::certificate::Roster::me
            /// [`Membership::Member`]: commonware_cryptography::certificate::Membership::Member
            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::Set<$crate::ed25519::PublicKey>,
                public_key: &$crate::ed25519::PublicKey,
            ) -> Option<Self> {
                let member = commonware_utils::ordered::Quorum::index(&participants, public_key)?;
                Some(Self {
                    generic: $crate::ed25519::certificate::Generic::verifier(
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
                $crate::ed25519::certificate::Generic::<$namespace>::certificate_codec_config_unbounded()
            }
        }

        impl $crate::certificate::UnboundedCodec for Scheme {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::ed25519::certificate::Generic::<$namespace>::certificate_codec_config_unbounded()
            }
        }

        impl $crate::certificate::Verifier for Scheme {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::ed25519::certificate::Certificate;

            fn verify_certificate<R, D>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic
                    .verify_certificate::<Self, _>(rng, subject, certificate, strategy)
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
                Self::Subject<'a, D>: Copy,
            {
                $crate::certificate::bisect(certificates, |range| {
                    let (first, rest) = range
                        .split_first()
                        .expect("bisection ranges are non-empty");
                    let range =
                        commonware_utils::iter::NonEmpty::new(*first, rest.iter().copied());
                    self.generic.verify_certificates::<Self, _, _, _>(rng, range, strategy)
                })
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::ed25519::certificate::Generic::<$namespace>::max_certificate_size(participants)
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {
                self.generic.certificate_codec_config()
            }
        }

        impl $crate::certificate::Roster for Scheme {
            type Name = $crate::ed25519::PublicKey;

            fn me(&self) -> Option<$crate::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map($crate::certificate::Membership::Signer)
                    .or(self.member.map($crate::certificate::Membership::Member))
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
                &self.generic.participants
            }
        }

        impl $crate::certificate::Scheme for Scheme {
            type Signature = $crate::ed25519::Signature;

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
                $crate::certificate::verify_then_assemble::<Self, _, D, _, _>(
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
                $crate::ed25519::certificate::Generic::<$namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::ed25519::certificate::Generic::<$namespace>::is_batchable()
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        certificate::{Membership, Roster as _, Scheme as _, Verifier as _},
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode, varint::MAX_U32_VARINT_SIZE};
    use commonware_math::algebra::Random;
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_utils::{
        Faults, N3f1, NZUsize, Participant, TestRng, TryCollect, non_empty, ordered::Set, test_rng,
    };
    use rand_core::Rng;
    use scheme::Scheme;
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};

    const NAMESPACE: &[u8] = b"test-ed25519";
    const MESSAGE: &[u8] = b"test message";

    /// Test context type for generic scheme tests.
    #[derive(Clone, Debug)]
    pub struct TestSubject {
        pub message: Bytes,
    }

    impl Subject for TestSubject {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            derived.as_ref()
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

        impl_certificate_ed25519!(TestSubject, Vec<u8>, N3f1);
    }

    fn setup_signers(rng: &mut impl CryptoRng, n: u32) -> (Vec<Scheme>, Scheme) {
        let private_keys: Vec<_> = (0..n).map(|_| PrivateKey::random(&mut *rng)).collect();
        let participants: Set<PublicKey> = private_keys
            .iter()
            .map(|sk| sk.public_key())
            .try_collect()
            .unwrap();

        let signers = private_keys
            .into_iter()
            .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
            .collect();

        let verifier = Scheme::verifier(NAMESPACE, participants);

        (signers, verifier)
    }

    /// Returns the generic scheme of `verifier`, whose `verify_certificates` checks a batch at
    /// once.
    fn generic(verifier: &Scheme) -> Generic<Vec<u8>> {
        Generic::verifier(NAMESPACE, verifier.participants().clone())
    }

    #[test]
    fn test_is_attributable() {
        assert!(Generic::<Vec<u8>>::is_attributable());
        assert!(Scheme::is_attributable());
    }

    #[test]
    fn test_is_batchable() {
        assert!(Generic::<Vec<u8>>::is_batchable());
        assert!(Scheme::is_batchable());
    }

    #[test]
    fn test_optimistic_assemble_reuses_verified_attestations() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 5);
        let quorum = N3f1::quorum(schemes.len()) as usize;
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|scheme| scheme.sign::<Sha256Digest>(subject.clone()).unwrap())
            .collect();

        // One seed per signature makes RNG consumption expose the size of the
        // verification batch, even when the single worker executes it serially.
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(1)))
            .unwrap()
            .with_parallelism(NZUsize!(quorum));
        for pending_len in [quorum, 1, 0] {
            let (prior, pending) = attestations.split_at(quorum - pending_len);
            let verified = verifier.verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject.clone(),
                prior.iter().cloned(),
                &Sequential,
            );
            assert!(verified.invalid.is_empty());

            // Construction must do only the verification needed for fresh votes,
            // including when every vote was already authenticated.
            let mut expected_rng = TestRng::new(0);
            let expected = verifier.verify_attestations::<_, Sha256Digest, _>(
                &mut expected_rng,
                subject.clone(),
                pending.iter().cloned(),
                &strategy,
            );
            assert!(expected.invalid.is_empty());
            let mut actual_rng = TestRng::new(0);
            let certificate = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut actual_rng,
                    subject.clone(),
                    pending.iter().cloned(),
                    &verified.verified,
                    &strategy,
                )
                .ok()
                .expect("verified quorum must certify");
            assert_eq!(
                actual_rng.next_u64(),
                expected_rng.next_u64(),
                "retained votes must not enter the verification batch"
            );
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject.clone(),
                &certificate,
                &Sequential,
            ));
        }
    }

    #[test]
    fn test_sign_vote_roundtrip() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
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
    fn test_verifier_cannot_sign() {
        let mut rng = test_rng();
        let (_, verifier) = setup_signers(&mut rng, 4);
        assert!(
            verifier
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE)
                })
                .is_none()
        );
    }

    /// A member reports its membership, cannot sign, and verifies a quorum certificate, while a
    /// key outside the committee yields no member.
    #[test]
    fn test_member_reports_membership_without_signing() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let participants = verifier.participants().clone();
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };

        // A key outside the committee yields no member.
        let outsider = PrivateKey::random(&mut rng).public_key();
        assert!(Scheme::member(NAMESPACE, participants.clone(), &outsider).is_none());

        // A member reports its membership but cannot sign. Verifiers report no membership, and
        // each signer reports the index it signs at.
        let index = Participant::new(2);
        let key = participants.key(index).unwrap().clone();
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
    fn test_verify_attestations_filters_invalid() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 5);
        let quorum = N3f1::quorum(schemes.len()) as usize;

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

        // An unknown signer index must invalidate only that attestation.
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

        // Copying another signer's signature must invalidate exactly one attestation.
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

        // Malformed signature encodings and unknown signers cannot reach batch verification.
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        let mut malformed = schemes[0].sign::<Sha256Digest>(subject.clone()).unwrap();
        let mut truncated = Bytes::from_static(&[0u8; 3]);
        malformed.signature = Lazy::deferred(&mut truncated, ());
        let mut unknown = schemes[1].sign::<Sha256Digest>(subject.clone()).unwrap();
        unknown.signer = Participant::new(999);

        // If no attestations reach batch verification, the caller's RNG state must remain unchanged.
        for attestations in [Vec::new(), vec![malformed, unknown]] {
            let expected_invalid = attestations.len();
            let mut actual_rng = TestRng::new(0);
            let mut expected_rng = TestRng::new(0);
            let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut actual_rng,
                subject.clone(),
                attestations,
                &Sequential,
            );
            assert!(result.verified.is_empty());
            assert_eq!(result.invalid.len(), expected_invalid);
            assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());
        }
    }

    #[test]
    fn test_assemble_certificate() {
        // Assemble a certificate from exactly one quorum of votes.
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;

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

        // Check that the bitmap and signature list both cover the quorum.
        assert_eq!(certificate.signers().count(), quorum);
        assert_eq!(certificate.signatures().len(), quorum);
    }

    #[test]
    fn test_assemble_certificate_sorts_signers() {
        // Set up a committee where three signers form a quorum.
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);

        // Establish the expected order from the assigned signer indices.
        let mut indexed: Vec<_> = (0..3)
            .map(|i| (schemes[i].me().unwrap().index(), i))
            .collect();
        indexed.sort_by_key(|(idx, _)| *idx);

        // Assemble the votes in descending signer order.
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

        // The bitmap must yield the signers in ascending order.
        let expected: Vec<_> = indexed.iter().map(|(idx, _)| *idx).collect();
        assert_eq!(certificate.signers().iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn test_verify_certificate() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;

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
    fn test_verify_certificate_detects_corruption() {
        // Assemble a quorum certificate with a valid signature at every position.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;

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

        // Verify the original before replacing any signatures.
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &certificate,
            &Sequential,
        ));

        // Reject a copy of the second signature in the first signer's slot.
        let mut signatures = certificate.signatures().to_vec();
        signatures[0] = signatures[1].clone();
        let corrupted = Certificate::new(certificate.signers().clone(), signatures);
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
    fn test_certificate_codec_roundtrip() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;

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
        assert!(
            encoded.len() <= Scheme::max_certificate_size(u32::try_from(schemes.len()).unwrap())
        );
        let decoded = Certificate::decode_cfg(encoded, &schemes.len()).expect("decode certificate");
        assert_eq!(decoded, certificate);
    }

    #[test]
    fn test_max_certificate_size() {
        // The bound reserves the signature-list prefix at its type's maximum width.
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 128);
        let attestations = schemes.iter().map(|s| {
            s.sign::<Sha256Digest>(TestSubject {
                message: Bytes::from_static(MESSAGE),
            })
            .unwrap()
        });
        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let prefix_slack = MAX_U32_VARINT_SIZE - schemes.len().encode_size();
        assert_eq!(
            certificate.encode().len() + prefix_slack,
            Scheme::max_certificate_size(u32::try_from(schemes.len()).unwrap())
        );
    }

    #[test]
    fn test_certificate_rejects_sub_quorum() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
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
    fn test_certificate_rejects_invalid_signer() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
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
        let unknown = Participant::new(999);
        attestations[0].signer = unknown;

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::UnknownSigner(unknown))
        );
    }

    #[test]
    fn test_certificate_rejects_malformed_signature() {
        // Build a valid quorum certificate to isolate malformed-signature rejection.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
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

        let valid = schemes[0]
            .assemble(non_empty![@attestations.clone()], &Sequential)
            .unwrap();

        // Assembly must identify the signer whose attestation cannot be decoded.
        let signer = attestations[0].signer;
        let mut truncated = Bytes::from_static(&[0u8; 3]);
        attestations[0].signature = Lazy::deferred(&mut truncated, ());

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::MalformedSignature(signer))
        );

        // Keep the counts valid so the verifier reaches the truncated signature.
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        let mut signatures = valid.signatures().to_vec();
        let mut truncated = Bytes::from_static(&[0u8; 3]);
        *signatures.last_mut().unwrap() = Lazy::deferred(&mut truncated, ());
        let invalid = Certificate::new(valid.signers().clone(), signatures);

        // Reject the malformed certificate before drawing verification randomness.
        let mut actual_rng = TestRng::new(0);
        let mut expected_rng = TestRng::new(0);
        assert!(!verifier.verify_certificate::<_, Sha256Digest>(
            &mut actual_rng,
            subject.clone(),
            &invalid,
            &Sequential,
        ));
        assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());

        // A later malformed certificate must reject the combined batch before drawing randomness.
        let mut actual_rng = TestRng::new(0);
        let mut expected_rng = TestRng::new(0);
        assert!(!generic(&verifier).verify_certificates::<Scheme, _, _, _>(
            &mut actual_rng,
            non_empty![(subject.clone(), &valid), (subject, &invalid)],
            &Sequential,
        ));
        assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());
    }

    #[test]
    fn test_verify_certificate_rejects_sub_quorum() {
        // Start with three signatures, the quorum for a committee of four.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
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

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Remove the last signer and its signature to keep the counts equal.
        let mut signers: Vec<Participant> = certificate.signers().iter().collect();
        signers.pop();
        let mut signatures = certificate.signatures().to_vec();
        signatures.pop();
        let certificate = Certificate::new(
            Signers::new(participants_len.try_into().unwrap(), signers).unwrap(),
            signatures,
        );

        // The remaining signatures fall short of quorum.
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
    fn test_verify_certificate_rejects_mismatched_signature_count() {
        // Assemble a certificate with exactly the required number of signers.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);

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

        // Bypass the constructor's count check to omit one signature.
        let mut signatures = certificate.signatures().to_vec();
        signatures.pop();
        let certificate = Certificate::from_parts(certificate.signers().clone(), signatures);

        // The verifier must reject the missing signature.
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
    fn test_verify_certificates_batch() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;

        let messages: Vec<Bytes> = [b"msg1".as_slice(), b"msg2".as_slice(), b"msg3".as_slice()]
            .into_iter()
            .map(Bytes::from_static)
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

        // Sequential verification of multiple certificates consumes the same
        // randomness as verification of one certificate.
        let certs_iter = messages.iter().zip(&certificates).map(|(msg, cert)| {
            (
                TestSubject {
                    message: msg.clone(),
                },
                cert,
            )
        });

        let mut actual_rng = TestRng::new(0);
        let mut expected_rng = TestRng::new(0);
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut expected_rng,
            TestSubject {
                message: messages[0].clone(),
            },
            &certificates[0],
            &Sequential,
        ));
        assert!(generic(&verifier).verify_certificates::<Scheme, _, _, _>(
            &mut actual_rng,
            non_empty![@certs_iter],
            &Sequential
        ));
        assert_eq!(actual_rng.next_u64(), expected_rng.next_u64());
    }

    #[test]
    fn test_verify_certificates_batch_detects_failure() {
        // Assemble a quorum certificate for each of two distinct messages.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;

        let messages: Vec<Bytes> = [b"msg1".as_slice(), b"msg2".as_slice()]
            .into_iter()
            .map(Bytes::from_static)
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

        // Duplicate one signature in the second certificate.
        let mut signatures = certificates[1].signatures().to_vec();
        signatures[0] = signatures[1].clone();
        certificates[1] = Certificate::new(certificates[1].signers().clone(), signatures);

        // The batch must fail even though the first certificate is valid.
        let certs_iter = messages.iter().zip(&certificates).map(|(msg, cert)| {
            (
                TestSubject {
                    message: msg.clone(),
                },
                cert,
            )
        });

        assert!(!generic(&verifier).verify_certificates::<Scheme, _, _, _>(
            &mut rng,
            non_empty![@certs_iter],
            &Sequential
        ));
    }

    #[test]
    fn test_assemble_certificate_rejects_duplicate_signers() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);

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

        // Add a duplicate of the last vote
        let duplicate = attestations.last().unwrap().clone();
        let signer = duplicate.signer;
        attestations.push(duplicate);

        assert_eq!(
            schemes[0].assemble(non_empty![@attestations], &Sequential),
            Err(AssemblyError::DuplicateSigner(signer))
        );
    }

    #[test]
    fn test_scheme_clone_and_verifier() {
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
        let participants = schemes[0].participants().clone();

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
        let verifier = Scheme::verifier(NAMESPACE, participants);
        assert!(
            verifier
                .sign::<Sha256Digest>(TestSubject {
                    message: Bytes::from_static(MESSAGE),
                })
                .is_none(),
            "verifier should not produce votes"
        );
    }

    #[rstest::rstest]
    #[case::no_signers(vec![])]
    #[case::missing_signature(vec![Participant::new(0)])]
    #[should_panic(expected = "expected at least one signer and one signature per signer")]
    fn test_certificate_new_rejects_invalid_parts(#[case] signers: Vec<Participant>) {
        // An empty signature list fails with either zero signers or one signer.
        let signers = Signers::new(1, signers).unwrap();
        Certificate::new(signers, Vec::new());
    }

    #[test]
    fn test_certificate_decode_validation() {
        // Assemble a valid certificate to supply the signatures for each encoding.
        let mut rng = test_rng();
        let (schemes, _) = setup_signers(&mut rng, 4);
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

        // Round-trip the complete certificate.
        let encoded = certificate.encode();
        let decoded =
            Certificate::decode_cfg(encoded, &participants_len).expect("decode certificate");
        assert_eq!(decoded, certificate);

        // Encode the parts directly to test rejection of a bitmap with no set bits.
        let signers = Signers::new(participant_count, []).unwrap();
        let empty = (signers, &certificate.signatures()[..0]).encode();
        assert!(matches!(
            Certificate::decode_cfg(empty, &participants_len),
            Err(Error::Invalid(
                "cryptography::ed25519::certificate::Certificate",
                "Certificate contains no signers",
            ))
        ));

        // Reject two set bits paired with only one signature.
        let signers = Signers::new(participant_count, [0u32, 1].map(Participant::new)).unwrap();
        let mismatched = (signers, &certificate.signatures()[..1]).encode();
        assert!(matches!(
            Certificate::decode_cfg(mismatched, &participants_len),
            Err(Error::Invalid(
                "cryptography::ed25519::certificate::Certificate",
                "Signers and signatures counts differ",
            ))
        ));

        // Reject a bitmap wider than the decoding limit even when the counts match.
        let mut signers = certificate.signers().iter().collect::<Vec<_>>();
        signers.push(Participant::from_usize(participants_len));
        let mut sigs = certificate.signatures().to_vec();
        sigs.push(certificate.signatures()[0].clone());
        let extended =
            Certificate::new(Signers::new(participant_count + 1, signers).unwrap(), sigs);
        assert!(Certificate::decode_cfg(extended.encode(), &participants_len).is_err());
    }

    #[test]
    fn test_verify_certificate_rejects_unknown_signer() {
        // Assemble a certificate for the original committee.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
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

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Duplicate a signature to keep the counts equal when adding an unknown signer.
        let mut signers: Vec<Participant> = certificate.signers().iter().collect();
        signers.push(Participant::from_usize(participants_len));
        let mut signatures = certificate.signatures().to_vec();
        signatures.push(certificate.signatures()[0].clone());
        let certificate = Certificate::new(
            Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap(),
            signatures,
        );

        // The extended bitmap must fail verification against the original committee.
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
    fn test_verify_certificate_rejects_invalid_certificate_signers_size() {
        // Assemble a certificate with the expected bitmap width.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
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

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Verify the certificate before changing the bitmap width.
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            },
            &certificate,
            &Sequential,
        ));

        // Append one unset bit so the signers and signatures stay the same.
        let signers: Vec<Participant> = certificate.signers().iter().collect();
        let certificate = Certificate::new(
            Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap(),
            certificate.signatures().to_vec(),
        );

        // The width mismatch alone must fail verification.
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
    fn test_verify_certificate_rejects_signers_size_mismatch() {
        // Assemble a certificate for the verifier's committee.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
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

        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Bypass the count check to pair an oversized bitmap with an extra signature.
        let signers: Vec<Participant> = certificate.signers().iter().collect();
        let mut signatures = certificate.signatures().to_vec();
        signatures.push(certificate.signatures()[0].clone());
        let certificate = Certificate::from_parts(
            Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap(),
            signatures,
        );

        // Reject the certificate even though the original quorum still signed.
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
    fn test_certificate_clone_shares_storage() {
        // Clone a quorum certificate whose signatures are already decoded.
        let mut rng = test_rng();
        let (schemes, verifier) = setup_signers(&mut rng, 4);
        let quorum = N3f1::quorum(schemes.len()) as usize;
        let subject = TestSubject {
            message: Bytes::from_static(MESSAGE),
        };
        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
            .collect();
        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        let cloned = certificate.clone();

        // Clone the decoded certificate before either handle reads a signature.
        let encoded = certificate.encode();
        let decoded = Certificate::decode_cfg(encoded.clone(), &schemes.len()).unwrap();
        let decoded_clone = decoded.clone();

        // Verify through the clone first so the original can reuse the decoded signatures.
        for cert in [&decoded_clone, &decoded] {
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject.clone(),
                cert,
                &Sequential,
            ));
        }

        // Decoding creates a separate payload. Each clone shares its source's payload.
        assert!(Arc::ptr_eq(&certificate.inner, &cloned.inner));
        assert!(!Arc::ptr_eq(&certificate.inner, &decoded.inner));
        assert!(Arc::ptr_eq(&decoded.inner, &decoded_clone.inner));

        // The clones and the separately decoded certificate must all compare equal.
        assert_eq!(certificate, cloned);
        assert_eq!(certificate, decoded);
        assert_eq!(certificate, decoded_clone);

        // Equal certificates must hash alike.
        let hash = |cert: &Certificate| {
            let mut hasher = DefaultHasher::new();
            cert.hash(&mut hasher);
            hasher.finish()
        };
        assert_eq!(hash(&certificate), hash(&cloned));
        assert_eq!(hash(&certificate), hash(&decoded));
        assert_eq!(hash(&certificate), hash(&decoded_clone));

        // Reading signatures through either handle preserves the wire encoding.
        assert_eq!(decoded.encode(), encoded);
        assert_eq!(decoded_clone.encode(), encoded);

        // Swapping two signatures changes equality even with the same bitmap.
        let mut signatures = certificate.signatures().to_vec();
        signatures.swap(0, 1);
        let different = Certificate::new(certificate.signers().clone(), signatures);
        assert_ne!(certificate, different);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Certificate>,
        }
    }
}
