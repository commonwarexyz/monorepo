//! Certificates that carry one signature from each signer.
//!
//! An individual certificate pairs a bitmap of its signers with each signer's signature. A verifier
//! checks every signature on its own, so any [`Signer`] can back one and each signature stays
//! attributable to its signer. [`Generic`] implements the scheme for signing keys of one type, and
//! each scheme module provides a macro that wraps it in a protocol's [`Scheme`] implementation.

#[cfg(feature = "mocks")]
pub mod mocks;

use crate::{
    Signature, Signer, Verifier as _,
    certificate::{AssemblyError, Attestation, Namespace, Scheme, Signers, Subject, Verification},
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, Read, ReadRangeExt, Write, types::lazy::Lazy,
};
use commonware_utils::{
    Array, Participant, Widen,
    iter::NonEmpty,
    ordered::{BiMap, Quorum, Set},
};
use core::fmt;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc};

/// Individual certificate scheme for a committee whose participant names `P` order and index its
/// participants. Each participant signs with a key of type `K`, and its signing public key sits
/// at the same index as its name.
#[derive(Clone, Debug)]
pub struct Generic<P: Array, K: Signer, N: Namespace> {
    /// Participants in the committee.
    pub participants: BiMap<P, K::PublicKey>,
    /// Key used for generating signatures.
    pub signer: Option<(Participant, K)>,
    /// Pre-computed namespace(s) for this subject type.
    pub namespace: N,
}

impl<P: Array, K: Signer, N: Namespace> Generic<P, K, N> {
    /// Creates a new scheme instance with the provided key material.
    ///
    /// Each participant has a name and a signing key. The name is used for participant set
    /// ordering and indexing, while the signing key is used for signing and verification.
    ///
    /// Returns `None` if the provided private key does not match any signing key
    /// in the participant set.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, K::PublicKey>,
        private_key: K,
    ) -> Option<Self> {
        let public_key = private_key.public_key();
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
    /// Each participant has a name and a signing key. The name is used for participant set
    /// ordering and indexing, while the signing key is used for verification.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, K::PublicKey>) -> Self {
        Self {
            participants,
            signer: None,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the ordered set of participant names.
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
        S: Scheme<Signature = K::Signature>,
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
        S: Scheme<Signature = K::Signature>,
    {
        let Some(public_key) = self.participants.value(attestation.signer.into()) else {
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

    /// Verifies attestations one-by-one and returns verified attestations and invalid signers.
    pub fn verify_attestations<S, R, I>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
    ) -> Verification<S>
    where
        S: Scheme<Signature = K::Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();

        // Verify each attestation against its signer's key.
        let mut invalid = BTreeSet::new();
        let mut verified = Vec::new();
        for attestation in attestations.into_iter() {
            let Some(public_key) = self.participants.value(attestation.signer.into()) else {
                invalid.insert(attestation.signer);
                continue;
            };
            let Some(signature) = attestation.signature.get() else {
                invalid.insert(attestation.signer);
                continue;
            };

            if public_key.verify(namespace, &message, signature) {
                verified.push(attestation);
            } else {
                invalid.insert(attestation.signer);
            }
        }

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a certificate from a non-empty collection of attestations.
    pub fn assemble<S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<K::Signature>, AssemblyError>
    where
        S: Scheme<Signature = K::Signature>,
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
                .value(signer.into())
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
            self.participants.keys(),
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

    /// Verifies a certificate by checking each signature individually.
    pub fn verify_certificate<S, R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<K::Signature>,
    ) -> bool
    where
        S: Scheme,
        R: CryptoRng,
    {
        // If the certificate signers length does not match the participant set, return false.
        if certificate.signers().len() != self.participants.len() {
            return false;
        }

        // If the certificate signers and signatures counts differ, return false.
        if certificate.signers().count() != certificate.signatures().len() {
            return false;
        }

        // If the certificate does not meet the quorum, return false.
        if certificate.signers().count() < Widen::widen(self.participants.quorum::<S::Faults>()) {
            return false;
        }

        // Verify each signature against its signer's key.
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        for (signer, signature) in certificate.signers().iter().zip(certificate.signatures()) {
            let Some(public_key) = self.participants.value(signer.into()) else {
                return false;
            };
            let Some(signature) = signature.get() else {
                return false;
            };
            if !public_key.verify(namespace, &message, signature) {
                return false;
            }
        }

        true
    }

    /// Returns whether signatures can be attributed to individual signers.
    pub const fn is_attributable() -> bool {
        true
    }

    /// Returns whether this scheme benefits from batch verification.
    pub const fn is_batchable() -> bool {
        false
    }

    /// Returns an upper bound on the encoded certificate size for at most `participants`
    /// participants.
    pub fn max_certificate_size(participants: u32) -> usize {
        crate::certificate::max_individual_certificate_size(
            participants,
            <K::Signature as FixedSize>::SIZE,
        )
    }

    /// Encoding configuration for bounded-size certificate decoding used in network payloads.
    pub const fn certificate_codec_config(&self) -> <Certificate<K::Signature> as Read>::Cfg {
        self.participants.len()
    }

    /// Encoding configuration that allows unbounded certificate decoding.
    ///
    /// Only use this when decoding data from trusted local storage, not adversarial inputs.
    pub const fn certificate_codec_config_unbounded() -> <Certificate<K::Signature> as Read>::Cfg {
        u32::MAX as usize
    }
}

/// Immutable payload shared by a [`Certificate`] and its clones.
// One Arc allocation holds both fields because they share a lifetime. Cloning a
// certificate increments just one reference count.
#[derive(PartialEq, Eq, Hash)]
struct Inner<S: Signature> {
    /// Bitmap of participant indices that contributed signatures.
    signers: Signers,

    /// One signature per set bit, in ascending signer index order.
    signatures: Vec<Lazy<S>>,
}

/// Certificate carrying a signer bitmap and one signature per signer.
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
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate<S: Signature> {
    inner: Arc<Inner<S>>,
}

impl<S: Signature> Certificate<S> {
    /// Pairs signatures with signers in the order of [`Signers::iter`].
    ///
    /// # Panics
    ///
    /// Panics if there are no signers or the number of signatures differs from the signer count.
    pub fn new(signers: Signers, signatures: Vec<Lazy<S>>) -> Self {
        let count = signers.count();
        assert!(
            count > 0 && count == signatures.len(),
            "expected at least one signer and one signature per signer"
        );
        Self::from_parts(signers, signatures)
    }

    /// Skips the count checks in [`Self::new`]. For a valid certificate, the caller must supply
    /// at least one signer and exactly one signature per signer.
    fn from_parts(signers: Signers, signatures: Vec<Lazy<S>>) -> Self {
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
    pub fn signatures(&self) -> &[Lazy<S>] {
        &self.inner.signatures
    }
}

// Show signers and signatures as fields of Certificate. A derive would expose the inner field.
impl<S: Signature> fmt::Debug for Certificate<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("signers", &self.inner.signers)
            .field("signatures", &self.inner.signatures)
            .finish()
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Signature + for<'a> arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'_> for Certificate<S> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signers = Signers::arbitrary(u)?;
        let signatures = (0..signers.count())
            .map(|_| u.arbitrary::<S>().map(Lazy::from))
            .collect::<arbitrary::Result<Vec<_>>>()?;

        // Counts match by construction, but arbitrary bitmaps can have no signers.
        Ok(Self::from_parts(signers, signatures))
    }
}

impl<S: Signature> Write for Certificate<S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.inner.signers.write(writer);
        self.inner.signatures.write(writer);
    }
}

impl<S: Signature> EncodeSize for Certificate<S> {
    fn encode_size(&self) -> usize {
        self.inner.signers.encode_size() + self.inner.signatures.encode_size()
    }
}

impl<S: Signature> Read for Certificate<S> {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, Error> {
        // Decode the signer bitmap and require at least one signer.
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(Error::Invalid(
                "cryptography::certificate::individual::Certificate",
                "Certificate contains no signers",
            ));
        }

        // Require one encoded signature per set bit.
        let signatures = Vec::<Lazy<S>>::read_range(reader, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(Error::Invalid(
                "cryptography::certificate::individual::Certificate",
                "Signers and signatures counts differ",
            ));
        }

        // The decoder has already checked both counts required by Self::new.
        Ok(Self::from_parts(signers, signatures))
    }
}

/// Generates a protocol's signing scheme wrapper, named `Scheme`, over an individual certificate
/// scheme for signing keys of type `$private_key`.
///
/// `$name` names the signature scheme in the generated docs. The optional `$param: $bound` adds a
/// type parameter to `Scheme`, after the identity type, that `$private_key` may use. The other
/// parameters are those of the scheme macros built on it, such as
/// [`impl_certificate_secp256r1`](crate::impl_certificate_secp256r1).
#[doc(hidden)]
#[macro_export]
macro_rules! impl_certificate_individual {
    (
        $name:literal,
        $subject:ty,
        $namespace:ty,
        $faults:ty,
        $private_key:ty
        $(, $param:ident: $bound:path)?
    ) => {
        $crate::cfg_mocks! {
            #[doc = ::core::concat!(
                "Generates a test fixture with Ed25519 identities and ",
                $name,
                " signing schemes."
            )]
            ///
            /// Returns a [`commonware_cryptography::certificate::mocks::Fixture`] whose keys and
            /// scheme instances share a consistent ordering.
            pub fn fixture<$($param,)? R>(
                rng: &mut R,
                namespace: &[u8],
                n: u32,
            ) -> $crate::certificate::mocks::Fixture<
                Scheme<$crate::ed25519::PublicKey $(, $param)?>,
            >
            where
                $($param: $bound,)?
                R: rand_core::CryptoRng,
            {
                $crate::certificate::individual::mocks::fixture::<_, $private_key, _>(
                    rng,
                    namespace,
                    n,
                    Scheme::signer,
                    Scheme::verifier,
                )
            }
        }

        #[doc = ::core::concat!($name, " signing scheme wrapper.")]
        #[derive(Clone, Debug)]
        pub struct Scheme<N: commonware_utils::Array $(, $param: $bound)?> {
            /// Verification state, plus the signing material of a signer.
            generic: $crate::certificate::individual::Generic<N, $private_key, $namespace>,
            /// Index of the local participant name for an instance built with [`Self::member`].
            member: Option<commonware_utils::Participant>,
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> Scheme<N $(, $param)?> {
            /// Creates a new scheme instance with the provided key material.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
                private_key: $private_key,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::certificate::individual::Generic::signer(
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
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
            ) -> Self {
                Self {
                    generic: $crate::certificate::individual::Generic::verifier(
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
            /// [`Roster::me`]: commonware_cryptography::certificate::Roster::me
            /// [`Membership::Member`]: commonware_cryptography::certificate::Membership::Member
            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
                name: &N,
            ) -> Option<Self> {
                let member =
                    commonware_utils::ordered::Quorum::index(participants.keys(), name)?;
                Some(Self {
                    generic: $crate::certificate::individual::Generic::verifier(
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
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::UnboundedCodec
            for Scheme<N $(, $param)?> {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Verifier
            for Scheme<N $(, $param)?>
        {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::certificate::individual::Certificate<
                <$private_key as $crate::Signer>::Signature,
            >;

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
                self.generic.verify_certificate::<Self, _>(
                    rng,
                    subject,
                    certificate,
                )
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::max_certificate_size(participants)
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {
                self.generic.certificate_codec_config()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Roster
            for Scheme<N $(, $param)?>
        {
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

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Scheme
            for Scheme<N $(, $param)?>
        {
            type Signature = <$private_key as $crate::Signer>::Signature;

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
                _strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
            {
                self.generic.verify_attestations(
                    rng,
                    subject,
                    attestations,
                )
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
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::is_batchable()
            }
        }
    };
}

/// Generates the tests every individual certificate scheme shares, in the invoking test module.
///
/// `$impl_certificate` names the scheme's macro, which the invoking crate exports, and
/// `$private_key` the signing key type the tests use. The optional `$variant` is the extra type
/// parameter of the scheme's `Certificate` and `Scheme`. The invoking module must be a child of
/// the scheme's module.
///
/// A scheme in another crate reaches the tests through this crate's `mocks` feature.
#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
#[macro_export]
#[allow(
    clippy::crate_in_macro_def,
    reason = "The invoking crate exports the scheme's macro."
)]
macro_rules! certificate_tests {
    ($impl_certificate:ident, $private_key:ty $(, $variant:ty)?) => {
        use $crate::{
            Signer as _,
            certificate::{
                AssemblyError, Attestation, Membership, Roster as _, Scheme as _, Signers, Subject,
                UnboundedCodec, Verifier as _, individual::Generic,
            },
            sha256::Digest as Sha256Digest,
        };
        use bytes::Bytes;
        use commonware_codec::{
            Decode, Encode, EncodeSize as _, types::lazy::Lazy, varint::MAX_U32_VARINT_SIZE,
        };
        use commonware_math::algebra::Random;
        use commonware_parallel::Sequential;
        use commonware_utils::{
            Faults, N3f1, Participant, TryCollect, Widen, non_empty,
            ordered::{BiMap, Quorum as _},
            test_rng,
        };
        use rand_core::CryptoRng;
        use scheme::Scheme;
        use std::{
            hash::{DefaultHasher, Hash as _, Hasher as _},
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };

        const NAMESPACE: &[u8] = b"test-individual";
        const MESSAGE: &[u8] = b"test message";

        type PrivateKey = $private_key;
        type PublicKey = <PrivateKey as $crate::Signer>::PublicKey;
        type Certificate = super::Certificate$(<$variant>)?;
        type TestScheme = Scheme<PublicKey $(, $variant)?>;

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

        // Use the macro to generate the test scheme. The tests build schemes from keys of their
        // own, so its fixture goes unused.
        #[allow(dead_code)]
        mod scheme {
            use super::TestSubject;
            use commonware_utils::N3f1;

            crate::$impl_certificate!(TestSubject, Vec<u8>, N3f1);
        }

        fn subject() -> TestSubject {
            TestSubject {
                message: Bytes::from_static(MESSAGE),
            }
        }

        fn sign_all(schemes: &[TestScheme]) -> Vec<Attestation<TestScheme>> {
            schemes
                .iter()
                .map(|s| s.sign::<Sha256Digest>(subject()).unwrap())
                .collect()
        }

        /// Returns `n` signing keys and the participants they form.
        fn setup_keys(
            rng: &mut impl CryptoRng,
            n: u32,
        ) -> (Vec<PrivateKey>, BiMap<PublicKey, PublicKey>) {
            let private_keys: Vec<_> = (0..n).map(|_| PrivateKey::random(&mut *rng)).collect();

            // The signing keys double as identity keys.
            let participants = private_keys
                .iter()
                .map(|sk| {
                    let pk = sk.public_key();
                    (pk.clone(), pk)
                })
                .try_collect()
                .unwrap();

            (private_keys, participants)
        }

        fn setup_signers(rng: &mut impl CryptoRng, n: u32) -> (Vec<TestScheme>, TestScheme) {
            let (private_keys, participants) = setup_keys(rng, n);

            let signers = private_keys
                .into_iter()
                .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
                .collect();

            let verifier = Scheme::verifier(NAMESPACE, participants);

            (signers, verifier)
        }

        /// A member reports its membership, cannot sign, and verifies a quorum certificate, while a
        /// key outside the committee yields no member.
        #[test]
        fn test_member_reports_membership_without_signing() {
            let mut rng = test_rng();
            let (private_keys, participants) = setup_keys(&mut rng, 4);
            let schemes: Vec<_> = private_keys
                .into_iter()
                .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
                .collect();
            let verifier = Scheme::verifier(NAMESPACE, participants.clone());

            // A key outside the committee yields no member.
            let outsider = PrivateKey::random(&mut rng).public_key();
            assert!(Scheme::member(NAMESPACE, participants.clone(), &outsider).is_none());

            // A member reports its membership but cannot sign. Verifiers report no membership, and
            // each signer reports the index it signs at.
            let index = Participant::new(2);
            let key = participants.keys().key(index).unwrap().clone();
            let member = Scheme::member(NAMESPACE, participants, &key).unwrap();
            assert_eq!(member.me(), Some(Membership::Member(index)));
            assert_eq!(member.me().unwrap().signer(), None);
            assert!(member.sign::<Sha256Digest>(subject()).is_none());
            assert_eq!(verifier.me(), None);
            for scheme in &schemes {
                let Some(Membership::Signer(signer)) = scheme.me() else {
                    panic!("signer must report signing membership");
                };
                let attestation = scheme.sign::<Sha256Digest>(subject()).unwrap();
                assert_eq!(attestation.signer, signer);
            }

            // A member verifies a certificate assembled by a quorum of signers.
            let quorum: usize = Widen::widen(N3f1::quorum(schemes.len()));
            let attestations = sign_all(&schemes[..quorum]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();
            assert!(member.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        /// A member is looked up by its identity key, so each identity key yields a member at its
        /// position and no signing key yields a member.
        #[test]
        fn test_member_uses_identity_keys() {
            let mut rng = test_rng();

            // Build a committee whose signing keys differ from its identity keys.
            let (_, verifier) = setup_signers(&mut rng, 4);
            let identities = verifier.participants().clone();
            let signing_keys: Vec<_> = (0..identities.len())
                .map(|_| PrivateKey::random(&mut rng).public_key())
                .collect();
            let participants: BiMap<PublicKey, PublicKey> = identities
                .iter()
                .cloned()
                .zip(signing_keys.iter().cloned())
                .try_collect()
                .unwrap();

            // Each identity key yields a member at its position.
            for (position, identity) in identities.iter().enumerate() {
                let member = Scheme::member(NAMESPACE, participants.clone(), identity).unwrap();
                assert_eq!(
                    member.me(),
                    Some(Membership::Member(Participant::from_usize(position)))
                );
            }

            // No signing key yields a member.
            for signing_key in &signing_keys {
                assert!(Scheme::member(NAMESPACE, participants.clone(), signing_key).is_none());
            }
        }

        // The counting scheme built inside this test uses only its signer and verifier
        // constructors.
        #[allow(dead_code)]
        #[test]
        fn test_optimistic_assemble_verifies_pending_once() {
            /// Counts message preparation without changing the signed subject.
            #[derive(Clone, Debug)]
            pub struct CountingSubject {
                message: Bytes,
                calls: Arc<AtomicUsize>,
            }

            impl Subject for CountingSubject {
                type Namespace = Vec<u8>;

                fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
                    derived
                }

                fn message(&self) -> Bytes {
                    self.calls.fetch_add(1, Ordering::Relaxed);
                    self.message.clone()
                }
            }

            crate::$impl_certificate!(CountingSubject, Vec<u8>, N3f1);

            let mut rng = test_rng();
            let (private_keys, participants) = setup_keys(&mut rng, 5);
            let mut schemes: Vec<_> = private_keys
                .into_iter()
                .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
                .collect();
            schemes.sort_by_key(|scheme| scheme.me().unwrap().index());
            let quorum = N3f1::quorum(schemes.len()) as usize;
            let verifier = Scheme::verifier(NAMESPACE, participants);
            let calls = Arc::new(AtomicUsize::new(0));
            let subject = CountingSubject {
                message: Bytes::from_static(MESSAGE),
                calls: Arc::clone(&calls),
            };
            let sign = |scheme: &Scheme<PublicKey $(, $variant)?>, message| {
                scheme
                    .sign::<Sha256Digest>(CountingSubject {
                        message,
                        calls: Arc::clone(&calls),
                    })
                    .unwrap()
            };

            // Retained votes have already passed verification for this exact
            // configuration and subject before the final candidate arrives.
            let prior = verifier.verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject.clone(),
                schemes[..quorum - 1]
                    .iter()
                    .map(|scheme| sign(scheme, Bytes::from_static(MESSAGE))),
                &Sequential,
            );
            assert!(prior.invalid.is_empty());
            assert_eq!(prior.verified.len(), quorum - 1);

            // A rejected candidate must verify the new vote once and return its
            // signer without repeating certificate verification over retained votes.
            let rejected = sign(
                schemes.last().unwrap(),
                Bytes::from_static(b"other subject"),
            );
            let invalid = rejected.signer;
            calls.store(0, Ordering::Relaxed);
            let result = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    subject.clone(),
                    [rejected],
                    &prior.verified,
                    &Sequential,
                )
                .expect_err("invalid vote must be reported");
            assert!(result.verified.is_empty());
            assert_eq!(result.invalid, vec![invalid]);
            assert_eq!(calls.load(Ordering::Relaxed), 1);

            // A fresh valid replacement completes the same retained quorum.
            let replacement = sign(&schemes[quorum - 1], Bytes::from_static(MESSAGE));
            let certificate = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    subject.clone(),
                    [replacement.clone()],
                    &prior.verified,
                    &Sequential,
                )
                .ok()
                .expect("valid replacement must certify");
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject.clone(),
                &certificate,
                &Sequential,
            ));

            // A verified quorum can assemble without preparing the subject again.
            let mut prior = prior.verified;
            prior.push(replacement);
            calls.store(0, Ordering::Relaxed);
            let certificate = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    subject.clone(),
                    [],
                    &prior,
                    &Sequential,
                )
                .ok()
                .expect("verified quorum must certify");
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject.clone(),
                &certificate,
                &Sequential,
            ));
            assert!(!verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                CountingSubject {
                    message: Bytes::from_static(b"other subject"),
                    ..subject
                },
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_is_attributable() {
            assert!(Generic::<PublicKey, PrivateKey, Vec<u8>>::is_attributable());
            assert!(TestScheme::is_attributable());
        }

        #[test]
        fn test_is_not_batchable() {
            assert!(!Generic::<PublicKey, PrivateKey, Vec<u8>>::is_batchable());
            assert!(!TestScheme::is_batchable());
        }

        #[test]
        fn test_sign_vote_roundtrip() {
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let scheme = &schemes[0];

            let attestation = scheme.sign::<Sha256Digest>(subject()).unwrap();
            assert!(scheme.verify_attestation::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &attestation,
                &Sequential,
            ));
        }

        #[test]
        fn test_verifier_cannot_sign() {
            let mut rng = test_rng();
            let (_, verifier) = setup_signers(&mut rng, 4);
            assert!(verifier.sign::<Sha256Digest>(subject()).is_none());
        }

        #[test]
        fn test_verify_attestations_filters_invalid() {
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 5);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            // All valid attestations pass verification.
            let attestations = sign_all(&schemes[..quorum]);
            let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject(),
                attestations.clone(),
                &Sequential,
            );
            assert!(result.invalid.is_empty());
            assert_eq!(result.verified, attestations);

            // Corrupt one attestation's signer index.
            let mut attestations_corrupted = attestations.clone();
            attestations_corrupted[0].signer = Participant::new(999);
            let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject(),
                attestations_corrupted,
                &Sequential,
            );
            assert_eq!(result.invalid, vec![Participant::new(999)]);
            assert_eq!(result.verified, attestations[1..]);

            // Corrupt one attestation's signature and verify the exact invalid signer is reported.
            let mut attestations_corrupted = attestations.clone();
            let first_signer = attestations_corrupted[0].signer;
            attestations_corrupted[0].signature = attestations_corrupted[1].signature.clone();
            let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject(),
                attestations_corrupted,
                &Sequential,
            );
            assert_eq!(result.invalid, vec![first_signer]);
            assert_eq!(result.verified, attestations[1..]);

            // A known signer whose signature does not decode is reported, and its neighbor
            // verifies.
            let mut attestations_malformed = attestations[..2].to_vec();
            let malformed_signer = attestations_malformed[0].signer;
            let mut truncated = Bytes::from_static(&[0u8]);
            attestations_malformed[0].signature = Lazy::deferred(&mut truncated, ());
            let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject(),
                attestations_malformed,
                &Sequential,
            );
            assert_eq!(result.invalid, vec![malformed_signer]);
            assert_eq!(result.verified, attestations[1..2]);

            // One call with a valid vote, a vote signed with another signer's key, and a vote whose
            // signature does not decode reports both invalid signers and keeps the valid vote.
            let mut mixed = attestations[..3].to_vec();
            let wrong_key = mixed[1].signer;
            mixed[1].signature = attestations[3].signature.clone();
            let malformed_signer = mixed[2].signer;
            let mut truncated = Bytes::from_static(&[0u8]);
            mixed[2].signature = Lazy::deferred(&mut truncated, ());
            let result = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                subject(),
                mixed,
                &Sequential,
            );
            let mut expected = vec![wrong_key, malformed_signer];
            expected.sort();
            assert_eq!(result.invalid, expected);
            assert_eq!(result.verified, attestations[..1]);
        }

        #[test]
        fn test_assemble_certificate() {
            // Determine the quorum for a four-participant committee.
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            // Assemble a certificate from a quorum of attestations.
            let attestations = sign_all(&schemes[..quorum]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Verify the certificate carries one signature per signer.
            assert_eq!(certificate.signers().count(), quorum);
            assert_eq!(certificate.signatures().len(), quorum);
        }

        #[test]
        fn test_assemble_certificate_sorts_signers() {
            // Set up a committee where three signers form a quorum.
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);

            // Sort signer indices so attestations can be fed in reverse order.
            let mut indexed: Vec<_> = (0..3)
                .map(|i| (schemes[i].me().unwrap().index(), i))
                .collect();
            indexed.sort_by_key(|(idx, _)| *idx);

            // Assemble the votes in descending signer order.
            let attestations = vec![
                schemes[indexed[2].1].sign::<Sha256Digest>(subject()).unwrap(),
                schemes[indexed[1].1].sign::<Sha256Digest>(subject()).unwrap(),
                schemes[indexed[0].1].sign::<Sha256Digest>(subject()).unwrap(),
            ];

            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // The bitmap must yield the signers in ascending order.
            let expected: Vec<_> = indexed.iter().map(|(idx, _)| *idx).collect();
            assert_eq!(certificate.signers().iter().collect::<Vec<_>>(), expected);

            // Verification checks that the signatures followed their signers.
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_verify_certificate() {
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            let attestations = sign_all(&schemes[..quorum]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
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

            let attestations = sign_all(&schemes[..quorum]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Verify the original before replacing any signatures.
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));

            // Reject the next signer's signature at each position in turn.
            let count = certificate.signatures().len();
            for position in 0..count {
                let mut signatures = certificate.signatures().to_vec();
                signatures[position] = certificate.signatures()[(position + 1) % count].clone();
                let corrupted = Certificate::new(certificate.signers().clone(), signatures);
                assert!(
                    !verifier.verify_certificate::<_, Sha256Digest>(
                        &mut rng,
                        subject(),
                        &corrupted,
                        &Sequential,
                    ),
                    "a certificate with signature {position} replaced must fail verification"
                );
            }

            // Repeat with a participant who did not sign the certificate.
            let outsider = schemes[quorum]
                .sign::<Sha256Digest>(subject())
                .unwrap()
                .signature;
            for position in 0..count {
                let mut signatures = certificate.signatures().to_vec();
                signatures[position] = outsider.clone();
                let corrupted = Certificate::new(certificate.signers().clone(), signatures);
                assert!(
                    !verifier.verify_certificate::<_, Sha256Digest>(
                        &mut rng,
                        subject(),
                        &corrupted,
                        &Sequential,
                    ),
                    "a certificate with the outsider's signature at {position} must fail \
                     verification"
                );
            }
        }

        #[test]
        fn test_certificate_codec_roundtrip() {
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            // Assemble and encode a certificate within the size bound.
            let attestations = sign_all(&schemes[..quorum]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();
            let encoded = certificate.encode();
            assert!(
                encoded.len()
                    <= TestScheme::max_certificate_size(u32::try_from(schemes.len()).unwrap())
            );

            // Decode and verify roundtrip equality.
            let decoded = Certificate::decode_cfg(encoded.clone(), &schemes.len())
                .expect("decode certificate");
            assert_eq!(decoded, certificate);

            // The storage configuration, named on the type or through the trait, reads it too.
            for cfg in [
                TestScheme::certificate_codec_config_unbounded(),
                <TestScheme as UnboundedCodec>::certificate_codec_config_unbounded(),
            ] {
                let decoded = Certificate::decode_cfg(encoded.clone(), &cfg)
                    .expect("decode certificate");
                assert_eq!(decoded, certificate);
            }
        }

        #[test]
        fn test_max_certificate_size() {
            // The bound reserves the signature-list prefix at its type's maximum width.
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 128);
            let attestations = sign_all(&schemes);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();
            let prefix_slack = MAX_U32_VARINT_SIZE - schemes.len().encode_size();
            assert_eq!(
                certificate.encode().len() + prefix_slack,
                TestScheme::max_certificate_size(u32::try_from(schemes.len()).unwrap())
            );
        }

        #[test]
        fn test_certificate_rejects_sub_quorum() {
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let expected = N3f1::quorum(schemes.len());
            let found = expected - 1;
            let found_count = usize::try_from(found).expect("quorum exceeds usize::MAX");

            let attestations = sign_all(&schemes[..found_count]);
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
            let mut attestations = sign_all(&schemes[..quorum]);

            // Corrupt signer index to be out of range.
            let unknown = Participant::new(999);
            attestations[0].signer = unknown;

            assert_eq!(
                schemes[0].assemble(non_empty![@attestations], &Sequential),
                Err(AssemblyError::UnknownSigner(unknown))
            );
        }

        #[test]
        fn test_assemble_certificate_rejects_malformed_signature() {
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let quorum =
                usize::try_from(N3f1::quorum(schemes.len())).expect("quorum exceeds usize::MAX");
            let mut attestations = sign_all(&schemes[..quorum]);

            // Replace the first signature with truncated bytes.
            let malformed_signer = attestations[0].signer;
            let mut truncated = Bytes::from_static(&[0u8]);
            attestations[0].signature = Lazy::deferred(&mut truncated, ());

            assert_eq!(
                schemes[0].assemble(non_empty![@attestations], &Sequential),
                Err(AssemblyError::MalformedSignature(malformed_signer))
            );
        }

        #[test]
        fn test_verify_certificate_rejects_sub_quorum() {
            // Start with three signatures, the quorum for a committee of four.
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();

            let attestations = sign_all(&schemes[..3]);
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
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_verify_several_certificates() {
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            // Assemble certificates for distinct messages.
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

            // Verify every certificate.
            let mut certs_iter = messages.iter().zip(&certificates).map(|(msg, cert)| {
                (
                    TestSubject {
                        message: msg.clone(),
                    },
                    cert,
                )
            });
            assert!(certs_iter.all(|(subject, certificate)| {
                verifier.verify_certificate::<_, Sha256Digest>(&mut rng, subject, certificate, &Sequential)
            }));
        }

        #[test]
        fn test_verify_several_certificates_detects_failure() {
            // Leave one participant outside the signing quorum.
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            // Assemble valid certificates for two distinct messages.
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

            // For each message, obtain a signature from outside the signing quorum.
            for corrupt in 0..certificates.len() {
                let outsider = schemes[quorum]
                    .sign::<Sha256Digest>(TestSubject {
                        message: messages[corrupt].clone(),
                    })
                    .unwrap()
                    .signature;

                // Try the next signer's signature and the outsider's at each position.
                let count = certificates[corrupt].signatures().len();
                let replacements = (0..count).flat_map(|position| {
                    let next = certificates[corrupt].signatures()[(position + 1) % count].clone();
                    [(position, next), (position, outsider.clone())]
                });

                // Change one signature in one certificate per trial.
                for (position, replacement) in replacements {
                    let mut corrupted = certificates.clone();
                    let mut signatures = corrupted[corrupt].signatures().to_vec();
                    signatures[position] = replacement;
                    corrupted[corrupt] =
                        Certificate::new(corrupted[corrupt].signers().clone(), signatures);

                    // The pair must fail regardless of which certificate changed.
                    let mut certs_iter = messages.iter().zip(&corrupted).map(|(msg, cert)| {
                        (
                            TestSubject {
                                message: msg.clone(),
                            },
                            cert,
                        )
                    });
                    assert!(
                        !certs_iter.all(|(subject, certificate)| {
                            verifier.verify_certificate::<_, Sha256Digest>(
                                &mut rng,
                                subject,
                                certificate,
                                &Sequential,
                            )
                        }),
                        "a pair with signature {position} of certificate {corrupt} replaced must \
                         fail verification"
                    );
                }
            }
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

            crate::$impl_certificate!(CountingSubject, Vec<u8>, N3f1);

            let mut rng = test_rng();
            let (private_keys, participants) = setup_keys(&mut rng, 4);
            let schemes: Vec<_> = private_keys
                .into_iter()
                .map(|sk| Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
                .collect();
            let verifier = Scheme::verifier(NAMESPACE, participants);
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
        fn test_assemble_certificate_rejects_duplicate_signers() {
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let mut attestations = sign_all(&schemes[..3]);

            // Add a duplicate of the last vote.
            let duplicate = attestations.last().unwrap().clone();
            let duplicate_signer = duplicate.signer;
            attestations.push(duplicate);

            assert_eq!(
                schemes[0].assemble(non_empty![@attestations], &Sequential),
                Err(AssemblyError::DuplicateSigner(duplicate_signer))
            );
        }

        #[test]
        fn test_scheme_clone_and_verifier() {
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);

            // A clone signs at the original's index with a signature that verifies there.
            let attestation = schemes[0]
                .clone()
                .sign::<Sha256Digest>(subject())
                .expect("signer should produce votes");
            assert_eq!(Some(attestation.signer), schemes[0].me().map(|me| me.index()));
            assert!(verifier.verify_attestation::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &attestation,
                &Sequential,
            ));

            // A verifier cannot produce votes.
            assert!(
                verifier.sign::<Sha256Digest>(subject()).is_none(),
                "verifier should not produce votes"
            );
        }

        #[test]
        fn test_certificate_decode_validation() {
            // Assemble a valid certificate to supply the signatures for each encoding.
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();
            let participant_count =
                u32::try_from(participants_len).expect("participant count exceeds u32::MAX");

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Round-trip the complete certificate.
            let encoded = certificate.encode();
            let decoded = Certificate::decode_cfg(encoded, &participants_len)
                .expect("decode certificate");
            assert_eq!(decoded, certificate);

            // Encode the parts directly to test rejection of a bitmap with no set bits.
            let signers = Signers::new(participant_count, []).unwrap();
            let empty = (signers, &certificate.signatures()[..0]).encode();
            assert!(matches!(
                Certificate::decode_cfg(empty, &participants_len),
                Err(commonware_codec::Error::Invalid(
                    "cryptography::certificate::individual::Certificate",
                    "Certificate contains no signers",
                ))
            ));

            // Reject two set bits paired with either one or three signatures.
            let signers = Signers::new(participant_count, [0u32, 1].map(Participant::new)).unwrap();
            for count in [1, 3] {
                let mismatched = (signers.clone(), &certificate.signatures()[..count]).encode();
                assert!(matches!(
                    Certificate::decode_cfg(mismatched, &participants_len),
                    Err(commonware_codec::Error::Invalid(
                        "cryptography::certificate::individual::Certificate",
                        "Signers and signatures counts differ",
                    ))
                ));
            }

            // Reject a bitmap wider than the decoding limit even when the counts match.
            let mut signers = certificate.signers().iter().collect::<Vec<_>>();
            signers.push(Participant::from_usize(participants_len));
            let mut sigs = certificate.signatures().to_vec();
            sigs.push(certificate.signatures()[0].clone());
            let extended = Certificate::new(
                Signers::new(participant_count + 1, signers).unwrap(),
                sigs,
            );
            assert!(Certificate::decode_cfg(extended.encode(), &participants_len).is_err());
        }

        #[test]
        fn test_verify_certificate_rejects_unknown_signer() {
            // Assemble a certificate for the original committee.
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();

            let attestations = sign_all(&schemes[..3]);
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
                subject(),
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

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Verify the certificate before changing the bitmap width.
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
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
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_certificate_clone_equality_and_hash() {
            // Clone a quorum certificate whose signatures are already decoded.
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;
            let attestations = sign_all(&schemes[..quorum]);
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
                    subject(),
                    cert,
                    &Sequential,
                ));
            }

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
            let mut swapped = certificate.signatures().to_vec();
            swapped.swap(0, 1);
            let different = Certificate::new(certificate.signers().clone(), swapped);
            assert_ne!(certificate, different);
        }
    };
}

#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use certificate_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        certificate::Verifier as _,
        secp256r1::standard::{PrivateKey, Signature as Secp256r1Signature},
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode};
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    #[derive(Clone, Debug)]
    pub struct TestSubject;

    impl Subject for TestSubject {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            derived
        }

        fn message(&self) -> Bytes {
            Bytes::from_static(b"msg")
        }
    }

    #[allow(dead_code)]
    mod scheme {
        use super::TestSubject;

        crate::impl_certificate_secp256r1!(TestSubject, Vec<u8>, commonware_utils::N3f1);
    }

    #[rstest::rstest]
    #[case::no_signers(vec![])]
    #[case::missing_signature(vec![Participant::new(0)])]
    #[should_panic(expected = "expected at least one signer and one signature per signer")]
    fn test_certificate_new_rejects_invalid_parts(#[case] signers: Vec<Participant>) {
        // An empty signature list fails with either zero signers or one signer.
        let signers = Signers::new(1, signers).unwrap();
        Certificate::<Secp256r1Signature>::new(signers, Vec::new());
    }

    #[rstest::rstest]
    #[case::fewer_signatures(1, 0)]
    #[case::more_signatures(1, 2)]
    #[case::oversized_bitmap_and_extra_signature(2, 2)]
    fn test_verify_certificate_rejects_mismatched_signature_count(
        #[case] participants: u32,
        #[case] count: usize,
    ) {
        // One signature from the sole participant meets quorum.
        let mut rng = test_rng();
        let signer = PrivateKey::random(&mut rng);
        let key = signer.public_key();
        let roster = BiMap::try_from([(key.clone(), key)]).unwrap();
        let verifier = scheme::Scheme::verifier(b"ns", roster);
        let signature = Lazy::from(signer.sign(b"ns", &TestSubject.message()));

        // Bypass the constructor to supply too few or too many signatures for one set bit.
        let signers = Signers::new(participants, [Participant::new(0)]).unwrap();
        let certificate = Certificate::from_parts(signers, vec![signature; count]);

        // Reject the mismatched counts even when the bitmap is also too wide.
        assert!(!verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            TestSubject,
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn test_certificate_clone_shares_arc() {
        // Construct a certificate from three decoded signatures.
        let mut rng = test_rng();
        let signatures: Vec<Lazy<Secp256r1Signature>> = (0..3)
            .map(|_| {
                let signer = PrivateKey::random(&mut rng);
                Lazy::from(signer.sign(b"ns", b"msg"))
            })
            .collect();
        let signers = Signers::new(4, [0u32, 1, 2].map(Participant::new)).unwrap();
        let certificate = Certificate::new(signers, signatures);

        // The clone must point to the same payload as the original.
        let cloned = certificate.clone();
        assert!(Arc::ptr_eq(&certificate.inner, &cloned.inner));

        // Decoding allocates a separate payload shared by its own clones.
        let decoded = Certificate::<Secp256r1Signature>::decode_cfg(certificate.encode(), &4)
            .expect("decode certificate");
        assert!(!Arc::ptr_eq(&certificate.inner, &decoded.inner));
        assert!(Arc::ptr_eq(&decoded.inner, &decoded.clone().inner));
    }
}
