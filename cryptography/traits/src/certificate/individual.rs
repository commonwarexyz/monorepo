//! Certificates that carry one signature from each signer.
//!
//! An individual certificate pairs a bitmap of its signers with each signer's signature. Any
//! [`Signer`] can back one and each signature stays attributable to its signer. [`Generic`]
//! implements the scheme for signing keys of one type, verifying signatures one by one or in
//! batches when the public key implements [`BatchVerifier`]. Each scheme module provides a macro
//! that wraps it in a protocol's [`Scheme`] implementation.

use crate::{
    BatchEntry, BatchVerifier, Signature, Signer, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Namespace, Scheme, Signers, Subject, Verification, Verifier,
    },
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, Read, ReadRangeExt, Write, types::lazy::Lazy,
    util::max_items_size,
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Array, Faults, Participant, Widen,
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
///
/// The `verify_*` methods check signatures one by one. When `K::PublicKey` implements
/// [`BatchVerifier`], callers can also choose the `verify_*_batch` methods to check signatures
/// in one batch.
#[derive(Clone)]
pub struct Generic<P: Array, K: Signer, N: Namespace> {
    /// Participants in the committee.
    pub participants: BiMap<P, K::PublicKey>,
    /// Key used for generating signatures.
    pub signer: Option<(Participant, K)>,
    /// Pre-computed namespace(s) for this subject type.
    pub namespace: N,
}

impl<P: Array, K: Signer, N: Namespace> fmt::Debug for Generic<P, K, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generic")
            .field("participants", &self.participants)
            .field("signer", &self.signer_index())
            .finish_non_exhaustive()
    }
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

    /// Assembles a certificate with signatures in signer index order.
    pub fn assemble<S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<K::Signature>, AssemblyError>
    where
        S: Scheme<Signature = K::Signature>,
        I: Iterator<Item = Attestation<S>>,
    {
        let participants = self.participants();

        // Cap the initial reservation at the committee size because the caller controls
        // the iterator's size hint.
        let attestations = attestations.into_iter();
        let mut entries = Vec::with_capacity(attestations.size_hint().0.min(participants.len()));

        // Collect each signer and its decoded signature in one pass over the attestations.
        for Attestation { signer, signature } in attestations {
            participants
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
        let signers = Signers::try_from((participants, entries.iter().map(|(signer, _)| *signer)))?
            .require(participants.quorum::<S::Faults>())?;

        // Store decoded signatures. Keeping a deferred Lazy would also keep its input
        // buffer alive for the lifetime of the certificate.
        let signatures = entries
            .into_iter()
            .map(|(_, signature)| Lazy::from(signature))
            .collect();

        Ok(Certificate::new(signers, signatures))
    }

    /// Checks the quorum required by `S` and verifies each signature individually.
    pub fn verify_certificate<S, R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<K::Signature>,
    ) -> bool
    where
        S: Verifier,
        R: CryptoRng,
    {
        // Check the signer count and quorum before decoding signatures.
        if !certificate.valid_for::<S::Faults>(self.participants()) {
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

    /// Bounds the signer bitmap and one signature per participant.
    pub fn max_certificate_size(participants: u32) -> usize {
        Signers::max_encode_size(participants)
            + max_items_size(Widen::widen(participants), K::Signature::SIZE)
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

impl<P: Array, K: Signer, N: Namespace> Generic<P, K, N>
where
    K::PublicKey: BatchVerifier,
{
    /// Verifies attestations in one batch. If the batch fails, checks each candidate attestation
    /// individually to identify invalid signers.
    ///
    /// On inputs with duplicate signers, every attestation of a signer that has an invalid
    /// attestation is excluded from `verified`.
    pub fn verify_attestations_batch<S, R, I>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: Scheme<Signature = K::Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        // All attestations authenticate the same message.
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();

        // Exclude unknown signers and undecodable signatures before drawing randomness.
        let attestations = attestations.into_iter();
        let mut invalid = BTreeSet::new();
        let mut candidates = Vec::with_capacity(attestations.size_hint().0);
        for attestation in attestations {
            let Some(public_key) = self.participants.value(attestation.signer.into()) else {
                invalid.insert(attestation.signer);
                continue;
            };
            if attestation.signature.get().is_none() {
                invalid.insert(attestation.signer);
                continue;
            }
            candidates.push((attestation, public_key));
        }

        // Verify all candidates in one batch, skipping an empty batch to leave `rng` untouched.
        if !candidates.is_empty()
            && !K::PublicKey::verify_batch(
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
            // Check each candidate individually to identify invalid signers.
            for (attestation, public_key) in &candidates {
                let signature = attestation.signature.get().expect("validated signature");
                if !public_key.verify(namespace, &message, signature) {
                    invalid.insert(attestation.signer);
                }
            }
        }

        // Reject every attestation from a signer that fails verification.
        let verified = candidates
            .into_iter()
            .filter(|(attestation, _)| !invalid.contains(&attestation.signer))
            .map(|(attestation, _)| attestation)
            .collect();

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Stages a certificate and returns the subject's namespace and message.
    ///
    /// Returns `None` if the certificate structure or a signature encoding is invalid. Earlier
    /// signatures may already have been staged.
    fn stage_certificate<'a, F: Faults>(
        &'a self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<K::Signature>,
        mut stage: impl FnMut(&'a K::PublicKey, &'a K::Signature),
    ) -> Option<(&'a [u8], Bytes)> {
        // Check the signer count and quorum before decoding signatures.
        if !certificate.valid_for::<F>(self.participants()) {
            return None;
        }

        // Stage each signing key and decoded signature in signer index order.
        for (signer, signature) in certificate.signers().iter().zip(certificate.signatures()) {
            stage(self.participants.value(signer.into())?, signature.get()?);
        }

        Some((subject.namespace(&self.namespace), subject.message()))
    }

    /// Checks the quorum required by `S` and verifies all signatures in one batch.
    pub fn verify_certificate_batch<S, R>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<K::Signature>,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Verifier,
        R: CryptoRng,
    {
        // Stage every key and signature before drawing verification randomness.
        let mut entries = Vec::with_capacity(certificate.signatures().len());
        let Some((namespace, message)) =
            self.stage_certificate::<S::Faults>(subject, certificate, |public_key, signature| {
                entries.push((public_key, signature));
            })
        else {
            return false;
        };

        // Verify all staged entries in one batch.
        K::PublicKey::verify_batch(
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

    /// Returns `true` only if every certificate meets the quorum required by `S` and verifies
    /// for its subject. A failed batch does not identify which certificates failed.
    ///
    /// For one result per certificate, use [`Verifier::verify_certificates`].
    pub fn verify_certificates_batch<'a, S, R, T, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Verifier,
        T: Subject<Namespace = N>,
        R: CryptoRng,
        I: Iterator<Item = (T, &'a Certificate<K::Signature>)>,
    {
        // Stage every certificate and its message before drawing verification randomness.
        let per_certificate = self.participants.len();
        let certificates = certificates.into_iter();
        let mut messages = Vec::with_capacity(certificates.size_hint().0);
        let mut entries =
            Vec::with_capacity(certificates.size_hint().0.saturating_mul(per_certificate));
        for (subject, certificate) in certificates {
            let index = messages.len();
            let Some(message) = self.stage_certificate::<S::Faults>(
                subject,
                certificate,
                |public_key, signature| {
                    entries.push((index, public_key, signature));
                },
            ) else {
                return false;
            };
            messages.push(message);
        }

        // Verify all staged entries across every certificate in one batch.
        K::PublicKey::verify_batch(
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
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Certificate<S: Signature> {
    inner: Arc<Inner<S>>,
}

impl<S: Signature> Certificate<S> {
    /// Returns whether the bitmap spans the committee, the signature and signer counts match,
    /// and the signer count meets the quorum required by `F`.
    fn valid_for<F: Faults>(&self, participants: &Set<impl Ord>) -> bool {
        self.signers().len() == participants.len()
            && self.signers().count() == self.signatures().len()
            && self.signers().count() >= Widen::widen(participants.quorum::<F>())
    }

    /// Pairs signatures with signers in the order of [`Signers::iter`].
    pub fn new(signers: Signers, signatures: Vec<Lazy<S>>) -> Self {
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
        Ok(Self::new(signers, signatures))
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

        // Decode the signatures and require a one-to-one match with the signers.
        let signatures = Vec::<Lazy<S>>::read_range(reader, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(Error::Invalid(
                "cryptography::certificate::individual::Certificate",
                "Signers and signatures counts differ",
            ));
        }

        Ok(Self::new(signers, signatures))
    }
}

/// Generates a protocol's signing scheme wrapper, named `Scheme`, over an individual certificate
/// scheme for signing keys of type `$private_key`.
///
/// Prefix with `batch,` when `<$private_key as Signer>::PublicKey` implements [`BatchVerifier`].
/// A scheme declared with `batch,` verifies attestations and certificates in batches, isolates
/// invalid certificates by bisection in `Verifier::verify_certificates`, and reports
/// `Scheme::is_batchable` as `true`. Without `batch,`, the scheme verifies signatures one by one
/// and reports `Scheme::is_batchable` as `false`.
///
/// `$name` names the signature scheme in the generated docs. The optional `$param: $bound` adds a
/// type parameter to `Scheme`, after the identity type, that `$private_key` may use. The other
/// parameters are those of the scheme macros built on it, such as
/// `impl_certificate_secp256r1` and `impl_certificate_ed25519`.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_certificate_individual {
    (
        batch,
        $name:literal,
        $subject:ty,
        $namespace:ty,
        $faults:ty,
        $private_key:ty
        $(, $param:ident: $bound:path)?
    ) => {
        $crate::impl_certificate_individual!(
            @impl batch;
            $name,
            $subject,
            $namespace,
            $faults,
            $private_key
            $(, $param: $bound)?
        );
    };
    (
        $name:literal,
        $subject:ty,
        $namespace:ty,
        $faults:ty,
        $private_key:ty
        $(, $param:ident: $bound:path)?
    ) => {
        $crate::impl_certificate_individual!(
            @impl single;
            $name,
            $subject,
            $namespace,
            $faults,
            $private_key
            $(, $param: $bound)?
        );
    };
    (@verify_certificate single, $self:ident, $rng:ident, $subject:ident, $certificate:ident, $strategy:ident) => {{
        let _ = $strategy;
        $self
            .generic
            .verify_certificate::<Self, _>($rng, $subject, $certificate)
    }};
    (@verify_certificate batch, $self:ident, $rng:ident, $subject:ident, $certificate:ident, $strategy:ident) => {
        $self.generic.verify_certificate_batch::<Self, _>(
            $rng,
            $subject,
            $certificate,
            $strategy,
        )
    };
    (@verify_certificates single) => {};
    (@verify_certificates batch) => {
        fn verify_certificates<'a, R, D>(
            &self,
            rng: &mut R,
            certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
            strategy: &impl $crate::certificate::__private::Strategy,
        ) -> $crate::certificate::__private::Vec<bool>
        where
            R: $crate::certificate::__private::CryptoRng,
            D: $crate::Digest,
        {
            $crate::certificate::bisect(certificates, |range| {
                let range = $crate::certificate::__private::NonEmpty::try_new(range.iter().cloned())
                    .expect("bisection ranges are non-empty");
                self.generic
                    .verify_certificates_batch::<Self, _, _, _>(rng, range, strategy)
            })
        }
    };
    (@verify_attestations single, $self:ident, $rng:ident, $subject:ident, $attestations:ident, $strategy:ident) => {{
        let _ = $strategy;
        $self
            .generic
            .verify_attestations($rng, $subject, $attestations)
    }};
    (@verify_attestations batch, $self:ident, $rng:ident, $subject:ident, $attestations:ident, $strategy:ident) => {
        $self
            .generic
            .verify_attestations_batch($rng, $subject, $attestations, $strategy)
    };
    (@is_batchable single) => {
        false
    };
    (@is_batchable batch) => {
        true
    };
    (
        @impl $mode:ident;
        $name:literal,
        $subject:ty,
        $namespace:ty,
        $faults:ty,
        $private_key:ty
        $(, $param:ident: $bound:path)?
    ) => {
        #[doc = ::core::concat!($name, " signing scheme wrapper.")]
        #[derive(Clone, Debug)]
        pub struct Scheme<N: $crate::certificate::__private::Array $(, $param: $bound)?> {
            /// Verification state, plus the signing material of a signer.
            generic: $crate::certificate::individual::Generic<N, $private_key, $namespace>,
            /// Index of the local participant name for an instance built with [`Self::member`].
            member: Option<$crate::certificate::__private::Participant>,
        }

        impl<N: $crate::certificate::__private::Array $(, $param: $bound)?> Scheme<N $(, $param)?> {
            /// Returns a signer at the name paired with `private_key`'s public key, or `None`
            /// if that public key is absent from the map.
            pub fn signer(
                namespace: &[u8],
                participants: $crate::certificate::__private::BiMap<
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
                participants: $crate::certificate::__private::BiMap<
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
            /// The instance cannot sign, and `Roster::me` returns `Membership::Member` at
            /// the position of `name` in the participant set. Returns `None` if `name` is not a
            /// participant.
            pub fn member(
                namespace: &[u8],
                participants: $crate::certificate::__private::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
                name: &N,
            ) -> Option<Self> {
                let member =
                    $crate::certificate::__private::Quorum::index(participants.keys(), name)?;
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
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as $crate::certificate::__private::Read>::Cfg {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<N: $crate::certificate::__private::Array $(, $param: $bound)?> $crate::certificate::UnboundedCodec
            for Scheme<N $(, $param)?> {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as $crate::certificate::__private::Read>::Cfg {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<N: $crate::certificate::__private::Array $(, $param: $bound)?> $crate::certificate::Verifier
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
                strategy: &impl $crate::certificate::__private::Strategy,
            ) -> bool
            where
                R: $crate::certificate::__private::CryptoRng,
                D: $crate::Digest,
            {
                $crate::impl_certificate_individual!(
                    @verify_certificate $mode, self, rng, subject, certificate, strategy
                )
            }

            $crate::impl_certificate_individual!(@verify_certificates $mode);

            fn max_certificate_size(participants: u32) -> usize {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::max_certificate_size(participants)
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as $crate::certificate::__private::Read>::Cfg {
                self.generic.certificate_codec_config()
            }
        }

        impl<N: $crate::certificate::__private::Array $(, $param: $bound)?> $crate::certificate::Roster
            for Scheme<N $(, $param)?>
        {
            type Name = N;

            fn me(&self) -> Option<$crate::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map($crate::certificate::Membership::Signer)
                    .or(self.member.map($crate::certificate::Membership::Member))
            }

            fn participants(&self) -> &$crate::certificate::__private::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<N: $crate::certificate::__private::Array $(, $param: $bound)?> $crate::certificate::Scheme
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
                _strategy: &impl $crate::certificate::__private::Strategy,
            ) -> bool
            where
                R: $crate::certificate::__private::CryptoRng,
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
                strategy: &impl $crate::certificate::__private::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: $crate::certificate::__private::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
            {
                $crate::impl_certificate_individual!(
                    @verify_attestations $mode, self, rng, subject, attestations, strategy
                )
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                pending: I,
                verified: J,
                strategy: &impl $crate::certificate::__private::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::Verification<Self>>
            where
                R: $crate::certificate::__private::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                I::IntoIter: ExactSizeIterator,
                J: IntoIterator<Item = &'a $crate::certificate::Attestation<Self>>,
            {
                $crate::certificate::verify_then_assemble::<Self, _, D, _, _>(
                    self, rng, subject, pending, verified, strategy,
                )
            }

            fn assemble<I>(
                &self,
                attestations: $crate::certificate::__private::NonEmpty<I>,
                _strategy: &impl $crate::certificate::__private::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::AssemblyError>
            where
                I: Iterator<Item = $crate::certificate::Attestation<Self>>,
            {
                self.generic.assemble::<Self, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::impl_certificate_individual!(@is_batchable $mode)
            }
        }
    };
}
