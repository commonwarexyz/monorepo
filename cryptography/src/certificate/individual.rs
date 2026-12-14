//! Certificates that carry one signature from each signer.
//!
//! An individual certificate pairs a bitmap of its signers with each signer's signature. Any
//! [`Signer`] can back one and each signature stays attributable to its signer. [`Generic`]
//! implements the scheme for signing keys of one type, verifying signatures one by one or in
//! batches when the public key implements [`BatchVerifier`]. Each scheme module provides a macro
//! that wraps it in a protocol's [`Scheme`] implementation.

#[cfg(feature = "mocks")]
pub mod mocks;

use crate::{
    BatchEntry, BatchVerifier, Signature, Signer, Verifier as _,
    certificate::{AssemblyError, Attestation, Namespace, Scheme, Signers, Subject, Verification},
};
#[commonware_macros::stability(ALPHA)]
use crate::{
    Digest,
    certificate::{
        Aggregator, Item, list_signatures, listed_codec_config, max_listed_size, stage_listed,
    },
};
#[cfg(not(feature = "std"))]
#[commonware_macros::stability(ALPHA)]
use alloc::vec;
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, Read, ReadRangeExt, Write, types::lazy::Lazy,
};
use commonware_parallel::Strategy;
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
        // Check the signer count and quorum before decoding signatures.
        if !certificate.valid_for::<S>(self.participants()) {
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

    /// Lists the signatures of attestations over any subjects, in input order.
    #[commonware_macros::stability(ALPHA)]
    pub fn aggregate<'a, S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Vec<Lazy<K::Signature>>, AssemblyError>
    where
        S: Scheme<Signature = K::Signature>,
        I: Iterator<Item = &'a Attestation<S>>,
    {
        list_signatures(self.participants.keys(), attestations)
    }

    /// Verifies attestations and aggregates over any subjects one signature at a time, and returns
    /// one verdict per item.
    ///
    /// Listed signatures equal to their term's known attestation are not verified again.
    #[commonware_macros::stability(ALPHA)]
    pub fn verify_aggregates<'a, S, D>(
        &self,
        items: &[Item<'_, 'a, S, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Aggregator<Signature = K::Signature, Aggregate = Vec<Lazy<K::Signature>>>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        strategy.map_collect_vec(items, |item| {
            stage_listed(
                self.participants.keys(),
                item,
                |signer, subject, signature| {
                    self.participants
                        .value(signer.into())
                        .is_some_and(|public_key| {
                            public_key.verify(
                                subject.namespace(&self.namespace),
                                &subject.message(),
                                signature,
                            )
                        })
                },
            )
        })
    }

    /// Returns the maximum encoded size of an aggregate over at most `terms` terms.
    #[commonware_macros::stability(ALPHA)]
    pub fn max_aggregate_size(terms: u32) -> usize {
        max_listed_size(terms, <K::Signature as FixedSize>::SIZE)
    }

    /// Returns the configuration that decodes an aggregate over at most `terms` terms.
    #[commonware_macros::stability(ALPHA)]
    pub fn aggregate_codec_config(terms: u32) -> <Vec<Lazy<K::Signature>> as Read>::Cfg {
        listed_codec_config(terms)
    }
}

impl<P: Array, K: Signer, N: Namespace> Generic<P, K, N>
where
    K::PublicKey: BatchVerifier,
{
    /// Verifies attestations and aggregates over any subjects with one batch, bisecting over
    /// items on failure, and returns one verdict per item.
    ///
    /// Listed signatures equal to their term's known attestation are not verified again.
    #[commonware_macros::stability(ALPHA)]
    pub fn verify_aggregates_batch<'a, S, R, D>(
        &self,
        rng: &mut R,
        items: &[Item<'_, 'a, S, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Aggregator<Signature = K::Signature, Aggregate = Vec<Lazy<K::Signature>>>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        R: CryptoRng,
        D: Digest,
    {
        // Item `positions[i]` owns `entries[offsets[i]..offsets[i + 1]]`, so any range of
        // staged items owns a contiguous range of entries.
        let mut verdicts = vec![false; items.len()];
        let mut messages = Vec::with_capacity(items.len());
        let mut entries = Vec::with_capacity(items.len());
        let mut positions = Vec::with_capacity(items.len());
        let mut offsets = vec![0];
        for (position, item) in items.iter().enumerate() {
            let staged = (messages.len(), entries.len());
            let valid = stage_listed(
                self.participants.keys(),
                item,
                |signer, subject, signature| {
                    let Some(public_key) = self.participants.value(signer.into()) else {
                        return false;
                    };
                    entries.push((messages.len(), public_key, signature));
                    messages.push((subject.namespace(&self.namespace), subject.message()));
                    true
                },
            );
            if !valid {
                messages.truncate(staged.0);
                entries.truncate(staged.1);
                continue;
            }

            // Every listed signature matched a known attestation.
            if entries.len() == staged.1 {
                verdicts[position] = true;
                continue;
            }
            positions.push(position);
            offsets.push(entries.len());
        }
        if positions.is_empty() {
            return verdicts;
        }

        // Verify every staged item at once, bisecting failing ranges down to single items.
        let mut ranges = vec![(0, positions.len())];
        while let Some((start, end)) = ranges.pop() {
            let valid = K::PublicKey::verify_batch(
                rng,
                &entries[offsets[start]..offsets[end]],
                |_, (message, public_key, signature)| BatchEntry {
                    namespace: messages[*message].0,
                    message: &messages[*message].1,
                    public_key,
                    signature,
                },
                strategy,
            );
            if valid {
                for position in &positions[start..end] {
                    verdicts[*position] = true;
                }
            } else if end - start > 1 {
                let mid = start + (end - start) / 2;
                ranges.push((mid, end));
                ranges.push((start, mid));
            }
        }
        verdicts
    }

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
    fn stage_certificate<'a, S: Scheme>(
        &'a self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<K::Signature>,
        mut stage: impl FnMut(&'a K::PublicKey, &'a K::Signature),
    ) -> Option<(&'a [u8], Bytes)> {
        // Check the signer count and quorum before decoding signatures.
        if !certificate.valid_for::<S>(self.participants()) {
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
        S: Scheme,
        R: CryptoRng,
    {
        // Stage every key and signature before drawing verification randomness.
        let mut entries = Vec::with_capacity(certificate.signatures().len());
        let Some((namespace, message)) =
            self.stage_certificate::<S>(subject, certificate, |public_key, signature| {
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
    /// Use [`Verifier::verify_certificates`](crate::certificate::Verifier::verify_certificates)
    /// on the protocol's scheme for one result per certificate.
    pub fn verify_certificates_batch<'a, S, R, T, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Scheme,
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
            let Some(message) =
                self.stage_certificate::<S>(subject, certificate, |public_key, signature| {
                    entries.push((index, public_key, signature));
                })
            else {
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
    /// and the signer count meets the quorum required by `T`.
    fn valid_for<T: Scheme>(&self, participants: &Set<impl Ord>) -> bool {
        self.signers().len() == participants.len()
            && self.signers().count() == self.signatures().len()
            && self.signers().count() >= Widen::widen(participants.quorum::<T::Faults>())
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
    (@verify_aggregates single, $self:ident, $rng:ident, $items:ident, $strategy:ident) => {{
        let _ = $rng;
        $self.generic.verify_aggregates($items, $strategy)
    }};
    (@verify_aggregates batch, $self:ident, $rng:ident, $items:ident, $strategy:ident) => {
        $self.generic.verify_aggregates_batch($rng, $items, $strategy)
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
            strategy: &impl commonware_parallel::Strategy,
        ) -> $crate::certificate::__private::Vec<bool>
        where
            R: rand_core::CryptoRng,
            D: $crate::Digest,
            Self::Subject<'a, D>: Copy,
        {
            $crate::certificate::bisect(certificates, |range| {
                let range = commonware_utils::iter::NonEmpty::try_new(range.iter().copied())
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
        $crate::cfg_mocks! {
            #[doc = ::core::concat!(
                "Generates a test fixture with Ed25519 identities and ",
                $name,
                " signing schemes."
            )]
            ///
            /// Returns a [`commonware_cryptography::certificate::mocks::Fixture`] whose keys and
            /// scheme instances share a consistent ordering. The fixture draws each signing key
            /// separately from the identity key. `Fixture::private_keys` holds the identity keys.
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
            /// Returns a signer at the name paired with `private_key`'s public key, or `None`
            /// if that public key is absent from the map.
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
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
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
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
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
                $crate::impl_certificate_individual!(@is_batchable $mode)
            }
        }

        #[cfg(not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED
        )))] // ALPHA
        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Aggregator
            for Scheme<N $(, $param)?>
        {
            type Aggregate = $crate::certificate::__private::Vec<
                commonware_codec::types::lazy::Lazy<<$private_key as $crate::Signer>::Signature>,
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
                $crate::impl_certificate_individual!(@verify_aggregates $mode, self, rng, items, strategy)
            }

            fn max_aggregate_size(terms: u32) -> usize {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::max_aggregate_size(terms)
            }

            fn aggregate_codec_config(
                terms: u32,
            ) -> <Self::Aggregate as commonware_codec::Read>::Cfg {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::aggregate_codec_config(terms)
            }
        }
    };
}

/// Generates the tests every individual certificate scheme shares, in the invoking test module.
///
/// Prefix with `batch,` for a scheme that batch-verifies signatures. `$impl_certificate` is the
/// path to the scheme's macro from the invoking crate's root. `$private_key` is the signing key
/// type the tests use. The optional `$variant` is the extra type parameter of the scheme's
/// `Certificate` and `Scheme`. The invoking module must be a child of the scheme's module.
///
/// A scheme in another crate reaches the tests through this crate's `mocks` feature.
#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
#[macro_export]
#[allow(
    clippy::crate_in_macro_def,
    reason = "The scheme macro path starts at the invoking crate's root."
)]
macro_rules! certificate_tests {
    (batch, $($impl_certificate:ident)::+, $private_key:ty $(, $variant:ty)?) => {
        $crate::certificate::individual::certificate_tests!(
            @impl batch,
            ($($impl_certificate)::+),
            $private_key
            $(, $variant)?
        );
    };
    ($($impl_certificate:ident)::+, $private_key:ty $(, $variant:ty)?) => {
        $crate::certificate::individual::certificate_tests!(
            @impl single,
            ($($impl_certificate)::+),
            $private_key
            $(, $variant)?
        );
    };
    (@batchable_test single) => {
        #[test]
        fn test_is_not_batchable() {
            assert!(!TestScheme::is_batchable());
        }
    };
    (@batchable_test batch) => {
        #[test]
        fn test_is_batchable() {
            assert!(TestScheme::is_batchable());
        }
    };
    (@verify_certificates_test single) => {
        /// Each certificate is verified once and gets its own result.
        #[test]
        fn test_verify_certificates_verifies_each_once() {
            let (verified, calls) = run_verify_certificates_with_one_invalid();
            assert_eq!(verified, [true, false, true, true]);
            assert_eq!(calls, 4);
        }
    };
    (@verify_certificates_test batch) => {
        /// A batch with one invalid certificate isolates it.
        #[test]
        fn test_verify_certificates_isolates_invalid() {
            let (verified, calls) = run_verify_certificates_with_one_invalid();
            assert_eq!(verified, [true, false, true, true]);

            // A failed batch is checked again in parts.
            assert!(calls > verified.len());
        }
    };
    (@impl $mode:ident, ($($impl_certificate:ident)::+), $private_key:ty $(, $variant:ty)?) => {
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
            ordered::{BiMap, Quorum as _, Set},
            test_rng,
        };
        use rand_core::CryptoRng;
        use scheme::Scheme;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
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

            crate::$($impl_certificate)::+!(TestSubject, Vec<u8>, N3f1);
        }

        const fn subject() -> TestSubject {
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
            let participants = BiMap::from(
                private_keys
                    .iter()
                    .map($crate::Signer::public_key)
                    .try_collect::<Set<_>>()
                    .unwrap(),
            );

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

            crate::$($impl_certificate)::+!(CountingSubject, Vec<u8>, N3f1);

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

        $crate::certificate::individual::certificate_tests!(@batchable_test $mode);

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
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);

            // Sort signer indices so attestations can be fed in reverse order.
            let mut indexed: Vec<_> = (0..3)
                .map(|i| (schemes[i].me().unwrap().index(), i))
                .collect();
            indexed.sort_by_key(|(idx, _)| *idx);

            // Create attestations in reverse sorted order.
            let attestations = vec![
                schemes[indexed[2].1].sign::<Sha256Digest>(subject()).unwrap(),
                schemes[indexed[1].1].sign::<Sha256Digest>(subject()).unwrap(),
                schemes[indexed[0].1].sign::<Sha256Digest>(subject()).unwrap(),
            ];

            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Verify signers are sorted by signer index.
            let expected: Vec<_> = indexed.iter().map(|(idx, _)| *idx).collect();
            assert_eq!(certificate.signers().iter().collect::<Vec<_>>(), expected);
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
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let quorum = N3f1::quorum(schemes.len()) as usize;

            let attestations = sign_all(&schemes[..quorum]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Valid certificate passes.
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));

            // Corrupted certificate fails.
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

            // The outside member's signature fails verification under any one signer.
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

            // Clones share both assembled and lazily decoded payloads.
            for original in [&certificate, &decoded] {
                let clone = original.clone();
                assert!(core::ptr::eq(original.signers(), clone.signers()));
                assert!(core::ptr::eq(original.signatures(), clone.signatures()));
            }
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
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Artificially truncate to below quorum.
            let mut signers: Vec<Participant> = certificate.signers().iter().collect();
            signers.pop();
            let signers = Signers::new(participants_len.try_into().unwrap(), signers).unwrap();
            let mut signatures = certificate.signatures().to_vec();
            signatures.pop();
            let certificate = Certificate::new(signers, signatures);

            assert!(!verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_verify_certificate_rejects_mismatched_signature_count() {
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Keep the signer bitmap and drop the last signature or append a copy of the first.
            let mut fewer = certificate.signatures().to_vec();
            fewer.pop();
            let mut more = certificate.signatures().to_vec();
            more.push(certificate.signatures()[0].clone());
            for signatures in [fewer, more] {
                let mismatched = Certificate::new(certificate.signers().clone(), signatures);
                assert!(!verifier.verify_certificate::<_, Sha256Digest>(
                    &mut rng,
                    subject(),
                    &mismatched,
                    &Sequential,
                ));
            }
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

            // Replace any one signature of either certificate with its next signature or with the
            // outsider's signature over that message. Every such pair fails verification.
            for corrupt in 0..certificates.len() {
                let outsider = schemes[quorum]
                    .sign::<Sha256Digest>(TestSubject {
                        message: messages[corrupt].clone(),
                    })
                    .unwrap()
                    .signature;
                let count = certificates[corrupt].signatures().len();
                let replacements = (0..count).flat_map(|position| {
                    let next = certificates[corrupt].signatures()[(position + 1) % count].clone();
                    [(position, next), (position, outsider.clone())]
                });
                for (position, replacement) in replacements {
                    let mut corrupted = certificates.clone();
                    let mut signatures = certificates[corrupt].signatures().to_vec();
                    signatures[position] = replacement;
                    corrupted[corrupt] =
                        Certificate::new(certificates[corrupt].signers().clone(), signatures);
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

        /// Verifies four certificates where the second is invalid and returns the verification
        /// outcomes alongside the number of subject message preparations.
        // The counting scheme built inside this helper uses only its signer and verifier
        // constructors.
        #[allow(dead_code)]
        fn run_verify_certificates_with_one_invalid() -> (Vec<bool>, usize) {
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

            crate::$($impl_certificate)::+!(CountingSubject, Vec<u8>, N3f1);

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

            // Verify the batch and record how many subject preparations ran.
            CALLS.store(0, Ordering::Relaxed);
            let verified =
                verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &batch, &Sequential);
            (verified, CALLS.load(Ordering::Relaxed))
        }

        $crate::certificate::individual::certificate_tests!(@verify_certificates_test $mode);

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
            let mut rng = test_rng();
            let (schemes, _) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();
            let participant_count =
                u32::try_from(participants_len).expect("participant count exceeds u32::MAX");

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Well-formed certificate decodes successfully.
            let encoded = certificate.encode();
            let decoded = Certificate::decode_cfg(encoded, &participants_len)
                .expect("decode certificate");
            assert_eq!(decoded, certificate);

            // Certificate with no signers is rejected.
            let empty = Certificate::new(
                Signers::new(participant_count, std::iter::empty::<Participant>())
                    .unwrap(),
                Vec::new(),
            );
            assert!(Certificate::decode_cfg(empty.encode(), &participants_len).is_err());

            // Certificate with mismatched signature count is rejected.
            let signers = Signers::new(
                participant_count,
                [Participant::new(0), Participant::new(1)],
            )
            .unwrap();
            for count in [1, 3] {
                let mismatched =
                    Certificate::new(signers.clone(), certificate.signatures()[..count].to_vec());
                assert!(
                    Certificate::decode_cfg(mismatched.encode(), &participants_len).is_err(),
                    "a certificate with two signers and {count} signatures must not decode"
                );
            }

            // Certificate containing more signers than the participant set is rejected.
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
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Add an unknown signer (out of range).
            let mut signers: Vec<Participant> = certificate.signers().iter().collect();
            signers.push(Participant::from_usize(participants_len));
            let signers =
                Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap();
            let mut signatures = certificate.signatures().to_vec();
            signatures.push(certificate.signatures()[0].clone());
            let certificate = Certificate::new(signers, signatures);

            assert!(!verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_verify_certificate_rejects_invalid_certificate_signers_size() {
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Valid certificate passes.
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));

            // Make the signers bitmap size larger than the participant set.
            let signers: Vec<Participant> = certificate.signers().iter().collect();
            let signers =
                Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap();
            let certificate = Certificate::new(signers, certificate.signatures().to_vec());

            // Certificate verification fails due to the size mismatch.
            assert!(!verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        #[test]
        fn test_verify_certificate_rejects_signers_size_mismatch() {
            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let participants_len = schemes.len();

            let attestations = sign_all(&schemes[..3]);
            let certificate = schemes[0]
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();

            // Make the signers bitmap size larger than the participant set.
            let signers: Vec<Participant> = certificate.signers().iter().collect();
            let signers =
                Signers::new((participants_len + 1).try_into().unwrap(), signers).unwrap();
            let mut signatures = certificate.signatures().to_vec();
            signatures.push(certificate.signatures()[0].clone());
            let certificate = Certificate::new(signers, signatures);

            assert!(!verifier.verify_certificate::<_, Sha256Digest>(
                &mut rng,
                subject(),
                &certificate,
                &Sequential,
            ));
        }

        fn indexed_subject(index: usize) -> TestSubject {
            TestSubject {
                message: Bytes::from(format!("subject {index}")),
            }
        }

        #[test]
        fn test_aggregator_suite() {
            let (schemes, verifier) = setup_signers(&mut test_rng(), 5);
            $crate::certificate::mocks::Suite {
                schemes: &schemes,
                verifier: &verifier,
                subject: indexed_subject,
                unique: false,
            }
            .run();
        }

        /// A malformed listed signature fails its aggregate, whether or not its term is known.
        #[test]
        fn test_aggregate_rejects_malformed_listed_signature() {
            use $crate::certificate::{Aggregator, Item, Term};

            let mut rng = test_rng();
            let (schemes, verifier) = setup_signers(&mut rng, 4);
            let attestations: Vec<_> = schemes
                .iter()
                .enumerate()
                .map(|(i, scheme)| scheme.sign::<Sha256Digest>(indexed_subject(i)).unwrap())
                .collect();
            let mut terms: Vec<Term<'_, TestScheme, Sha256Digest>> = attestations
                .iter()
                .enumerate()
                .map(|(i, attestation)| Term {
                    signer: attestation.signer,
                    subject: indexed_subject(i),
                    known: None,
                })
                .collect();
            let mut aggregate = verifier.aggregate(non_empty![@&attestations]).unwrap();
            let verify = |rng: &mut _,
                          terms: &[Term<'_, TestScheme, Sha256Digest>],
                          aggregate: &<TestScheme as Aggregator>::Aggregate| {
                verifier.verify_aggregates(rng, &[Item::Aggregate { terms, aggregate }], &Sequential)
                    [0]
            };
            assert!(verify(&mut rng, &terms, &aggregate));

            aggregate[1] = $crate::certificate::mocks::malformed::<TestScheme>();
            assert!(!verify(&mut rng, &terms, &aggregate));
            terms[1].known = Some(&attestations[1]);
            assert!(!verify(&mut rng, &terms, &aggregate));
        }
    };
}

#[cfg(any(test, feature = "mocks"))]
#[doc(hidden)]
pub use certificate_tests;

#[test]
fn generic_debug_requires_only_scheme_bounds() {
    fn assert_debug<T: fmt::Debug>() {}

    fn check<P: Array, K: Signer, N: Namespace>() {
        assert_debug::<Generic<P, K, N>>();
    }

    check::<crate::ed25519::PublicKey, crate::ed25519::PrivateKey, Vec<u8>>();
}

// Exercise the shared batch certificate tests over a second BatchVerifier key type.
#[cfg(all(test, feature = "bls12381"))]
mod bls12381_batch_tests {
    type Certificate = super::Certificate<crate::bls12381::Signature>;

    macro_rules! impl_certificate_bls12381_batch {
        ($subject:ty, $namespace:ty, $faults:ty) => {
            $crate::impl_certificate_individual!(
                batch,
                "BLS12-381",
                $subject,
                $namespace,
                $faults,
                $crate::bls12381::PrivateKey
            );
        };
    }
    pub(crate) use impl_certificate_bls12381_batch;

    mod suite {
        crate::certificate::individual::certificate_tests!(
            batch,
            certificate::individual::bls12381_batch_tests::impl_certificate_bls12381_batch,
            crate::bls12381::PrivateKey
        );
    }
}
