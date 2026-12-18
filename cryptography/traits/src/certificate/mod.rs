//! Cryptographic primitives for generating and verifying certificates.
//!
//! This module provides the [`Verifier`], [`Roster`] and [`Scheme`] traits and implementations
//! for producing signatures, validating them (individually or in batches), assembling
//! certificates, and verifying recovered certificates.
//!
//! Each trait extends the one before it, and a consumer asks for the first one that has what it
//! uses:
//!
//! ```text
//!   trait      adds                                   asked for by a consumer that
//!   Verifier   verifies certificates                  stores, serves or checks certificates
//!      ^
//!   Roster     names the participants and the         addresses the participants
//!      ^       holder's own place among them
//!   Scheme     signs, verifies attestations and       votes
//!              assembles certificates
//! ```
//!
//! A verifier that handles several schemes has no signature type of its own. Code that votes
//! requires [`Scheme`] and cannot use such a verifier.

use crate::Digest;
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Codec, CodecFixed, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg,
    Read, ReadExt, Write, types::lazy::Lazy,
};
use commonware_parallel::Strategy;
use commonware_utils::{Array, Faults, Participant, bitmap::BitMap, iter::NonEmpty, ordered::Set};
use core::{
    fmt::Debug,
    hash::Hash,
    num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize},
};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng};
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc, vec::Vec};
use thiserror::Error;

/// The scheme's own place in the participant set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    /// A participant that holds signing material at this index.
    Signer(Participant),
    /// A participant without signing material at this index.
    Member(Participant),
}

impl Membership {
    /// Returns the participant's index.
    pub const fn index(&self) -> Participant {
        match self {
            Self::Signer(index) | Self::Member(index) => *index,
        }
    }

    /// Returns the participant's index if it holds signing material.
    pub const fn signer(&self) -> Option<Participant> {
        match self {
            Self::Signer(index) => Some(*index),
            Self::Member(_) => None,
        }
    }
}

/// A participant's attestation for a certificate.
#[derive(Clone, Debug)]
pub struct Attestation<S: Scheme> {
    /// Index of the signer inside the participant set.
    pub signer: Participant,
    /// Scheme-specific signature or share produced for a given subject.
    pub signature: Lazy<S::Signature>,
}

impl<S: Scheme> PartialEq for Attestation<S> {
    fn eq(&self, other: &Self) -> bool {
        self.signer == other.signer && self.signature == other.signature
    }
}

impl<S: Scheme> Eq for Attestation<S> {}

impl<S: Scheme> Hash for Attestation<S> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.signer.hash(state);
        self.signature.hash(state);
    }
}

impl<S: Scheme> Write for Attestation<S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signer.write(writer);
        self.signature.write(writer);
    }
}

impl<S: Scheme> EncodeSize for Attestation<S> {
    fn encode_size(&self) -> usize {
        self.signer.encode_size() + self.signature.encode_size()
    }
}

impl<S: Scheme> MaxEncodeSize for Attestation<S> {
    const MAX_ENCODE_SIZE: usize = Participant::MAX_ENCODE_SIZE + S::Signature::SIZE;
}

impl<S: Scheme> Read for Attestation<S> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let signer = Participant::read(reader)?;
        let signature = ReadExt::read(reader)?;

        Ok(Self { signer, signature })
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Scheme> arbitrary::Arbitrary<'_> for Attestation<S>
where
    S::Signature: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signer = Participant::arbitrary(u)?;
        let signature = S::Signature::arbitrary(u)?;
        Ok(Self {
            signer,
            signature: signature.into(),
        })
    }
}

/// Result of batch-verifying attestations.
pub struct Verification<S: Scheme> {
    /// Contains the attestations accepted by the scheme.
    pub verified: Vec<Attestation<S>>,
    /// Identifies the participant indices rejected during batch verification.
    pub invalid: Vec<Participant>,
}

impl<S: Scheme> Verification<S> {
    /// Creates a new `Verification` result.
    pub const fn new(verified: Vec<Attestation<S>>, invalid: Vec<Participant>) -> Self {
        Self { verified, invalid }
    }
}

/// Errors returned while assembling attestations into a certificate.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AssemblyError {
    /// Structurally valid attestations do not meet the scheme's quorum.
    #[error("insufficient attestations: expected={0}, found={1}")]
    InsufficientAttestations(u32, u32),
    /// An attestation references an index outside the participant set.
    #[error("unknown signer: {0}")]
    UnknownSigner(Participant),
    /// More than one attestation references the same signer.
    #[error("duplicate signer: {0}")]
    DuplicateSigner(Participant),
    /// An attestation contains a malformed encoded signature.
    #[error("malformed signature from signer: {0}")]
    MalformedSignature(Participant),
    /// The scheme could not recover a certificate from structurally valid attestations.
    #[error("certificate recovery failed")]
    RecoveryFailed,
}

/// Trait for namespace types that can derive themselves from a base namespace.
///
/// This trait is implemented by namespace types to define how they are computed
/// from a base namespace string.
pub trait Namespace: Clone + Send + Sync {
    /// Derive a namespace from the given base.
    fn derive(namespace: &[u8]) -> Self;
}

impl Namespace for Vec<u8> {
    fn derive(namespace: &[u8]) -> Self {
        namespace.to_vec()
    }
}

/// Identifies the subject of a signature or certificate.
pub trait Subject: Clone + Debug + Send + Sync {
    /// Pre-computed namespace(s) for this subject type.
    type Namespace: Namespace;

    /// Get the namespace bytes for this subject instance.
    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8];

    /// Get the message bytes for this subject instance.
    fn message(&self) -> Bytes;
}

/// Cryptographic surface for recovered certificate verification.
///
/// A `Verifier` verifies recovered certificates, but does not expose participant
/// metadata or signing operations.
pub trait Verifier: Clone + Debug + Send + Sync + 'static {
    /// Subject type for certificate verification.
    type Subject<'a, D: Digest>: Subject;

    /// Fault model used to compute certificate quorums.
    type Faults: Faults;

    /// Certificate assembled from a set of attestations.
    type Certificate: Clone + Debug + Eq + Hash + Send + Sync + Codec;

    /// Verifies a certificate that was recovered or received from the network.
    ///
    /// Acceptance authenticates a quorum for `subject` under the scheme's key setup, fault model,
    /// and cryptographic assumptions. It need not authenticate the individual attestations used
    /// to assemble the certificate.
    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest;

    /// Verifies certificates and returns a per-item result.
    ///
    /// The default verifies each certificate once, in order, with [`Self::verify_certificate`].
    /// A verifier with a batch check overrides it with [`bisect`]. A verifier that wraps another
    /// forwards it, so the wrapped verifier decides how a batch is verified.
    fn verify_certificates<'a, R, D>(
        &self,
        rng: &mut R,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        R: CryptoRng,
        D: Digest,
    {
        certificates
            .iter()
            .cloned()
            .map(|(subject, certificate)| {
                self.verify_certificate(rng, subject, certificate, strategy)
            })
            .collect()
    }

    /// Returns an upper bound on the encoded size of a certificate that decodes under
    /// [`Self::certificate_codec_config`] for a verifier over at most `participants` participants.
    fn max_certificate_size(participants: u32) -> usize;

    /// Encoding configuration for bounded-size certificate decoding used in network payloads.
    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg;
}

/// Finds the valid items of a batch with a check that passes only if every item is valid.
///
/// Checks the whole range first. A range that passes is valid. A range that fails is split in
/// halves, left half first, down to single items. Empty input returns an empty result without
/// a call of `all_valid`.
pub fn bisect<T>(items: &[T], mut all_valid: impl FnMut(&[T]) -> bool) -> Vec<bool> {
    let len = items.len();
    let mut valid = vec![false; len];
    if len == 0 {
        return valid;
    }

    // Iterative bisection: try the full range first. If the check passes,
    // mark the entire range valid. If it fails, split in half and retry
    // each half. Singletons that fail remain false.
    //
    //       [0..8) fail
    //      /            \
    //   [0..4) pass   [4..8) fail
    //                /          \
    //            [4..6) pass  [6..8) fail
    //                        /        \
    //                    [6..7) pass  [7..8) fail
    let mut stack = vec![(0, len)];
    while let Some((start, end)) = stack.pop() {
        if all_valid(&items[start..end]) {
            valid[start..end].fill(true);
        } else if end - start > 1 {
            let mid = start + (end - start) / 2;
            stack.push((mid, end));
            stack.push((start, mid));
        }
    }

    valid
}

/// A [`Verifier`] that decodes certificates from trusted local storage with one configuration
/// that needs no instance.
///
/// [`ConstantProvider`] serves this configuration, so its stores stay readable after the
/// committee changes size.
pub trait UnboundedCodec: Verifier {
    /// Encoding configuration that allows unbounded certificate decoding.
    ///
    /// Only use this when decoding data from trusted local storage, it must not be exposed to
    /// adversarial inputs or network payloads.
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg;
}

/// A [`Verifier`] that knows the committee whose certificates it verifies.
///
/// The roster is the ordered set of participants and the holder's own place in it.
pub trait Roster: Verifier {
    /// Name type for participant identity used to order and index the participant set.
    type Name: Array;

    /// Returns the holder's own [`Membership`] in [`Self::participants`], or `None` if it holds
    /// no participant identity.
    fn me(&self) -> Option<Membership>;

    /// Returns the ordered set of participant names.
    fn participants(&self) -> &Set<Self::Name>;
}

/// Cryptographic surface for multi-party certificate schemes.
///
/// A `Scheme` extends [`Roster`] with the signing surface: it produces attestations, validates
/// them (individually or in batches), and assembles certificates. Implementations may override the
/// provided defaults to take advantage of scheme-specific batching strategies.
pub trait Scheme: Roster {
    /// Signature emitted by individual participants.
    type Signature: Clone + Debug + Eq + Hash + Send + Sync + CodecFixed<Cfg = ()>;

    /// Signs a subject. Returns `None` for a verifier, a member without signing material or a
    /// stateful signer that has exhausted its slots.
    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>>;

    /// Verifies a single attestation against the participant material managed by the scheme.
    fn verify_attestation<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest;

    /// Batch-verifies attestations and separates valid attestations from signer indices that failed
    /// verification. Empty input produces an empty result in both sets.
    ///
    /// Callers must not include duplicate attestations from the same signer: duplicates may
    /// produce incorrect results.
    fn verify_attestations<R, D, I>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let mut invalid = BTreeSet::new();

        let verified = attestations.into_iter().filter_map(|attestation| {
            if self.verify_attestation(&mut *rng, subject.clone(), &attestation, strategy) {
                Some(attestation)
            } else {
                invalid.insert(attestation.signer);
                None
            }
        });

        Verification::new(verified.collect(), invalid.into_iter().collect())
    }

    /// Attempts to construct an authenticated certificate from pending and verified attestations.
    ///
    /// `verified` must already be valid for this exact scheme configuration and `subject`.
    /// Signers must be unique across both inputs. Only pending attestations undergo fallback
    /// verification.
    ///
    /// `Ok` authenticates the certificate for `subject`, but does not guarantee that each pending
    /// attestation was individually verified. Callers requiring individual correctness should use
    /// [`Self::verify_attestations`] followed by [`Self::assemble`].
    ///
    /// On failure, `Err` contains the verification results for `pending`. Accepted attestations
    /// can be retained alongside `verified` for subsequent assembly, and may already form a quorum.
    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator,
        J: IntoIterator<Item = &'a Attestation<Self>>;

    /// Assembles a non-empty stream of attestations into a candidate certificate.
    ///
    /// Inputs may be unverified. `Ok` does not authenticate them or the resulting certificate.
    /// Callers using such inputs must call [`Verifier::verify_certificate`] for the intended subject.
    ///
    /// Insufficient input returns [`AssemblyError::InsufficientAttestations`].
    /// A signer-unique quorum already verified for one subject must assemble successfully into a
    /// certificate that verifies for that subject.
    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>>;

    /// Returns whether this instance has signing state that must survive restarts and pruning.
    ///
    /// Clones must share the same state so they cannot spend a slot twice. Wrappers must forward
    /// both `is_stateful` and `recover_signature` to the underlying scheme.
    fn is_stateful(&self) -> bool {
        false
    }

    /// Returns the slot of a local signature and advances the signer past it. Repeated or
    /// out-of-order signatures must never move the signer backwards. Stateless instances return
    /// `None`.
    fn recover_signature(&self, _signature: &Self::Signature) -> Option<u64> {
        None
    }

    /// Returns whether per-participant fault evidence can be safely exposed.
    ///
    /// Schemes where individual signatures can be safely reported as fault evidence should
    /// return `true`.
    fn is_attributable() -> bool;

    /// Returns whether callers should defer the verification of votes until several signatures
    /// are available.
    ///
    /// A scheme that verifies a batch of votes faster than one by one returns `true`, including
    /// any individual scheme declared with batch verification (such as Ed25519). A scheme
    /// that verifies signatures one by one (such as `secp256r1`) returns `false`, and its votes
    /// are verified as they arrive.
    fn is_batchable() -> bool;
}

/// Verifies pending attestations before assembling them with verified attestations.
///
/// Inputs must satisfy [`Scheme::optimistic_assemble`]'s requirements.
/// Rejected attestations return `Err` even if the remaining attestations could certify,
/// preserving fault evidence for the caller. Assembly failure also returns the pending results.
pub fn verify_then_assemble<'a, S, R, D, I, J>(
    scheme: &S,
    rng: &mut R,
    subject: S::Subject<'_, D>,
    pending: I,
    verified: J,
    strategy: &impl Strategy,
) -> Result<S::Certificate, Verification<S>>
where
    S: Scheme,
    R: CryptoRng,
    D: Digest,
    I: IntoIterator<Item = Attestation<S>>,
    J: IntoIterator<Item = &'a Attestation<S>>,
{
    // Empty input already has a known verification result. Preserve rejected signer
    // evidence for non-empty input even when the accepted attestations could certify.
    let result = NonEmpty::try_new(pending.into_iter()).map_or_else(
        || Verification::new(Vec::new(), Vec::new()),
        |pending| scheme.verify_attestations::<_, D, _>(rng, subject, pending, strategy),
    );
    if !result.invalid.is_empty() {
        return Err(result);
    }

    // A verified quorum needs no further authentication. Keep the pending results
    // available if assembly fails.
    let Some(attestations) = NonEmpty::try_new(
        result
            .verified
            .iter()
            .cloned()
            .chain(verified.into_iter().cloned()),
    ) else {
        return Err(result);
    };

    scheme.assemble(attestations, strategy).map_err(|_| result)
}

/// Authenticates a candidate certificate first, verifying pending attestations only on failure.
///
/// Implements [`Scheme::optimistic_assemble`]'s input and result contract. A quorum consisting
/// entirely of verified attestations is assembled without another certificate check.
pub fn optimistic_assemble<'a, S, R, D, I, J>(
    scheme: &S,
    rng: &mut R,
    subject: S::Subject<'_, D>,
    pending: I,
    verified: J,
    strategy: &impl Strategy,
) -> Result<S::Certificate, Verification<S>>
where
    S: Scheme,
    R: CryptoRng,
    D: Digest,
    I: IntoIterator<Item = Attestation<S>>,
    I::IntoIter: ExactSizeIterator,
    J: IntoIterator<Item = &'a Attestation<S>>,
{
    let pending = pending.into_iter();
    let verified = verified.into_iter();

    // A verified-only quorum needs no further authentication.
    if pending.len() == 0 {
        return verify_then_assemble::<_, _, D, _, _>(
            scheme, rng, subject, pending, verified, strategy,
        );
    }

    // Decode through the strategy before cloning so assembly and fallback reuse
    // the decoded values.
    let mut pending = strategy.map_collect_vec(pending, |attestation| {
        let _ = attestation.signature.get();
        attestation
    });
    let attestations = pending.iter().cloned().chain(verified.cloned());
    if let Some(attestations) = NonEmpty::try_new(attestations)
        && let Ok(certificate) = scheme.assemble(attestations, strategy)
        && scheme.verify_certificate::<_, D>(rng, subject.clone(), &certificate, strategy)
    {
        return Ok(certificate);
    }

    // A single pending attestation is the leaf of the fallback search.
    if pending.len() == 1 {
        return Err(scheme.verify_attestations::<_, D, _>(rng, subject, pending, strategy));
    }

    // Each half needs ordinary verification, including every signed component
    // of schemes with more than one signature per attestation. Independent RNGs
    // allow both halves to run concurrently without sharing the caller's RNG.
    let rest = pending.split_off(pending.len().div_ceil(2));
    let mut first_rng = ChaCha20Rng::from_rng(&mut *rng);
    let mut rest_rng = ChaCha20Rng::from_rng(rng);
    let first_subject = subject.clone();
    let (mut result, rest) = strategy.join(
        || scheme.verify_attestations::<_, D, _>(&mut first_rng, first_subject, pending, strategy),
        || scheme.verify_attestations::<_, D, _>(&mut rest_rng, subject, rest, strategy),
    );
    result.verified.extend(rest.verified);
    result.invalid.extend(rest.invalid);
    Err(result)
}

/// A handle returned by a [`Provider`] for one scope.
///
/// It always verifies the certificates of the scope. It gives out the value it holds only when
/// the scope was built with [`Scoped::full`]:
///
/// ```text
///   built with          verifies certificates   into_full(), as_full()
///   Scoped::verifier    yes                     None
///   Scoped::full        yes                     the value, with its Roster and all else it implements
/// ```
///
/// A verify-only scope hides its value because the value may belong to another scope. A fixed
/// group key verifies the certificates of every scope, but its participants are those of one.
/// So a scope is never a [`Roster`] itself.
#[derive(Clone, Debug)]
pub struct Scoped<S: Verifier> {
    verifier: Arc<S>,
    full: bool,
}

impl<S: Verifier> Scoped<S> {
    /// Builds a verify-only scope.
    pub const fn verifier(verifier: Arc<S>) -> Self {
        Self {
            verifier,
            full: false,
        }
    }

    /// Builds a full scope, which also gives out `verifier`.
    pub const fn full(verifier: Arc<S>) -> Self {
        Self {
            verifier,
            full: true,
        }
    }

    /// Returns the value the scope holds, or `None` for a verify-only scope.
    pub fn into_full(self) -> Option<Arc<S>> {
        self.full.then_some(self.verifier)
    }

    /// Borrows the value the scope holds, or returns `None` for a verify-only scope.
    pub fn as_full(&self) -> Option<&S> {
        self.full.then_some(&*self.verifier)
    }
}

impl<S: Verifier> Verifier for Scoped<S> {
    type Subject<'a, D: Digest> = S::Subject<'a, D>;
    type Faults = S::Faults;
    type Certificate = S::Certificate;

    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        self.verifier
            .verify_certificate(rng, subject, certificate, strategy)
    }

    fn verify_certificates<'a, R, D>(
        &self,
        rng: &mut R,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        R: CryptoRng,
        D: Digest,
    {
        self.verifier
            .verify_certificates(rng, certificates, strategy)
    }

    fn max_certificate_size(participants: u32) -> usize {
        S::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.verifier.certificate_codec_config()
    }
}

impl<S: UnboundedCodec> UnboundedCodec for Scoped<S> {
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        S::certificate_codec_config_unbounded()
    }
}

/// Supplies the verifier of certificates for a given scope.
///
/// This trait uses an associated `Scope` type, allowing implementations to work
/// with any scope representation (e.g., epoch numbers, block heights, etc.).
pub trait Provider: Clone + Send + Sync + 'static {
    /// The scope type used to look up verifiers.
    type Scope: Clone + Send + Sync + 'static;
    /// The type to provide. A consumer bounds it by what it uses: [`Verifier`] alone,
    /// [`Roster`], or [`Scheme`] if it signs.
    type Verifier: Verifier;

    /// Return a [`Scoped`] for `scope` capable of verifying certificates produced under it.
    ///
    /// A verifier that can verify certificates from any scope without scope-specific state should
    /// return a verify-only [`Scoped`] (via [`Scoped::verifier`]) for every scope. A fixed group
    /// public key that survives committee rotation is one such case. A verifier that needs
    /// scope-specific verification state should return `None` once that state is unavailable.
    fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Verifier>>;

    /// Return the value that belongs to `scope` itself, if available. Its roster is that of the
    /// scope, and it signs for the scope if it is a [`Scheme`].
    ///
    /// The default returns it only when [`Provider::scoped`] yields a full scope, so a
    /// verify-only scope produces `None`. Override this when the value is available even for
    /// scopes that [`Provider::scoped`] serves with a verify-only result.
    fn verifier(&self, scope: Self::Scope) -> Option<Arc<Self::Verifier>> {
        self.scoped(scope).and_then(Scoped::into_full)
    }

    /// Encoding configuration to decode certificates of every scope from trusted local storage.
    ///
    /// Only use this when decoding data from trusted local storage, it must not be exposed to
    /// adversarial inputs or network payloads.
    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg;
}

/// Bitmap wrapper that tracks which participants signed a certificate.
///
/// Internally, it stores bits in 1-byte chunks for compact encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signers {
    bitmap: BitMap<1>,
}

impl Signers {
    /// Returns the largest encoded size of a signer bitmap over at most `participants`
    /// participants.
    pub fn max_encode_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
    }

    /// Builds [`Signers`] from an iterator of signer indices.
    ///
    /// Indices need not be sorted: some signing schemes aggregate commutatively, so ordering
    /// is left to the caller.
    pub fn new(
        participants: u32,
        signers: impl IntoIterator<Item = Participant>,
    ) -> Result<Self, AssemblyError> {
        let mut bitmap = BitMap::zeroes(u64::from(participants));
        for signer in signers.into_iter() {
            let index = u64::from(signer.get());
            if index >= bitmap.len() {
                return Err(AssemblyError::UnknownSigner(signer));
            }
            if bitmap.get(index) {
                return Err(AssemblyError::DuplicateSigner(signer));
            }
            bitmap.set(index, true);
        }

        Ok(Self { bitmap })
    }

    /// Requires at least `required` signers in an already validated set.
    pub fn require(self, required: u32) -> Result<Self, AssemblyError> {
        let found = u32::try_from(self.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }

        Ok(self)
    }

    /// Returns the length of the bitmap (the size of the participant set).
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(&self) -> usize {
        self.bitmap.len() as usize
    }

    /// Returns how many participants are marked as signers.
    pub fn count(&self) -> usize {
        self.bitmap.count_ones() as usize
    }

    /// Iterates over signer indices in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = Participant> + '_ {
        self.bitmap
            .ones_iter()
            .map(|index| Participant::from_usize(index as usize))
    }
}

/// Bounds on the signer indices and number of attestations accepted by a roster.
pub trait SignerSet {
    /// Number of indices in the roster and minimum number of distinct signers.
    fn signer_bounds(&self) -> (u32, u32);
}

impl<P> SignerSet for Set<P> {
    fn signer_bounds(&self) -> (u32, u32) {
        (
            u32::try_from(self.len()).expect("participant count exceeds u32::MAX"),
            0,
        )
    }
}

/// Checks each signer index before applying the roster's threshold.
impl<R: SignerSet, I: IntoIterator<Item = Participant>> TryFrom<(&R, I)> for Signers {
    type Error = AssemblyError;

    fn try_from((roster, signers): (&R, I)) -> Result<Self, Self::Error> {
        let (total, required) = roster.signer_bounds();
        Self::new(total, signers)?.require(required)
    }
}

impl Write for Signers {
    fn write(&self, writer: &mut impl BufMut) {
        self.bitmap.write(writer);
    }
}

impl EncodeSize for Signers {
    fn encode_size(&self) -> usize {
        self.bitmap.encode_size()
    }
}

impl Read for Signers {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let bitmap = BitMap::read_cfg(reader, &(..=*max_participants as u64).into())?;
        // The participant count is treated as an upper bound for decoding flexibility, e.g. one
        // might use `Provider::certificate_codec_config_unbounded` for decoding certificates from
        // local storage.
        //
        // Exact length validation **must** be enforced at verification time by the signing schemes
        // against the actual participant set size.
        Ok(Self { bitmap })
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for Signers {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let participants = u.arbitrary_len::<u8>()? % 10;
        let signer_count = u.arbitrary_len::<u8>()?.min(participants);
        let signers = (0..u32::try_from(signer_count).expect("signer count exceeds u32::MAX"))
            .map(Participant::new)
            .collect::<Vec<_>>();
        Ok(Self::new(participants.try_into().unwrap(), signers)
            .expect("indices are unique and in range"))
    }
}

/// A provider that always returns the same value regardless of scope.
#[derive(Clone, Debug)]
pub struct ConstantProvider<S: Verifier, Sc = ()> {
    verifier: Arc<S>,
    _scope: core::marker::PhantomData<Sc>,
}

impl<S: Verifier, Sc> ConstantProvider<S, Sc> {
    /// Creates a new provider that always returns the given value.
    pub fn new(verifier: S) -> Self {
        Self {
            verifier: Arc::new(verifier),
            _scope: core::marker::PhantomData,
        }
    }
}

impl<S: UnboundedCodec, Sc: Clone + Send + Sync + 'static> crate::certificate::Provider
    for ConstantProvider<S, Sc>
{
    type Scope = Sc;
    type Verifier = S;

    fn scoped(&self, _: Sc) -> Option<Scoped<S>> {
        Some(Scoped::full(self.verifier.clone()))
    }

    /// Returns [`UnboundedCodec::certificate_codec_config_unbounded`] of the value, so storage
    /// written under a larger committee stays readable.
    ///
    /// Deployments whose scheme changes across scopes over reused storage must use a scope-aware
    /// [`Provider`] instead.
    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
        S::certificate_codec_config_unbounded()
    }
}

/// Derives a certificate codec configuration for a specific `Scope`.
///
/// A configuration that does not depend on the scope returns itself. That holds for `()`, the
/// unsigned integers and their non-zero forms, and [`RangeCfg`], which together with tuples are
/// the configurations the types of `commonware-codec` read with. A tuple resolves each of its
/// elements. Indexed configurations resolve `scope` to the active era's configuration.
///
/// ```text
///   configuration                  for_scope(scope)
///   (), usize, RangeCfg<T>, ...    itself
///   (A, B)                         (A.for_scope(scope), B.for_scope(scope))
///   indexed Config                 the configuration of the era of scope
/// ```
pub trait ScopeCfg<Scope>: Clone + Send + Sync + 'static {
    /// Returns the certificate codec configuration for `scope`.
    fn for_scope(&self, scope: Scope) -> Result<Self, CodecError>;
}

impl<Scope> ScopeCfg<Scope> for () {
    fn for_scope(&self, _scope: Scope) -> Result<Self, CodecError> {
        Ok(())
    }
}

/// Implements [`ScopeCfg`] for configurations that are a plain limit.
macro_rules! impl_scope_cfg_identity {
    ($($cfg:ty),+ $(,)?) => {
        $(
            impl<Scope> ScopeCfg<Scope> for $cfg {
                fn for_scope(&self, _scope: Scope) -> Result<Self, CodecError> {
                    Ok(*self)
                }
            }
        )+
    };
}

impl_scope_cfg_identity!(
    u8,
    u16,
    u32,
    u64,
    usize,
    NonZeroU8,
    NonZeroU16,
    NonZeroU32,
    NonZeroU64,
    NonZeroUsize,
);

impl<Scope, T> ScopeCfg<Scope> for RangeCfg<T>
where
    T: Copy + PartialOrd + Send + Sync + 'static,
{
    fn for_scope(&self, _scope: Scope) -> Result<Self, CodecError> {
        Ok(*self)
    }
}

/// Implements [`ScopeCfg`] for a tuple of configurations, as `commonware-codec` composes them.
macro_rules! impl_scope_cfg_for_tuple {
    ($($cfg:ident),*) => {
        impl<Scope: Clone, $($cfg: ScopeCfg<Scope>,)* Last: ScopeCfg<Scope>> ScopeCfg<Scope>
            for ($($cfg,)* Last,)
        {
            fn for_scope(&self, scope: Scope) -> Result<Self, CodecError> {
                #[allow(non_snake_case)]
                let ($($cfg,)* last,) = self;
                Ok(($($cfg.for_scope(scope.clone())?,)* last.for_scope(scope)?,))
            }
        }
    };
}

impl_scope_cfg_for_tuple!();
impl_scope_cfg_for_tuple!(A);
impl_scope_cfg_for_tuple!(A, B);
impl_scope_cfg_for_tuple!(A, B, C);
impl_scope_cfg_for_tuple!(A, B, C, D);
impl_scope_cfg_for_tuple!(A, B, C, D, E);
impl_scope_cfg_for_tuple!(A, B, C, D, E, F);
impl_scope_cfg_for_tuple!(A, B, C, D, E, F, G);
impl_scope_cfg_for_tuple!(A, B, C, D, E, F, G, H);
impl_scope_cfg_for_tuple!(A, B, C, D, E, F, G, H, I);
impl_scope_cfg_for_tuple!(A, B, C, D, E, F, G, H, I, J);
impl_scope_cfg_for_tuple!(A, B, C, D, E, F, G, H, I, J, K);

pub mod individual;

/// Re-exports used by the certificate macros so invoking crates need no extra imports.
#[doc(hidden)]
pub mod __private {
    #[cfg(not(feature = "std"))]
    pub use alloc::vec::Vec;
    pub use commonware_codec::Read;
    pub use commonware_parallel::Strategy;
    pub use commonware_utils::{
        Array, Participant,
        iter::NonEmpty,
        ordered::{BiMap, Quorum, Set},
    };
    pub use rand_core::CryptoRng;
    #[cfg(feature = "std")]
    pub use std::vec::Vec;
}
