//! Cryptographic primitives for generating and verifying certificates.
//!
//! Choose a signing trait by how the protocol recovers after a restart.
//!
//! ```text
//! Verifier      checks certificates
//!    |
//! Roster        identifies participants
//!    |
//! Attester      checks attestations and assembles certificates
//!    |
//!    +-- Signer          signs without journal replay
//!    +-- StatefulSigner  signs with journal replay
//!    +-- Bundler         combines attestations across subjects
//! ```
//!
//! Require [`Signer`] if the protocol cannot replay local signatures. A protocol with
//! replay can use any [`StatefulSigner`], including every [`Signer`]. Either can also
//! implement [`Bundler`].
//!
//! # Pluggable Cryptography
//!
//! Certificates are generic over the signing scheme, allowing users to choose
//! the scheme best suited for their requirements:
//!
//! - [`ed25519`]: Attributable signatures with batch verification. HSM-friendly, no trusted
//!   setup required, and widely supported. Certificates contain individual signatures from each
//!   signer.
//!
//! - `secp256r1`: Attributable signatures with individual verification. HSM-friendly, no trusted
//!   setup required, and widely supported by hardware security modules. Unlike ed25519, does not
//!   benefit from batch verification. Certificates contain individual signatures from each signer.
#![cfg_attr(
    feature = "bls12381",
    doc = "
- [`bls12381_multisig`]: Attributable signatures with aggregated verification. Signatures
  can be aggregated into a single multi-signature for compact certificates while preserving
  attribution (signer indices are stored alongside the aggregated signature). Callers must verify
  a proof of possession for every BLS signing key before constructing the scheme.

- [`bls12381_threshold`]: Non-attributable threshold signatures. Produces succinct
  certificates that are constant-size regardless of committee size. Requires a trusted
  setup (distributed key generation) and cannot attribute signatures to individual signers.
"
)]
//! # Attributable Schemes and Fault Evidence
//!
//! Signing schemes differ in whether per-participant activities can be used as evidence of
//! either liveness or of committing a fault:
//!
//! - **Attributable Schemes**: Individual signatures can be presented to some third party as
//!   evidence of either liveness or of committing a fault. Certificates contain signer indices
//!   alongside individual signatures, enabling secure per-participant activity tracking and
//!   conflict detection.
//!
//! - **Non-Attributable Schemes**: Individual signatures cannot be presented to some third party
//!   as evidence because they can be forged after collecting a quorum of partial signatures.
//!   Authenticated peer connections allow this evidence to be used locally, but not by an external
//!   observer.
//!
//! [`Attester::is_attributable()`] tells callers whether a third party can verify the evidence.
//!
//! # Bundling Attestations
//!
//! A certificate shows that a quorum signed the same subject. [`Bundler`] combines
//! attestations from distinct signers even when they signed different subjects.
//!
//! # Names vs Signing Keys
//!
//! A participant has a name and a signing key. The name gives the participant its position in
//! the ordered participant set, and a certificate refers to its signers by that position. The
//! signing key produces and verifies signatures and certificates. A name is any fixed-size value
//! ([`Roster::Name`]). Whether it is also a key, and what that key is used for, is up to the
//! network. See [`crate::impl_certificate_ed25519!`] for examples with shared and separate
//! identity and signing keys.
//!
#![cfg_attr(
    feature = "bls12381",
    doc = "Some cryptographic schemes are only performant when used in batch verification (like
[`bls12381_multisig`]) and/or are refreshed frequently (like [`bls12381_threshold`])."
)]

use crate::Digest;
#[cfg(feature = "bls12381")]
pub use crate::bls12381::certificate::{
    multisig as bls12381_multisig, threshold as bls12381_threshold,
};
pub use crate::ed25519::certificate as ed25519;
#[commonware_macros::stability(ALPHA)]
pub use crate::secp256r1::certificate as secp256r1;
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Codec, CodecShared, EncodeSize, Error as CodecError, MaxEncodeSize, RangeCfg, Read,
    ReadExt, ReadSize, Write, types::lazy::Lazy, varint::UInt,
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Array, Faults, Participant, Widen, bitmap::BitMap, iter::NonEmpty, ordered::Set,
};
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
pub struct Attestation<S: Attester> {
    /// Index of the signer inside the participant set.
    pub signer: Participant,
    /// Scheme-specific signature or share produced for a given subject.
    pub signature: Lazy<S::Signature>,
}

impl<S: Attester> PartialEq for Attestation<S> {
    fn eq(&self, other: &Self) -> bool {
        self.signer == other.signer && self.signature == other.signature
    }
}

impl<S: Attester> Eq for Attestation<S> {}

impl<S: Attester> Hash for Attestation<S> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.signer.hash(state);
        self.signature.hash(state);
    }
}

impl<S: Attester> Write for Attestation<S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signer.write(writer);
        self.signature.write(writer);
    }
}

impl<S: Attester> EncodeSize for Attestation<S> {
    fn encode_size(&self) -> usize {
        self.signer.encode_size() + self.signature.encode_size()
    }
}

impl<S: Attester> MaxEncodeSize for Attestation<S> {
    const MAX_ENCODE_SIZE: usize = Participant::MAX_ENCODE_SIZE + S::Signature::MAX_ENCODE_SIZE;
}

impl<S: Attester> Read for Attestation<S> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let signer = Participant::read(reader)?;
        let signature = Lazy::read(reader)?;

        Ok(Self { signer, signature })
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Attester> arbitrary::Arbitrary<'_> for Attestation<S>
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
pub struct Verification<S: Attester> {
    /// Contains the attestations accepted by the scheme.
    pub verified: Vec<Attestation<S>>,
    /// Identifies the participant indices rejected during batch verification.
    pub invalid: Vec<Participant>,
}

impl<S: Attester> Verification<S> {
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

    /// Returns whether judging `certificate` needs public material this verifier lacks.
    ///
    /// Ask before verifying, since the material can arrive meanwhile. If the attempt then fails,
    /// do not blame the supplier. Return `false` if the certificate is invalid whatever the
    /// missing material holds. A verifier that wraps another forwards it.
    #[commonware_macros::stability(ALPHA)]
    fn lacks_evidence(&self, _certificate: &Self::Certificate) -> bool {
        false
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

/// Verifies individual attestations and assembles them into certificates.
///
/// Use [`Signer`] or [`StatefulSigner`] to sign and [`Bundler`] to combine
/// attestations for different subjects.
pub trait Attester: Roster {
    /// Signature emitted by individual participants.
    type Signature: Clone + Debug + Eq + Hash + CodecShared<Cfg = ()> + MaxEncodeSize + ReadSize;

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

    /// Whether verification can require additional authenticated public material
    /// after the committee is configured. Live consumers must resolve it before
    /// attributing a failed verification to a peer. Wrappers must forward this
    /// property even when the local instance only verifies.
    #[commonware_macros::stability(ALPHA)]
    fn requires_external_evidence() -> bool {
        false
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
    /// any individual scheme declared with batch verification (such as [`ed25519`]). A scheme
    /// that verifies signatures one by one (such as `secp256r1`) returns `false`, and its votes
    /// are verified as they arrive.
    fn is_batchable() -> bool;

    /// Returns whether [`Self::shrink`] could improve `certificate`, either by replacing
    /// lower-priority signatures or by dropping signers beyond quorum.
    ///
    /// Schemes with a single kind of signature or a fixed-size certificate return `false`.
    fn is_shrinkable<D: Digest>(
        &self,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
    ) -> bool;

    /// Replaces lower-priority signatures in `certificate` with preferred attestations from
    /// `pending` and `verified`, and drops signers beyond quorum.
    ///
    /// Each scheme defines its own preference, such as one-time signatures over larger stateless
    /// ones. Schemes that do not shrink certificates return `(certificate, Vec::new())`.
    ///
    /// ```text
    ///   verified certificate
    ///        |
    ///        v  add preferred votes from verified
    ///   enough preferred votes for quorum?
    ///        |-- yes -> trim to quorum, skip pending
    ///        +-- no  -> verify preferred candidates in pending
    ///                     |-- invalid -> report the signer
    ///                     +-- valid   -> replace a lower-priority signature
    ///        |
    ///        v
    ///   (certificate, invalid pending signers)
    /// ```
    ///
    /// `certificate` and `verified` must already be valid for `subject`. Signers must be unique
    /// across `pending` and `verified`.
    ///
    /// Returns the certificate and the `pending` signers whose attestations failed verification.
    /// Attestations that cannot improve `certificate` may be left unchecked.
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
        J: IntoIterator<Item = &'a Attestation<Self>>;
}

/// Signs without requiring the caller to replay local signatures after a restart.
///
/// Protocols that do not restore signing state must use this bound, even when
/// they also require [`Bundler`].
pub trait Signer: Attester {
    /// Signs a subject. Returns `None` if there is no signing key available.
    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>>;
}

/// Signs for a protocol that restores signing state from its own journal.
///
/// Apply each local signature when appending it to the journal. Make the vote durable
/// before releasing it. On restart, apply all retained signatures before signing again.
/// The blanket implementation for [`Signer`] skips decoding during replay.
///
/// A signer that also bundles votes can still require recovery.
///
/// ```compile_fail,E0277
/// use commonware_cryptography::certificate::{Bundler, Signer, StatefulSigner};
///
/// fn without_replay<S: Signer>(_: &S) {}
///
/// fn with_replay<S: StatefulSigner + Bundler>(signer: &S) {
///     without_replay(signer);
/// }
/// ```
pub trait StatefulSigner: Attester {
    /// Signs using the caller's last finalized position. Pass zero if it is unknown.
    ///
    /// The position is advisory, and verification does not depend on it. Wrappers must forward it
    /// to the signer.
    fn sign_after<D: Digest>(
        &self,
        subject: Self::Subject<'_, D>,
        finalized: u64,
    ) -> Option<Attestation<Self>>;

    /// Applies a local signature to the signing state shared by all clones.
    /// Repeated or out-of-order replay must never undo earlier updates.
    ///
    /// Returns an optional recovery sequence number. Retain the signature
    /// with the highest sequence number until a higher one is durable.
    /// Returning `None` leaves any existing retention requirement unchanged.
    ///
    /// Wrappers must forward this call to the signer.
    ///
    /// # Panics
    ///
    /// A signer that needs the signature must stop if it cannot decode it.
    fn apply_signature(&self, signature: &Lazy<Self::Signature>) -> Option<u64>;
}

impl<S: Signer> StatefulSigner for S {
    fn sign_after<D: Digest>(
        &self,
        subject: Self::Subject<'_, D>,
        _finalized: u64,
    ) -> Option<Attestation<Self>> {
        self.sign::<D>(subject)
    }

    fn apply_signature(&self, _signature: &Lazy<Self::Signature>) -> Option<u64> {
        None
    }
}

/// Verifies pending attestations before assembling them with verified attestations.
///
/// Inputs must meet the requirements of [`Attester::optimistic_assemble`]. If any pending
/// attestation fails, `Err` preserves fault evidence even when the rest form a quorum.
/// Assembly failure also returns the pending verification results.
pub fn verify_then_assemble<'a, S, R, D, I, J>(
    scheme: &S,
    rng: &mut R,
    subject: S::Subject<'_, D>,
    pending: I,
    verified: J,
    strategy: &impl Strategy,
) -> Result<S::Certificate, Verification<S>>
where
    S: Attester,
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
/// Follows the contract of [`Attester::optimistic_assemble`]. If all inputs are already
/// verified, assembly skips the certificate check.
pub fn optimistic_assemble<'a, S, R, D, I, J>(
    scheme: &S,
    rng: &mut R,
    subject: S::Subject<'_, D>,
    pending: I,
    verified: J,
    strategy: &impl Strategy,
) -> Result<S::Certificate, Verification<S>>
where
    S: Attester,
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

/// A signer and the subject it attested to in a bundle.
///
/// `known` may carry an attestation that the caller already verified for this exact scheme
/// configuration (derived namespace and participant-to-key mapping), `signer`, and `subject`.
/// A different signer or an undecodable known signature invalidates the claim.
#[derive(Clone, Debug)]
pub struct Term<'a, S: Attester, D: Digest> {
    /// Index of the signer inside the participant set.
    pub signer: Participant,
    /// Subject the signer attested to.
    pub subject: S::Subject<'a, D>,
    /// An attestation that the caller already verified for this exact scheme configuration
    /// (derived namespace and participant-to-key mapping), `signer`, and `subject`.
    pub known: Option<&'a Attestation<S>>,
}

/// An attestation or bundle to verify with [`Bundler::verify_claims`].
#[derive(Clone, Debug)]
pub enum Claim<'i, 'a, S: Bundler, D: Digest> {
    /// A standalone attestation. Its signature is always checked.
    Attestation {
        /// Subject the attestation is for.
        subject: S::Subject<'a, D>,
        /// Attestation to verify.
        attestation: &'i Attestation<S>,
    },
    /// A bundle over one or more terms.
    Bundle {
        /// Terms of the bundle, in the order it was built.
        terms: &'i [Term<'a, S, D>],
        /// Bundle to verify.
        bundle: &'i S::Bundle,
    },
}

/// An [`Attester`] that bundles attestations from distinct signers across subjects.
///
/// Bundling requires no signing key. A caller that also signs must separately
/// require [`Signer`] or [`StatefulSigner`].
///
/// A certificate authenticates a quorum over one subject. A bundle can cover several
/// subjects, with one term per distinct signer. Callers supply the terms in assembly order
/// and check the quorum and structure their protocol requires.
///
/// # Signer Attribution
///
/// Under the scheme's key registration assumptions, a bundle binds each honest
/// signer to its subject. Schemes that list signatures authenticate each listed
/// signature individually. Other schemes may authenticate only the bundle as a whole.
/// Callers that need evidence of individual participation must retain and verify
/// the corresponding attestation.
///
/// # Known Attestations
///
/// A [`Term`] may carry an attestation the caller already verified for this exact scheme
/// configuration (derived namespace and participant-to-key mapping), signer, and subject.
/// A claim is invalid if a known attestation names another signer or its signature
/// fails to decode.
///
/// For schemes that list signatures, equal signatures must verify identically for
/// the same key and subject. These schemes skip verification when the listed
/// signature equals the known one and verify any other signature.
///
/// Verify each input independently before reusing it as [`Term::known`]. The verdict
/// must be the same for every subset of verified inputs.
///
/// # Example
///
/// ```rust
/// use bytes::Bytes;
/// use commonware_cryptography::{
///     Signer as _,
///     certificate::{Attester as _, Bundler as _, Signer as _, Subject, Term},
///     ed25519, impl_certificate_ed25519,
///     sha256::Digest,
/// };
/// use commonware_math::algebra::Random;
/// use commonware_parallel::Sequential;
/// use commonware_utils::{N3f1, TryCollect as _, non_empty, ordered::Set, test_rng};
///
/// /// A vote for a numbered proposal.
/// #[derive(Clone, Debug)]
/// pub struct Vote(u64);
///
/// impl Subject for Vote {
///     type Namespace = Vec<u8>;
///
///     fn namespace<'a>(&self, derived: &'a Vec<u8>) -> &'a [u8] {
///         derived
///     }
///
///     fn message(&self) -> Bytes {
///         Bytes::copy_from_slice(&self.0.to_be_bytes())
///     }
/// }
///
/// impl_certificate_ed25519!(Vote, Vec<u8>, N3f1);
///
/// let mut rng = test_rng();
/// let keys: Vec<_> = (0..3).map(|_| ed25519::PrivateKey::random(&mut rng)).collect();
/// let participants: Set<_> = keys.iter().map(|key| key.public_key()).try_collect().unwrap();
/// let participants = commonware_utils::ordered::BiMap::from(participants);
/// let schemes: Vec<_> = keys
///     .into_iter()
///     .map(|key| Scheme::signer(b"votes", participants.clone(), key).unwrap())
///     .collect();
///
/// // Each signer votes for a different proposal, and one bundle carries every vote.
/// let votes: Vec<_> = schemes
///     .iter()
///     .zip(0..)
///     .map(|(scheme, proposal)| scheme.sign::<Digest>(Vote(proposal)).unwrap())
///     .collect();
/// let bundle = schemes[0].bundle(non_empty![@&votes]).unwrap();
///
/// // The verifier checked the first vote before receiving the bundle.
/// let verifier = Scheme::verifier(b"votes", participants);
/// assert!(verifier.verify_attestation::<_, Digest>(&mut rng, Vote(0), &votes[0], &Sequential));
///
/// // Rebuild every term, including the one whose signature can be reused.
/// let terms: Vec<Term<'_, Scheme<ed25519::PublicKey>, Digest>> = votes
///     .iter()
///     .zip(0..)
///     .map(|(vote, proposal)| Term {
///         signer: vote.signer,
///         subject: Vote(proposal),
///         known: (proposal == 0).then_some(vote),
///     })
///     .collect();
/// assert!(verifier.verify_bundle(&mut rng, &terms, &bundle, &Sequential));
/// ```
pub trait Bundler: Attester {
    /// The value verified against an ordered list of terms.
    type Bundle: Clone + Debug + Eq + Hash + Send + Sync + Codec;

    /// Combines a non-empty stream of attestations in term order.
    ///
    /// Inputs may be unverified. Call [`Self::verify_bundle`] to authenticate the result. Returns
    /// [`AssemblyError::UnknownSigner`], [`AssemblyError::DuplicateSigner`], or
    /// [`AssemblyError::MalformedSignature`] for the first attestation that violates the
    /// corresponding requirement.
    fn bundle<'a, I>(&self, attestations: NonEmpty<I>) -> Result<Self::Bundle, AssemblyError>
    where
        I: Iterator<Item = &'a Attestation<Self>>;

    /// Verifies a bundle against its terms in assembly order.
    ///
    /// The terms must name at least one participant and each participant at most once.
    /// The caller must have independently verified each [`Term::known`] for its signer
    /// and subject under this scheme's keys and namespace.
    fn verify_bundle<R, D>(
        &self,
        rng: &mut R,
        terms: &[Term<'_, Self, D>],
        bundle: &Self::Bundle,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest;

    /// Verifies attestations and bundles, returning one verdict per claim in input order.
    ///
    /// Each verdict must match the result of verifying that claim individually with
    /// `verify_attestation` or `verify_bundle`. A bundle counts as one claim.
    fn verify_claims<R, D>(
        &self,
        rng: &mut R,
        claims: &[Claim<'_, '_, Self, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        R: CryptoRng,
        D: Digest,
    {
        claims
            .iter()
            .map(|claim| match claim {
                Claim::Attestation {
                    subject,
                    attestation,
                } => self.verify_attestation::<_, D>(rng, subject.clone(), attestation, strategy),
                Claim::Bundle { terms, bundle } => self.verify_bundle(rng, terms, bundle, strategy),
            })
            .collect()
    }

    /// Returns an upper bound on the encoded size of a bundle that decodes under
    /// [`Self::bundle_codec_config`] for at most `terms` terms.
    fn max_bundle_size(terms: u32) -> usize;

    /// Encoding configuration for decoding a bundle over at most `terms` terms.
    fn bundle_codec_config(terms: u32) -> <Self::Bundle as Read>::Cfg;
}

/// Returns whether `terms` is non-empty and names distinct members of `participants`.
pub(crate) fn distinct_terms<P, S: Attester, D: Digest>(
    participants: &Set<P>,
    terms: &[Term<'_, S, D>],
) -> bool {
    !terms.is_empty()
        && Signers::try_from((participants, terms.iter().map(|term| term.signer))).is_ok()
}

/// Lists the decoded signatures in attestation order for a [Bundler].
///
/// Rejects unknown or repeated signers and malformed signatures. The caller
/// supplies the corresponding terms in the same order at verification.
#[commonware_macros::stability(ALPHA)]
pub fn list_signatures<'a, P, S, I>(
    participants: &Set<P>,
    attestations: NonEmpty<I>,
) -> Result<individual::Bundle<S::Signature>, AssemblyError>
where
    S: Attester<Signature: commonware_codec::FixedSize>,
    I: Iterator<Item = &'a Attestation<S>>,
{
    individual::Bundle::assemble(participants, attestations)
}

/// Stages a standalone attestation or the unchecked signatures of a list bundle.
///
/// The caller must have verified each known attestation for its exact signer and
/// subject. If this returns false, discard all entries staged by this call.
/// Otherwise, verify every staged entry before accepting the claim.
#[commonware_macros::stability(ALPHA)]
pub fn stage_listed<'r, 'a, P, S, D>(
    participants: &Set<P>,
    claim: &'r Claim<'_, 'a, S, D>,
    mut stage: impl FnMut(Participant, &S::Subject<'a, D>, &'r S::Signature) -> bool,
) -> bool
where
    S: Bundler<
            Signature: commonware_codec::FixedSize,
            Bundle = individual::Bundle<<S as Attester>::Signature>,
        >,
    D: Digest,
{
    match claim {
        Claim::Attestation {
            subject,
            attestation,
        } => {
            usize::from(attestation.signer) < participants.len()
                && attestation
                    .signature
                    .get()
                    .is_some_and(|signature| stage(attestation.signer, subject, signature))
        }
        Claim::Bundle { terms, bundle } => bundle.verify(participants, terms, stage),
    }
}

/// Returns the upper bound on the encoded size of a list of at most `terms` signatures of
/// `signature_size` bytes, saturating at [`usize::MAX`] if unrepresentable.
pub(crate) fn max_listed_size(terms: u32, signature_size: usize) -> usize {
    let terms: usize = Widen::widen(terms);
    terms
        .saturating_mul(signature_size)
        .saturating_add(UInt::<u32>::MAX_ENCODE_SIZE)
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

    #[commonware_macros::stability(ALPHA)]
    fn lacks_evidence(&self, certificate: &Self::Certificate) -> bool {
        self.verifier.lacks_evidence(certificate)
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

    /// The verifier for this scope. Consumers can require extra capabilities
    /// such as [`Roster`], [`Attester`] or [`StatefulSigner`].
    type Verifier: Verifier;

    /// Return a [`Scoped`] for `scope` capable of verifying certificates produced under it.
    ///
    /// A verifier that can verify certificates from any scope without scope-specific state should
    /// return a verify-only [`Scoped`] (via [`Scoped::verifier`]) for every scope. A fixed group
    /// public key that survives committee rotation is one such case. A verifier that needs
    /// scope-specific verification state should return `None` once that state is unavailable.
    fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Verifier>>;

    /// Return the value that belongs to `scope` itself, if available. Its roster is that of the
    /// scope. A signer uses the keys for that scope.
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
        let mut result = Self {
            bitmap: BitMap::zeroes(u64::from(participants)),
        };
        for signer in signers.into_iter() {
            result.insert(signer)?;
        }

        Ok(result)
    }

    /// Marks `signer`, rejecting an index outside the participant set or already marked.
    pub(crate) fn insert(&mut self, signer: Participant) -> Result<(), AssemblyError> {
        let index = u64::from(signer.get());
        if index >= self.bitmap.len() {
            return Err(AssemblyError::UnknownSigner(signer));
        }
        if self.bitmap.get(index) {
            return Err(AssemblyError::DuplicateSigner(signer));
        }
        self.bitmap.set(index, true);
        Ok(())
    }

    /// Requires at least `required` signers in an already validated set.
    pub(crate) fn require(self, required: u32) -> Result<Self, AssemblyError> {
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

/// Returns an upper bound on the encoded size of a certificate with a signer bitmap over at most
/// `participants` participants and one `signature_size`-byte signature per signer.
/// Saturates at [`usize::MAX`] if the bound is unrepresentable.
pub(crate) fn max_individual_certificate_size(participants: u32, signature_size: usize) -> usize {
    Signers::max_encode_size(participants)
        .saturating_add(max_listed_size(participants, signature_size))
}

/// Builds [`Signers`] using the participant set as the valid signer-index range.
///
/// # Panics
///
/// Panics if the participant count exceeds `u32::MAX`.
impl<'a, P, I> TryFrom<(&'a Set<P>, I)> for Signers
where
    I: IntoIterator<Item = Participant>,
{
    type Error = AssemblyError;

    fn try_from((participants, signers): (&'a Set<P>, I)) -> Result<Self, Self::Error> {
        let total = u32::try_from(participants.len()).expect("participant count exceeds u32::MAX");
        Self::new(total, signers)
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

#[cfg(feature = "std")]
pub mod indexed;

#[cfg(any(test, feature = "mocks"))]
pub mod mocks;

/// Re-exports used by the certificate macros so invoking crates need no extra imports.
#[doc(hidden)]
pub mod __private {
    #[cfg(not(feature = "std"))]
    pub use alloc::vec::Vec;
    #[cfg(feature = "std")]
    pub use std::vec::Vec;
}

/// Emits the given items when this crate's `mocks` feature is enabled.
///
/// A `cfg` in an exported macro is evaluated against the features of the crate that invokes the
/// macro. A fixture wrapped in this macro exists exactly when the mocks it is built from do,
/// whatever features the invoking crate defines.
#[cfg(feature = "mocks")]
#[doc(hidden)]
#[macro_export]
macro_rules! cfg_mocks {
    ($($item:item)*) => {
        $($item)*
    };
}

/// Emits nothing, as this crate's `mocks` feature is disabled.
#[cfg(not(feature = "mocks"))]
#[doc(hidden)]
#[macro_export]
macro_rules! cfg_mocks {
    ($($item:item)*) => {};
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "bls12381")]
    use crate::bls12381::{
        dkg::feldman_desmedt as dkg,
        primitives::{
            group::Private as BlsPrivate,
            ops::{compute_public, sign_proof_of_possession, verify_proof_of_possession},
            sharing::Mode,
            variant::{MinPk, MinSig, Variant},
        },
    };
    use crate::{
        Signer as KeySigner,
        certificate::individual::Generic,
        ed25519::{PrivateKey, Signature},
        sha256::Digest as Sha256Digest,
    };
    use commonware_codec::{Decode, Encode, FixedSize, RangeCfg, varint::MAX_U32_VARINT_SIZE};
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_utils::{
        N3f1, N5f1, TestRng, TryCollect, Widen, non_empty,
        ordered::{BiMap, Quorum as _, Set},
        test_rng,
    };
    #[cfg(feature = "bls12381")]
    use commonware_utils::{NZU32, sync::Mutex};
    #[cfg(feature = "bls12381")]
    use core::sync::atomic::{AtomicUsize, Ordering};
    use ed25519_fixture::TestSubject;
    use rand_core::Rng as _;

    type Ed25519Scheme = ed25519_fixture::Scheme<crate::ed25519::PublicKey>;

    #[test]
    fn test_max_individual_certificate_size() {
        // The bound covers every signature and never decreases as the committee grows.
        let mut previous = 0;
        for n in [0, 1, 7, 8, 9, 127, 128] {
            let signers = Signers::new(n, (0..n).map(Participant::new)).unwrap();
            let signatures = vec![[0u8; Signature::SIZE]; Widen::widen(n)];
            assert_eq!(Signers::max_encode_size(n), signers.encode().len());
            let size = max_individual_certificate_size(n, Signature::SIZE);
            assert_eq!(
                size,
                signers.encode().len() + MAX_U32_VARINT_SIZE + signatures.len() * Signature::SIZE
            );
            assert!(signers.encode().len() + signatures.encode().len() <= size);
            assert!(size >= previous);
            previous = size;
        }

        // Counts up to `u32::MAX` fit the signature length prefix.
        let n: usize = Widen::widen(u32::MAX);
        assert_eq!(
            max_individual_certificate_size(u32::MAX, Signature::SIZE),
            (u64::SIZE + n.div_ceil(8) + MAX_U32_VARINT_SIZE)
                .saturating_add(n.saturating_mul(Signature::SIZE)),
        );
    }

    #[test]
    fn individual_certificate_bound_saturates_on_overflow() {
        assert_eq!(
            max_individual_certificate_size(2, usize::MAX / 2 + 1),
            usize::MAX
        );
        let signatures = usize::MAX - MAX_U32_VARINT_SIZE;
        assert_eq!(max_individual_certificate_size(1, signatures), usize::MAX);
    }

    #[test]
    fn test_new_signers() {
        let signers = Signers::new(6, [0, 3, 5].map(Participant::new)).unwrap();
        let collected: Vec<_> = signers.iter().collect();
        assert_eq!(
            collected,
            vec![0, 3, 5]
                .into_iter()
                .map(Participant::new)
                .collect::<Vec<_>>()
        );
        assert_eq!(signers.count(), 3);
    }

    #[test]
    fn test_new_out_of_bounds() {
        assert_eq!(
            Signers::new(4, [0, 4].map(Participant::new)),
            Err(AssemblyError::UnknownSigner(Participant::new(4)))
        );
    }

    #[test]
    fn test_new_duplicate() {
        assert_eq!(
            Signers::new(4, [0, 0, 1].map(Participant::new)),
            Err(AssemblyError::DuplicateSigner(Participant::new(0)))
        );
    }

    #[test]
    fn test_new_not_increasing() {
        assert!(Signers::new(4, [2, 1].map(Participant::new)).is_ok());
    }

    #[test]
    fn test_try_from_set_and_require() {
        let participants = Set::from_iter_dedup(0..4);
        let signers = Signers::try_from((&participants, [0, 2, 3].map(Participant::new)))
            .unwrap()
            .require(3)
            .unwrap();
        assert_eq!(signers.count(), 3);
        assert_eq!(
            Signers::try_from((&participants, [0, 2].map(Participant::new)))
                .unwrap()
                .require(3),
            Err(AssemblyError::InsufficientAttestations(3, 2))
        );
    }

    #[test]
    fn test_try_from_set_checks_signer_bounds() {
        let participants = Set::<u8>::default();
        let signer = Participant::new(0);
        assert_eq!(
            Signers::try_from((&participants, [signer])),
            Err(AssemblyError::UnknownSigner(signer))
        );
    }

    #[test]
    fn test_codec_round_trip() {
        let signers = Signers::new(9, [1, 6].map(Participant::new)).unwrap();
        let encoded = signers.encode();
        let decoded = Signers::decode_cfg(encoded, &9).unwrap();
        assert_eq!(decoded, signers);
    }

    #[test]
    fn test_decode_respects_participant_limit() {
        let signers = Signers::new(8, [0, 3, 7].map(Participant::new)).unwrap();
        let encoded = signers.encode();
        // More participants than expected should fail.
        assert!(Signers::decode_cfg(encoded.clone(), &2).is_err());
        // Exact participant bound succeeds.
        assert!(Signers::decode_cfg(encoded.clone(), &8).is_ok());
        // Less participants than expected succeeds (upper bound).
        assert!(Signers::decode_cfg(encoded, &10).is_ok());
    }

    // The tests build schemes from keys of their own, so the generated fixture goes unused.
    #[allow(dead_code)]
    mod ed25519_fixture {
        use crate::{certificate::Subject, impl_certificate_ed25519};
        use commonware_utils::N3f1;

        /// Test subject for certificate verification tests.
        #[derive(Copy, Clone, Debug)]
        pub struct TestSubject {
            pub message: &'static [u8],
        }

        impl Subject for TestSubject {
            type Namespace = Vec<u8>;

            fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
                derived
            }

            fn message(&self) -> bytes::Bytes {
                bytes::Bytes::from_static(self.message)
            }
        }

        // Use the macro to generate the test scheme
        impl_certificate_ed25519!(TestSubject, Vec<u8>, N3f1);
    }

    const NAMESPACE: &[u8] = b"test-bisect";
    const MESSAGE: &[u8] = b"good message";
    const BAD_MESSAGE: &[u8] = b"bad message";

    fn make_certificate(
        schemes: &[Ed25519Scheme],
        message: &'static [u8],
    ) -> <Ed25519Scheme as Verifier>::Certificate {
        let attestations: Vec<_> = schemes
            .iter()
            .filter_map(|s| s.sign::<Sha256Digest>(TestSubject { message }))
            .collect();
        schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .expect("assembly failed")
    }

    fn setup_ed25519(n: u32) -> (Vec<Ed25519Scheme>, Ed25519Scheme) {
        let mut rng = test_rng();
        let private_keys: Vec<_> = (0..n).map(|_| PrivateKey::random(&mut rng)).collect();
        let participants = BiMap::from(
            private_keys
                .iter()
                .map(KeySigner::public_key)
                .try_collect::<Set<_>>()
                .unwrap(),
        );
        let signers: Vec<_> = private_keys
            .into_iter()
            .map(|sk| Ed25519Scheme::signer(NAMESPACE, participants.clone(), sk).unwrap())
            .collect();
        let verifier = Ed25519Scheme::verifier(NAMESPACE, participants);
        (signers, verifier)
    }

    #[test]
    fn stateless_signing_ignores_finalization() {
        // A journaled caller gets the same attestation at any finalized position.
        let (schemes, verifier) = setup_ed25519(1);
        let signer = &schemes[0];
        let vote = signer.sign::<Sha256Digest>(SUBJECT).unwrap();
        for finalized in [0, u64::MAX] {
            let signed = signer.sign_after::<Sha256Digest>(SUBJECT, finalized);
            assert_eq!(signed.as_ref(), Some(&vote));
            assert!(
                verifier
                    .sign_after::<Sha256Digest>(SUBJECT, finalized)
                    .is_none()
            );
        }

        // Replaying the signature never pins a journal record.
        assert_eq!(signer.apply_signature(&vote.signature), None);
    }

    #[test]
    fn individual_certificate_verifies_against_borrowed_keys() {
        // Three of four signatures suffice under N3f1. N5f1 requires all four.
        let (schemes, verifier) = setup_ed25519(4);
        let keys = BiMap::from(verifier.participants().clone());
        let namespace = NAMESPACE.to_vec();
        let certificate = make_certificate(&schemes[..3], SUBJECT.message);
        assert!(certificate.verify::<N3f1, _>(&keys, &namespace, SUBJECT));
        assert!(!certificate.verify::<N5f1, _>(&keys, &namespace, SUBJECT));
        assert!(!certificate.verify::<N3f1, _>(&keys, &namespace, OTHER_SUBJECT));

        // An empty bitmap and roster agree on length but cannot certify a subject.
        let empty = individual::Certificate::<Signature>::new(Signers::new(0, []).unwrap(), vec![]);
        let keys = BiMap::<u32, crate::ed25519::PublicKey>::default();
        assert!(!empty.verify::<N3f1, _>(&keys, &namespace, SUBJECT));
    }

    /// Signers report a signing membership, members report a non-signing one at their
    /// identity key's position, and an identity-less verifier reports none.
    #[test]
    fn membership_reports_index_and_signing() {
        let (signers, verifier) = setup_ed25519(4);
        let participants = BiMap::from(verifier.participants().clone());
        let signer = signers[0].me().unwrap();
        let index = signer.index();
        let key = participants.keys().key(index).unwrap().clone();

        let member = Ed25519Scheme::member(NAMESPACE, participants, &key).unwrap();
        assert_eq!(member.me(), Some(Membership::Member(index)));
        assert_eq!(member.me().unwrap().index(), index);
        assert_eq!(member.me().unwrap().signer(), None);

        assert_eq!(signer, Membership::Signer(index));
        assert_eq!(signer.signer(), Some(index));

        assert_eq!(verifier.me(), None);
    }

    /// `bisect` checks the whole range, then the halves of a range that fails, left half first.
    ///
    /// ```text
    ///   items    0 1 2 3 4 5 6 7        item 5 is invalid
    ///   checks   [0..8) fail
    ///            [0..4) pass
    ///            [4..8) fail
    ///            [4..6) fail
    ///            [4..5) pass
    ///            [5..6) fail
    ///            [6..8) pass
    /// ```
    #[test]
    fn test_bisect() {
        /// Bisects `0..len` where `invalid` is the only invalid item, and returns the result
        /// with each range the check was asked for.
        fn run(len: usize, invalid: Option<usize>) -> (Vec<bool>, Vec<(usize, usize)>) {
            let items: Vec<usize> = (0..len).collect();
            let mut ranges = Vec::new();
            let valid = bisect(&items, |range| {
                ranges.push((range[0], range[range.len() - 1] + 1));
                !invalid.is_some_and(|invalid| range.contains(&invalid))
            });
            (valid, ranges)
        }

        // No item: no check.
        assert_eq!(run(0, None), (vec![], vec![]));

        // Every item valid: one check of the whole range.
        assert_eq!(run(8, None), (vec![true; 8], vec![(0, 8)]));

        // One invalid item: the ranges that hold it fail and are split, left half first.
        let (valid, ranges) = run(8, Some(5));
        assert_eq!(valid, [true, true, true, true, true, false, true, true]);
        assert_eq!(
            ranges,
            [(0, 8), (0, 4), (4, 8), (4, 6), (4, 5), (5, 6), (6, 8)]
        );
    }

    #[test]
    fn test_verify_certificates_empty() {
        let mut rng = test_rng();
        let (_, verifier) = setup_ed25519(4);
        let result = verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &[], &Sequential);
        assert!(result.is_empty());
    }

    #[test]
    fn test_verify_certificates_all_valid() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(4);
        let cert = make_certificate(&schemes, MESSAGE);
        let good = TestSubject { message: MESSAGE };
        let pairs: Vec<_> = (0..5).map(|_| (good, &cert)).collect();
        let result = verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &pairs, &Sequential);
        assert_eq!(result, vec![true; 5]);
    }

    #[test]
    fn test_verify_certificates_mixed() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(4);
        let cert = make_certificate(&schemes, MESSAGE);
        let good = TestSubject { message: MESSAGE };
        let bad = TestSubject {
            message: BAD_MESSAGE,
        };
        let pairs = vec![
            (good, &cert),
            (bad, &cert),
            (good, &cert),
            (bad, &cert),
            (good, &cert),
            (good, &cert),
            (bad, &cert),
            (bad, &cert),
        ];
        let expected = vec![true, false, true, false, true, true, false, false];
        let result = verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &pairs, &Sequential);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_verify_certificates_all_invalid() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(4);
        let cert = make_certificate(&schemes, MESSAGE);
        let bad = TestSubject {
            message: BAD_MESSAGE,
        };
        let pairs: Vec<_> = (0..4).map(|_| (bad, &cert)).collect();
        let result = verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &pairs, &Sequential);
        assert_eq!(result, vec![false; 4]);
    }

    #[test]
    fn test_verify_certificates_single_valid() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(4);
        let cert = make_certificate(&schemes, MESSAGE);
        let pairs = vec![(TestSubject { message: MESSAGE }, &cert)];
        let result = verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &pairs, &Sequential);
        assert_eq!(result, vec![true]);
    }

    #[test]
    fn test_verify_certificates_single_invalid() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(4);
        let cert = make_certificate(&schemes, MESSAGE);
        let pairs = vec![(
            TestSubject {
                message: BAD_MESSAGE,
            },
            &cert,
        )];
        let result = verifier.verify_certificates::<_, Sha256Digest>(&mut rng, &pairs, &Sequential);
        assert_eq!(result, vec![false]);
    }

    /// A scheme with a batch check verifies valid certificates with one batch check.
    ///
    /// ed25519 draws one seed per check, so the randomness left tells how many checks ran:
    ///
    /// ```text
    ///   verify_certificates of 4 valid certificates   1 seed, as one batch check
    ///   verify_certificate 4 times                    4 seeds
    /// ```
    #[test]
    fn test_verify_certificates_one_batch_check() {
        let (schemes, verifier) = setup_ed25519(4);
        let certificate = make_certificate(&schemes, MESSAGE);
        let pairs = [(TestSubject { message: MESSAGE }, &certificate); 4];

        // The method verifies the four certificates.
        let mut actual = TestRng::new(0);
        assert_eq!(
            verifier.verify_certificates::<_, Sha256Digest>(&mut actual, &pairs, &Sequential),
            [true; 4]
        );
        let left = actual.next_u64();

        // One batch check of the generic scheme leaves the same randomness.
        let generic = Generic::<_, PrivateKey, Vec<u8>>::verifier(
            NAMESPACE,
            BiMap::from(verifier.participants().clone()),
        );
        let mut batch = TestRng::new(0);
        assert!(generic.verify_certificates_batch::<Ed25519Scheme, _, _, _>(
            &mut batch,
            non_empty![@pairs.iter().copied()],
            &Sequential,
        ));
        assert_eq!(left, batch.next_u64());

        // One check per certificate leaves another.
        let mut each = TestRng::new(0);
        for (subject, certificate) in pairs {
            assert!(verifier.verify_certificate::<_, Sha256Digest>(
                &mut each,
                subject,
                certificate,
                &Sequential,
            ));
        }
        assert_ne!(left, each.next_u64());
    }

    /// Configuration that depends on the scope: it resolves to the scope, or fails for scope zero.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ByScope(u64);

    impl ScopeCfg<u64> for ByScope {
        fn for_scope(&self, scope: u64) -> Result<Self, CodecError> {
            if scope == 0 {
                return Err(CodecError::Invalid("ByScope", "unknown scope"));
            }
            Ok(Self(scope))
        }
    }

    #[test]
    fn test_scope_cfg_of_codec_configurations() {
        // A configuration that does not depend on the scope returns itself.
        let range = RangeCfg::new(1..=8usize);
        assert_eq!(range.for_scope(7u64).unwrap(), range);
        assert_eq!(16usize.for_scope(7u64).unwrap(), 16);
        let one = core::num::NonZeroU32::MIN;
        assert_eq!(one.for_scope(7u64).unwrap(), one);
        let nested = (range, ((), 3u64));
        assert_eq!(nested.for_scope(String::from("first")).unwrap(), nested);

        // A tuple resolves each of its elements, and fails if one of them fails.
        let mixed = (range, ByScope(1));
        assert_eq!(mixed.for_scope(7).unwrap(), (range, ByScope(7)));
        assert!(mixed.for_scope(0).is_err());
    }

    #[test]
    fn test_scoped_verifies_and_into_full() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(4);
        let cert = make_certificate(&schemes, MESSAGE);
        let subject = TestSubject { message: MESSAGE };

        let verify_only = Scoped::verifier(Arc::new(verifier));
        let full = Scoped::full(Arc::new(schemes[0].clone()));

        // Both scopes verify a valid certificate through the `Verifier` impl.
        assert!(verify_only.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            subject,
            &cert,
            &Sequential,
        ));
        assert!(full.verify_certificate::<_, Sha256Digest>(&mut rng, subject, &cert, &Sequential,));
        let pairs = [(subject, &cert)];
        assert_eq!(
            verify_only.verify_certificates::<_, Sha256Digest>(&mut rng, &pairs, &Sequential),
            [true]
        );
        assert_eq!(
            verify_only.certificate_codec_config(),
            schemes[0].certificate_codec_config(),
        );
        for participants in [0, 4, 128] {
            assert_eq!(
                <Scoped<Ed25519Scheme> as Verifier>::max_certificate_size(participants),
                <Ed25519Scheme as Verifier>::max_certificate_size(participants),
            );
        }
        assert_eq!(
            <Scoped<Ed25519Scheme> as UnboundedCodec>::certificate_codec_config_unbounded(),
            <Ed25519Scheme as UnboundedCodec>::certificate_codec_config_unbounded(),
        );

        // A verify-only scope never yields its scheme; a full scope always does.
        assert!(verify_only.as_full().is_none());
        assert_eq!(full.as_full().unwrap().me(), schemes[0].me());
        assert!(verify_only.into_full().is_none());
        assert!(full.into_full().is_some());

        let provider = ConstantProvider::<_, ()>::new(schemes[0].clone());
        assert!(provider.scoped(()).is_some());
        assert!(provider.verifier(()).is_some());
    }

    #[test]
    fn test_constant_provider_reads_stored_certificates_of_a_larger_committee() {
        // A 7-member committee certifies a message that is then stored.
        let (schemes, _) = setup_ed25519(7);
        let stored = make_certificate(&schemes, MESSAGE).encode();

        // After a restart with a 4-member committee, storage still decodes it.
        let (schemes, _) = setup_ed25519(4);
        let provider = ConstantProvider::<_, ()>::new(schemes[0].clone());
        let unbounded = provider.certificate_codec_config_unbounded();
        assert!(
            <Ed25519Scheme as Verifier>::Certificate::decode_cfg(stored.clone(), &unbounded)
                .is_ok()
        );

        // Network payloads stay bounded to the committee.
        let bounded = schemes[0].certificate_codec_config();
        assert!(<Ed25519Scheme as Verifier>::Certificate::decode_cfg(stored, &bounded).is_err());
    }

    #[cfg(feature = "bls12381")]
    #[allow(dead_code)]
    mod threshold {
        use super::TestSubject;
        use crate::impl_certificate_bls12381_threshold;
        use commonware_utils::N3f1;

        impl_certificate_bls12381_threshold!(TestSubject, Vec<u8>, N3f1);
    }

    #[cfg(feature = "bls12381")]
    #[allow(dead_code)]
    mod multisig {
        use super::TestSubject;
        use crate::impl_certificate_bls12381_multisig;
        use commonware_utils::N3f1;

        impl_certificate_bls12381_multisig!(TestSubject, Vec<u8>, N3f1);
    }

    const SUBJECT: TestSubject = TestSubject {
        message: b"subject",
    };
    const OTHER_SUBJECT: TestSubject = TestSubject {
        message: b"other-subject",
    };

    #[cfg(feature = "bls12381")]
    const THRESHOLD_NAMESPACE: &[u8] =
        b"_COMMONWARE_CRYPTOGRAPHY_CERTIFICATE_THRESHOLD_OPTIMISTIC_ASSEMBLE";
    #[cfg(feature = "bls12381")]
    const MULTISIG_NAMESPACE: &[u8] =
        b"_COMMONWARE_CRYPTOGRAPHY_CERTIFICATE_MULTISIG_OPTIMISTIC_ASSEMBLE";
    #[cfg(feature = "bls12381")]
    const MULTISIG_POP_NAMESPACE: &[u8] =
        b"_COMMONWARE_CRYPTOGRAPHY_CERTIFICATE_MULTISIG_OPTIMISTIC_ASSEMBLE_POP";

    #[cfg(feature = "bls12381")]
    fn threshold_signers<V: Variant>(
        rng: &mut impl CryptoRng,
        n: u32,
    ) -> Vec<threshold::Scheme<crate::ed25519::PublicKey, V>> {
        let participants: Set<crate::ed25519::PublicKey> = (0..n)
            .map(|_| PrivateKey::random(&mut *rng).public_key())
            .try_collect()
            .unwrap();
        let (polynomial, shares) =
            dkg::deal_anonymous::<V, N3f1>(&mut *rng, Mode::NonZeroCounter, NZU32!(n));
        shares
            .into_iter()
            .map(|share| {
                threshold::Scheme::signer(
                    THRESHOLD_NAMESPACE,
                    participants.clone(),
                    polynomial.clone(),
                    share,
                )
                .unwrap()
            })
            .collect()
    }

    #[cfg(feature = "bls12381")]
    fn multisig_signers<V: Variant>(
        rng: &mut impl CryptoRng,
        n: u32,
    ) -> Vec<multisig::Scheme<crate::ed25519::PublicKey, V>> {
        let identity_keys: Vec<_> = (0..n).map(|_| PrivateKey::random(&mut *rng)).collect();
        let signing_keys: Vec<_> = (0..n).map(|_| BlsPrivate::random(&mut *rng)).collect();
        let signing_publics: Vec<_> = signing_keys.iter().map(compute_public::<V>).collect();

        for (private, public) in signing_keys.iter().zip(&signing_publics) {
            let proof = sign_proof_of_possession::<V>(private, MULTISIG_POP_NAMESPACE);
            verify_proof_of_possession::<V>(public, MULTISIG_POP_NAMESPACE, &proof)
                .expect("proof of possession must verify");
        }

        let participants: BiMap<_, _> = identity_keys
            .iter()
            .map(|key| key.public_key())
            .zip(signing_publics)
            .try_collect()
            .unwrap();
        signing_keys
            .into_iter()
            .map(|private| {
                multisig::Scheme::signer(MULTISIG_NAMESPACE, participants.clone(), private)
                    .expect("signer must be a participant")
            })
            .collect()
    }

    /// The threshold scheme and its group-key verifier give each certificate its own result.
    #[cfg(feature = "bls12381")]
    #[test]
    fn test_verify_certificates_threshold() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinSig>(&mut rng, 5);
        let attestations: Vec<_> = schemes
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(SUBJECT).unwrap())
            .collect();
        let certificate = schemes[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // The second certificate does not certify its subject.
        let batch = [
            (SUBJECT, &certificate),
            (OTHER_SUBJECT, &certificate),
            (SUBJECT, &certificate),
        ];
        let expected = [true, false, true];
        assert_eq!(
            schemes[0].verify_certificates::<_, Sha256Digest>(&mut rng, &batch, &Sequential),
            expected
        );
        let group_key = threshold::CertificateVerifier::<MinSig>::new(
            THRESHOLD_NAMESPACE,
            *schemes[0].identity(),
        );
        assert_eq!(
            group_key.verify_certificates::<_, Sha256Digest>(&mut rng, &batch, &Sequential),
            expected
        );
    }

    #[cfg(feature = "bls12381")]
    fn threshold_success<V: Variant>() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<V>(&mut rng, 5);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|scheme| scheme.sign::<Sha256Digest>(SUBJECT).unwrap())
            .collect();
        let expected = schemes[0]
            .assemble(non_empty![@attestations.clone()], &Sequential)
            .unwrap();
        let prior: Vec<_> = attestations[..1]
            .iter()
            .cloned()
            .map(Recording::outer)
            .collect();
        let calls = Arc::new(RecordingCalls::default());
        let verifier = Recording {
            inner: schemes[0].clone(),
            calls: Arc::clone(&calls),
        };

        let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            attestations[1..].iter().cloned().map(Recording::outer),
            &prior,
            &Sequential,
        );
        let certificate = result.ok().expect("valid quorum must certify");
        assert_eq!(certificate, expected);
        assert!(calls.attestations.lock().is_empty());
        assert_eq!(verifier.participants(), schemes[0].participants());
        assert!(schemes[0].verify_certificate::<_, Sha256Digest>(
            &mut rng,
            SUBJECT,
            &certificate,
            &Sequential,
        ));
        assert!(!schemes[0].verify_certificate::<_, Sha256Digest>(
            &mut rng,
            OTHER_SUBJECT,
            &certificate,
            &Sequential,
        ));

        // Threshold recovery uses the lowest quorum of signer indices.
        let unused_bad = schemes[quorum].sign::<Sha256Digest>(OTHER_SUBJECT).unwrap();
        let pending: Vec<_> = attestations
            .into_iter()
            .chain([unused_bad])
            .map(Recording::outer)
            .collect();
        let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            pending,
            std::iter::empty(),
            &Sequential,
        );
        assert_eq!(result.ok(), Some(expected));
        assert!(calls.attestations.lock().is_empty());
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_threshold_recovers_exact_certificate_with_verified_attestations() {
        threshold_success::<MinPk>();
        threshold_success::<MinSig>();
    }

    #[cfg(feature = "bls12381")]
    fn multisig_optimistic_assemble_uses_one_certificate_check<V: Variant>() {
        let mut rng = test_rng();
        let schemes = multisig_signers::<V>(&mut rng, 5);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|scheme| scheme.sign::<Sha256Digest>(SUBJECT).unwrap())
            .collect();
        let prior: Vec<_> = attestations[..1]
            .iter()
            .cloned()
            .map(Recording::outer)
            .collect();
        let calls = Arc::new(RecordingCalls::default());
        let verifier = Recording {
            inner: schemes[0].clone(),
            calls: Arc::clone(&calls),
        };

        let certificate = verifier
            .optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                SUBJECT,
                attestations[1..].iter().cloned().map(Recording::outer),
                &prior,
                &Sequential,
            )
            .ok()
            .expect("valid mixed quorum must certify");

        assert_eq!(calls.certificates.load(Ordering::Relaxed), 1);
        assert!(calls.attestations.lock().is_empty());
        assert!(schemes[0].verify_certificate::<_, Sha256Digest>(
            &mut rng,
            SUBJECT,
            &certificate,
            &Sequential,
        ));
        assert!(!schemes[0].verify_certificate::<_, Sha256Digest>(
            &mut rng,
            OTHER_SUBJECT,
            &certificate,
            &Sequential,
        ));
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_multisig_optimistic_assemble_uses_one_certificate_check() {
        multisig_optimistic_assemble_uses_one_certificate_check::<MinPk>();
        multisig_optimistic_assemble_uses_one_certificate_check::<MinSig>();
    }

    #[test]
    fn test_optimistic_assemble_individual_inputs() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(5);
        let empty = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            Vec::new(),
            std::iter::empty(),
            &Sequential,
        );
        let verification = empty.unwrap_err();
        assert!(verification.verified.is_empty());
        assert!(verification.invalid.is_empty());

        let pending: Vec<_> = schemes
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(SUBJECT).unwrap())
            .collect();
        let certificate = verifier
            .optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                SUBJECT,
                pending,
                std::iter::empty(),
                &Sequential,
            )
            .ok()
            .expect("valid quorum must certify");
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            SUBJECT,
            &certificate,
            &Sequential,
        ));

        let pending: Vec<_> = schemes
            .iter()
            .enumerate()
            .map(|(i, scheme)| {
                scheme
                    .sign::<Sha256Digest>(if i == 0 { OTHER_SUBJECT } else { SUBJECT })
                    .unwrap()
            })
            .collect();
        let signers: Vec<_> = pending.iter().map(|a| a.signer).collect();
        let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            pending,
            std::iter::empty(),
            &Sequential,
        );
        let verification = result.unwrap_err();
        assert_eq!(verification.invalid, vec![signers[0]]);
        assert_eq!(
            verification
                .verified
                .iter()
                .map(|a| a.signer)
                .collect::<Vec<_>>(),
            signers[1..]
        );
        let certificate = verifier
            .assemble(non_empty![@verification.verified], &Sequential)
            .unwrap();
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            SUBJECT,
            &certificate,
            &Sequential,
        ));
    }

    #[test]
    fn test_optimistic_assemble_individual_quorum() {
        let mut rng = test_rng();
        let (schemes, verifier) = setup_ed25519(5);
        let quorum = verifier.participants().quorum::<N3f1>() as usize;
        let attestations: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| s.sign::<Sha256Digest>(SUBJECT).unwrap())
            .collect();

        // Both pending-only and verified-only inputs require quorum. On failure,
        // the result contains only pending attestations, never retained inputs.
        for count in [0, quorum - 1, quorum] {
            for pending in [0, count] {
                let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    SUBJECT,
                    attestations[..pending].iter().cloned(),
                    &attestations[pending..count],
                    &Sequential,
                );
                assert_eq!(result.is_ok(), count == quorum);
                match result {
                    Ok(certificate) => assert!(verifier.verify_certificate::<_, Sha256Digest>(
                        &mut rng,
                        SUBJECT,
                        &certificate,
                        &Sequential,
                    )),
                    Err(verification) => {
                        assert_eq!(verification.verified, attestations[..pending]);
                        assert!(verification.invalid.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn test_optimistic_assemble_empty_committee() {
        let mut rng = test_rng();
        let (_, verifier) = setup_ed25519(0);
        let (schemes, _) = setup_ed25519(1);
        let unknown = schemes[0].sign::<Sha256Digest>(SUBJECT).unwrap();
        for pending in [Vec::new(), vec![unknown]] {
            let expected: Vec<_> = pending.iter().map(|a| a.signer).collect();
            let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                SUBJECT,
                pending,
                std::iter::empty(),
                &Sequential,
            );
            let verification = result.unwrap_err();
            assert!(verification.verified.is_empty());
            assert_eq!(verification.invalid, expected);
        }
    }

    #[cfg(feature = "bls12381")]
    #[derive(Debug, Default)]
    struct RecordingCalls {
        attestations: Mutex<Vec<Vec<Participant>>>,
        assemblies: AtomicUsize,
        certificates: AtomicUsize,
    }

    #[cfg(feature = "bls12381")]
    #[derive(Clone, Debug)]
    struct Recording<S> {
        inner: S,
        calls: Arc<RecordingCalls>,
    }

    #[cfg(feature = "bls12381")]
    impl<S: Attester> Recording<S> {
        fn inner(attestation: Attestation<Self>) -> Attestation<S> {
            Attestation {
                signer: attestation.signer,
                signature: attestation.signature,
            }
        }

        fn outer(attestation: Attestation<S>) -> Attestation<Self> {
            Attestation {
                signer: attestation.signer,
                signature: attestation.signature,
            }
        }
    }

    #[cfg(feature = "bls12381")]
    impl<S: Attester> Verifier for Recording<S> {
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
            self.calls.certificates.fetch_add(1, Ordering::Relaxed);
            self.inner
                .verify_certificate(rng, subject, certificate, strategy)
        }

        fn max_certificate_size(participants: u32) -> usize {
            S::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.inner.certificate_codec_config()
        }
    }

    #[cfg(feature = "bls12381")]
    impl<S: Attester> Roster for Recording<S> {
        type Name = S::Name;

        fn me(&self) -> Option<Membership> {
            self.inner.me()
        }

        fn participants(&self) -> &Set<Self::Name> {
            self.inner.participants()
        }
    }

    #[cfg(feature = "bls12381")]
    impl<S: Attester> Attester for Recording<S> {
        type Signature = S::Signature;

        fn verify_attestation<R, D>(
            &self,
            rng: &mut R,
            subject: Self::Subject<'_, D>,
            attestation: &Attestation<Self>,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            self.calls
                .attestations
                .lock()
                .push(vec![attestation.signer]);
            self.inner
                .verify_attestation(rng, subject, &Self::inner(attestation.clone()), strategy)
        }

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
            let attestations: Vec<_> = attestations.into_iter().collect();
            self.calls
                .attestations
                .lock()
                .push(attestations.iter().map(|a| a.signer).collect());
            let result = self.inner.verify_attestations(
                rng,
                subject,
                attestations.into_iter().map(Self::inner),
                strategy,
            );
            Verification::new(
                result.verified.into_iter().map(Self::outer).collect(),
                result.invalid,
            )
        }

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
            J: IntoIterator<Item = &'a Attestation<Self>>,
        {
            crate::certificate::optimistic_assemble::<Self, _, D, _, _>(
                self, rng, subject, pending, verified, strategy,
            )
        }

        fn assemble<I>(
            &self,
            attestations: NonEmpty<I>,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, AssemblyError>
        where
            I: Iterator<Item = Attestation<Self>>,
        {
            self.calls.assemblies.fetch_add(1, Ordering::Relaxed);
            self.inner.assemble(
                non_empty![@attestations.into_iter().map(Self::inner)],
                strategy,
            )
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
            let verified: Vec<_> = verified.into_iter().cloned().map(Self::inner).collect();
            self.inner.shrink(
                rng,
                subject,
                certificate,
                pending.into_iter().map(Self::inner),
                verified.iter(),
                strategy,
            )
        }
    }

    #[cfg(feature = "bls12381")]
    fn expected_halves(len: usize) -> Vec<Vec<Participant>> {
        let middle = len.div_ceil(2);
        let first = (0..middle).map(Participant::from_usize).collect();
        if middle == len {
            vec![first]
        } else {
            vec![first, (middle..len).map(Participant::from_usize).collect()]
        }
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_rejected_certificate_verifies_pending_halves_directly() {
        for n in [1, 5, 7] {
            let mut rng = test_rng();
            let schemes = threshold_signers::<MinPk>(&mut rng, n);
            let calls = Arc::new(RecordingCalls::default());
            let verifier = Recording {
                inner: schemes[0].clone(),
                calls: Arc::clone(&calls),
            };
            let quorum = verifier.participants().quorum::<N3f1>() as usize;
            let pending: Vec<_> = schemes
                .iter()
                .take(quorum)
                .map(|s| Recording::outer(s.sign::<Sha256Digest>(OTHER_SUBJECT).unwrap()))
                .collect();
            let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                SUBJECT,
                pending,
                std::iter::empty(),
                &Sequential,
            );
            let verification = result.unwrap_err();
            assert!(verification.verified.is_empty());
            assert_eq!(
                verification.invalid,
                (0..quorum).map(Participant::from_usize).collect::<Vec<_>>()
            );
            assert_eq!(*calls.attestations.lock(), expected_halves(quorum));
        }
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_malformed_assembly_falls_back_to_pending_halves() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinPk>(&mut rng, 5);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
        for count in [quorum, schemes.len()] {
            let calls = Arc::new(RecordingCalls::default());
            let verifier = Recording {
                inner: schemes[0].clone(),
                calls: Arc::clone(&calls),
            };
            let mut pending: Vec<_> = schemes
                .iter()
                .take(count)
                .map(|s| Recording::outer(s.sign::<Sha256Digest>(SUBJECT).unwrap()))
                .collect();
            let mut malformed = Bytes::from_static(&[0]);
            pending[0].signature = Lazy::deferred(&mut malformed, ());
            let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
                &mut rng,
                SUBJECT,
                pending,
                std::iter::empty(),
                &Sequential,
            );
            let verification = result.unwrap_err();
            assert_eq!(verification.verified.len(), count - 1);
            assert_eq!(verification.invalid, vec![Participant::new(0)]);
            assert_eq!(*calls.attestations.lock(), expected_halves(count));
            if count > quorum {
                let certificate = verifier
                    .assemble(non_empty![@verification.verified], &Sequential)
                    .unwrap();
                assert!(verifier.verify_certificate::<_, Sha256Digest>(
                    &mut rng,
                    SUBJECT,
                    &certificate,
                    &Sequential,
                ));
            }
        }
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_optimistic_assemble_retains_verified_inputs() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinPk>(&mut rng, 5);
        let mut prior: Vec<_> = schemes[..2]
            .iter()
            .map(|s| Recording::outer(s.sign::<Sha256Digest>(SUBJECT).unwrap()))
            .collect();
        let accepted = Recording::outer(schemes[2].sign::<Sha256Digest>(SUBJECT).unwrap());
        let rejected = Recording::outer(schemes[3].sign::<Sha256Digest>(OTHER_SUBJECT).unwrap());
        let invalid = rejected.signer;
        let calls = Arc::new(RecordingCalls::default());
        let verifier = Recording {
            inner: schemes[0].clone(),
            calls: Arc::clone(&calls),
        };
        let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            vec![accepted.clone(), rejected],
            &prior,
            &Sequential,
        );
        let verification = result.unwrap_err();
        assert_eq!(verification.verified, vec![accepted.clone()]);
        assert_eq!(verification.invalid, vec![invalid]);
        assert_eq!(
            *calls.attestations.lock(),
            vec![vec![accepted.signer], vec![invalid]]
        );

        prior.extend(verification.verified);
        calls.attestations.lock().clear();
        let replacement = Recording::outer(schemes[4].sign::<Sha256Digest>(SUBJECT).unwrap());
        let signer = replacement.signer;
        let verification = verifier.verify_attestations::<_, Sha256Digest, _>(
            &mut rng,
            SUBJECT,
            vec![replacement.clone()],
            &Sequential,
        );
        assert_eq!(verification.verified, vec![replacement]);
        assert!(verification.invalid.is_empty());
        assert_eq!(*calls.attestations.lock(), vec![vec![signer]]);
        prior.extend(verification.verified);
        let certificate = verifier.assemble(non_empty![@prior], &Sequential).unwrap();
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut rng,
            SUBJECT,
            &certificate,
            &Sequential,
        ));
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_optimistic_assemble_with_verified_votes() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinPk>(&mut rng, 5);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
        let attestations: Vec<_> = schemes[..quorum]
            .iter()
            .map(|scheme| scheme.sign::<Sha256Digest>(SUBJECT).unwrap())
            .collect();

        for pending_len in [0, 1, 2] {
            // Retained votes are authenticated for this configuration and subject.
            // The remaining votes cover empty, singleton, and evenly split inputs.
            let (prior, pending) = attestations.split_at(quorum - pending_len);
            let prior = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                SUBJECT,
                prior.iter().cloned(),
                &Sequential,
            );
            assert!(prior.invalid.is_empty());
            let prior: Vec<_> = prior.verified.into_iter().map(Recording::outer).collect();
            let calls = Arc::new(RecordingCalls::default());
            let verifier = Recording {
                inner: schemes[0].clone(),
                calls: Arc::clone(&calls),
            };
            let certificate = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    SUBJECT,
                    pending.iter().cloned().map(Recording::outer),
                    &prior,
                    &Sequential,
                )
                .ok()
                .expect("verified quorum must certify");

            // Pending votes require certificate authentication, even when most
            // inputs are already verified. A verified-only quorum needs assembly alone.
            assert_eq!(calls.assemblies.load(Ordering::Relaxed), 1);
            assert_eq!(
                calls.certificates.load(Ordering::Relaxed),
                usize::from(pending_len != 0)
            );
            assert!(calls.attestations.lock().is_empty());
            assert!(schemes[0].verify_certificate::<_, Sha256Digest>(
                &mut rng,
                SUBJECT,
                &certificate,
                &Sequential,
            ));
        }
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_optimistic_assemble_retries_with_replacements() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinPk>(&mut rng, 10);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;

        for failures in [1, 2] {
            let calls = Arc::new(RecordingCalls::default());
            let verifier = Recording {
                inner: schemes[0].clone(),
                calls: Arc::clone(&calls),
            };

            // Ten participants permit three faulty signers across these attempts.
            // A failed initial quorum retains the local vote and its valid peer votes.
            let own = schemes[0].verify_attestations::<_, Sha256Digest, _>(
                &mut rng,
                SUBJECT,
                [schemes[0].sign::<Sha256Digest>(SUBJECT).unwrap()],
                &Sequential,
            );
            assert!(own.invalid.is_empty());
            let mut prior: Vec<_> = own.verified.into_iter().map(Recording::outer).collect();
            let pending: Vec<_> = schemes[1..quorum]
                .iter()
                .enumerate()
                .map(|(index, scheme)| {
                    let subject = if index + 1 >= quorum - failures {
                        OTHER_SUBJECT
                    } else {
                        SUBJECT
                    };
                    Recording::outer(scheme.sign::<Sha256Digest>(subject).unwrap())
                })
                .collect();
            let result = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    SUBJECT,
                    pending,
                    &prior,
                    &Sequential,
                )
                .unwrap_err();
            assert_eq!(result.invalid.len(), failures);
            prior.extend(result.verified);
            assert_eq!(prior.len(), quorum - failures);

            // A new faulty signer is mixed with any honest replacements. The
            // candidate fails authentication, so fallback identifies the bad vote.
            let pending: Vec<_> = schemes[quorum..quorum + failures]
                .iter()
                .enumerate()
                .map(|(index, scheme)| {
                    let subject = if index + 1 == failures {
                        OTHER_SUBJECT
                    } else {
                        SUBJECT
                    };
                    Recording::outer(scheme.sign::<Sha256Digest>(subject).unwrap())
                })
                .collect();
            let signers: Vec<_> = pending.iter().map(|vote| vote.signer).collect();
            let invalid = *signers.last().unwrap();
            calls.attestations.lock().clear();
            calls.assemblies.store(0, Ordering::Relaxed);
            calls.certificates.store(0, Ordering::Relaxed);
            let result = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    SUBJECT,
                    pending,
                    &prior,
                    &Sequential,
                )
                .unwrap_err();
            assert_eq!(result.invalid, vec![invalid]);
            assert_eq!(result.verified.len(), failures - 1);
            assert_eq!(calls.assemblies.load(Ordering::Relaxed), 1);
            assert_eq!(calls.certificates.load(Ordering::Relaxed), 1);
            assert_eq!(
                *calls.attestations.lock(),
                signers
                    .into_iter()
                    .map(|signer| vec![signer])
                    .collect::<Vec<_>>()
            );
            prior.extend(result.verified);
            assert_eq!(prior.len(), quorum - 1);

            // The last honest replacement completes the same authenticated subject.
            let replacement = Recording::outer(
                schemes[quorum + failures]
                    .sign::<Sha256Digest>(SUBJECT)
                    .unwrap(),
            );
            calls.attestations.lock().clear();
            calls.assemblies.store(0, Ordering::Relaxed);
            calls.certificates.store(0, Ordering::Relaxed);
            let certificate = verifier
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    &mut rng,
                    SUBJECT,
                    [replacement],
                    &prior,
                    &Sequential,
                )
                .ok()
                .expect("valid replacement must certify");
            assert_eq!(calls.assemblies.load(Ordering::Relaxed), 1);
            assert_eq!(calls.certificates.load(Ordering::Relaxed), 1);
            assert!(calls.attestations.lock().is_empty());
            assert!(schemes[0].verify_certificate::<_, Sha256Digest>(
                &mut rng,
                SUBJECT,
                &certificate,
                &Sequential,
            ));
            assert!(!schemes[0].verify_certificate::<_, Sha256Digest>(
                &mut rng,
                OTHER_SUBJECT,
                &certificate,
                &Sequential,
            ));
        }
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_optimistic_assemble_below_quorum() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinPk>(&mut rng, 5);
        let pending: Vec<_> = schemes[..2]
            .iter()
            .map(|s| Recording::outer(s.sign::<Sha256Digest>(SUBJECT).unwrap()))
            .collect();
        let expected = pending.clone();
        let calls = Arc::new(RecordingCalls::default());
        let verifier = Recording {
            inner: schemes[0].clone(),
            calls: Arc::clone(&calls),
        };
        let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            pending,
            std::iter::empty(),
            &Sequential,
        );
        let verification = result.unwrap_err();
        assert_eq!(verification.verified, expected);
        assert!(verification.invalid.is_empty());
        assert_eq!(*calls.attestations.lock(), expected_halves(expected.len()));
    }

    #[cfg(feature = "bls12381")]
    #[test]
    fn test_optimistic_assemble_unknown_pending_signer() {
        let mut rng = test_rng();
        let schemes = threshold_signers::<MinPk>(&mut rng, 5);
        let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
        let mut pending: Vec<_> = schemes
            .iter()
            .take(quorum)
            .map(|s| Recording::outer(s.sign::<Sha256Digest>(SUBJECT).unwrap()))
            .collect();
        pending[0].signer = Participant::new(999);
        let calls = Arc::new(RecordingCalls::default());
        let verifier = Recording {
            inner: schemes[0].clone(),
            calls: Arc::clone(&calls),
        };
        let result = verifier.optimistic_assemble::<_, Sha256Digest, _, _>(
            &mut rng,
            SUBJECT,
            pending,
            std::iter::empty(),
            &Sequential,
        );
        let verification = result.unwrap_err();
        assert_eq!(verification.verified.len(), quorum - 1);
        assert_eq!(verification.invalid, vec![Participant::new(999)]);
        assert_eq!(
            *calls.attestations.lock(),
            vec![
                vec![Participant::new(999), Participant::new(1)],
                vec![Participant::new(2), Participant::new(3)],
            ]
        );
    }

    #[test]
    fn test_max_listed_size() {
        let prefix = UInt::<u32>::MAX_ENCODE_SIZE;
        assert_eq!(max_listed_size(0, 64), prefix);
        assert_eq!(max_listed_size(10, 64), 10 * 64 + prefix);

        // Multiplication overflow saturates at usize::MAX.
        assert_eq!(max_listed_size(u32::MAX, usize::MAX / 2), usize::MAX);
        assert_eq!(max_listed_size(2, (usize::MAX / 2) + 1), usize::MAX);

        // Addition overflow from the length prefix saturates at usize::MAX.
        let exact_max = usize::MAX - prefix;
        assert_eq!(max_listed_size(1, exact_max), usize::MAX);
        assert_eq!(max_listed_size(1, exact_max + 1), usize::MAX);
        assert_eq!(max_listed_size(1, usize::MAX), usize::MAX);
    }

    /// Regression test: exported certificate macros must expand without `Vec` in scope.
    #[no_implicit_prelude]
    #[allow(dead_code)]
    mod no_vec_in_scope {
        use ::bytes;
        use ::commonware_codec;
        use ::commonware_parallel;
        use ::commonware_utils;
        use ::core::prelude::rust_2021::*;
        use ::rand_core;

        #[derive(Clone, Debug)]
        pub struct EmptyNamespace;

        impl crate::certificate::Namespace for EmptyNamespace {
            fn derive(_namespace: &[u8]) -> Self {
                Self
            }
        }

        #[derive(Clone, Debug)]
        pub struct EmptySubject;

        impl crate::certificate::Subject for EmptySubject {
            type Namespace = EmptyNamespace;

            fn namespace<'a>(&self, _derived: &'a Self::Namespace) -> &'a [u8] {
                b""
            }

            fn message(&self) -> bytes::Bytes {
                bytes::Bytes::new()
            }
        }

        mod ed25519 {
            use super::{
                EmptyNamespace, EmptySubject, commonware_codec, commonware_parallel,
                commonware_utils, rand_core,
            };
            use ::core::prelude::rust_2021::*;

            crate::impl_certificate_ed25519!(EmptySubject, EmptyNamespace, commonware_utils::N3f1);
        }

        #[::commonware_macros::stability(ALPHA)]
        mod secp256r1 {
            use super::{
                EmptyNamespace, EmptySubject, commonware_codec, commonware_parallel,
                commonware_utils, rand_core,
            };
            use ::core::prelude::rust_2021::*;

            crate::impl_certificate_secp256r1!(
                EmptySubject,
                EmptyNamespace,
                commonware_utils::N3f1
            );
        }

        mod mock {
            use super::{
                EmptyNamespace, EmptySubject, commonware_codec, commonware_parallel,
                commonware_utils, rand_core,
            };
            use ::core::prelude::rust_2021::*;

            crate::impl_certificate_mock!(EmptySubject, EmptyNamespace, commonware_utils::N3f1);
        }
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        type Scheme = ed25519_fixture::Scheme<crate::ed25519::PublicKey>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Signers>,
            CodecConformance<Attestation<Scheme>>,
        }
    }
}
