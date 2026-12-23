//! Signed subjects and the signature schemes Multimmit runs on.
//!
//! # Roles
//!
//! Each role requires [`certificate::Signer`] because Multimmit recovers without
//! replaying local signatures.
//!
//! - The ordinary role signs transaction blocks, leader blocks, votes and novotes.
//!   It also implements [`Bundler`] to form V-QCs and L-QCs. Each certificate's
//!   transcript identifies the [`OrdinarySubject`] each signer attested to.
//! - The data availability role signs [`DaSubject`]s. A DA certificate requires
//!   `n - 2f` signers ([`Available`]).
//! - The nullification role signs [`NullifySubject`]s. A nullification requires
//!   `2f + 1` signers ([`NullifyFaults`]).
//!
//! A role can only sign its own subject type. A [`Scheme`] names one scheme per role, and
//! [`Generic`] implements Multimmit's structural checks, signing, verification, and assembly once
//! over any such suite. The [FN-DSA](fn_dsa) and [ML-DSA](ml_dsa) suites use one key per
//! participant for all three roles and list one signature per signer.
//!
//! # Receipts
//!
//! On a [payment chain](crate::multimmit::config::Parameters::payment_chain), a valid DA
//! certificate counts as a receipt when [`Scheme::da_signers`] reports at least `n - f` distinct
//! signers. Payments require an attributable DA scheme because a threshold signature hides them.
//!
//! # Namespaces
//!
//! Each deployment chooses a globally unique base namespace. [`Namespace`] appends a distinct
//! suffix for each kind of message, such as `_VOTE` or `_DA_VOTE`. A signature for one kind
//! cannot authenticate another.
//!
//! # Signed messages
//!
//! Signers use the canonical encoding of a transaction-block header, leader block, vote body,
//! or the round of a novote or nullify share. Each encoding starts with the object's epoch.
//! A carried header starts with the carrying epoch, followed by its original epoch and chain.
//! [`original`](crate::multimmit::types::TransactionBlockHeader::original) recovers the header
//! its producer signed in the origin epoch.
//!
//! # Signing slots
//!
//! A node signs at most one ordinary subject per signing slot, and each slot matches a durable
//! local choice: one stance (vote or novote) per view, one leader block per view it leads, and one
//! transaction-block header per height of the chain it produces. A validator also DA-votes for at
//! most one header per chain position.
//!
//! # Known messages
//!
//! Batch verification can reuse a [`Verified`] vote or novote in a certificate transcript.
//! It can also reuse a DA certificate that anchors a leader block.

use crate::{
    Epochable,
    multimmit::{
        faults::MultimmitFaults as _,
        types::{
            Artifact, ChainId, DaCertificate, LeaderBlock, NoVote, TransactionBlockHeader, Vote,
            VoteBody,
        },
    },
    types::{Epoch, Height, Round},
};
use bytes::Bytes;
use commonware_codec::{Encode, FixedSize, Read};
use commonware_cryptography::{
    Digest, Hasher,
    certificate::{
        self, Bundler, Namespace as CertificateNamespace, Subject as CertificateSubject, Verifier,
    },
    sha256,
};
use commonware_utils::{Array, Faults, N5f1, union};
use core::{fmt::Debug, hash::Hash, num::NonZeroU32};

pub mod fn_dsa;
#[cfg(any(test, feature = "mocks"))]
pub(crate) mod fuzz;
mod generic;
mod individual;
pub mod ml_dsa;
#[cfg(test)]
mod tests;
#[cfg(not(target_arch = "wasm32"))]
pub mod wots_c;

#[cfg(any(test, feature = "mocks"))]
pub use generic::SignatureVerification;
#[cfg(not(any(test, feature = "mocks", target_arch = "wasm32")))]
pub(crate) use generic::SignatureVerification;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use generic::{CertificateVotes, DaRecoveryError};
pub use generic::{Error, Generic};

// The three roles share signing keys. Distinct suffixes bind each signature to its message kind.
const TRANSACTION_BLOCK_SUFFIX: &[u8] = b"_TRANSACTION_BLOCK";
const LEADER_BLOCK_SUFFIX: &[u8] = b"_LEADER_BLOCK";
const DA_VOTE_SUFFIX: &[u8] = b"_DA_VOTE";
const VOTE_SUFFIX: &[u8] = b"_VOTE";
const NOVOTE_SUFFIX: &[u8] = b"_NOVOTE";
const NULLIFY_SUFFIX: &[u8] = b"_NULLIFY";

/// Pre-computed namespaces for Multimmit's signed subjects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    /// Namespace for transaction-block signatures.
    pub transaction_block: Vec<u8>,
    /// Namespace for leader-block signatures.
    pub leader_block: Vec<u8>,
    /// Namespace for data-availability votes and certificates.
    pub da_vote: Vec<u8>,
    /// Namespace for votes and quorum certificates.
    pub vote: Vec<u8>,
    /// Namespace for abstention signatures.
    pub novote: Vec<u8>,
    /// Namespace for nullification shares and certificates.
    pub nullify: Vec<u8>,
}

impl Namespace {
    /// Derives every subject namespace from a deployment's globally unique base namespace.
    pub fn new(namespace: &[u8]) -> Self {
        Self {
            transaction_block: union(namespace, TRANSACTION_BLOCK_SUFFIX),
            leader_block: union(namespace, LEADER_BLOCK_SUFFIX),
            da_vote: union(namespace, DA_VOTE_SUFFIX),
            vote: union(namespace, VOTE_SUFFIX),
            novote: union(namespace, NOVOTE_SUFFIX),
            nullify: union(namespace, NULLIFY_SUFFIX),
        }
    }
}

impl CertificateNamespace for Namespace {
    fn derive(namespace: &[u8]) -> Self {
        Self::new(namespace)
    }
}

/// The digest type Multimmit instantiates role schemes at.
///
/// Multimmit subjects carry their canonical encodings, so a role's subject type does not depend
/// on the digest parameter of the certificate traits. [`Scheme`] pins that parameter to this type
/// and [`Generic`] always calls role schemes with it.
pub type RoleDigest = sha256::Digest;

/// The field of a suite marker. It owns no values of its parameters and is `Send` and `Sync`
/// whatever they are.
type Marker<T> = core::marker::PhantomData<fn() -> T>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ordinary {
    TransactionBlock {
        epoch: Epoch,
        height: Height,
        encoded: Bytes,
    },
    LeaderBlock {
        round: Round,
        encoded: Bytes,
    },
    Vote {
        round: Round,
        encoded: Bytes,
    },
    NoVote(Round),
}

/// A subject signed with an ordinary key: a transaction-block header, a leader block, a vote
/// body, or a novote round.
///
/// Its kind selects the namespace, and its message is the canonical encoding of the signed object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdinarySubject(Ordinary);

impl OrdinarySubject {
    pub(crate) fn transaction_block<D: Digest>(header: &TransactionBlockHeader<D>) -> Self {
        Self(Ordinary::TransactionBlock {
            epoch: header.epoch(),
            height: header.height(),
            encoded: header.encode(),
        })
    }

    pub(crate) fn leader_block<S: Scheme, D: Digest>(block: &LeaderBlock<S, D>) -> Self {
        Self(Ordinary::LeaderBlock {
            round: block.round(),
            encoded: block.encode(),
        })
    }

    pub(crate) fn vote<D: Digest>(body: &VoteBody<D>) -> Self {
        Self(Ordinary::Vote {
            round: body.round(),
            encoded: body.encode(),
        })
    }

    pub(crate) const fn novote(round: Round) -> Self {
        Self(Ordinary::NoVote(round))
    }
}

impl CertificateSubject for OrdinarySubject {
    type Namespace = Namespace;

    fn namespace<'a>(&self, derived: &'a Namespace) -> &'a [u8] {
        match &self.0 {
            Ordinary::TransactionBlock { .. } => &derived.transaction_block,
            Ordinary::LeaderBlock { .. } => &derived.leader_block,
            Ordinary::Vote { .. } => &derived.vote,
            Ordinary::NoVote(_) => &derived.novote,
        }
    }

    fn message(&self) -> Bytes {
        match &self.0 {
            Ordinary::TransactionBlock { encoded, .. }
            | Ordinary::LeaderBlock { encoded, .. }
            | Ordinary::Vote { encoded, .. } => encoded.clone(),
            Ordinary::NoVote(round) => round.encode(),
        }
    }
}

impl Epochable for OrdinarySubject {
    fn epoch(&self) -> Epoch {
        match &self.0 {
            Ordinary::TransactionBlock { epoch, .. } => *epoch,
            Ordinary::LeaderBlock { round, .. }
            | Ordinary::Vote { round, .. }
            | Ordinary::NoVote(round) => round.epoch(),
        }
    }
}

/// A subject signed with a data-availability key: the canonical encoding of a
/// transaction-block header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaSubject {
    epoch: Epoch,
    chain: ChainId,
    height: Height,
    encoded: Bytes,
}

impl DaSubject {
    pub(crate) fn new<D: Digest>(header: &TransactionBlockHeader<D>) -> Self {
        Self {
            epoch: header.epoch(),
            chain: header.chain(),
            height: header.height(),
            encoded: header.encode(),
        }
    }
}

impl CertificateSubject for &DaSubject {
    type Namespace = Namespace;

    fn namespace<'a>(&self, derived: &'a Namespace) -> &'a [u8] {
        &derived.da_vote
    }

    fn message(&self) -> Bytes {
        self.encoded.clone()
    }
}

impl Epochable for DaSubject {
    fn epoch(&self) -> Epoch {
        self.epoch
    }
}

/// A subject signed with a nullification key: the round to nullify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NullifySubject(Round);

impl NullifySubject {
    pub(crate) const fn new(round: Round) -> Self {
        Self(round)
    }
}

impl CertificateSubject for &NullifySubject {
    type Namespace = Namespace;

    fn namespace<'a>(&self, derived: &'a Namespace) -> &'a [u8] {
        &derived.nullify
    }

    fn message(&self) -> Bytes {
        self.0.encode()
    }
}

impl Epochable for NullifySubject {
    fn epoch(&self) -> Epoch {
        self.0.epoch()
    }
}

/// The `n - 2f` quorum of a data-availability certificate.
///
/// Placement, the DA window, and DA-vote eligibility all use certificates at this quorum. A
/// payment chain's receipt is a certificate with at least `n - f` signers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Available;

impl Faults for Available {
    fn max_faults(n: NonZeroU32) -> u32 {
        n.get() - N5f1::da_quorum(n)
    }
}

/// The `2f + 1` nullification quorum of an `n = 5f + 1` committee.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NullifyFaults;

impl Faults for NullifyFaults {
    fn max_faults(n: NonZeroU32) -> u32 {
        n.get() - N5f1::nullification_quorum(n)
    }
}

/// The DA certificate type of a suite.
pub type DaCertificateOf<S> = <<S as Scheme>::Da as Verifier>::Certificate;

/// The nullification certificate type of a suite.
pub type NullificationOf<S> = <<S as Scheme>::Nullify as Verifier>::Certificate;

/// The V-QC and L-QC bundle type of a suite.
pub type BundleOf<S> = <<S as Scheme>::Ordinary as Bundler>::Bundle;

/// The signature type of a suite's ordinary keys.
pub type OrdinarySignature<S> = <<S as Scheme>::Ordinary as certificate::Attester>::Signature;

/// The signature type of a suite's data-availability keys.
pub type DaSignature<S> = <<S as Scheme>::Da as certificate::Attester>::Signature;

/// The signature type of a suite's nullification keys.
pub type NullifySignature<S> = <<S as Scheme>::Nullify as certificate::Attester>::Signature;

/// A suite of signature schemes for Multimmit's three key roles.
///
/// Implementors are marker types. Protocol objects are generic over a suite, and a [`Generic`]
/// holds one instance of each role scheme for an epoch. Every role must be constructed over the
/// same ordered set of [`Self::Name`] identities.
///
/// # Security
///
/// - Key registration for [`Self::Ordinary`] must rule out rogue-key attacks when bundling
///   attestations across subjects.
/// - [`Self::Da`] forms certificates at `n - 2f` ([`Available`]), and [`Self::Nullify`] at
///   `2f + 1`.
///
/// # Encoding
///
/// Signatures, certificates and bundles must decode from their canonical encoding only. Artifact
/// identifiers hash the received bytes, so a second accepted encoding would give one artifact two
/// identifiers.
pub trait Scheme: Clone + Debug + Default + Eq + Hash + Send + Sync + 'static {
    /// The name identifying each participant in the roster.
    type Name: Array;

    /// Signs blocks and view messages and bundles the attestations for V-QCs and L-QCs.
    ///
    /// Sealing needs the exact width of each missing producer signature to check the
    /// export size before fencing the epoch partition.
    type Ordinary: Bundler
        + for<'a> certificate::Signer<
            Name = Self::Name,
            Signature: FixedSize,
            Subject<'a, RoleDigest> = OrdinarySubject,
        >;

    /// Signs data-availability votes and forms DA certificates.
    type Da: for<'a> certificate::Signer<
            Name = Self::Name,
            Faults = Available,
            Subject<'a, RoleDigest> = &'a DaSubject,
        >;

    /// Signs nullify shares and forms nullifications.
    type Nullify: for<'a> certificate::Signer<
            Name = Self::Name,
            Faults = NullifyFaults,
            Subject<'a, RoleDigest> = &'a NullifySubject,
        >;

    /// Check any additional relationships required between the three role
    /// handles, their epoch parameters and their key commitment. Called by
    /// [Generic::new] after validating committee size and local membership.
    fn validate_roles(_scheme: &Generic<Self>) -> Result<(), Error> {
        Ok(())
    }

    /// Returns the decoding configuration of a DA certificate in a committee of `participants`.
    fn da_certificate_config(participants: usize) -> <DaCertificateOf<Self> as Read>::Cfg;

    /// Returns the decoding configuration of a nullification in a committee of `participants`.
    fn nullification_config(participants: usize) -> <NullificationOf<Self> as Read>::Cfg;

    /// Returns how many distinct signers a DA certificate represents, or `None` when the suite's
    /// DA certificates do not reveal their signers (threshold signatures).
    ///
    /// The count is read without verifying the certificate.
    fn da_signers(da: &Self::Da, certificate: &DaCertificateOf<Self>) -> Option<usize>;

    /// Returns whether judging `artifact` needs public material this verifier lacks, such as a
    /// signing forest from an earlier epoch.
    ///
    /// Ask before verifying, since the material can arrive meanwhile. Return `false` if the artifact
    /// is invalid whatever the missing material holds.
    fn lacks_evidence<H: Hasher>(
        _scheme: &Generic<Self>,
        _artifact: &Artifact<Self, H::Digest>,
    ) -> bool {
        false
    }

    /// Writes a stable, domain-unique identifier for this signature suite into `hasher`.
    ///
    /// Use fixed protocol constants so the commitment is stable across compilers and builds.
    fn write_suite_id(hasher: &mut sha256::Sha256);

    /// Returns whether the signer can ever issue `count` more control signatures.
    ///
    /// A suite with one-time keys answers `false` once [Self::reserve] would wait forever.
    #[cfg(not(target_arch = "wasm32"))]
    fn can_reserve(_scheme: &Generic<Self>, _count: usize) -> bool {
        true
    }

    /// Reserves signing capacity for `count` requests authorized together.
    ///
    /// A suite with one-time keys may wait for fresh keys before the voter assigns
    /// workers. The reserved handle and its clones share the reservation.
    /// They must never reuse a key, including after a canceled wait or a
    /// partially completed batch. A suite whose signers never run out returns
    /// `None`, and callers sign with `scheme` directly.
    ///
    /// `control` permits use of capacity reserved for view progress or for
    /// completing outstanding producer signatures after fencing the epoch.
    #[cfg(not(target_arch = "wasm32"))]
    fn reserve(
        _scheme: &Generic<Self>,
        _count: usize,
        _control: bool,
    ) -> Option<impl Future<Output = Result<Generic<Self>, Error>> + Send + use<Self>> {
        None::<core::future::Ready<Result<Generic<Self>, Error>>>
    }
}

/// A message the caller has already verified under this epoch's namespaces and keys.
///
/// Batch verification trusts these messages. Only supply a vote or novote after checking its
/// signature for the exact signer and subject. The verifier attaches the attestation to the
/// matching [term](commonware_cryptography::certificate::Term) in the certificate transcript.
/// With individual signatures, a different signature for the same term still needs verification.
///
/// A leader block can skip the check for an anchor only when the entire DA certificate matches.
/// A different certificate for the same header still needs verification.
#[derive(Debug)]
pub enum Verified<'a, S: Scheme, D: Digest> {
    /// An ordinary vote whose signature has been verified.
    Vote(&'a Vote<S, D>),
    /// An attributed abstention whose signature has been verified.
    NoVote(&'a NoVote<S>),
    /// A data-availability certificate that has been verified or recovered locally.
    DaCertificate(&'a DaCertificate<S, D>),
}

impl<S: Scheme, D: Digest> Clone for Verified<'_, S, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Scheme, D: Digest> Copy for Verified<'_, S, D> {}
