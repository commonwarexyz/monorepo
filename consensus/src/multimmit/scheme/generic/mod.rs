//! Multimmit's signing, verification, and assembly over any [`Scheme`] suite.
//!
//! # Verification
//!
//! Every artifact decomposes into role checks after its structural checks: ordinary attestations
//! and aggregates, data-availability attestations and certificates, and nullify attestations and
//! nullifications. No signature is checked for an artifact that fails its structural checks.
//! Batch verification checks the ordinary checks of many artifacts with one
//! [`verify_aggregates`] call, the attestations of the other roles grouped by subject, and the
//! certificates of each role as one batch, and attributes every failure to the artifact that
//! contributed the failing check.
//!
//! [`verify_aggregates`]: commonware_cryptography::certificate::Aggregator::verify_aggregates

/// Declares a method public under the `mocks` feature, so benches and tests outside the crate
/// can drive it directly, and crate-private otherwise.
macro_rules! mocks_pub {
    ($(#[$meta:meta])* fn $($item:tt)*) => {
        #[cfg(any(test, feature = "mocks"))]
        $(#[$meta])*
        pub fn $($item)*

        #[cfg(not(any(test, feature = "mocks")))]
        $(#[$meta])*
        pub(crate) fn $($item)*
    };
}

mod assemble;
mod batch;
mod checks;
mod closing;
#[cfg(not(target_arch = "wasm32"))]
mod sign;
mod transcript;

use super::{Available, DaCertificateOf, RoleDigest, Scheme, bls12381};
use crate::{
    Epochable,
    multimmit::{
        checkpoint,
        config::Parameters,
        types::{ChainId, ChainLimits, CodecConfig, Error as TypesError, LeaderBlock, VoteBody},
    },
    types::Epoch,
};
#[cfg(any(test, feature = "mocks", not(target_arch = "wasm32")))]
pub use assemble::SignatureVerification;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use batch::CertificateVotes;
use commonware_cryptography::{
    Digest, Hasher as _, Sha256,
    bls12381::primitives::variant::Variant,
    certificate::{self, Membership, Roster as _},
};
use commonware_utils::{Array, Faults as _, Participant, ordered::Set};
use core::fmt;
use std::sync::Arc;

/// An error while constructing or verifying a Multimmit cryptographic artifact.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The scheme has no local signing material.
    #[error("scheme is verifier-only")]
    VerifierOnly,
    /// The local key does not own the producer or leader role.
    #[error("unexpected signer")]
    Signer,
    /// A signature, aggregate, attestation, or certificate is invalid.
    #[error("invalid signature")]
    Signature,
    /// The supplied messages do not form the required certificate quorum.
    #[error("invalid quorum")]
    Quorum,
    /// A compact transcript does not reconstruct the supplied messages.
    #[error("invalid vote transcript")]
    Transcript,
    /// The object belongs to another epoch.
    #[error("epoch mismatch")]
    Context,
    /// The producer chain is outside the configured chain range.
    #[error("chain out of range")]
    Chain,
    /// A protocol object failed structural validation.
    #[error(transparent)]
    Types(#[from] TypesError),
    /// The roster was verified under another namespace.
    #[error("roster namespace mismatch")]
    Namespace,
    /// The roster does not have exactly one entry per committee participant.
    #[error("roster size does not match the committee")]
    Participants,
    /// Two roster entries share an identity or an ordinary key.
    #[error("duplicate roster entry")]
    DuplicateParticipant,
    /// An ordinary public key or its registration proof is invalid.
    #[error("invalid proof of knowledge")]
    ProofOfKnowledge,
    /// A threshold sharing has the wrong size or threshold, or a zero or repeated key.
    #[error("invalid threshold sharing")]
    Sharing,
    /// The DA and nullification sharings share a group identity.
    #[error("threshold roles share a group identity")]
    SharedIdentity,
    /// The ordinary key is not in the roster.
    #[error("ordinary key is not in the roster")]
    UnknownKey,
    /// A threshold share does not belong to the local participant or to its sharing.
    #[error("threshold share mismatch")]
    Share,
    /// The epoch runs payment chains, whose receipts count DA signers, but the suite's DA
    /// certificates do not reveal their signers.
    #[error("payment chains need attributable DA certificates")]
    Receipts,
    /// The chain does not run payments or the certificate lacks a receipt quorum.
    #[error("not a receipt")]
    Receipt,
    /// The role schemes do not agree on the local participant.
    #[error("role schemes disagree on the local participant")]
    Membership,
    /// The threshold roles hold no public sharing, so they cannot check or recover attestations.
    #[error("threshold sharings unavailable")]
    SharingUnavailable,
}

/// The outcome of an optimistic data-availability assembly that did not produce a certificate.
///
/// [`Self::InvalidShares`] carries the attribution pass's answer: every named signer
/// supplied an attestation that fails on its own.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum DaRecoveryError {
    /// The assembly could not be attempted against these attestations at all.
    #[error(transparent)]
    Scheme(#[from] Error),
    /// The assembled certificate is invalid, and exactly these signers supplied invalid
    /// attestations.
    #[error("invalid data-availability attestations")]
    InvalidShares(Vec<Participant>),
}

/// A group key can verify recovered certificates without a public sharing.
#[derive(Clone)]
enum Role<R, V> {
    Full(R),
    Certificates(V),
}

impl<R, V> Role<R, V> {
    const fn full(&self) -> Option<&R> {
        match self {
            Self::Full(role) => Some(role),
            Self::Certificates(_) => None,
        }
    }
}

/// Commits to a suite's stable identifier, ordered participant identities and signing keys,
/// and any role group identities.
pub(super) fn commit_suite_keys<S, I, K, G>(
    identities: I,
    signing_keys: K,
    group_keys: G,
) -> RoleDigest
where
    S: Scheme,
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: AsRef<[u8]>,
    K: IntoIterator,
    K::IntoIter: ExactSizeIterator,
    K::Item: AsRef<[u8]>,
    G: IntoIterator,
    G::IntoIter: ExactSizeIterator,
    G::Item: AsRef<[u8]>,
{
    const DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_SUITE_KEYS";
    const VERSION: u8 = 1;
    let mut suite_hasher = Sha256::default();
    S::write_suite_id(&mut suite_hasher);
    let suite_digest = suite_hasher.finalize().1;

    let identities = identities.into_iter();
    let signing_keys = signing_keys.into_iter();
    let group_keys = group_keys.into_iter();
    debug_assert_eq!(identities.len(), signing_keys.len());

    let mut hasher = Sha256::default();
    hasher
        .update(DOMAIN)
        .update(&[VERSION])
        .update(suite_digest.as_ref())
        .update(&(identities.len() as u64).to_be_bytes());
    for (identity, key) in identities.zip(signing_keys) {
        let identity = identity.as_ref();
        let key = key.as_ref();
        hasher
            .update(&(identity.len() as u64).to_be_bytes())
            .update(identity)
            .update(&(key.len() as u64).to_be_bytes())
            .update(key);
    }
    hasher.update(&(group_keys.len() as u64).to_be_bytes());
    for group in group_keys {
        let group = group.as_ref();
        hasher
            .update(&(group.len() as u64).to_be_bytes())
            .update(group);
    }
    hasher.finalize().1
}

/// Multimmit's signing and verification for one epoch over the suite `S`.
///
/// A [`Generic`] holds one scheme per role (see [`Scheme`]) and the epoch [`Parameters`] it
/// checks every protocol object against. Each concrete suite provides constructors that verify
/// its key registration and build all three roles over one participant set, for example
/// [`bls12381::Scheme::signer`](super::bls12381::Scheme::signer).
///
/// A signer holds signing material for every role at one participant index; a verifier holds
/// none. Some roles also support verifying only certificates, which then cannot check or
/// assemble that role's attestations.
#[derive(Clone)]
pub struct Generic<S: Scheme> {
    parameters: Arc<Parameters>,
    ordinary: S::Ordinary,
    da: Role<S::Da, S::DaVerifier>,
    nullify: Role<S::Nullify, S::NullifyVerifier>,
    suite_keys: RoleDigest,
}

impl<S: Scheme> fmt::Debug for Generic<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Generic")
            .field("suite", &S::default())
            .field("epoch", &self.parameters.epoch())
            .field("participants", &self.participants().len())
            .field("me", &self.me())
            .finish()
    }
}

impl<P: Array, V: Variant, R: bls12381::DaRole> Generic<bls12381::Scheme<P, V, R>> {
    /// Derives an aggregation scheme from this committee's nullification sharing under `namespace`.
    ///
    /// A signer signs checkpoint shares, and a full verifier checks shares and certificates.
    /// Returns `None` when this instance holds only the group key. Use
    /// [`Self::checkpoint_verifier`] to verify recovered certificates with that key.
    pub fn checkpoint(&self, namespace: &[u8]) -> Option<checkpoint::Scheme<P, V>> {
        Some(self.nullify()?.checkpoint(namespace))
    }

    /// Derives a verifier for recovered checkpoint certificates under `namespace`.
    pub fn checkpoint_verifier(&self, namespace: &[u8]) -> checkpoint::CertificateVerifier<V> {
        let identity = match &self.nullify {
            Role::Full(scheme) => scheme.identity(),
            Role::Certificates(verifier) => verifier.identity(),
        };
        checkpoint::CertificateVerifier::new(namespace, *identity)
    }
}

impl<S: Scheme> Generic<S> {
    /// For roles that all use the participant identity as their public key.
    pub(crate) fn from_identities(
        parameters: &Arc<Parameters>,
        ordinary: S::Ordinary,
        da: S::Da,
        nullify: S::Nullify,
    ) -> Result<Self, Error> {
        let suite_keys = commit_suite_keys::<S, _, _, _>(
            ordinary.participants().iter(),
            ordinary.participants().iter(),
            core::iter::empty::<&[u8]>(),
        );
        Self::new(parameters, ordinary, da, nullify, suite_keys)
    }

    /// Combines one scheme per role into a Multimmit scheme for the epoch `parameters`.
    ///
    /// All roles must be constructed under `parameters`'s namespace over the same ordered
    /// participant set, which suite constructors guarantee. Fails when the ordinary participant
    /// set does not match the committee size, when the epoch runs payment chains
    /// ([`Parameters::payments`]) over DA certificates that do not reveal their signers, or when
    /// the roles disagree on whether and where the local participant signs.
    ///
    /// Custom suites must bind their protocol identifier, ordered participant
    /// identities, signing keys and any threshold group keys in `suite_keys`.
    /// Signers and verifiers must compute the same commitment.
    pub fn new(
        parameters: &Arc<Parameters>,
        ordinary: S::Ordinary,
        da: S::Da,
        nullify: S::Nullify,
        suite_keys: RoleDigest,
    ) -> Result<Self, Error> {
        Self::validate(parameters, &ordinary)?;
        let signer = |membership: Option<Membership>| membership.and_then(|m| m.signer());
        let me = signer(ordinary.me());
        if signer(da.me()) != me || signer(nullify.me()) != me {
            return Err(Error::Membership);
        }
        Ok(Self {
            parameters: Arc::clone(parameters),
            ordinary,
            da: Role::Full(da),
            nullify: Role::Full(nullify),
            suite_keys,
        })
    }

    /// Combines a public roster with verifiers for complete certificates only.
    pub(super) fn certificates_only_committed(
        parameters: &Arc<Parameters>,
        ordinary: S::Ordinary,
        da: S::DaVerifier,
        nullify: S::NullifyVerifier,
        suite_keys: RoleDigest,
    ) -> Result<Self, Error> {
        Self::validate(parameters, &ordinary)?;
        if ordinary.me().and_then(|m| m.signer()).is_some() {
            return Err(Error::Membership);
        }
        Ok(Self {
            parameters: Arc::clone(parameters),
            ordinary,
            da: Role::Certificates(da),
            nullify: Role::Certificates(nullify),
            suite_keys,
        })
    }

    /// Returns the canonical commitment to this suite identifier and its committee public keys.
    pub const fn suite_keys_commitment(&self) -> RoleDigest {
        self.suite_keys
    }

    fn validate(parameters: &Parameters, ordinary: &S::Ordinary) -> Result<(), Error> {
        let codec = parameters.codec_config();
        debug_assert_eq!(
            Available::quorum(codec.participants()) as usize,
            codec.da_quorum()
        );
        if parameters.payments() && !<S::Da as certificate::Scheme>::is_attributable() {
            return Err(Error::Receipts);
        }
        let participants = ordinary.participants().len();
        if participants == 0 || participants != codec.participants() {
            return Err(Error::Participants);
        }
        Ok(())
    }

    /// The successor wire layout and producer continuity are known before selection.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn successor_verifier(&self, since: &[Epoch]) -> Self {
        let mut verifier = self.clone();
        Arc::make_mut(&mut verifier.parameters).set_checkpoint_state(true, since);
        verifier
    }

    /// Rebind after changing a test leader schedule.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn with_parameters(mut self, parameters: Arc<Parameters>) -> Self {
        debug_assert!(
            self.parameters.epoch() == parameters.epoch()
                && self.parameters.namespace() == parameters.namespace()
                && self.parameters.codec_config() == parameters.codec_config()
                && self.parameters.producers() == parameters.producers(),
            "committee, namespace and encoding must match"
        );
        self.parameters = parameters;
        self
    }

    /// Returns the epoch parameters this scheme signs and verifies under.
    pub const fn parameters(&self) -> &Arc<Parameters> {
        &self.parameters
    }

    /// Returns the ordered identity-key committee.
    pub fn participants(&self) -> &Set<S::Name> {
        self.ordinary.participants()
    }

    /// Returns this instance's participant index when it can sign.
    pub fn me(&self) -> Option<Participant> {
        self.ordinary
            .me()
            .and_then(|membership| membership.signer())
    }

    /// Returns the immutable decoding and quorum limits for this epoch.
    pub fn codec_config(&self) -> CodecConfig {
        self.parameters.codec_config()
    }

    /// Returns the ordinary role scheme.
    pub const fn ordinary(&self) -> &S::Ordinary {
        &self.ordinary
    }

    /// Returns the data-availability role scheme, if shares can be verified.
    pub const fn da(&self) -> Option<&S::Da> {
        self.da.full()
    }

    /// Returns the nullification role scheme, if shares can be verified.
    pub const fn nullify(&self) -> Option<&S::Nullify> {
        self.nullify.full()
    }

    /// Returns how many DA votes form a payment chain's receipt: `n - f`.
    pub fn receipt_quorum(&self) -> usize {
        self.codec_config().view_quorum()
    }

    /// Returns how many distinct signers a DA certificate aggregates, or `None` when the suite's
    /// DA certificates do not reveal their signers. The certificate is not verified.
    pub fn da_signers(&self, certificate: &DaCertificateOf<S>) -> Option<usize> {
        S::da_signers(self.da(), certificate)
    }

    /// Returns whether a DA certificate counts at least [`Self::receipt_quorum`] signers. The
    /// certificate is not verified.
    pub fn is_receipt(&self, certificate: &DaCertificateOf<S>) -> bool {
        self.da_signers(certificate)
            .is_some_and(|signers| signers >= self.receipt_quorum())
    }

    fn ensure_epoch(&self, epoch: Epoch) -> Result<(), Error> {
        if epoch != self.parameters.epoch() {
            return Err(Error::Context);
        }
        Ok(())
    }

    /// Returns the epoch's per-chain path limits when chains differ, or `None` when every chain
    /// has the codec bounds.
    ///
    /// Leader blocks and vote bodies checked against the epoch's codec configuration are bounded
    /// by it, so with uniform limits that bound already holds each chain to its own. A V-QC's
    /// conflicting ballots are not checked against it and need the chain limits regardless.
    fn distinct_chain_limits(&self) -> Option<&ChainLimits> {
        let limits = self.parameters.chain_limits();
        (!limits.is_uniform()).then_some(limits)
    }

    /// Checks a leader block's epoch and structure, holding each chain to its own path limits.
    fn ensure_leader<D: Digest>(&self, leader: &LeaderBlock<S, D>) -> Result<(), Error> {
        self.ensure_epoch(leader.epoch())?;
        leader.validate(self.codec_config())?;
        if let Some(limits) = self.distinct_chain_limits() {
            leader.validate_chain_limits(limits)?;
        }
        Ok(())
    }

    /// Checks a vote body's epoch and structure, holding each chain to its own path limits.
    fn ensure_vote_body<D: Digest>(&self, body: &VoteBody<D>) -> Result<(), Error> {
        self.ensure_epoch(body.epoch())?;
        body.validate(self.codec_config())?;
        if !body.valid_phase(self.codec_config()) {
            return Err(Error::Transcript);
        }
        if let Some(limits) = self.distinct_chain_limits() {
            body.validate_chain_limits(limits)?;
        }
        Ok(())
    }

    /// Returns whether `chain` is one of the configured producer chains.
    fn chain_in_range(&self, chain: ChainId) -> bool {
        (chain.get() as usize) < self.codec_config().chains()
    }

    fn ensure_header<D: Digest>(
        &self,
        header: &crate::multimmit::types::TransactionBlockHeader<D>,
    ) -> Result<(), Error> {
        self.ensure_chain(header.chain())?;
        self.ensure_epoch(header.epoch())?;
        let payment = self.parameters.payment_chain(header.chain())
            && (self.codec_config().closing_view().is_some() || self.codec_config().successor);
        if header.context().reference().is_some() != payment {
            return Err(Error::Transcript);
        }
        if let Some((origin_epoch, _)) = header.context().origin() {
            let since = self.parameters.chain_since(header.chain());
            if self.parameters.payment_chain(header.chain())
                || origin_epoch < since
                || origin_epoch >= self.parameters.epoch()
            {
                return Err(Error::Transcript);
            }
        }
        Ok(())
    }

    fn ensure_chain(&self, chain: ChainId) -> Result<(), Error> {
        if !self.chain_in_range(chain) {
            return Err(Error::Chain);
        }
        Ok(())
    }

    fn producer(&self, chain: ChainId) -> Result<Participant, Error> {
        self.parameters.producer(chain).ok_or(Error::Chain)
    }
}

impl<S: Scheme> Epochable for Generic<S> {
    fn epoch(&self) -> Epoch {
        self.parameters.epoch()
    }
}
