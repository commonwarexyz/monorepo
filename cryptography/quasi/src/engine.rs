//! Shared sealed consensus engine interface for Deterministic QUASI and Salted Sugar-QUASI.
//!
//! Both [crate::Variant] (Reed-Solomon Deterministic QUASI) and [crate::sugar::Variant]
//! (counter-free Salted Sugar-QUASI) implement [QuorumVariant], allowing [crate::consensus]
//! epoch trees, slot signers, quorum verifiers and chunk-major light-client proofs to share one
//! implementation with distinct domain separators and soundness checks.

use crate::{Label, SEED_LEN, consensus::EpochConfig};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_codec::{FixedArray, FixedSize};
use commonware_cryptography::{Digest, SecretHasher};
use commonware_cryptography_wots_c::chains::MAX_N;
use commonware_utils::Array;
use core::{fmt::Debug, hash::Hash, num::NonZeroUsize};
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::Zeroize;

/// Maximum encoded parameter header length across all quorum variants.
pub(crate) const MAX_PARAM_BYTES: usize = 24;

/// Domain-separation strings used by [crate::consensus] for one quorum scheme family.
#[derive(Clone, Copy)]
pub struct ConsensusDomains {
    pub(crate) node: &'static [u8],
    pub(crate) registration: &'static [u8],
    pub(crate) vote: &'static [u8],
    pub(crate) empty_root: &'static [u8],
    pub(crate) lc_signer_meta: &'static [u8],
    pub(crate) lc_chunk_leaf: &'static [u8],
    pub(crate) lc_empty_chunk_leaf: &'static [u8],
    pub(crate) lc_chunk_node: &'static [u8],
    pub(crate) lc_super_node: &'static [u8],
    pub(crate) lc_super_root: &'static [u8],
}

pub(crate) mod private {
    use super::{
        ConsensusDomains, EpochConfig, Label, MAX_N, MAX_PARAM_BYTES, NonZeroUsize, QuorumVariant,
        SEED_LEN, Vec,
    };
    use crate::rs::DIGEST_LEN;

    /// Internal engine bridging a [QuorumVariant] into [crate::consensus].
    pub trait ConsensusEngine: QuorumVariant {
        /// Per-subject precomputed state shared across every signer in a batch or certificate
        /// (an RS codeword for Deterministic QUASI, or a stretched 32-byte digest for Sugar-QUASI).
        type PreparedSubject: Send + Sync;

        /// Chain node and one-time public-key width in bytes (`16`).
        const NODE_LEN: usize;

        /// Globally unique domain separators for this scheme family.
        const DOMAINS: ConsensusDomains;

        /// Estimated chain-step work per vote for parallel batch partitioning.
        const VERIFY_WORK_PER_VOTE: usize;

        /// Minimum votes per parallel worker batch so small-L profiles fill wide SIMD lanes.
        const MIN_VERIFY_BATCH: NonZeroUsize;

        /// Whether arbitrary per-signer counter-mode slots are sound in a single certificate.
        ///
        /// Deterministic QUASI requires all signers in a certificate to authenticate the same
        /// assigned slot, whereas Salted Sugar-QUASI commits a fresh secret salt per slot.
        const SUPPORTS_COUNTER_MODE: bool;

        /// Hashes `parts` and truncates to `n` bytes (`n <= MAX_N`).
        fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N];

        /// Returns an all-zero placeholder one-time public key.
        fn zero_key() -> Self::Key;

        /// Decodes an `N`-byte slice into a one-time public key.
        fn decode_key(bytes: &[u8]) -> Self::Key;

        /// Generates an arbitrary one-time public key for conformance testing.
        #[cfg(feature = "arbitrary")]
        fn arbitrary_key(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self::Key>;

        /// Generates an arbitrary one-time signature for conformance testing.
        #[cfg(feature = "arbitrary")]
        fn arbitrary_sig(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self::Sig>;

        /// Writes canonical parameter bytes for `(Self, E)` into `out` and returns byte length.
        fn write_parameters<E: EpochConfig>(out: &mut [u8; MAX_PARAM_BYTES]) -> usize;

        /// Computes `count` consecutive one-time public keys starting at `start_counter`.
        fn public_keys_batch(
            seed: &[u8; SEED_LEN],
            label: Label,
            start_counter: u64,
            count: usize,
        ) -> Vec<Self::Key>;

        /// Computes the per-vote verification payload for a single signer without encoding the
        /// whole committee.
        fn single_vote_payload(
            digest: &[u8; DIGEST_LEN],
            participants: u32,
            participant: u32,
        ) -> [u8; DIGEST_LEN];

        /// Prepares shared per-subject state once for a batch or certificate.
        fn prepare_subject(digest: &[u8; DIGEST_LEN], participants: u32) -> Self::PreparedSubject;

        /// Extracts one participant's 32-byte verification payload from prepared subject state.
        fn vote_payload(subject: &Self::PreparedSubject, participant: u32) -> [u8; DIGEST_LEN];

        /// Statelessly signs one vote payload for `(seed, label, counter)`.
        fn sign_stateless_payload(
            seed: &[u8; SEED_LEN],
            label: Label,
            counter: u64,
            payload: &[u8; DIGEST_LEN],
        ) -> Self::Sig;

        /// Recovers one candidate public key from a single vote payload and signature.
        fn recover_key_single(
            label: Label,
            counter: u64,
            payload: &[u8; DIGEST_LEN],
            sig: &Self::Sig,
        ) -> Self::Key;

        /// Recovers candidate public keys for a batch of votes in one pooled SIMD chain execution.
        fn recover_keys_batch(
            items: &[(Label, u64, [u8; DIGEST_LEN], &Self::Sig)],
        ) -> Vec<Self::Key>;
    }

    pub trait SealedQuorum {
        type Engine: ConsensusEngine<
                ConsensusDigest = <Self as QuorumVariant>::ConsensusDigest,
                ConsensusHasher = <Self as QuorumVariant>::ConsensusHasher,
                Key = <Self as QuorumVariant>::Key,
                Sig = <Self as QuorumVariant>::Sig,
            >
        where
            Self: QuorumVariant;
    }
}

/// Sealed trait implemented by both Deterministic QUASI ([crate::Variant]) and Salted Sugar-QUASI
/// ([crate::sugar::Variant]) variants for use in [crate::consensus].
pub trait QuorumVariant:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedQuorum
{
    /// Full 32-byte digest for statements, tweaks and Merkle upper trees.
    type ConsensusDigest: Digest + FixedArray<32> + Zeroize;

    /// Hasher selected by the [crate::HashFamily].
    type ConsensusHasher: SecretHasher<Digest = Self::ConsensusDigest>;

    /// One-time public key stored at epoch tree leaves and subtree roots (`N` bytes).
    type Key: Array + FixedSize;

    /// One-time signature carried inside [crate::consensus::VoteSignature].
    type Sig: Array + FixedSize;

    /// Returns whether a committee of size `participants` over `slots` epoch slots satisfies
    /// this variant's `N3f1` soundness condition.
    fn supports_committee_for_slots(participants: u32, slots: usize) -> bool;
}
