//! Consensus blocks, authenticated state and finalized execution outcomes.

pub mod block;
pub mod shard;
pub mod state;

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes};
pub use block::{BlockLimits, EvmBlock, MAX_TX_BYTES};
use commonware_cryptography::keccak256;
use commonware_cryptography_wots_c::consensus::EpochCommitment;
use commonware_evm_rules::CanonicalReceipt;
use commonware_storage::{merkle::mmr, qmdb::sync};
pub use state::{
    AccountDiff, AccountKey, AccountRecord, CodeBytes, CodeDiff, CodeHashKey, MAX_CODE_SIZE,
    StateDiff, StorageDiff, StorageSlotValue, storage_db_key,
};
use std::time::SystemTime;

/// The WOTS+C tree commitment and the fallback roster hash. A light client
/// authenticates both against the same epoch boundary.
pub type VotingCommitment = (EpochCommitment<keccak256::Digest>, keccak256::Digest);

/// Domain separator for Simplex consensus messages.
pub const CONSENSUS_NAMESPACE: &[u8] = b"_COMMONWARE_EVM_CONSENSUS";

/// Domain separator for authenticated P2P transport.
pub const P2P_NAMESPACE: &[u8] = b"_COMMONWARE_EVM_P2P";

/// Domain separator for transaction signing.
pub const TX_NAMESPACE: &[u8] = b"_COMMONWARE_EVM_TX";

/// The default epoch fits one voting tree per validator.
pub const DEFAULT_BLOCKS_PER_EPOCH: u64 = crate::consensus::wots::EPOCH_LENGTH;

/// A sequencer can propose for an entire epoch of successful views.
/// A timeout can still advance to the next term early.
pub const DEFAULT_TERM_LENGTH: u64 = DEFAULT_BLOCKS_PER_EPOCH;

/// Authenticated 3-QMDB roots and sync targets committed by each block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QmdbRoots {
    /// Canonical root of `AccountsQmdb`.
    pub accounts_root: keccak256::Digest,
    /// Canonical root of `StorageQmdb`.
    pub storage_root: keccak256::Digest,
    /// State-sync target (ops root + range) for `AccountsQmdb`.
    pub accounts_target: sync::Target<mmr::Family, keccak256::Digest>,
    /// State-sync target (ops root + range) for `StorageQmdb`.
    pub storage_target: sync::Target<mmr::Family, keccak256::Digest>,
    /// State-sync target (ops root + range) for `CodeQmdb`.
    pub code_target: sync::Target<mmr::Family, keccak256::Digest>,
}

/// Complete finalized block event delivered asynchronously to [`crate::outbox::FinalizedBlockSink`].
///
/// A downstream writer must support every transaction and receipt type in the block.
#[derive(Clone, Debug)]
pub struct FinalizedBlock {
    /// Local time at the start of the post-apply callback, before outbox delivery.
    pub finalized_at: SystemTime,
    /// Consensus-committed canonical Osaka Ethereum header.
    pub header: Header,
    /// Exact `header.hash_slow()`.
    pub hash: B256,
    /// Canonical raw EIP-2718 transaction bytes.
    pub transactions: Vec<Bytes>,
    /// Pre-recovered transaction senders (parallel to `transactions`).
    pub senders: Vec<Address>,
    /// Canonical EIP-658 receipts (parallel to `transactions`).
    pub receipts: Vec<CanonicalReceipt>,
    /// Deduplicated state changes applied by this block (`StateDiff::default()` at block 0).
    pub diff: StateDiff,
    /// Authenticated 3-QMDB roots and sync targets after applying this block.
    pub qmdb_roots: QmdbRoots,
    /// Rule identifier for replay of the next block.
    pub next_fork: B256,
    /// Voting commitments for the next epoch on a boundary block.
    pub voting_commitment: Option<VotingCommitment>,
    /// Canonical bytes of the proposing validator's stable name.
    pub leader: Bytes,
    /// Encoded consensus block size, excluding transport framing.
    pub encoded_bytes: usize,
    /// Consensus epoch of this block.
    pub epoch: u64,
    /// Consensus view of this block.
    pub view: u64,
}

impl FinalizedBlock {
    /// Returns the block height (`header.number`).
    pub const fn number(&self) -> u64 {
        self.header.number
    }
}

/// Top-level error type returned by `commonware-evm` library operations.
#[derive(Debug, thiserror::Error)]
pub enum EvmError {
    /// A required networking actor stopped during startup.
    #[error("validator network closed")]
    Closed,
    /// Invalid configuration.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// Execution failure.
    #[error("execution failed: {0}")]
    Execution(String),
    /// Staking or committee policy error.
    #[error("staking policy error: {0}")]
    Policy(#[from] commonware_evm_rules::PolicyError),
    /// Mempool error.
    #[error("mempool error: {0}")]
    Mempool(#[from] crate::mempool::MempoolError),
}
