//! Core domain types, protocol constants, and QMDB key/value encodings.
//!
//! All core block, header, transaction, and storage-key types are generic over
//! the Commonware [`Hasher`](commonware_cryptography::Hasher) and
//! [`PublicKey`](commonware_cryptography::PublicKey) (and therefore its
//! [`Signature`](commonware_cryptography::Signature)). The EVM itself uses
//! SHA-256 for `KECCAK256`, `EXTCODEHASH`, and log blooms in this experiment,
//! while QMDB merkleization, storage-slot keying, erasure coding, block
//! digests, and transaction digests use the caller's chosen `H: Hasher`.

pub mod hash_chain;
pub mod header;
pub mod receipt;
pub mod state;
pub mod tx;

use commonware_consensus::types::{TermLength, ViewDelta};
use commonware_utils::{NZU16, NZU32, NZU64, NZUsize};
pub use hash_chain::{
    HASH_CHAIN_AUTH_SIZE, HASH_CHAIN_CHAINS, HASH_CHAIN_LEN, HASH_CHAIN_SIG_SIZE, HASH_CHAIN_STEPS,
    HASH_CHAIN_TARGET_SUM, HashChainAccount, HashChainKeyRegistry, HashChainRotation, HashChainSig,
    HashChainVerifyItem, OwnedHashChainVerifyItem, derive_hash_chain_address,
    verify_hash_chain_all_parallel, verify_hash_chain_batch_parallel, verify_hash_chain_one,
    verify_hash_chain_owned_all_parallel, verify_hash_chain_owned_chunks_parallel,
};
pub use header::{Block, Header, MAX_BLOCK_BODY_BYTES};
pub use receipt::{
    CompactEoaReceipt, CompactEoaReceiptChunk, LogRecord, Receipt, ReceiptStatus, receipts_root,
    receipts_root_compact_eoa_chunks_parallel, receipts_root_compact_eoa_parallel,
    receipts_root_parallel,
};
pub use state::{
    AccountKey, AccountRecord, CodeBytes, CodeHashKey, MAX_CONTRACT_CODE_SIZE, StorageSlotValue,
    account_key, code_hash_key, derive_address, storage_db_key, storage_slot_value,
    storage_value_to_u256,
};
use std::{
    num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize},
    time::Duration,
};
pub use tx::{
    AccessListEntry, AccessMode, MAX_ACCESS_LIST_ACCOUNTS, MAX_ACCESS_LIST_STORAGE_KEYS,
    MAX_INITCODE_SIZE, MAX_TX_CALLDATA_SIZE, MAX_TX_ENCODED_SIZE, SignedTx, TX_TYPE_BYTE,
    TX_TYPE_INIT_BYTE, TxSenderAuth, UnsignedTx, VerifiedTx, VerifiedTxRef, txs_root,
    txs_root_from_hashes, txs_root_from_hashes_parallel,
};

/// Globally unique namespace for consensus votes and certificates.
pub const CONSENSUS_NAMESPACE: &[u8] = b"_COMMONWARE_EXAMPLES_EVM_CONSENSUS";

/// Globally unique namespace for P2P transport handshakes.
pub const P2P_NAMESPACE: &[u8] = b"_COMMONWARE_EXAMPLES_EVM_P2P";

/// Default chain ID for the example EVM network.
pub const DEFAULT_CHAIN_ID: u64 = 13370;

/// Default block gas limit (300 Mgas to support high-throughput parallel blocks).
pub const DEFAULT_BLOCK_GAS_LIMIT: u64 = 300_000_000;

/// Default minimum base fee (in wei).
pub const DEFAULT_BASE_FEE: u128 = 1_000_000_000;

/// Maximum transactions admitted in a single block.
pub const MAX_BLOCK_TXS: usize = 65_536;

/// Maximum logs emitted by a single transaction receipt.
pub const MAX_RECEIPT_LOGS: usize = 256;

/// Maximum topics per EVM log (LOG0..LOG4).
pub const MAX_LOG_TOPICS: usize = 4;

/// Maximum data bytes per EVM log.
pub const MAX_LOG_DATA_SIZE: usize = 32 * 1024;

/// Default number of blocks per fixed consensus epoch (~24 hours at ~100 ms/block).
///
/// Deterministic simulations override this to shorter values to exercise
/// on-chain validator committee rotations across epoch boundaries.
pub const DEFAULT_BLOCKS_PER_EPOCH: NonZeroU64 = NZU64!(864_000);

/// Default stable-leader term length in Simplex views (~1 hour at ~100 ms/block).
pub const DEFAULT_TERM_LENGTH: TermLength = TermLength::new(NZU32!(36_000));

/// Default stall timeout before evicting an unresponsive stable leader.
pub const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Default optimistic validation lookahead within a stable leader's term.
pub const DEFAULT_OPTIMISTIC_VIEWS: ViewDelta = ViewDelta::new(2);

/// Maximum allowed forward timestamp jump (in seconds) relative to the parent block.
pub const MAX_TIMESTAMP_STEP_SECS: u64 = 60;

/// Maximum validators permitted in the on-chain validator committee.
pub const MAX_PARTICIPANTS: NonZeroU32 = NZU32!(64);

/// Default page size for QMDB and archive page caches.
pub const PAGE_SIZE: NonZeroU16 = NZU16!(4096);

/// Default number of pages retained in each page cache.
pub const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(2048);

/// Default buffer size for journal reads and writes.
pub const IO_BUFFER_SIZE: NonZeroUsize = NZUsize!(1024 * 1024);

/// Default actor mailbox capacity.
pub const MAILBOX_SIZE: NonZeroUsize = NZUsize!(128);

/// Default archive items per section.
pub const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(1024);

/// Default QMDB state-sync batch size.
pub const SYNC_BATCH_SIZE: NonZeroU64 = NZU64!(64);
