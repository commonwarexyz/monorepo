//! Pure, deterministic EVM execution rules shared by `commonware-evm` validators and
//! `exoware-evm` historical RPC/tracing replicas.
//!
//! This crate intentionally has **zero** dependency on `commonware-runtime`, `tokio`,
//! `commonware-storage`, or `commonware-consensus`. Every rule, precompile, and hook is a pure
//! function of its inputs and `evm2` host/database reads so it executes bit-for-bit identically
//! during live parallel consensus, sequential replay, and `exoware-evm`'s multi-round speculative
//! `eth_call` prefetch.

pub mod aa;
pub mod evm;
pub mod fee;
pub mod header;
pub mod receipt;
pub mod staking;
pub mod tx;

use alloy_primitives::{Address, Bytes, address, bytes};
use evm2::SpecId;

/// Active Ethereum hardfork specification (Osaka).
pub const ACTIVE_SPEC: SpecId = SpecId::OSAKA;

/// Default L1 chain identifier.
pub const DEFAULT_CHAIN_ID: u64 = 13_370;

/// Default block gas limit.
pub const DEFAULT_BLOCK_GAS_LIMIT: u64 = 300_000_000;

/// Default minimum / initial EIP-1559 base fee (1 gwei).
pub const DEFAULT_BASE_FEE: u64 = 1_000_000_000;

/// Default validator manager precompile address (`0x0000...0200`).
///
/// Placed at `0x0200` to avoid Osaka's EIP-7951 `P256VERIFY` precompile at `0x0100`.
pub const VALIDATOR_PRECOMPILE_ADDRESS: Address =
    address!("0000000000000000000000000000000000000200");

/// Native Account Abstraction manager precompile address (`0x0000...0201`).
pub const ACCOUNT_MANAGER_ADDRESS: Address = address!("0000000000000000000000000000000000000201");

/// Stateless FN-DSA-512 verification precompile address (`0x0000...0202`).
pub const FNDSA512_VERIFY_ADDRESS: Address = address!("0000000000000000000000000000000000000202");

/// Stateless ML-DSA-65 verification precompile address (`0x0000...0203`).
pub const MLDSA65_VERIFY_ADDRESS: Address = address!("0000000000000000000000000000000000000203");

/// Canonical EIP-2935 history storage system contract address (`0x0000F908...2935`).
pub const EIP2935_HISTORY_ADDRESS: Address = evm2::evm::HISTORY_STORAGE_ADDRESS;

/// Canonical EIP-2935 history storage contract runtime bytecode (77 bytes).
pub const EIP2935_HISTORY_BYTECODE: Bytes = bytes!(
    "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500"
);

/// Standard system precompile addresses initialized with `nonce = 1` at genesis so neither
/// EIP-161 empty-account pruning nor `exoware-evm` `ACCOUNT_CLEAR` ever wipes their storage.
pub const BASE_SYSTEM_ACCOUNTS: [Address; 2] =
    [VALIDATOR_PRECOMPILE_ADDRESS, ACCOUNT_MANAGER_ADDRESS];

/// Re-exports of primary rule types.
pub use aa::{
    AA_CRYPTO_NAMESPACE, AaAuthMode, AaError, AaSignerWitness, BootstrapKey, BootstrapSpec,
    IAccountManager, KeyType, TxAaNative, aa_precompiles, eip1271_digest, encode_key_blob,
    extract_tx_key_blob_hashes, pop_digest,
};
pub use evm::{
    CwHooks, build_evm, build_evm_with_policy, cw_precompiles, cw_tx_registry,
    run_eip2935_system_call,
};
pub use fee::{FeePolicy, eip1559_effective_gas_price, eip1559_next_base_fee};
pub use header::{
    EMPTY_REQUESTS_HASH, EMPTY_WITHDRAWALS_ROOT, ExtraData, ExtraDataError, build_osaka_header,
    compute_merkle_root, compute_state_root, compute_transactions_root,
};
pub use receipt::{CanonicalReceipt, compute_logs_bloom, compute_receipts_root};
pub use staking::{
    AdminValidatorPolicy, IValidatorManager, PolicyError, StakingPolicy, StateSnapshot,
    StaticCommitteePolicy,
};
pub use tx::{
    CwEvmExt, CwEvmTypes, CwTxEnvelope, CwTxResultExt, EoaPolicy, KEY_BLOB_TSTORE_ADDR,
    MAX_HYBRID_WINDOW_SECS, TxAuthContext, TxAuthRole,
};
