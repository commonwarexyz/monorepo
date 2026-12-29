//! Dual-lane parallel execution engine with EIP-7928 proposer-built Block Access Lists.
//!
//! - **Lane 0 ([`fast_eoa`])**: Direct-slot Fast-EOA classification for pure value transfers
//!   between non-contract, non-delegated EOAs (contracts, precompiles, and EIP-7702 `0xef0100`
//!   delegated accounts are automatically demoted).
//! - **Lane 1 ([`scheduler`])**: Union-Find connected-component conflict graph + Longest
//!   Processing Time (LPT) bin packing with Strict Access List violation charging.
//! - **Lane 2 ([`bal`])**: Native `evm2` EIP-7928 proposer BAL construction and parallel follower
//!   execution over `commonware_parallel::Strategy` with strict BAL equality verification.

pub mod bal;
pub mod fast_eoa;
pub mod scheduler;

pub use bal::{
    BalBlockExecution, decode_bal, encode_bal, execute_follower_parallel_bal,
    execute_proposer_with_bal, extract_bal_preload_keys,
};
pub use fast_eoa::{EIP7702_DELEGATION_PREFIX, is_eip7702_delegated, is_fast_eoa_candidate};
pub use scheduler::{
    AccessMode, DeclaredAccess, ScheduledBin, StrictAccessDb, StrictAccessViolation,
    schedule_conflict_groups,
};
