//! Parallel block execution via EIP-7928 proposer-built Block Access Lists (BAL).
//!
//! - **Proposer**: Executes the block with `evm2`'s native `BalContext` builder enabled,
//!   recording every account, storage slot, and balance/nonce/code change at its exact
//!   `BlockAccessIndex` (`0` = EIP-2935, `1..=N` = transactions, `N + 1` = post-block).
//! - **Follower**: Preloads 100% of BAL-referenced state in one batched QMDB round, executes all
//!   `N` transactions concurrently across `commonware_parallel::Strategy` (`Rayon`), folds
//!   detached `PendingState`s in order, rejects any state read outside the BAL, and strictly
//!   enforces `rebuilt_bal == block_bal`.

pub mod bal;

pub use bal::{
    BalBlockExecution, decode_bal, encode_bal, execute_follower_parallel_bal,
    execute_follower_parallel_bal_with_policy, execute_proposer_with_bal,
    execute_proposer_with_bal_limited, extract_bal_preload_keys, probe_eip2935_for_preload,
    probe_post_block_for_preload, probe_single_tx_for_preload,
};
