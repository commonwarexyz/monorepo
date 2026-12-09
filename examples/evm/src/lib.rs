//! Parallel EVM blockchain built on Commonware primitives.
//!
//! # Architecture
//!
//! ```text
//!  Private Client ---> [Closed Local Mempool] (static DoS checks, no P2P tx gossip)
//!                             |
//!                             v
//!  +-----------------------------------------------------------------------------+
//!  |  Erasure-Coded Simplex (Reed-Solomon + Stable Leaders) + Falcon-512         |
//!  |  - Post-quantum Falcon-512 attributable signatures (no DKG resharing)       |
//!  |  - On-chain Validator Set Precompile (0x...0200) drives fixed-epoch set     |
//!  +-----------------------------------------------------------------------------+
//!                             |  glue::stateful::Application
//!                             v
//!  +-----------------------------------------------------------------------------+
//!  |  3-QMDB Pre-Warmed Parallel Execution Pipeline                              |
//!  |  1. Plan mandatory read/write access lists -> get_many (RO) + stage (RW)    |
//!  |  2. O(T + A) watermark wave scheduler -> commonware-parallel scatter/gather |
//!  |  3. evm2 execution (hot path reads purely from pre-warmed memory snapshot)  |
//!  |  4. CurrentStaged::merkleize (zero index re-probes) + immutable CodeQmdb    |
//!  +-----------------------------------------------------------------------------+
//!                             |  P2P finalized blocks (non-voting verifier)
//!                             v
//!  +-----------------------------------------------------------------------------+
//!  |  Secondary Indexer Node (Constantinople pattern) ---> Exoware Store         |
//!  |  Standalone Ethereum JSON-RPC Server (Alloy + Axum) <-- reads Exoware       |
//!  +-----------------------------------------------------------------------------+
//! ```

pub mod consensus;
pub mod deploy;
pub mod evm;
pub mod indexer;
pub mod mempool;
pub mod metrics;
pub mod node;
pub mod parallel;
pub mod rpc;
pub mod state;
pub mod types;

#[cfg(test)]
#[global_allocator]
static TEST_GLOBAL: commonware_allocator::mimalloc::MiMalloc =
    commonware_allocator::mimalloc::MiMalloc::new(
        commonware_allocator::mimalloc::Config::DEFAULT,
    );

#[cfg(test)]
mod simulate;
