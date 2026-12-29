//! Composable, post-quantum parallel EVM L1 validator library built on Commonware (`glue`,
//! `qmdb`, `simplex`, `marshal`, `p2p`, `stream`, `cryptography`) and `evm2`.
//!
//! # Architecture
//!
//! - [`rules`] (`commonware-evm-rules`): Pure, zero-runtime, zero-consensus EVM execution rules
//!   shared by both validators and downstream `exoware-evm` RPC/tracing replicas.
//! - [`node`] (`EvmNode::builder(...)`): Composable ~15-line library entrypoint parameterizable
//!   over consensus cryptography ([`consensus::FnDsa512Preset`], [`consensus::MlDsa65Preset`],
//!   [`consensus::Ed25519Preset`]), [`rules::StakingPolicy`], [`rules::FeePolicy`], and
//!   [`outbox::FinalizedBlockSink`].
//! - [`state`]: 3-QMDB authenticated state (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`) plugged
//!   into `commonware-glue`'s `glue::stateful::DatabaseSet`.
//! - [`outbox`]: Non-blocking local outbox decoupling `Application::finalized()` from external
//!   indexers such as `exoware-evm`.

pub mod consensus;
pub mod mempool;
pub mod metrics;
pub mod node;
pub mod outbox;
pub mod parallel;
pub mod state;
pub mod types;

pub use commonware_evm_rules as rules;
pub use consensus::{
    Ed25519Preset, FnDsa512Preset, MlDsa65Preset, OrchestratorConfig, PqTransportPair,
    SchemeBuilder, ValidatorNetwork, channels, max_p2p_message_size,
};
pub use mempool::{Mempool, MempoolConfig, MempoolError, MempoolHandle, PoolTx};
pub use node::{BuiltEvmNode, EvmConfig, EvmNode, EvmNodeBuilder, NodeHandle, StateReader};
pub use outbox::{ChannelSink, FinalizedBlockSink, NoopSink, OutboxEvent, OutboxSender};
pub use state::{EvmDatabases, GenesisAccount};
pub use types::{EvmBlock, EvmError, FinalizedBlock, QmdbRoots, StateDiff};
