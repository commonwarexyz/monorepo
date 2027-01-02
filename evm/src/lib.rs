#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

#[cfg(test)]
#[path = "../tests/support/wallet.rs"]
mod wallet;

commonware_macros::stability_scope!(ALPHA {
    pub mod consensus;
    pub mod fork;
    pub use fork::{BaseFee, Fork, Forks};
    pub mod mempool;
    pub mod metrics;
    pub mod node;
    pub mod outbox;
    pub mod parallel;
    pub mod state;
    #[cfg(feature = "submission")]
    pub mod submission;
    pub mod types;

    pub use commonware_evm_rules as rules;
    pub use consensus::{
        Ed25519Preset, FnDsa512Preset, MlDsa65Preset, NetworkLimits, OrchestratorConfig, PeerUpdates, PqTransportPair,
        Routes, SchemeBuilder, ValidatorNetwork, WotsCPreset, channels, lookup_peers,
        max_p2p_message_size,
    };
    pub use mempool::{Mempool, MempoolConfig, MempoolError, MempoolHandle, PoolTx};
    pub use node::{
        Bootstrap, BuiltEvmNode, EvmConfig, EvmNode, EvmNodeBuilder, NodeHandle, StateReader,
    };
    pub use outbox::{ChannelSink, FinalizedBlockSink, NoopSink, OutboxEvent, OutboxSender};
    pub use state::{EvmDatabases, GenesisAccount};
    pub use types::{BlockLimits, EvmBlock, EvmError, FinalizedBlock, QmdbRoots, StateDiff};
});
