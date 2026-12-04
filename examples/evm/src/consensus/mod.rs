//! Consensus integration: erasure-coded Falcon-512 Simplex with stable leaders,
//! fixed-epoch on-chain committee management, and 3-QMDB `glue::stateful`.

pub mod application;
pub mod orchestrator;
pub mod participants;
pub mod provider;

use crate::types::{DEFAULT_OPTIMISTIC_VIEWS, DEFAULT_STALL_TIMEOUT, DEFAULT_TERM_LENGTH};
pub use application::EvmApplication;
use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{TermLength, ViewDelta},
};
use commonware_cryptography::Hasher;
pub use participants::{EpochCommitteeStore, OnChainCommitteeProvider};
pub use provider::{
    DynamicProvider, FalconConsensusScheme, FalconSchemeBuilder, FalconValidatorKey,
    FinalizedBlockEvent, FinalizedHeightTracker, GenesisState, SchemeBuilder,
};
use std::time::Duration;

/// Builds a stable-leader [`RoundRobin`] elector with the default term policy.
pub fn default_stable_leader_elector<H: Hasher>() -> RoundRobin<H> {
    stable_leader_elector::<H>(
        DEFAULT_TERM_LENGTH,
        DEFAULT_STALL_TIMEOUT,
        DEFAULT_OPTIMISTIC_VIEWS,
    )
}

/// Builds a stable-leader [`RoundRobin`] elector with custom term parameters.
pub fn stable_leader_elector<H: Hasher>(
    term_length: TermLength,
    stall_timeout: Duration,
    optimistic_views: ViewDelta,
) -> RoundRobin<H> {
    RoundRobin::<H>::default().with_term(term_length, stall_timeout, optimistic_views)
}
