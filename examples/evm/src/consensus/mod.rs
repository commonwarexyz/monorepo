//! Consensus integration: erasure-coded Simplex with stable leaders, threshold
//! BLS12-381 DKG + continuous resharing, and 3-QMDB `glue::stateful`.

pub mod application;
pub mod participants;
pub mod provider;

pub use application::EvmApplication;
pub use participants::OnChainParticipantsProvider;
pub use provider::{
    DynamicProvider, DynamicRegistrar, EvmThresholdScheme, FinalizedBlockEvent,
    FinalizedHeightTracker, GenesisState, MemorySecretStore, build_threshold_scheme,
};

use crate::types::{DEFAULT_OPTIMISTIC_VIEWS, DEFAULT_STALL_TIMEOUT, DEFAULT_TERM_LENGTH};
use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{TermLength, ViewDelta},
};
use commonware_cryptography::Hasher;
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
