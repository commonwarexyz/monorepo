//! Configuration for one Multimmit epoch.
//!
//! A [`Protocol`] holds what every participant must agree on: the epoch's [`Parameters`]
//! (committee shape, path limits, producer assignment, leader schedule, and namespace) and its
//! genesis. A signing scheme holds the same parameters. [`Tuning`] holds what each operator
//! chooses locally, such as timeouts and the view retention window.
//!
//! The engine's root [`Config`](crate::multimmit::Config) supplies the scheme, protocol and
//! tuning. The engine checks that the scheme uses the same parameters, derives this node's role
//! from the scheme's key material, and derives every internal resource bound from the tuning, so
//! the pieces cannot disagree.

#[cfg(not(target_arch = "wasm32"))]
pub(super) mod profile;
mod protocol;

use crate::{
    multimmit::types::CodecConfigError,
    types::{Epoch, Participant},
};
#[cfg(test)]
pub(crate) use profile::HEIGHT_WINDOW_PIPELINES;
#[cfg(not(target_arch = "wasm32"))]
pub use profile::Tuning;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use profile::{
    EARLY_ARTIFACTS_PER_SIGNER, Profile, RETRY_CEILING_VIEWS, ResourceLimits, Role,
    VERIFIED_BLOCKS_PER_HEIGHT, max_outbox_effects,
};
pub(crate) use protocol::EpochState;
pub use protocol::{LeaderSchedule, Parameters, Protocol};
use std::time::Duration;

/// How a leader selects anchors and blocks for each chain in its proposal.
///
/// This is a local construction policy. All proposal forms have the same validation rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProposalPolicy {
    /// Append the contiguous local DA-voted frontier above the highest held DA certificate,
    /// bounded by the pipeline depth.
    #[default]
    Endorsed,
    /// Propose the same block as [`Self::Endorsed`], but anchor it at the parent V-QC tip when the
    /// local contiguous DA-voted path from the tip reaches that block within the pipeline depth.
    /// Otherwise anchor it at the held DA certificate.
    ///
    /// Intended for suites whose DA certificates list signatures (such as FN-DSA), where inlined
    /// certificates dominate leader-block and V-QC size. See the
    /// [proposal section](crate::multimmit::docs::state_machine#proposal) for tradeoffs and
    /// liveness assumptions, and monitor `vote_short_chains`, `placement_sweep_halts`, and
    /// `proposal_certified_anchors`.
    TipAnchored,
}

/// An invalid protocol, tuning, or engine configuration.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The signing suite requires a matching live source of verification material.
    #[error("engine requires a live role and matching refresh service")]
    Refresh,
    /// The closing configuration and the epoch's initial chain facts disagree.
    #[error("invalid epoch configuration")]
    EpochConfiguration,
    /// A producer is not a validator in this epoch.
    #[error("producer {0} is outside the participant set")]
    ProducerOutOfRange(Participant),
    /// A validator was assigned more than one producer chain.
    #[error("participant {0} owns more than one producer chain")]
    DuplicateProducer(Participant),
    /// Genesis names another epoch than the parameters it is paired with.
    #[error("genesis epoch {actual} does not match configuration epoch {expected}")]
    GenesisEpoch {
        /// The parameters' epoch.
        expected: Epoch,
        /// The epoch genesis names.
        actual: Epoch,
    },
    /// The leader schedule does not match the epoch's participant set.
    #[error("invalid leader schedule")]
    LeaderSchedule,
    /// The per-chain path limits do not name exactly one entry per producer chain.
    #[error("{actual} chain path limits but configuration requires {expected}")]
    ChainLimits {
        /// The number of producer chains.
        expected: usize,
        /// The number of path limits supplied.
        actual: usize,
    },
    /// Genesis does not define exactly one tip per producer chain.
    #[error("genesis has {actual} tips but configuration requires {expected}")]
    GenesisTips {
        /// The number of producer chains.
        expected: usize,
        /// The number of tips genesis names.
        actual: usize,
    },
    /// The codec bounds or path limits are invalid.
    #[error(transparent)]
    Codec(#[from] CodecConfigError),
    /// The epoch's encoded maxima cannot be represented on this target.
    #[error("encoded protocol maximum exceeds usize")]
    EncodedSizeOverflow,
    /// The artifact byte limit cannot admit every bounded protocol artifact.
    #[error("artifact byte limit {actual} is below the required minimum {required}")]
    ArtifactByteLimitTooSmall {
        /// The largest artifact the epoch's codec bounds admit.
        required: usize,
        /// The configured limit.
        actual: usize,
    },
    /// The byte budgets derived from the artifact byte limit do not fit this target.
    #[error("artifact byte limit {actual} exceeds the largest supported limit {max}")]
    ArtifactByteLimitTooLarge {
        /// The largest limit whose derived byte budgets fit this target.
        max: usize,
        /// The configured limit.
        actual: usize,
    },
    /// The view timer would fire continuously and cannot satisfy the synchrony assumption.
    #[error("view timeout must be greater than zero")]
    ZeroViewTimeout,
    /// A producer retry loop would run continuously.
    #[error("production interval must be greater than zero")]
    ZeroProductionInterval,
    /// The just-completed view must remain available for votes delivered within the synchrony
    /// bound.
    #[error("view retention must be greater than zero")]
    ZeroViewRetention,
    /// A leader would wait out the view timeout before proposing.
    #[error("minimum view duration must be below the view timeout")]
    MinViewDurationTooLong {
        /// The view timeout.
        view_timeout: Duration,
        /// The configured minimum view duration.
        actual: Duration,
    },
    /// The early leader timeout window does not exceed the publication retry ceiling.
    #[error("skip timeout must exceed the publication retry ceiling")]
    SkipTimeoutTooShort {
        /// The publication retry ceiling, twice the view timeout.
        retry_ceiling: Duration,
        /// The configured window.
        actual: Duration,
    },
    /// The validator identity is not in the configured ordered committee.
    #[error("validator participant {0} is outside the configured committee")]
    ValidatorOutOfRange(Participant),
    /// The artifact cache cannot retain live work and the retention window.
    #[error("artifact cache capacity {actual} is below the required minimum {required}")]
    ArtifactCacheTooSmall {
        /// The smallest capacity that holds live work and the retention window.
        required: usize,
        /// The configured capacity.
        actual: usize,
    },
    /// The retention window cannot be represented by the artifact cache.
    #[error("view retention {view_retention} exceeds artifact cache capacity {actual}")]
    RetentionExceedsArtifactCache {
        /// The configured view retention.
        view_retention: u64,
        /// The configured artifact cache capacity.
        actual: usize,
    },
    /// The forwarding history cannot retain both exit-certificate classes for every retained view.
    #[error("forwarding history capacity {actual} is below the required minimum {required}")]
    ForwardingHistoryTooSmall {
        /// Two certificates per retained view.
        required: usize,
        /// The configured capacity.
        actual: usize,
    },
    /// The finality pool partition cannot hold the pinned pools and one live pool for each of
    /// `f + 1` owners.
    #[error("finality pool capacity {actual} is below the required minimum {required}")]
    FinalityPoolCapacityTooSmall {
        /// The pinned pools plus one live pool for each of `f + 1` owners.
        required: usize,
        /// The configured capacity.
        actual: usize,
    },
    /// A capacity the profile requires cannot be represented on this target.
    #[error("required profile capacity overflows usize")]
    Overflow,
    /// The storage partition prefix is empty or contains a character other than an ASCII
    /// alphanumeric or underscore.
    #[error("partition prefix must contain only ASCII alphanumeric characters or underscores")]
    InvalidPartitionPrefix,
}
