//! Verifier actor configuration.

use crate::multimmit::scheme::{Generic, Scheme};
use std::num::NonZeroUsize;

/// Configuration for the verifier actor.
pub(crate) struct Config<S: Scheme, T, C> {
    /// Verification scheme for the epoch committee.
    pub(crate) scheme: Generic<S>,
    /// Execution strategy for every verdict the round does not wait on: transaction-block headers
    /// and data-availability votes and certificates.
    pub(crate) strategy: T,
    /// Execution strategy for the verdicts on the vote-to-finality path: leader blocks, votes,
    /// novotes, nullifies, nullifications, V-QCs, and L-QCs.
    pub(crate) critical_strategy: C,
    /// Maximum verification jobs queued or executing across both pools.
    pub(crate) inflight_jobs: NonZeroUsize,
    /// Control mailbox capacity.
    pub(crate) mailbox_size: NonZeroUsize,
}
