//! Voter configuration.

use crate::{
    Automaton, Relay, Reporter,
    multimmit::{
        actors::{ingress::IngressLimits, util::Tether},
        config::{Profile, RETRY_CEILING_VIEWS},
        scheme::{Generic, Scheme},
        storage::Recovered,
        types::{Activity, PathLimits, Request},
    },
};
use commonware_cryptography::{Digest, Hasher};
use commonware_p2p::Blocker;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_storage::Context as StorageContext;
use commonware_utils::Array;
use std::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

/// Registers the counter of peers blocked for conflicting verified claims under `context`.
///
/// The counter is labelled with the batcher context so the dashboard metric name stays stable.
pub(crate) fn blocked_counter(context: &impl Metrics) -> Counter {
    context
        .child("batcher")
        .counter("blocked", "peers blocked for conflicting verified claims")
}

/// Configuration for the voter.
pub(crate) struct Config<E, H, P, S, A, R, F, T, C, B>
where
    E: StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Request<S, H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    /// Scheme holding this replica's key material (or verifier-only material).
    pub(crate) scheme: Generic<S>,
    /// Execution strategy for bulk CPU-heavy cryptography.
    ///
    /// Carries DA certificate recovery, the one kind of assembly no round waits on.
    pub(crate) strategy: T,
    /// Execution strategy for view-critical CPU-heavy cryptography.
    ///
    /// Carries local signing and V-QC, L-QC, and nullification assembly. This work sits between a
    /// quorum arriving and the artifact it authorizes leaving this replica.
    pub(crate) critical_strategy: C,
    /// The attached application automaton.
    pub(crate) automaton: A,
    /// The application payload relay.
    pub(crate) relay: R,
    /// Best-effort sink for machine-authorized activity.
    pub(crate) reporter: F,
    /// Peer blocker for participants the machine identifies as faulty.
    pub(crate) blocker: B,
    /// Peers blocked for conflicting verified claims, registered by [`blocked_counter`].
    pub(crate) blocked: Counter,
    /// The machine and stores to drive, fresh or recovered.
    pub(crate) recovered: Recovered<E, H, S>,
    /// Bounded execution and retry policy.
    pub(crate) limits: VoterLimits,
    /// Capacity of each inbound queue but the observation queue.
    pub(crate) mailbox_size: NonZeroUsize,
    /// Artifacts that may await the voter at once.
    ///
    /// The queue has one slot per credit, and ingress takes its credits from the queue's endpoint.
    /// While every credit is in flight, traffic accumulates in the fair ingress lanes, which bound
    /// its bytes. Credits beyond one verification batch would only move artifacts out of the lanes
    /// into a queue a single machine step cannot consume.
    pub(crate) observation_credits: NonZeroUsize,
    /// Held by the voter, its child tasks, and every job they offload.
    pub(crate) tether: Tether,
}

/// View timeouts between two heartbeats.
const HEARTBEAT_VIEWS: u32 = 5;

/// Returns the widest application-validation width of any producer chain.
pub(crate) fn validation_parallelism<D: Digest>(profile: &Profile<D>) -> usize {
    profile
        .codec()
        .pipeline_window()
        .min(profile.resources().max_verification_batch())
}

/// Returns the application-validation width of a producer chain with path limits `limits`: its
/// own pipeline window, capped by the verification batch.
///
/// Admitted blocks may sit two windows above the chain's certified frontier, so a wider width
/// would let a producer occupy more application validations than its own pipeline needs.
pub(crate) fn chain_validation_parallelism<D: Digest>(
    profile: &Profile<D>,
    limits: PathLimits,
) -> usize {
    validation_parallelism(profile).min(limits.pipeline_window() as usize)
}

/// Returns the global application-validation capacity across all producer chains.
pub(crate) fn validation_capacity<D: Digest>(profile: &Profile<D>) -> usize {
    profile
        .protocol()
        .chain_limits()
        .iter()
        .map(|limits| chain_validation_parallelism(profile, limits))
        .fold(0, usize::saturating_add)
        .min(profile.resources().max_cached_artifacts())
}

/// Bounded execution and retry policy for the voter.
#[derive(Copy, Clone, Debug)]
pub(crate) struct VoterLimits {
    /// Initial publication retry backoff.
    pub(crate) retry_initial: Duration,
    /// Maximum publication retry backoff.
    pub(crate) retry_ceiling: Duration,
    /// Recent peer activity window for early leader timeouts, or `None` to disable the policy.
    /// It must exceed the publication retry ceiling.
    pub(crate) skip_timeout: Option<Duration>,
    /// Interval between Relay refreshes, periodic metrics, and producer-stall checks.
    pub(crate) heartbeat: Duration,
    /// Acknowledged journal events between checkpoint snapshots.
    pub(crate) checkpoint_interval: NonZeroU64,
    /// Maximum artifacts merged into one view-critical observation batch.
    ///
    /// The voter also enforces the machine's verification batch limit when merging.
    /// Ingress reserves one extra place within that limit for an attached parent.
    pub(crate) view_cohort_items: NonZeroUsize,
}

impl VoterLimits {
    /// Derives the voter's policy from `profile`'s view timeout and early-timeout window.
    ///
    /// Publication retries start at an eighth of the view timeout and back off to
    /// [`RETRY_CEILING_VIEWS`] view timeouts. The heartbeat runs every [`HEARTBEAT_VIEWS`] view
    /// timeouts. `checkpoint_interval` sets how many acknowledged journal events separate two
    /// checkpoint snapshots.
    pub(crate) fn from_profile<D: Digest>(
        profile: &Profile<D>,
        checkpoint_interval: NonZeroU64,
    ) -> Self {
        let tuning = profile.tuning();
        let view_timeout = tuning.view_timeout;
        Self {
            retry_initial: (view_timeout / 8).max(Duration::from_nanos(1)),
            retry_ceiling: view_timeout.saturating_mul(RETRY_CEILING_VIEWS),
            skip_timeout: tuning.skip_timeout,
            heartbeat: view_timeout.saturating_mul(HEARTBEAT_VIEWS),
            checkpoint_interval,
            view_cohort_items: IngressLimits::VIEW_COHORT_ITEMS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::machine::testing::fixtures::Harness;

    #[test]
    fn each_chain_validates_within_its_own_pipeline_window() {
        // A chain's width is its own pipeline window, capped by the verification batch.
        let mut limits = vec![PathLimits::new(2, 1); 6];
        limits[1] = PathLimits::new(0, 0).with_pipeline_window(32).unwrap();
        let profile = Harness::validator(5)
            .participants(6)
            .chain_limits(limits.clone())
            .profile();
        let batch = profile.resources().max_verification_batch();
        let cached = profile.resources().max_cached_artifacts();
        assert_eq!(chain_validation_parallelism(&profile, limits[0]), 2);
        let wide = chain_validation_parallelism(&profile, limits[1]);
        assert_eq!(wide, batch.min(32));
        assert_eq!(validation_capacity(&profile), (5 * 2 + wide).min(cached));

        // Uniform limits validate every chain at the shared width.
        let uniform = Harness::validator(5).participants(6).profile();
        let width = validation_parallelism(&uniform);
        assert!(
            uniform
                .protocol()
                .chain_limits()
                .iter()
                .all(|limits| chain_validation_parallelism(&uniform, limits) == width)
        );
        assert_eq!(
            validation_capacity(&uniform),
            (uniform.codec().chains() * width).min(uniform.resources().max_cached_artifacts())
        );
    }
}
