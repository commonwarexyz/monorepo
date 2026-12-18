//! Simulation action types for testing.

use commonware_consensus::types::Round;
use commonware_p2p::simulated::Link;
use commonware_runtime::deterministic;
use commonware_utils::{Array, vec::NonEmptyVec};
use std::{ops::RangeInclusive, time::Duration};

/// Crash strategy for a simulation run.
#[derive(Clone)]
pub enum Crash<N: Array> {
    /// Periodically crash random validators and restart them after
    /// a downtime period.
    Random {
        /// How often to trigger crashes.
        frequency: Duration,
        /// How long crashed validators stay offline.
        downtime: Duration,
        /// Number of validators to crash each time.
        count: usize,
    },

    /// Delay specific validators until the given round is observed.
    DelayRound {
        /// Validators to delay.
        participants: Vec<N>,
        /// Round to wait for before starting delayed validators.
        round: Round,
    },

    /// Crash validators together once all of them are running and report a
    /// processed height inside the window, then restart them after the
    /// configured downtime. The run fails if a reported height is past the
    /// window or the crash never happens.
    ///
    /// Heights are read one validator at a time, and a read can suspend. A
    /// validator can therefore process further between its read and the crash.
    ///
    /// Validators that stop independently of each other take one entry each.
    ProcessedHeight {
        /// Validators to crash.
        participants: NonEmptyVec<N>,
        /// Window that every participant's reported processed height must be
        /// inside for the crash to fire.
        heights: RangeInclusive<u64>,
        /// How long the validators remain offline.
        downtime: Duration,
    },

    /// Give each validator a separate host. After initialization an injected
    /// sync failure parks the operation and the controller crashes that host.
    /// Schedule restarts explicitly. Other storage errors reach their callers.
    OnSyncFailure,

    /// Time-indexed action schedule for precise control.
    Schedule(Schedule<N>),
}

/// A time-ordered sequence of simulation actions.
#[derive(Clone)]
pub struct Schedule<N: Array> {
    /// Time-indexed actions.
    pub events: Vec<(Duration, Action<N>)>,
}

impl<N: Array> Schedule<N> {
    /// Create an empty schedule.
    pub const fn new() -> Self {
        Self { events: vec![] }
    }

    /// Run network events independently of ordered validator and storage
    /// changes. A validator may need a scheduled repair to finish restarting.
    pub(super) fn independent_actions(&self) -> impl Iterator<Item = Self> {
        let (local, network) = self
            .events
            .iter()
            .cloned()
            .partition::<Vec<_>, _>(|(_, event)| {
                !matches!(event, Action::UpdateLink { .. } | Action::Heal(_))
            });
        [local, network]
            .into_iter()
            .filter(|events| !events.is_empty())
            .map(|events| Self { events })
    }

    /// Add an action at the given simulation time.
    ///
    /// Panics if `time` is earlier than the most recently added event.
    pub fn at(mut self, time: Duration, action: Action<N>) -> Self {
        if let Some((last_time, _)) = self.events.last() {
            assert!(
                time >= *last_time,
                "schedule events must be added in nondecreasing time order"
            );
        }
        self.events.push((time, action));
        self
    }
}

impl<N: Array> Default for Schedule<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// A single simulation action to apply at a specific time.
#[derive(Clone)]
pub enum Action<N: Array> {
    /// Update deterministic storage fault injection.
    SetStorageFault(deterministic::FaultConfig),

    /// Set every directed link to the given link, restoring full connectivity. Links that exist
    /// are updated in place.
    Heal(Link),

    /// Update a specific directed link in place, adding it if the pair has none.
    UpdateLink {
        /// Source peer.
        from: N,
        /// Destination peer.
        to: N,
        /// New link configuration.
        link: Link,
    },

    /// Crash a specific validator.
    Crash(N),

    /// Restart a previously crashed validator.
    Restart(N),
}

#[cfg(test)]
mod tests {
    use super::{Action, Schedule};
    use commonware_cryptography::{Signer as _, ed25519};
    use std::time::Duration;

    #[test]
    #[should_panic(expected = "schedule events must be added in nondecreasing time order")]
    fn schedule_rejects_out_of_order_events() {
        let pk = ed25519::PrivateKey::from_seed(0).public_key();

        let _ = Schedule::new()
            .at(Duration::from_secs(5), Action::Crash(pk.clone()))
            .at(Duration::from_secs(2), Action::Restart(pk));
    }
}
