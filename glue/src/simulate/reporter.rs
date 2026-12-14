//! Reporter wrapper that forwards finalization events to the
//! simulation harness.
//!
//! Custom [`EngineDefinition`](super::engine::EngineDefinition)
//! implementations should include a [`MonitorReporter`] in their
//! reporter chain so the harness can track finalization progress.

use super::tracker::FinalizationUpdate;
use commonware_actor::Feedback;
use commonware_consensus::{Block, Reporter, simplex::marshal::Update};
use commonware_utils::{Array, channel::mpsc};

/// Wraps another [`Reporter`] and forwards marshal [`Update`]
/// finalization events to the simulation harness via a monitor channel.
///
/// Place this in the marshal reporter chain so it intercepts
/// [`Update::Tip`] events before delegation.
#[derive(Clone)]
pub struct MonitorReporter<N: Array, R> {
    inner: R,
    monitor: mpsc::UnboundedSender<FinalizationUpdate<N>>,
    name: N,
}

impl<N: Array, R> MonitorReporter<N, R> {
    /// Create a new monitor reporter.
    ///
    /// - `name`: the reporting validator's name.
    /// - `monitor`: channel for sending finalization updates to the harness.
    /// - `inner`: the wrapped reporter to delegate to after interception.
    pub const fn new(
        name: N,
        monitor: mpsc::UnboundedSender<FinalizationUpdate<N>>,
        inner: R,
    ) -> Self {
        Self {
            inner,
            monitor,
            name,
        }
    }
}

impl<N, B, R> Reporter for MonitorReporter<N, R>
where
    N: Array,
    B: Block,
    R: Reporter<Activity = Update<B>>,
{
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Tip(round, height, ref digest) = activity {
            let _ = self.monitor.send(FinalizationUpdate {
                name: self.name.clone(),
                round,
                height,
                block_digest: digest.as_ref().to_vec(),
            });
        }
        self.inner.report(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::MonitorReporter;
    use crate::{simulate::tracker::ProgressTracker, stateful::tests::mocks::TestBlock};
    use commonware_actor::Feedback;
    use commonware_consensus::{
        Reporter,
        simplex::marshal::Update,
        types::{Epoch, Height, Round, View},
    };
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey, sha256::Digest};
    use commonware_utils::channel::mpsc;

    #[derive(Clone)]
    struct Sink;

    impl Reporter for Sink {
        type Activity = Update<TestBlock>;

        fn report(&mut self, _: Self::Activity) -> Feedback {
            Feedback::Ok
        }
    }

    #[test]
    fn simulator_rejects_conflicting_tips_at_same_height() {
        // Different reporters and views still conflict at height seven.
        let (monitor, mut updates) = mpsc::unbounded_channel();
        for (seed, view, byte) in [(1, 10, 1), (2, 11, 2)] {
            let mut reporter = MonitorReporter::new(
                PrivateKey::from_seed(seed).public_key(),
                monitor.clone(),
                Sink,
            );
            reporter.report(Update::Tip(
                Round::new(Epoch::zero(), View::new(view)),
                Height::new(7),
                Digest::from([byte; 32]),
            ));
        }

        // Only the second digest conflicts with the accepted tip.
        let mut tracker = ProgressTracker::default();
        tracker.observe(updates.try_recv().unwrap()).unwrap();
        let error = tracker.observe(updates.try_recv().unwrap()).unwrap_err();
        assert_eq!(error, "fork detected at height 7");
    }
}
