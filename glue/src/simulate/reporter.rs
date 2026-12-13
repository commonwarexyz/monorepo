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
