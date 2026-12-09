use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{CounterFamily, EncodeStruct, Gauge, MetricsExt as _, status},
};
use commonware_utils::Array;

/// Per-sequencer label.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeStruct)]
pub struct Sequencer<N: Array> {
    pub sequencer: N,
}

/// Metrics for the [super::Engine]
pub struct Metrics<N: Array> {
    /// Number of broadcasts received by peer
    pub peer: CounterFamily<Sequencer<N>>,
    /// Number of received messages by status
    pub receive: status::Counter,
    /// Number of `subscribe` requests by status
    pub subscribe: status::Counter,
    /// Number of `get` requests by status
    pub get: status::Counter,
    /// Number of digests being awaited. May be less than the number of waiters since there may be
    /// multiple waiters for the same digest.
    pub waiters: Gauge,
}

impl<N: Array> Metrics<N> {
    /// Create and return a new set of metrics, registered with the given context.
    pub fn init<E: RuntimeMetrics>(context: &E) -> Self {
        Self {
            peer: context.family("peer", "Number of broadcasts received by peer"),
            receive: context.family("receive", "Number of received messages by status"),
            subscribe: context.family("subscribe", "Number of `subscribe` requests by status"),
            get: context.family("get", "Number of `get` requests by status"),
            waiters: context.gauge("waiters", "Number of digests being awaited"),
        }
    }
}
