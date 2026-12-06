//! Prometheus metrics for the background Vinaigrette presigner actor.

use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};

/// Telemetry counters and gauges exported by [`super::Actor`].
#[derive(Clone)]
pub(crate) struct Metrics {
    pub(crate) pantry_depth: Gauge,
    pub(crate) pantry_starvation_total: Counter,
    pub(crate) batches_completed_total: Counter,
    pub(crate) batch_latency_ms: Gauge,
    pub(crate) king_rotations_total: Counter,
    pub(crate) byzantine_peers_blocked_total: Counter,
    pub(crate) slots_pruned_total: Counter,
}

impl Metrics {
    /// Registers all presigner metrics in `context`.
    pub(crate) fn new<E: RuntimeMetrics>(context: &E) -> Self {
        Self {
            pantry_depth: context.gauge("pantry_depth", "ready buffered presignature slots"),
            pantry_starvation_total: context.counter(
                "pantry_starvation_total",
                "times consensus tip caught up to or outran pre-cooked lookahead",
            ),
            batches_completed_total: context.counter(
                "batches_completed_total",
                "completed Direct King-DN presignature batches",
            ),
            batch_latency_ms: context
                .gauge("batch_latency_ms", "most recent batch wall latency in ms"),
            king_rotations_total: context.counter(
                "king_rotations_total",
                "King rotations caused by timeouts or Byzantine disputes",
            ),
            byzantine_peers_blocked_total: context.counter(
                "byzantine_peers_blocked_total",
                "Byzantine peers cryptographically blamed and blocked",
            ),
            slots_pruned_total: context
                .counter("slots_pruned_total", "finalized presignature slots pruned"),
        }
    }
}
