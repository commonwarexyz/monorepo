//! Prometheus metrics for the Vinaigrette epoch orchestrator.

use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};

/// Telemetry exported by [`super::Actor`].
pub(crate) struct Metrics {
    pub(crate) active_epoch: Gauge,
    pub(crate) epoch_transitions_total: Counter,
    pub(crate) stale_epochs_ignored_total: Counter,
}

impl Metrics {
    pub(crate) fn new<E: RuntimeMetrics>(context: &E) -> Self {
        Self {
            active_epoch: context.gauge("active_epoch", "currently active Vinaigrette epoch"),
            epoch_transitions_total: context.counter(
                "epoch_transitions_total",
                "total Vinaigrette epoch presigner transitions completed",
            ),
            stale_epochs_ignored_total: context.counter(
                "stale_epochs_ignored_total",
                "stale or duplicate epoch transition requests ignored",
            ),
        }
    }
}
