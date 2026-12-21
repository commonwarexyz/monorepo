//! Shared labels, buckets, and registration helpers for actor metrics.

use crate::multimmit::wire::Plane;
use commonware_runtime::{
    Metrics,
    telemetry::metrics::{Counter, CounterFamily, EncodeLabelSet, Gauge, MetricsExt as _},
};

/// A current and peak depth sampled by its single owner.
///
/// Sampling skips the atomic write when the depth is unchanged.
#[derive(Clone)]
pub(in crate::multimmit) struct Depth {
    current: Gauge,
    peak: Gauge,
}

impl Depth {
    pub(in crate::multimmit) fn new(context: &impl Metrics, name: &str, help: &str) -> Self {
        Self {
            current: context.gauge(name, help),
            peak: context.gauge(format!("{name}_peak"), format!("peak {help}")),
        }
    }

    /// Records the current depth and raises the peak to it.
    pub(in crate::multimmit) fn observe(&self, used: usize) {
        let value = i64::try_from(used).unwrap_or(i64::MAX);
        if self.current.get() != value {
            self.current.set(value);
            self.record_peak(used);
        }
    }

    /// Raises the peak to `used` without changing the current depth.
    pub(in crate::multimmit) fn record_peak(&self, used: usize) {
        let value = i64::try_from(used).unwrap_or(i64::MAX);
        if self.peak.get() < value {
            self.peak.set(value);
        }
    }

    pub(in crate::multimmit) fn get(&self) -> i64 {
        self.current.get()
    }
}

/// One hard limit, its sampled usage, and transitions into saturation. Rejected work is
/// counted separately at admission, since a request can exceed the remaining headroom.
#[derive(Clone)]
pub(in crate::multimmit) struct BudgetMetrics {
    pub(in crate::multimmit) used: Depth,
    capacity: Gauge,
    saturated: Counter,
}

impl BudgetMetrics {
    pub(in crate::multimmit) fn new(context: &impl Metrics, name: &str, help: &str) -> Self {
        Self::named(context, name, &format!("{name}_capacity"), help)
    }

    pub(in crate::multimmit) fn named(
        context: &impl Metrics,
        name: &str,
        capacity: &str,
        help: &str,
    ) -> Self {
        Self {
            used: Depth::new(context, name, help),
            capacity: context.gauge(capacity, format!("maximum {help}")),
            saturated: context.counter(
                format!("{name}_saturated"),
                format!("transitions to capacity for {help}"),
            ),
        }
    }

    fn capacity(&self, limit: usize) -> i64 {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        if self.capacity.get() != limit {
            self.capacity.set(limit);
        }
        limit
    }

    /// Records usage with the owner's own count of saturation transitions.
    ///
    /// A queue that can fill and drain between samples counts its own transitions.
    pub(in crate::multimmit) fn observe_counted(
        &self,
        used: usize,
        limit: usize,
        transitions: u64,
    ) {
        self.capacity(limit);
        let delta = transitions.saturating_sub(self.saturated.get());
        if delta != 0 {
            self.saturated.inc_by(delta);
        }
        self.used.observe(used);
    }

    /// Records usage and counts a transition when it reaches `limit` from below.
    pub(in crate::multimmit) fn observe(&self, used: usize, limit: usize) {
        let limit = self.capacity(limit);
        if used >= limit as usize && self.used.get() < limit {
            self.saturated.inc();
        }
        self.used.observe(used);
    }
}

/// Stage latency buckets in seconds: 1ms steps to 10ms, 5ms steps to 100ms, 10ms steps to 250ms,
/// and a coarse tail to 30s.
pub(super) const STAGE_LATENCY: [f64; 58] = [
    0.001, 0.002, 0.003, 0.004, 0.005, 0.006, 0.007, 0.008, 0.009, 0.01, 0.015, 0.02, 0.025, 0.03,
    0.035, 0.04, 0.045, 0.05, 0.055, 0.06, 0.065, 0.07, 0.075, 0.08, 0.085, 0.09, 0.095, 0.1, 0.11,
    0.12, 0.13, 0.14, 0.15, 0.16, 0.17, 0.18, 0.19, 0.2, 0.21, 0.22, 0.23, 0.24, 0.25, 0.3, 0.35,
    0.4, 0.45, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 2.0, 3.0, 5.0, 10.0, 30.0,
];

/// Latency histogram buckets in seconds, with 1ms resolution through 10ms, 5ms resolution
/// through 1s, and a coarse tail through 30s.
///
/// Use these for WAN-scale consensus and payload-availability measurements. CPU and local
/// queue measurements can use smaller bucket sets to limit the number of exported series.
/// Applications that drive Multimmit can use them to report on the same scale.
pub const WAN_LATENCY: [f64; 213] = {
    let mut buckets = [0.0; 213];
    let mut index = 0;
    while index < 10 {
        buckets[index] = (index + 1) as f64 / 1_000.0;
        index += 1;
    }
    while index < 208 {
        buckets[index] = (15 + (index - 10) * 5) as f64 / 1_000.0;
        index += 1;
    }
    buckets[208] = 2.0;
    buckets[209] = 3.0;
    buckets[210] = 5.0;
    buckets[211] = 10.0;
    buckets[212] = 30.0;
    buckets
};

/// Power-of-two count buckets from zero to 256.
///
/// The zero bucket separates the healthy case (none) from any count at all.
pub(super) const COUNT_POW2_FROM_ZERO: [f64; 10] =
    [0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0];

/// Power-of-two count buckets from one to 512.
pub(super) const COUNT_POW2_FROM_ONE: [f64; 10] =
    [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0];

/// Per-plane traffic label.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub(super) struct Traffic {
    pub(crate) plane: Plane,
}

impl From<Plane> for Traffic {
    fn from(plane: Plane) -> Self {
        Self { plane }
    }
}

/// Registers a counter family labelled by plane, exporting every plane from zero.
pub(super) fn plane_counter<E: Metrics>(
    context: &E,
    name: &'static str,
    help: &'static str,
) -> CounterFamily<Traffic> {
    let family = context.family(name, help);
    for plane in Plane::ALL {
        let _ = family.get_or_create(&Traffic::from(plane));
    }
    family
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};

    #[test]
    fn saturation_counts_transitions_and_drain_preserves_the_peak() {
        deterministic::Runner::default().start(|context| async move {
            let budget = BudgetMetrics::new(&context, "slots", "slots in use");
            for used in [0, 1, 2, 2, 1, 2, 0] {
                budget.observe(used, 2);
            }
            assert_eq!(budget.capacity.get(), 2);
            assert_eq!(budget.used.get(), 0);
            assert_eq!(budget.used.peak.get(), 2);
            assert_eq!(budget.saturated.get(), 2);
            budget.observe_counted(0, 2, 4);
            budget.observe_counted(2, 2, 5);
            budget.observe_counted(2, 2, 5);
            assert_eq!(budget.saturated.get(), 5);
        });
    }

    #[test]
    fn wan_latency_resolution_and_tail() {
        assert!(WAN_LATENCY.windows(2).all(|pair| pair[0] < pair[1]));
        for millis in (1..=10).chain((15..=1_000).step_by(5)) {
            assert!(WAN_LATENCY.contains(&(f64::from(millis) / 1_000.0)));
        }
        assert_eq!(&WAN_LATENCY[208..], &[2.0, 3.0, 5.0, 10.0, 30.0]);
    }
}
