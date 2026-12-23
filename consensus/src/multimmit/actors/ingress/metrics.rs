//! Metrics registered by the ingress actor.

use super::config::IngressLimits;
use crate::multimmit::{
    actors::{
        BudgetMetrics, Depth,
        metrics::{STAGE_LATENCY, Traffic, plane_counter},
    },
    types::CodecConfig,
};
use commonware_runtime::{
    Metrics as MetricsTrait,
    telemetry::metrics::{
        Counter, CounterFamily, Gauge, GaugeExt as _, Histogram, MetricsExt as _,
    },
};

/// Ingress actor metrics.
pub(super) struct Metrics {
    /// Artifacts buffered across all lanes.
    pub(super) buffered_items: Depth,
    /// Encoded bytes buffered across all lanes.
    pub(super) buffered_bytes: Depth,
    /// Artifacts forwarded to the voter and not yet consumed.
    pub(super) inflight_items: BudgetMetrics,
    /// Item bound of one lane.
    lane_items: Gauge,
    /// Byte bound of one lane.
    lane_bytes: Gauge,
    /// Item bound of one peer's share of a lane.
    peer_items: Gauge,
    /// Byte bound of one peer's share of a lane.
    peer_bytes: Gauge,
    /// Most artifacts and encoded bytes held by any lane.
    lane_peak: [Gauge; 2],
    /// Most artifacts and encoded bytes held by one peer in a lane.
    peer_peak: [Gauge; 2],
    /// Frames that decoded for their plane, labeled by plane.
    pub(crate) decoded: CounterFamily<Traffic>,
    /// Artifacts forwarded to the voter in observation cohorts.
    pub(crate) forwarded: Counter,
    /// Artifacts dropped because their lane reached its item or byte bound.
    pub(crate) dropped_lane: Counter,
    /// Artifacts dropped because their peer exceeded its share of the lane.
    pub(crate) dropped_peer: Counter,
    /// Data-availability votes dropped because the sending peer is not the claimed signer.
    pub(crate) dropped_misattributed: Counter,
    /// Observation cohorts the voter's queue rejected.
    pub(crate) dropped_voter_cohorts: Counter,
    /// Time from network receipt to voter hand-off of one artifact.
    ///
    /// This is the ingress share of a round's critical path.
    pub(crate) ingress_dwell: Histogram,
}

impl Metrics {
    pub(super) fn configure(&self, limits: IngressLimits, codec: CodecConfig) {
        let (items, bytes) = limits.peer_share(codec);
        let _ = self.peer_items.try_set(items);
        let _ = self.peer_bytes.try_set(bytes);
        let _ = self.lane_items.try_set(limits.lane_items.get());
        let _ = self.lane_bytes.try_set(limits.lane_bytes.get());
    }

    pub(super) fn peaks(&self, lane: (usize, usize), peer: (usize, usize)) {
        for (gauges, values) in [(&self.lane_peak, lane), (&self.peer_peak, peer)] {
            for (gauge, value) in gauges.iter().zip([values.0, values.1]) {
                if value > gauge.get() as usize {
                    let _ = gauge.try_set(value);
                }
            }
        }
    }

    pub(crate) fn new<E: MetricsTrait>(context: &E) -> Self {
        Self {
            buffered_items: Depth::new(
                context,
                "buffered_items",
                "artifacts across all ingress lanes",
            ),
            buffered_bytes: Depth::new(
                context,
                "buffered_bytes",
                "encoded bytes across all ingress lanes",
            ),
            inflight_items: BudgetMetrics::new(
                context,
                "inflight_items",
                "artifacts forwarded to the voter and not yet consumed",
            ),
            lane_items: context.gauge("lane_item_capacity", "artifacts per lane"),
            lane_bytes: context.gauge("lane_byte_capacity", "encoded bytes per lane"),
            peer_items: context.gauge("peer_item_capacity", "artifacts per peer per lane"),
            peer_bytes: context.gauge("peer_byte_capacity", "encoded bytes per peer per lane"),
            lane_peak: [
                context.gauge("lane_items_peak", "most artifacts in any lane"),
                context.gauge("lane_bytes_peak", "most encoded bytes in any lane"),
            ],
            peer_peak: [
                context.gauge("peer_items_peak", "most artifacts from one peer in a lane"),
                context.gauge(
                    "peer_bytes_peak",
                    "most encoded bytes from one peer in a lane",
                ),
            ],
            decoded: plane_counter(
                context,
                "decoded",
                "decoded canonical ingress messages by network plane",
            ),
            forwarded: context.counter("forwarded", "artifacts forwarded in observation cohorts"),
            dropped_lane: context.counter("dropped_lane", "artifacts dropped by a full lane"),
            dropped_peer: context.counter(
                "dropped_peer",
                "artifacts dropped by a per-lane peer budget",
            ),
            dropped_misattributed: context.counter(
                "dropped_misattributed",
                "data-availability votes dropped because the sender is not the signer",
            ),
            dropped_voter_cohorts: context.counter(
                "dropped_voter_cohorts",
                "observation cohorts rejected by the voter mailbox",
            ),
            ingress_dwell: context.histogram(
                "ingress_dwell",
                "network receipt to voter hand-off of one artifact",
                STAGE_LATENCY,
            ),
        }
    }
}
