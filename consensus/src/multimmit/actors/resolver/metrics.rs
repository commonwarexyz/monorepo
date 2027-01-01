//! Metrics registered by the resolver actor.

use crate::multimmit::actors::{BudgetMetrics, Depth};
use commonware_runtime::{
    Metrics as MetricsTrait,
    telemetry::metrics::{Counter, Histogram, MetricsExt as _, histogram},
};

/// Resolver actor metrics.
pub(super) struct Metrics {
    /// Outstanding view and certificate jobs.
    pub(super) subscribers: Depth,
    /// Jobs a retained proof completes, awaiting their copy.
    pub(super) pending_local: Depth,
    /// Codec jobs awaiting completion.
    pub(super) codec_jobs: Depth,
    /// Peer responses being encoded, against the encode limit.
    pub(super) serving: BudgetMetrics,
    /// Peer requests refused at the encode limit.
    pub(super) serve_busy: Counter,
    /// Peer deliveries awaiting the machine's verdict.
    pub(super) pending_verdicts: Depth,
    /// Machine resolution requests accepted.
    pub(crate) requests: Counter,
    /// Requests completed with a usable proof.
    pub(crate) resolved: Counter,
    /// Peer responses that failed to decode or do not resolve the requested view.
    pub(crate) mismatched: Counter,
    /// Resolved proofs the machine rejected.
    pub(crate) rejected: Counter,
    /// Peer requests served from retained proofs.
    pub(crate) served: Counter,
    /// Latency of successful resolution jobs.
    pub(crate) resolved_latency: Histogram,
}

impl Metrics {
    pub(crate) fn new<E: MetricsTrait>(context: &E) -> Self {
        Self {
            subscribers: Depth::new(
                context,
                "subscribers",
                "outstanding view and certificate jobs",
            ),
            pending_local: Depth::new(
                context,
                "pending_local",
                "local proofs awaiting materialization",
            ),
            serving: BudgetMetrics::new(context, "serving", "peer responses being encoded"),
            serve_busy: context.counter("serve_busy", "peer requests refused at the encode limit"),
            codec_jobs: Depth::new(context, "codec_jobs", "codec jobs awaiting completion"),
            pending_verdicts: Depth::new(
                context,
                "pending_verdicts",
                "deliveries awaiting subscriber verdicts",
            ),
            requests: context.counter("requests", "machine resolution requests accepted"),
            resolved: context.counter("resolved", "requests completed with the exact object"),
            mismatched: context.counter(
                "mismatched",
                "peer responses that failed to decode or do not resolve the requested view",
            ),
            rejected: context.counter("rejected", "resolved proofs the machine rejected"),
            served: context.counter("served", "peer requests served from retained view proofs"),
            resolved_latency: context.histogram(
                "resolved_latency",
                "latency of successful resolution jobs",
                histogram::Buckets::NETWORK,
            ),
        }
    }
}
