//! Marshal metrics.

use crate::multimmit::actors::{BudgetMetrics, Depth};
use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{Counter, Gauge, MetricsExt as _},
};

/// Marshal's metrics.
pub(crate) struct Metrics {
    /// Staging requests refused while custody capacity is exhausted.
    pub(crate) stage_busy: Counter,
    /// Public requests refused at a key or reply limit.
    pub(crate) waiters_busy: Counter,
    /// Peer requests dropped at serving or parking capacity.
    pub(crate) serve_dropped: Counter,
    /// Bytes in queued and running bulk appends.
    pub(crate) bulk_pending_bytes: Depth,
    /// History records held in memory.
    pub(crate) held_records: Depth,
    /// L-QCs held in memory.
    pub(crate) held_lqcs: Depth,
    /// Finality facts held in memory.
    pub(crate) held_facts: Depth,
    pub(crate) held_cuts: Depth,
    /// Outstanding resolver requests.
    pub(crate) inflight_requests: Depth,
    /// Replies awaiting completion across all public request classes.
    pub(crate) waiter_replies: Depth,
    /// Bytes reserved by probes, peer ranges and bulk appends.
    pub(crate) fetch_bytes: BudgetMetrics,
    /// Bytes in queued and running custody appends.
    pub(crate) staged_bytes: BudgetMetrics,
    /// Peer responses being served.
    pub(crate) serving: BudgetMetrics,
    /// Peer requests parked on storage.
    pub(crate) parked_requests: BudgetMetrics,
    /// Delivered outputs awaiting acknowledgement.
    pub(crate) pending_acks: BudgetMetrics,
    /// Record boundaries awaiting dispatch.
    pub(crate) queued_boundaries: BudgetMetrics,
    /// Distinct targets across public request classes.
    pub(crate) waiter_keys: BudgetMetrics,
    /// Additional replies parked on existing targets.
    pub(crate) duplicate_replies: BudgetMetrics,
    /// Parked progress subscriptions.
    pub(crate) progress_waiters: BudgetMetrics,
    /// Parked floor queries.
    pub(crate) floor_waiters: BudgetMetrics,
    /// Fetched certificates being verified.
    pub(crate) certificate_verifications: BudgetMetrics,
    /// The highest output index marshal took into its order from durable proofs.
    pub(crate) proven: Gauge,
    /// The highest output index delivered to the application.
    pub(crate) delivered: Gauge,
    /// The highest output index durably acknowledged.
    pub(crate) acknowledged: Gauge,
    /// Record boundaries delivered to the application.
    pub(crate) boundaries: Counter,
    /// History records stored.
    pub(crate) records: Counter,
    /// L-QCs stored.
    pub(crate) lqcs: Counter,
    /// Reported L-QCs that add nothing to the ones stored for their leader.
    pub(crate) redundant_lqcs: Counter,
    /// Block fetches issued to peers.
    pub(crate) fetches: Counter,
    /// Blocks received from peers.
    pub(crate) fetched_blocks: Counter,
    /// Blocks found in the broadcast buffer without a fetch.
    pub(crate) buffered_blocks: Counter,
    /// Peer responses rejected.
    pub(crate) invalid_responses: Counter,
    /// Peer requests answered.
    pub(crate) served: Counter,
    /// Record walks started to connect a proof to the delivered history.
    pub(crate) walks: Counter,
    /// Time spent waiting for the current missing history record, across peer retries.
    pub(crate) history_wait_seconds: Gauge,
    /// Bytes of block bodies held in memory ahead of delivery.
    pub(crate) hot_bytes: BudgetMetrics,
    /// Durability cuts of the custody stream.
    pub(crate) custody_cuts: Counter,
    /// Floors installed.
    pub(crate) floors: Counter,
    /// Prunes applied.
    pub(crate) prunes: Counter,
    /// Turns of the owner: each takes a batch of ready inputs and drives the machines once.
    pub(crate) turns: Counter,
    /// Inputs the owner took.
    pub(crate) inputs: Counter,
}

impl Metrics {
    /// Registers the metrics under `context`.
    pub(crate) fn new(context: &impl RuntimeMetrics) -> Self {
        Self {
            stage_busy: context.counter(
                "stage_busy",
                "staging requests refused while custody capacity is exhausted",
            ),
            waiters_busy: context.counter(
                "waiters_busy",
                "public requests refused at a key or reply limit",
            ),
            serve_dropped: context.counter(
                "serve_dropped",
                "peer requests dropped at serving or parking capacity",
            ),
            bulk_pending_bytes: Depth::new(
                context,
                "bulk_pending_bytes",
                "bytes in queued and running bulk appends",
            ),
            held_records: Depth::new(context, "held_records", "history records in memory"),
            held_lqcs: Depth::new(context, "held_lqcs", "L-QCs in memory"),
            held_facts: Depth::new(context, "held_facts", "L-QC finality facts in memory"),
            held_cuts: Depth::new(
                context,
                "held_cuts",
                "cuts opened and not acknowledged, and cut entries not durable",
            ),
            inflight_requests: Depth::new(
                context,
                "inflight_requests",
                "outstanding resolver requests",
            ),
            waiter_replies: Depth::new(
                context,
                "waiter_replies",
                "total replies awaiting completion across request classes",
            ),
            fetch_bytes: BudgetMetrics::new(
                context,
                "fetch_bytes",
                "bytes reserved by probes, peer ranges and bulk appends",
            ),
            staged_bytes: BudgetMetrics::new(
                context,
                "staged_bytes",
                "bytes in queued and running custody appends",
            ),
            serving: BudgetMetrics::new(context, "serving", "active peer responses"),
            parked_requests: BudgetMetrics::new(
                context,
                "parked_requests",
                "peer requests parked on storage",
            ),
            pending_acks: BudgetMetrics::new(
                context,
                "pending_acks",
                "outputs awaiting acknowledgement",
            ),
            queued_boundaries: BudgetMetrics::new(
                context,
                "queued_boundaries",
                "record boundaries awaiting dispatch",
            ),
            waiter_keys: BudgetMetrics::new(
                context,
                "waiter_keys",
                "distinct targets across public request classes",
            ),
            duplicate_replies: BudgetMetrics::new(
                context,
                "duplicate_replies",
                "additional replies parked on existing targets",
            ),
            floor_waiters: BudgetMetrics::new(context, "floor_waiters", "parked floor queries"),
            certificate_verifications: BudgetMetrics::new(
                context,
                "certificate_verifications",
                "fetched certificates being verified",
            ),
            progress_waiters: BudgetMetrics::new(
                context,
                "progress_waiters",
                "parked progress subscriptions",
            ),
            proven: context.gauge(
                "proven",
                "Highest output index taken into the order from durable proofs",
            ),
            delivered: context.gauge(
                "delivered",
                "Highest output index delivered to the application",
            ),
            acknowledged: context
                .gauge("acknowledged", "Highest output index durably acknowledged"),
            boundaries: context.counter("boundaries", "Record boundaries delivered"),
            records: context.counter("records", "History records stored"),
            lqcs: context.counter("lqcs", "L-QCs stored"),
            redundant_lqcs: context.counter(
                "redundant_lqcs",
                "Reported L-QCs that add nothing to the ones stored for their leader",
            ),
            fetches: context.counter("fetches", "Block fetches issued to peers"),
            fetched_blocks: context.counter("fetched_blocks", "Blocks received from peers"),
            buffered_blocks: context
                .counter("buffered_blocks", "Blocks found in the broadcast buffer"),
            invalid_responses: context.counter("invalid_responses", "Peer responses rejected"),
            served: context.counter("served", "Peer requests answered"),
            walks: context.counter("walks", "Record walks started"),
            history_wait_seconds: context.gauge(
                "history_wait_seconds",
                "Seconds waiting for the current missing history record",
            ),
            hot_bytes: BudgetMetrics::new(
                context,
                "hot_bytes",
                "Bytes of block bodies held ahead of delivery",
            ),
            custody_cuts: context.counter("custody_cuts", "Durability cuts of the custody stream"),
            floors: context.counter("floors", "Floors installed"),
            prunes: context.counter("prunes", "Prunes applied"),
            turns: context.counter(
                "turns",
                "Turns of the owner, each driving the machines once",
            ),
            inputs: context.counter("inputs", "Inputs the owner took"),
        }
    }
}
