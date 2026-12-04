//! Prometheus metrics for EVM execution, QMDB pre-warming, closed local mempool,
//! Secondary Indexer Exoware publishing, and the standalone JSON-RPC server.
//!
//! Validator and Secondary Indexer metrics are registered onto
//! `commonware_runtime::Metrics` so they are exposed automatically on `:9090/metrics`
//! by `commonware_runtime::tokio::telemetry::init` alongside built-in Simplex,
//! Marshal, DKG, Stateful, QMDB, P2P, and Tokio runtime metrics.
//!
//! Standalone RPC and Exoware simulator instances also expose Prometheus metrics on
//! `:9090/metrics` so `commonware-deployer` scrapes every host uniformly.

use commonware_runtime::Metrics as RuntimeMetrics;
use prometheus_client::{
    encoding::EncodeLabelSet,
    metrics::{counter::Counter, family::Family, gauge::Gauge, histogram::Histogram},
};
use std::{any::Any, sync::Arc};

type RegisteredHandles = Arc<Vec<Box<dyn Any + Send + Sync>>>;

/// Sub-millisecond to multi-second latency buckets for execution, QMDB, and RPC stages.
pub const LATENCY_BUCKETS: [f64; 14] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
];

/// Wave count buckets for parallel block execution.
pub const WAVE_BUCKETS: [f64; 10] = [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0];

/// Transaction count / batch size buckets.
pub const BATCH_SIZE_BUCKETS: [f64; 10] = [
    1.0, 4.0, 16.0, 64.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0,
];

/// Block gas buckets (up to 30M gas).
pub const GAS_BUCKETS: [f64; 10] = [
    21_000.0,
    100_000.0,
    500_000.0,
    1_000_000.0,
    5_000_000.0,
    10_000_000.0,
    15_000_000.0,
    20_000_000.0,
    25_000_000.0,
    30_000_000.0,
];

/// Exoware batch byte-size buckets.
pub const BYTES_BUCKETS: [f64; 10] = [
    256.0,
    1_024.0,
    4_096.0,
    16_384.0,
    65_536.0,
    262_144.0,
    1_048_576.0,
    4_194_304.0,
    16_777_216.0,
    67_108_864.0,
];

/// Metrics for parallel EVM execution, QMDB pre-warming, and on-chain governance.
#[derive(Clone)]
pub struct EvmAppMetrics {
    pub blocks_proposed: Counter,
    pub blocks_verified: Counter,
    pub blocks_finalized: Counter,
    pub finalized_height: Gauge,
    pub current_epoch: Gauge,
    pub txs_succeeded: Counter,
    pub txs_reverted: Counter,
    pub txs_rejected: Counter,
    pub gas_used_total: Counter,
    pub block_gas_used: Histogram,
    pub waves_per_block: Histogram,
    pub wave_parallelism: Histogram,
    pub prewarm_duration: Histogram,
    pub schedule_duration: Histogram,
    pub execute_duration: Histogram,
    pub merkleize_duration: Histogram,
    pub prewarm_ro_keys: Counter,
    pub prewarm_rw_staged_keys: Counter,
    pub prewarm_bytecodes: Counter,
    pub precompile_mutations: Counter,
    pub block_encoded_bytes: Counter,
    _handles: RegisteredHandles,
}

impl Default for EvmAppMetrics {
    fn default() -> Self {
        Self {
            blocks_proposed: Counter::default(),
            blocks_verified: Counter::default(),
            blocks_finalized: Counter::default(),
            finalized_height: Gauge::default(),
            current_epoch: Gauge::default(),
            txs_succeeded: Counter::default(),
            txs_reverted: Counter::default(),
            txs_rejected: Counter::default(),
            gas_used_total: Counter::default(),
            block_gas_used: Histogram::new(GAS_BUCKETS),
            waves_per_block: Histogram::new(WAVE_BUCKETS),
            wave_parallelism: Histogram::new(BATCH_SIZE_BUCKETS),
            prewarm_duration: Histogram::new(LATENCY_BUCKETS),
            schedule_duration: Histogram::new(LATENCY_BUCKETS),
            execute_duration: Histogram::new(LATENCY_BUCKETS),
            merkleize_duration: Histogram::new(LATENCY_BUCKETS),
            prewarm_ro_keys: Counter::default(),
            prewarm_rw_staged_keys: Counter::default(),
            prewarm_bytecodes: Counter::default(),
            precompile_mutations: Counter::default(),
            block_encoded_bytes: Counter::default(),
            _handles: Arc::new(Vec::new()),
        }
    }
}

impl EvmAppMetrics {
    /// Creates and registers EVM execution metrics on `context` (recommended child: `"evm"`).
    pub fn register<E: RuntimeMetrics>(context: &E) -> Self {
        let mut m = Self::default();
        let handles: Vec<Box<dyn Any + Send + Sync>> = vec![
            Box::new(context.register(
                "blocks_proposed",
                "Total blocks proposed by this node",
                m.blocks_proposed.clone(),
            )),
            Box::new(context.register(
                "blocks_verified",
                "Total candidate/finalized blocks verified",
                m.blocks_verified.clone(),
            )),
            Box::new(context.register(
                "blocks_finalized",
                "Total blocks finalized and committed to QMDB",
                m.blocks_finalized.clone(),
            )),
            Box::new(context.register(
                "finalized_height",
                "Latest finalized block height applied to QMDB",
                m.finalized_height.clone(),
            )),
            Box::new(context.register(
                "current_epoch",
                "Current finalized consensus epoch",
                m.current_epoch.clone(),
            )),
            Box::new(context.register(
                "txs_succeeded",
                "Finalized transactions that succeeded",
                m.txs_succeeded.clone(),
            )),
            Box::new(context.register(
                "txs_reverted",
                "Finalized transactions that reverted in EVM",
                m.txs_reverted.clone(),
            )),
            Box::new(context.register(
                "txs_rejected",
                "Candidate transactions rejected during proposal",
                m.txs_rejected.clone(),
            )),
            Box::new(context.register(
                "gas_used",
                "Cumulative gas used across finalized blocks",
                m.gas_used_total.clone(),
            )),
            Box::new(context.register(
                "block_gas_used",
                "Gas used per finalized block",
                m.block_gas_used.clone(),
            )),
            Box::new(context.register(
                "waves_per_block",
                "Dependency waves per executed block",
                m.waves_per_block.clone(),
            )),
            Box::new(context.register(
                "wave_parallelism",
                "Transactions dispatched per parallel wave",
                m.wave_parallelism.clone(),
            )),
            Box::new(context.register(
                "prewarm_duration",
                "QMDB pre-warming duration (get_many + stage + code) in seconds",
                m.prewarm_duration.clone(),
            )),
            Box::new(context.register(
                "schedule_duration",
                "O(T + A) wave scheduling duration in seconds",
                m.schedule_duration.clone(),
            )),
            Box::new(context.register(
                "execute_duration",
                "Parallel evm2 scatter/gather execution duration in seconds",
                m.execute_duration.clone(),
            )),
            Box::new(context.register(
                "merkleize_duration",
                "3-QMDB CurrentStaged + CodeQmdb merkleization duration in seconds",
                m.merkleize_duration.clone(),
            )),
            Box::new(context.register(
                "prewarm_ro_keys",
                "Read-only account & storage keys pre-warmed via get_many",
                m.prewarm_ro_keys.clone(),
            )),
            Box::new(context.register(
                "prewarm_rw_staged_keys",
                "Writable account & storage keys staged for zero-reprobe merkleize",
                m.prewarm_rw_staged_keys.clone(),
            )),
            Box::new(context.register(
                "prewarm_bytecodes",
                "Contract bytecodes batch-loaded from CodeQmdb",
                m.prewarm_bytecodes.clone(),
            )),
            Box::new(context.register(
                "precompile_mutations",
                "Finalized mutations to the on-chain Validator Set precompile",
                m.precompile_mutations.clone(),
            )),
            Box::new(context.register(
                "block_encoded_bytes",
                "Cumulative canonical encoded block bytes finalized",
                m.block_encoded_bytes.clone(),
            )),
        ];
        m._handles = Arc::new(handles);
        m
    }
}

/// Metrics for the closed local validator mempool.
#[derive(Clone, Default)]
pub struct MempoolMetrics {
    pub pending_txs: Gauge,
    pub pending_senders: Gauge,
    pub admitted_total: Counter,
    pub rejected_total: Counter,
    pub evicted_total: Counter,
    pub pruned_total: Counter,
    _handles: RegisteredHandles,
}

impl MempoolMetrics {
    /// Registers mempool metrics on `context` (recommended child: `"mempool"`).
    pub fn register<E: RuntimeMetrics>(context: &E) -> Self {
        let mut m = Self::default();
        let handles: Vec<Box<dyn Any + Send + Sync>> = vec![
            Box::new(context.register(
                "pending_txs",
                "Transactions currently queued in the local mempool",
                m.pending_txs.clone(),
            )),
            Box::new(context.register(
                "pending_senders",
                "Distinct senders with pending transactions",
                m.pending_senders.clone(),
            )),
            Box::new(context.register(
                "admitted",
                "Transactions admitted after static DoS validation",
                m.admitted_total.clone(),
            )),
            Box::new(context.register(
                "rejected",
                "Transactions rejected by static validation or admission limits",
                m.rejected_total.clone(),
            )),
            Box::new(context.register(
                "evicted",
                "Transactions evicted after execution failure during proposal",
                m.evicted_total.clone(),
            )),
            Box::new(context.register(
                "pruned",
                "Transactions pruned upon block finalization",
                m.pruned_total.clone(),
            )),
        ];
        m._handles = Arc::new(handles);
        m
    }
}

/// Metrics for the Secondary Indexer's Exoware publisher.
#[derive(Clone)]
pub struct IndexerMetrics {
    pub indexed_height: Gauge,
    pub blocks_published_total: Counter,
    pub publish_retries_total: Counter,
    pub publish_duration: Histogram,
    pub batch_ops: Histogram,
    pub batch_bytes: Histogram,
    _handles: RegisteredHandles,
}

impl Default for IndexerMetrics {
    fn default() -> Self {
        Self {
            indexed_height: Gauge::default(),
            blocks_published_total: Counter::default(),
            publish_retries_total: Counter::default(),
            publish_duration: Histogram::new(LATENCY_BUCKETS),
            batch_ops: Histogram::new(BATCH_SIZE_BUCKETS),
            batch_bytes: Histogram::new(BYTES_BUCKETS),
            _handles: Arc::new(Vec::new()),
        }
    }
}

impl IndexerMetrics {
    /// Registers Secondary Indexer publisher metrics on `context` (recommended child: `"indexer"`).
    pub fn register<E: RuntimeMetrics>(context: &E) -> Self {
        let mut m = Self::default();
        let handles: Vec<Box<dyn Any + Send + Sync>> = vec![
            Box::new(context.register(
                "indexed_height",
                "Latest block height atomically published to Exoware",
                m.indexed_height.clone(),
            )),
            Box::new(context.register(
                "blocks_published",
                "Total finalized blocks published to Exoware",
                m.blocks_published_total.clone(),
            )),
            Box::new(context.register(
                "publish_retries",
                "Exoware StoreWriteBatch publish retries",
                m.publish_retries_total.clone(),
            )),
            Box::new(context.register(
                "publish_duration",
                "End-to-end Exoware atomic batch commit latency in seconds",
                m.publish_duration.clone(),
            )),
            Box::new(context.register(
                "batch_ops",
                "KV operations per Exoware block batch",
                m.batch_ops.clone(),
            )),
            Box::new(context.register(
                "batch_bytes",
                "Encoded bytes per Exoware block batch",
                m.batch_bytes.clone(),
            )),
        ];
        m._handles = Arc::new(handles);
        m
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RpcMethodStatusLabel {
    pub method: &'static str,
    pub status: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RpcMethodLabel {
    pub method: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ExowareOpLabel {
    pub op: &'static str,
}

/// Metrics for the standalone Exoware-backed Ethereum JSON-RPC 2.0 server.
///
/// Registered directly into Commonware's runtime [`RuntimeMetrics`] context so
/// all metrics are served uniformly on `:9090/metrics` via runtime telemetry.
#[derive(Clone)]
pub struct RpcMetrics {
    _guards: RegisteredHandles,
    pub requests_total: Family<RpcMethodStatusLabel, Counter>,
    pub request_duration: Family<RpcMethodLabel, Histogram>,
    pub batch_size: Histogram,
    pub exoware_queries_total: Family<ExowareOpLabel, Counter>,
    pub exoware_query_duration: Family<ExowareOpLabel, Histogram>,
    pub eth_call_duration: Histogram,
}

impl Default for RpcMetrics {
    fn default() -> Self {
        let requests_total = Family::<RpcMethodStatusLabel, Counter>::default();
        let request_duration = Family::<RpcMethodLabel, Histogram>::new_with_constructor(|| {
            Histogram::new(LATENCY_BUCKETS)
        });
        let batch_size = Histogram::new(BATCH_SIZE_BUCKETS);
        let exoware_queries_total = Family::<ExowareOpLabel, Counter>::default();
        let exoware_query_duration =
            Family::<ExowareOpLabel, Histogram>::new_with_constructor(|| {
                Histogram::new(LATENCY_BUCKETS)
            });
        let eth_call_duration = Histogram::new(LATENCY_BUCKETS);
        Self {
            _guards: Arc::new(Vec::new()),
            requests_total,
            request_duration,
            batch_size,
            exoware_queries_total,
            exoware_query_duration,
            eth_call_duration,
        }
    }
}

impl RpcMetrics {
    /// Registers all JSON-RPC and Exoware query metrics into a Commonware runtime context.
    pub fn register<M: RuntimeMetrics>(ctx: &M) -> Self {
        let base = Self::default();
        let guards: Vec<Box<dyn Any + Send + Sync>> = vec![
            Box::new(ctx.register(
                "evm_rpc_requests",
                "JSON-RPC 2.0 requests handled by method and status",
                base.requests_total.clone(),
            )),
            Box::new(ctx.register(
                "evm_rpc_request_duration_seconds",
                "JSON-RPC 2.0 request latency in seconds",
                base.request_duration.clone(),
            )),
            Box::new(ctx.register(
                "evm_rpc_batch_size",
                "Number of requests per JSON-RPC batch (dispatched concurrently via join_all)",
                base.batch_size.clone(),
            )),
            Box::new(ctx.register(
                "evm_rpc_exoware_queries",
                "Exoware Store queries issued by the RPC server (get, get_many, range)",
                base.exoware_queries_total.clone(),
            )),
            Box::new(ctx.register(
                "evm_rpc_exoware_query_duration_seconds",
                "Exoware Store query latency in seconds",
                base.exoware_query_duration.clone(),
            )),
            Box::new(ctx.register(
                "evm_rpc_eth_call_duration_seconds",
                "End-to-end eth_call / eth_estimateGas / eth_createAccessList latency in seconds",
                base.eth_call_duration.clone(),
            )),
        ];
        Self {
            _guards: Arc::new(guards),
            ..base
        }
    }

    /// Normalizes a JSON-RPC method string to a bounded static label to prevent
    /// metric cardinality explosions from arbitrary client-supplied method names.
    pub fn method_label(method: &str) -> &'static str {
        match method {
            "web3_clientVersion" => "web3_clientVersion",
            "net_version" => "net_version",
            "eth_chainId" => "eth_chainId",
            "eth_blockNumber" => "eth_blockNumber",
            "eth_gasPrice" => "eth_gasPrice",
            "eth_maxPriorityFeePerGas" => "eth_maxPriorityFeePerGas",
            "eth_feeHistory" => "eth_feeHistory",
            "eth_getBlockByNumber" => "eth_getBlockByNumber",
            "eth_getBlockByHash" => "eth_getBlockByHash",
            "eth_getBalance" => "eth_getBalance",
            "eth_getTransactionCount" => "eth_getTransactionCount",
            "eth_getCode" => "eth_getCode",
            "eth_getStorageAt" => "eth_getStorageAt",
            "eth_getTransactionByHash" => "eth_getTransactionByHash",
            "eth_getTransactionReceipt" => "eth_getTransactionReceipt",
            "eth_getLogs" => "eth_getLogs",
            "eth_call" => "eth_call",
            "eth_estimateGas" => "eth_estimateGas",
            "eth_createAccessList" => "eth_createAccessList",
            "eth_sendRawTransaction" => "eth_sendRawTransaction",
            _ => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

    #[test]
    fn registered_metrics_persist_and_encode_for_prometheus() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let evm_ctx = context.child("evm");
            let mp_ctx = context.child("mempool");
            let idx_ctx = context.child("indexer");
            let evm = EvmAppMetrics::register(&evm_ctx);
            let mp = MempoolMetrics::register(&mp_ctx);
            let idx = IndexerMetrics::register(&idx_ctx);
            let rpc = RpcMetrics::register(&context);
            evm.finalized_height.set(42);
            evm.blocks_finalized.inc();
            mp.pending_txs.set(7);
            idx.indexed_height.set(42);
            rpc.requests_total
                .get_or_create(&RpcMethodStatusLabel {
                    method: "eth_call",
                    status: "ok",
                })
                .inc();

            let encoded = context.encode();
            for expected in [
                "evm_finalized_height 42",
                "evm_blocks_finalized_total 1",
                "evm_prewarm_duration_bucket",
                "evm_waves_per_block_bucket",
                "mempool_pending_txs 7",
                "indexer_indexed_height 42",
                "indexer_publish_duration_bucket",
                "evm_rpc_requests_total",
                "evm_rpc_eth_call_duration_seconds",
            ] {
                assert!(
                    encoded.contains(expected),
                    "missing expected Prometheus line `{expected}` in:\n{encoded}"
                );
            }
        });
    }
}
