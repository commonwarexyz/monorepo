//! Runtime metrics registered onto `commonware_runtime::Metrics`.

use commonware_runtime::Metrics;
use prometheus_client::metrics::{counter::Counter, gauge::Gauge};
use std::sync::Arc;

/// Validator and execution metrics for `commonware-evm`.
#[derive(Clone, Debug)]
pub struct EvmMetrics {
    /// Total blocks proposed by this validator.
    pub blocks_proposed: Counter,
    /// Total blocks verified by this validator.
    pub blocks_verified: Counter,
    /// Total blocks finalized by this validator.
    pub blocks_finalized: Counter,
    /// Total transactions executed across finalized blocks.
    pub txs_finalized: Counter,
    /// Total gas consumed across finalized blocks.
    pub gas_used_total: Counter,
    /// Latest finalized block height.
    pub finalized_height: Gauge,
    /// Queued transactions currently in the mempool.
    pub mempool_txs: Gauge,
    /// Outbox events awaiting sink acknowledgement.
    pub outbox_pending: Gauge,
    /// Kept alive so registered metrics remain active for the lifetime of the validator.
    _registrations: Arc<Vec<Box<dyn std::fmt::Debug + Send + Sync>>>,
}

impl EvmMetrics {
    /// Registers all EVM metrics under `context`.
    pub fn register<E: Metrics>(context: &E) -> Self {
        let blocks_proposed = Counter::default();
        let blocks_verified = Counter::default();
        let blocks_finalized = Counter::default();
        let txs_finalized = Counter::default();
        let gas_used_total = Counter::default();
        let finalized_height = Gauge::default();
        let mempool_txs = Gauge::default();
        let outbox_pending = Gauge::default();

        let registrations: Vec<Box<dyn std::fmt::Debug + Send + Sync>> = vec![
            Box::new(context.register(
                "blocks_proposed",
                "Total EVM blocks proposed",
                blocks_proposed.clone(),
            )),
            Box::new(context.register(
                "blocks_verified",
                "Total EVM blocks verified",
                blocks_verified.clone(),
            )),
            Box::new(context.register(
                "blocks_finalized",
                "Total EVM blocks finalized",
                blocks_finalized.clone(),
            )),
            Box::new(context.register(
                "txs_finalized",
                "Total EVM transactions finalized",
                txs_finalized.clone(),
            )),
            Box::new(context.register(
                "gas_used_total",
                "Total EVM gas used",
                gas_used_total.clone(),
            )),
            Box::new(context.register(
                "finalized_height",
                "Latest finalized EVM block height",
                finalized_height.clone(),
            )),
            Box::new(context.register(
                "mempool_txs",
                "Transactions currently queued in the mempool",
                mempool_txs.clone(),
            )),
            Box::new(context.register(
                "outbox_pending",
                "Finalized outbox events awaiting sink ack",
                outbox_pending.clone(),
            )),
        ];

        Self {
            blocks_proposed,
            blocks_verified,
            blocks_finalized,
            txs_finalized,
            gas_used_total,
            finalized_height,
            mempool_txs,
            outbox_pending,
            _registrations: Arc::new(registrations),
        }
    }
}
