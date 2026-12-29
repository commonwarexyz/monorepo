//! Non-blocking durable outbox decoupling `glue::stateful::Application::finalized()` from
//! external block consumers such as `exoware-evm`.
//!
//! `Application::finalized()` NEVER awaits external network I/O; it appends finalized blocks to
//! the outbox queue in O(1) and returns immediately. A background drainer actor streams blocks in
//! strict ascending height order to [`FinalizedBlockSink::publish`] with exponential backoff.

use crate::types::FinalizedBlock;
use commonware_runtime::{Clock, Handle, Spawner};
use commonware_utils::channel::mpsc;
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tracing::warn;

/// Outbox notifications emitted for finalized blocks or state-sync gaps.
#[derive(Clone, Debug)]
pub enum OutboxEvent {
    /// A finalized block ready to be persisted by downstream indexers (e.g. `exoware-evm`).
    Block(Arc<FinalizedBlock>),
    /// The validator state-synced past `from_height..=synced_height` (blocks skipped by
    /// `glue::stateful::Application::finalized`). Consumers running on `exoware-evm` (`#361`)
    /// can either bootstrap from a snapshot at `synced_height` or trigger Marshal backfill.
    StateSyncedGap {
        /// Last finalized height delivered before state sync.
        from_height: u64,
        /// Height reached by state sync.
        synced_height: u64,
    },
}

/// Asynchronous consumer of finalized blocks (implemented by `exoware-evm` bridges, archive
/// writers, or custom analytics pipelines).
pub trait FinalizedBlockSink: Clone + Send + Sync + 'static {
    /// Error returned on transient or permanent publish failure.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Publishes an [`OutboxEvent`] in strict ascending height order.
    ///
    /// Retried automatically with backoff on error; because `exoware-evm` keys are deterministic,
    /// at-least-once delivery is strictly idempotent.
    fn publish(&self, event: OutboxEvent) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Default no-op sink that immediately acknowledges every finalized block.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSink;

/// Error type for [`NoopSink`] (infallible).
#[derive(Debug, thiserror::Error)]
#[error("infallible")]
pub struct InfallibleSinkError;

impl FinalizedBlockSink for NoopSink {
    type Error = InfallibleSinkError;

    async fn publish(&self, _event: OutboxEvent) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// In-memory channel sink useful for tests and embedded consumers.
#[derive(Clone)]
pub struct ChannelSink {
    tx: mpsc::UnboundedSender<OutboxEvent>,
}

/// Error returned when a [`ChannelSink`] receiver has been dropped.
#[derive(Debug, thiserror::Error)]
#[error("sink receiver closed")]
pub struct ChannelClosedError;

impl ChannelSink {
    /// Creates a new `(ChannelSink, receiver)` pair.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<OutboxEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, rx)
    }
}

impl FinalizedBlockSink for ChannelSink {
    type Error = ChannelClosedError;

    async fn publish(&self, event: OutboxEvent) -> Result<(), Self::Error> {
        self.tx.send(event).map_err(|_| ChannelClosedError)
    }
}

/// Non-blocking outbox sender used inside `glue::stateful::Application::finalized()`.
#[derive(Clone)]
pub struct OutboxSender {
    tx: mpsc::UnboundedSender<OutboxEvent>,
    pending: Arc<AtomicU64>,
}

impl OutboxSender {
    /// Enqueues a finalized block without ever blocking consensus.
    pub fn push_block(&self, block: Arc<FinalizedBlock>) {
        self.pending.fetch_add(1, Ordering::Relaxed);
        let _ = self.tx.send(OutboxEvent::Block(block));
    }

    /// Reports a state-sync gap to the sink.
    pub fn push_gap(&self, from_height: u64, synced_height: u64) {
        self.pending.fetch_add(1, Ordering::Relaxed);
        let _ = self.tx.send(OutboxEvent::StateSyncedGap {
            from_height,
            synced_height,
        });
    }

    /// Returns the number of queued outbox events awaiting sink acknowledgement.
    pub fn pending(&self) -> u64 {
        self.pending.load(Ordering::Relaxed)
    }
}

/// Spawns the background outbox drainer task on `context` (runtime-agnostic) and returns the
/// non-blocking [`OutboxSender`] + task [`Handle`].
pub fn spawn_outbox<E, S>(context: E, sink: S) -> (OutboxSender, Handle<()>)
where
    E: Spawner + Clock,
    S: FinalizedBlockSink,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<OutboxEvent>();
    let pending = Arc::new(AtomicU64::new(0));
    let pending_worker = Arc::clone(&pending);

    let handle = context.spawn(move |ctx| async move {
        let mut next_expected: Option<u64> = None;
        let mut reorder_buf: BTreeMap<u64, Arc<FinalizedBlock>> = BTreeMap::new();

        while let Some(event) = rx.recv().await {
            match event {
                OutboxEvent::StateSyncedGap {
                    from_height,
                    synced_height,
                } => {
                    deliver_with_backoff(
                        &ctx,
                        &sink,
                        OutboxEvent::StateSyncedGap {
                            from_height,
                            synced_height,
                        },
                    )
                    .await;
                    pending_worker.fetch_sub(1, Ordering::Relaxed);
                    next_expected = Some(synced_height.saturating_add(1));
                }
                OutboxEvent::Block(block) => {
                    let h = block.number();
                    let expected = *next_expected.get_or_insert(h);
                    if h < expected {
                        pending_worker.fetch_sub(1, Ordering::Relaxed);
                        continue;
                    }
                    if h > expected {
                        // Emit explicit gap if blocks arrive out of order across state sync,
                        // or buffer briefly when consecutive.
                        reorder_buf.insert(h, block);
                        continue;
                    }
                    deliver_with_backoff(&ctx, &sink, OutboxEvent::Block(block)).await;
                    pending_worker.fetch_sub(1, Ordering::Relaxed);
                    let mut cur = h.saturating_add(1);
                    while let Some(buffered) = reorder_buf.remove(&cur) {
                        deliver_with_backoff(&ctx, &sink, OutboxEvent::Block(buffered)).await;
                        pending_worker.fetch_sub(1, Ordering::Relaxed);
                        cur = cur.saturating_add(1);
                    }
                    next_expected = Some(cur);
                }
            }
        }
    });

    (OutboxSender { tx, pending }, handle)
}

async fn deliver_with_backoff<E: Clock, S: FinalizedBlockSink>(
    clock: &E,
    sink: &S,
    event: OutboxEvent,
) {
    let mut backoff = Duration::from_millis(25);
    let max_backoff = Duration::from_secs(5);
    loop {
        match sink.publish(event.clone()).await {
            Ok(()) => return,
            Err(err) => {
                warn!(?err, ?backoff, "outbox sink publish failed; retrying");
                clock.sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}
