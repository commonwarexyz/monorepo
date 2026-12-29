//! Bounded, ordered, non-blocking outbox decoupling `glue::stateful::Application::finalized()`
//! from external block consumers such as `exoware-evm`.
//!
//! `Application::finalized()` NEVER awaits external network I/O; it performs a non-blocking
//! bounded `try_send` and returns immediately. If the bounded queue overflows or a height gap
//! exceeds the reorder window (e.g., after state sync or restart), an explicit
//! [`OutboxEvent::StateSyncedGap`] is emitted so downstream consumers resync cleanly without
//! ever stalling consensus or silently fabricating empty state.

use crate::types::FinalizedBlock;
use commonware_runtime::{Clock, Handle, Spawner};
use commonware_utils::{channel::mpsc, sync::Mutex};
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

/// Default bounded capacity of the in-memory outbox queue.
pub const DEFAULT_OUTBOX_CAPACITY: usize = 1_024;

/// Maximum out-of-order height gap buffered before emitting a gap notification and advancing.
pub const MAX_REORDER_GAP: u64 = 64;

/// Maximum consecutive publish retry attempts before logging and advancing past a stuck event.
pub const MAX_DELIVERY_RETRIES: usize = 16;

/// Outbox notifications emitted for finalized blocks or state-sync / recovery gaps.
#[derive(Clone, Debug)]
pub enum OutboxEvent {
    /// A finalized block ready to be persisted by downstream indexers (e.g. `exoware-evm`).
    Block(Arc<FinalizedBlock>),
    /// One or more finalized heights (`from_height..=synced_height`) were skipped (e.g., via
    /// QMDB state sync, restart without cached receipts, or outbox overflow). Consumers running
    /// on `exoware-evm` (`#361`) can bootstrap from a snapshot or backfill via Marshal.
    StateSyncedGap {
        /// First height in the gap (or last height prior to sync).
        from_height: u64,
        /// Highest height covered by the gap.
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
    /// Retried automatically with bounded exponential backoff on error; because `exoware-evm`
    /// keys are deterministic, at-least-once delivery is strictly idempotent.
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

/// Non-blocking bounded outbox sender used inside `glue::stateful::Application::finalized()`.
#[derive(Clone)]
pub struct OutboxSender {
    tx: mpsc::Sender<OutboxEvent>,
    pending: Arc<AtomicU64>,
    overflow_gap: Arc<Mutex<Option<(u64, u64)>>>,
}

impl OutboxSender {
    fn flush_overflow_gap(&self) {
        let mut guard = self.overflow_gap.lock();
        if let Some((from, to)) = *guard
            && self
                .tx
                .try_send(OutboxEvent::StateSyncedGap {
                    from_height: from,
                    synced_height: to,
                })
                .is_ok()
        {
            self.pending.fetch_add(1, Ordering::Relaxed);
            *guard = None;
        }
    }

    fn record_overflow(&self, from: u64, to: u64) {
        let mut guard = self.overflow_gap.lock();
        match *guard {
            Some((cur_from, cur_to)) => {
                *guard = Some((cur_from.min(from), cur_to.max(to)));
            }
            None => {
                *guard = Some((from, to));
            }
        }
    }

    /// Enqueues a finalized block without ever blocking consensus.
    ///
    /// If the bounded channel is full, coalesces the dropped height into a
    /// [`OutboxEvent::StateSyncedGap`] delivered as soon as capacity frees up.
    pub fn push_block(&self, block: Arc<FinalizedBlock>) {
        self.flush_overflow_gap();
        let h = block.number();
        if self.overflow_gap.lock().is_some() {
            self.record_overflow(h, h);
            return;
        }
        match self.tx.try_send(OutboxEvent::Block(block)) {
            Ok(()) => {
                self.pending.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                warn!(
                    height = h,
                    "outbox queue full; coalescing height into gap notification"
                );
                self.record_overflow(h, h);
            }
        }
    }

    /// Reports a state-sync or restart gap (`from_height..=synced_height`) to the sink.
    pub fn push_gap(&self, from_height: u64, synced_height: u64) {
        self.flush_overflow_gap();
        if self.overflow_gap.lock().is_some() {
            self.record_overflow(from_height, synced_height);
            return;
        }
        match self.tx.try_send(OutboxEvent::StateSyncedGap {
            from_height,
            synced_height,
        }) {
            Ok(()) => {
                self.pending.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.record_overflow(from_height, synced_height);
            }
        }
    }

    /// Returns the number of queued outbox events awaiting sink acknowledgement.
    pub fn pending(&self) -> u64 {
        self.pending.load(Ordering::Relaxed)
    }
}

/// Spawns the background bounded outbox drainer task on `context` (runtime-agnostic) and returns
/// the non-blocking [`OutboxSender`] + task [`Handle`].
pub fn spawn_outbox<E, S>(context: E, sink: S) -> (OutboxSender, Handle<()>)
where
    E: Spawner + Clock,
    S: FinalizedBlockSink,
{
    let (tx, mut rx) = mpsc::channel::<OutboxEvent>(DEFAULT_OUTBOX_CAPACITY);
    let pending = Arc::new(AtomicU64::new(0));
    let pending_worker = Arc::clone(&pending);

    let handle = context.spawn(move |ctx| async move {
        let mut next_expected: Option<u64> = None;
        let mut reorder_buf: BTreeMap<u64, Arc<FinalizedBlock>> = BTreeMap::new();
        // Retained retryable gap whenever a sink outage prevents delivery so recovered indexers
        // NEVER silently miss finalized heights.
        let mut pending_gap: Option<(u64, u64)> = None;

        let merge_gap = |pending_gap: &mut Option<(u64, u64)>, from: u64, to: u64| {
            *pending_gap = Some(match *pending_gap {
                Some((prev_from, prev_to)) => (prev_from.min(from), prev_to.max(to)),
                None => (from, to),
            });
        };

        let flush_pending_gap =
            async |ctx: &E, sink: &S, pending_gap: &mut Option<(u64, u64)>| -> bool {
                if let Some((from_height, synced_height)) = *pending_gap {
                    if deliver_with_backoff(
                        ctx,
                        sink,
                        OutboxEvent::StateSyncedGap {
                            from_height,
                            synced_height,
                        },
                    )
                    .await
                    {
                        *pending_gap = None;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            };

        while let Some(event) = rx.recv().await {
            match event {
                OutboxEvent::StateSyncedGap {
                    from_height,
                    synced_height,
                } => {
                    merge_gap(&mut pending_gap, from_height, synced_height);
                    let _ = flush_pending_gap(&ctx, &sink, &mut pending_gap).await;
                    pending_worker.fetch_sub(1, Ordering::Relaxed);
                    let resume = synced_height.saturating_add(1);
                    // Discard stale buffered heights at or below the gap.
                    let stale_keys: Vec<u64> = reorder_buf
                        .keys()
                        .copied()
                        .filter(|&k| k < resume)
                        .collect();
                    for k in stale_keys {
                        if reorder_buf.remove(&k).is_some() {
                            pending_worker.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    let mut cur = resume;
                    while let Some(buffered) = reorder_buf.remove(&cur) {
                        let bh = buffered.number();
                        if !flush_pending_gap(&ctx, &sink, &mut pending_gap).await
                            || !deliver_with_backoff(&ctx, &sink, OutboxEvent::Block(buffered))
                                .await
                        {
                            merge_gap(&mut pending_gap, bh, bh);
                        }
                        pending_worker.fetch_sub(1, Ordering::Relaxed);
                        cur = cur.saturating_add(1);
                    }
                    next_expected = Some(cur);
                }
                OutboxEvent::Block(block) => {
                    let h = block.number();
                    let expected = *next_expected.get_or_insert(h);
                    if h < expected {
                        pending_worker.fetch_sub(1, Ordering::Relaxed);
                        continue;
                    }
                    if h > expected {
                        if h.saturating_sub(expected) > MAX_REORDER_GAP
                            || reorder_buf.len() >= MAX_REORDER_GAP as usize
                        {
                            // Bound reorder memory: emit explicit gap for missing heights and
                            // drain forward so later blocks are never parked forever.
                            let gap_end = h.saturating_sub(1);
                            merge_gap(&mut pending_gap, expected, gap_end);
                            let stale_keys: Vec<u64> =
                                reorder_buf.keys().copied().filter(|&k| k < h).collect();
                            for k in stale_keys {
                                if reorder_buf.remove(&k).is_some() {
                                    pending_worker.fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                            if !flush_pending_gap(&ctx, &sink, &mut pending_gap).await
                                || !deliver_with_backoff(&ctx, &sink, OutboxEvent::Block(block))
                                    .await
                            {
                                merge_gap(&mut pending_gap, h, h);
                            }
                            pending_worker.fetch_sub(1, Ordering::Relaxed);
                            let mut cur = h.saturating_add(1);
                            while let Some(buffered) = reorder_buf.remove(&cur) {
                                let bh = buffered.number();
                                if !flush_pending_gap(&ctx, &sink, &mut pending_gap).await
                                    || !deliver_with_backoff(
                                        &ctx,
                                        &sink,
                                        OutboxEvent::Block(buffered),
                                    )
                                    .await
                                {
                                    merge_gap(&mut pending_gap, bh, bh);
                                }
                                pending_worker.fetch_sub(1, Ordering::Relaxed);
                                cur = cur.saturating_add(1);
                            }
                            next_expected = Some(cur);
                            continue;
                        }
                        reorder_buf.insert(h, block);
                        continue;
                    }
                    if !flush_pending_gap(&ctx, &sink, &mut pending_gap).await
                        || !deliver_with_backoff(&ctx, &sink, OutboxEvent::Block(block)).await
                    {
                        merge_gap(&mut pending_gap, h, h);
                    }
                    pending_worker.fetch_sub(1, Ordering::Relaxed);
                    let mut cur = h.saturating_add(1);
                    while let Some(buffered) = reorder_buf.remove(&cur) {
                        let bh = buffered.number();
                        if !flush_pending_gap(&ctx, &sink, &mut pending_gap).await
                            || !deliver_with_backoff(&ctx, &sink, OutboxEvent::Block(buffered))
                                .await
                        {
                            merge_gap(&mut pending_gap, bh, bh);
                        }
                        pending_worker.fetch_sub(1, Ordering::Relaxed);
                        cur = cur.saturating_add(1);
                    }
                    next_expected = Some(cur);
                }
            }
        }
    });

    (
        OutboxSender {
            tx,
            pending,
            overflow_gap: Arc::new(Mutex::new(None)),
        },
        handle,
    )
}

async fn deliver_with_backoff<E: Clock, S: FinalizedBlockSink>(
    clock: &E,
    sink: &S,
    event: OutboxEvent,
) -> bool {
    let mut backoff = Duration::from_millis(25);
    let max_backoff = Duration::from_secs(5);
    for attempt in 0..MAX_DELIVERY_RETRIES {
        match sink.publish(event.clone()).await {
            Ok(()) => return true,
            Err(err) => {
                warn!(
                    ?err,
                    attempt,
                    ?backoff,
                    "outbox sink publish failed; retrying"
                );
                clock.sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
    warn!(
        "outbox sink exceeded max delivery retries; recording retryable gap to preserve liveness"
    );
    false
}
