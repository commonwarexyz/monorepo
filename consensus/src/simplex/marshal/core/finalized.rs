//! Finalized block and certificate storage, shared behind one lock.
//!
//! Answering a peer's backfill request means two storage reads. Doing that on the actor's loop
//! stalls consensus behind a peer that is querying old data. Instead, marshal mutates and reads
//! the storage through [Storage], while a backfill server answers peer requests through the reader.
//! The server and actor loop are polled concurrently in one task, so cancellation drops both
//! futures and releases the stores before the actor's handle completes.
//!
//! The submission channel is bounded. A request that overflows is dropped. Peers can retry.

use super::Variant;
use crate::{
    simplex::{
        marshal::store::{Blocks, Certificates},
        types::Finalization,
    },
    types::Height,
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::Digestible;
use commonware_runtime::{
    Handle, Metrics as RuntimeMetrics,
    telemetry::{
        metrics::{Counter, MetricsExt as _},
        traces::TracedExt as _,
    },
    utils::reschedule,
};
use commonware_storage::archive::Identifier as ArchiveID;
use commonware_utils::{
    channel::{fallible::OneshotExt as _, mpsc, oneshot},
    sync::{AsyncRwLockReadGuard, TracedAsyncRwLock},
};
use std::{future::Future, num::NonZeroUsize, sync::Arc};
use tracing::{Span, debug, warn};

/// A mutation panicked mid-write, destroying the stores.
const POISONED: &str = "finalized stores poisoned";

/// The largest capacity [mpsc::channel] accepts.
const MAX_CAPACITY: usize = usize::MAX >> 3;

/// A peer's request for a finalized block.
struct Request {
    /// Span of the forwarding call.
    span: Span,
    /// Height of the requested block.
    height: Height,
    /// Where the encoded response is sent.
    response_tx: oneshot::Sender<Bytes>,
}

/// The certificate and block stores behind one lock.
pub(super) struct Storage<C, B> {
    // The underlying block and certificate stores.
    inner: Arc<TracedAsyncRwLock<Option<(C, B)>>>,
    /// Requests to the backfill server.
    submission_tx: mpsc::Sender<Request>,
    /// Requests dropped because the submission channel was full.
    dropped: Counter,
    /// Server transferred to the actor's task when it starts.
    server: Option<Server<C, B>>,
}

impl<C, B> Storage<C, B> {
    /// Take the server to poll alongside the actor loop.
    pub const fn take_server(&mut self) -> Server<C, B> {
        self.server
            .take()
            .expect("finalized server already started")
    }

    /// Read guard over the certificate store.
    pub async fn finalizations(&self) -> AsyncRwLockReadGuard<'_, C> {
        AsyncRwLockReadGuard::map(self.inner.read().await, |slot| {
            &slot.as_ref().expect(POISONED).0
        })
    }

    /// Read guard over the block store.
    pub async fn blocks(&self) -> AsyncRwLockReadGuard<'_, B> {
        AsyncRwLockReadGuard::map(self.inner.read().await, |slot| {
            &slot.as_ref().expect(POISONED).1
        })
    }

    /// Run a consuming mutation over both stores.
    ///
    /// Mutation failures are fatal.
    async fn mutate<T, Fut>(&self, f: impl FnOnce(C, B) -> Fut) -> T
    where
        Fut: Future<Output = (C, B, T)>,
    {
        let mut guard = self.inner.write().await;
        let (finalizations, blocks) = guard.take().expect(POISONED);
        let (finalizations, blocks, out) = f(finalizations, blocks).await;
        *guard = Some((finalizations, blocks));
        out
    }

    /// Enqueue a request for a finalized block at `height`, which will be sent to `response_tx`.
    /// If the submission channel is full, the request is dropped.
    pub fn serve(&self, height: Height, response_tx: oneshot::Sender<Bytes>) {
        let request = Request {
            span: Span::current(),
            height,
            response_tx,
        };
        if self.submission_tx.try_send(request).is_err() {
            self.dropped.inc();
        }
    }
}

impl<C, B> Storage<C, B>
where
    C: Certificates<BlockDigest = <B::Block as Digestible>::Digest>,
    B: Blocks,
{
    /// Store a finalized block and, when consensus supplied one, its certificate.
    pub async fn put(
        &self,
        height: Height,
        digest: C::BlockDigest,
        block: B::Block,
        finalization: Option<Finalization<C::Verifier, C::Commitment>>,
    ) {
        self.mutate(|finalizations, blocks| async move {
            // The stores are independent, so write them together.
            let (blocks, finalizations) = futures::join!(
                async {
                    blocks
                        .put(digest, &block)
                        .await
                        .unwrap_or_else(|e| panic!("failed to store finalized block: {e}"))
                },
                async {
                    match finalization {
                        Some(finalization) => finalizations
                            .put(height, digest, &finalization)
                            .await
                            .unwrap_or_else(|e| panic!("failed to store finalization: {e}")),
                        None => finalizations,
                    }
                }
            );
            (finalizations, blocks, ())
        })
        .await
    }

    /// Store and durably persist a certificate without touching the block store.
    pub async fn put_finalization(
        &self,
        height: Height,
        digest: C::BlockDigest,
        finalization: Finalization<C::Verifier, C::Commitment>,
    ) {
        self.mutate(|finalizations, blocks| async move {
            let finalizations = finalizations
                .put(height, digest, &finalization)
                .await
                .unwrap_or_else(|e| panic!("failed to store finalization: {e}"))
                .sync()
                .await
                .unwrap_or_else(|e| panic!("failed to sync finalization: {e}"));
            (finalizations, blocks, ())
        })
        .await
    }

    /// Durably persist both stores, blocking until durable.
    pub async fn sync(&self) {
        self.mutate(|finalizations, blocks| async move {
            let (blocks, finalizations) = futures::join!(
                async {
                    blocks
                        .sync()
                        .await
                        .unwrap_or_else(|e| panic!("failed to sync finalized blocks: {e}"))
                },
                async {
                    finalizations
                        .sync()
                        .await
                        .unwrap_or_else(|e| panic!("failed to sync finalizations: {e}"))
                }
            );
            (finalizations, blocks, ())
        })
        .await
    }

    /// Begin flushing both stores, returning per-store handles (certificates, blocks)
    /// that complete when durable.
    pub async fn start_sync(&self) -> (Handle<()>, Handle<()>) {
        self.mutate(|finalizations, blocks| async move {
            let ((blocks, blocks_handle), (finalizations, finalizations_handle)) = futures::join!(
                async {
                    blocks
                        .start_sync()
                        .await
                        .unwrap_or_else(|e| panic!("failed to start finalized block sync: {e}"))
                },
                async {
                    finalizations
                        .start_sync()
                        .await
                        .unwrap_or_else(|e| panic!("failed to start finalization sync: {e}"))
                }
            );
            (finalizations, blocks, (finalizations_handle, blocks_handle))
        })
        .await
    }

    /// Prune certificates below `finalizations_height` and blocks below `blocks_height`.
    pub async fn prune(&self, finalizations_height: Height, blocks_height: Height) {
        self.mutate(|finalizations, blocks| async move {
            let (blocks, finalizations) = futures::join!(
                async {
                    blocks
                        .prune(blocks_height)
                        .await
                        .unwrap_or_else(|e| panic!("failed to prune finalized blocks: {e}"))
                },
                async {
                    finalizations
                        .prune(finalizations_height)
                        .await
                        .unwrap_or_else(|e| panic!("failed to prune finalizations: {e}"))
                }
            );
            (finalizations, blocks, ())
        })
        .await
    }

    /// The finalized block at `height`.
    pub async fn get_block(&self, height: Height) -> Option<B::Block> {
        self.blocks()
            .await
            .get(ArchiveID::Index(height.get()))
            .await
            .unwrap_or_else(|e| panic!("failed to get finalized block: {e}"))
    }

    /// The certificate at `height`.
    pub async fn get_finalization(
        &self,
        height: Height,
    ) -> Option<Finalization<C::Verifier, C::Commitment>> {
        self.finalizations()
            .await
            .get(ArchiveID::Index(height.get()))
            .await
            .unwrap_or_else(|e| panic!("failed to get finalization: {e}"))
    }

    /// The finalized block with `digest`.
    pub async fn get_block_by_digest(
        &self,
        digest: <B::Block as Digestible>::Digest,
    ) -> Option<B::Block> {
        self.blocks()
            .await
            .get(ArchiveID::Key(&digest))
            .await
            .unwrap_or_else(|e| panic!("failed to get block by digest: {e}"))
    }

    /// Whether a finalized block is stored at `height`, read from the index alone.
    pub async fn has_block(&self, height: Height) -> bool {
        self.blocks().await.next_gap(height).0.is_some()
    }

    /// Whether a certificate is stored at `height`.
    pub async fn has_finalization(&self, height: Height) -> bool {
        self.finalizations()
            .await
            .has(height)
            .await
            .unwrap_or_else(|e| panic!("failed to check finalization: {e}"))
    }

    /// The highest stored certificate height.
    pub async fn last_finalization(&self) -> Option<Height> {
        self.finalizations().await.last_index()
    }

    /// The highest stored finalized block height.
    pub async fn last_block(&self) -> Option<Height> {
        self.blocks().await.last_index()
    }

    /// Up to `max` finalized block heights missing from `start`.
    pub async fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.blocks().await.missing_items(start, max)
    }

    /// The gap surrounding `height` in the finalized blocks.
    pub async fn next_gap(&self, height: Height) -> (Option<Height>, Option<Height>) {
        self.blocks().await.next_gap(height)
    }
}

/// Reader over the stores, held by the backfill server.
struct Reader<C, B>(Arc<TracedAsyncRwLock<Option<(C, B)>>>);

impl<C, B> Reader<C, B> {
    /// Read guard over the stores.
    async fn read(&self) -> AsyncRwLockReadGuard<'_, (C, B)> {
        AsyncRwLockReadGuard::map(self.0.read().await, |slot| slot.as_ref().expect(POISONED))
    }
}

/// Counters for submitted requests. Every request the server finishes lands in exactly one.
struct Metrics {
    served: Counter,
    missing: Counter,
    failed: Counter,
    abandoned: Counter,
}

/// Wrap the stores and prepare the backfill server. `capacity` bounds the submission channel.
pub(super) fn new<E, V, C, B>(
    context: E,
    finalizations: C,
    blocks: B,
    capacity: NonZeroUsize,
) -> Storage<C, B>
where
    E: RuntimeMetrics,
    V: Variant,
    C: Certificates<BlockDigest = <V::Block as Digestible>::Digest, Commitment = V::Commitment>,
    B: Blocks<Block = V::StoredBlock>,
{
    let (submission_tx, submission_rx) = mpsc::channel(capacity.get().min(MAX_CAPACITY));
    let inner = Arc::new(TracedAsyncRwLock::new(
        "marshal.finalized",
        Some((finalizations, blocks)),
    ));
    let dropped = context.counter(
        "dropped",
        "Backfill requests dropped because the submission channel was full",
    );
    let metrics = Metrics {
        served: context.counter("served", "Backfill requests answered"),
        missing: context.counter(
            "missing",
            "Backfill requests for a height either store lacks",
        ),
        failed: context.counter("failed", "Backfill requests whose store read failed"),
        abandoned: context.counter(
            "abandoned",
            "Backfill requests whose requester left before the response",
        ),
    };
    let server = Server {
        reader: Reader(Arc::clone(&inner)),
        submission_rx,
        metrics,
    };
    Storage {
        inner,
        submission_tx,
        dropped,
        server: Some(server),
    }
}

/// Queued backfill work polled independently from the actor loop.
pub(super) struct Server<C, B> {
    reader: Reader<C, B>,
    submission_rx: mpsc::Receiver<Request>,
    metrics: Metrics,
}

/// Serve requests until the actor drops its storage or cancels this future.
pub(super) async fn run<V, C, B>(server: Server<C, B>)
where
    V: Variant,
    C: Certificates<BlockDigest = <V::Block as Digestible>::Digest, Commitment = V::Commitment>,
    B: Blocks<Block = V::StoredBlock>,
{
    let Server {
        reader,
        mut submission_rx,
        metrics,
    } = server;
    while let Some(request) = submission_rx.recv().await {
        serve::<V, _, _>(&reader, request, &metrics).await;
        // A serve that never suspends must not delay the actor's next poll.
        reschedule().await;
    }
}

/// Serve one request. A miss or a read failure drops the response, which the requester sees
/// as a retryable error.
#[tracing::instrument(name = "marshal.finalized.serve", level = "debug", parent = &request.span, skip_all, fields(height = request.height.traced()))]
async fn serve<V, C, B>(reader: &Reader<C, B>, request: Request, metrics: &Metrics)
where
    V: Variant,
    C: Certificates<BlockDigest = <V::Block as Digestible>::Digest, Commitment = V::Commitment>,
    B: Blocks<Block = V::StoredBlock>,
{
    let Request {
        height,
        response_tx,
        ..
    } = request;

    if response_tx.is_closed() {
        metrics.abandoned.inc();
        return;
    }

    // One guard across both reads so no mutation lands between them.
    let (finalization, block) = {
        let guard = reader.read().await;
        let (finalizations, blocks) = &*guard;
        // A block recovered by walking back has no certificate, so skip its read.
        match finalizations.has(height).await {
            Ok(true) => {}
            Ok(false) => {
                metrics.missing.inc();
                debug!(%height, "finalization missing on serve");
                return;
            }
            Err(err) => {
                metrics.failed.inc();
                warn!(%height, ?err, "failed to read finalization");
                return;
            }
        }
        futures::join!(
            finalizations.get(ArchiveID::Index(height.get())),
            blocks.get(ArchiveID::Index(height.get())),
        )
    };

    // A read error takes precedence over a miss so it is never counted as one.
    let (finalization, stored) = match (finalization, block) {
        (Ok(Some(finalization)), Ok(Some(stored))) => (finalization, stored),
        (Err(err), _) => {
            metrics.failed.inc();
            warn!(%height, ?err, "failed to read finalization");
            return;
        }
        (_, Err(err)) => {
            metrics.failed.inc();
            warn!(%height, ?err, "failed to read finalized block");
            return;
        }
        (Ok(None), _) => {
            metrics.missing.inc();
            debug!(%height, "finalization missing on serve");
            return;
        }
        (_, Ok(None)) => {
            metrics.missing.inc();
            debug!(%height, "finalized block missing on serve");
            return;
        }
    };
    // The block at a height is stored under the digest its finalization commits to.
    let block = V::restore(
        stored,
        V::commitment_to_inner(finalization.proposal.payload),
    );

    if response_tx.send_lossy((finalization, V::into_shared(block)).encode()) {
        metrics.served.inc();
    } else {
        metrics.abandoned.inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_macros::test_traced;
    use commonware_runtime::{Runner, deterministic, telemetry::metrics::has_metric_value};

    /// Storage with a submission channel of `capacity`. The archives are never touched,
    /// so the slot stays empty and the receiver is handed back to the test.
    fn storage(
        context: &deterministic::Context,
        capacity: usize,
    ) -> (Storage<(), ()>, mpsc::Receiver<Request>) {
        let (submission_tx, submission_rx) = mpsc::channel(capacity);
        let storage = Storage {
            inner: Arc::new(TracedAsyncRwLock::new("test", None)),
            submission_tx,
            dropped: context.counter("dropped", "dropped"),
            server: None,
        };
        (storage, submission_rx)
    }

    #[test_traced("ERROR")]
    fn test_drops_when_channel_full() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (storage, _submission_rx) = storage(&context, 1);

            // The channel holds one: the first request is accepted, the second is
            // dropped and the peer sees a closed channel rather than a hang.
            let (accepted, accepted_rx) = oneshot::channel();
            storage.serve(Height::new(1), accepted);
            let (dropped, dropped_rx) = oneshot::channel();
            storage.serve(Height::new(2), dropped);
            assert!(dropped_rx.await.is_err());
            drop(accepted_rx);

            let encoded = context.encode();
            assert!(has_metric_value(&encoded, "dropped_total", 1));
        });
    }

    #[test_traced("ERROR")]
    fn test_drops_when_task_gone() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (storage, submission_rx) = storage(&context, 1);

            // Dropping the receiver stands in for the backfill server exiting:
            // requests are dropped and counted, not lost silently.
            drop(submission_rx);
            let (response_tx, response_rx) = oneshot::channel();
            storage.serve(Height::new(1), response_tx);
            assert!(response_rx.await.is_err());

            let encoded = context.encode();
            assert!(has_metric_value(&encoded, "dropped_total", 1));
        });
    }
}
