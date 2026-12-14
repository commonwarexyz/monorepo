//! Finalized block and certificate storage, shared behind one lock.
//!
//! Answering a peer's backfill request means two storage reads. Doing that on the actor's loop
//! stalls consensus behind a peer that is querying old data. Instead, marshal mutates and reads
//! the storage through [Storage], while a backfill server answers peer requests through the reader.
//! The server and actor loop are polled concurrently in one task, so cancellation drops both
//! futures and releases the stores before the actor's handle completes.
//!
//! The server also answers [LocalRead]s, the height lookups of the [Mailbox](super::Mailbox), so
//! a caller reading stored data does not queue behind the actor's messages. The two share one
//! task, so a read still waits while the actor runs synchronous work. A local miss
//! answers `None`, and the caller retries through the actor's mailbox, behind the messages
//! already sent. The mailbox skips local reads while a prune or floor is pending. The server
//! polls one local read and one peer read independently, so either can progress during the other.
//!
//! A write waits for its store's previous data sync before requesting the write lock. Even a
//! queued writer would block later readers. Split data syncs can finish outside the lock.
//! Stores with a blocking `start_sync` still flush under it.
//!
//! Both submission channels are bounded. A peer request that overflows is dropped. Peers can
//! retry. A local read that overflows is sent through the actor instead.

use super::{
    Variant,
    mailbox::{PendingRemovals, RemovalGuard},
};
use crate::{
    Heightable as _,
    simplex::{
        marshal::store::{Blocks, Certificates},
        types::Finalization,
    },
    types::Height,
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{Digestible, certificate::Verifier};
use commonware_macros::select;
use commonware_parallel::Strategy;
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
    futures::Shared,
    sync::{AsyncRwLockReadGuard, TracedAsyncRwLock},
};
use std::{future::Future, num::NonZeroUsize, sync::Arc};
use tracing::{Instrument as _, Span, debug, debug_span, warn};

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

/// A mailbox lookup that the finalized storage server can answer independently of the actor.
pub(super) struct LocalRead<S: Verifier, V: Variant> {
    /// Parent span of the mailbox call.
    span: Span,
    /// Finalized height to look up.
    height: Height,
    /// Selects the lookup and carries its result back to the caller.
    reply: LocalReply<S, V>,
}

/// Each channel carries `None` when the caller should retry through the actor.
pub(super) enum LocalReply<S: Verifier, V: Variant> {
    /// Receives the finalized block's height and digest.
    Info(oneshot::Sender<Option<(Height, <V::Block as Digestible>::Digest)>>),
    /// Receives the restored block.
    Block(oneshot::Sender<Option<V::Block>>),
    /// Receives the finalization certificate.
    Finalization(oneshot::Sender<Option<Finalization<S, V::Commitment>>>),
}

/// Submits [LocalRead]s to the server.
pub(crate) struct LocalReads<S: Verifier, V: Variant> {
    /// Bounded queue for reads that can bypass the actor.
    tx: mpsc::Sender<LocalRead<S, V>>,
    /// Sends reads through the actor while a floor or prune is pending.
    removals: PendingRemovals,
}

impl<S: Verifier, V: Variant> Clone for LocalReads<S, V> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            removals: self.removals.clone(),
        }
    }
}

impl<S: Verifier, V: Variant> LocalReads<S, V> {
    pub(super) const fn new(tx: mpsc::Sender<LocalRead<S, V>>, removals: PendingRemovals) -> Self {
        Self { tx, removals }
    }

    pub(super) fn hold_removal(&self) -> RemovalGuard {
        self.removals.hold()
    }

    /// Submit a read and wait for its answer. Also answers `None` if a removal is pending, the
    /// channel is full, or the server is gone.
    pub(super) async fn submit<T>(
        &self,
        span: Span,
        height: Height,
        reply: impl FnOnce(oneshot::Sender<Option<T>>) -> LocalReply<S, V>,
    ) -> Option<T> {
        if !self.removals.is_empty() {
            return None;
        }
        let permit = self.tx.try_reserve().ok()?;
        let (response, receiver) = oneshot::channel();
        permit.send(LocalRead {
            span,
            height,
            reply: reply(response),
        });
        // A send that lands after the server has dropped its receiver is never taken, and this
        // handle keeps the channel open, so the answer would never arrive.
        if self.tx.is_closed() {
            return None;
        }
        receiver.await.ok().flatten()
    }
}

/// Stop before reusing a store whose sync failed.
async fn settle(pending: &mut Option<Shared<Handle<()>>>) {
    // Kept until the wait succeeds, so a dropped future leaves it for the next writer.
    if let Some(sync) = pending.clone() {
        sync.await
            .unwrap_or_else(|e| panic!("failed to sync finalized store: {e}"));
        *pending = None;
    }
}

/// The certificate and block stores behind one lock.
pub(super) struct Storage<C, B, L> {
    /// Shared access to the certificate and block stores.
    reader: Reader<C, B>,
    /// Pooled flush the next certificate mutation must await before taking the write lock.
    certificate_sync: Option<Shared<Handle<()>>>,
    /// Pooled flush the next block mutation must await before taking the write lock.
    block_sync: Option<Shared<Handle<()>>>,
    /// Requests to the backfill server.
    submission_tx: mpsc::Sender<Request>,
    /// Requests dropped because the submission channel was full.
    dropped: Counter,
    /// Keeps the local server running while the actor drains its last mailbox messages.
    local_tx: mpsc::Sender<L>,
    /// Orders every local read handle against removals for these stores.
    removals: PendingRemovals,
    /// Server transferred to the actor's task when it starts.
    server: Option<Server<C, B, L>>,
}

impl<C, B, L> Storage<C, B, L> {
    /// Take the server to poll alongside the actor loop.
    pub const fn take_server(&mut self) -> Server<C, B, L> {
        self.server
            .take()
            .expect("finalized server already started")
    }

    /// Read guard over the certificate store.
    pub async fn finalizations(&self) -> AsyncRwLockReadGuard<'_, C> {
        AsyncRwLockReadGuard::map(self.reader.read().await, |stores| &stores.0)
    }

    /// Read guard over the block store.
    pub async fn blocks(&self) -> AsyncRwLockReadGuard<'_, B> {
        AsyncRwLockReadGuard::map(self.reader.read().await, |stores| &stores.1)
    }

    /// Run a consuming mutation over both stores.
    ///
    /// Mutation failures are fatal.
    async fn mutate<T, Fut>(&self, f: impl FnOnce(C, B) -> Fut) -> T
    where
        Fut: Future<Output = (C, B, T)>,
    {
        let mut guard = self.reader.0.write().await;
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

impl<C, B, S: Verifier, V: Variant> Storage<C, B, LocalRead<S, V>> {
    /// A handle for submitting local reads.
    pub fn local_reads(&self) -> LocalReads<S, V> {
        LocalReads::new(self.local_tx.clone(), self.removals.clone())
    }
}

impl<C, B, L> Storage<C, B, L>
where
    C: Certificates<BlockDigest = <B::Block as Digestible>::Digest>,
    B: Blocks,
{
    /// Store a finalized block and, when consensus supplied one, its certificate.
    pub async fn put(
        &mut self,
        height: Height,
        digest: C::BlockDigest,
        block: B::Block,
        finalization: Option<Finalization<C::Verifier, C::Commitment>>,
    ) {
        if finalization.is_some() {
            self.settle_both().await;
        } else {
            settle(&mut self.block_sync).await;
        }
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
        &mut self,
        height: Height,
        digest: C::BlockDigest,
        finalization: Finalization<C::Verifier, C::Commitment>,
    ) {
        settle(&mut self.certificate_sync).await;
        let handle = self
            .mutate(|finalizations, blocks| async move {
                let (finalizations, handle) = finalizations
                    .put(height, digest, &finalization)
                    .await
                    .unwrap_or_else(|e| panic!("failed to store finalization: {e}"))
                    .start_sync()
                    .await
                    .unwrap_or_else(|e| panic!("failed to start finalization sync: {e}"));
                (finalizations, blocks, handle)
            })
            .await;
        handle
            .await
            .unwrap_or_else(|e| panic!("failed to sync finalization: {e}"));
    }

    /// Durably persist both stores, blocking until durable.
    pub async fn sync(&mut self) {
        let (finalizations, blocks) = self.flush().await;
        futures::try_join!(finalizations, blocks)
            .unwrap_or_else(|e| panic!("failed to sync finalized stores: {e}"));
    }

    /// Share each store's flush completion with the next writer and the dispatch gate.
    pub async fn start_sync(&mut self) -> (Shared<Handle<()>>, Shared<Handle<()>>) {
        let (certificates, blocks) = self.flush().await;
        let certificates = Shared::new(certificates);
        let blocks = Shared::new(blocks);
        self.certificate_sync = Some(certificates.clone());
        self.block_sync = Some(blocks.clone());
        (certificates, blocks)
    }

    async fn settle_both(&mut self) {
        futures::join!(
            settle(&mut self.certificate_sync),
            settle(&mut self.block_sync)
        );
    }

    async fn flush(&mut self) -> (Handle<()>, Handle<()>) {
        // No wait here. A store with new data has no flush running, since its write waited.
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
    pub async fn prune(&mut self, finalizations_height: Height, blocks_height: Height) {
        self.settle_both().await;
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

    /// The finalized block at `height` in its stored form.
    pub async fn get_block(&self, height: Height) -> Option<B::Block> {
        self.reader
            .stored_block(height)
            .await
            .unwrap_or_else(|e| panic!("failed to get finalized block: {e}"))
    }

    /// The certificate at `height`.
    pub async fn get_finalization(
        &self,
        height: Height,
    ) -> Option<Finalization<C::Verifier, C::Commitment>> {
        self.reader
            .finalization(height)
            .await
            .unwrap_or_else(|e| panic!("failed to get finalization: {e}"))
    }

    /// The height and digest of the finalized block at `height`.
    pub async fn get_info<V: Variant<StoredBlock = B::Block, Commitment = C::Commitment>>(
        &self,
        height: Height,
        strategy: &impl Strategy,
    ) -> Option<(Height, <V::Block as Digestible>::Digest)> {
        self.reader
            .info::<V>(height, strategy)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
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

/// Reads the finalized stores for the actor and the server handling local and peer requests.
pub(super) struct Reader<C, B>(Arc<TracedAsyncRwLock<Option<(C, B)>>>);

impl<C, B> Reader<C, B> {
    /// Read guard over the stores.
    async fn read(&self) -> AsyncRwLockReadGuard<'_, (C, B)> {
        AsyncRwLockReadGuard::map(self.0.read().await, |slot| slot.as_ref().expect(POISONED))
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ReadError<C, B> {
    /// The certificate lookup failed before it could establish a hit or miss.
    #[error("failed to get finalization: {0}")]
    Certificate(C),
    /// The fallback block lookup failed after a certificate miss.
    #[error("failed to get finalized block: {0}")]
    Block(B),
}

impl<C: Certificates, B: Blocks> Reader<C, B> {
    pub(super) async fn finalization(
        &self,
        height: Height,
    ) -> Result<Option<Finalization<C::Verifier, C::Commitment>>, C::Error> {
        self.read()
            .await
            .0
            .get(ArchiveID::Index(height.get()))
            .await
    }

    pub(super) async fn stored_block(&self, height: Height) -> Result<Option<B::Block>, B::Error> {
        self.read()
            .await
            .1
            .get(ArchiveID::Index(height.get()))
            .await
    }

    pub(super) async fn block<V: Variant<StoredBlock = B::Block>>(
        &self,
        height: Height,
        strategy: &impl Strategy,
    ) -> Result<Option<V::Block>, B::Error> {
        let Some(stored) = self.stored_block(height).await? else {
            return Ok(None);
        };
        Ok(Some(V::restore_across(stored, strategy).await))
    }

    pub(super) async fn info<V: Variant<StoredBlock = B::Block, Commitment = C::Commitment>>(
        &self,
        height: Height,
        strategy: &impl Strategy,
    ) -> Result<Option<(Height, <V::Block as Digestible>::Digest)>, ReadError<C::Error, B::Error>>
    {
        if let Some(certificate) = self
            .finalization(height)
            .await
            .map_err(ReadError::Certificate)?
        {
            return Ok(Some((
                height,
                V::commitment_to_inner(certificate.proposal.payload),
            )));
        }
        Ok(self
            .block::<V>(height, strategy)
            .await
            .map_err(ReadError::Block)?
            .map(|block| (block.height(), block.digest())))
    }
}

/// Counters for peer requests. Every peer request the server finishes lands in exactly one.
struct Metrics {
    served: Counter,
    missing: Counter,
    failed: Counter,
    abandoned: Counter,
}

/// Wrap the stores and prepare the server. `capacity` bounds the peer submission channel and
/// `local_capacity` bounds the local read channel.
pub(super) fn new<E, V, C, B>(
    context: E,
    finalizations: C,
    blocks: B,
    capacity: NonZeroUsize,
    local_capacity: NonZeroUsize,
) -> Storage<C, B, LocalRead<C::Verifier, V>>
where
    E: RuntimeMetrics,
    V: Variant,
    C: Certificates<BlockDigest = <V::Block as Digestible>::Digest, Commitment = V::Commitment>,
    B: Blocks<Block = V::StoredBlock>,
{
    let (submission_tx, submission_rx) = mpsc::channel(capacity.get().min(MAX_CAPACITY));
    let (local_tx, local_rx) = mpsc::channel(local_capacity.get().min(MAX_CAPACITY));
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
        local_rx,
        metrics,
    };
    Storage {
        reader: Reader(inner),
        certificate_sync: None,
        block_sync: None,
        submission_tx,
        dropped,
        local_tx,
        removals: PendingRemovals::default(),
        server: Some(server),
    }
}

/// Queued backfill work and local reads, polled independently from the actor loop.
pub(super) struct Server<C, B, L> {
    reader: Reader<C, B>,
    submission_rx: mpsc::Receiver<Request>,
    /// Height lookups submitted directly by local mailboxes.
    local_rx: mpsc::Receiver<L>,
    metrics: Metrics,
}

/// Serve requests until the actor drops its storage or cancels this future. `strategy` restores
/// blocks for local reads.
pub(super) async fn run<V, C, B>(
    server: Server<C, B, LocalRead<C::Verifier, V>>,
    strategy: impl Strategy,
) where
    V: Variant,
    C: Certificates<BlockDigest = <V::Block as Digestible>::Digest, Commitment = V::Commitment>,
    B: Blocks<Block = V::StoredBlock>,
{
    let Server {
        reader,
        mut submission_rx,
        mut local_rx,
        metrics,
    } = server;

    let local = async {
        while let Some(LocalRead {
            span,
            height,
            reply,
        }) = local_rx.recv().await
        {
            let span = |operation: &'static str| {
                debug_span!(
                    parent: &span,
                    "marshal.finalized.local_read",
                    operation,
                    height = height.traced()
                )
            };
            match reply {
                LocalReply::Info(tx) => {
                    answer(tx, reader.info::<V>(height, &strategy), span("get_info")).await;
                }
                LocalReply::Block(tx) => {
                    answer(tx, reader.block::<V>(height, &strategy), span("get_block")).await;
                }
                LocalReply::Finalization(tx) => {
                    answer(tx, reader.finalization(height), span("get_finalization")).await;
                }
            }
            // Let peer reads progress even if every local read is immediately ready.
            if !local_rx.is_empty() {
                reschedule().await;
            }
        }
    };
    select! {
        _ = local => {},
        _ = async {
            while let Some(request) = submission_rx.recv().await {
                serve::<V, _, _>(&reader, request, &metrics).await;
                // A serve that never suspends must not delay the actor's next poll.
                reschedule().await;
            }
        } => {},
    }
}

/// Answer `response` with the result of `read`, skipping the read if the requester left.
async fn answer<T, E: std::fmt::Display>(
    response: oneshot::Sender<Option<T>>,
    read: impl Future<Output = Result<Option<T>, E>>,
    span: Span,
) {
    if response.is_closed() {
        return;
    }
    async {
        let value = read.await.unwrap_or_else(|err| {
            warn!(%err, "failed to read finalized storage");
            None
        });
        response.send_lossy(value);
    }
    .instrument(span)
    .await;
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
    use crate::{
        simplex::{
            marshal::{
                mocks::harness::{self, TestHarness as _},
                standard::Standard,
            },
            scheme::bls12381_threshold::vrf,
            types::Proposal,
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::certificate::mocks::Fixture;
    use commonware_macros::test_traced;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner, Spawner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{DelayedSyncContext, PendingSyncs, fail_pending_syncs},
        telemetry::metrics::has_metric_value,
    };
    use commonware_storage::{archive::prunable, translator::EightCap};
    use commonware_utils::{NZU64, NZUsize};
    use futures::FutureExt as _;
    use std::{panic::AssertUnwindSafe, time::Duration};

    type TestRead = LocalRead<harness::S, Standard<harness::B>>;

    /// Storage with empty archives and both request receivers exposed to the test.
    fn storage(
        context: &deterministic::Context,
        capacity: usize,
    ) -> (
        Storage<(), (), TestRead>,
        mpsc::Receiver<Request>,
        mpsc::Receiver<TestRead>,
    ) {
        let (submission_tx, submission_rx) = mpsc::channel(capacity);
        let (local_tx, local_rx) = mpsc::channel(1);
        let storage = Storage {
            reader: Reader(Arc::new(TracedAsyncRwLock::new("test", None))),
            certificate_sync: None,
            block_sync: None,
            submission_tx,
            dropped: context.counter("dropped", "dropped"),
            local_tx,
            removals: PendingRemovals::default(),
            server: None,
        };
        (storage, submission_rx, local_rx)
    }

    #[test_traced("ERROR")]
    fn test_reads_during_overlapping_certificate_sync() {
        fn config(partition: &str) -> prunable::Config<EightCap, ()> {
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition}-meta"),
                key_partition: format!("{partition}-keys"),
                value_partition: format!("{partition}-values"),
                key_page_cache: CacheRef::new(harness::PAGE_SIZE, harness::PAGE_CACHE_SIZE),
                compression: None,
                codec_config: (),
                items_per_section: NZU64!(10),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            }
        }
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } = vrf::fixture::<harness::V, _>(
                &mut context,
                harness::NAMESPACE,
                harness::NUM_VALIDATORS,
            );
            let genesis = harness::StandardHarness::genesis_block(harness::NUM_VALIDATORS as u16);
            let block = harness::make_raw_block(genesis.digest(), Height::new(1), 1);
            let proof = |view, digest| {
                harness::StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(view)),
                        View::new(view - 1),
                        digest,
                    ),
                    &schemes,
                    harness::QUORUM,
                )
            };
            let pending = PendingSyncs::default();
            let certificates: prunable::Archive<
                _,
                _,
                harness::D,
                Finalization<harness::S, harness::D>,
            > = prunable::Archive::init(
                DelayedSyncContext {
                    inner: context.child("certificates"),
                    pending: pending.clone(),
                },
                config("certificates"),
            )
            .await
            .unwrap();
            let blocks: prunable::Archive<_, _, harness::D, Arc<harness::B>> =
                prunable::Archive::init(context.child("blocks"), config("blocks"))
                    .await
                    .unwrap();
            let mut storage = new::<_, Standard<harness::B>, _, _>(
                context.child("storage"),
                certificates,
                blocks,
                NZUsize!(1),
                NZUsize!(1),
            );
            let reads = storage.local_reads();
            let server = storage.take_server();
            let _server = context
                .child("server")
                .spawn(|_| run::<Standard<harness::B>, _, _>(server, Sequential));
            let height = block.height();
            let digest = block.digest();
            storage
                .put(height, digest, Arc::new(block), Some(proof(1, digest)))
                .await;
            let (_certificate_sync, block_sync) = storage.start_sync().await;
            block_sync.await.unwrap();

            // A block-only write and its flush do not wait for the held certificate flush.
            let next = harness::make_raw_block(digest, Height::new(2), 2);
            storage
                .put(next.height(), next.digest(), Arc::new(next.clone()), None)
                .await;
            let (_held_certificate_sync, block_sync) = storage.start_sync().await;
            block_sync.await.unwrap();

            // Queue a peer read before the writer borrows the storage.
            let (response, peer_read) = oneshot::channel();
            storage.serve(height, response);
            let writer =
                storage.put_finalization(next.height(), next.digest(), proof(2, next.digest()));
            let mut writer = std::pin::pin!(AssertUnwindSafe(writer).catch_unwind());
            assert!(futures::poll!(&mut writer).is_pending());
            // The writer waits for the held flush before it buffers its certificate.
            assert!(has_metric_value(
                &context.encode(),
                "certificates_items_tracked",
                1
            ));
            assert!(peer_read.await.is_ok());
            assert_eq!(
                reads
                    .submit(Span::none(), height, LocalReply::Block)
                    .await
                    .unwrap()
                    .digest(),
                digest
            );

            // The failed prerequisite must stop the writer before it buffers the second certificate.
            fail_pending_syncs(&pending);
            assert!(writer.await.is_err());
            assert!(has_metric_value(
                &context.encode(),
                "certificates_items_tracked",
                1
            ));
        });
    }

    #[test_traced("ERROR")]
    fn test_local_read_handles_share_pending_removals() {
        deterministic::Runner::default().start(|context| async move {
            let (storage, _peer_rx, mut rx) = storage(&context, 1);
            let reads = storage.local_reads();
            let removal = storage.local_reads().hold_removal();
            assert!(matches!(
                reads
                    .submit(Span::none(), Height::zero(), LocalReply::Block)
                    .now_or_never(),
                Some(None)
            ));
            assert!(rx.is_empty());
            drop(removal);
            let mut read =
                std::pin::pin!(reads.submit(Span::none(), Height::zero(), LocalReply::Block));
            assert!(futures::poll!(&mut read).is_pending());
            drop(rx.recv().await.unwrap());
            assert!(read.await.is_none());
        });
    }

    #[test_traced("ERROR")]
    fn test_local_read_misses_when_channel_full() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (storage, _, _local_rx) = storage(&context, 1);
            let reads = storage.local_reads();

            // Fill the channel. The next read answers `None` at once, so the mailbox
            // retries through the actor instead of waiting for room.
            let (response, _response_rx) = oneshot::channel();
            reads
                .tx
                .try_send(TestRead {
                    span: Span::none(),
                    height: Height::new(1),
                    reply: LocalReply::Block(response),
                })
                .expect("channel has room for one read");
            assert!(
                reads
                    .submit(Span::none(), Height::new(2), LocalReply::Block)
                    .await
                    .is_none()
            );
            assert!(
                reads
                    .submit(Span::none(), Height::new(2), LocalReply::Finalization)
                    .await
                    .is_none()
            );
            assert!(
                reads
                    .submit(Span::none(), Height::new(2), LocalReply::Info)
                    .await
                    .is_none()
            );
        });
    }

    #[test_traced("ERROR")]
    fn test_local_read_misses_when_server_gone() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (storage, _, local_rx) = storage(&context, 1);
            let reads = storage.local_reads();

            // Dropping the receiver stands in for the server exiting.
            drop(local_rx);
            assert!(
                reads
                    .submit(Span::none(), Height::new(1), LocalReply::Block)
                    .await
                    .is_none()
            );
        });
    }

    #[test_traced("ERROR")]
    fn test_local_read_misses_when_server_exits_after_reserve() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (storage, _, local_rx) = storage(&context, 1);
            let reads = storage.local_reads();

            // The reply is built between the reservation and the send, so dropping the
            // receiver there stands in for a server that exits in that window.
            let read = reads.submit(Span::none(), Height::new(1), move |response| {
                drop(local_rx);
                LocalReply::Block(response)
            });
            assert!(matches!(read.now_or_never(), Some(None)));
        });
    }

    #[test_traced("ERROR")]
    fn test_drops_when_channel_full() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (storage, _submission_rx, _) = storage(&context, 1);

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
            let (storage, submission_rx, _) = storage(&context, 1);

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
