//! Reads finalized heights away from the actor's loop.
//!
//! The [Actor](super::Actor) alone writes the finalized stores, and its loop awaits syncs and
//! other long work. The reader task is a separate task that holds a reader of each store (see
//! [store](crate::simplex::marshal::store)), so a read by height that hits waits for neither.
//! A lookup this task cannot answer goes to the actor and can wait behind a sync there.
//!
//! ```text
//!  Mailbox --- lookup by height -------------------> +-------------+
//!     |                          hit, or "not here"  | reader task | --> store readers
//!     | <------------------------------------------- +-------------+
//!     |                                                    ^
//!     |   every other message, and lookups                 | peer requests for a
//!     v   the reader task did not answer                   | finalized height
//!  +-------+                                               |
//!  | actor | ----------------------------------------------+
//!  +-------+ --> stores (the only writer)
//! ```
//!
//! # Contract
//!
//! - The actor is the only writer of the finalized stores. It enqueues messages here
//!   without waiting for this task.
//! - A hit is the value the actor would return for that height.
//! - A lookup this task does not answer goes to the actor, behind the caller's earlier
//!   messages. That is a miss, a failed read, a lookup behind an unfinished prune or floor,
//!   and any lookup once this task is gone.
//! - A lookup first polled after `prune` or `set_floor` returned is never answered here with
//!   a value that request deletes.
//! - Each read is its own future, so reads overlap each other and none holds the actor. Two
//!   reads of one cold page can share one fetch in the storage layer.
//! - A read in flight runs to completion when its caller leaves. A caller that left is
//!   noticed before its read starts and when its answer is sent.
//! - A peer request whose read fails is logged, counted once and dropped.
//! - The task stops with the actor. Stopping drops the reads in flight and then the stores'
//!   readers.
//!
//! ## Deliberately absent
//!
//! - No cap, queue bound, deadline or shedding of lookups or peer requests here. Peer rate
//!   limits govern arrivals upstream.
//! - No cancellation of a read in flight.
//! - No membership check on the reader traits. A height a reader does not hold is found by
//!   reading it.
//! - No change to the overflow policy of the actor's mailbox. A lookup that overflows there
//!   below a queued prune is still dropped and returns `None`.
//!
//! # Lookups
//!
//! A lookup the stores' readers can answer is a hit. Otherwise the reader task drops
//! the response and the [Mailbox](super::Mailbox) sends the lookup to the actor.
//! This covers a height the readers do not see yet, a failed read, and a lookup behind a prune
//! or floor the actor has not finished.
//!
//! # Prunes and floors
//!
//! A prune or floor deletes stored heights, and a lookup first polled after one returned must
//! not be answered from the readers before the actor has handled it. Two messages and one
//! count preserve this order.
//!
//! - The mailbox enqueues [Message::Start] here and then sends the request to the actor. Both
//!   are enqueued when `prune` or `set_floor` returns. The start of a floor configured at
//!   startup is enqueued before the mailbox is handed out.
//! - The actor enqueues [Message::Finish] here once it applied or discarded the request. One
//!   finish covers requests merged in the actor's mailbox and floors superseded while
//!   waiting for their blocks.
//! - The task checks the count of unfinished requests when it admits a lookup. It declines
//!   the lookup if the count is positive. An earlier lookup may still finish here.
//!
//! ```text
//!  caller         prune(5)               get_block(3)
//!  reader queue   [.., Start]            [.., Start, GetBlock(3)]
//!  reader task    Start: count 1         GetBlock(3): "not here"
//!  actor queue    [.., Prune(5)]         [.., Prune(5), GetBlock(3)]
//!  actor          Prune(5): prunes the stores, then enqueues Finish(1). GetBlock(3): answers.
//!  reader task    Finish(1): count 0
//! ```
//!
//! The start of a request is in this task's queue before the actor can see the request, so it
//! precedes the finish that counts it. This relies on the mailbox delivering two enqueues in
//! order when one returned before the other began, even across sender clones. A
//! lookup first polled after the call returned therefore sits behind that start, is declined
//! while the request is unfinished, and reaches the actor behind the request, where only
//! overflow can drop it as stale. The count returns to zero only after a finish the actor
//! enqueued once it had applied or discarded every request counted. An actor that is gone
//! sends no finish, so lookups stay declined and end at the closed actor mailbox.
//!
//! # Peer requests
//!
//! The actor forwards each peer request for a finalized height without waiting for it. A
//! request reads its finalization and its block at the same time. A request the readers cannot
//! answer is dropped, which the requester sees as a retryable miss. A peer request the actor
//! forwarded is not held back by an unfinished prune or floor.

use super::Variant;
use crate::{
    Heightable as _,
    simplex::{
        marshal::store::{BlockReader, CertificateReader},
        types::Finalization,
    },
    types::Height,
};
use bytes::Bytes;
use commonware_actor::mailbox::{self, Policy};
use commonware_codec::Encode as _;
use commonware_cryptography::{Digestible, certificate::Verifier};
use commonware_macros::select_loop;
use commonware_parallel::Strategy;
use commonware_runtime::{
    ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::{
        metrics::{Counter, MetricsExt as _},
        traces::TracedExt as _,
    },
};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot, watch},
    futures::Pool,
};
use futures::join;
use std::{collections::VecDeque, future::Future};
use tracing::{Instrument as _, Span, debug, debug_span, warn};

/// Messages sent to the [Reader].
pub(crate) enum Message<S: Verifier, V: Variant> {
    /// A request for the `(height, digest)` of the finalized block at a height.
    GetInfo {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// A channel that receives a hit and is dropped otherwise.
        response: oneshot::Sender<(Height, <V::Block as Digestible>::Digest)>,
    },
    /// A request for the finalized block at a height.
    GetBlock {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// A channel that receives a hit and is dropped otherwise.
        response: oneshot::Sender<V::Block>,
    },
    /// A request for the finalization at a height.
    GetFinalization {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// A channel that receives a hit and is dropped otherwise.
        response: oneshot::Sender<Finalization<S, V::Commitment>>,
    },
    /// A prune or floor request is about to be sent to the actor.
    Start,
    /// The actor applied or discarded prune or floor requests.
    Finish {
        /// The number of requests finished. Each was announced by one [Message::Start].
        requests: u64,
    },
    /// A peer's request for the finalization and block at a height.
    Serve {
        /// The span carried with this request.
        span: Span,
        /// The requested height.
        height: Height,
        /// A channel that receives the encoded response and is dropped otherwise.
        response: oneshot::Sender<Bytes>,
    },
}

/// Overflowed messages keep their order. A lookup must stay behind the start sent before it,
/// and a finish behind the starts it counts.
impl<S: Verifier, V: Variant> Policy for Message<S, V> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push_back(message);
    }
}

/// The stores' readers and the counter of failed peer requests.
struct Readers<C, B, T> {
    // Reads finalizations by height
    finalizations: C,
    // Reads finalized blocks by height
    blocks: B,
    // Strategy for restoring blocks
    strategy: T,

    // Peer requests whose read failed
    failed: Counter,
}

/// Serves reads of finalized heights through the stores' readers.
///
/// The [Actor](super::Actor) starts it as a child, so it stops with the actor.
pub(super) struct Reader<E, V, C, B, T>
where
    E: Spawner + Metrics,
    V: Variant,
    C: CertificateReader<Commitment = V::Commitment>,
    B: BlockReader<Block = V::StoredBlock>,
    T: Strategy,
{
    context: ContextCell<E>,

    // Mailbox
    mailbox: mailbox::Receiver<Message<C::Verifier, V>>,

    // Readers and counter shared by the reads in flight
    readers: Readers<C, B, T>,

    // Drop last so a caller waiting to reopen storage wakes after all readers are gone.
    _lifetime: watch::Receiver<()>,
}

impl<E, V, C, B, T> Reader<E, V, C, B, T>
where
    E: Spawner + Metrics,
    V: Variant,
    C: CertificateReader<Commitment = V::Commitment>,
    B: BlockReader<Block = V::StoredBlock>,
    T: Strategy,
{
    /// Create a new reader task over the stores' readers.
    pub(super) fn new(
        context: E,
        mailbox: mailbox::Receiver<Message<C::Verifier, V>>,
        finalizations: C,
        blocks: B,
        strategy: T,
    ) -> (Self, watch::Sender<()>) {
        // Create metrics
        let failed = context.counter(
            "failed",
            "Peer requests for a finalized height whose read failed",
        );

        // Only the reader task holds a receiver.
        let (lifetime, receiver) = watch::channel(());
        let task = Self {
            context: ContextCell::new(context),
            mailbox,
            readers: Readers {
                finalizations,
                blocks,
                strategy,
                failed,
            },
            _lifetime: receiver,
        };
        (task, lifetime)
    }

    /// Start the reader task.
    pub(super) fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    /// Run the reader task until the context stops or every sender is gone.
    ///
    /// Every read is its own future, so reads overlap and no admission waits for a read.
    async fn run(mut self) {
        // Prune and floor requests that started and that the actor has not finished. While
        // any is outstanding, no lookup is answered from the readers.
        let mut unfinished = 0u64;

        // Lookups and peer requests in flight.
        let mut reads = Pool::<()>::default();

        let readers = &self.readers;
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping reader");
            },
            // Take completed reads before the next message is admitted. No read is waited for.
            _ = reads.next_completed() => {},
            // Admit the next request last. Nothing above waits for it.
            Some(message) = self.mailbox.recv() else {
                debug!("mailbox closed, shutting down");
                break;
            } => {
                readers.handle_message(message, &mut unfinished, &mut reads);
            },
        }
    }
}

impl<C, B, T> Readers<C, B, T>
where
    C: CertificateReader,
    B: BlockReader,
    T: Strategy,
{
    /// Starts the read a message asks for, or counts the start or finish it announces.
    ///
    /// Whether a lookup may use the readers is decided here, in arrival order, so a lookup
    /// behind the start of an unfinished prune or floor never reaches them.
    fn handle_message<'a, V>(
        &'a self,
        message: Message<C::Verifier, V>,
        unfinished: &mut u64,
        reads: &mut Pool<'a, ()>,
    ) where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        let lookup = |operation: &'static str, span: &Span, height: Height| {
            debug_span!(
                parent: span,
                "marshal.reader.lookup",
                operation,
                height = height.traced()
            )
        };
        match message {
            Message::Start => {
                *unfinished = unfinished
                    .checked_add(1)
                    .expect("prune and floor requests must fit a u64");
            }
            Message::Finish { requests } => {
                *unfinished = unfinished
                    .checked_sub(requests)
                    .expect("the actor finished a prune or floor request that never started");
            }
            Message::Serve {
                span,
                height,
                response,
            } => {
                let span = debug_span!(
                    parent: &span,
                    "marshal.reader.serve",
                    height = height.traced()
                );
                reads.push(self.serve::<V>(height, response).instrument(span));
            }
            // Dropping a lookup behind an unfinished removal sends it back to the actor.
            _ if *unfinished > 0 => {}
            Message::GetInfo {
                span,
                height,
                response,
            } => {
                let span = lookup("get_info", &span, height);
                reads.push(answer(response, self.get_info::<V>(height)).instrument(span));
            }
            Message::GetBlock {
                span,
                height,
                response,
            } => {
                let span = lookup("get_block", &span, height);
                reads.push(answer(response, self.get_block::<V>(height)).instrument(span));
            }
            Message::GetFinalization {
                span,
                height,
                response,
            } => {
                let span = lookup("get_finalization", &span, height);
                reads.push(answer(response, self.get_finalization(height)).instrument(span));
            }
        }
    }

    /// Reads the finalization at `height`. A failed read is logged and reported as a miss.
    async fn get_finalization(
        &self,
        height: Height,
    ) -> Option<Finalization<C::Verifier, C::Commitment>> {
        match self.finalizations.get(height).await {
            Ok(finalization) => finalization,
            Err(err) => {
                warn!(%height, ?err, "failed to read finalization");
                None
            }
        }
    }

    /// Reads and restores the finalized block at `height`. A failed read is logged and
    /// reported as a miss.
    async fn get_block<V>(&self, height: Height) -> Option<V::Block>
    where
        V: Variant<StoredBlock = B::Block>,
    {
        match self.blocks.get(height).await {
            Ok(Some(stored)) => Some(V::restore_across(stored, &self.strategy).await),
            Ok(None) => None,
            Err(err) => {
                warn!(%height, ?err, "failed to read finalized block");
                None
            }
        }
    }

    /// Reads the height and digest of the finalized block at `height`, from its finalization
    /// or, when the readers hold none, from the block.
    async fn get_info<V>(
        &self,
        height: Height,
    ) -> Option<(Height, <V::Block as Digestible>::Digest)>
    where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        match self.finalizations.get(height).await {
            Ok(Some(finalization)) => {
                return Some((
                    height,
                    V::commitment_to_inner(finalization.proposal.payload),
                ));
            }
            Ok(None) => {}
            // A failed read does not show that no finalization is stored, so it is never
            // answered from the block.
            Err(err) => {
                warn!(%height, ?err, "failed to read finalization");
                return None;
            }
        }
        let block = self.get_block::<V>(height).await?;
        Some((block.height(), block.digest()))
    }

    /// Answers a peer's request for the finalization and block at `height`.
    ///
    /// The finalization and the block are read at the same time, and both reads run to
    /// completion. A miss or a failed read drops `response`. A request with a failed read is
    /// logged and counted once as failed, whatever the other read returned.
    async fn serve<V>(&self, height: Height, response: oneshot::Sender<Bytes>)
    where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        if response.is_closed() {
            return;
        }

        // Both reads start for every height, including one whose block was repaired by
        // walking back from a later finalization and has no finalization of its own. A failed
        // read takes precedence over a miss, so a request with a failed read is always counted.
        let (finalization, stored) =
            match join!(self.finalizations.get(height), self.blocks.get(height)) {
                (Ok(Some(finalization)), Ok(Some(stored))) => (finalization, stored),
                (Err(err), _) => {
                    self.failed.inc();
                    warn!(%height, ?err, "failed to read finalization");
                    return;
                }
                (_, Err(err)) => {
                    self.failed.inc();
                    warn!(%height, ?err, "failed to read finalized block");
                    return;
                }
                (Ok(None), _) => {
                    debug!(%height, "finalization missing on request");
                    return;
                }
                (_, Ok(None)) => {
                    debug!(%height, "finalized block missing on request");
                    return;
                }
            };

        // The block at a height is stored under the digest its finalization commits to.
        let digest = V::commitment_to_inner(finalization.proposal.payload);
        let block = V::restore(stored, digest);
        response.send_lossy((finalization, V::into_shared(block)).encode());
    }
}

/// Sends a hit to the caller. A miss drops `response`, which reports "not here". Nothing is
/// read for a caller that already left.
async fn answer<T>(response: oneshot::Sender<T>, read: impl Future<Output = Option<T>>) {
    if response.is_closed() {
        return;
    }
    if let Some(value) = read.await {
        response.send_lossy(value);
    }
}

#[cfg(test)]
mod tests {
    use super::Message;
    use crate::{
        Reporter as _,
        simplex::{
            marshal::{
                Identifier, Start,
                core::{CommitmentFallback, DigestFallback, Mailbox, Processed},
                mocks::{
                    application::Application,
                    harness::{
                        ActorConfig, B, Finalized, HeldBlocks, Marshal, NAMESPACE, NUM_VALIDATORS,
                        Prunable, S, StandardHarness, Stores, TestHarness as _, V, actor_config,
                        finalized_chain, finalized_response, has_block, seed_cache, seed_stores,
                        start_actor,
                    },
                    store::{Controls, Gate, Held},
                },
                resolver::handler,
                standard::Standard,
                store::{Blocks, Certificates},
            },
            scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
            types::Activity,
        },
        types::{FixedEpocher, Height},
    };
    use bytes::Bytes;
    use commonware_cryptography::{
        Digestible as _,
        certificate::{ConstantProvider, mocks::Fixture},
    };
    use commonware_macros::select;
    use commonware_runtime::{
        Metrics as _, Runner as _, Supervisor as _, deterministic, utils::reschedule,
    };
    use commonware_utils::{NZU64, NZUsize, channel::oneshot};
    use std::{
        future::Future,
        pin::{Pin, pin},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Wake, Waker},
        time::Duration,
    };
    use tracing::Span;

    type H = StandardHarness;
    type BlockView = <<Prunable as Stores<H>>::Blocks as Blocks>::Reader;
    type CertificateView = <<Prunable as Stores<H>>::Certificates as Certificates>::Reader;

    /// A marshal started on prunable archives a case can hold, with the chain it was seeded
    /// from.
    struct Run<const N: usize> {
        /// The running actor.
        marshal: Marshal<H>,
        /// Serves the blocks a case inserts to the actor.
        buffer: HeldBlocks<H>,
        /// A chain of blocks above genesis, each with its finalization.
        chain: [Finalized<H>; N],
        /// Steers the certificate store and its reader.
        certificates: Controls,
        /// Steers the block store and its reader.
        blocks: Controls,
        /// Observes block visibility during actor teardown.
        block_view: BlockView,
        /// Observes finalization visibility during actor teardown.
        certificate_view: CertificateView,
    }

    impl<const N: usize> Run<N> {
        /// Stores the first `stored` blocks of a chain and their finalizations, then starts
        /// marshal on those stores. `configure` runs before the actor starts and can change
        /// its configuration and close gates.
        async fn start(
            context: &mut deterministic::Context,
            prefix: &str,
            stored: usize,
            application: Application<B>,
            configure: impl FnOnce(&mut ActorConfig<H>, &[Finalized<H>; N], &Controls, &Controls),
        ) -> Self {
            // The future holds the whole chain, so it lives on the heap.
            Box::pin(Self::seeded(
                context,
                prefix,
                stored,
                &[],
                application,
                configure,
            ))
            .await
        }

        /// Like [`Self::start`], but the finalizations of the `cached` heights are put in the
        /// actor's cache and not in the certificate store.
        async fn seeded(
            context: &mut deterministic::Context,
            prefix: &str,
            stored: usize,
            cached: &[usize],
            application: Application<B>,
            configure: impl FnOnce(&mut ActorConfig<H>, &[Finalized<H>; N], &Controls, &Controls),
        ) -> Self {
            // Create the validator set and seed the archives and the cache.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut *context, NAMESPACE, NUM_VALIDATORS);
            let chain = finalized_chain::<H, N>(&schemes);
            let blocks: Vec<_> = chain[..stored].iter().map(|(block, _)| block).collect();
            let finalized: Vec<_> = (1..=stored)
                .filter(|height| !cached.contains(height))
                .map(|height| &chain[height - 1])
                .collect();
            let seed = context.child("seed");
            seed_stores::<H, Prunable>(&seed, prefix, &blocks, &finalized).await;
            if !cached.is_empty() {
                let mut cache = seed_cache::<H>(context.child("seed_cache"), prefix).await;
                for height in cached {
                    let (block, finalization) = &chain[height - 1];
                    cache = cache
                        .put_finalization(finalization.round(), H::digest(block), finalization)
                        .await;
                }
            }

            // Start marshal on the seeded archives, wrapped so the case can hold them.
            let stores = context.child("stores");
            let (certificates, blocks) = <Prunable as Stores<H>>::open(&stores, prefix).await;
            let (certificate_view, block_view) = (certificates.reader(), blocks.reader());
            let (certificates, blocks) = (Held::new(certificates), Held::new(blocks));
            let controls = (certificates.controls(), blocks.controls());
            let mut config = actor_config::<H>(
                prefix,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            );
            // finalized_chain signs every height, including the largest floor, in epoch zero.
            config.epocher = FixedEpocher::new(NZU64!(N as u64 + 1));
            configure(&mut config, &chain, &controls.0, &controls.1);
            let buffer = HeldBlocks::default();
            let marshal = start_actor::<H, _, _, _>(
                context,
                certificates,
                blocks,
                config,
                application,
                Some(buffer.clone()),
            )
            .await;
            Self {
                marshal,
                buffer,
                chain,
                certificates: controls.0,
                blocks: controls.1,
                block_view,
                certificate_view,
            }
        }

        fn mailbox(&self) -> &Mailbox<S, Standard<B>> {
            &self.marshal.mailbox
        }

        /// Waits until the application processed the block at `height`.
        async fn processed(&self, height: u64) {
            let processed = Some(Processed::Block(Height::new(height)));
            while self.mailbox().get_processed().await != processed {
                reschedule().await;
            }
        }

        /// Returns the number of reads each reader received, certificates first.
        fn reads(&self) -> (usize, usize) {
            (
                self.certificates.reads.load(Ordering::Acquire),
                self.blocks.reads.load(Ordering::Acquire),
            )
        }

        /// Closes the same gate of both stores.
        fn close(&self, gate: impl Fn(&Controls) -> &Gate) {
            gate(&self.certificates).close();
            gate(&self.blocks).close();
        }

        /// Opens the same gate of both stores.
        fn open(&self, gate: impl Fn(&Controls) -> &Gate) {
            gate(&self.certificates).open();
            gate(&self.blocks).open();
        }

        /// Waits until the actor is held at the same gate of both stores.
        async fn held(&self, gate: impl Fn(&Controls) -> &Gate) {
            while gate(&self.certificates).held() != 1 || gate(&self.blocks).held() != 1 {
                reschedule().await;
            }
        }

        /// Makes block `height` available to the actor and reports its finalization. The
        /// actor stores both and syncs the stores.
        fn finalize(&self, height: usize) {
            let (block, finalization) = &self.chain[height - 1];
            self.buffer.insert(block.clone());
            let _ = self
                .mailbox()
                .clone()
                .report(Activity::Finalization(finalization.clone()));
        }

        /// Asks the reader task directly for the peer response at `height`.
        ///
        /// The reader task admits its messages in order. When this returns, it has admitted
        /// every message that was enqueued before the call.
        async fn serve(&self, height: u64) -> Option<Bytes> {
            let (response, receiver) = oneshot::channel();
            assert!(
                self.mailbox()
                    .reader()
                    .enqueue(Message::Serve {
                        span: Span::none(),
                        height: Height::new(height),
                        response,
                    })
                    .accepted()
            );
            receiver.await.ok()
        }

        /// Starts `lookups` and waits until the reader task has admitted them. They must
        /// still be unanswered then. `stored` is a height both readers hold, and each reader
        /// receives one read for it.
        async fn admitted<F: Future + Unpin>(&self, lookups: &mut F, stored: u64) {
            // The first poll sends the lookups to the reader task.
            assert!(futures::poll!(&mut *lookups).is_pending());

            // A peer request sent behind them is answered from the readers.
            select! {
                _ = &mut *lookups => panic!("a lookup was answered while the actor was held"),
                response = self.serve(stored) => {
                    assert!(response.is_some(), "the readers must hold the stored height");
                },
            }
        }

        /// Like [`Self::admitted`], and checks that the lookups reached neither reader.
        async fn declined<F: Future + Unpin>(&self, lookups: &mut F, stored: u64) {
            let before = self.reads();
            self.admitted(lookups, stored).await;
            assert_eq!(self.reads(), (before.0 + 1, before.1 + 1));
        }

        /// Sends a peer's request for the finalized block at `height` to the actor.
        fn request(&self, height: u64) -> oneshot::Receiver<Bytes> {
            let (response, receiver) = oneshot::channel();
            assert!(
                self.marshal
                    .resolver
                    .enqueue(handler::Message::Produce {
                        key: handler::Key::Finalized {
                            height: Height::new(height),
                        },
                        response,
                    })
                    .accepted()
            );
            receiver
        }

        /// Returns the peer response that carries block `height` and its finalization.
        fn response(&self, height: usize) -> Bytes {
            let (block, finalization) = &self.chain[height - 1];
            finalized_response::<H>(block, finalization)
        }

        /// Checks that all three lookups of `height` return the stored values.
        async fn assert_stored(&self, height: usize) {
            let (block, finalization) = &self.chain[height - 1];
            let at = Height::new(height as u64);
            assert_eq!(
                self.mailbox()
                    .get_block(at)
                    .await
                    .map(|block| block.digest()),
                Some(H::digest(block))
            );
            assert_eq!(
                self.mailbox().get_info(at).await,
                Some((at, H::digest(block)))
            );
            assert_eq!(
                self.mailbox().get_finalization(at).await.as_ref(),
                Some(finalization)
            );
        }
    }

    /// Returns the number of peer requests the reader task counted as failed.
    fn failed(context: &deterministic::Context) -> u64 {
        let name = "reader_failed_total ";
        context
            .encode()
            .lines()
            .find_map(|line| line.split_once(name)?.1.trim().parse().ok())
            .expect("the reader task must export the counter")
    }

    fn runner() -> deterministic::Runner {
        deterministic::Runner::timed(Duration::from_secs(60))
    }

    /// Lookups of stored heights are answered while the actor waits for a sync, and a height
    /// the readers do not see yet is answered by the actor once it resumes.
    #[test]
    fn lookups_do_not_wait_for_a_sync() {
        runner().start(|mut context| async move {
            // Start on three stored blocks and let the application process them.
            let run = Run::<4>::start(
                &mut context,
                "reader-sync",
                3,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(3).await;

            // Hold the actor in the sync that follows the write of block four.
            run.close(|controls| &controls.sync);
            run.finalize(4);
            run.held(|controls| &controls.sync).await;

            // Every stored height is answered from the readers while the sync is held.
            for height in 1..=3 {
                run.assert_stored(height).await;
            }

            // Block four is written but not flushed. The readers miss it, so its lookup waits
            // for the actor behind the held sync.
            let before = run.reads();
            let mut unflushed = pin!(run.mailbox().get_block(Height::new(4)));
            run.admitted(&mut unflushed, 1).await;
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 2));

            // Once the sync is released, the actor answers the lookup from its own write.
            run.open(|controls| &controls.sync);
            assert_eq!(
                unflushed.await.map(|block| block.digest()),
                Some(H::digest(&run.chain[3].0))
            );
        });
    }

    /// Checks that the lookups of `height` are answered from the readers.
    async fn assert_read<const N: usize>(run: &Run<N>, height: usize) {
        // A digest lookup holds the actor in its store. A fallback cannot answer any
        // of the three height lookups until we release it.
        let digest = H::digest(&run.chain[height - 1].0);
        run.blocks.block_lookup.close();
        let mut actor = pin!(run.mailbox().get_info(Identifier::Digest(digest)));
        assert!(futures::poll!(&mut actor).is_pending());
        while run.blocks.block_lookup.held() == 0 {
            reschedule().await;
        }

        run.assert_stored(height).await;
        run.blocks.block_lookup.open();
        assert_eq!(actor.await, Some((Height::new(height as u64), digest)));
    }

    /// All three lookups of height five must wait for the prune and then miss.
    /// Both store gates must be closed before the request that starts the prune.
    async fn lookups_miss_after_the_pruning<const N: usize>(run: &Run<N>, kept: usize) {
        let five = Height::new(5);
        let mut block = pin!(run.mailbox().get_block(five));
        let mut info = pin!(run.mailbox().get_info(five));
        let mut finalization = pin!(run.mailbox().get_finalization(five));

        // Race the first answer against reader admission. A slower lookup must
        // not hide an early reply to another.
        {
            let mut first = pin!(async {
                select! {
                    _ = &mut block => {},
                    _ = &mut info => {},
                    _ = &mut finalization => {},
                }
            });
            run.declined(&mut first, 25).await;
            run.held(|controls| &controls.prune).await;
            assert!(futures::poll!(&mut first).is_pending());
        }

        // The earlier lookups may already be waiting on the actor. A fresh one
        // detects a finish sent before the stores actually prune height five.
        let mut during = pin!(run.mailbox().get_block(five));
        run.declined(&mut during, 25).await;

        // Only after both stores finish pruning can the actor answer.
        run.open(|controls| &controls.prune);
        assert!(during.await.is_none());
        assert!(block.await.is_none());
        assert!(info.await.is_none());
        assert!(finalization.await.is_none());

        // Lookups return to the readers for both retained and deleted heights.
        assert_read(run, kept).await;
        let before = run.reads();
        assert!(run.mailbox().get_block(five).await.is_none());
        assert_eq!(run.reads(), (before.0, before.1 + 1));
    }

    /// Holds the actor inside the pruning that `remove` requests and checks that lookups of
    /// height five, which that pruning deletes, wait for it and then miss.
    async fn lookups_wait_for_removal<const N: usize>(run: &Run<N>, remove: impl FnOnce()) {
        run.close(|controls| &controls.prune);
        remove();
        lookups_miss_after_the_pruning(run, 25).await;
    }

    /// A lookup first polled after a prune request misses the heights the prune deletes.
    #[test]
    fn lookup_after_prune_waits_for_it() {
        runner().start(|mut context| async move {
            let run = Run::<25>::start(
                &mut context,
                "reader-prune",
                25,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(25).await;
            assert_read(&run, 5).await;
            lookups_wait_for_removal(&run, || run.mailbox().prune(Height::new(20))).await;
        });
    }

    /// A lookup first polled after a prune returned is not answered from the readers while the
    /// prune still waits in the actor's mailbox.
    #[test]
    fn lookup_after_prune_waits_for_a_prune_the_actor_has_not_handled() {
        runner().start(|mut context| async move {
            let run = Run::<26>::start(
                &mut context,
                "reader-prune-queued",
                25,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(25).await;
            assert_read(&run, 5).await;

            // Hold the actor in the sync that follows the write of block twenty six, and
            // request a prune. The prune waits in the actor's mailbox.
            run.close(|controls| &controls.sync);
            run.finalize(26);
            run.held(|controls| &controls.sync).await;
            run.mailbox().prune(Height::new(20));

            // The reader task knows of the prune. The readers still hold height five, but
            // the lookup is not answered from them.
            let mut lookup = pin!(run.mailbox().get_block(Height::new(5)));
            run.declined(&mut lookup, 25).await;

            // Once the sync is released, the actor prunes and then answers the lookup.
            run.open(|controls| &controls.sync);
            assert!(lookup.await.is_none());

            // With the prune finished, lookups of a kept height return to the readers.
            assert_read(&run, 25).await;
        });
    }

    /// A lookup first polled after a floor request misses the heights the floor deletes.
    #[test]
    fn lookup_after_floor_waits_for_it() {
        runner().start(|mut context| async move {
            // The application acknowledges nothing, so every stored block is above the
            // processed height and the floor at block twenty applies.
            let run = Run::<25>::start(
                &mut context,
                "reader-floor",
                25,
                Application::manual_ack(),
                |_, _, _, _| {},
            )
            .await;
            let floor = run.chain[19].1.clone();
            assert_read(&run, 5).await;
            lookups_wait_for_removal(&run, || run.mailbox().set_floor(floor)).await;
        });
    }

    /// While a floor waits for its block the actor answers lookups, and once the block
    /// arrives a lookup misses the heights the floor deletes.
    #[test]
    fn lookup_after_floor_that_awaits_its_block() {
        runner().start(|mut context| async move {
            // The floor block, block twenty six, is not stored.
            let run = Run::<26>::start(
                &mut context,
                "reader-floor-pending",
                25,
                Application::manual_ack(),
                |_, _, _, _| {},
            )
            .await;
            let (block, floor) = run.chain[25].clone();

            // Request the floor and wait until the actor asks peers for its block.
            assert_read(&run, 5).await;
            let fetches = run.marshal.resolver.fetches().len();
            run.mailbox().set_floor(floor.clone());
            while run.marshal.resolver.fetches().len() == fetches {
                reschedule().await;
            }

            // The floor waits. The actor answers lookups of the heights it will delete, and
            // the readers are not asked.
            let before = run.reads();
            run.assert_stored(5).await;
            assert_eq!(run.reads(), before);

            // The block arrives and the floor is applied.
            lookups_wait_for_removal(&run, || {
                let (ack, _) = oneshot::channel();
                run.mailbox()
                    .verified_deferred(floor.round(), block.clone(), ack);
            })
            .await;
        });
    }

    /// The floor configured at startup holds lookups from the start, including lookups that
    /// are first polled before the actor has run.
    #[test]
    fn lookup_waits_for_the_configured_floor() {
        runner().start(|mut context| async move {
            // Start with the finalization of block twenty as the floor, and with the prune
            // gates closed, so the actor is held inside the pruning that applies it.
            let run = Run::<25>::start(
                &mut context,
                "reader-floor-configured",
                25,
                Application::manual_ack(),
                |config, chain, certificates, blocks| {
                    config.start = Start::Floor(chain[19].1.clone());
                    certificates.prune.close();
                    blocks.prune.close();
                },
            )
            .await;

            // Poll the lookups before the actor has run. They sit behind the start of the
            // configured floor, which was enqueued before the mailbox was handed out.
            lookups_miss_after_the_pruning(&run, 25).await;
        });
    }

    /// Prunes coalesced in the actor's mailbox keep lookups away from the readers until the
    /// surviving prune is applied, which finishes all of them.
    #[test]
    fn lookups_wait_for_coalesced_prunes() {
        runner().start(|mut context| async move {
            // A mailbox of one message overflows as soon as the actor is busy.
            let run = Run::<36>::start(
                &mut context,
                "reader-coalesced",
                35,
                Application::default(),
                |config, _, _, _| config.mailbox_size = NZUsize!(1),
            )
            .await;
            run.processed(35).await;

            // Hold the actor in a sync. The first prune fills its mailbox, the second
            // overflows, the third replaces the second and the fourth is discarded.
            run.close(|controls| &controls.sync);
            run.finalize(36);
            run.held(|controls| &controls.sync).await;
            for height in [10, 20, 30, 25] {
                run.mailbox().prune(Height::new(height));
            }

            // Let the actor reach the first prune and hold it there. No lookup is answered
            // from the readers, including one of a height no prune deletes.
            run.close(|controls| &controls.prune);
            run.open(|controls| &controls.sync);
            run.held(|controls| &controls.prune).await;
            let mut first = pin!(run.mailbox().get_block(Height::new(32)));
            run.declined(&mut first, 35).await;

            // Release the first prune and hold the actor in the surviving one. Lookups still
            // wait.
            run.open(|controls| &controls.prune);
            run.close(|controls| &controls.prune);
            run.held(|controls| &controls.prune).await;
            let mut second = pin!(run.mailbox().get_block(Height::new(33)));
            run.declined(&mut second, 35).await;

            // Release the surviving prune. The actor answers the waiting lookups.
            run.open(|controls| &controls.prune);
            assert!(first.await.is_some());
            assert!(second.await.is_some());

            // The surviving prune finished the replaced and the discarded one with it. Nothing
            // is pending, so the next lookup is answered from the readers.
            assert_read(&run, 34).await;
            assert!(run.mailbox().get_block(Height::new(25)).await.is_none());
        });
    }

    /// A floor that replaces one waiting for its block keeps lookups away from the readers
    /// while it is applied, and finishes the floor it replaced with it.
    #[test]
    fn lookup_after_a_replaced_floor_waits_for_the_newer_floor() {
        runner().start(|mut context| async move {
            // Blocks twenty six and twenty seven are not stored.
            let run = Run::<27>::start(
                &mut context,
                "reader-floor-replaced",
                25,
                Application::manual_ack(),
                |_, _, _, _| {},
            )
            .await;
            let (_, waiting) = run.chain[25].clone();
            let (block, newer) = run.chain[26].clone();

            // Request the floor at block twenty six and wait until the actor asks peers for
            // its block.
            let _ = run.mailbox().get_processed().await;
            let fetches = run.marshal.resolver.fetches().len();
            run.mailbox().set_floor(waiting);
            while run.marshal.resolver.fetches().len() == fetches {
                reschedule().await;
            }

            // Request the floor at block twenty seven, which the buffer holds, and hold the
            // actor inside the pruning that applies it.
            run.close(|controls| &controls.prune);
            run.buffer.insert(block);
            run.mailbox().set_floor(newer);
            lookups_miss_after_the_pruning(&run, 27).await;
        });
    }

    /// A floor that is discarded for one already waiting for its block leaves lookups with the
    /// actor until the waiting floor is applied. Both are finished by then.
    #[test]
    fn lookup_after_a_discarded_floor_waits_for_the_waiting_floor() {
        runner().start(|mut context| async move {
            // The block of the waiting floor, block twenty six, is not stored.
            let run = Run::<26>::start(
                &mut context,
                "reader-floor-discarded",
                25,
                Application::manual_ack(),
                |_, _, _, _| {},
            )
            .await;
            let (block, waiting) = run.chain[25].clone();
            let lower = run.chain[19].1.clone();

            // Request the floor at block twenty six and wait until the actor asks peers for
            // its block.
            let _ = run.mailbox().get_processed().await;
            let fetches = run.marshal.resolver.fetches().len();
            run.mailbox().set_floor(waiting.clone());
            while run.marshal.resolver.fetches().len() == fetches {
                reschedule().await;
            }

            // A floor at block twenty is discarded for the waiting one and finished at once.
            run.mailbox().set_floor(lower);
            let _ = run.mailbox().get_processed().await;

            // The actor answers lookups while the floor waits, and the readers are not asked.
            let before = run.reads();
            run.assert_stored(5).await;
            assert_eq!(run.reads(), before);

            // The block arrives and the floor is applied. Lookups return to the readers only
            // once both floors are finished.
            lookups_wait_for_removal(&run, || {
                let (ack, _) = oneshot::channel();
                run.mailbox()
                    .verified_deferred(waiting.round(), block.clone(), ack);
            })
            .await;
        });
    }

    /// A miss and a failed read both fall back to the actor, and a failed certificate read is
    /// not answered from the block.
    #[test]
    fn missed_and_failed_lookups_fall_back_to_the_actor() {
        runner().start(|mut context| async move {
            // Store three blocks and the finalizations of the first and third. The
            // finalization of the second is only in the actor's cache.
            let run = Run::<3>::seeded(
                &mut context,
                "reader-fallback",
                3,
                &[2],
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(3).await;
            let [one, two, three] = &run.chain;
            let mailbox = run.mailbox();
            let failing = |controls: &Controls| controls.fail_read.load(Ordering::Acquire);

            // The certificate reader misses height two, and the actor answers from its cache.
            let before = run.reads();
            assert_eq!(
                mailbox.get_finalization(Height::new(2)).await.as_ref(),
                Some(&two.1)
            );
            assert_eq!(run.reads(), (before.0 + 1, before.1));

            // A failed certificate read is answered by the actor. The block reader, which
            // holds the block, is not asked.
            let before = run.reads();
            run.certificates.fail_read.store(true, Ordering::Release);
            assert_eq!(
                mailbox.get_info(Height::new(1)).await,
                Some((Height::new(1), H::digest(&one.0)))
            );
            assert!(!failing(&run.certificates));
            assert_eq!(run.reads(), (before.0 + 1, before.1));
            let before = run.reads();
            run.certificates.fail_read.store(true, Ordering::Release);
            assert_eq!(
                mailbox.get_finalization(Height::new(1)).await.as_ref(),
                Some(&one.1)
            );
            assert!(!failing(&run.certificates));
            assert_eq!(run.reads(), (before.0 + 1, before.1));

            // A failed block read is answered by the actor. The reader task reads once and
            // does not try again.
            let before = run.reads();
            run.blocks.fail_read.store(true, Ordering::Release);
            assert_eq!(
                mailbox
                    .get_block(Height::new(3))
                    .await
                    .map(|block| block.digest()),
                Some(H::digest(&three.0))
            );
            assert!(!failing(&run.blocks));
            assert_eq!(run.reads(), (before.0, before.1 + 1));

            // A height neither store holds misses in both places.
            assert!(mailbox.get_block(Height::new(9)).await.is_none());
            assert!(mailbox.get_info(Height::new(9)).await.is_none());
            assert!(mailbox.get_finalization(Height::new(9)).await.is_none());
        });
    }

    /// Forwarded peer requests finish concurrently while the actor waits for a sync.
    #[test]
    fn forwarded_peer_requests_finish_during_a_sync() {
        runner().start(|mut context| async move {
            let run = Run::<4>::start(
                &mut context,
                "reader-serve",
                3,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(3).await;

            // Send three requests and hold each one's certificate read. All three are in
            // flight at once.
            run.certificates.read.close();
            let responses: Vec<_> = (1..=3).map(|height| run.request(height)).collect();
            while run.certificates.read.held() != 3 {
                reschedule().await;
            }

            // Hold the actor in the sync that follows the write of block four.
            run.close(|controls| &controls.sync);
            run.finalize(4);
            run.held(|controls| &controls.sync).await;

            // Release the reads. Every request is answered while the actor is still held.
            run.certificates.read.open();
            for (height, response) in (1..=3).zip(responses) {
                assert_eq!(response.await.ok(), Some(run.response(height)));
            }
            run.open(|controls| &controls.sync);
        });
    }

    /// A peer request the readers cannot answer is dropped, and only a failed read is counted.
    #[test]
    fn unanswered_peer_requests_are_dropped() {
        runner().start(|mut context| async move {
            // Store four blocks and every finalization except that of block two, as a block
            // repaired by walking back from a later finalization is stored.
            let run = Run::<4>::seeded(
                &mut context,
                "reader-serve-dropped",
                4,
                &[2],
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(4).await;

            // A stored height with its finalization is answered.
            assert_eq!(run.request(1).await.ok(), Some(run.response(1)));

            // A height with a block and no finalization is dropped after one read of each
            // store.
            let before = run.reads();
            assert!(run.request(2).await.is_err());
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));

            // A height neither store holds is dropped the same way. A miss is not a failure.
            let before = run.reads();
            assert!(run.request(9).await.is_err());
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));
            assert_eq!(failed(&context), 0);

            // A failed read of the finalization is dropped as failed. The block was read.
            let before = run.reads();
            run.certificates.read.close();
            let response = run.request(3);
            while run.certificates.read.held() != 1 {
                reschedule().await;
            }
            run.certificates.fail_read.store(true, Ordering::Release);
            run.certificates.read.open();
            assert!(response.await.is_err());
            assert_eq!(failed(&context), 1);
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));

            // A failed read of the block is dropped as failed. The finalization was read.
            let before = run.reads();
            run.blocks.fail_read.store(true, Ordering::Release);
            assert!(run.request(4).await.is_err());
            assert_eq!(failed(&context), 2);
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));

            // A failed read next to a miss is a failure, whichever store fails. Height two
            // has no finalization and height nine has no block.
            run.blocks.fail_read.store(true, Ordering::Release);
            assert!(run.request(2).await.is_err());
            assert_eq!(failed(&context), 3);
            run.certificates.fail_read.store(true, Ordering::Release);
            assert!(run.request(9).await.is_err());
            assert_eq!(failed(&context), 4);

            // A request whose reads both fail is counted once.
            run.certificates.fail_read.store(true, Ordering::Release);
            run.blocks.fail_read.store(true, Ordering::Release);
            assert!(run.request(1).await.is_err());
            assert_eq!(failed(&context), 5);

            // A block read that fails at once does not close the reply while the read of the
            // finalization is held. The request is dropped and counted once both returned.
            let before = run.reads();
            run.certificates.read.close();
            run.blocks.fail_read.store(true, Ordering::Release);
            let mut response = run.request(3);
            while run.certificates.read.held() != 1 {
                reschedule().await;
            }
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));
            assert!(!run.blocks.fail_read.load(Ordering::Acquire));
            assert!(futures::poll!(&mut response).is_pending());
            assert_eq!(failed(&context), 5);
            run.certificates.read.open();
            assert!(response.await.is_err());
            assert_eq!(failed(&context), 6);

            // A requester that leaves during the reads is not a failure, and the reader task
            // keeps answering.
            run.certificates.read.close();
            let response = run.request(4);
            while run.certificates.read.held() != 1 {
                reschedule().await;
            }
            drop(response);
            run.certificates.read.open();
            assert_eq!(run.request(4).await.ok(), Some(run.response(4)));
            assert_eq!(failed(&context), 6);
        });
    }

    /// A prune above the processed height and a floor below it delete nothing, and lookups
    /// return to the readers once the actor has handled each.
    #[test]
    fn lookups_return_to_the_readers_after_discarded_requests() {
        runner().start(|mut context| async move {
            let run = Run::<25>::start(
                &mut context,
                "reader-discards",
                25,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(25).await;

            // The actor ignores a prune above the processed height.
            run.mailbox().prune(Height::new(30));
            assert_read(&run, 5).await;

            // A floor at a block the application already processed moves nothing.
            run.mailbox().set_floor(run.chain[9].1.clone());
            assert_read(&run, 5).await;
        });
    }

    /// A floor that waits for its block and is then covered by a raised round floor is
    /// finished, and lookups return to the readers.
    #[test]
    fn lookups_return_to_the_readers_after_a_waiting_floor_is_covered() {
        runner().start(|mut context| async move {
            // Store twenty five blocks. Only the finalization of the last one is in the
            // certificate store, so processing a block below it does not raise the round floor.
            let cached: Vec<_> = (1..=24).collect();
            let application = Application::manual_ack();
            let run = Box::pin(Run::<25>::seeded(
                &mut context,
                "reader-floor-covered",
                25,
                &cached,
                application.clone(),
                |_, _, _, _| {},
            ))
            .await;

            // The application processes the blocks through the tenth, and a prune deletes the
            // blocks below it.
            while application.acknowledged().await != Height::new(10) {}
            run.processed(10).await;
            run.mailbox().prune(Height::new(10));
            assert!(run.mailbox().get_block(Height::new(5)).await.is_none());

            // A floor at block five waits for its block, which no store holds any more.
            let fetches = run.marshal.resolver.fetches().len();
            run.mailbox().set_floor(run.chain[4].1.clone());
            while run.marshal.resolver.fetches().len() == fetches {
                reschedule().await;
            }

            // The actor answers lookups while the floor waits, and the readers are not asked.
            let before = run.reads();
            run.assert_stored(25).await;
            assert_eq!(run.reads(), before);

            // The finalization of block ten, which is processed, raises the round floor past
            // the round of the waiting floor. The actor discards the floor.
            let _ = run
                .mailbox()
                .clone()
                .report(Activity::Finalization(run.chain[9].1.clone()));
            let _ = run.mailbox().get_processed().await;

            // The floor is finished, so lookups return to the readers.
            assert_read(&run, 25).await;
        });
    }

    /// Floors coalesced in the actor's mailbox are all finished once the surviving floor is
    /// applied, and lookups return to the readers.
    #[test]
    fn lookups_return_to_the_readers_after_coalesced_floors() {
        runner().start(|mut context| async move {
            // A mailbox of one message overflows as soon as the actor is busy. The
            // application acknowledges nothing, so every floor is above the processed height.
            let run = Run::<25>::start(
                &mut context,
                "reader-floors-coalesced",
                25,
                Application::manual_ack(),
                |config, _, _, _| config.mailbox_size = NZUsize!(1),
            )
            .await;
            let floor = |height: usize| run.chain[height - 1].1.clone();

            // Hold the actor inside the pruning that applies a floor at block ten.
            run.close(|controls| &controls.prune);
            run.mailbox().set_floor(floor(10));
            run.held(|controls| &controls.prune).await;

            // The next floor fills the actor's mailbox, the one after it overflows, the fourth
            // replaces the third and the fifth is discarded.
            for height in [12, 16, 20, 18] {
                run.mailbox().set_floor(floor(height));
            }

            // Release the actor. It applies the floors at blocks ten, twelve and twenty, so
            // the processed height is the block below the newest floor.
            run.open(|controls| &controls.prune);
            let processed = run.mailbox().get_processed().await;
            assert_eq!(
                processed.map(|processed| processed.height()),
                Some(Height::new(19))
            );

            // All five requests are finished, so lookups return to the readers.
            assert_read(&run, 25).await;
            assert!(run.mailbox().get_block(Height::new(5)).await.is_none());
        });
    }

    /// Records, each time a caller of the actor is woken, whether both store views were closed
    /// at that instant, which is when the caller can run on another worker.
    struct ViewsAtWake {
        certificates: CertificateView,
        blocks: BlockView,
        closed: AtomicBool,
    }

    impl Wake for ViewsAtWake {
        fn wake(self: Arc<Self>) {
            let closed = !self.certificates.has(1) && !self.blocks.has(0);
            self.closed.store(closed, Ordering::Release);
        }
    }

    /// Returns a probe of the views of `run` and the waker that feeds it. Both views must
    /// be readable now.
    fn views_at_wake<const N: usize>(run: &Run<N>) -> (Arc<ViewsAtWake>, Waker) {
        assert!(run.certificate_view.has(1) && run.block_view.has(0));
        let probe = Arc::new(ViewsAtWake {
            certificates: run.certificate_view.clone(),
            blocks: run.block_view.clone(),
            closed: AtomicBool::new(false),
        });
        let waker = Waker::from(probe.clone());
        (probe, waker)
    }

    /// A request whose handler reads the actor's block store before it replies.
    #[derive(Clone, Copy, Debug)]
    enum HeldRequest {
        Anchor,
        Info,
        Block,
        Finalization,
        SubscribeByDigest,
        SubscribeByCommitment,
    }

    /// A cancelled actor closes both store views before it fails a request it holds, in a
    /// block lookup or in its mailbox. Recovery can then fall back to an earlier height and
    /// rewind the databases without a reader that still answers.
    #[rstest::rstest]
    #[case::anchor(HeldRequest::Anchor)]
    #[case::info(HeldRequest::Info)]
    #[case::block(HeldRequest::Block)]
    #[case::finalization(HeldRequest::Finalization)]
    #[case::subscribe_by_digest(HeldRequest::SubscribeByDigest)]
    #[case::subscribe_by_commitment(HeldRequest::SubscribeByCommitment)]
    fn cancelling_a_held_request_closes_views_before_reply(#[case] held: HeldRequest) {
        runner().start(|mut context| async move {
            // Store block one. Block two is stored nowhere, so a request for it reads the
            // actor's block store.
            let run = Run::<2>::start(
                &mut context,
                "cancel-held",
                1,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(1).await;
            let two = Height::new(2);
            let digest = H::digest(&run.chain[1].0);
            let mailbox = run.mailbox().clone();
            let request = || -> Pin<Box<dyn Future<Output = bool>>> {
                let mailbox = mailbox.clone();
                match held {
                    HeldRequest::Anchor => {
                        Box::pin(async move { mailbox.get_anchor().await.is_none() })
                    }
                    HeldRequest::Info => {
                        Box::pin(async move { mailbox.get_info(two).await.is_none() })
                    }
                    HeldRequest::Block => {
                        Box::pin(async move { mailbox.get_block(two).await.is_none() })
                    }
                    HeldRequest::Finalization => {
                        Box::pin(async move { mailbox.get_finalization(two).await.is_none() })
                    }
                    HeldRequest::SubscribeByDigest => {
                        let block = mailbox.subscribe_by_digest(digest, DigestFallback::Wait);
                        Box::pin(async move { block.await.is_err() })
                    }
                    HeldRequest::SubscribeByCommitment => {
                        let block =
                            mailbox.subscribe_by_commitment(digest, CommitmentFallback::Wait);
                        Box::pin(async move { block.await.is_err() })
                    }
                }
            };

            // A prune or floor the actor never finishes keeps lookups by height away from the
            // readers, so each one reaches the actor.
            assert!(run.mailbox().reader().enqueue(Message::Start).accepted());

            // Send two requests and observe the views whenever either caller is woken.
            run.blocks.block_lookup.close();
            let mut requests = [(); 2].map(|()| {
                let (probe, waker) = views_at_wake(&run);
                let mut request = request();
                assert!(
                    request
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                (request, probe, waker)
            });

            // The reader task has declined the lookups by height. A second poll sends them to
            // the actor.
            assert!(run.serve(1).await.is_some());
            for (request, _, waker) in &mut requests {
                assert!(
                    request
                        .as_mut()
                        .poll(&mut Context::from_waker(waker))
                        .is_pending()
                );
            }

            // The first reply moves into the handler. The second stays in the mailbox.
            while run.blocks.block_lookup.held() == 0 {
                reschedule().await;
            }

            // A later check after abort would miss a transiently readable view.
            run.marshal.handle.abort();
            let _ = run.marshal.handle.await;
            for (request, probe, _) in requests {
                assert!(request.await, "a request was answered by a cancelled actor");
                assert!(
                    probe.closed.load(Ordering::Acquire),
                    "a caller was woken while a store view was still readable"
                );
            }
        });
    }

    /// A cancelled actor closes both store views before it closes a subscription that waits
    /// for its block.
    #[test]
    fn cancelling_a_waiting_subscription_closes_views_before_it_closes() {
        runner().start(|mut context| async move {
            // Store block one. Block two is stored nowhere.
            let run = Run::<2>::start(
                &mut context,
                "cancel-waiting",
                1,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(1).await;

            // Subscribe to block two and let the actor register the subscription.
            let (probe, waker) = views_at_wake(&run);
            let mut subscription = run
                .mailbox()
                .subscribe_by_digest(H::digest(&run.chain[1].0), DigestFallback::Wait);
            let _ = run.mailbox().get_processed().await;
            assert!(
                Pin::new(&mut subscription)
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );

            // A later check after abort would miss a transiently readable view.
            run.marshal.handle.abort();
            let _ = run.marshal.handle.await;
            assert!(subscription.await.is_err());
            assert!(
                probe.closed.load(Ordering::Acquire),
                "a subscriber was woken while a store view was still readable"
            );
        });
    }

    /// Samples the readers that are alive at the instant `reader_stopped` wakes its caller.
    struct ReadersAtWake {
        certificates: Arc<AtomicUsize>,
        blocks: Arc<AtomicUsize>,
        // The sum of both counts at the wake, or the maximum before it
        alive: AtomicUsize,
    }

    impl Wake for ReadersAtWake {
        fn wake(self: Arc<Self>) {
            let alive =
                self.certificates.load(Ordering::Acquire) + self.blocks.load(Ordering::Acquire);
            self.alive.store(alive, Ordering::Release);
        }
    }

    /// Stopping the actor stops the reader task, which drops the stores' readers. Once
    /// `reader_stopped` returns, the stores can be opened again.
    #[rstest::rstest]
    fn stopping_the_actor_stops_the_reader_task(#[values(0, 1)] seed: u64) {
        const PREFIX: &str = "reader-stop";
        let config = deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(60)));
        deterministic::Runner::new(config).start(|mut context| async move {
            // Start on three stored blocks. The reader task answers and holds both readers.
            let run = Run::<3>::start(
                &mut context,
                PREFIX,
                3,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(3).await;
            assert_read(&run, 1).await;
            assert_eq!(run.certificates.readers.load(Ordering::Acquire), 1);
            assert_eq!(run.blocks.readers.load(Ordering::Acquire), 1);

            // Hold a lookup at the gate ahead of the block reader's read, so the reader task
            // has a read in flight when the actor stops. The gate stays shut.
            run.blocks.read.close();
            let mailbox = run.mailbox().clone();
            let mut lookup = pin!(mailbox.get_block(Height::new(1)));
            assert!(futures::poll!(&mut lookup).is_pending());
            while run.blocks.read.held() == 0 {
                reschedule().await;
            }

            // Wait for the reader task with a waker that samples the readers when it is woken.
            let probe = Arc::new(ReadersAtWake {
                certificates: run.certificates.readers.clone(),
                blocks: run.blocks.readers.clone(),
                alive: AtomicUsize::new(usize::MAX),
            });
            let mut stopped = Box::pin(mailbox.reader_stopped());
            assert!(
                stopped
                    .as_mut()
                    .poll(&mut Context::from_waker(&Waker::from(probe.clone())))
                    .is_pending()
            );

            // Stop the actor. Both readers are gone at the instant the wait ends.
            run.marshal.handle.abort();
            let Run {
                marshal,
                certificates,
                blocks,
                chain,
                ..
            } = run;
            let _ = marshal.handle.await;
            while probe.alive.load(Ordering::Acquire) == usize::MAX {
                reschedule().await;
            }
            stopped.await;
            assert_eq!(
                probe.alive.load(Ordering::Acquire),
                0,
                "reader_stopped woke its caller while a reader was alive"
            );
            assert_eq!(certificates.readers.load(Ordering::Acquire), 0);
            assert_eq!(blocks.readers.load(Ordering::Acquire), 0);
            assert!(lookup.await.is_none());

            // The mailbox answers nothing.
            let one = Height::new(1);
            assert!(marshal.mailbox.get_block(one).await.is_none());
            assert!(marshal.mailbox.get_info(one).await.is_none());
            assert!(marshal.mailbox.get_finalization(one).await.is_none());

            // The stores can be opened again and still hold the chain.
            let reopened = context.child("reopened");
            let (certificates, blocks) = <Prunable as Stores<H>>::open(&reopened, PREFIX).await;
            for (block, _) in &chain {
                assert!(has_block(&blocks, H::height(block)).await);
            }
            assert_eq!(certificates.last_index(), Some(Height::new(3)));
        });
    }
}
