//! Serves local height lookups and peer requests while the [actor](super::Actor) writes to the same
//! [stores](crate::simplex::marshal::store).
//!
//! The reader can answer from a published view while the actor waits for a sync. A local lookup
//! that falls back to the actor can wait behind that sync.
//!
//! ```text
//!  Mailbox --- lookup by height -------------------> +-------------+
//!     |                          hit, or "not here"  | reader task | --> store readers
//!     | <------------------------------------------- +-------------+
//!     |                                                    ^
//!     |   every other message, and lookups                 | forwarded peer
//!     v   the reader deferred                              | requests
//!  +-------+                                               |
//!  | actor | ----------------------------------------------+
//!  +-------+ --> stores (the only writer)
//! ```
//!
//! # Lookups
//!
//! A miss or a pending floor sends a local lookup to the actor behind earlier messages.
//! The actor's mailbox can drop an overflowed lookup below a queued prune.
//!
//! Only `Ok(None)` from a store reader is a miss. A failed read panics. Shutdown drops the
//! reply so the mailbox ends the lookup without retrying it.
//!
//! Each store publishes its own prune. A read that already selected a section can still return a
//! height the prune removes. Concurrent reads of a cold page can share one fetch.
//!
//! ```text
//!  caller    prune(5) ---- get_block(3) ---------------- get_block(3)
//!  store     [3 present] ---------------- publish -----> [3 removed]
//!  reader                  hit                           miss -> actor
//! ```
//!
//! # Floor requests
//!
//! A floor changes the starting point for application delivery. Until the actor applies
//! or discards it, the actor handles local height lookups, even while waiting for the
//! anchor block. A lookup already admitted here can finish.
//!
//! ```text
//!  reader queue    FloorStarted --> GetBlock(3) ------------> FloorsFinished(1)
//!                      |                |                             ^
//!  actor queue         +-> SetFloor     +-> GetBlock(3)               |
//!  actor                   apply or discard the floor ----------------+
//! ```
//!
//! The mailbox enqueues [Message::FloorStarted] before sending the floor to the actor.
//! A configured floor starts before the mailbox is handed out. This relies on the queue
//! preserving the order of non-overlapping sends, even across sender clones.
//!
//! [Message::FloorsFinished] counts every request the actor applied or discarded, including
//! floors merged in overflow or replaced while waiting for a block. If the actor exits
//! without finishing a floor, later lookups fall back to its closed mailbox.
//!
//! # Peer requests
//!
//! For a finalized height the reader queries both stores. For a block or notarized round,
//! the actor can prepare the read before forwarding the request. The selected records stay
//! readable even if the actor prunes them while the request waits in the queue.
//!
//! Peer rate limits govern arrivals. The reader runs requests concurrently without a separate
//! limit, even during a floor update. A miss lets the peer retry. A failed read panics, and a
//! read the runtime interrupts while shutting down drops the reply.
//!
//! # Cancellation
//!
//! The reader skips work if the caller has already left. Once a read starts, it can finish even if
//! the caller leaves. When the actor exits, the runtime cancels the reader task. It drops the reads
//! in flight before releasing the store readers.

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
    ContextCell, Handle, Metrics, Spawner, spawn_cell, telemetry::traces::TracedExt as _,
};
use commonware_storage::settle::{Shutdown, settle};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    futures::Pool,
};
use futures::{future::BoxFuture, join};
use std::{collections::VecDeque, future::Future};
use tracing::{Instrument as _, Span, debug, debug_span};

/// Messages sent to the [Reader].
pub(crate) enum Message<S: Verifier, V: Variant> {
    /// A request for the `(height, digest)` of the finalized block at a height.
    GetInfo {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// A hit answers the lookup. A miss defers to the actor.
        response: oneshot::Sender<Option<(Height, <V::Block as Digestible>::Digest)>>,
    },
    /// A request for the finalized block at a height.
    GetBlock {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// A hit answers the lookup. A miss defers to the actor.
        response: oneshot::Sender<Option<V::Block>>,
    },
    /// A request for the finalization at a height.
    GetFinalization {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// A hit answers the lookup. A miss defers to the actor.
        response: oneshot::Sender<Option<Finalization<S, V::Commitment>>>,
    },
    /// A floor request is about to be sent to the actor.
    FloorStarted,
    /// The actor applied or discarded one or more floor requests.
    FloorsFinished {
        /// Number of [Message::FloorStarted] messages covered.
        request_count: u64,
    },
    /// The actor selected the records for a block or notarized round.
    ServePrepared {
        /// The span carried with this request.
        span: Span,
        /// Reads the selected records and encodes a matching reply. A failed read panics, so
        /// the only error is an interruption by shutdown.
        read: BoxFuture<'static, Result<Option<Bytes>, Shutdown>>,
        /// A channel that receives the encoded response and is dropped otherwise.
        response: oneshot::Sender<Bytes>,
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

/// Overflow preserves the order of floor notifications and lookups.
impl<S: Verifier, V: Variant> Policy for Message<S, V> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push_back(message);
    }
}

/// The stores' readers.
struct Readers<C, B, T> {
    // Reads finalizations by height
    finalizations: C,
    // Reads finalized blocks by height
    blocks: B,
    // Strategy for restoring blocks
    strategy: T,
}

/// The [actor's](super::Actor) child task for local and peer reads.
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

    // Readers shared by the reads in flight
    readers: Readers<C, B, T>,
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
    pub(super) const fn new(
        context: E,
        mailbox: mailbox::Receiver<Message<C::Verifier, V>>,
        finalizations: C,
        blocks: B,
        strategy: T,
    ) -> Self {
        Self {
            context: ContextCell::new(context),
            mailbox,
            readers: Readers {
                finalizations,
                blocks,
                strategy,
            },
        }
    }

    /// Start the reader task.
    pub(super) fn start(mut self) -> Handle<()>
    where
        Self: 'static,
    {
        spawn_cell!(self.context, self.run())
    }

    /// Run the reader task until the context stops or every sender is gone.
    ///
    /// Every read is its own future, so reads overlap and no admission waits for a read.
    async fn run(mut self) {
        // Only the actor can answer local lookups while a floor is pending.
        let mut pending_floors = 0u64;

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
                readers.handle_message(message, &mut pending_floors, &mut reads);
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
    /// Admit reads in arrival order so a lookup cannot bypass an earlier floor request.
    fn handle_message<'a, V>(
        &'a self,
        message: Message<C::Verifier, V>,
        pending_floors: &mut u64,
        reads: &mut Pool<'a, ()>,
    ) where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        let defer = *pending_floors > 0;
        let lookup = |operation: &'static str, span: &Span, height: Height| {
            debug_span!(
                parent: span,
                "marshal.reader.lookup",
                operation,
                height = height.traced()
            )
        };
        match message {
            Message::FloorStarted => {
                *pending_floors = pending_floors
                    .checked_add(1)
                    .expect("floor requests must fit a u64");
            }
            Message::FloorsFinished { request_count } => {
                *pending_floors = pending_floors
                    .checked_sub(request_count)
                    .expect("each completed floor request must have started");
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

            Message::ServePrepared {
                span,
                read,
                response,
            } => {
                let span = debug_span!(parent: &span, "marshal.reader.serve");
                reads.push(
                    async move {
                        if !response.is_closed()
                            && let Ok(Some(bytes)) = read.await
                        {
                            response.send_lossy(bytes);
                        }
                    }
                    .instrument(span),
                );
            }

            Message::GetInfo {
                span,
                height,
                response,
            } => {
                let span = lookup("get_info", &span, height);
                reads.push(answer(defer, response, self.get_info::<V>(height)).instrument(span));
            }
            Message::GetBlock {
                span,
                height,
                response,
            } => {
                let span = lookup("get_block", &span, height);
                reads.push(answer(defer, response, self.get_block::<V>(height)).instrument(span));
            }
            Message::GetFinalization {
                span,
                height,
                response,
            } => {
                let span = lookup("get_finalization", &span, height);
                reads.push(answer(defer, response, self.get_finalization(height)).instrument(span));
            }
        }
    }

    async fn get_finalization(
        &self,
        height: Height,
    ) -> Result<Option<Finalization<C::Verifier, C::Commitment>>, Shutdown> {
        settle(
            self.finalizations.get(height).await,
            "failed to get finalization",
        )
    }

    async fn get_block<V>(&self, height: Height) -> Result<Option<V::Block>, Shutdown>
    where
        V: Variant<StoredBlock = B::Block>,
    {
        let Some(stored) = settle(self.blocks.get(height).await, "failed to get block")? else {
            return Ok(None);
        };
        Ok(Some(V::restore_across(stored, &self.strategy).await))
    }

    /// Only a confirmed miss permits falling back to the block.
    async fn get_info<V>(
        &self,
        height: Height,
    ) -> Result<Option<(Height, <V::Block as Digestible>::Digest)>, Shutdown>
    where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        if let Some(finalization) = self.get_finalization(height).await? {
            return Ok(Some((
                height,
                V::commitment_to_inner(finalization.proposal.payload),
            )));
        }
        Ok(self
            .get_block::<V>(height)
            .await?
            .map(|block| (block.height(), block.digest())))
    }

    /// Reply with the finalization and block at `height`. Drop the reply if either is missing
    /// or its read was interrupted by shutdown. A failed read panics.
    async fn serve<V>(&self, height: Height, response: oneshot::Sender<Bytes>)
    where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        if response.is_closed() {
            return;
        }

        // A block recovered from a later finalization can lack its own certificate. Each read
        // panics on a failure as soon as it returns. Both outcomes are still joined so a miss or
        // an interruption on one side cannot hide a failure on the other.
        let (finalization, stored) = join!(
            async {
                settle(
                    self.finalizations.get(height).await,
                    "failed to get finalization",
                )
            },
            async { settle(self.blocks.get(height).await, "failed to get block") },
        );
        let (Ok(finalization), Ok(stored)) = (finalization, stored) else {
            return;
        };
        let Some(finalization) = finalization else {
            debug!(%height, "finalization missing on request");
            return;
        };
        let Some(stored) = stored else {
            debug!(%height, "finalized block missing on request");
            return;
        };

        // The block at a height is stored under the digest its finalization commits to.
        let digest = V::commitment_to_inner(finalization.proposal.payload);
        let block = V::restore(stored, digest);
        response.send_lossy((finalization, V::into_shared(block)).encode());
    }
}

/// A pending floor and a miss both defer to the actor. Shutdown drops the reply.
async fn answer<T>(
    defer: bool,
    response: oneshot::Sender<Option<T>>,
    read: impl Future<Output = Result<Option<T>, Shutdown>>,
) {
    if response.is_closed() {
        return;
    }
    if defer {
        response.send_lossy(None);
    } else if let Ok(value) = read.await {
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
                        ActorConfig, B, CodingHarness, Finalized, HeldBlocks, Marshal, NAMESPACE,
                        NUM_VALIDATORS, Prunable, QUORUM, S, StandardHarness, Stores, TestHarness,
                        V, actor_config, finalized_chain, finalized_response, has_block,
                        seed_cache, seed_stores, start_actor,
                    },
                    store::{Controls, Gate, Held},
                },
                resolver::handler,
                standard::Standard,
                store::{Blocks, Certificates},
            },
            scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
            types::{Activity, Notarization},
        },
        types::{FixedEpocher, Height},
    };
    use bytes::Bytes;
    use commonware_codec::Encode as _;
    use commonware_cryptography::{
        Digestible as _,
        certificate::{ConstantProvider, mocks::Fixture},
    };
    use commonware_macros::select;
    use commonware_runtime::{
        Error as RuntimeError, Runner as _, Supervisor as _, deterministic,
        mocks::{DelayedReadContext, Gates},
        utils::reschedule,
    };
    use commonware_utils::{NZU64, NZUsize, channel::oneshot, probability};
    use std::{
        future::Future,
        pin::{Pin, pin},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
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

            // Keep all signed blocks and floor anchors in epoch zero.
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
                _ = &mut *lookups => panic!("lookup must wait for the held actor"),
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
            request(
                &self.marshal,
                handler::Key::Finalized {
                    height: Height::new(height),
                },
            )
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

    /// Send a peer request through the actor's resolver.
    fn request<H: TestHarness>(
        marshal: &Marshal<H>,
        key: handler::Key<H::Commitment>,
    ) -> oneshot::Receiver<Bytes> {
        let (response, receiver) = oneshot::channel();
        assert!(
            marshal
                .resolver
                .enqueue(handler::Message::Produce { key, response })
                .accepted()
        );
        receiver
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

    /// All three lookups of height five wait for the floor to take effect and then miss.
    /// Close both prune gates before triggering the floor change.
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

    /// Hold the actor while it applies the floor and check that local lookups wait.
    async fn lookups_wait_for_floor<const N: usize>(run: &Run<N>, trigger: impl FnOnce()) {
        run.close(|controls| &controls.prune);
        trigger();
        lookups_miss_after_the_pruning(run, 25).await;
    }

    /// A height stays readable until the store publishes its removal.
    #[test]
    fn lookups_follow_published_views_during_pruning() {
        runner().start(|mut context| async move {
            // Hold the actor in a sync so the first prune fills the mailbox and the
            // others coalesce in overflow.
            let run = Run::<26>::start(
                &mut context,
                "reader-prune",
                25,
                Application::default(),
                |config, _, _, _| config.mailbox_size = NZUsize!(1),
            )
            .await;
            run.processed(25).await;
            run.close(|controls| &controls.sync);
            run.finalize(26);
            run.held(|controls| &controls.sync).await;
            for height in [10, 15, 20, 18] {
                run.mailbox().prune(Height::new(height));
            }

            // All three height lookups can hit while the first prune is queued.
            run.assert_stored(5).await;

            // Hold both stores before they publish their new views.
            run.close(|controls| &controls.prune);
            run.open(|controls| &controls.sync);
            run.held(|controls| &controls.prune).await;
            run.assert_stored(5).await;
            run.assert_stored(19).await;

            // Wait for the actor to handle both prunes before checking the new boundary.
            run.open(|controls| &controls.prune);
            run.processed(26).await;
            let removed = Height::new(19);
            assert!(run.mailbox().get_block(removed).await.is_none());
            assert!(run.mailbox().get_info(removed).await.is_none());
            assert!(run.mailbox().get_finalization(removed).await.is_none());
            run.assert_stored(20).await;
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
            lookups_wait_for_floor(&run, || run.mailbox().set_floor(floor)).await;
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
            lookups_wait_for_floor(&run, || {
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
            lookups_wait_for_floor(&run, || {
                let (ack, _) = oneshot::channel();
                run.mailbox()
                    .verified_deferred(waiting.round(), block.clone(), ack);
            })
            .await;
        });
    }

    /// A miss falls back to the actor. An interrupted lookup ends without another read.
    #[test]
    fn only_missed_lookups_fall_back_to_the_actor() {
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
            let [_, two, _] = &run.chain;
            let mailbox = run.mailbox();
            let closing = |controls: &Controls| controls.close_read.load(Ordering::Acquire);

            // The certificate reader misses height two, and the actor answers from its cache.
            let before = run.reads();
            assert_eq!(
                mailbox.get_finalization(Height::new(2)).await.as_ref(),
                Some(&two.1)
            );
            assert_eq!(run.reads(), (before.0 + 1, before.1));

            // Both stores hold height one. Neither may answer an interrupted lookup.
            let before = run.reads();
            run.certificates.close_read.store(true, Ordering::Release);
            assert!(mailbox.get_info(Height::new(1)).await.is_none());
            assert!(!closing(&run.certificates));
            assert_eq!(run.reads(), (before.0 + 1, before.1));
            let before = run.reads();
            run.certificates.close_read.store(true, Ordering::Release);
            assert!(mailbox.get_finalization(Height::new(1)).await.is_none());
            assert!(!closing(&run.certificates));
            assert_eq!(run.reads(), (before.0 + 1, before.1));

            // The actor also holds block three, so a retry would return that block.
            let before = run.reads();
            run.blocks.close_read.store(true, Ordering::Release);
            assert!(mailbox.get_block(Height::new(3)).await.is_none());
            assert!(!closing(&run.blocks));
            assert_eq!(run.reads(), (before.0, before.1 + 1));

            // A height neither store holds misses in both places.
            assert!(mailbox.get_block(Height::new(9)).await.is_none());
            assert!(mailbox.get_info(Height::new(9)).await.is_none());
            assert!(mailbox.get_finalization(Height::new(9)).await.is_none());
        });
    }

    /// Catching a reader panic must still fail the store owner.
    #[test]
    fn caught_reader_failure_stops_marshal() {
        let config = deterministic::Config::new()
            .with_catch_panics(true)
            .with_timeout(Some(Duration::from_secs(60)));
        deterministic::Runner::new(config).start(|mut context| async move {
            let run = Run::<1>::start(
                &mut context,
                "reader-caught-failure",
                1,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(1).await;

            // The actor could answer a retry from its own copy of the block.
            run.blocks.fail_read.store(true, Ordering::Release);
            assert!(run.mailbox().get_block(Height::new(1)).await.is_none());
            assert!(matches!(
                run.marshal.handle.await,
                Err(RuntimeError::Exited)
            ));
        });
    }

    /// A local lookup by height.
    #[derive(Clone, Copy, Debug)]
    enum HeightLookup {
        Info,
        Block,
        Finalization,
    }

    /// Fails the next read of the certificate reader or of the block reader, then looks up a
    /// stored height. The failed read must panic in the reader task.
    fn lookup_with_failed_read(lookup: HeightLookup, certificate: bool) {
        runner().start(|mut context| async move {
            let run = Run::<1>::start(
                &mut context,
                "reader-failed-lookup",
                1,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(1).await;
            let controls = if certificate {
                &run.certificates
            } else {
                &run.blocks
            };
            controls.fail_read.store(true, Ordering::Release);
            let one = Height::new(1);
            match lookup {
                HeightLookup::Info => drop(run.mailbox().get_info(one).await),
                HeightLookup::Block => drop(run.mailbox().get_block(one).await),
                HeightLookup::Finalization => drop(run.mailbox().get_finalization(one).await),
            }
        });
    }

    /// A failed certificate read is fatal. It is not reported as a miss for the actor to retry.
    #[rstest::rstest]
    #[case::info(HeightLookup::Info)]
    #[case::finalization(HeightLookup::Finalization)]
    #[should_panic(expected = "failed to get finalization: injected read failure")]
    fn failed_certificate_lookup_panics(#[case] lookup: HeightLookup) {
        lookup_with_failed_read(lookup, true);
    }

    /// A failed block read is fatal. It is not reported as a miss for the actor to retry.
    #[test]
    #[should_panic(expected = "failed to get block: injected read failure")]
    fn failed_block_lookup_panics() {
        lookup_with_failed_read(HeightLookup::Block, false);
    }

    /// A coding marshal whose cache holds a verified block and its notarization.
    struct Cached {
        /// The running actor.
        marshal: Marshal<CodingHarness>,
        /// Holds the reads of the cache archives.
        reads: Gates,
        /// The schemes of the validators.
        schemes: Vec<S>,
        /// A chain of two blocks. The cache holds the first one.
        chain: [Finalized<CodingHarness>; 2],
        /// The notarization of the first block.
        proof: Notarization<S, <CodingHarness as TestHarness>::Commitment>,
    }

    impl Cached {
        /// Starts marshal with its cache behind read gates, verifies the first block of a chain
        /// and reports its notarization.
        async fn start(context: &mut deterministic::Context, prefix: &str) -> Self {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut *context, NAMESPACE, NUM_VALIDATORS);
            let chain = finalized_chain::<CodingHarness, 2>(&schemes);
            let (one, first) = &chain[0];
            let proof = CodingHarness::make_notarization(first.proposal.clone(), &schemes, QUORUM);
            let stores = context.child("stores");
            let (certificates, blocks) =
                <Prunable as Stores<CodingHarness>>::open(&stores, prefix).await;
            let config = actor_config::<CodingHarness>(
                prefix,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            );
            let reads = Gates::default();
            let delayed = DelayedReadContext {
                inner: context.child("delayed"),
                pending: reads.clone(),
            };
            let mut marshal = start_actor::<CodingHarness, _, _, _>(
                &delayed,
                certificates,
                blocks,
                config,
                Application::default(),
                None,
            )
            .await;
            assert!(marshal.mailbox.verified(first.round(), one.clone()).await);
            CodingHarness::report_notarization(&mut marshal.mailbox, proof.clone()).await;
            marshal.mailbox.get_processed().await.unwrap();
            Self {
                marshal,
                reads,
                schemes,
                chain,
                proof,
            }
        }
    }

    /// A failed read of a prepared peer request is fatal.
    #[test]
    #[should_panic(expected = "failed to get cached block")]
    fn failed_prepared_peer_read_panics() {
        runner().start(|mut context| async move {
            let Cached { marshal, chain, .. } =
                Cached::start(&mut context, "peer-read-failed").await;
            let [(_, first), _] = &chain;

            // Fail every blob read. The actor selects the record from memory, so the read of
            // the block is the next one.
            context.storage().set_read_rate(Some(probability!(1.0)));
            let _ = request(&marshal, handler::Key::Block(first.proposal.payload)).await;
        });
    }

    /// A read the runtime closes stops the actor without a panic and without a reply.
    #[test]
    fn interrupted_actor_read_stops_marshal() {
        runner().start(|mut context| async move {
            let Cached {
                marshal,
                reads,
                chain,
                ..
            } = Cached::start(&mut context, "actor-read-closed").await;
            let [(_, first), _] = &chain;

            // Hold the actor's read of the verified block, then close it as a stopping runtime
            // does.
            let closed = reads.arm();
            let mut lookup = pin!(marshal.mailbox.get_verified(first.round()));
            assert!(futures::poll!(&mut lookup).is_pending());
            closed.blocked.await.unwrap();
            drop(closed.release);

            // The actor ends without answering.
            assert!(lookup.await.is_none());
            marshal
                .handle
                .await
                .expect("marshal must stop without a panic");
        });
    }

    /// The proof and both block reads can wait on storage while Marshal persists another block.
    #[test]
    fn prepared_peer_reads_leave_the_writer_free() {
        runner().start(|mut context| async move {
            // Start with a verified block and its notarization in the cache.
            let Cached {
                mut marshal,
                reads,
                schemes,
                chain: [(one, first), (two, second)],
                proof,
            } = Cached::start(&mut context, "peer-reads").await;

            // Both reads of the pair must start before either one completes.
            let a = reads.arm();
            let b = reads.arm();
            let pair = request(
                &marshal,
                handler::Key::Notarized {
                    round: first.round(),
                },
            );
            a.blocked.await.unwrap();
            b.blocked.await.unwrap();

            // A separate request for the same block and a write must also make progress.
            let c = reads.arm();
            let key = handler::Key::Block(first.proposal.payload);
            let block = request(&marshal, key);
            c.blocked.await.unwrap();
            let other = CodingHarness::make_test_block(
                first.proposal.payload.block(),
                first.proposal.payload,
                Height::new(2),
                201,
                NUM_VALIDATORS as u16,
            );
            assert!(marshal.mailbox.verified(second.round(), other).await);
            c.release.send(()).unwrap();
            assert_eq!(block.await.unwrap(), one.encode());
            a.release.send(()).unwrap();
            b.release.send(()).unwrap();
            assert_eq!(pair.await.unwrap(), (proof, one.clone()).encode());

            // The right inner digest with a different coding root is a miss.
            let payload = first.proposal.payload;
            let wrong = (
                payload.block(),
                second.proposal.payload.root(),
                payload.context(),
                payload.config(),
            )
                .into();
            assert_ne!(payload, wrong);
            assert!(request(&marshal, handler::Key::Block(wrong)).await.is_err());

            // A read the runtime closes drops only this reply. The next request still succeeds.
            let closed = reads.arm();
            let response = request(&marshal, key);
            closed.blocked.await.unwrap();
            drop(closed.release);
            assert!(response.await.is_err());
            assert_eq!(request(&marshal, key).await.unwrap(), one.encode());

            // A second candidate wins this view. Resolve the proof's exact commitment.
            let round = second.round();
            assert!(marshal.mailbox.verified(round, two.clone()).await);
            let proof = CodingHarness::make_notarization(second.proposal, &schemes, QUORUM);
            CodingHarness::report_notarization(&mut marshal.mailbox, proof.clone()).await;
            let first_stored = marshal.mailbox.get_verified(round).await.unwrap();
            assert_ne!(first_stored.digest(), two.digest());
            let pair = request(&marshal, handler::Key::Notarized { round });
            assert_eq!(pair.await.unwrap(), (proof, two).encode());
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

    /// A miss or an interrupted read drops the reply to the peer.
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

            // A height neither store holds is dropped the same way.
            let before = run.reads();
            assert!(run.request(9).await.is_err());
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));

            // An interrupted read of the finalization drops the reply. The block was read.
            let before = run.reads();
            run.certificates.close_read.store(true, Ordering::Release);
            assert!(run.request(3).await.is_err());
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));

            // An interrupted read of the block drops the reply. The finalization was read.
            let before = run.reads();
            run.blocks.close_read.store(true, Ordering::Release);
            assert!(run.request(4).await.is_err());
            assert_eq!(run.reads(), (before.0 + 1, before.1 + 1));

            // A requester that leaves during the reads does not stop the reader task, which
            // keeps answering.
            run.certificates.read.close();
            let response = run.request(4);
            while run.certificates.read.held() != 1 {
                reschedule().await;
            }
            drop(response);
            run.certificates.read.open();
            assert_eq!(run.request(4).await.ok(), Some(run.response(4)));
        });
    }

    /// A failed read while serving a peer is fatal, whichever store fails and even when the
    /// other store misses. Height one has both records, height two has no finalization and
    /// height nine has no block.
    #[rstest::rstest]
    #[case::certificate(1, true)]
    #[case::block(1, false)]
    #[case::block_beside_a_missing_certificate(2, false)]
    #[case::certificate_beside_a_missing_block(9, true)]
    #[should_panic(expected = "injected read failure")]
    fn failed_peer_read_panics(#[case] height: u64, #[case] certificate: bool) {
        runner().start(|mut context| async move {
            let run = Run::<4>::seeded(
                &mut context,
                "reader-serve-failed",
                4,
                &[2],
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(4).await;
            let controls = if certificate {
                &run.certificates
            } else {
                &run.blocks
            };
            controls.fail_read.store(true, Ordering::Release);
            let _ = run.request(height).await;
        });
    }

    /// A failed block read is fatal as soon as it returns, while the read of the finalization is
    /// still held.
    #[test]
    #[should_panic(expected = "failed to get block: injected read failure")]
    fn failed_peer_read_does_not_wait_for_the_other_store() {
        runner().start(|mut context| async move {
            let run = Run::<1>::start(
                &mut context,
                "reader-serve-failed-held",
                1,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(1).await;

            // The certificate read is held until the test ends and the block read fails at once.
            run.certificates.read.close();
            run.blocks.fail_read.store(true, Ordering::Release);
            let _ = run.request(1).await;
        });
    }

    /// A floor below the processed height stops diverting lookups once discarded.
    #[test]
    fn lookups_return_to_the_readers_after_a_discarded_floor() {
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
            run.processed(10).await;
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

            // The finalization of processed block 10 advances the cutoff past the pending floor.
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

    /// Check both views when the caller wakes. Another worker could resume it immediately.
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

    /// Cancelling the actor must close both store views before waking callers with queued or
    /// in-flight requests. A new lookup during recovery must miss the old views.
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

            // An outstanding floor sends every local height lookup to the actor.
            assert!(
                run.mailbox()
                    .reader()
                    .enqueue(Message::FloorStarted)
                    .accepted()
            );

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
                assert!(
                    request.await,
                    "a cancelled actor must leave the request unanswered"
                );
                assert!(
                    probe.closed.load(Ordering::Acquire),
                    "store views must close before the caller wakes"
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
                "store views must close before the subscriber wakes"
            );
        });
    }

    /// Stopping the actor cancels a stalled lookup and releases both stores' readers.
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
            let mailbox = &run.marshal.mailbox;
            let mut lookup = pin!(mailbox.get_block(Height::new(1)));
            assert!(futures::poll!(&mut lookup).is_pending());
            while run.blocks.read.held() == 0 {
                reschedule().await;
            }

            // Only dropping the reader task can release the lookup while the gate is shut.
            run.marshal.handle.abort();
            let _ = run.marshal.handle.await;
            assert!(lookup.await.is_none());
            assert_eq!(run.certificates.readers.load(Ordering::Acquire), 0);
            assert_eq!(run.blocks.readers.load(Ordering::Acquire), 0);

            // The mailbox answers nothing.
            let one = Height::new(1);
            assert!(mailbox.get_block(one).await.is_none());
            assert!(mailbox.get_info(one).await.is_none());
            assert!(mailbox.get_finalization(one).await.is_none());

            // The stores can be opened again and still hold the chain.
            let reopened = context.child("reopened");
            let (certificates, blocks) = <Prunable as Stores<H>>::open(&reopened, PREFIX).await;
            for (block, _) in &run.chain {
                assert!(has_block(&blocks, H::height(block)).await);
            }
            assert_eq!(certificates.last_index(), Some(Height::new(3)));
        });
    }
}
