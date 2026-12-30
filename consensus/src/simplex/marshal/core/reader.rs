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
//!     v   the reader deferred to the actor                 | requests
//!  +-------+                                               |
//!  | actor | ----------------------------------------------+
//!  +-------+ --> stores (the only writer)
//! ```
//!
//! # Lookups
//!
//! The reader sends `None` on a miss or a pending floor. The mailbox then enqueues the lookup
//! behind the caller's earlier messages. The actor can drop an overflowed lookup below a queued
//! prune. A dropped reader reply ends the lookup without retrying it.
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
//! limit, even during a floor update. A miss lets the peer retry.
//!
//! # Cancellation
//!
//! The reader skips work if the caller has already left. Once a read starts, it can finish even if
//! the caller leaves. When the actor exits, the runtime cancels the reader task. It drops the reads
//! in flight before releasing the store readers.

use super::{
    Variant,
    durability::{Interrupted, storage_error},
};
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
    ContextCell, Handle, Spawner, spawn_cell, telemetry::traces::TracedExt as _,
};
use commonware_storage::Error as StorageError;
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    futures::Pool,
};
use futures::{future::BoxFuture, try_join};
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
        /// Send the hit or defer to the actor with `None`.
        response: oneshot::Sender<Option<(Height, <V::Block as Digestible>::Digest)>>,
    },
    /// A request for the finalized block at a height.
    GetBlock {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// Send the hit or defer to the actor with `None`.
        response: oneshot::Sender<Option<V::Block>>,
    },
    /// A request for the finalization at a height.
    GetFinalization {
        /// The span carried with this request.
        span: Span,
        /// The height to look up.
        height: Height,
        /// Send the hit or defer to the actor with `None`.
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
        /// Reads the selected records and encodes a matching reply.
        read: BoxFuture<'static, Result<Option<Bytes>, Interrupted>>,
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

/// Store views shared by the reads in flight.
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
    E: Spawner,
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
    E: Spawner,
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

    /// Stop on interruption, context shutdown or mailbox closure.
    ///
    /// Every read is its own future, so reads overlap and no admission waits for a read.
    async fn run(mut self) {
        // Only the actor can answer local lookups while a floor is pending.
        let mut pending_floors = 0u64;

        // Lookups and peer requests in flight.
        let mut reads = Pool::default();

        let readers = &self.readers;
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping reader");
            },
            // Take completed reads before the next message is admitted. No read is waited for.
            Ok(()) = reads.next_completed() else break => {},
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
        reads: &mut Pool<'a, Result<(), Interrupted>>,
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
                reads.push(serve(response, self.finalized::<V>(height)).instrument(span));
            }

            Message::ServePrepared {
                span,
                read,
                response,
            } => {
                let span = debug_span!(parent: &span, "marshal.reader.serve");
                reads.push(serve(response, read).instrument(span));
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

    /// Reads the finalization at `height`. On a miss, the actor may still have it cached by digest.
    async fn get_finalization(
        &self,
        height: Height,
    ) -> Result<Option<Finalization<C::Verifier, C::Commitment>>, Interrupted> {
        self.finalizations
            .get(height)
            .await
            .map_err(|err| storage_error("failed to read finalization", err))
    }

    /// Reads the finalized block at `height` in its stored form. [Self::finalized] restores
    /// it with the digest from the finalization.
    async fn stored_block(&self, height: Height) -> Result<Option<B::Block>, Interrupted> {
        self.blocks
            .get(height)
            .await
            .map_err(|err| storage_error("failed to read finalized block", err))
    }

    /// Reads and restores the finalized block at `height` without a known digest.
    async fn get_block<V>(&self, height: Height) -> Result<Option<V::Block>, Interrupted>
    where
        V: Variant<StoredBlock = B::Block>,
    {
        let Some(stored) = self.stored_block(height).await? else {
            return Ok(None);
        };
        Ok(Some(V::restore_across(stored, &self.strategy).await))
    }

    /// Reads the height and digest from the finalization. Only a confirmed miss permits
    /// falling back to the block.
    async fn get_info<V>(
        &self,
        height: Height,
    ) -> Result<Option<(Height, <V::Block as Digestible>::Digest)>, Interrupted>
    where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        if let Some(finalization) = self.get_finalization(height).await? {
            return Ok(Some((
                height,
                V::commitment_to_inner(finalization.proposal.payload),
            )));
        }

        // A block repaired from a later finalization may have no certificate of its own.
        Ok(self
            .get_block::<V>(height)
            .await?
            .map(|block| (block.height(), block.digest())))
    }

    /// A finalized reply needs both records. A miss must not hide a failure in the other read.
    async fn finalized<V>(&self, height: Height) -> Result<Option<Bytes>, Interrupted>
    where
        V: Variant<Commitment = C::Commitment, StoredBlock = B::Block>,
    {
        let (Some(finalization), Some(stored)) =
            try_join!(self.get_finalization(height), self.stored_block(height))?
        else {
            return Ok(None);
        };

        // The block is stored under the digest its finalization commits to.
        let digest = V::commitment_to_inner(finalization.proposal.payload);
        let block = V::restore(stored, digest);
        Ok(Some((finalization, V::into_shared(block)).encode()))
    }
}

/// A prepared read can span stores with different error types. Map their
/// interruptions to the single error the reader loop handles.
pub(super) fn prepared<T>(read: Result<T, impl StorageError>) -> Result<T, Interrupted> {
    read.map_err(|err| storage_error("prepared peer read failed", err))
}

/// A pending floor and a miss both defer to the actor. Interruption drops the reply.
async fn answer<T>(
    defer: bool,
    response: oneshot::Sender<Option<T>>,
    read: impl Future<Output = Result<Option<T>, Interrupted>>,
) -> Result<(), Interrupted> {
    if !response.is_closed() {
        response.send_lossy(if defer { None } else { read.await? });
    }
    Ok(())
}

/// Skip reads for closed channels. On a miss, drop the peer reply without asking the actor.
async fn serve(
    response: oneshot::Sender<Bytes>,
    read: impl Future<Output = Result<Option<Bytes>, Interrupted>>,
) -> Result<(), Interrupted> {
    if !response.is_closed()
        && let Some(bytes) = read.await?
    {
        response.send_lossy(bytes);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Message;
    use crate::{
        History, Reporter as _,
        simplex::{
            marshal::{
                Identifier, Start,
                blocks::Error as BlocksError,
                core::{Mailbox, Processed},
                mocks::{
                    application::Application,
                    block::encode_block,
                    harness::{
                        ActorConfig, B, CodingHarness, Finalized, HeldBlocks, Immutable, Marshal,
                        NAMESPACE, NUM_VALIDATORS, Prunable, QUORUM, S, StandardHarness, Stores,
                        TestHarness, V, actor_config, finalized_chain, finalized_response,
                        has_block, seed_cache, seed_stores, start_actor,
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
    use commonware_codec::Encode as _;
    use commonware_cryptography::{
        Digestible as _,
        certificate::{ConstantProvider, mocks::Fixture},
    };
    use commonware_macros::select;
    use commonware_runtime::{
        Clock as _, Runner as _, Supervisor as _, deterministic,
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

            // A peer can still ask for a height below the published prune boundary.
            assert!(run.request(19).await.is_err());
            assert_eq!(run.request(20).await.unwrap(), run.response(20));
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

    /// Only the actor has the missing certificate in its cache.
    #[test]
    fn missed_lookups_fall_back_to_the_actor() {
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

            // The certificate reader misses height two, and the actor answers from its cache.
            let before = run.reads();
            assert_eq!(
                mailbox.get_finalization(Height::new(2)).await.as_ref(),
                Some(&two.1)
            );
            assert_eq!(run.reads(), (before.0 + 1, before.1));

            // A height neither store holds misses in both places.
            assert!(mailbox.get_block(Height::new(9)).await.is_none());
            assert!(mailbox.get_info(Height::new(9)).await.is_none());
            assert!(mailbox.get_finalization(Height::new(9)).await.is_none());
        });
    }

    #[derive(Debug, Clone, Copy)]
    enum Lookup {
        Info,
        Block,
        Finalization,
    }

    #[rstest::rstest]
    #[case::closed_info(Lookup::Info, false)]
    #[case::closed_block(Lookup::Block, false)]
    #[case::closed_finalization(Lookup::Finalization, false)]
    #[should_panic(expected = "failed to read finalization: injected read failure")]
    #[case::info(Lookup::Info, true)]
    #[should_panic(expected = "failed to read finalized block: injected read failure")]
    #[case::block(Lookup::Block, true)]
    #[should_panic(expected = "failed to read finalization: injected read failure")]
    #[case::finalization(Lookup::Finalization, true)]
    fn interrupted_local_read(#[case] lookup: Lookup, #[case] fail: bool) {
        runner().start(|mut context| async move {
            // Both stores hold height one. A retry through the actor would succeed.
            let run = Run::<1>::start(
                &mut context,
                "reader-local",
                1,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(1).await;
            let controls = match lookup {
                Lookup::Info | Lookup::Finalization => &run.certificates,
                Lookup::Block => &run.blocks,
            };
            if fail {
                controls.fail_read.store(true, Ordering::Release);
            } else {
                controls.close_read.store(true, Ordering::Release);
            }

            // An interrupted lookup must leave both the block and the actor's copy unused.
            let one = Height::new(1);
            let mailbox = run.mailbox();
            match lookup {
                Lookup::Info => assert!(mailbox.get_info(one).await.is_none()),
                Lookup::Block => assert!(mailbox.try_get_block(one).await.is_err()),
                Lookup::Finalization => assert!(mailbox.get_finalization(one).await.is_none()),
            }
            assert_eq!(controls.readers.load(Ordering::Acquire), 0);
        });
    }

    /// The actor must stop on shutdown even after selecting a block read or a sync.
    #[rstest::rstest]
    #[case::canonical(false)]
    #[should_panic(expected = "injected read failure")]
    #[case::fault(true)]
    fn interrupted_actor_block_read(#[case] fail: bool, #[values(false, true)] exact: bool) {
        runner().start(|mut context| async move {
            let run = Run::<1>::start(
                &mut context,
                "actor-block-read",
                0,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(0).await;

            // Only the actor looks up the body for either request.
            if fail {
                run.blocks.fail_read.store(true, Ordering::Release);
            } else {
                run.blocks.close_read.store(true, Ordering::Release);
            }
            let reply = if exact {
                run.mailbox().acquire(H::digest(&run.chain[0].0))
            } else {
                run.mailbox().finalized(Height::new(1))
            };
            run.marshal.handle.await.unwrap();
            assert!(reply.await.is_err());
            assert!(!run.blocks.close_read.load(Ordering::Acquire));
        });
    }

    /// Closing the last caller while the archive is busy must not start peer work.
    #[rstest::rstest]
    fn canceled_lookup_skips_peer_fetch(
        #[values(false, true)] speculative: bool,
        #[values(false, true)] canceled: bool,
    ) {
        runner().start(|mut context| async move {
            // The actor accepts a request and then stalls in local storage.
            let run = Run::<1>::start(
                &mut context,
                "lookup-demand",
                0,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(0).await;
            run.blocks.block_lookup.close();
            let digest = H::digest(&run.chain[0].0);
            let mailbox = run.mailbox();
            let before = run.buffer.lookups.load(Ordering::Relaxed);
            let mut acquire = (!speculative).then(|| mailbox.acquire(digest));
            let mut lease = speculative.then(|| mailbox.prefetch(Arc::from([digest]), 0..1));
            while run.blocks.block_lookup.held() == 0 {
                reschedule().await;
            }

            // Cancellation precedes the miss. Even an immediately canceled fetch is observable.
            if canceled {
                drop(acquire.take());
                drop(lease.take());
            }
            run.blocks.block_lookup.open();
            let _ = mailbox.get_processed().await;
            assert_eq!(run.marshal.resolver.fetches().len(), usize::from(!canceled));
            if speculative {
                assert_eq!(
                    run.buffer.lookups.load(Ordering::Relaxed) - before,
                    usize::from(!canceled)
                );
            }
        });
    }

    /// A cache hit can finish after the last owner of the batch has left.
    #[test]
    fn canceled_prefetch_skips_later_lookups_after_a_hit() {
        runner().start(|mut context| async move {
            let run = Run::<2>::start(
                &mut context,
                "prefetch-batch",
                1,
                Application::default(),
                |config, _, _, _| config.max_repair = NZUsize!(2),
            )
            .await;
            run.processed(1).await;

            // Only the first block is stored. Cancel the lease during that lookup.
            let gate = &run.blocks.block_lookup;
            gate.close();
            let digests = run.chain.each_ref().map(|(block, _)| H::digest(block));
            let lease = run.mailbox().prefetch(Arc::from(digests), 0..2);
            while gate.held() == 0 {
                reschedule().await;
            }
            drop(lease);
            gate.open();
            gate.close();

            // Block any later lookup so it cannot hide behind an immediate miss.
            select! {
                value = run.mailbox().get_processed() => {
                    assert_eq!(value, Some(Processed::Block(Height::new(1))));
                },
                _ = async {
                    while gate.held() == 0 {
                        reschedule().await;
                    }
                } => panic!("started a second lookup after cancellation"),
            }
        });
    }

    /// A closed worker can reject submission before it returns a sync handle.
    #[test]
    fn interrupted_finalized_sync_submission_stops_delivery() {
        runner().start(|mut context| async move {
            let application = Application::default();
            let run = Run::<1>::start(
                &mut context,
                "sync-submission",
                0,
                application.clone(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(0).await;

            // Reject the sync that would release the new block for dispatch.
            run.blocks.close_sync.store(true, Ordering::Release);
            run.finalize(1);
            run.marshal.handle.await.unwrap();
            assert!(!run.blocks.close_sync.load(Ordering::Acquire));
            assert!(!application.blocks().contains_key(&Height::new(1)));
        });
    }

    /// A store can close during a requested prune or while installing a floor.
    #[rstest::rstest]
    fn interrupted_archive_prune_stops_quietly(
        #[values(true, false)] floor: bool,
        #[values(true, false)] blocks: bool,
    ) {
        runner().start(|mut context| async move {
            // Keep block 3 above the processed height only for the floor case.
            let app = if floor {
                Application::manual_ack()
            } else {
                Application::default()
            };
            let run = Run::<3>::start(&mut context, "close-prune", 3, app, |_, _, _, _| {}).await;
            if !floor {
                run.processed(3).await;
            }

            // The actor must exit on the store's error without another command.
            let controls = if blocks {
                &run.blocks
            } else {
                &run.certificates
            };
            controls.close_prune.store(true, Ordering::Release);
            if floor {
                run.mailbox().set_floor(run.chain[2].1.clone());
            } else {
                run.mailbox().prune(Height::new(2));
            }
            run.marshal.handle.await.unwrap();
            assert!(!controls.close_prune.load(Ordering::Acquire));
        });
    }

    /// An interrupted finality sample cannot authorize a new link from a held parent.
    #[test]
    fn interrupted_sample_stops_held_parent_walk() {
        runner().start(|mut context| async move {
            let run = Run::<2>::start(
                &mut context,
                "held-parent-read",
                0,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(0).await;
            let parent = run.chain[1].0.clone();
            let ancestry = run.mailbox().ancestry(parent, History::suffix([]));

            // Only a confirmed miss can let the walk follow the held block.
            run.certificates.close_read.store(true, Ordering::Release);
            let height = Height::new(1);
            assert_eq!(
                ancestry.blocks.resolve_digest(height).await,
                Err(BlocksError::Unavailable)
            );
            assert_eq!(ancestry.blocks.digest(height), None);
            assert!(!run.certificates.close_read.load(Ordering::Acquire));
        });
    }

    #[rstest::rstest]
    #[case::closed(false)]
    #[should_panic(expected = "failed to check finalized block: injected read failure")]
    #[case::failed(true)]
    fn interrupted_prefetch_presence_check(#[case] fail: bool) {
        runner().start(|mut context| async move {
            // Only the speculative lookup can consume the injected error.
            let run = Run::<1>::start(
                &mut context,
                "prefetch-read",
                0,
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(0).await;
            if fail {
                run.blocks.fail_read.store(true, Ordering::Release);
            } else {
                run.blocks.close_read.store(true, Ordering::Release);
            }

            // A closed worker stops Marshal and releases the lease.
            let digest = H::digest(&run.chain[0].0);
            let lease = run.mailbox().prefetch(Arc::from([digest]), 0..1);
            run.marshal.handle.await.unwrap();
            assert!(lease.await.is_err());
            assert!(!run.blocks.close_read.load(Ordering::Acquire));
        });
    }

    #[derive(Clone, Copy, Debug)]
    enum Prepared {
        Cached,
        Finalized,
        Notarized,
    }

    /// The proof and both block reads can wait on storage while Marshal persists another block.
    #[rstest::rstest]
    #[case::closed(false)]
    #[should_panic(
        expected = "prepared peer read failed: journal error: runtime error: io error: injected storage fault"
    )]
    #[case::failed(true)]
    fn prepared_peer_reads_leave_the_writer_free(
        #[case] fail: bool,
        #[values(Prepared::Cached, Prepared::Finalized, Prepared::Notarized)] target: Prepared,
    ) {
        runner().start(|mut context| async move {
            // Start with a verified block and its notarization in the cache.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let [(one, first), (two, second)] = finalized_chain::<CodingHarness, 2>(&schemes);
            let proof = CodingHarness::make_notarization(first.proposal.clone(), &schemes, QUORUM);
            let prefix = "peer-reads";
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
            let stores = delayed.child("stores");
            let (certificates, blocks) =
                <Prunable as Stores<CodingHarness, _>>::open(&stores, prefix).await;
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

            // A second candidate wins this view. Resolve the proof's exact commitment.
            let round = second.round();
            assert!(marshal.mailbox.verified(round, two.clone()).await);
            let proof = CodingHarness::make_notarization(second.proposal, &schemes, QUORUM);
            CodingHarness::report_notarization(&mut marshal.mailbox, proof.clone()).await;
            let first_stored = marshal.mailbox.get_verified(round).await.unwrap();
            assert_ne!(first_stored.digest(), two.digest());
            let pair = request(&marshal, handler::Key::Notarized { round });
            assert_eq!(pair.await.unwrap(), (proof, two).encode());

            // Genesis lives only in the finalized archive. Block one and its proof are cached.
            let key = match target {
                Prepared::Cached => key,
                Prepared::Finalized => handler::Key::Block(CodingHarness::commitment(
                    &CodingHarness::genesis_block(NUM_VALIDATORS as u16),
                )),
                Prepared::Notarized => handler::Key::Notarized {
                    round: first.round(),
                },
            };

            // Interrupt the selected read or fail the underlying I/O.
            let failure = reads.arm();
            let response = request(&marshal, key);
            failure.blocked.await.unwrap();
            if fail {
                context.storage().set_read_rate(Some(probability!(1.0)));
                failure.release.send(()).unwrap();
            } else {
                drop(failure.release);
            }
            assert!(response.await.is_err());
            assert!(
                !marshal
                    .mailbox
                    .reader()
                    .enqueue(Message::FloorStarted)
                    .accepted()
            );
        });
    }

    /// The immutable finalized store cannot prepare reads by digest. A warm cache can.
    #[rstest::rstest]
    fn immutable_store_keeps_notarized_reads_parallel(#[values(false, true)] shared_prefix: bool) {
        runner().start(|mut context| async move {
            // Start with a verified block and its notarization in the cache.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let [(one, first), (two, second), (three, third)] =
                finalized_chain::<CodingHarness, 3>(&schemes);
            let proof = CodingHarness::make_notarization(first.proposal.clone(), &schemes, QUORUM);
            let prefix = "immutable-pair";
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
            let stores = context.child("stores");
            let (certificates, blocks) =
                <Immutable as Stores<CodingHarness>>::open(&stores, prefix).await;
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

            // The archive indexes the first two bytes of each digest.
            let mut key = one.digest();
            key.0[if shared_prefix { 2 } else { 0 }] ^= 1;
            let other = encode_block(three.inner().clone().with_digest(key), three.config());
            assert!(marshal.mailbox.verified(third.round(), other).await);
            CodingHarness::report_notarization(&mut marshal.mailbox, proof.clone()).await;
            marshal.mailbox.get_processed().await.unwrap();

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
            select! {
                result = b.blocked => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => panic!("the second read never started"),
            }

            // The writer remains available while the reader holds both requests.
            assert!(marshal.mailbox.verified(second.round(), two).await);
            a.release.send(()).unwrap();
            b.release.send(()).unwrap();
            assert_eq!(pair.await.unwrap(), (proof, one).encode());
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

    #[rstest::rstest]
    #[case::closed_certificate(true, 1, false)]
    #[case::closed_block(false, 1, false)]
    #[should_panic(expected = "failed to read finalization: injected read failure")]
    #[case::certificate(true, 1, true)]
    #[should_panic(expected = "failed to read finalized block: injected read failure")]
    #[case::block(false, 1, true)]
    #[should_panic(expected = "failed to read finalized block: injected read failure")]
    #[case::missing_certificate(false, 2, true)]
    fn interrupted_peer_read(
        #[case] certificate: bool,
        #[case] height: u64,
        #[case] fail: bool,
        #[values(false, true)] stalled: bool,
    ) {
        runner().start(|mut context| async move {
            // Only the actor's cache has the certificate for block two.
            let run = Run::<3>::seeded(
                &mut context,
                "reader-failed-peer",
                3,
                &[2],
                Application::default(),
                |_, _, _, _| {},
            )
            .await;
            run.processed(3).await;

            // Start both reads before choosing which one fails.
            run.close(|controls| &controls.read);
            let response = run.request(height);
            run.held(|controls| &controls.read).await;

            // A pending sibling must not delay either exit.
            let (failed, other) = if certificate {
                (&run.certificates, &run.blocks)
            } else {
                (&run.blocks, &run.certificates)
            };
            if fail {
                failed.fail_read.store(true, Ordering::Release);
            } else {
                failed.close_read.store(true, Ordering::Release);
            }
            if !stalled {
                other.read.open();
            }
            failed.read.open();
            assert!(response.await.is_err());
            assert_eq!(failed.readers.load(Ordering::Acquire), 0);

            // The runtime is still live, but Marshal can no longer serve finalized heights.
            context
                .timeout(Duration::from_secs(1), run.marshal.handle)
                .await
                .expect("Marshal kept running after its reader stopped")
                .unwrap();
        });
    }

    /// Drop a peer request when either record is absent or the requester leaves.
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

    /// A later finalization can release a pending floor without its anchor.
    /// Height lookups must return to the readers when it does.
    #[test]
    fn lookups_return_to_the_readers_after_a_waiting_floor_is_covered() {
        runner().start(|mut context| async move {
            // Keep a readable block at 1 and start from a local anchor at 10.
            // Marshal has no evidence of the height of the requested floor at 5.
            let application = Application::manual_ack();
            let run = Run::<11>::start(
                &mut context,
                "reader-floor-covered",
                1,
                application.clone(),
                |config, chain, _, _| config.start = Start::Anchor(chain[9].0.clone()),
            )
            .await;
            run.mailbox().set_floor(run.chain[4].1.clone());
            let mut settled = pin!(run.mailbox().wait_for_floor());
            assert!(futures::poll!(&mut settled).is_pending());
            run.mailbox().set_floor(run.chain[5].1.clone());
            run.mailbox().set_floor(run.chain[3].1.clone());
            run.processed(10).await;

            // The replacement at 6 still waits after the older request at 4 is discarded.
            assert!(futures::poll!(&mut settled).is_pending());
            let before = run.reads();
            run.assert_stored(1).await;
            assert_eq!(run.reads(), before);

            // The successor proves the missing floor is stale and releases the readers.
            run.finalize(11);
            let floor = settled
                .await
                .expect("the successor must settle the replacement");
            assert!(floor.cutoff().covers(run.chain[5].1.round()));
            assert_eq!(application.acknowledged().await, Height::new(11));
            assert_read(&run, 1).await;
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
        Subscribe,
        Acquire,
    }

    /// Cancelling the actor must close both store views before waking callers with queued or
    /// in-flight requests. A new lookup during recovery must miss the old views.
    #[rstest::rstest]
    #[case::anchor(HeldRequest::Anchor)]
    #[case::info(HeldRequest::Info)]
    #[case::block(HeldRequest::Block)]
    #[case::finalization(HeldRequest::Finalization)]
    #[case::subscribe(HeldRequest::Subscribe)]
    #[case::acquire(HeldRequest::Acquire)]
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
                    HeldRequest::Subscribe => {
                        let block = mailbox.subscribe(digest);
                        Box::pin(async move { block.await.is_err() })
                    }
                    HeldRequest::Acquire => {
                        let block = mailbox.acquire(digest);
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
            let mut subscription = run.mailbox().subscribe(H::digest(&run.chain[1].0));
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
