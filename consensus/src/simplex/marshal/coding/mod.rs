//! Ordered delivery of erasure-coded blocks.
//!
//! # Overview
//!
//! The coding marshal couples the consensus pipeline with erasure-coded block broadcast.
//! Blocks are produced by an application, encoded into [`types::Shard`]s, fanned out to peers, and
//! later reconstructed when a notarization or finalization proves that the data is needed.
//! Compared to [`super::standard`], this variant makes more efficient usage of the network's bandwidth
//! by spreading the load of block dissemination across all participants.
//!
//! # Components
//!
//! - [`super::core::Actor`]: The unified marshal actor that orders finalized blocks,
//!   handles acknowledgements from the application, and requests repairs when gaps are detected.
//!   Used with [`Coding`] as the variant type parameter.
//! - [`super::core::Mailbox`]: Accepts requests from other local subsystems and forwards
//!   them to the actor. Used with [`Coding`] as the variant type parameter.
//! - [`shards::Engine`]: Broadcasts shards, verifies locally held fragments, and reconstructs
//!   entire [`types::CodedBlock`]s on demand.
//! - [`super::resolver`]: Issues outbound fetches to remote peers when marshal is missing
//!   a block, notarization, or finalization referenced by consensus.
//! - [`types`]: Defines commitments, distribution shards, and helper builders used across the
//!   module.
//! - [`Marshaled`]: Wraps an [`crate::Application`] implementation so it automatically enforces
//!   epoch boundaries and performs erasure encoding before a proposal leaves the application.
//!
//! # Data Flow
//!
//! 1. The application produces a block through [`Marshaled`], which encodes the payload and
//!    obtains a [`crate::types::coding::Commitment`] describing the shard layout.
//! 2. The proposer sends each other participant its assigned shard via [`shards::Engine`].
//!    Each participant verifies its shard and relays it to every peer except the sender.
//! 3. The actor ingests notarizations/finalizations from `simplex`, pulls reconstructed blocks
//!    from the shard engine or backfills them through [`super::resolver`], and durably
//!    persists the ordered data.
//! 4. The actor reports finalized blocks to the node's [`crate::Reporter`] at-least-once and
//!    drives repair loops whenever notarizations reference yet-to-be-delivered payloads.
//!
//! # Storage and Repair
//!
//! Notarized data and certificates live in prunable archives managed internally, while finalized
//! blocks are migrated into immutable archives. Any gaps are filled by asking peers for specific
//! commitments through the resolver pipeline. The shard engine keeps only ephemeral, in-memory
//! caches. Its commitment records are bounded by a window that evicts records with the lowest
//! rounds first. A proposer that restarts without the notarized block can fetch it by
//! commitment from a peer that holds the block.
//!
//! # Message Sizes
//!
//! ```text
//! Backfill block, in a block or notarized backfill response:
//!
//! +---------------------------------------------------------+-------------------+
//! | application block (up to the application block bound)   | coding config (4) |
//! +---------------------------------------------------------+-------------------+
//! ```
//!
//! Backfill fetches whole blocks while the buffer sends shards, so the network that carries
//! backfill must admit a complete block in one response.
//!
//! # When to Use
//!
//! Choose this module when the consensus deployment wants erasure-coded dissemination with the
//! same ordering guarantees provided by [`super::standard`]. The API is a breaking change from
//! the standard marshal: applications must adapt to the coding-specific variant type and buffer
//! implementation required by this module.

pub mod shards;
pub mod types;
pub(crate) mod validation;

mod variant;
pub use variant::Coding;

mod marshaled;
pub use marshaled::{Marshaled, MarshaledConfig};

#[cfg(test)]
mod tests {
    use crate::{
        Automaton, Block, CertifiableAutomaton, CertifiableBlock, Handoff, Heightable, History,
        Relay, Reporter,
        simplex::{
            Plan,
            marshal::{
                Identifier,
                blocks::{Ancestry, Blocks},
                coding::{
                    Coding, Marshaled, MarshaledConfig, shards,
                    types::{
                        CodedBlock, Shard, StoredCodedBlock, coding_config_for_participants,
                        hash_context,
                    },
                },
                config::{Config, Start},
                core::{self, Processed, durability::Durable as _},
                mocks::{
                    application::Application,
                    block::{encode_block, ready},
                    harness::{
                        self, BLOCKS_PER_EPOCH, CodingB, CodingCtx, CodingHarness, D,
                        EmptyProvider, K, LINK, NAMESPACE, NUM_VALIDATORS, Prunable, QUORUM, S,
                        Stores, TEST_QUOTA, TestHarness, UNRELIABLE_LINK, Unheld, V,
                        answer_parent_request, default_leader, genesis_commitment, held_marshal,
                        make_coding_block, opened_cache_epochs, proposed_without_marshal,
                        setup_network_links, setup_network_with_participants, take_proposed,
                    },
                    store::{Op, Recording},
                    strategy::GatedStrategy,
                    verifying::{
                        GatedVerifyingApp, MockVerifyingApp, RecordingVerifyingApp, Verification,
                        WalkingVerifyingApp,
                    },
                },
                resolver::handler,
            },
            scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
            types::{Activity, CertificateActivity, Finalization, Proposal},
        },
        types::{Epoch, Epocher, FixedEpocher, Height, Round, View, ViewDelta, coding::Commitment},
    };
    use bytes::Bytes;
    use commonware_actor::{Feedback, mailbox};
    use commonware_codec::{DecodeExt as _, Encode, FixedSize};
    use commonware_coding::{Config as CodingConfig, ReedSolomon, Scheme as _};
    use commonware_cryptography::{
        Committable, Digestible, Hasher,
        certificate::{ConstantProvider, Membership, Provider, Roster as _, mocks::Fixture},
        sha256::Sha256,
    };
    use commonware_macros::{select, test_group, test_traced};
    use commonware_p2p::{Receiver as _, Recipients, Sender as _};
    use commonware_parallel::Sequential;
    use commonware_resolver::{Delivery, Fetch, Outcome, Resolution, Resolver, TargetedResolver};
    use commonware_runtime::{
        Clock, Metrics, Runner, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{
            DelayedSyncContext, PendingSyncs, drive_pending_syncs, next_pending_sync,
            release_next_pending_syncs,
        },
        telemetry::metrics::{has_metric_value, metric_samples},
        utils::reschedule,
    };
    use commonware_storage::archive::{Archive as _, Identifier as ArchiveID, immutable};
    use commonware_utils::{
        NZU8, NZU16, NZU32, NZU64, NZUsize,
        channel::oneshot::{self, error::TryRecvError},
        sync::Mutex,
        vec::NonEmptyVec,
    };
    use futures::{FutureExt as _, StreamExt as _};
    use rstest::rstest;
    use std::{sync::Arc, time::Duration};

    type TestCodingVariant = Coding<CodingB, ReedSolomon<Sha256>, Sha256, K>;
    type TestCodedBlock = CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>;
    type TestCommitment = Commitment<CodingB, ReedSolomon<Sha256>, Sha256>;
    type TestShard = Shard<CodingB, ReedSolomon<Sha256>, Sha256>;
    type CodingSendRecord = (Round, Arc<TestCodedBlock>, Recipients<K>);

    // Smallest valid coding config used to build trusted genesis commitments.
    const GENESIS_CODING_CONFIG: CodingConfig = CodingConfig {
        minimum_shards: NZU16!(1),
        extra_shards: NZU16!(1),
    };

    /// A coding buffer that serves inserted blocks and records subscriptions without resolving
    /// them.
    #[derive(Clone, Default)]
    struct RecordingCodingBuffer {
        blocks: Arc<Mutex<Vec<Arc<TestCodedBlock>>>>,
        evict_on_next_hit: Arc<Mutex<bool>>,
        commitment_subscriptions: Arc<Mutex<Vec<oneshot::Sender<Arc<TestCodedBlock>>>>>,
        sends: Arc<Mutex<Vec<CodingSendRecord>>>,
    }

    impl RecordingCodingBuffer {
        fn insert_transient(&self, block: TestCodedBlock) {
            self.blocks.lock().push(Arc::new(block));
            *self.evict_on_next_hit.lock() = true;
        }

        fn contains(&self, commitment: TestCommitment) -> bool {
            self.blocks
                .lock()
                .iter()
                .any(|block| block.commitment() == commitment)
        }

        fn commitment_subscription_count(&self) -> usize {
            self.commitment_subscriptions.lock().len()
        }
    }

    impl core::Buffer<TestCodingVariant> for RecordingCodingBuffer {
        type Name = K;

        async fn find_by_digest(&self, _digest: D) -> Option<Arc<TestCodedBlock>> {
            None
        }

        async fn find_by_commitment(
            &self,
            commitment: TestCommitment,
        ) -> Option<Arc<TestCodedBlock>> {
            let mut blocks = self.blocks.lock();
            let index = blocks
                .iter()
                .position(|block| block.commitment() == commitment)?;
            if std::mem::take(&mut *self.evict_on_next_hit.lock()) {
                return Some(blocks.remove(index));
            }
            Some(Arc::clone(&blocks[index]))
        }

        fn subscribe_by_commitment(
            &self,
            _commitment: TestCommitment,
        ) -> Option<oneshot::Receiver<Arc<TestCodedBlock>>> {
            let (sender, receiver) = oneshot::channel();
            self.commitment_subscriptions.lock().push(sender);
            Some(receiver)
        }

        fn send(&self, round: Round, block: Arc<TestCodedBlock>, recipients: Recipients<K>) {
            self.sends.lock().push((round, block, recipients));
        }
    }

    type CodingFetchRecord = Fetch<handler::Key<TestCommitment>, handler::Annotation>;

    /// A resolver that records each fetch invocation and tracks the fetches that no retain has
    /// dropped.
    #[derive(Clone, Default)]
    struct RecordingResolver {
        fetches: Arc<Mutex<Vec<CodingFetchRecord>>>,
        active_fetches: Arc<Mutex<Vec<CodingFetchRecord>>>,
        auto_delivery: Arc<Mutex<Option<Bytes>>>,
        delivery_responses: Arc<Mutex<Vec<oneshot::Receiver<Outcome>>>>,
        sender: Option<handler::Handler<TestCommitment>>,
    }

    impl RecordingResolver {
        fn holding(metrics: impl Metrics) -> (handler::Receiver<TestCommitment>, Self) {
            let (receiver, sender) = handler::init(metrics, NZUsize!(100));
            (
                receiver,
                Self {
                    fetches: Arc::new(Mutex::new(Vec::new())),
                    active_fetches: Arc::new(Mutex::new(Vec::new())),
                    auto_delivery: Arc::new(Mutex::new(None)),
                    delivery_responses: Arc::new(Mutex::new(Vec::new())),
                    sender: Some(sender),
                },
            )
        }

        fn record_fetch(&self, fetch: CodingFetchRecord) {
            self.fetches.lock().push(fetch.clone());
            self.active_fetches.lock().push(fetch.clone());
            let Some(value) = self.auto_delivery.lock().take() else {
                return;
            };
            let Some(sender) = &self.sender else {
                return;
            };
            let (response, response_rx) = oneshot::channel();
            self.delivery_responses.lock().push(response_rx);
            let _ = sender.enqueue(handler::Message::Deliver {
                delivery: Delivery {
                    key: fetch.key,
                    subscribers: NonEmptyVec::new((fetch.subscriber, tracing::Span::none())),
                },
                value,
                response,
            });
        }

        fn respond_to_next_fetch(&self, value: Bytes) {
            let replaced = self.auto_delivery.lock().replace(value);
            assert!(
                replaced.is_none(),
                "recording resolver already has an automatic delivery"
            );
        }

        /// Delivers `value` for `fetch` and returns whether marshal accepted it.
        async fn deliver(&self, fetch: CodingFetchRecord, value: Bytes) -> bool {
            let (response, receiver) = oneshot::channel();
            assert!(
                self.sender
                    .as_ref()
                    .expect("resolver sender missing")
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: fetch.key,
                            subscribers: NonEmptyVec::new((
                                fetch.subscriber,
                                tracing::Span::none()
                            )),
                        },
                        value,
                        response,
                    })
                    .accepted()
            );
            receiver.await.expect("delivery response missing")
                == Outcome::Resolved(Resolution::Complete)
        }

        /// Returns whether marshal accepted the newest automatic delivery.
        async fn wait_for_delivery_response(&self) -> bool {
            let response = self
                .delivery_responses
                .lock()
                .pop()
                .expect("delivery response missing");
            response.await.expect("delivery response sender dropped")
                == Outcome::Resolved(Resolution::Complete)
        }

        fn fetches(&self) -> Vec<CodingFetchRecord> {
            self.fetches.lock().clone()
        }

        fn active_fetches(&self) -> Vec<CodingFetchRecord> {
            self.active_fetches.lock().clone()
        }
    }

    impl Resolver for RecordingResolver {
        type Key = handler::Key<TestCommitment>;
        type Subscriber = handler::Annotation;

        fn fetch<F>(&mut self, fetch: F) -> Feedback
        where
            F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        {
            self.record_fetch(fetch.into());
            Feedback::Ok
        }

        fn fetch_all<F>(&mut self, fetches: impl IntoIterator<Item = F>) -> Feedback
        where
            F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        {
            for fetch in fetches {
                self.record_fetch(fetch.into());
            }
            Feedback::Ok
        }

        fn retain(
            &mut self,
            predicate: impl Fn(&Self::Key, &Self::Subscriber) -> bool + Send + 'static,
        ) -> Feedback {
            self.active_fetches
                .lock()
                .retain(|fetch| predicate(&fetch.key, &fetch.subscriber));
            Feedback::Ok
        }
    }

    impl TargetedResolver for RecordingResolver {
        type Name = K;

        fn fetch_targeted(
            &mut self,
            fetch: impl Into<Fetch<Self::Key, Self::Subscriber>> + Send,
            _targets: NonEmptyVec<Self::Name>,
        ) -> Feedback {
            self.fetch(fetch)
        }

        fn fetch_all_targeted<F>(
            &mut self,
            fetches: impl IntoIterator<Item = (F, NonEmptyVec<Self::Name>)>,
        ) -> Feedback
        where
            F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        {
            self.fetch_all(fetches.into_iter().map(|(fetch, _)| fetch))
        }
    }

    type Finalizations =
        immutable::Archive<deterministic::Context, D, Finalization<S, TestCommitment>>;
    type FinalizedBlocks = immutable::Archive<
        deterministic::Context,
        D,
        StoredCodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>,
    >;

    /// Builds a marshal actor configuration for tests.
    fn test_config<P: Provider<Scope = Epoch, Verifier = S>>(
        partition_prefix: &str,
        provider: P,
    ) -> Config<P, FixedEpocher, Sequential, CodingB, Arc<TestCodedBlock>, TestCommitment> {
        Config {
            provider,
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(CodingHarness::genesis_block(NUM_VALIDATORS as u16).into()),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(1),
            block_codec_config: (),
            partition_prefix: partition_prefix.to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(harness::PAGE_SIZE, harness::PAGE_CACHE_SIZE),
            strategy: Sequential,
        }
    }

    /// Initializes immutable finalized stores for tests.
    async fn immutable_finalized_stores(
        context: &deterministic::Context,
        partition_prefix: &str,
        config: &Config<
            impl Provider<Scope = Epoch, Verifier = S>,
            FixedEpocher,
            Sequential,
            CodingB,
            Arc<TestCodedBlock>,
            TestCommitment,
        >,
    ) -> (Finalizations, FinalizedBlocks) {
        let finalizations_by_height = immutable::Archive::init(
            context.child("finalizations_by_height"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-finalizations-by-height-metadata"),
                freezer_table_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-table"
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-key"
                ),
                freezer_key_page_cache: config.page_cache.clone(),
                freezer_value_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-value"
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-finalizations-by-height-ordinal"),
                items_per_section: NZU64!(10),
                codec_config: S::certificate_codec_config_unbounded(),
                replay_buffer: config.replay_buffer,
                freezer_key_write_buffer: config.key_write_buffer,
                freezer_value_write_buffer: config.value_write_buffer,
                ordinal_write_buffer: config.key_write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalizations by height archive");

        let finalized_blocks = immutable::Archive::init(
            context.child("finalized_blocks"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-finalized_blocks-metadata"),
                freezer_table_partition: format!(
                    "{partition_prefix}-finalized_blocks-freezer-table"
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!("{partition_prefix}-finalized_blocks-freezer-key"),
                freezer_key_page_cache: config.page_cache.clone(),
                freezer_value_partition: format!(
                    "{partition_prefix}-finalized_blocks-freezer-value"
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-finalized_blocks-ordinal"),
                items_per_section: NZU64!(10),
                codec_config: config.block_codec_config,
                replay_buffer: config.replay_buffer,
                freezer_key_write_buffer: config.key_write_buffer,
                freezer_value_write_buffer: config.value_write_buffer,
                ordinal_write_buffer: config.key_write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        (finalizations_by_height, finalized_blocks)
    }

    async fn start_coding_actor_with_recording(
        context: deterministic::Context,
        partition_prefix: &str,
        provider: impl Provider<Scope = Epoch, Verifier = S>,
        buffer: RecordingCodingBuffer,
    ) -> (
        core::Mailbox<S, TestCodingVariant>,
        RecordingResolver,
        commonware_runtime::Handle<()>,
    ) {
        let config = test_config(partition_prefix, provider);
        let (finalizations_by_height, finalized_blocks) =
            immutable_finalized_stores(&context, partition_prefix, &config).await;
        let (actor, mailbox, _) = core::Actor::init(
            context.child("actor"),
            finalizations_by_height,
            finalized_blocks,
            config,
        )
        .await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let actor_handle = actor.start(
            Application::<CodingB>::default(),
            buffer,
            (resolver_rx, resolver.clone()),
        );
        (mailbox, resolver, actor_handle)
    }

    async fn start_shard_mailbox(
        context: deterministic::Context,
        participants: Vec<K>,
        provider: ConstantProvider<S, Epoch>,
    ) -> shards::Mailbox<CodingB, ReedSolomon<Sha256>, Sha256> {
        let (mailbox, start) = shard_mailbox(context, participants, provider).await;
        start();
        mailbox
    }

    async fn shard_mailbox(
        context: deterministic::Context,
        participants: Vec<K>,
        provider: ConstantProvider<S, Epoch>,
    ) -> (
        shards::Mailbox<CodingB, ReedSolomon<Sha256>, Sha256>,
        impl FnOnce(),
    ) {
        let me = participants[0].clone();
        let oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants,
            1024 * 1024,
        )
        .await;
        let control = oracle.control(me.clone());
        let shard_config: shards::Config<_, _, _, _, _, _> = shards::Config {
            verifier_provider: provider,
            blocker: control.clone(),
            block_codec_config: (),
            strategy: Sequential,
            mailbox_size: NZUsize!(10),
            peer_buffer_size: NZUsize!(64),
            records: harness::RECORDS,
            peer_provider: oracle.manager(),
        };
        let (shard_engine, shard_mailbox) =
            shards::Engine::new(context.child("shards"), shard_config);
        let network = control.register(0, TEST_QUOTA).await.unwrap();
        (shard_mailbox, move || {
            shard_engine.start(network);
        })
    }

    fn genesis_block() -> CodingB {
        let genesis_ctx = CodingCtx {
            round: Round::zero(),
            leader: default_leader(),
            parent: (View::zero(), genesis_commitment()),
        };
        make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0)
    }

    fn genesis_coding_commitment(block: &CodingB) -> TestCommitment {
        TestCommitment::from((
            block.digest(),
            block.digest(),
            hash_context::<Sha256, _>(&block.context()),
            GENESIS_CODING_CONFIG,
        ))
    }

    fn missing_candidate(me: K) -> (CodingCtx, TestCodedBlock) {
        let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
        let genesis = genesis_block();
        let genesis_parent_commitment = genesis_coding_commitment(&genesis);
        let round = Round::new(Epoch::zero(), View::new(1));
        let candidate_ctx = CodingCtx {
            round,
            leader: me,
            parent: (View::zero(), genesis_parent_commitment),
        };
        let candidate =
            make_coding_block(candidate_ctx.clone(), genesis.digest(), Height::new(1), 100);
        let coded_candidate: TestCodedBlock = encode_block(candidate, coding_config);
        (candidate_ctx, coded_candidate)
    }

    fn alternate_encoding(block: &TestCodedBlock) -> TestCodedBlock {
        let config = block.config();
        let other: TestCodedBlock = encode_block(
            block.inner().clone(),
            CodingConfig {
                minimum_shards: config.minimum_shards.checked_add(1).unwrap(),
                extra_shards: NZU16!(config.extra_shards.get() - 1),
            },
        );
        assert_eq!(block.digest(), other.digest());
        assert_ne!(block.commitment(), other.commitment());
        other
    }

    /// Rebinds the shards of [`missing_candidate`] to a commitment that claims another digest.
    /// The shards verify against the commitment's coding root, but the decoded block fails
    /// validation.
    fn undecodable(me: K) -> (TestCommitment, Vec<TestShard>) {
        let (_, candidate) = missing_candidate(me);
        let real = candidate.commitment();
        let commitment = TestCommitment::from((
            Sha256::hash(&[b"undecodable"]),
            real.root(),
            real.context(),
            real.config(),
        ));
        let shards = (0..NUM_VALIDATORS as u16)
            .map(|index| {
                let mut shard = candidate.shard(index).expect("missing shard");
                shard.commitment = commitment;
                shard
            })
            .collect();
        (commitment, shards)
    }

    /// Builds `length` coded blocks above genesis, each proposed at the view
    /// matching its height and naming the block below it as its parent.
    fn coding_chain(leader: K, length: u64) -> Vec<(Round, TestCodedBlock)> {
        let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
        let genesis = genesis_block();
        let mut parent_view = View::zero();
        let mut parent_commitment = genesis_coding_commitment(&genesis);
        let mut parent_digest = genesis.digest();
        let mut chain = Vec::new();
        for height in 1..=length {
            let round = Round::new(Epoch::zero(), View::new(height));
            let ctx = CodingCtx {
                round,
                leader: leader.clone(),
                parent: (parent_view, parent_commitment),
            };
            let block = make_coding_block(ctx, parent_digest, Height::new(height), height * 100);
            let coded: TestCodedBlock = encode_block(block, coding_config);
            parent_view = round.view();
            parent_commitment = coded.commitment();
            parent_digest = coded.digest();
            chain.push((round, coded));
        }
        chain
    }

    /// An earlier or later encoding at the same digest cannot hide a re-proposal.
    #[rstest]
    #[test_traced("WARN")]
    fn test_coding_reproposal_survives_a_verified_alias(#[values(false, true)] alias_first: bool) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // A boundary block can be kept at two views of the same epoch.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "reproposal-alias",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;
            let (original, exact) =
                coding_chain(participants[0].clone(), BLOCKS_PER_EPOCH.get() - 1)
                    .pop()
                    .unwrap();
            let other = alternate_encoding(&exact);
            let round = Round::new(original.epoch(), original.view().next());

            // The verified archive can also hold a pre-verdict encoding.
            if alias_first {
                assert!(mailbox.verified(original, other.clone()).await);
            }
            let earlier = CodingHarness::make_notarization(
                Proposal::new(
                    original,
                    original.view().previous().unwrap(),
                    exact.commitment(),
                ),
                &schemes,
                QUORUM,
            );
            mailbox.report(Activity::Notarization(earlier.clone()));
            assert!(mailbox.verified(round, exact.clone()).await);
            let proof = CodingHarness::make_notarization(
                Proposal::new(round, original.view(), exact.commitment()),
                &schemes,
                QUORUM,
            );
            mailbox.report(Activity::Notarization(proof.clone()));
            assert!(mailbox.certified(round, exact.clone()).await);
            if !alias_first {
                assert!(mailbox.verified(original, other).await);
            }

            // Check both peer protocols without a buffer hit, then a direct local read.
            for (key, expected) in [
                (
                    handler::Key::Notarized { round },
                    (proof, exact.clone()).encode(),
                ),
                (handler::Key::Block(exact.commitment()), exact.encode()),
                (
                    handler::Key::Notarized { round: original },
                    (earlier, exact.clone()).encode(),
                ),
            ] {
                let (response, rx) = oneshot::channel();
                assert!(
                    resolver
                        .sender
                        .as_ref()
                        .unwrap()
                        .enqueue(handler::Message::Produce { key, response })
                        .accepted()
                );
                assert_eq!(rx.await.expect("missing exact body"), expected);
            }
            let acquired = mailbox.acquire(exact.commitment());
            let _ = mailbox.get_processed().await;
            assert!(resolver.fetches().is_empty());
            assert_eq!(acquired.await.unwrap().commitment(), exact.commitment());
        });
    }

    /// An exact-commitment delivery decodes under the coding configuration its commitment names,
    /// even one consensus rejects at the proposal boundary. Without trust evidence, marshal
    /// recomputes the root and neither stores nor finalizes the block.
    #[test_traced("WARN")]
    fn test_coding_exact_delivery_uses_requested_config() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let network_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let requested_config = coding_config_for_participants((NUM_VALIDATORS + 3) as u16);
            assert_ne!(network_config, requested_config);
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-requested-payload-config",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            let genesis = genesis_block();
            let round = Round::new(Epoch::zero(), View::new(1));
            let height = Height::new(1);
            let candidate_ctx = CodingCtx {
                round,
                leader: participants[0].clone(),
                parent: (View::zero(), genesis_coding_commitment(&genesis)),
            };
            let candidate = make_coding_block(candidate_ctx.clone(), genesis.digest(), height, 100);
            let block: TestCodedBlock = encode_block(candidate, requested_config);
            let commitment = block.commitment();

            // Consensus enforces its participant configuration at the proposal boundary.
            assert_eq!(
                super::validation::validate_proposal(
                    commitment,
                    network_config,
                    Some(&candidate_ctx)
                ),
                Err(super::validation::ProposalError::CodingConfig),
            );

            // Marshal still acquires the exact commitment from a peer.
            let subscription = marshal.acquire(commitment);
            while resolver.fetches().is_empty() {
                reschedule().await;
            }
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == handler::Key::Block(commitment))
                .expect("exact commitment fetch must be requested");
            assert!(resolver.deliver(fetch, block.encode()).await);

            // The body decodes under the requested configuration, and with no local evidence
            // for the commitment it is recoded and kept out of storage.
            let delivered = subscription.await.expect("acquisition must resolve");
            assert_eq!(delivered.commitment(), commitment);
            assert_eq!(delivered.config(), requested_config);
            assert!(
                delivered.shard(0).is_some(),
                "untrusted delivery must recompute the requested root"
            );
            assert!(marshal.get_block(&delivered.digest()).await.is_none());
            assert!(marshal.get_block(height).await.is_none());
            assert!(marshal.get_finalization(height).await.is_none());
        });
    }

    /// A coded block names its parent twice. Its consensus context carries the parent's
    /// commitment, and the vote binds that context to consensus. Its parent field carries the
    /// parent's digest. The ancestry walk fetches by the commitment and checks the digest, so a
    /// block whose parent field names another block ends the walk without a request for that
    /// block.
    #[test_traced("WARN")]
    fn test_coding_walk_ends_at_mismatched_parent_digest() {
        for linked in [true, false] {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let Fixture {
                    participants,
                    schemes,
                    ..
                } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let provider = ConstantProvider::new(schemes[0].clone());
                let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                    context.child("validator"),
                    "walk-mismatched-parent-digest",
                    provider.clone(),
                    RecordingCodingBuffer::default(),
                )
                .await;

                // The parent's context names genesis, and its parent field names genesis only
                // when `linked`. The candidate names the parent in both places.
                let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
                let genesis = genesis_block();
                let parent_field = if linked {
                    genesis.digest()
                } else {
                    Sha256::hash(&[b"not the context parent"])
                };
                let parent_round = Round::new(Epoch::zero(), View::new(1));
                let parent: TestCodedBlock = encode_block(
                    make_coding_block(
                        CodingCtx {
                            round: parent_round,
                            leader: participants[0].clone(),
                            parent: (View::zero(), genesis_coding_commitment(&genesis)),
                        },
                        parent_field,
                        Height::new(1),
                        100,
                    ),
                    coding_config,
                );
                let round = Round::new(Epoch::zero(), View::new(2));
                let candidate: TestCodedBlock = encode_block(
                    make_coding_block(
                        CodingCtx {
                            round,
                            leader: participants[0].clone(),
                            parent: (parent_round.view(), parent.commitment()),
                        },
                        parent.digest(),
                        Height::new(2),
                        200,
                    ),
                    coding_config,
                );
                assert!(mailbox.verified(parent_round, parent.clone()).await);
                assert!(mailbox.verified(round, candidate.clone()).await);

                // Verify the candidate with an application that reads its ancestry from genesis
                // through the parent and accepts only if it gets there.
                let shards =
                    start_shard_mailbox(context.child("shards"), participants, provider.clone())
                        .await;
                let application = WalkingVerifyingApp::default();
                let mut marshaled = Marshaled::new(
                    context.child("marshaled"),
                    MarshaledConfig {
                        application: application.clone(),
                        marshal: mailbox,
                        shards,
                        verifier_provider: provider,
                        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                        strategy: Sequential,
                    },
                );
                let history = History::suffix([candidate.context().parent.1]);
                let _shard_verdict =
                    marshaled.verify(candidate.context(), candidate.commitment(), history.clone());
                let verdict = marshaled
                    .certify(round, candidate.commitment(), history)
                    .await
                    .expect("certify must resolve");

                // A linked parent leads the walk to genesis, and the application reads the branch
                // from there. A mismatched one ends the walk at the parent, so the read fails
                // before it yields a block. Nothing is requested from peers in either case.
                assert_eq!(
                    *application.error.lock(),
                    (!linked).then_some(crate::simplex::marshal::blocks::Error::InvalidParent)
                );
                let walked = if linked {
                    vec![genesis.digest(), parent.digest(), candidate.digest()]
                } else {
                    vec![]
                };
                assert_eq!(
                    *application.blocks.lock(),
                    walked,
                    "linked={linked}: the walk must end at the first parent that does not match"
                );
                assert_eq!(
                    verdict, linked,
                    "linked={linked}: the candidate must certify only on linked ancestry"
                );
                assert!(
                    resolver.fetches().is_empty(),
                    "linked={linked}: the walk must request nothing from peers"
                );
            });
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum LocalCandidate {
        Same,
        OtherBlock,
        OtherRoot,
        SameAfterProposal,
        SameAfterAlias,
    }

    /// The notarization finds B while a local verification is waiting for a block.
    /// A competing proposal A at the same round must remain distinct.
    #[rstest]
    #[case::matching(LocalCandidate::Same)]
    #[case::verifying_a(LocalCandidate::OtherBlock)]
    #[case::different_coding_root(LocalCandidate::OtherRoot)]
    #[case::stored_a_first(LocalCandidate::SameAfterProposal)]
    #[case::stored_alias(LocalCandidate::SameAfterAlias)]
    #[test_traced("WARN")]
    fn test_notarization_during_coded_verification(#[case] local: LocalCandidate) {
        const PREFIX: &str = "notarized-during-verify";
        let proposed_a = matches!(
            local,
            LocalCandidate::SameAfterProposal | LocalCandidate::SameAfterAlias
        );
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        let ((provider, proof, a, b, first), checkpoint) =
            runner.start_and_recover(move |mut context| async move {
                // Make two proposals for the same parent, leader and round.
                let Fixture {
                    schemes,
                    participants,
                    ..
                } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let provider = ConstantProvider::new(schemes[0].clone());
                let (ctx, b) = missing_candidate(participants[1].clone());
                let round = ctx.round;
                let a: TestCodedBlock = if matches!(local, LocalCandidate::SameAfterAlias) {
                    alternate_encoding(&b)
                } else {
                    encode_block(
                        make_coding_block(
                            ctx.clone(),
                            genesis_block().digest(),
                            Height::new(1),
                            101,
                        ),
                        coding_config_for_participants(NUM_VALIDATORS as u16),
                    )
                };
                assert_ne!(a.commitment(), b.commitment());
                let proof = CodingHarness::make_notarization(
                    Proposal::new(round, View::zero(), b.commitment()),
                    &schemes,
                    QUORUM,
                );

                // Let genesis and any earlier proposal finish before holding the cache syncs.
                let buffer = harness::HeldBlocks::default();
                let (certs, blocks) =
                    <Prunable as Stores<CodingHarness>>::open(&context, PREFIX).await;
                let writes = PendingSyncs::default();
                let cache = DelayedSyncContext {
                    inner: context.child("cache"),
                    pending: writes.clone(),
                };
                let app = Application::<CodingB>::manual_ack();
                let marshal = drive_pending_syncs(&writes, async {
                    let marshal = harness::start_actor::<CodingHarness, _, _, _>(
                        &cache,
                        certs,
                        blocks,
                        test_config(PREFIX, provider.clone()),
                        app.clone(),
                        Some(buffer.clone()),
                    )
                    .await;
                    assert_eq!(app.acknowledged().await, Height::zero());
                    while marshal.mailbox.get_processed().await
                        != Some(Processed::Block(Height::zero()))
                    {
                        reschedule().await;
                    }
                    if proposed_a {
                        let (ack, rx) = oneshot::channel();
                        assert!(
                            marshal
                                .mailbox
                                .proposed(round, a.clone(), Recipients::All, ack)
                                .accepted()
                        );
                        rx.await.unwrap().await.unwrap();
                    }
                    marshal
                })
                .await;

                // Register the local wait before B arrives. The buffer only answers lookups,
                // so reporting the notarization is what wakes a matching subscription.
                let mailbox = &marshal.mailbox;
                let mut wrapper = child_proposer(
                    context.child("wrapper"),
                    mailbox.clone(),
                    schemes[0].clone(),
                );
                let winner = b.commitment();
                let candidate = match local {
                    LocalCandidate::Same
                    | LocalCandidate::SameAfterProposal
                    | LocalCandidate::SameAfterAlias => winner,
                    LocalCandidate::OtherBlock => a.commitment(),
                    LocalCandidate::OtherRoot => TestCommitment::from((
                        b.digest(),
                        a.commitment().root(),
                        winner.context(),
                        winner.config(),
                    )),
                };
                let verify_b = matches!(
                    local,
                    LocalCandidate::Same
                        | LocalCandidate::SameAfterProposal
                        | LocalCandidate::SameAfterAlias
                );
                assert_eq!(candidate == winner, verify_b);
                let history = History::anchored([ctx.parent.1]);
                let _verify = wrapper.verify(ctx, candidate, history.clone());
                let original = proposed_a.then(|| a.commitment());
                assert_eq!(
                    mailbox.get_verified(round).await.map(|v| v.commitment()),
                    original
                );
                buffer.insert(b.clone());
                assert!(
                    wrapper
                        .report(Activity::Notarization(proof.clone()))
                        .accepted()
                );
                for _ in 0..2 {
                    let _ = mailbox.get_processed().await;
                }

                // Release the proof's index and value. The block precedes any trailing
                // recovery marker for A, which can finish independently.
                //
                // proof index + value -> block index + value -> optional marker
                //       release              hold one               release
                release_next_pending_syncs(&writes, 2);
                let held = next_pending_sync(&writes);
                writes.unblock();
                held.blocked.await.unwrap();
                let mut verdict = wrapper.certify(round, b.commitment(), history);
                select! {
                    early = &mut verdict => {
                        panic!("certification completed before the block sync with {early:?}")
                    },
                    _ = context.sleep(Duration::from_secs(1)) => {}
                }
                held.release.send(Ok(())).unwrap();
                assert!(verdict.await.unwrap());
                assert!(marshal.resolver.fetches().is_empty());

                // Count records, including competing candidates under the same index.
                let first = original.or_else(|| verify_b.then(|| b.commitment()));
                assert_eq!(
                    mailbox.get_verified(round).await.map(|v| v.commitment()),
                    first
                );
                let metrics = context.encode();
                assert!(has_metric_value(
                    &metrics,
                    "cache_verified_keys_tracked",
                    u64::from(proposed_a) + u64::from(verify_b)
                ));
                assert!(has_metric_value(
                    &metrics,
                    "cache_notarized_keys_tracked",
                    u64::from(!verify_b)
                ));
                (provider, proof, a, b, first)
            });

        // Reopen without a buffer. Round lookup keeps the first local candidate,
        // while peers must receive the block matching the proof, even when it came second.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (certs, blocks) = <Prunable as Stores<CodingHarness>>::open(&context, PREFIX).await;
            let marshal = harness::start_actor::<CodingHarness, _, _, _>(
                &context,
                certs,
                blocks,
                test_config(PREFIX, provider),
                Application::default(),
                None,
            )
            .await;
            let mailbox = &marshal.mailbox;
            let round = proof.proposal.round;
            assert_eq!(
                mailbox.get_verified(round).await.map(|v| v.commitment()),
                first
            );
            assert_eq!(mailbox.get_block(&a.digest()).await.is_some(), proposed_a);
            let acquired = mailbox.acquire(b.commitment());
            let _ = mailbox.get_processed().await;
            assert!(marshal.resolver.fetches().is_empty());
            assert_eq!(acquired.await.unwrap().commitment(), b.commitment());
            let (response, rx) = oneshot::channel();
            assert!(
                marshal
                    .resolver
                    .enqueue(handler::Message::Produce {
                        key: handler::Key::Notarized { round },
                        response,
                    })
                    .accepted()
            );
            assert_eq!(rx.await.unwrap(), (proof, b).encode());
        });
    }

    /// Missing history leaves a verification open even after the range has ended.
    #[test]
    fn walking_verifier_waits_on_unavailable_history() {
        deterministic::Runner::default().start(|context| async move {
            let mut chain = coding_chain(default_leader(), 2).into_iter();
            let (_, parent) = chain.next().unwrap();
            let (_, child) = chain.next().unwrap();
            let mut application = WalkingVerifyingApp::<CodingB, S>::default();
            let blocks = Blocks::new(parent.height(), NZUsize!(1), |_| None, |_| async { None });
            let ancestry = Ancestry {
                parent: parent.inner_digested(),
                blocks,
            };

            // The first read completes with Unavailable without yielding a body.
            let verdict = crate::Application::verify(
                &mut application,
                (context, child.context()),
                child.inner_digested(),
                ancestry,
            );
            assert_eq!(verdict.now_or_never(), None);
            assert_eq!(
                *application.error.lock(),
                Some(crate::simplex::marshal::blocks::Error::Unavailable)
            );
        });
    }

    /// The child write survives gate cancellation. Its missing parent has no other owner.
    #[test_traced("WARN")]
    fn test_coding_cancel_releases_parent_before_child_sync() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Leave both the local candidate and its peer-fetched parent outstanding.
            let Fixture {
                schemes,
                participants,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (marshal, mut held) = held_marshal::<TestCodingVariant>(context.child("marshal"));
            let mut wrapper = child_proposer(context.child("wrapper"), marshal, schemes[0].clone());
            let (_, child) = coding_chain(participants[1].clone(), 2).pop().unwrap();
            let ctx = child.context();
            let _vote = wrapper.verify(
                ctx.clone(),
                child.commitment(),
                History::suffix([ctx.parent.1]),
            );
            let Some(core::Message::Acquire {
                response: candidate,
                fetch: false,
                ..
            }) = held.recv().await
            else {
                panic!("missing candidate subscription")
            };
            let Some(core::Message::Acquire {
                response: parent,
                fetch: true,
                commitment,
                ..
            }) = held.recv().await
            else {
                panic!("missing parent acquisition")
            };
            assert_eq!(commitment, ctx.parent.1);

            // Supply the child but keep its write outstanding through finalization.
            assert!(candidate.send(Arc::new(child)).is_ok());
            let Some(core::Message::Verified { ack, .. }) = held.recv().await else {
                panic!("missing child write")
            };
            assert!(!parent.is_closed());
            wrapper.gates().retain_after(ctx.round);
            context.sleep(Duration::from_millis(10)).await;
            assert!(
                parent.is_closed(),
                "the child write kept the parent request open"
            );
            assert!(!ack.is_closed());
            assert!(ack.send(commonware_runtime::Handle::ready(Ok(()))).is_ok());
        });
    }

    /// A canceled prepare or proposal releases its queued encoding job.
    #[rstest]
    #[test_traced("WARN")]
    fn test_coding_cancel_during_seal(#[values(false, true)] prepare: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Hold the encoding after the application has supplied its block.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (marshal, mut held) = held_marshal::<TestCodingVariant>(context.child("marshal"));
            let (sender, _) = mailbox::new(context.child("shards"), NZUsize!(1));
            let strategy = GatedStrategy::new(context.child("strategy"));
            let mut wrapper = Marshaled::new(
                context.child("wrapper"),
                MarshaledConfig {
                    application: MockVerifyingApp::<CodingB, S>::new()
                        .with_build(build_child)
                        .with_handoff(Handoff::Stage(())),
                    marshal,
                    shards: shards::Mailbox::new(sender),
                    verifier_provider: ConstantProvider::new(schemes[0].clone()),
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: strategy.clone(),
                },
            );
            let config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let genesis: Arc<TestCodedBlock> = Arc::new(encode_block(genesis_block(), config));
            let round = Round::new(Epoch::zero(), View::new(1));
            let ctx = CodingCtx {
                round,
                leader: default_leader(),
                parent: (View::zero(), genesis.commitment()),
            };
            let mut gate = strategy.arm();
            let history = History::anchored([genesis.commitment()]);
            let request = if prepare {
                wrapper.prepare(ctx, history).map(|_| ()).boxed()
            } else {
                wrapper.propose(ctx, history).map(|_| ()).boxed()
            };
            let Some(core::Message::Acquire { response, .. }) = held.recv().await else {
                panic!("missing genesis request")
            };
            assert!(response.send(genesis).is_ok());
            gate.started.await.unwrap();

            // A canceled request must leave the queue before the worker starts encoding.
            drop(request);
            gate.release.closed().await;
        });
    }

    /// Verification gathers the child and defers parent recovery independently of child storage.
    #[rstest]
    #[case::child_first(true)]
    #[case::missing_child(false)]
    #[test_traced("WARN")]
    fn test_coding_parent_recovery_during_gather(#[case] child_first: bool) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Hold the shard mailbox to control when parent recovery can proceed.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let buffer = RecordingCodingBuffer::default();
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "coded-parent-recovery",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let mut chain = coding_chain(participants[1].clone(), 2).into_iter();
            let (parent_round, parent) = chain.next().unwrap();
            let (round, child) = chain.next().unwrap();
            let (sender, mut requests) = mailbox::new(context.child("shards"), NZUsize!(10));
            let application = WalkingVerifyingApp::<CodingB, S>::default();
            let mut marshaled = Marshaled::new(
                context.child("marshaled"),
                MarshaledConfig {
                    application: application.clone(),
                    marshal: marshal.clone(),
                    shards: shards::Mailbox::new(sender),
                    verifier_provider: provider,
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: Sequential,
                },
            );

            // The child can reach storage before its parent finishes decoding.
            if child_first {
                buffer.insert_transient(child.clone());
            }
            let commitment = child.commitment();
            let expected = [parent.parent(), parent.digest(), child.digest()];
            let history = if child_first {
                History::suffix([parent.commitment()])
            } else {
                History::anchored([parent.context().parent.1, parent.commitment()])
            };
            let _verify = marshaled.verify(child.context(), commitment, history.clone());

            // Gather the child's shards and check for a decode of its parent.
            let Ok(shards::Message::Gather {
                commitment: gathered,
                round: observed,
                recovery: Some((target, recovery)),
            }) = requests.try_recv()
            else {
                panic!("verification must queue a gather with a recovery target");
            };
            assert_eq!(gathered, commitment);
            assert_eq!(observed, round);
            assert_eq!(target, parent.commitment());

            // Release recovery with the parent available locally or still missing.
            if child_first {
                while marshal.get_verified(round).await.is_none() {
                    reschedule().await;
                }
                assert!(
                    resolver.fetches().is_empty(),
                    "fetched the parent during gather"
                );
                buffer.insert_transient(parent);
                drop(recovery);
            } else {
                // A different block at the parent's round cannot satisfy this child.
                let different =
                    make_coding_block(parent.context(), parent.parent(), parent.height(), 101);
                let other: TestCodedBlock = encode_block(different, parent.config());
                assert_ne!(other.commitment(), parent.commitment());
                assert!(marshal.verified(parent_round, other).await);
                drop(recovery);

                // Recovery must start even if the child never arrives.
                while resolver.fetches().is_empty() {
                    reschedule().await;
                }
                let fetch = resolver.fetches().pop().unwrap();
                assert_eq!(fetch.key, handler::Key::Block(parent.commitment()));
                assert_eq!(fetch.subscriber, handler::Annotation::Subscription);
                assert!(resolver.deliver(fetch, parent.encode()).await);
                assert!(marshal.verified(round, child).await);
            }

            // The application reads through the held parent. A second copy
            // will never arrive from the buffer or from peers.
            let verdict = marshaled.certify(round, commitment, history);
            select! {
                result = verdict => assert!(result.unwrap()),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("parent read still pending after {} fetches", resolver.fetches().len());
                },
            }
            assert_eq!(*application.blocks.lock(), expected);
            marshal.get_processed().await;
            assert_eq!(resolver.fetches().len(), usize::from(!child_first));
        });
    }

    /// A forward range below a history suffix follows a coded block's context parent only when the
    /// block's parent field names the same block. A range that ends below a block naming two
    /// parents fails with `InvalidParent` and does not yield the context parent.
    #[test_traced("WARN")]
    fn test_coding_range_ends_below_block_naming_two_parents() {
        for linked in [true, false] {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let Fixture {
                    participants,
                    schemes,
                    ..
                } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                    context.child("validator"),
                    "range-two-parents",
                    ConstantProvider::new(schemes[0].clone()),
                    RecordingCodingBuffer::default(),
                )
                .await;

                // The parent names genesis in both places. The child's context names the parent,
                // and its parent field names the parent only when `linked`.
                let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
                let genesis = genesis_block();
                let parent_round = Round::new(Epoch::zero(), View::new(1));
                let parent: TestCodedBlock = encode_block(
                    make_coding_block(
                        CodingCtx {
                            round: parent_round,
                            leader: participants[0].clone(),
                            parent: (View::zero(), genesis_coding_commitment(&genesis)),
                        },
                        genesis.digest(),
                        Height::new(1),
                        100,
                    ),
                    coding_config,
                );
                let parent_field = if linked {
                    parent.digest()
                } else {
                    Sha256::hash(&[b"not the context parent"])
                };
                let round = Round::new(Epoch::zero(), View::new(2));
                let child: TestCodedBlock = encode_block(
                    make_coding_block(
                        CodingCtx {
                            round,
                            leader: participants[0].clone(),
                            parent: (parent_round.view(), parent.commitment()),
                        },
                        parent_field,
                        Height::new(2),
                        200,
                    ),
                    coding_config,
                );
                assert!(mailbox.verified(parent_round, parent.clone()).await);
                assert!(mailbox.verified(round, child.clone()).await);

                // Read the height below the child from a suffix that holds only the child.
                let history = History::suffix([child.commitment()]);
                let source =
                    mailbox.blocks_with_parent(child.height(), child.commitment(), history);
                let mut range = source.range(parent.height()..=parent.height());
                let read = range.next().await.expect("the range must yield once");

                // A linked child leads the range to its parent. A child naming two parents ends
                // it, and nothing is requested from peers in either case.
                if linked {
                    assert_eq!(read.unwrap().digest(), parent.digest());
                } else {
                    assert!(
                        matches!(
                            read,
                            Err(crate::simplex::marshal::blocks::Error::InvalidParent)
                        ),
                        "a block naming two parents must not lead the range to either"
                    );
                    assert_eq!(source.digest(parent.height()), None);
                }
                assert!(range.next().await.is_none());

                // The child stays readable at its own height either way.
                let mut range = source.range(child.height()..=child.height());
                let read = range.next().await.expect("the range must yield once");
                assert_eq!(read.unwrap().digest(), child.digest());
                assert!(
                    resolver.fetches().is_empty(),
                    "linked={linked}: the range must request nothing from peers"
                );
            });
        }
    }

    /// An exact-commitment delivery reaches its subscriber even when the block's parent digest
    /// disagrees with its parent commitment. Block validation during verification owns that
    /// check.
    #[test_traced("WARN")]
    fn test_coding_exact_delivery_leaves_parent_validation_to_verifier() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-exact-parent-validation",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // The candidate's parent digest names a block other than the parent its context
            // commits to, while its shards still match its commitment.
            let genesis = genesis_block();
            let parent_commitment = genesis_coding_commitment(&genesis);
            let parent = TestCodedBlock::precomputed(ready(genesis), parent_commitment);
            let candidate_context = CodingCtx {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: default_leader(),
                parent: (View::zero(), parent_commitment),
            };
            let config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let block: TestCodedBlock = encode_block(
                make_coding_block(
                    candidate_context.clone(),
                    Sha256::hash(&[b"different parent"]),
                    Height::new(1),
                    100,
                ),
                config,
            );
            let commitment = block.commitment();
            assert!(
                super::validation::validate_reconstruction(
                    block.inner(),
                    config,
                    commitment,
                    &Sequential
                )
                .is_ok()
            );

            // Marshal fetches and delivers the exact body.
            let subscription = marshal.acquire(commitment);
            while resolver.fetches().is_empty() {
                reschedule().await;
            }
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == handler::Key::Block(commitment))
                .expect("exact commitment fetch must be requested");
            assert!(
                resolver.deliver(fetch, block.encode()).await,
                "exact delivery must validate"
            );
            let delivered = subscription
                .await
                .expect("exact body must reach its verifier");

            // Block validation rejects the parent mismatch, and marshal neither stores nor
            // finalizes the body.
            assert_eq!(delivered.commitment(), commitment);
            assert_eq!(
                super::validation::validate_block(
                    &FixedEpocher::new(BLOCKS_PER_EPOCH),
                    delivered.as_ref(),
                    &parent,
                    &candidate_context,
                    commitment,
                    parent_commitment,
                ),
                Err(super::validation::BlockError::ParentDigest),
            );
            assert!(marshal.get_block(Height::new(1)).await.is_none());
            assert!(marshal.get_finalization(Height::new(1)).await.is_none());
            assert!(marshal.get_block(&delivered.digest()).await.is_none());
        });
    }

    #[test_traced("WARN")]
    fn test_coding_verify_missing_candidate_waits_without_fetching() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let me = participants[0].clone();
            let buffer = RecordingCodingBuffer::default();
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-verify-missing-candidate",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let shards =
                start_shard_mailbox(context.child("shard_stack"), participants, provider.clone())
                    .await;
            let (candidate_ctx, candidate) = missing_candidate(me);
            let commitment = candidate.commitment();

            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new(),
                marshal,
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let mut verify_rx = marshaled.verify(
                candidate_ctx.clone(),
                commitment,
                History::anchored([candidate_ctx.parent.1]),
            );
            context.sleep(Duration::from_millis(100)).await;

            assert!(
                buffer.commitment_subscription_count() > 0,
                "missing candidate should register a local buffer wait"
            );
            assert!(
                resolver.fetches().is_empty(),
                "missing candidate verification must not fetch from peers"
            );
            assert!(
                matches!(verify_rx.try_recv(), Err(TryRecvError::Empty)),
                "a signer's verification waits for its assigned shard"
            );
            drop(verify_rx);
        });
    }

    /// A committee member without a signing share casts no notarize vote, so verifying a
    /// proposal resolves without waiting for the member's assigned shard.
    #[test_traced("WARN")]
    fn test_coding_verify_member_accepts_without_assigned_shard() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                verifier,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let member = S::member(
                NAMESPACE,
                verifier.participants().clone(),
                verifier.polynomial().clone(),
                &me,
            )
            .expect("fixture participant must be a member");
            assert!(matches!(member.me(), Some(Membership::Member(_))));
            let provider = ConstantProvider::new(member);
            let (marshal, _resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-verify-member",
                provider.clone(),
                RecordingCodingBuffer::default(),
            )
            .await;
            let shards =
                start_shard_mailbox(context.child("shard_stack"), participants, provider.clone())
                    .await;
            let (candidate_ctx, candidate) = missing_candidate(me);
            let commitment = candidate.commitment();

            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new(),
                marshal,
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // No shard reaches the member, so prompt acceptance shows that verification did not
            // wait for the member's assigned shard.
            let commitments: Arc<[_]> = Arc::from([candidate_ctx.parent.1]);
            let verify_rx =
                marshaled.verify(candidate_ctx, commitment, History::anchored(commitments));
            select! {
                result = verify_rx => {
                    assert!(
                        result.expect("verify must report a result"),
                        "the member must accept the proposal"
                    );
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("member verification must not wait for an assigned shard");
                },
            }
        });
    }

    /// Certification fetches a candidate by its exact commitment and persists it when marshal
    /// has neither its verification gate nor a stored block. Simplex can recover a notarized
    /// commitment in that state after an unclean shutdown.
    #[test_traced("WARN")]
    fn test_coding_certify_missing_candidate_fetches_by_commitment() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let me = participants[0].clone();
            let buffer = RecordingCodingBuffer::default();
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-certify-missing-candidate",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let shards =
                start_shard_mailbox(context.child("shard_stack"), participants, provider.clone())
                    .await;

            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new(),
                marshal,
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let (candidate_ctx, candidate) = missing_candidate(me);
            let commitment = candidate.commitment();
            let round = candidate_ctx.round;

            // Without a gate task or local block, certification fetches the candidate from a
            // peer and certifies it.
            resolver.respond_to_next_fetch(candidate.encode());
            let certify_rx = marshaled.certify(
                round,
                commitment,
                History::anchored([genesis_coding_commitment(&genesis_block())]),
            );
            let result = certify_rx.await.expect("certify result missing");
            assert!(result, "fetched notarized candidate should certify");

            // The candidate arrived through an exact-commitment fetch, and a local buffer wait
            // was registered.
            assert!(
                resolver.wait_for_delivery_response().await,
                "commitment delivery must validate"
            );
            assert!(
                resolver.fetches().iter().any(|fetch| matches!(
                    (&fetch.key, &fetch.subscriber),
                    (
                        handler::Key::Block(requested),
                        handler::Annotation::Subscription,
                    ) if *requested == commitment
                )),
                "certify must fetch block by commitment"
            );
            assert!(
                buffer.commitment_subscription_count() > 0,
                "missing candidate should register a local buffer wait"
            );
        });
    }

    /// After restart, the proposer can certify the notarized block without any returned shards,
    /// even if it stored a different proposal for the same round.
    #[test_traced("WARN")]
    fn test_restart_fetches_notarized_replacement() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Connect only the proposer and the peer that can serve the notarization.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let peers = &participants[..2];
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                peers.iter().cloned(),
                1024 * 1024,
            )
            .await;
            let start = async |oracle: &mut _, index: usize, label: &'static str| {
                CodingHarness::setup_validator(
                    context.child(label),
                    oracle,
                    peers[index].clone(),
                    ConstantProvider::new(schemes[index].clone()),
                )
                .await
            };

            // The proposer persisted A before crashing. The quorum notarized B.
            let (ctx, b) = missing_candidate(peers[0].clone());
            let round = ctx.round;
            let a: TestCodedBlock = encode_block(
                make_coding_block(ctx, genesis_block().digest(), Height::new(1), 101),
                b.commitment().config(),
            );
            assert_ne!(a.digest(), b.digest());
            let first = start(&mut oracle, 0, "proposer").await;
            let (ack, receipt) = oneshot::channel();
            assert!(
                first
                    .mailbox
                    .proposed(round, a.clone(), Recipients::All, ack)
                    .accepted()
            );
            assert!(receipt.await.unwrap().durable(round, "proposed").await);
            first.crash().await;

            // Only the peer has B. Neither node disperses its shards.
            let mut peer = start(&mut oracle, 1, "peer").await;
            let client = start(&mut oracle, 0, "restarted").await;
            setup_network_links(&mut oracle, peers, LINK).await;
            assert!(peer.mailbox.verified(round, a.clone()).await);
            assert!(peer.mailbox.certified(round, b.clone()).await);
            let proof = CodingHarness::make_notarization(
                Proposal::new(round, View::zero(), b.commitment()),
                &schemes,
                QUORUM,
            );
            CodingHarness::report_notarization(&mut peer.mailbox, proof).await;
            let original = client.mailbox.get_verified(round).await.unwrap();
            assert_eq!(original.commitment(), a.commitment());
            assert!(client.mailbox.get_block(&b.digest()).await.is_none());

            // Certification must fetch B by its full commitment.
            let application = WalkingVerifyingApp::<CodingB, S>::default();
            let mut wrapper = Marshaled::new(
                context.child("wrapper"),
                MarshaledConfig {
                    application: application.clone(),
                    marshal: client.mailbox.clone(),
                    shards: client.extra.clone(),
                    verifier_provider: ConstantProvider::new(schemes[0].clone()),
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: Sequential,
                },
            );
            assert!(
                wrapper
                    .certify(
                        round,
                        b.commitment(),
                        History::anchored([b.context().parent.1])
                    )
                    .await
                    .unwrap()
            );
            assert_eq!(
                *application.blocks.lock(),
                [genesis_block().digest(), b.digest()]
            );
            assert!(client.extra.get(b.commitment()).await.is_none());
            drop(wrapper);
            client.crash().await;
            peer.crash().await;

            // Reopen offline with a fresh shard cache. Both commitments must survive.
            let mut isolated = setup_network_with_participants(
                context.child("isolated"),
                NZUsize!(1),
                [peers[0].clone()],
                1024 * 1024,
            )
            .await;
            let recovered = start(&mut isolated, 0, "recovered").await;
            for block in [a, b] {
                let stored = recovered.mailbox.get_block(&block.digest()).await.unwrap();
                assert_eq!(stored.commitment(), block.commitment());
            }
        });
    }

    #[rstest]
    #[case::missing(false)]
    #[case::local(true)]
    #[test_traced("WARN")]
    fn test_coding_certify_pending_verify_fetches_by_commitment(#[case] local: bool) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Hold the shard engine while verification registers its local wait.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let me = participants[0].clone();
            let buffer = RecordingCodingBuffer::default();
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-certify-pending-verify",
                provider.clone(),
                buffer,
            )
            .await;
            let (shards, start) =
                shard_mailbox(context.child("shard_stack"), participants, provider.clone()).await;

            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new(),
                marshal: marshal.clone(),
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Drain Marshal while the shard engine still holds the gather request.
            let (candidate_ctx, candidate) = missing_candidate(me);
            let commitment = candidate.commitment();
            let round = candidate_ctx.round;
            let _verify_rx = marshaled.verify(
                candidate_ctx.clone(),
                commitment,
                History::anchored([candidate_ctx.parent.1]),
            );

            let certify_rx = marshaled.certify(
                round,
                commitment,
                History::anchored([candidate_ctx.parent.1]),
            );
            context.sleep(Duration::from_millis(1)).await;
            marshal.get_processed().await;
            assert!(
                resolver.fetches().is_empty(),
                "certification requested a block before the shard engine handled it"
            );

            // Only an unavailable block needs a peer request.
            if local {
                assert!(marshal.verified(round, candidate).await);
            } else {
                resolver.respond_to_next_fetch(candidate.encode());
            }
            start();

            // Both paths must complete verification of the same commitment.
            let result = certify_rx.await.expect("certify result missing");
            assert!(
                result,
                "pending verify should complete after certification recovery"
            );
            if local {
                assert!(resolver.fetches().is_empty());
                return;
            }
            assert!(
                resolver.wait_for_delivery_response().await,
                "block delivery should validate"
            );
            let fetches = resolver.fetches();
            assert_eq!(fetches.len(), 1);
            assert_eq!(fetches[0].key, handler::Key::Block(commitment));
            assert_eq!(fetches[0].subscriber, handler::Annotation::Subscription);
        });
    }

    /// Registers a certification gate at view 5 of epoch 0 and at `notarized`, has the wrapper
    /// report a notarization at `notarized`, and returns whether the gate at view 5 of epoch 0
    /// remains.
    ///
    /// The wrapper takes the notarization as the activity of an engine, or with `certificate`
    /// as a certificate alone.
    fn epoch_zero_gate_remains(notarized: Round, certificate: bool) -> bool {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let me = participants[0].clone();
            let (marshal, _resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-epoch-gates",
                provider.clone(),
                RecordingCodingBuffer::default(),
            )
            .await;
            let shards =
                start_shard_mailbox(context.child("shard_stack"), participants, provider.clone())
                    .await;
            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new(),
                marshal,
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let (_, candidate) = missing_candidate(me);
            let commitment = candidate.commitment();
            let earlier_round = Round::new(Epoch::zero(), View::new(5));
            for round in [earlier_round, notarized] {
                let (_, gate) = oneshot::channel();
                marshaled.gates().insert(round, commitment, gate);
            }
            let proposal = Proposal::new(notarized, View::zero(), commitment);
            let notarization = CodingHarness::make_notarization(proposal, &schemes, QUORUM);
            if certificate {
                marshaled.report_certificate(CertificateActivity::Notarization(notarization));
            } else {
                marshaled.report(Activity::Notarization(notarization));
            }

            // Certification of the notarized round follows its notarization, so the report
            // must keep its gate.
            assert!(
                marshaled.gates().take(notarized, commitment).is_some(),
                "the notarized round must keep its gate"
            );
            marshaled.gates().take(earlier_round, commitment).is_some()
        })
    }

    /// An activity of a later epoch shows that the engine of every earlier epoch was retired,
    /// so reporting it releases the gates of earlier epochs without waiting for a finalization.
    #[test_traced("WARN")]
    fn test_coding_later_epoch_activity_releases_earlier_epoch() {
        let notarized = Round::new(Epoch::new(1), View::new(1));
        assert!(!epoch_zero_gate_remains(notarized, false));
    }

    /// Within an epoch only a finalization prunes, so a notarization at a later view keeps the
    /// gates of earlier views.
    #[test_traced("WARN")]
    fn test_coding_same_epoch_activity_keeps_gates() {
        let notarized = Round::new(Epoch::zero(), View::new(7));
        assert!(epoch_zero_gate_remains(notarized, false));
    }

    /// A certificate reported alone releases what the same certificate releases as the activity
    /// of an engine: every earlier epoch, and nothing within its own epoch.
    #[test_traced("WARN")]
    fn test_coding_certificate_report_releases_earlier_epoch_only() {
        let later_epoch = Round::new(Epoch::new(1), View::new(1));
        assert!(!epoch_zero_gate_remains(later_epoch, true));
        let same_epoch = Round::new(Epoch::zero(), View::new(7));
        assert!(epoch_zero_gate_remains(same_epoch, true));
    }

    /// Certification shares a pending verifier's ownership of a transiently buffered block
    /// after the shard buffer evicts it.
    #[test_traced("WARN")]
    fn test_coding_certify_retains_transient_buffer_hit_through_eviction() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let me = participants[0].clone();
            let buffer = RecordingCodingBuffer::default();
            let (marshal, _resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("actor_stack"),
                "coding-certify-transient-buffer",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let shards =
                start_shard_mailbox(context.child("shard_stack"), participants, provider.clone())
                    .await;

            // The gated application holds verification open until the eviction is observed.
            let (application, verify_started, release_verify): (
                GatedVerifyingApp<CodingB, S>,
                _,
                _,
            ) = GatedVerifyingApp::new();
            let cfg = MarshaledConfig {
                application,
                marshal: marshal.clone(),
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let (candidate_ctx, candidate) = missing_candidate(me);
            let commitment = candidate.commitment();
            let round = candidate_ctx.round;

            // The next lookup returns ownership while removing the buffer entry, modeling
            // shard engine eviction.
            buffer.insert_transient(candidate);
            let commitments: Arc<[_]> = Arc::from([candidate_ctx.parent.1]);
            let _verify_rx = marshaled.verify(
                candidate_ctx,
                commitment,
                History::anchored(commitments.clone()),
            );
            let certify_rx = marshaled.certify(round, commitment, History::anchored(commitments));

            // This request follows the verifier's subscription in the marshal mailbox.
            // By the time it returns, the lookup has consumed the transient entry.
            marshal.get_processed().await;
            verify_started
                .await
                .expect("application verification must start");
            assert!(
                !buffer.contains(commitment),
                "the buffered block must be evicted before verification completes"
            );

            // Once verification is released, certification completes through the shared gate
            // and the block is stored.
            release_verify
                .send(())
                .expect("verification task must keep its release receiver");
            assert!(
                certify_rx.await.expect("certify result missing"),
                "certify should succeed via the shared verification gate"
            );
            assert!(marshal.get_block(&commitment.block()).await.is_some());
        });
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_finalize_good_links() {
        for seed in 0..5 {
            let r1 = harness::finalize::<CodingHarness>(seed, LINK, false);
            let r2 = harness::finalize::<CodingHarness>(seed, LINK, false);
            assert_eq!(r1, r2);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_finalize_bad_links() {
        for seed in 0..5 {
            let r1 = harness::finalize::<CodingHarness>(seed, UNRELIABLE_LINK, false);
            let r2 = harness::finalize::<CodingHarness>(seed, UNRELIABLE_LINK, false);
            assert_eq!(r1, r2);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_finalize_good_links_quorum_sees_finalization() {
        for seed in 0..5 {
            let r1 = harness::finalize::<CodingHarness>(seed, LINK, true);
            let r2 = harness::finalize::<CodingHarness>(seed, LINK, true);
            assert_eq!(r1, r2);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_finalize_bad_links_quorum_sees_finalization() {
        for seed in 0..5 {
            let r1 = harness::finalize::<CodingHarness>(seed, UNRELIABLE_LINK, true);
            let r2 = harness::finalize::<CodingHarness>(seed, UNRELIABLE_LINK, true);
            assert_eq!(r1, r2);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_hailstorm_restarts() {
        for seed in 0..2 {
            let r1 = harness::hailstorm::<CodingHarness>(seed, 4, 4, 1, LINK);
            let r2 = harness::hailstorm::<CodingHarness>(seed, 4, 4, 1, LINK);
            assert_eq!(r1, r2);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_hailstorm_multi_restarts() {
        for seed in 0..2 {
            let r1 = harness::hailstorm::<CodingHarness>(seed, 4, 4, 2, LINK);
            let r2 = harness::hailstorm::<CodingHarness>(seed, 4, 4, 2, LINK);
            assert_eq!(r1, r2);
        }
    }

    /// A longer storm crosses the epoch boundary while validators are down, so
    /// recovery backfills certificates from a later epoch than the one the
    /// restarted validator last stored.
    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_coding_hailstorm_restarts_across_epochs() {
        let _ = harness::hailstorm::<CodingHarness>(13, 5, 5, 2, LINK);
    }

    #[test_traced("WARN")]
    fn test_coding_ack_pipeline_backlog() {
        harness::ack_pipeline_backlog::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_ack_pipeline_backlog_persists_on_restart() {
        harness::ack_pipeline_backlog_persists_on_restart::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_surfaces_block_without_finalization() {
        harness::restart_surfaces_block_without_finalization::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_reads_cached_finalization() {
        harness::restart_reads_cached_finalization::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_during_view_prune() {
        harness::restart_during_view_prune::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_restores_reported_finalization_after_interrupted_sync() {
        harness::restart_restores_reported_finalization_after_interrupted_sync::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_holds_block_until_delivered_finalization_is_stored() {
        harness::restart_holds_block_until_delivered_finalization_is_stored::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_dispatches_through_highest_cached_finalization() {
        harness::restart_dispatches_through_highest_cached_finalization::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_delivers_cached_block_below_uncached_block() {
        harness::restart_delivers_cached_block_below_uncached_block::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_holds_block_below_lost_finalized_block() {
        harness::restart_holds_block_below_lost_finalized_block::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_holds_block_while_restored_finalization_syncs() {
        harness::restart_holds_block_while_restored_finalization_syncs::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_keeps_processed_height_above_archived_tip() {
        harness::restart_keeps_processed_height_above_archived_tip::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_delivers_covered_block_below_gap() {
        harness::restart_delivers_covered_block_below_gap::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_restores_cached_finalization_above_gap() {
        harness::restart_restores_cached_finalization_above_gap::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_skips_empty_heights_above_tip() {
        harness::restart_skips_empty_heights_above_tip::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_restart_restores_finalization_below_gap_before_floor() {
        harness::restart_restores_finalization_below_gap_before_floor::<CodingHarness>();
    }

    #[rstest]
    #[test_traced("WARN")]
    fn issue_5831_regression(#[values(false, true)] gap: bool) {
        harness::issue_5831_regression::<CodingHarness>(gap);
    }

    #[rstest]
    #[test_traced("WARN")]
    fn live_floor_after_anchor(#[values(false, true)] proof_first: bool) {
        harness::live_floor_after_anchor::<CodingHarness>(proof_first);
    }

    #[test_traced("WARN")]
    fn test_coding_anchor_and_successor_follow_finalized_storage() {
        harness::anchor_and_successor_follow_finalized_storage::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_absent_position_has_no_successor() {
        harness::absent_position_has_no_successor::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_start_anchor_starts_above_anchor_and_closes_epoch() {
        harness::start_anchor_starts_above_anchor_and_closes_epoch::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_start_anchor_advances_floor_and_keeps_history() {
        harness::start_anchor_advances_floor_and_keeps_history::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_pending_anchor_completes_on_restart_without_walkback() {
        harness::pending_anchor_completes_on_restart_without_walkback::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_pending_anchor_without_block_clears_on_restart() {
        harness::pending_anchor_without_block_clears_on_restart::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_conflicting_start_anchor_keeps_processed_height() {
        harness::conflicting_start_anchor_keeps_processed_height::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_genesis_restart_after_height_one_floor_stores_genesis() {
        harness::genesis_restart_after_height_one_floor_stores_genesis::<CodingHarness>();
    }

    #[rstest]
    // The archived tip is the finalization of block three, above the repaired block.
    #[case::below_tip(false)]
    // The archived tip is the finalization of the repaired block.
    #[case::at_tip(true)]
    #[test_traced("WARN")]
    fn test_coding_repaired_block_waits_for_durability_at_or_below_tip(
        #[case] repair_at_tip: bool,
    ) {
        harness::repaired_block_waits_for_durability_at_or_below_tip::<CodingHarness>(
            repair_at_tip,
        );
    }

    #[test_traced("WARN")]
    fn test_coding_block_waits_for_durable_finalization_above_it() {
        harness::block_waits_for_durable_finalization_above_it::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_reported_finalization_sync_precedes_block_write() {
        harness::reported_finalization_sync_precedes_block_write::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_dispatch_while_next_finalization_syncs() {
        harness::dispatch_while_next_finalization_syncs::<CodingHarness>();
    }

    #[rstest]
    #[test_traced("WARN")]
    fn test_coding_archive_shutdown_during_finalization_sync(#[values(false, true)] failed: bool) {
        harness::archive_shutdown_during_finalization_sync::<CodingHarness>(failed);
    }

    #[test_traced("WARN")]
    fn test_coding_shutdown_during_floor_cache_sync() {
        harness::shutdown_during_floor_cache_sync::<CodingHarness>();
    }

    #[rstest]
    #[test_traced("WARN")]
    fn test_coding_shutdown_during_blocking_sync(
        #[values(
            harness::SyncPoint::Progress,
            harness::SyncPoint::FloorMetadata,
            harness::SyncPoint::PeerBlock
        )]
        point: harness::SyncPoint,
        #[values(
            commonware_runtime::Error::Closed,
            commonware_runtime::Error::Aborted,
            commonware_runtime::Error::WriteFailed
        )]
        error: commonware_runtime::Error,
    ) {
        harness::shutdown_during_blocking_sync::<CodingHarness>(point, error);
    }

    #[rstest]
    #[test_traced("WARN")]
    fn test_coding_shutdown_cancels_archive_wait(#[values(false, true)] failed: bool) {
        harness::shutdown_cancels_archive_wait::<CodingHarness>(failed);
    }

    #[test_traced("WARN")]
    fn test_coding_late_notarized_reply_reuses_verified_block() {
        harness::late_notarized_reply_reuses_verified_block::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_delivered_finalization_skips_cache() {
        harness::delivered_finalization_skips_cache::<CodingHarness>();
    }

    /// The cache finds a finalization by block digest, and one digest can have several coding
    /// commitments. Restart does not restore a cached finalization that names another commitment
    /// than the stored block has, so the block stays held.
    #[test_traced("WARN")]
    fn test_coding_restart_ignores_cached_finalization_of_other_commitment() {
        const PREFIX: &str = "coding-restore-other-commitment";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Encode one block under two coding configurations. The digests match and the
            // commitments differ.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = genesis_block();
            let round = Round::new(Epoch::zero(), View::new(1));
            let ctx = CodingCtx {
                round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis)),
            };
            let block = make_coding_block(ctx, genesis.digest(), Height::new(1), 100);
            let coding = coding_config_for_participants(NUM_VALIDATORS as u16);
            let other = CodingConfig {
                minimum_shards: coding.minimum_shards.checked_add(1).unwrap(),
                extra_shards: NZU16!(coding.extra_shards.get() - 1),
            };
            let stored: TestCodedBlock = encode_block(block.clone(), coding);
            let cached: TestCodedBlock = encode_block(block.clone(), other);
            assert_eq!(stored.digest(), cached.digest());
            assert_ne!(stored.commitment(), cached.commitment());

            // Store the block under the first commitment with no finalization by height, and cache
            // a finalization that names the second commitment.
            let config = test_config(PREFIX, ConstantProvider::new(schemes[0].clone()));
            let (certificates, blocks) =
                immutable_finalized_stores(&context, PREFIX, &config).await;
            let blocks = blocks
                .put(
                    block.height().get(),
                    block.digest(),
                    &StoredCodedBlock::from(stored),
                )
                .await
                .expect("seeded block must be stored")
                .sync()
                .await
                .expect("seeded block must sync");
            let finalization = CodingHarness::make_finalization(
                Proposal::new(round, View::zero(), cached.commitment()),
                &schemes,
                QUORUM,
            );
            let cache = core::cache::Manager::<_, TestCodingVariant, S>::init(
                context.child("seed_cache"),
                core::cache::Config {
                    partition_prefix: format!("{PREFIX}-cache"),
                    prunable_items_per_section: config.prunable_items_per_section,
                    replay_buffer: config.replay_buffer,
                    key_write_buffer: config.key_write_buffer,
                    value_write_buffer: config.value_write_buffer,
                    key_page_cache: config.page_cache.clone(),
                },
                (),
                (),
            )
            .await;
            drop(
                cache
                    .put_finalization(round, block.digest(), &finalization)
                    .await,
            );
            assert!(
                blocks
                    .has(ArchiveID::Index(block.height().get()))
                    .await
                    .unwrap()
            );
            assert_eq!(certificates.last_index(), None);

            // Start marshal on those stores.
            let (actor, mailbox, _) = core::Actor::<_, TestCodingVariant, _, _, _, _, _>::init(
                context.child("actor"),
                certificates,
                blocks,
                config,
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<CodingB>::manual_ack();
            let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::zero());

            // The cached finalization does not name the stored block, so startup restores nothing.
            // The block is held and has no finalization.
            context.sleep(Duration::from_secs(1)).await;
            assert!(
                application.pending_ack_heights().is_empty(),
                "block must not be delivered under a finalization of another commitment"
            );
            assert_eq!(mailbox.get_info(Identifier::Latest).await, None);
            assert_eq!(mailbox.get_finalization(block.height()).await, None);
        });
    }

    /// Dispatch uses the finalized coded block without rereading the finalized archive.
    #[test_traced("WARN")]
    fn test_coding_dispatch_delivers_staged_block_without_archive_read() {
        const PARTITION_PREFIX: &str = "coding-staged-dispatch";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let config = test_config(PARTITION_PREFIX, ConstantProvider::new(schemes[0].clone()));
            let (finalizations_by_height, finalized_blocks) =
                immutable_finalized_stores(&context, PARTITION_PREFIX, &config).await;
            let finalized_blocks = Recording::new(finalized_blocks, |block| {
                std::ptr::from_ref(block.inner()).addr()
            });
            let ops = finalized_blocks.ops();
            let (actor, mut mailbox, _) = core::Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                config,
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<CodingB>::manual_ack();
            let _actor_handle = actor.start(
                application.clone(),
                RecordingCodingBuffer::default(),
                (resolver_rx, resolver),
            );
            assert_eq!(application.acknowledged().await, Height::zero());

            // Store a verified block, then finalize it through consensus.
            let genesis = genesis_block();
            let round = Round::new(Epoch::zero(), View::new(1));
            let ctx = CodingCtx {
                round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis)),
            };
            let block = make_coding_block(ctx, genesis.digest(), Height::new(1), 100);
            let coded: TestCodedBlock = encode_block(
                block.clone(),
                coding_config_for_participants(NUM_VALIDATORS as u16),
            );
            assert!(mailbox.verified(round, coded.clone()).await);
            let finalization = CodingHarness::make_finalization(
                Proposal::new(round, View::zero(), coded.commitment()),
                &schemes,
                QUORUM,
            );
            CodingHarness::report_finalization(&mut mailbox, finalization).await;
            assert_eq!(application.acknowledged().await, Height::new(1));

            let delivered = application
                .blocks()
                .get(&Height::new(1))
                .cloned()
                .expect("finalized block dispatched");
            assert_eq!(delivered.digest(), block.digest());
            let ops = ops.lock();
            let written = ops
                .iter()
                .position(|op| matches!(op, Op::Put(height, _) if *height == Height::new(1)))
                .expect("finalized block written");
            assert_eq!(
                ops[written],
                Op::Put(Height::new(1), Arc::as_ptr(&delivered).addr()),
                "storage must share the block payload dispatched to the application"
            );
            assert!(
                !ops[written..].contains(&Op::Get(Some(Height::new(1)))),
                "dispatch must not read the finalized block back from the archive: {ops:?}"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_coding_genesis_emitted_once() {
        harness::genesis_emitted_once::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_proposed_success_implies_recoverable_after_restart() {
        harness::proposed_success_implies_recoverable_after_restart::<CodingHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_coding_verified_success_implies_recoverable_after_restart() {
        harness::verified_success_implies_recoverable_after_restart::<CodingHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_coding_certified_success_implies_recoverable_after_restart() {
        harness::certified_success_implies_recoverable_after_restart::<CodingHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_coding_delivery_visibility_implies_recoverable_after_restart() {
        harness::delivery_visibility_implies_recoverable_after_restart::<CodingHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_coding_sync_height_floor() {
        harness::sync_height_floor::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_prune_finalized_archives() {
        harness::prune_finalized_archives::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_floor_retains_processed_predecessor() {
        harness::floor_retains_processed_predecessor::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_rejects_block_delivery_below_floor() {
        harness::reject_stale_block_delivery_after_floor_update::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_subscribe_basic_block_delivery() {
        harness::subscribe_basic_block_delivery::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_subscribe_multiple_subscriptions() {
        harness::subscribe_multiple_subscriptions::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_subscribe_canceled_subscriptions() {
        harness::subscribe_canceled_subscriptions::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_subscribe_blocks_from_different_sources() {
        harness::subscribe_blocks_from_different_sources::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_get_info_basic_queries_present_and_missing() {
        harness::get_info_basic_queries_present_and_missing::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_get_info_latest_progression_multiple_finalizations() {
        harness::get_info_latest_progression_multiple_finalizations::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_get_block_by_height_and_latest() {
        harness::get_block_by_height_and_latest::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_get_block_by_commitment_from_sources_and_missing() {
        harness::get_block_by_commitment_from_sources_and_missing::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_get_finalization_by_height() {
        harness::get_finalization_by_height::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_hint_finalized_triggers_fetch() {
        harness::hint_finalized_triggers_fetch::<CodingHarness>();
    }

    /// Coding marshal streams selected blocks forward across finalized history, below an anchored
    /// history, and below a suffix.
    #[test_traced("WARN")]
    fn test_coding_blocks_forward_range() {
        harness::blocks_forward_range::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_finalize_same_height_different_views() {
        harness::finalize_same_height_different_views::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_certify_persists_equivocated_block() {
        harness::certify_persists_equivocated_block::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_verified_after_restart_reverify_same_round_implies_recoverable() {
        harness::verified_after_restart_reverify_same_round_implies_recoverable::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_certify_after_restart_reverify_same_round_implies_recoverable() {
        harness::certify_after_restart_reverify_same_round_implies_recoverable::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_certify_at_later_view_survives_earlier_view_pruning() {
        harness::certify_at_later_view_survives_earlier_view_pruning::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_certify_first_block_fetches_genesis_parent() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            let round = Round::new(Epoch::zero(), View::new(1));
            let block_ctx = CodingCtx {
                round,
                leader: me.clone(),
                parent: (View::zero(), genesis_parent_commitment),
            };
            let block = make_coding_block(block_ctx.clone(), genesis.digest(), Height::new(1), 100);
            let coded_block = encode_block(block.clone(), coding_config);
            let commitment = coded_block.commitment();
            shards.disperse(round, coded_block);

            context.sleep(Duration::from_millis(10)).await;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal,
                shards,
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let shard_validity = marshaled
                .verify(
                    block_ctx.clone(),
                    commitment,
                    History::anchored([block_ctx.parent.1]),
                )
                .await
                .expect("verify result missing");
            assert!(shard_validity, "shard validity should pass");

            let certify_result = marshaled
                .certify(round, commitment, History::anchored([block_ctx.parent.1]))
                .await
                .expect("certify result missing");
            assert!(
                certify_result,
                "height-1 block should certify with genesis as parent"
            );
        });
    }

    /// Gap repair archives a finalized block's ancestor that only the shard engine holds.
    ///
    /// The parent (height 1) and descendant (height 2) are cached only in the shard engine, and
    /// only the descendant has a finalization.
    #[test_traced("WARN")]
    fn test_coding_repair_reads_buffer_only_ancestor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let mut marshal = setup.mailbox;
            let shards = setup.extra;

            // Build a 2-block chain: parent at height 1, descendant at height 2.
            let parent_block = CodingHarness::make_test_block(
                Sha256::hash(&[b""]),
                CodingHarness::genesis_parent_commitment(NUM_VALIDATORS as u16),
                Height::new(1),
                1,
                NUM_VALIDATORS as u16,
            );
            let parent_digest = CodingHarness::digest(&parent_block);
            let parent_commitment = CodingHarness::commitment(&parent_block);

            let descendant_block = CodingHarness::make_test_block(
                parent_digest,
                parent_commitment,
                Height::new(2),
                2,
                NUM_VALIDATORS as u16,
            );
            let descendant_commitment = CodingHarness::commitment(&descendant_block);

            // Cache both blocks in the shard engine only.
            shards.disperse(Round::new(Epoch::new(0), View::new(1)), parent_block);
            shards.disperse(Round::new(Epoch::new(0), View::new(2)), descendant_block);
            assert!(shards.get(parent_commitment).await.is_some());
            assert!(shards.get(descendant_commitment).await.is_some());

            // Report finalization for the descendant only. The parent has no finalization, so
            // repair must walk the descendant's parent link and read the parent from the shard
            // engine.
            let descendant_proposal = Proposal {
                round: Round::new(Epoch::new(0), View::new(2)),
                parent: View::new(1),
                payload: descendant_commitment,
            };
            let descendant_finalization =
                CodingHarness::make_finalization(descendant_proposal, &schemes, QUORUM);
            CodingHarness::report_finalization(&mut marshal, descendant_finalization).await;

            // Archiving the descendant runs repair, which archives the parent.
            while marshal.get_block(Height::new(2)).await.is_none() {
                reschedule().await;
            }
            let parent = marshal.get_block(Height::new(1)).await;
            assert_eq!(
                parent.map(|block| block.commitment()),
                Some(parent_commitment),
                "repair must archive the parent from the shard engine"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_coding_init_processed_height() {
        harness::init_processed_height::<CodingHarness>();
    }

    #[test_traced("INFO")]
    fn test_coding_broadcast_caches_block() {
        harness::broadcast_caches_block::<CodingHarness>();
    }

    #[test_traced("WARN")]
    fn test_coding_scheme_change() {
        harness::scheme_change::<CodingHarness>();
    }

    /// Test that certifying a lower-view block after a higher-view block succeeds.
    ///
    /// This is a critical test for crash recovery scenarios where a validator may need
    /// to certify blocks in non-sequential view order.
    #[test_traced("INFO")]
    fn test_certify_lower_view_after_higher_view() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();

            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            // Create parent block at height 1
            let parent_ctx = CodingCtx {
                round: Round::new(Epoch::new(0), View::new(1)),
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let parent_digest = parent.digest();
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(Round::new(Epoch::new(0), View::new(1)), coded_parent);

            // Block A at view 5 (height 2), created with context matching what verify will receive
            let round_a = Round::new(Epoch::new(0), View::new(5));
            let context_a = CodingCtx {
                round: round_a,
                leader: me.clone(),
                parent: (View::new(1), parent_commitment),
            };
            let block_a = make_coding_block(context_a.clone(), parent_digest, Height::new(2), 200);
            let coded_block_a = encode_block(block_a.clone(), coding_config);
            let commitment_a = coded_block_a.commitment();
            shards.disperse(round_a, coded_block_a);

            // Block B at view 10 (height 2, different block same height, as could happen with
            // different proposers or re-proposals)
            let round_b = Round::new(Epoch::new(0), View::new(10));
            let context_b = CodingCtx {
                round: round_b,
                leader: me.clone(),
                parent: (View::new(1), parent_commitment),
            };
            let block_b = make_coding_block(context_b.clone(), parent_digest, Height::new(2), 300);
            let coded_block_b = encode_block(block_b.clone(), coding_config);
            let commitment_b = coded_block_b.commitment();
            shards.disperse(round_b, coded_block_b);

            context.sleep(Duration::from_millis(10)).await;

            // Step 1: Verify block A at view 5
            let _ = marshaled
                .verify(
                    context_a.clone(),
                    commitment_a,
                    History::anchored([
                        genesis_coding_commitment(&genesis_block()),
                        context_a.parent.1,
                    ]),
                )
                .await;

            // Step 2: Verify block B at view 10
            let _ = marshaled
                .verify(
                    context_b.clone(),
                    commitment_b,
                    History::anchored([
                        genesis_coding_commitment(&genesis_block()),
                        context_b.parent.1,
                    ]),
                )
                .await;

            // Step 3: Certify block B at view 10 FIRST
            let certify_b = marshaled.certify(
                round_b,
                commitment_b,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    context_b.parent.1,
                ]),
            );
            assert!(
                certify_b.await.unwrap(),
                "Block B certification should succeed"
            );

            // Step 4: Certify block A at view 5 (should succeed)
            let certify_a = marshaled.certify(
                round_a,
                commitment_a,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    context_a.parent.1,
                ]),
            );

            // Use select with timeout to detect never-resolving receiver
            select! {
                result = certify_a => {
                    assert!(result.unwrap(), "Block A certification should succeed");
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("Block A certification timed out");
                },
            }
        })
    }

    /// Regression test for re-proposal validation in optimistic_verify.
    ///
    /// Verifies that:
    /// 1. Valid re-proposals at epoch boundaries are accepted
    /// 2. Invalid re-proposals (not at epoch boundary) are rejected
    ///
    /// A re-proposal occurs when the parent digest equals the block being verified,
    /// meaning the same block is being proposed again in a new view.
    #[test_traced("INFO")]
    fn test_marshaled_reproposal_validation() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            setup_network_links(&mut oracle, &participants[..2], LINK).await;
            let reproposer_control = oracle.control(participants[1].clone());
            let (mut reproposer_sender, _reproposer_receiver) =
                reproposer_control.register(2, TEST_QUOTA).await.unwrap();
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            // Build a chain up to just below the epoch boundary (height 19 is the last
            // block in epoch 0 with BLOCKS_PER_EPOCH=20, since epoch 0 covers heights
            // 0-19), so the boundary block below chains onto height 18.
            let mut parent = genesis.digest();
            let mut last_view = View::zero();
            let mut last_commitment = genesis_commitment();

            // Capture a genuinely-chained non-boundary block (height 10) so Test 2
            // can re-propose one that validates cleanly under its own embedded
            // context. Without this, a certify rejection there could come from an
            // ancestry error rather than the re-proposal boundary gate under test.
            let mut non_boundary = None;
            for i in 1..BLOCKS_PER_EPOCH.get() - 1 {
                let round = Round::new(Epoch::new(0), View::new(i));
                let ctx = CodingCtx {
                    round,
                    leader: me.clone(),
                    parent: (last_view, last_commitment),
                };
                let block = make_coding_block(ctx, parent, Height::new(i), i * 100);
                let coded_block = encode_block(block.clone(), coding_config);
                last_commitment = coded_block.commitment();
                if i == 10 {
                    non_boundary = Some((View::new(i), last_commitment));
                }
                shards.disperse(round, coded_block);
                parent = block.digest();
                last_view = View::new(i);
            }
            let (non_boundary_view, non_boundary_commitment) =
                non_boundary.expect("chain includes a non-boundary block");

            // Create the epoch boundary block (height 19, last block in epoch 0)
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_round = Round::new(Epoch::new(0), View::new(boundary_height.get()));
            let boundary_context = CodingCtx {
                round: boundary_round,
                leader: me.clone(),
                parent: (last_view, last_commitment),
            };
            let boundary_block = make_coding_block(
                boundary_context.clone(),
                parent,
                boundary_height,
                boundary_height.get() * 100,
            );
            let coded_boundary = encode_block(boundary_block.clone(), coding_config);
            let boundary_commitment = coded_boundary.commitment();
            shards.gather(boundary_commitment, boundary_round);
            shards.disperse(boundary_round, coded_boundary.clone());

            context.sleep(Duration::from_millis(10)).await;

            // Test 1: Valid re-proposal at epoch boundary should be accepted
            // Re-proposal context: parent digest equals the block being verified
            // Re-proposals happen within the same epoch when the parent is the last block
            //
            // In the coding marshal, verify() returns shard validity while deferred_verify
            // runs in the background. We call verify() to register the certification gate task,
            // then certify() returns the deferred_verify result.
            let reproposal_round = Round::new(Epoch::new(0), View::new(20));
            let reproposal_context = CodingCtx {
                round: reproposal_round,
                leader: participants[1].clone(),
                parent: (View::new(boundary_height.get()), boundary_commitment), // Parent IS the boundary block
            };

            // Call verify to kick off deferred verification.
            // We must await the verify result to ensure the certification gate task is
            // registered before calling certify.
            let shard_validity = marshaled
                .verify(
                    reproposal_context.clone(),
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                shard_validity.unwrap(),
                "Re-proposal verify should return true for shard validity"
            );

            let assigned = shards.subscribe_assigned_shard_verified(boundary_commitment);
            let assigned_shard = coded_boundary
                .shard(0)
                .expect("missing assigned shard")
                .encode();
            reproposer_sender.send(Recipients::One(me.clone()), assigned_shard, true);
            select! {
                result = assigned => result.expect("assigned shard sender dropped"),
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("assigned shard from reproposer was not accepted");
                },
            }

            // Use certify to get the actual deferred_verify result
            let certify_result = marshaled
                .certify(
                    reproposal_round,
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                certify_result.unwrap(),
                "Valid re-proposal at epoch boundary should be accepted"
            );

            // The same boundary commitment may be re-proposed again after the
            // first re-proposal certifies. Its parent view advances while its
            // parent payload remains the boundary commitment. Re-proposal
            // validation is intrinsic to the committed block and must return
            // the same result under both headers.
            let repeated_reproposal_round =
                Round::new(Epoch::new(0), View::new(boundary_height.get() + 2));
            let repeated_reproposal_context = CodingCtx {
                round: repeated_reproposal_round,
                leader: me.clone(),
                parent: (reproposal_round.view(), boundary_commitment),
            };
            let repeated_verify = marshaled
                .verify(
                    repeated_reproposal_context,
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                repeated_verify.unwrap(),
                "Repeated re-proposal should remain valid as the parent view advances"
            );
            let repeated_certify = marshaled
                .certify(
                    repeated_reproposal_round,
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                repeated_certify.unwrap(),
                "Repeated re-proposal certification should remain valid"
            );

            // Test 2: Invalid re-proposal (not at epoch boundary) should be
            // rejected. Re-propose the genuinely-chained height-10 block at view
            // 15. Because that block validates cleanly under its embedded context,
            // a certify rejection can only come from the re-proposal boundary gate,
            // not from an ancestry error.
            let invalid_reproposal_round = Round::new(Epoch::new(0), View::new(15));
            let invalid_reproposal_context = CodingCtx {
                round: invalid_reproposal_round,
                leader: me.clone(),
                parent: (non_boundary_view, non_boundary_commitment),
            };

            // Call verify to kick off deferred verification.
            // We must await the verify result to ensure the certification gate task is
            // registered before calling certify.
            let shard_validity = marshaled
                .verify(
                    invalid_reproposal_context,
                    non_boundary_commitment,
                    History::suffix([non_boundary_commitment]),
                )
                .await;
            assert!(
                !shard_validity.unwrap(),
                "Invalid re-proposal verify should return false"
            );

            // Use certify to get the actual deferred_verify result
            let certify_result = marshaled
                .certify(
                    invalid_reproposal_round,
                    non_boundary_commitment,
                    History::suffix([non_boundary_commitment]),
                )
                .await;
            assert!(
                !certify_result.unwrap(),
                "Invalid re-proposal (not at epoch boundary) should be rejected"
            );

            // Test 3: Re-proposal with mismatched epoch should be rejected, since re-proposals must
            // be in the same epoch as the block.
            let cross_epoch_reproposal_round = Round::new(Epoch::new(1), View::new(20));
            let cross_epoch_reproposal_context = CodingCtx {
                round: cross_epoch_reproposal_round,
                leader: me.clone(),
                parent: (View::new(boundary_height.get()), boundary_commitment),
            };

            // Call verify to kick off deferred verification.
            // We must await the verify result to ensure the certification gate task is
            // registered before calling certify.
            let shard_validity = marshaled
                .verify(
                    cross_epoch_reproposal_context.clone(),
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                !shard_validity.unwrap(),
                "Cross-epoch re-proposal verify should return false"
            );

            // Use certify to get the actual deferred_verify result
            let certify_result = marshaled
                .certify(
                    cross_epoch_reproposal_round,
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                !certify_result.unwrap(),
                "Re-proposal with mismatched epoch should be rejected"
            );

            // Note: Tests for certify-only paths (crash recovery scenarios) are not included here
            // because they require multiple validators to reconstruct blocks from shards. In a
            // single-validator test setup, block reconstruction fails due to insufficient shards.
            // These paths are tested in integration tests with multiple validators.
        })
    }

    /// An invalid re-proposal must not open shard reconstruction for its payload.
    ///
    /// A re-proposal's consensus round is not bound to its payload because the context
    /// digest check is skipped: the block carries the context of its original proposal.
    /// The shard engine resolves the participant set from the announced round's epoch, so
    /// announcing before the boundary check lets a leader bind a commitment to a round it
    /// was never proposed in and misclassify shards from honest peers.
    #[test_traced("INFO")]
    fn test_invalid_reproposal_does_not_open_reconstruction() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            setup_network_links(&mut oracle, &participants[..2], LINK).await;
            let reproposer_control = oracle.control(participants[1].clone());
            let (mut reproposer_sender, _reproposer_receiver) =
                reproposer_control.register(2, TEST_QUOTA).await.unwrap();
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Store a mid-epoch block in core marshal without opening shard reconstruction.
            let original_round = Round::new(Epoch::new(0), View::new(5));
            let original_context = CodingCtx {
                round: original_round,
                leader: participants[1].clone(),
                parent: (View::new(4), genesis_commitment()),
            };
            let block = make_coding_block(
                original_context,
                Sha256::hash(&[b"parent"]),
                Height::new(5),
                500,
            );
            let coded_block: TestCodedBlock = encode_block(block.clone(), coding_config);
            let commitment = coded_block.commitment();
            assert!(marshal.verified(original_round, coded_block.clone()).await);
            assert!(shards.get(commitment).await.is_none());

            // Re-proposing the old block as epoch 1's genesis parent is invalid.
            // The payload is the parent, so `verify` takes the re-proposal path.
            let reproposal_round = Round::new(Epoch::new(1), View::new(1));
            let reproposal_context = CodingCtx {
                round: reproposal_round,
                leader: participants[1].clone(),
                parent: (View::zero(), commitment),
            };
            let assigned = shards.subscribe_assigned_shard_verified(commitment);
            let verdict = marshaled
                .verify(
                    reproposal_context,
                    commitment,
                    History::suffix([commitment]),
                )
                .await;
            assert!(!verdict.expect("re-proposal verdict missing"));

            // The re-proposer delivers this node's assigned shard. Without reconstruction
            // state it stays buffered, so assigned shard verification cannot complete.
            let assigned_shard = coded_block
                .shard(0)
                .expect("missing assigned shard")
                .encode();
            reproposer_sender.send(Recipients::One(me.clone()), assigned_shard, true);

            select! {
                _ = assigned => {
                    panic!("invalid re-proposal opened reconstruction for its payload");
                },
                _ = context.sleep(Duration::from_secs(1)) => {},
            }
        })
    }

    /// The shard engine's window can evict a commitment's record on either side of re-proposal
    /// verification. The re-proposal must remain live through core marshal's verified cache, while
    /// a `gather` call after eviction must recreate shard state needed before notarization.
    #[test_traced("WARN")]
    fn test_coding_reproposal_recreates_shard_state_after_eviction() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            setup_network_links(&mut oracle, &participants[..2], LINK).await;
            let reproposer_control = oracle.control(participants[1].clone());
            let (mut reproposer_sender, _reproposer_receiver) =
                reproposer_control.register(2, TEST_QUOTA).await.unwrap();
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Gathers a window of commitments in the views starting at `first`.
            let fill = |first: u64| {
                for view in first..first + harness::RECORDS.get() as u64 {
                    let commitment = TestCommitment::from((
                        Sha256::hash(&[&view.to_be_bytes()]),
                        Sha256::hash(&[b"filler_root"]),
                        Sha256::hash(&[b"filler_context"]),
                        coding_config,
                    ));
                    shards.gather(commitment, Round::new(Epoch::new(0), View::new(view)));
                }
            };

            // Build the epoch boundary block, store it in core marshal (the durable
            // backstop), and cache it in the shard engine.
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_round = Round::new(Epoch::new(0), View::new(boundary_height.get()));
            let boundary_context = CodingCtx {
                round: boundary_round,
                leader: me.clone(),
                parent: (View::new(boundary_height.get() - 1), genesis_commitment()),
            };
            let boundary_block = make_coding_block(
                boundary_context.clone(),
                Sha256::hash(&[b"parent"]),
                boundary_height,
                1900,
            );
            let coded_boundary: TestCodedBlock =
                encode_block(boundary_block.clone(), coding_config);
            let boundary_commitment = coded_boundary.commitment();
            assert!(
                marshal
                    .verified(boundary_round, coded_boundary.clone())
                    .await
            );
            shards.gather(boundary_commitment, boundary_round);
            shards.disperse(boundary_round, coded_boundary.clone());
            assert!(shards.get(boundary_commitment).await.is_some());

            // Records for a window of later views evict the cached block.
            fill(boundary_height.get() + 1);
            assert!(shards.get(boundary_commitment).await.is_none());

            // Re-propose the boundary block above those views in the same epoch.
            // Verification must fetch the block from the core backstop and call
            // `gather` again.
            let reproposal_round = Round::new(Epoch::new(0), View::new(40));
            let reproposal_context = CodingCtx {
                round: reproposal_round,
                leader: participants[1].clone(),
                parent: (View::new(boundary_height.get()), boundary_commitment),
            };
            let verdict = marshaled
                .verify(
                    reproposal_context,
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                verdict.expect("re-proposal verdict missing"),
                "re-proposal should verify from the core backstop after eviction"
            );

            // The recreated reconstruction state must accept this node's assigned
            // shard from the re-proposer (not the original leader).
            let assigned = shards.subscribe_assigned_shard_verified(boundary_commitment);
            let assigned_shard = coded_boundary
                .shard(0)
                .expect("missing assigned shard")
                .encode();
            reproposer_sender.send(Recipients::One(me.clone()), assigned_shard, true);
            select! {
                result = assigned => result.expect("assigned shard sender dropped"),
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("assigned shard was not accepted after state recreation");
                },
            }

            // Records for a window of later views evict the recreated shard state, so a new
            // assigned-shard subscription waits. The block persisted in core marshal remains,
            // and certification and caller-owned core subscriptions stay live through that
            // cache.
            fill(reproposal_round.view().get() + 1);
            let mut evicted = shards.subscribe_assigned_shard_verified(boundary_commitment);
            assert!(shards.get(boundary_commitment).await.is_none());
            assert!(matches!(
                evicted.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));

            let block = marshal
                .subscribe(boundary_commitment)
                .await
                .expect("core block subscription closed after shard eviction");
            assert_eq!(block.commitment(), boundary_commitment);

            let certify = marshaled
                .certify(
                    reproposal_round,
                    boundary_commitment,
                    History::suffix([boundary_commitment]),
                )
                .await;
            assert!(
                certify.expect("certify result missing"),
                "re-proposal should certify after eviction"
            );
        })
    }

    /// A participant that never held the payload cannot wait for shards it
    /// cannot yet classify. Re-proposal verification must acquire the block by
    /// its exact commitment and return the boundary verdict.
    #[test_traced("WARN")]
    fn test_coding_reproposal_verify_fetches_block_by_commitment() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants[..2].iter().cloned(),
                1024 * 1024,
            )
            .await;

            let v0_setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let v1_setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 1),
                &mut oracle,
                participants[1].clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await;
            setup_network_links(&mut oracle, &participants[..2], LINK).await;

            let v0_mailbox = v0_setup.mailbox;
            let v1_marshal = v1_setup.mailbox;
            let v1_shards = v1_setup.extra;

            let chain = coding_chain(participants[0].clone(), BLOCKS_PER_EPOCH.get() - 1);
            let (original_round, coded_block) = chain.last().unwrap().clone();
            let commitment = coded_block.commitment();

            // The peer serves the exact commitment from its durable block cache.
            assert!(
                v0_mailbox
                    .verified(original_round, coded_block.clone())
                    .await
            );

            // Validator 1 must acquire the selected commitment from the peer.
            assert!(v1_shards.get(commitment).await.is_none());
            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: v1_marshal.clone(),
                shards: v1_shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[1].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);
            let reproposal_context = CodingCtx {
                round: Round::new(Epoch::new(0), original_round.view().next()),
                leader: participants[1].clone(),
                parent: (original_round.view(), commitment),
            };
            let verdict = marshaled
                .verify(
                    reproposal_context.clone(),
                    commitment,
                    History::suffix([commitment]),
                )
                .await;
            assert!(
                verdict.expect("re-proposal verdict missing"),
                "re-proposal must verify after fetching the block by commitment"
            );
        })
    }

    #[test_traced("WARN")]
    fn test_marshaled_rejects_mismatched_context_digest() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Create parent block at height 1 so the commitment is well-formed.
            let parent_ctx = CodingCtx {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(Round::new(Epoch::zero(), View::new(1)), coded_parent);

            // Build a block with context A (commitment hash uses this context).
            let round_a = Round::new(Epoch::zero(), View::new(2));
            let context_a = CodingCtx {
                round: round_a,
                leader: me.clone(),
                parent: (View::new(1), parent_commitment),
            };
            let block_a = make_coding_block(context_a, parent.digest(), Height::new(2), 200);
            let coded_block_a: CodedBlock<_, ReedSolomon<Sha256>, Sha256> =
                encode_block(block_a.clone(), coding_config);
            let commitment_a = coded_block_a.commitment();

            // Verify using a different consensus context B (hash mismatch).
            let round_b = Round::new(Epoch::zero(), View::new(3));
            let context_b = CodingCtx {
                round: round_b,
                leader: participants[1].clone(),
                parent: (View::new(1), parent_commitment),
            };

            let verify_rx = marshaled.verify(
                context_b.clone(),
                commitment_a,
                History::anchored([context_b.parent.1]),
            );
            select! {
                result = verify_rx => {
                    assert!(
                        !result.unwrap(),
                        "mismatched context digest should be rejected"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("verify should reject mismatched context digest promptly");
                },
            }
        })
    }

    /// A re-proposal and its certification can receive the same transient delivery.
    #[rstest]
    #[test_traced("WARN")]
    fn certification_keeps_the_delivered_boundary_block(#[values(false, true)] cancel: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Re-propose the last block of the epoch in the following view.
            let Fixture {
                schemes,
                participants,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (marshal, mut held) = held_marshal::<TestCodingVariant>(context.child("marshal"));
            let mut wrapper = child_proposer(context.child("wrapper"), marshal, schemes[0].clone());
            let (original, block) =
                coding_chain(participants[1].clone(), BLOCKS_PER_EPOCH.get() - 1)
                    .pop()
                    .unwrap();
            let block = Arc::new(block);
            let payload = block.commitment();
            let round = Round::new(original.epoch(), original.view().next());
            let ctx = CodingCtx {
                round,
                leader: participants[1].clone(),
                parent: (original.view(), payload),
            };
            let history = History::suffix([payload]);
            let verify = wrapper.verify(ctx, payload, history.clone());
            let mut certify = wrapper.certify(round, payload, history);

            // Both owners receive the block before either worker can consume it.
            let requests = [held.recv().await, held.recv().await];
            for request in requests {
                let Some(core::Message::Acquire {
                    commitment,
                    fetch: true,
                    response,
                    ..
                }) = request
                else {
                    panic!("expected an acquisition of the boundary block")
                };
                assert_eq!(commitment, payload);
                assert!(response.send(block.clone()).is_ok());
            }
            if cancel {
                drop(verify);
            }

            // The surviving owner must persist this copy without another acquisition.
            let message = held.recv().await.unwrap();
            let (stored_round, stored, ack) = match message {
                core::Message::Certified {
                    round, block, ack, ..
                } if cancel => (round, block, ack),
                core::Message::Verified {
                    round, block, ack, ..
                } if !cancel => (round, block, ack),
                other => panic!("expected a write, received {}", other.name()),
            };
            assert_eq!(stored_round, round);
            assert_eq!(stored.commitment(), payload);
            assert_eq!(certify.try_recv(), Err(TryRecvError::Empty));
            assert!(ack.send(commonware_runtime::Handle::ready(Ok(()))).is_ok());
            assert!(certify.await.unwrap());
        });
    }

    #[test_traced("WARN")]
    fn test_reproposal_certify_recovers_after_verify_receiver_drop() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            // Build a valid boundary re-proposal, but keep it unavailable until
            // after the optimistic verify receiver has been dropped.
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_round = Round::new(Epoch::zero(), View::new(boundary_height.get()));
            let boundary_context = CodingCtx {
                round: boundary_round,
                leader: me.clone(),
                parent: (View::zero(), genesis_commitment()),
            };
            let boundary_block = make_coding_block(
                boundary_context,
                genesis.digest(),
                boundary_height,
                boundary_height.get() * 100,
            );
            let coded_boundary = encode_block(boundary_block.clone(), coding_config);
            let boundary_commitment = coded_boundary.commitment();
            let reproposal_round = Round::new(Epoch::zero(), View::new(boundary_height.get() + 1));
            let reproposal_context = CodingCtx {
                round: reproposal_round,
                leader: me,
                parent: (View::new(boundary_height.get()), boundary_commitment),
            };

            // Start verify, then drop the receiver before the block is available.
            let verify_rx = marshaled.verify(
                reproposal_context,
                boundary_commitment,
                History::suffix([boundary_commitment]),
            );
            drop(verify_rx);
            context.sleep(Duration::from_millis(10)).await;

            shards.disperse(boundary_round, coded_boundary);
            context.sleep(Duration::from_millis(10)).await;

            // Certify should not return the stale closed certification gate task; it
            // should recover through the embedded-context certification path.
            let certify_rx = marshaled.certify(
                reproposal_round,
                boundary_commitment,
                History::suffix([boundary_commitment]),
            );
            select! {
                result = certify_rx => {
                    assert!(
                        result.expect("certify result missing"),
                        "certify should recover after verify receiver drop"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("certify should recover after verify receiver drop");
                },
            }
        })
    }

    #[test_traced("WARN")]
    fn test_reproposal_missing_block_does_not_synthesize_false() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let mut senders = Vec::new();
            for peer in &participants[1..3] {
                let (sender, _) = oracle
                    .control(peer.clone())
                    .register(2, TEST_QUOTA)
                    .await
                    .unwrap();
                senders.push(sender);
            }
            setup_network_links(&mut oracle, &participants[..3], LINK).await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Re-proposal payload with valid coding config, but no decodable block.
            let (missing_payload, missing_shards) = undecodable(me.clone());
            let round = Round::new(Epoch::zero(), View::new(1));
            let reproposal_context = CodingCtx {
                round,
                leader: me.clone(),
                parent: (View::zero(), missing_payload),
            };

            // Verify must not synthesize `false` when the block cannot be fetched.
            let mut verify_rx = marshaled.verify(
                reproposal_context.clone(),
                missing_payload,
                History::anchored([reproposal_context.parent.1]),
            );

            // Register a local wait alongside the verifier's acquisition. Marshal ends
            // the local wait when it handles the failed reconstruction.
            let local = marshal.subscribe(missing_payload);
            marshal.get_processed().await;
            shards.gather(missing_payload, round);
            for (sender, shard) in senders.iter_mut().zip(&missing_shards[1..]) {
                sender.send(Recipients::One(me.clone()), shard.encode(), true);
            }

            select! {
                result = local => {
                    assert!(result.is_err(), "failed reconstruction must end the local wait");
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("failed reconstruction must end the local wait promptly");
                },
            }

            // Give any verifier woken alongside the local waiter a turn to respond.
            assert!(marshal.get_processed().await.is_some());
            assert!(matches!(
                verify_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            drop(verify_rx);

            // Certification remains pending for this undecodable commitment until its caller
            // cancels.
            let mut certify_rx = marshaled.certify(
                round,
                missing_payload,
                History::anchored([reproposal_context.parent.1]),
            );
            context.sleep(Duration::from_millis(100)).await;
            assert!(
                matches!(
                    certify_rx.try_recv(),
                    Err(commonware_utils::channel::oneshot::error::TryRecvError::Empty)
                ),
                "certify should remain pending without explicit false or stale cancellation"
            );
            drop(certify_rx);
        })
    }

    /// A failed reconstruction closes its shard waiter. A core caller that only waits for the
    /// commitment ends with it, while core exact acquisition remains pending until its caller
    /// cancels.
    #[test_traced("WARN")]
    fn test_core_acquisition_survives_coding_reconstruction_failure() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let mut senders = Vec::new();
            for peer in &participants[1..3] {
                let (sender, _) = oracle
                    .control(peer.clone())
                    .register(2, TEST_QUOTA)
                    .await
                    .unwrap();
                senders.push(sender);
            }
            setup_network_links(&mut oracle, &participants[..3], LINK).await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            // The commitment's shards verify, but the block they decode fails validation.
            let (missing_commitment, missing_shards) = undecodable(me.clone());
            let round = Round::new(Epoch::zero(), View::new(1));

            // Acquire and wait through the core actor. This internally subscribes to the
            // coding shard buffer and registers both local callers.
            let mut block_rx = marshal.acquire(missing_commitment);
            let waiting_rx = marshal.subscribe(missing_commitment);

            // Once the underlying buffer subscription reaches the shard engine, a failed
            // reconstruction of the commitment closes it. A separate shard waiter observes that
            // failure.
            let failed = shards.subscribe(missing_commitment);
            marshal.get_processed().await;
            shards.gather(missing_commitment, round);
            for (sender, shard) in senders.iter_mut().zip(&missing_shards[1..]) {
                sender.send(Recipients::One(me.clone()), shard.encode(), true);
            }

            select! {
                result = failed => {
                    assert!(result.is_err(), "failed reconstruction must close its shard waiter");
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("failed reconstruction must close its shard waiter promptly");
                },
            }

            // The caller that only waits ends without a block.
            select! {
                result = waiting_rx => {
                    assert!(result.is_err(), "failed reconstruction must end a local wait");
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("failed reconstruction must end a local wait promptly");
                },
            }

            // The core acquisition stays pending, and marshal keeps processing.
            marshal.get_processed().await;
            assert!(matches!(
                block_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert_eq!(
                marshal.get_processed().await,
                Some(Processed::Block(Height::zero()))
            );
            drop(block_rx);
        })
    }

    #[test_traced("WARN")]
    fn test_coding_floor_preserves_registered_commitment_subscription() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let missing_round = Round::new(Epoch::zero(), View::new(1));
            let missing = CodingHarness::make_test_block(
                Sha256::hash(&[b""]),
                CodingHarness::genesis_parent_commitment(NUM_VALIDATORS as u16),
                Height::new(1),
                100,
                NUM_VALIDATORS as u16,
            );
            let missing_commitment = missing.commitment();
            shards.gather(missing_commitment, missing_round);

            let subscription = marshal.acquire(missing_commitment);
            context.sleep(Duration::from_millis(100)).await;

            let floor_round = Round::new(Epoch::zero(), View::new(2));
            let floor = CodingHarness::make_test_block(
                missing.digest(),
                missing_commitment,
                Height::new(2),
                200,
                NUM_VALIDATORS as u16,
            );
            let floor_commitment = floor.commitment();
            shards.disperse(floor_round, floor);
            assert!(shards.get(floor_commitment).await.is_some());
            marshal.set_floor(CodingHarness::make_finalization(
                Proposal {
                    round: floor_round,
                    parent: View::new(1),
                    payload: floor_commitment,
                },
                &schemes,
                QUORUM,
            ));

            while marshal.get_processed().await != Some(Processed::Block(Height::new(2))) {
                context.sleep(Duration::from_millis(10)).await;
            }

            shards.disperse(Round::new(Epoch::zero(), View::new(3)), missing);
            select! {
                result = subscription => {
                    let block = result.expect("floor update closed commitment subscription");
                    assert_eq!(block.commitment(), missing_commitment);
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("commitment subscription did not resolve after local ingress");
                },
            }
        })
    }

    #[test_traced("WARN")]
    fn test_marshaled_rejects_unsupported_epoch() {
        #[derive(Clone)]
        struct LimitedEpocher {
            inner: FixedEpocher,
            max_epoch: u64,
        }

        impl Epocher for LimitedEpocher {
            fn containing(&self, height: Height) -> Option<crate::types::EpochInfo> {
                let bounds = self.inner.containing(height)?;
                if bounds.epoch().get() > self.max_epoch {
                    None
                } else {
                    Some(bounds)
                }
            }

            fn first(&self, epoch: Epoch) -> Option<Height> {
                if epoch.get() > self.max_epoch {
                    None
                } else {
                    self.inner.first(epoch)
                }
            }

            fn last(&self, epoch: Epoch) -> Option<Height> {
                if epoch.get() > self.max_epoch {
                    None
                } else {
                    self.inner.last(epoch)
                }
            }
        }

        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let limited_epocher = LimitedEpocher {
                inner: FixedEpocher::new(BLOCKS_PER_EPOCH),
                max_epoch: 0,
            };
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: limited_epocher,
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Create a parent block at height 19 (last block in epoch 0, which is supported)
            let parent_ctx = CodingCtx {
                round: Round::new(Epoch::zero(), View::new(19)),
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(19), 1000);
            let parent_digest = parent.digest();
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(Round::new(Epoch::zero(), View::new(19)), coded_parent);

            // Create a block at height 20 (first block in epoch 1, which is NOT supported)
            let block_ctx = CodingCtx {
                round: Round::new(Epoch::new(1), View::new(20)),
                leader: default_leader(),
                parent: (View::new(19), parent_commitment),
            };
            let block = make_coding_block(block_ctx, parent_digest, Height::new(20), 2000);
            let coded_block = encode_block(block.clone(), coding_config);
            let block_commitment = coded_block.commitment();
            shards.disperse(Round::new(Epoch::new(1), View::new(20)), coded_block);

            context.sleep(Duration::from_millis(10)).await;

            // In the coding marshal, verify() returns shard validity while deferred_verify
            // runs in the background. We need to use certify() to get the deferred_verify result.
            let unsupported_round = Round::new(Epoch::new(1), View::new(20));
            let unsupported_context = CodingCtx {
                round: unsupported_round,
                leader: me.clone(),
                parent: (View::new(19), parent_commitment),
            };

            // Call verify to kick off deferred verification
            let _shard_validity = marshaled.verify(
                unsupported_context.clone(),
                block_commitment,
                History::anchored([unsupported_context.parent.1]),
            );

            // Use certify to get the actual deferred_verify result
            let certify_result = marshaled
                .certify(
                    unsupported_round,
                    block_commitment,
                    History::anchored([unsupported_context.parent.1]),
                )
                .await;

            assert!(
                !certify_result.unwrap(),
                "Block in unsupported epoch should be rejected"
            );
        })
    }

    #[test_traced("WARN")]
    fn test_marshaled_rejects_invalid_ancestry() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            // Create genesis block
            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            // Wrap with Marshaled verifier
            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Test case 1: Non-contiguous height
            //
            // We need both blocks in the same epoch.
            // With BLOCKS_PER_EPOCH=20: epoch 0 is heights 0-19, epoch 1 is heights 20-39
            //
            // Store honest parent at height 21 (epoch 1)
            let honest_parent_ctx = CodingCtx {
                round: Round::new(Epoch::new(1), View::new(21)),
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let honest_parent = make_coding_block(
                honest_parent_ctx,
                genesis.digest(),
                Height::new(BLOCKS_PER_EPOCH.get() + 1),
                1000,
            );
            let parent_digest = honest_parent.digest();
            let coded_parent = encode_block(honest_parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(Round::new(Epoch::new(1), View::new(21)), coded_parent);

            // Byzantine proposer disperses malicious block at height 35
            // The block has the correct context (matching what consensus will provide)
            // but contains invalid content (non-contiguous height: 21 -> 35 instead of 21 -> 22)
            let byzantine_round = Round::new(Epoch::new(1), View::new(35));
            let byzantine_context = CodingCtx {
                round: byzantine_round,
                leader: me.clone(),
                parent: (View::new(21), parent_commitment), // Consensus says parent is at height 21
            };
            let malicious_block = make_coding_block(
                byzantine_context.clone(),
                parent_digest,
                Height::new(BLOCKS_PER_EPOCH.get() + 15), // Byzantine: non-contiguous height
                2000,
            );
            let coded_malicious = encode_block(malicious_block.clone(), coding_config);
            let malicious_commitment = coded_malicious.commitment();
            shards.disperse(byzantine_round, coded_malicious);

            // Small delay to ensure the dispersal is processed
            context.sleep(Duration::from_millis(10)).await;

            // Marshaled.verify() kicks off deferred verification in the background.
            // The Marshaled verifier will:
            // 1. Fetch honest_parent (height 21) from marshal based on context.parent
            // 2. Fetch malicious_block (height 35) from marshal based on digest
            // 3. Validate height is contiguous (fail)
            // 4. Return false
            let _shard_validity = marshaled.verify(
                byzantine_context.clone(),
                malicious_commitment,
                History::anchored([byzantine_context.parent.1]),
            );

            // Use certify to get the actual deferred_verify result
            let certify_result = marshaled
                .certify(
                    byzantine_round,
                    malicious_commitment,
                    History::anchored([byzantine_context.parent.1]),
                )
                .await;

            assert!(
                !certify_result.unwrap(),
                "Byzantine block with non-contiguous heights should be rejected"
            );

            // Test case 2: Mismatched parent digest
            //
            // Create another malicious block with correct context and height
            // but referencing the wrong parent digest (genesis instead of honest_parent)
            let byzantine_round2 = Round::new(Epoch::new(1), View::new(22));
            let byzantine_context2 = CodingCtx {
                round: byzantine_round2,
                leader: me.clone(),
                parent: (View::new(21), parent_commitment), // Consensus says parent is at height 21
            };
            let malicious_block2 = make_coding_block(
                byzantine_context2.clone(),
                genesis.digest(), // Byzantine: wrong parent digest
                Height::new(BLOCKS_PER_EPOCH.get() + 2),
                3000,
            );
            let coded_malicious2 = encode_block(malicious_block2.clone(), coding_config);
            let malicious_commitment2 = coded_malicious2.commitment();
            shards.disperse(byzantine_round2, coded_malicious2);

            // Small delay to ensure the dispersal is processed
            context.sleep(Duration::from_millis(10)).await;

            // Marshaled.verify() kicks off deferred verification in the background.
            // The Marshaled verifier will:
            // 1. Fetch honest_parent (height 21) from marshal based on context.parent
            // 2. Fetch malicious_block (height 22) from marshal based on digest
            // 3. Validate height is contiguous
            // 4. Validate parent commitment matches (fail)
            // 5. Return false
            let _shard_validity = marshaled.verify(
                byzantine_context2.clone(),
                malicious_commitment2,
                History::anchored([byzantine_context2.parent.1]),
            );

            // Use certify to get the actual deferred_verify result
            let certify_result = marshaled
                .certify(
                    byzantine_round2,
                    malicious_commitment2,
                    History::anchored([byzantine_context2.parent.1]),
                )
                .await;

            assert!(
                !certify_result.unwrap(),
                "Byzantine block with mismatched parent commitment should be rejected"
            );
        })
    }

    #[test_traced("WARN")]
    fn test_certify_without_prior_verify_crash_recovery() {
        // After a crash, consensus may call certify() without a prior verify().
        // The certify path should:
        //   1. Find no in-progress certification gate task
        //   2. Subscribe to the block from the shard engine
        //   3. Use the block's embedded context for deferred_verify
        //   4. Return Ok(true) for a valid block
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Create parent at height 1.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_ctx = CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(parent_round, coded_parent);

            // Create child at height 2.
            let child_round = Round::new(Epoch::zero(), View::new(2));
            let child_ctx = CodingCtx {
                round: child_round,
                leader: me.clone(),
                parent: (View::new(1), parent_commitment),
            };
            let child = make_coding_block(child_ctx, parent.digest(), Height::new(2), 200);
            let coded_child = encode_block(child.clone(), coding_config);
            let child_commitment = coded_child.commitment();
            shards.disperse(child_round, coded_child);

            context.sleep(Duration::from_millis(10)).await;

            // Call certify directly without any prior verify (simulating crash recovery).
            let certify_rx = marshaled.certify(
                child_round,
                child_commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    parent_commitment,
                ]),
            );
            select! {
                result = certify_rx => {
                    assert!(
                        result.unwrap(),
                        "certify without prior verify should succeed for valid block"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("certify should complete within timeout");
                },
            }
        })
    }

    /// Without a registered gate, certify runs the application against the
    /// block's embedded context. A live rejection there must reach consensus.
    #[test_traced("WARN")]
    fn test_certify_without_prior_verify_honors_application_rejection() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> =
                MockVerifyingApp::with_verify_result(false);
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Create parent at height 1.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_ctx = CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(parent_round, coded_parent);

            // Create child at height 2.
            let child_round = Round::new(Epoch::zero(), View::new(2));
            let child_ctx = CodingCtx {
                round: child_round,
                leader: me.clone(),
                parent: (View::new(1), parent_commitment),
            };
            let child = make_coding_block(child_ctx, parent.digest(), Height::new(2), 200);
            let coded_child = encode_block(child.clone(), coding_config);
            let child_commitment = coded_child.commitment();
            shards.disperse(child_round, coded_child);

            context.sleep(Duration::from_millis(10)).await;

            // No prior verify, so no gate exists and certify falls through to
            // the embedded-context path.
            let certify_rx = marshaled.certify(
                child_round,
                child_commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    parent_commitment,
                ]),
            );
            select! {
                result = certify_rx => {
                    assert!(
                        !result.expect("certify result missing"),
                        "certify must propagate the application rejection"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("certify should resolve promptly");
                },
            }
        })
    }

    /// A Byzantine leader can deliver assigned shards to only f+1 honest
    /// validators and form a notarization with its own vote, leaving no peer
    /// able to serve a full-block fetch. A validator that never saw the
    /// proposal then holds only buffered sender-indexed gossip shards, and
    /// draining them requires the report that `certify` sends the shard
    /// engine (`shards.gather`).
    #[test_traced("WARN")]
    fn test_certify_reconstructs_from_buffered_gossip_shards() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            // Register the peers' shard-channel senders and link the network.
            // No peer runs a marshal actor, so block fetches go
            // unanswered.
            let mut peer_senders = Vec::new();
            for peer in participants.iter().skip(1) {
                let (sender, _receiver) = oracle
                    .control(peer.clone())
                    .register(2, TEST_QUOTA)
                    .await
                    .unwrap();
                peer_senders.push(sender);
            }
            setup_network_links(&mut oracle, &participants, LINK).await;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // The parent is available locally. The notarized candidate is not:
            // this validator never saw its proposal.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_ctx = CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(parent_round, coded_parent);

            let child_round = Round::new(Epoch::zero(), View::new(2));
            let child_ctx = CodingCtx {
                round: child_round,
                leader: participants[1].clone(),
                parent: (View::new(1), parent_commitment),
            };
            let child = make_coding_block(child_ctx, parent.digest(), Height::new(2), 200);
            let coded_child: TestCodedBlock = encode_block(child.clone(), coding_config);
            let child_commitment = coded_child.commitment();

            // Deliver each peer's sender-indexed gossip shard. Until the gather call for the
            // commitment, the shard engine only buffers them.
            for (i, sender) in peer_senders.iter_mut().enumerate() {
                let index = u16::try_from(i + 1).expect("peer index fits in u16");
                let shard = coded_child.shard(index).expect("missing shard").encode();
                sender.send(Recipients::One(me.clone()), shard, true);
            }
            context.sleep(Duration::from_millis(250)).await;

            // Certify must report the commitment to the shard engine, drain
            // the buffered shards, and verify the reconstructed block through
            // its embedded context.
            let certify_rx = marshaled.certify(
                child_round,
                child_commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    parent_commitment,
                ]),
            );
            select! {
                result = certify_rx => {
                    assert!(
                        result.expect("certify result missing"),
                        "certify must reconstruct the candidate from buffered gossip shards"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("certify did not reconstruct from buffered gossip shards");
                },
            }
        })
    }

    /// A validator can hold its assigned shard from the leader and too few gossip shards when a
    /// notarization arrives before the proposal could be verified. Certification reports the
    /// commitment to the shard engine, and the buffered assigned shard counts toward
    /// reconstruction and is gossiped.
    #[test_traced("WARN")]
    fn test_certify_reconstructs_with_buffered_assigned_shard() {
        assigned_shard_is_checked_and_gossiped(Asked::Certify);
    }

    /// A re-proposal's verification fetches the block before it reports the commitment to the
    /// shard engine. When the re-proposal is notarized while that fetch is pending, certification
    /// reports the commitment, and the buffered assigned shard counts toward reconstruction and
    /// is gossiped.
    #[test_traced("WARN")]
    fn test_certify_reconstructs_while_reproposal_verify_awaits_block() {
        assigned_shard_is_checked_and_gossiped(Asked::CertifyDuringVerify);
    }

    /// A signer's verification of a proposal waits for its assigned shard. Verification reports
    /// the commitment to the shard engine, so the shard is checked when the leader delivers it,
    /// the verification resolves, and the shard is gossiped.
    #[test_traced("WARN")]
    fn test_verify_resolves_once_assigned_shard_arrives() {
        assigned_shard_is_checked_and_gossiped(Asked::Verify);
    }

    /// What consensus asks of the validator in [`assigned_shard_is_checked_and_gossiped`].
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Asked {
        /// `verify`, before the assigned shard arrives.
        Verify,
        /// `certify`, without `verify`.
        Certify,
        /// `certify`, while the `verify` of a re-proposal awaits its block.
        CertifyDuringVerify,
    }

    /// Runs one validator whose peers only send shards, and asks it to verify or certify a
    /// proposal of peer 1.
    fn assigned_shard_is_checked_and_gossiped(asked: Asked) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(move |mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            // Register the peers' shard channels and link the network. No peer runs a marshal
            // actor, so block fetches go unanswered.
            let mut peer_senders = Vec::new();
            let mut peer_receivers = Vec::new();
            for peer in participants.iter().skip(1) {
                let (sender, receiver) = oracle
                    .control(peer.clone())
                    .register(2, TEST_QUOTA)
                    .await
                    .unwrap();
                peer_senders.push(sender);
                peer_receivers.push(receiver);
            }
            setup_network_links(&mut oracle, &participants, LINK).await;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // The parent is available locally.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_ctx = CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent: TestCodedBlock = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            assert!(marshal.verified(parent_round, coded_parent).await);

            // Peer 1 proposes a child of the parent at view 2. Only the epoch's boundary block
            // can be re-proposed, so the child is that block when a re-proposal is verified.
            let child_round = Round::new(Epoch::zero(), View::new(2));
            let child_ctx = CodingCtx {
                round: child_round,
                leader: participants[1].clone(),
                parent: (View::new(1), parent_commitment),
            };
            let height = match asked {
                Asked::CertifyDuringVerify => Height::new(BLOCKS_PER_EPOCH.get() - 1),
                Asked::Verify | Asked::Certify => Height::new(2),
            };
            let child = make_coding_block(child_ctx.clone(), parent.digest(), height, 200);
            let coded_child: TestCodedBlock = encode_block(child, coding_config);
            let child_commitment = coded_child.commitment();
            let assigned = coded_child.shard(0).expect("shard must exist").encode();

            if asked == Asked::Verify {
                // Verification is requested before the assigned shard arrives, and waits for it.
                let mut verify_rx = marshaled.verify(
                    child_ctx,
                    child_commitment,
                    History::anchored([
                        genesis_coding_commitment(&genesis_block()),
                        parent_commitment,
                    ]),
                );
                context.sleep(Duration::from_millis(250)).await;
                assert!(matches!(verify_rx.try_recv(), Err(TryRecvError::Empty)));

                // The leader delivers the assigned shard, and verification resolves.
                peer_senders[0].send(Recipients::One(me.clone()), assigned.clone(), true);
                select! {
                    result = verify_rx => {
                        assert!(
                            result.expect("verify must resolve"),
                            "verify must accept the proposal once its assigned shard is checked"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("verify must resolve once the assigned shard arrives");
                    },
                }
            } else {
                // A re-proposal of the block at view 3 is verified first. That verification
                // fetches the block before it reports the commitment, and no peer answers the
                // fetch. Otherwise no verification is requested.
                let (round, history, mut pending) = match asked {
                    Asked::CertifyDuringVerify => {
                        let round = Round::new(Epoch::zero(), View::new(3));
                        let ctx = CodingCtx {
                            round,
                            leader: participants[1].clone(),
                            parent: (View::new(2), child_commitment),
                        };
                        let history = History::suffix([child_commitment]);
                        let verify_rx = marshaled.verify(ctx, child_commitment, history.clone());
                        (round, history, Some(verify_rx))
                    }
                    Asked::Verify | Asked::Certify => (
                        child_round,
                        History::anchored([
                            genesis_coding_commitment(&genesis_block()),
                            parent_commitment,
                        ]),
                        None,
                    ),
                };

                // The leader delivers this validator's assigned shard, and one peer gossips its
                // own. Two shards decode the block.
                peer_senders[0].send(Recipients::One(me.clone()), assigned.clone(), true);
                let gossip = coded_child.shard(2).expect("shard must exist").encode();
                peer_senders[1].send(Recipients::One(me.clone()), gossip, true);
                context.sleep(Duration::from_millis(250)).await;

                // Certification is requested while any verification is still pending.
                if let Some(verify_rx) = pending.as_mut() {
                    assert!(matches!(verify_rx.try_recv(), Err(TryRecvError::Empty)));
                }
                let certify_rx = marshaled.certify(round, child_commitment, history);
                select! {
                    result = certify_rx => {
                        assert!(
                            result.expect("certify must resolve"),
                            "certify must reconstruct the candidate with the buffered assigned shard"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("certify must reconstruct with the buffered assigned shard");
                    },
                }
            }

            // The assigned shard reaches the other participants as gossip.
            select! {
                message = peer_receivers[2].recv() => {
                    let (from, shard) = message.expect("gossip must arrive");
                    assert_eq!(from, me);
                    assert_eq!(shard.as_ref(), assigned.as_ref());
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("the assigned shard must be gossiped");
                },
            }
        })
    }

    /// Regression test: a Byzantine leader must not be able to crash honest nodes
    /// by proposing a `Commitment` with invalid `CodingConfig` bytes (e.g.
    /// zero-valued `NonZeroU16` fields). The fix validates the embedded config
    /// during deserialization so malformed commitments are rejected at the codec
    /// level before reaching `verify()`.
    #[test_traced("WARN")]
    fn test_malformed_commitment_config_rejected_at_deserialization() {
        use commonware_codec::{Encode, ReadExt};

        // Construct a Commitment with all-zero bytes (invalid CodingConfig:
        // minimum_shards=0, extra_shards=0). Serialize it and attempt to
        // deserialize, which must fail.
        let malformed_bytes = [0u8; <TestCommitment as FixedSize>::SIZE];
        let result = TestCommitment::read(&mut commonware_codec::Copying(&malformed_bytes));
        assert!(
            result.is_err(),
            "deserialization of Commitment with zeroed CodingConfig must fail"
        );

        // A validly-constructed Commitment must still round-trip.
        let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
        let valid = TestCommitment::from((
            Sha256::hash(&[b"block"]),
            Sha256::hash(&[b"root"]),
            Sha256::hash(&[b"context"]),
            coding_config,
        ));
        let mut encoded = valid.encode();
        let decoded =
            TestCommitment::read(&mut encoded).expect("valid Commitment must deserialize");
        assert_eq!(valid, decoded);
    }

    #[test_traced("WARN")]
    fn test_certify_propagates_application_verify_failure() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // 1) Set up a single validator marshal stack.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            // 2) Force application verification to fail in deferred verification.
            let mock_app: MockVerifyingApp<CodingB, S> =
                MockVerifyingApp::with_verify_result(false);

            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_context = CodingCtx {
                round: parent_round,
                leader: me.clone(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_context, genesis.digest(), Height::new(1), 100);
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(parent_round, coded_parent);

            // 3) Publish a valid child so optimistic verify can succeed.
            let round = Round::new(Epoch::zero(), View::new(2));
            let verify_context = CodingCtx {
                round,
                leader: me,
                parent: (View::new(1), parent_commitment),
            };
            let block =
                make_coding_block(verify_context.clone(), parent.digest(), Height::new(2), 200);
            let coded_block = encode_block(block.clone(), coding_config);
            let commitment = coded_block.commitment();
            shards.disperse(round, coded_block);

            context.sleep(Duration::from_millis(10)).await;

            let optimistic = marshaled.verify(
                verify_context.clone(),
                commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    verify_context.parent.1,
                ]),
            );
            assert!(
                optimistic.await.expect("verify result missing"),
                "optimistic verify should pass pre-checks and schedule deferred verification"
            );

            // 4) Certify must observe the deferred application failure and return false.
            let certify = marshaled.certify(
                round,
                commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    verify_context.parent.1,
                ]),
            );
            assert!(
                !certify.await.expect("certify result missing"),
                "certify should propagate deferred application verify failure"
            );
        })
    }

    /// Coding analog of the standard equivocation tests. The commitment binds
    /// the proposal context, so a proposal that names a different parent for
    /// the same commitment fails `validate_proposal` before any certification
    /// gate is registered. Certification of the notarized commitment then
    /// recovers through the block's embedded context.
    #[test_traced("WARN")]
    fn test_certify_not_poisoned_by_equivocating_parent_verify() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // The view-1 block: the parent this validator last certified.
            let certified_round = Round::new(Epoch::zero(), View::new(1));
            let certified_ctx = CodingCtx {
                round: certified_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let certified = make_coding_block(certified_ctx, genesis.digest(), Height::new(1), 100);
            let certified_digest = certified.digest();
            let coded_certified = encode_block(certified.clone(), coding_config);
            let certified_commitment = coded_certified.commitment();
            shards.disperse(certified_round, coded_certified);

            // The view-2 block: notarized by the network but only nullified
            // here, so this validator never certified it.
            let notarized_round = Round::new(Epoch::zero(), View::new(2));
            let notarized_ctx = CodingCtx {
                round: notarized_round,
                leader: me.clone(),
                parent: (View::new(1), certified_commitment),
            };
            let notarized = make_coding_block(notarized_ctx, certified_digest, Height::new(2), 200);
            let notarized_digest = notarized.digest();
            let coded_notarized = encode_block(notarized.clone(), coding_config);
            let notarized_commitment = coded_notarized.commitment();
            shards.disperse(notarized_round, coded_notarized);

            // The view-3 block builds on the view-2 block.
            let round = Round::new(Epoch::zero(), View::new(3));
            let block_ctx = CodingCtx {
                round,
                leader: me.clone(),
                parent: (View::new(2), notarized_commitment),
            };
            let block = make_coding_block(block_ctx, notarized_digest, Height::new(3), 300);
            let coded_block = encode_block(block.clone(), coding_config);
            let commitment = coded_block.commitment();
            shards.disperse(round, coded_block);

            context.sleep(Duration::from_millis(10)).await;

            // The equivocating proposal names the certified view-1 block as
            // parent, which this validator's parent selection accepts
            // (view 1 certified, view 2 nullified). The commitment's context
            // digest exposes the mismatch, so verify rejects it without
            // registering a certification gate.
            let equivocating_ctx = CodingCtx {
                round,
                leader: me.clone(),
                parent: (View::new(1), certified_commitment),
            };
            let verify_rx = marshaled.verify(
                equivocating_ctx.clone(),
                commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    certified_commitment,
                ]),
            );
            select! {
                result = verify_rx => {
                    assert!(
                        !result.expect("verify result missing"),
                        "the equivocating proposal must not be notarized"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("verify should reject the equivocating proposal promptly");
                },
            }

            // The honest notarization for the same `(round, commitment)`
            // arrives. Certification recovers through the embedded context.
            let certify_rx = marshaled.certify(
                round,
                commitment,
                History::anchored([
                    genesis_coding_commitment(&genesis_block()),
                    certified_commitment,
                    notarized_commitment,
                ]),
            );
            select! {
                result = certify_rx => {
                    assert!(
                        result.expect("certify result missing"),
                        "certify of the notarized commitment must succeed via the embedded context"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("certify should resolve promptly");
                },
            }
        })
    }

    #[test_traced("WARN")]
    fn test_backfill_block_mismatched_commitment() {
        // Regression: when backfilling by Key::Block(commitment), a peer may return
        // a coded block with matching inner digest but a different coding config.
        // The finalized decode takes the root from the commitment, so the wire
        // config must still be checked against it and the block rejected.
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants[..2].iter().cloned(),
                1024 * 1024,
            )
            .await;

            let coding_config_a = coding_config_for_participants(NUM_VALIDATORS as u16);
            // Same total shards (4) but different min/extra split produces a different
            // coding root and config bytes, yielding a different commitment.
            let coding_config_b = commonware_coding::Config {
                minimum_shards: coding_config_a.minimum_shards.checked_add(1).unwrap(),
                extra_shards: NZU16!(coding_config_a.extra_shards.get() - 1),
            };

            let v0_setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let v1_setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 1),
                &mut oracle,
                participants[1].clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await;

            setup_network_links(&mut oracle, &participants[..2], LINK).await;

            let mut v0_mailbox = v0_setup.mailbox;
            let v1_mailbox = v1_setup.mailbox;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            let round1 = Round::new(Epoch::zero(), View::new(1));
            let block1_ctx = CodingCtx {
                round: round1,
                leader: participants[0].clone(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let block1 = make_coding_block(block1_ctx, genesis.digest(), Height::new(1), 100);

            let coded_block_a: CodedBlock<_, ReedSolomon<Sha256>, Sha256> =
                encode_block(block1.clone(), coding_config_a);
            let commitment_a = coded_block_a.commitment();

            let coded_block_b: CodedBlock<_, ReedSolomon<Sha256>, Sha256> =
                encode_block(block1.clone(), coding_config_b);
            let commitment_b = coded_block_b.commitment();

            assert_eq!(coded_block_a.digest(), coded_block_b.digest());
            assert_ne!(commitment_a, commitment_b);

            // Validator 1 proposes coded_block_b (same inner block, different coding).
            // This stores it in v1's shard engine and actor cache.
            assert!(v1_mailbox.verified(round1, coded_block_b.clone()).await);
            context.sleep(Duration::from_millis(100)).await;

            // Create finalization referencing commitment_a (the "correct" commitment).
            let proposal: Proposal<TestCommitment> = Proposal {
                round: round1,
                parent: View::zero(),
                payload: commitment_a,
            };
            let finalization = CodingHarness::make_finalization(proposal.clone(), &schemes, QUORUM);

            // Report finalization to v0. v0 doesn't have the block:
            //   - it fetches Key::Block(commitment)
            //   - v1 responds with coded_block_b (same digest, wrong commitment)
            //   - deliver path must reject because the response coding config does
            //     not match the request key
            CodingHarness::report_finalization(&mut v0_mailbox, finalization).await;

            // Wait for the fetch cycle to complete.
            context.sleep(Duration::from_secs(5)).await;

            // The mismatched block must not be stored.
            let stored = v0_mailbox.get_block(Height::new(1)).await;
            assert!(
                stored.is_none(),
                "v0 should reject backfilled block with mismatched commitment"
            );

            // Without the block, finalization should not be persisted by height yet.
            let stored_finalization = v0_mailbox.get_finalization(Height::new(1)).await;
            assert!(
                stored_finalization.is_none(),
                "finalization should not be archived until matching block is available"
            );
        })
    }

    /// A ready slot stays occupied until storage can serve the exact commitment.
    #[test_traced("WARN")]
    fn test_coding_prefetch_retains_ready_body_after_mismatched_storage() {
        const PARTITION: &str = "prefetch-ready-mismatched-storage";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // A single repair slot makes any release of A's prefetch slot visible as a fetch for
            // the queued commitment.
            let mut config = test_config(PARTITION, ConstantProvider::new(schemes[0].clone()));
            config.max_repair = NZUsize!(1);
            let (finalizations, blocks) =
                immutable_finalized_stores(&context, PARTITION, &config).await;
            let (actor, mailbox, _) =
                core::Actor::init(context.child("actor"), finalizations, blocks, config).await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingCodingBuffer::default();
            let _actor = actor.start(
                Application::<CodingB>::default(),
                buffer.clone(),
                (resolver_rx, resolver.clone()),
            );

            // A and B encode one block under two configurations, so they share a digest but not
            // a commitment.
            let (candidate_context, candidate_a) = missing_candidate(participants[0].clone());
            let candidate_b = alternate_encoding(&candidate_a);
            let commitment_a = candidate_a.commitment();
            let commitment_b = candidate_b.commitment();
            let digest = candidate_a.digest();
            let missing = coding_chain(participants[0].clone(), 2)[1].1.commitment();
            assert_ne!(missing, commitment_a);

            // Only the ready slot retains A after prefetch consumes the transient buffer entry.
            buffer.insert_transient(candidate_a.clone());
            let lease = mailbox.prefetch(Arc::from([commitment_a, missing]), 0..2);
            while buffer.contains(commitment_a) {
                reschedule().await;
            }
            let _ = mailbox.get_processed().await;
            assert!(resolver.fetches().is_empty());

            // The stored encoding B cannot replace the ready body of A.
            assert!(mailbox.verified(candidate_context.round, candidate_b).await);
            assert_eq!(
                mailbox.get_block(&digest).await.unwrap().commitment(),
                commitment_b
            );
            context.sleep(Duration::from_millis(10)).await;
            assert!(resolver.fetches().is_empty());

            // A's own receipt covers its exact encoding. A duplicate needs no third record.
            assert!(
                mailbox
                    .verified(candidate_context.round, candidate_a.clone())
                    .await
            );
            assert!(mailbox.verified(candidate_context.round, candidate_a).await);
            assert!(has_metric_value(
                &context.encode(),
                "cache_verified_keys_tracked",
                2
            ));

            // The durable copy releases A's slot for queued demand. Both encodings
            // remain available locally after the prefetch lease ends.
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(resolver.fetches().len(), 1);
            assert_eq!(resolver.fetches()[0].key, handler::Key::Block(missing));
            drop(lease);
            for commitment in [commitment_a, commitment_b] {
                let acquired = mailbox.acquire(commitment);
                let _ = mailbox.get_processed().await;
                assert_eq!(resolver.fetches().len(), 1);
                assert_eq!(acquired.await.unwrap().commitment(), commitment);
            }
        });
    }

    /// A certified write may outlive the last lease on its prefetched body.
    #[rstest]
    #[test_traced("WARN")]
    fn certified_write_releases_the_prefetch_slot_without_rereading(
        #[values(false, true)] cancel: bool,
    ) {
        const PREFIX: &str = "certified-read-back";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Certifying the child also certifies the parent's commitment.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (certs, blocks) = <Prunable as Stores<CodingHarness>>::open(&context, PREFIX).await;
            let writes = PendingSyncs::default();
            writes.unblock();
            let cache = DelayedSyncContext {
                inner: context.child("cache"),
                pending: writes.clone(),
            };
            let mut config = test_config(PREFIX, ConstantProvider::new(schemes[0].clone()));
            config.max_repair = NZUsize!(1);
            let mut marshal = harness::start_actor::<CodingHarness, _, _, _>(
                &cache,
                certs,
                blocks,
                config,
                Application::<CodingB>::default(),
                None,
            )
            .await;
            let [(parent_round, parent), (round, child), (_, next)] =
                &coding_chain(participants[1].clone(), 3)[..]
            else {
                unreachable!()
            };
            assert!(marshal.mailbox.verified(*round, child.clone()).await);
            marshal
                .mailbox
                .report(Activity::Certification(CodingHarness::make_notarization(
                    Proposal::new(*round, parent_round.view(), child.commitment()),
                    &schemes,
                    QUORUM,
                )));

            // Stop the actor after it accepts the prefetched parent and starts its write.
            let mut lease = Some(
                marshal
                    .mailbox
                    .prefetch(Arc::from([parent.commitment(), next.commitment()]), 0..2),
            );
            while marshal.resolver.fetches().is_empty() {
                reschedule().await;
            }
            let key = handler::Key::Block(parent.commitment());
            assert_eq!(marshal.resolver.fetches()[0].key, key);
            writes.arm();
            let held = next_pending_sync(&writes);
            assert_eq!(
                harness::deliver(
                    &marshal,
                    key,
                    handler::Annotation::Subscription,
                    parent.encode()
                )
                .await,
                Outcome::Resolved(Resolution::Complete)
            );
            held.blocked.await.unwrap();

            // The completed write supplies the exact body without another storage read.
            let reads = || {
                let metrics = context.encode();
                metric_samples(&metrics, "cache_certified_gets_total")
                    .next()
                    .expect("missing certified archive")
                    .1
                    .parse::<u64>()
                    .unwrap()
            };
            let before = reads();
            if cancel {
                drop(lease.take());
            }
            held.release.send(Ok(())).unwrap();
            let _ = marshal.mailbox.get_processed().await;
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(reads(), before, "a fresh write needs no second read");
            let fetches = marshal.resolver.fetches();
            assert_eq!(fetches.len(), if cancel { 1 } else { 2 });
            if !cancel {
                assert_eq!(fetches[1].key, handler::Key::Block(next.commitment()));
            }
        });
    }

    /// A skipped certified write leaves the prefetched body available for acquisition,
    /// even when storage holds another encoding of the same block.
    #[rstest]
    #[test_traced("WARN")]
    fn test_coding_prefetch_retains_ready_body_after_dropped_certified_write(
        #[values(false, true)] stored_alias: bool,
    ) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "prefetch-dropped-certified-write",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Consensus is in epoch 0. A block and its child sit at heights that map to epoch 64,
            // which is above the epochs the cache has opened.
            let block = |round: Round, parent: (u64, TestCommitment), height| -> TestCodedBlock {
                encode_block(
                    make_coding_block(
                        CodingCtx {
                            round,
                            leader: participants[1].clone(),
                            parent: (View::new(parent.0), parent.1),
                        },
                        parent.1.block(),
                        Height::new(height),
                        height,
                    ),
                    coding_config_for_participants(NUM_VALIDATORS as u16),
                )
            };
            let height = BLOCKS_PER_EPOCH.get() * 64;
            let genesis = genesis_coding_commitment(&genesis_block());
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent = block(parent_round, (0, genesis), height);
            let round = Round::new(Epoch::zero(), View::new(2));
            let child = block(round, (1, parent.commitment()), height + 1);

            // The validator holds the child and records it as certified. Certification extends to
            // the parent the child names.
            assert!(mailbox.verified(round, child.clone()).await);
            mailbox.report(Activity::Certification(CodingHarness::make_notarization(
                Proposal::new(round, parent_round.view(), child.commitment()),
                &schemes,
                QUORUM,
            )));

            // Start the fetch before storage has any encoding of the parent.
            let _lease = mailbox.prefetch(Arc::from([parent.commitment()]), 0..1);
            while resolver.fetches().is_empty() {
                reschedule().await;
            }
            let fetch = resolver.fetches().remove(0);
            assert_eq!(fetch.key, handler::Key::Block(parent.commitment()));

            // The verified archive uses the consensus round. A digest hit there
            // cannot replace the commitment the peer delivers.
            let alias = stored_alias.then(|| alternate_encoding(&parent));
            if let Some(other) = &alias {
                assert!(mailbox.verified(parent_round, other.clone()).await);
            }
            assert!(resolver.deliver(fetch, parent.encode()).await);

            // The skipped write leaves the stored encodings unchanged.
            assert_eq!(
                mailbox
                    .get_block(&parent.digest())
                    .await
                    .map(|b| b.commitment()),
                alias.map(|b| b.commitment())
            );
            assert_eq!(opened_cache_epochs(&context, "validator_actor_cache"), [0]);

            // An acquire takes the body from its slot without another request.
            let acquired = mailbox.acquire(parent.commitment());
            select! {
                result = acquired => {
                    let block = result.expect("acquire must resolve");
                    assert_eq!(block.commitment(), parent.commitment());
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("a dropped certified write must keep the prefetched body");
                },
            }
            assert_eq!(resolver.fetches().len(), 1);
        });
    }

    #[test_traced("WARN")]
    fn test_coding_finalized_block_delivery_skips_recoding() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "finalized-block-delivery",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            let (candidate_ctx, candidate) = missing_candidate(participants[0].clone());
            let commitment = candidate.commitment();
            let subscription = mailbox.acquire(commitment);
            context.sleep(Duration::from_millis(100)).await;

            // The finalization names the commitment, so the fetched block is
            // rebuilt from it without recomputing the coding root.
            let finalization = CodingHarness::make_finalization(
                Proposal::new(candidate_ctx.round, View::zero(), commitment),
                &schemes,
                QUORUM,
            );
            CodingHarness::report_finalization(&mut mailbox, finalization).await;
            let _ = mailbox.get_processed().await;
            let fetches = resolver.fetches();
            let key = handler::Key::Block(commitment);
            assert!(
                fetches.iter().any(|fetch| {
                    fetch.key == key
                        && fetch.subscriber == handler::Annotation::Round(candidate_ctx.round)
                }),
                "missing round subscription for the finalized commitment"
            );

            // Deliver the earlier subscription, which has no proof of its own.
            let fetch = fetches
                .into_iter()
                .find(|fetch| {
                    fetch.key == key && fetch.subscriber == handler::Annotation::Subscription
                })
                .expect("missing subscription request");
            assert!(resolver.deliver(fetch, candidate.encode()).await);

            let delivered = subscription.await.expect("subscription dropped");
            assert_eq!(delivered.commitment(), commitment);
            assert!(
                delivered.shard(0).is_none(),
                "finalized delivery should not recompute shards"
            );
            assert!(mailbox.get_block(Height::new(1)).await.is_some());
        });
    }

    /// A finalization archived without its block names the commitment that startup repair
    /// fetches, so marshal rebuilds the delivered body from it without recomputing its shards
    /// and stores it at that height.
    #[test_traced("WARN")]
    fn test_coding_certificate_only_repair_skips_recoding() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (candidate_context, candidate) = missing_candidate(participants[0].clone());
            let commitment = candidate.commitment();
            let partition = "certificate-only-repair";
            let provider = ConstantProvider::new(schemes[0].clone());

            // Persist the finalization without its block, as a crash between the two archive
            // puts leaves it.
            let config = test_config(partition, provider.clone());
            let finalization = CodingHarness::make_finalization(
                Proposal::new(candidate_context.round, View::zero(), commitment),
                &schemes,
                QUORUM,
            );
            let seed_context = context.child("seed");
            let (finalizations, blocks) =
                immutable_finalized_stores(&seed_context, partition, &config).await;
            drop(blocks);
            let finalizations = finalizations
                .put(1, candidate.digest(), &finalization)
                .await
                .unwrap();
            drop(finalizations.sync().await.unwrap());
            drop(config);

            // Startup repair requests the block by commitment at the archived height.
            let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("reopened"),
                partition,
                provider,
                RecordingCodingBuffer::default(),
            )
            .await;
            let acquisition = mailbox.acquire(commitment);
            let _ = mailbox.get_processed().await;
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| {
                    fetch.key == handler::Key::Block(commitment)
                        && fetch.subscriber == handler::Annotation::Height(Height::new(1))
                })
                .expect("startup repair fetch must be requested");

            // The request was issued from the archived certificate, so the body fills that
            // height without being recoded.
            assert!(resolver.deliver(fetch, candidate.encode()).await);
            let delivered = acquisition.await.expect("acquisition must resolve");
            assert_eq!(delivered.commitment(), commitment);
            assert!(
                delivered.shard(0).is_none(),
                "certificate-only repair must not recompute shards"
            );
            assert_eq!(
                mailbox
                    .get_block(Height::new(1))
                    .await
                    .unwrap()
                    .commitment(),
                commitment
            );
        });
    }

    /// A parent fetched to fill the gap below a finalized tip decodes under the commitment the
    /// tip names, so marshal skips recomputing its coding root.
    #[test_traced("WARN")]
    fn test_coding_gap_repair_delivery_skips_recoding() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let buffer = RecordingCodingBuffer::default();
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "gap-repair-delivery",
                ConstantProvider::new(schemes[0].clone()),
                buffer.clone(),
            )
            .await;

            // Hold an acquisition for the tip's parent so its delivery is observable.
            let chain = coding_chain(participants[0].clone(), 2);
            let parent = chain[0].1.clone();
            let (round, tip) = chain[1].clone();
            let subscription = mailbox.acquire(parent.commitment());

            // Finalize a buffered tip whose parent is missing, so gap repair requests the parent.
            buffer.blocks.lock().push(Arc::new(tip.clone()));
            CodingHarness::report_finalization(
                &mut mailbox,
                CodingHarness::make_finalization(
                    Proposal::new(round, View::new(1), tip.commitment()),
                    &schemes,
                    QUORUM,
                ),
            )
            .await;
            let _ = mailbox.get_processed().await;
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| {
                    fetch.key == handler::Key::Block(parent.commitment())
                        && fetch.subscriber == handler::Annotation::Height(Height::new(1))
                })
                .expect("gap repair fetch must be requested");

            // The archived tip names the parent commitment, so the parent is rebuilt from it
            // without recomputing the coding root.
            assert!(resolver.deliver(fetch, parent.encode()).await);
            let delivered = subscription.await.expect("acquisition must resolve");
            assert_eq!(delivered.commitment(), parent.commitment());
            assert!(
                delivered.shard(0).is_none(),
                "gap repair delivery must not recompute shards"
            );
            assert!(mailbox.get_block(Height::new(1)).await.is_some());
        });
    }

    /// Delivers an acquired block whose request also carries `finality`, a retention reason
    /// issued only from finality evidence, and checks that marshal trusts and archives it.
    fn coalesced_block_delivery_trusts(finality: handler::Annotation) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "coalesced-block-delivery",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;
            let resolver_tx = resolver
                .sender
                .clone()
                .expect("recording resolver should keep its sender");

            let (_, candidate) = missing_candidate(participants[0].clone());
            let commitment = candidate.commitment();
            let height = Height::new(1);
            let subscription = mailbox.acquire(commitment);
            context.sleep(Duration::from_millis(100)).await;

            // One key can carry a subscriber without finality evidence and a finalized-chain
            // subscriber at once. The finalized subscriber alone binds the coding root, so the
            // shared delivery decodes without recomputing it and lands in the finalized archive.
            let mut subscribers =
                NonEmptyVec::new((handler::Annotation::Subscription, tracing::Span::none()));
            subscribers.push((finality, tracing::Span::none()));
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver_tx
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(commitment),
                            subscribers,
                        },
                        value: candidate.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.unwrap(),
                Outcome::Resolved(Resolution::Complete),
                "coalesced delivery should validate"
            );

            let delivered = subscription.await.expect("subscription dropped");
            assert_eq!(delivered.commitment(), commitment);
            assert!(
                delivered.shard(0).is_none(),
                "coalesced delivery should not recompute shards"
            );
            assert!(mailbox.get_block(height).await.is_some());
        });
    }

    /// A delivery whose subscribers include a finalized-height request is trusted and archived.
    #[test_traced("WARN")]
    fn test_coding_coalesced_block_delivery_trusts_finalized_subscriber() {
        coalesced_block_delivery_trusts(handler::Annotation::Height(Height::new(1)));
    }

    /// A delivery whose subscribers include a finalization's round request is trusted and
    /// archived.
    #[test_traced("WARN")]
    fn test_coding_coalesced_block_delivery_trusts_round_subscriber() {
        coalesced_block_delivery_trusts(handler::Annotation::Round(Round::new(
            Epoch::zero(),
            View::new(1),
        )));
    }

    #[test_traced("WARN")]
    fn test_coding_finalized_block_delivery_rejects_digest_mismatch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "finalized-block-digest-mismatch",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            let (candidate_ctx, candidate) = missing_candidate(participants[0].clone());
            let commitment = candidate.commitment();
            let other = make_coding_block(
                candidate_ctx.clone(),
                genesis_block().digest(),
                Height::new(1),
                101,
            );
            let other: TestCodedBlock = encode_block(
                other.clone(),
                coding_config_for_participants(NUM_VALIDATORS as u16),
            );
            assert_ne!(other.digest(), candidate.digest());

            // The finalized decode skips the root, so the digest check is what
            // rejects a different block under the same coding config.
            let finalization = CodingHarness::make_finalization(
                Proposal::new(candidate_ctx.round, View::zero(), commitment),
                &schemes,
                QUORUM,
            );
            resolver.respond_to_next_fetch(other.encode());
            CodingHarness::report_finalization(&mut mailbox, finalization).await;
            context.sleep(Duration::from_millis(100)).await;

            assert!(
                !resolver.wait_for_delivery_response().await,
                "digest mismatch should be rejected"
            );
            assert!(mailbox.get_block(Height::new(1)).await.is_none());
        });
    }

    /// Finalized height deliveries bind the bundled bytes to the signed block digest.
    #[test_traced("WARN")]
    fn test_coding_finalized_height_delivery_rejects_digest_mismatch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let partition_prefix = "finalized-height-digest-mismatch";
            let config = test_config(partition_prefix, ConstantProvider::new(schemes[0].clone()));
            let (finalizations_by_height, finalized_blocks) =
                immutable_finalized_stores(&context, partition_prefix, &config).await;
            let (actor, mailbox, _) = core::Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                config,
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<CodingB>::manual_ack();
            let _actor_handle = actor.start(
                application.clone(),
                RecordingCodingBuffer::default(),
                (resolver_rx, resolver.clone()),
            );
            assert_eq!(application.acknowledged().await, Height::zero());

            let (candidate_ctx, honest) = missing_candidate(participants[0].clone());
            let height = honest.height();
            let other = make_coding_block(candidate_ctx.clone(), honest.parent(), height, 101);
            let other: TestCodedBlock = encode_block(
                other.clone(),
                coding_config_for_participants(NUM_VALIDATORS as u16),
            );
            let finalization = CodingHarness::make_finalization(
                Proposal::new(candidate_ctx.round, View::zero(), honest.commitment()),
                &schemes,
                QUORUM,
            );
            assert!(finalization.verify(&mut context, &schemes[0], &Sequential));
            assert_eq!(honest.height(), other.height());
            assert_eq!(honest.context(), other.context());
            assert_ne!(honest.inner().encode(), other.inner().encode());
            let delivered = CodingB::decode(other.inner().encode()).expect("valid block encoding");
            assert_eq!(&delivered, other.inner());
            assert_eq!(
                finalization.proposal.payload.block(),
                honest.inner().digest()
            );
            assert_ne!(finalization.proposal.payload.block(), delivered.digest());
            let other_digest = other.digest();

            let mut subscriptions = [
                mailbox.subscribe(honest.commitment()),
                mailbox.subscribe(other.commitment()),
            ];
            let processed = mailbox.get_processed().await;
            let tip = application.tip();
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .sender
                    .as_ref()
                    .expect("recording resolver should keep its sender")
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (finalization, delivered).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Invalid,
                "a valid finalization must reject different bundled block bytes"
            );

            assert!(mailbox.get_block(height).await.is_none());
            assert!(mailbox.get_block(&honest.digest()).await.is_none());
            assert!(mailbox.get_block(&other_digest).await.is_none());
            assert!(mailbox.get_finalization(height).await.is_none());
            assert_eq!(mailbox.get_processed().await, processed);
            for subscription in &mut subscriptions {
                assert!(matches!(
                    subscription.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
            }
            assert_eq!(application.blocks().len(), 1);
            assert!(!application.blocks().contains_key(&height));
            assert!(application.pending_ack_heights().is_empty());
            assert_eq!(application.tip(), tip);
        });
    }

    #[test_traced("WARN")]
    fn test_coding_ancestry_block_delivery_recomputes_root() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "ancestry-block-delivery",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Certification persists the candidate before the application verdict.
            // That write alone must not authenticate its ancestry, so each fetch
            // below still proves its coding root by re-encoding.
            let mut chain = coding_chain(participants[0].clone(), 3);
            let (round, candidate) = chain.pop().expect("candidate");
            let notarization = CodingHarness::make_notarization(
                Proposal::new(round, View::new(2), candidate.commitment()),
                &schemes,
                QUORUM,
            );
            mailbox.report(Activity::Notarization(notarization));
            assert!(mailbox.certified(round, candidate).await);
            let (_, top) = chain.pop().expect("top");
            let (_, bottom) = chain.pop().expect("bottom");
            for block in [bottom, top] {
                resolver.respond_to_next_fetch(block.encode());
                let delivered = mailbox
                    .acquire(block.commitment())
                    .await
                    .expect("subscription dropped");
                assert_eq!(delivered.commitment(), block.commitment());
                assert!(
                    delivered.shard(0).is_some(),
                    "ancestry delivery should recompute shards"
                );
                assert!(
                    resolver.wait_for_delivery_response().await,
                    "ancestry delivery should validate"
                );
            }
            let fetches = resolver.fetches();
            assert_eq!(fetches.len(), 2);
            assert!(fetches.iter().all(|fetch| matches!(
                (&fetch.key, &fetch.subscriber),
                (handler::Key::Block(_), handler::Annotation::Subscription)
            )));
        });
    }

    #[test_traced("WARN")]
    fn test_coding_optimistic_ancestry_conflicts_with_certified_cache() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "optimistic-ancestry-conflict",
                provider.clone(),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Cache a certified ancestor at height 2 without finalizing its branch
            let mut certified_chain = coding_chain(participants[0].clone(), 3);
            let (round, certified_child) = certified_chain.pop().unwrap();
            let (_, certified_ancestor) = certified_chain.pop().unwrap();
            assert!(mailbox.verified(round, certified_child.clone()).await);
            mailbox.report(Activity::Certification(CodingHarness::make_notarization(
                Proposal::new(round, View::new(2), certified_child.commitment()),
                &schemes,
                QUORUM,
            )));
            resolver.respond_to_next_fetch(certified_ancestor.encode());
            let certified = mailbox
                .acquire(certified_ancestor.commitment())
                .await
                .unwrap();
            assert!(resolver.wait_for_delivery_response().await);
            assert!(certified.shard(0).is_none());
            assert_eq!(
                resolver.fetches()[0].subscriber,
                handler::Annotation::Subscription
            );

            // Later views extend a competing branch at the same heights
            let mut chain = Vec::new();
            let mut parent_view = View::zero();
            let mut parent_commitment = genesis_coding_commitment(&genesis_block());
            for height in 1..=4 {
                let round = Round::new(Epoch::zero(), View::new(height + 10));
                let block: TestCodedBlock = {
                    let block = make_coding_block(
                        CodingCtx {
                            round,
                            leader: participants[0].clone(),
                            parent: (parent_view, parent_commitment),
                        },
                        parent_commitment.block(),
                        Height::new(height),
                        height * 100,
                    );
                    encode_block(block, coding_config_for_participants(NUM_VALIDATORS as u16))
                };
                parent_view = round.view();
                parent_commitment = block.commitment();
                chain.push(block);
            }
            let selected: Arc<[TestCommitment]> =
                std::iter::once(genesis_coding_commitment(&genesis_block()))
                    .chain(chain[..3].iter().map(Committable::commitment))
                    .collect::<Vec<_>>()
                    .into();
            let candidate = &chain[3];
            let parent = &chain[2];
            assert_ne!(chain[1].digest(), certified_ancestor.digest());

            // Only the candidate and immediate parent are available before verification
            assert!(
                mailbox
                    .verified(parent.context().round, parent.clone())
                    .await
            );
            assert!(
                mailbox
                    .verified(candidate.context().round, candidate.clone())
                    .await
            );
            let cached = mailbox.acquire(parent.commitment()).await.unwrap();
            assert_eq!(cached.commitment(), parent.commitment());
            let shards =
                start_shard_mailbox(context.child("shards"), participants, provider.clone()).await;
            let application = WalkingVerifyingApp::default();
            let mut marshaled = Marshaled::new(
                context.child("marshaled"),
                MarshaledConfig {
                    application: application.clone(),
                    marshal: mailbox.clone(),
                    shards,
                    verifier_provider: provider,
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: Sequential,
                },
            );
            let _shard_verdict = marshaled.verify(
                candidate.context(),
                candidate.commitment(),
                History::anchored(selected.clone()),
            );

            // Neither the certified fork nor a cached untrusted child authenticates these fetches
            for (index, ancestor) in [&chain[0], &chain[1]].into_iter().enumerate() {
                while resolver.fetches().len() < index + 2 {
                    reschedule().await;
                }
                let fetch = resolver.fetches()[index + 1].clone();
                assert_eq!(fetch.key, handler::Key::Block(ancestor.commitment()));
                assert_eq!(fetch.subscriber, handler::Annotation::Subscription);
                let mut subscription = mailbox.acquire(ancestor.commitment());
                let _ = mailbox.get_processed().await;

                if index == 1 {
                    assert!(
                        !resolver
                            .deliver(fetch.clone(), certified_ancestor.encode())
                            .await
                    );
                    assert!(matches!(
                        subscription.try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ));
                }
                assert!(resolver.deliver(fetch, ancestor.encode()).await);
                let delivered = subscription.await.unwrap();
                assert_eq!(delivered.commitment(), ancestor.commitment());
                assert!(
                    delivered.shard(0).is_some(),
                    "untrusted ancestry must be recoded"
                );
            }

            // Certification completes, and the verifier walked the selected branch forward from
            // genesis through the candidate.
            assert!(
                marshaled
                    .certify(
                        candidate.context().round,
                        candidate.commitment(),
                        History::anchored(selected.clone())
                    )
                    .await
                    .unwrap()
            );
            let expected: Vec<_> = std::iter::once(genesis_block().digest())
                .chain(chain.iter().map(Digestible::digest))
                .collect();
            assert_eq!(*application.blocks.lock(), expected);

            // Finalization follows the competing branch despite the certified block at height 2
            mailbox.report(Activity::Finalization(CodingHarness::make_finalization(
                Proposal::new(
                    candidate.context().round,
                    parent.context().round.view(),
                    candidate.commitment(),
                ),
                &schemes,
                QUORUM,
            )));
            let mut delivered_fetches = 3;
            while mailbox.get_processed().await != Some(Processed::Block(candidate.height())) {
                // This peer supplies exact bodies without historical finalizations.
                let fetches = resolver.fetches();
                for fetch in &fetches[delivered_fetches..] {
                    let commitment = match fetch.key {
                        handler::Key::Block(commitment) => commitment,
                        handler::Key::Finalized { .. } => continue,
                        handler::Key::Notarized { .. } => panic!("repair must not fetch by round"),
                    };
                    let block = chain
                        .iter()
                        .find(|block| block.commitment() == commitment)
                        .expect("repair must select the finalized branch");
                    assert!(resolver.deliver(fetch.clone(), block.encode()).await);
                }
                delivered_fetches = fetches.len();
                reschedule().await;
            }

            // Finalized storage holds the competing branch at every height.
            for block in &chain {
                let finalized = mailbox.get_block(block.height()).await.unwrap();
                assert_eq!(finalized.commitment(), block.commitment());
            }
            assert_eq!(
                resolver
                    .fetches()
                    .iter()
                    .filter(|fetch| matches!(fetch.key, handler::Key::Block(_)))
                    .count(),
                5,
            );
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5716.
    ///
    /// The voter can supply a path to genesis before checking the heights of
    /// optimistic ancestors. A misplaced genesis rules out a lower read. With
    /// just the parent commitment, both gates wait on the withheld block.
    #[rstest]
    #[test_traced("WARN")]
    fn issue_5716_regression(#[values(true, false)] anchored: bool) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "issue-5716",
                provider.clone(),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Each block names its parent's view and commitment in its context and its parent's
            // digest in its parent field.
            let genesis = genesis_coding_commitment(&genesis_block());
            let block = |view, parent: (u64, TestCommitment), height, timestamp| {
                let round = Round::new(Epoch::zero(), View::new(view));
                let block: TestCodedBlock = encode_block(
                    make_coding_block(
                        CodingCtx {
                            round,
                            leader: participants[1].clone(),
                            parent: (View::new(parent.0), parent.1),
                        },
                        parent.1.block(),
                        Height::new(height),
                        timestamp,
                    ),
                    coding_config_for_participants(NUM_VALIDATORS as u16),
                );
                (round, block)
            };

            // The leader of views 1 to 3 withholds its first block. Its second block follows the
            // first in consensus and claims a height far above it, and its third block follows
            // the second.
            let (_, withheld) = block(1, (0, genesis), 1, 100);
            let (parent_round, parent) = block(2, (1, withheld.commitment()), 15, 200);
            let (round, candidate) = block(3, (2, parent.commitment()), 16, 300);

            // Store the last two blocks, as the validator does once it rebuilds them from shards.
            assert!(mailbox.verified(parent_round, parent.clone()).await);
            assert!(mailbox.verified(round, candidate.clone()).await);

            // Verify both with an application that reads a block's ancestry from genesis.
            let shards = start_shard_mailbox(
                context.child("shards"),
                participants.clone(),
                provider.clone(),
            )
            .await;
            let application = WalkingVerifyingApp::default();
            let mut marshaled = Marshaled::new(
                context.child("marshaled"),
                MarshaledConfig {
                    application: application.clone(),
                    marshal: mailbox.clone(),
                    shards,
                    verifier_provider: provider,
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: Sequential,
                },
            );
            let gates = marshaled.gates().clone();
            let (first, second) = if anchored {
                (
                    History::anchored([genesis, withheld.commitment()]),
                    History::anchored([genesis, withheld.commitment(), parent.commitment()]),
                )
            } else {
                (
                    History::suffix([withheld.commitment()]),
                    History::suffix([parent.commitment()]),
                )
            };
            let _parent_shard_verdict =
                marshaled.verify(parent.context(), parent.commitment(), first);
            let _shard_verdict =
                marshaled.verify(candidate.context(), candidate.commitment(), second);

            // Verification of the parent needs the withheld block in both cases.
            // Only the suffix also needs it for the candidate's ancestry.
            let active = |resolver: &RecordingResolver| {
                let mut active: Vec<_> = resolver
                    .active_fetches()
                    .into_iter()
                    .map(|fetch| (fetch.key, fetch.subscriber))
                    .collect();
                active.sort();
                active
            };
            let withheld_request = (
                handler::Key::Block(withheld.commitment()),
                handler::Annotation::Subscription,
            );
            while active(&resolver).is_empty() {
                reschedule().await;
            }
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(active(&resolver), [withheld_request]);
            assert!(application.blocks.lock().is_empty());
            assert_eq!(
                *application.error.lock(),
                anchored.then_some(crate::simplex::marshal::blocks::Error::InvalidHeight)
            );

            // Reports a finalization through the wrapper. The wrapper discards the gates at or
            // below its round and forwards the finalization to marshal. Marshal then processes
            // the block and takes the turns in which it drops callers that went away.
            let mut finalize = async |block: &TestCodedBlock, round: Round, parent: View| {
                assert!(mailbox.verified(round, block.clone()).await);
                let finalization = CodingHarness::make_finalization(
                    Proposal::new(round, parent, block.commitment()),
                    &schemes,
                    QUORUM,
                );
                assert!(
                    marshaled
                        .report(Activity::Finalization(finalization))
                        .accepted()
                );
                while mailbox.get_processed().await != Some(Processed::Block(block.height())) {
                    reschedule().await;
                }
                context.sleep(Duration::from_millis(100)).await;
                let _ = mailbox.get_processed().await;
                let _ = mailbox.get_processed().await;
            };

            // Finalizing view 2 retires its gate and preserves the gate at view 3.
            let (_, winner) = block(2, (0, genesis), 1, 150);
            finalize(&winner, parent_round, View::zero()).await;
            assert!(gates.take(parent_round, parent.commitment()).is_none());
            let expected = if anchored {
                Vec::new()
            } else {
                vec![withheld_request]
            };
            assert_eq!(active(&resolver), expected);

            // A block built on the winner finalizes in view 4. The candidate was proposed in
            // view 3, so it can never be finalized. The wrapper discards its gate, and the
            // request ends with the read that waited on it.
            let (finalized_round, finalized) = block(4, (2, winner.commitment()), 2, 400);
            finalize(&finalized, finalized_round, parent_round.view()).await;
            assert!(gates.take(round, candidate.commitment()).is_none());
            assert_eq!(
                active(&resolver),
                [],
                "the request must end once no gate waits on the withheld block"
            );
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/pull/5717.
    ///
    /// Marshal stores a delivered block that only certification backs under the epoch of the
    /// block's own height, and only when the cache has recorded that epoch. Here a range below a
    /// certified block requests its parent, and the parent claims a height in an epoch consensus
    /// has not reached. Marshal delivers the parent to the range without caching it or opening a
    /// cache for that epoch. Once a round of that epoch is cached, the same response is cached
    /// too.
    #[test_traced("WARN")]
    fn pr_5717_regression() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "pr-5717",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Consensus is in epoch 0. The leader of views 1 and 2 proposes a block and its child
            // at heights that map to epoch 64.
            let block = |round: Round, parent: (u64, TestCommitment), height| -> TestCodedBlock {
                encode_block(
                    make_coding_block(
                        CodingCtx {
                            round,
                            leader: participants[1].clone(),
                            parent: (View::new(parent.0), parent.1),
                        },
                        parent.1.block(),
                        Height::new(height),
                        height,
                    ),
                    coding_config_for_participants(NUM_VALIDATORS as u16),
                )
            };
            let height = BLOCKS_PER_EPOCH.get() * 64;
            let genesis = genesis_coding_commitment(&genesis_block());
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent = block(parent_round, (0, genesis), height);
            let round = Round::new(Epoch::zero(), View::new(2));
            let child = block(round, (1, parent.commitment()), height + 1);

            // The validator holds the child and records it as certified. Certification extends to
            // the parent the child names. An application reads the height below the child from a
            // history that holds only the child.
            assert!(mailbox.verified(round, child.clone()).await);
            mailbox.report(Activity::Certification(CodingHarness::make_notarization(
                Proposal::new(round, parent_round.view(), child.commitment()),
                &schemes,
                QUORUM,
            )));
            let history = History::suffix([child.commitment()]);
            let source = mailbox.blocks_with_parent(child.height(), child.commitment(), history);
            let mut range = source.range(parent.height()..=parent.height());

            // The walk below the child requests the parent by the commitment the child names.
            let request = (
                handler::Key::Block(parent.commitment()),
                handler::Annotation::Subscription,
            );
            while resolver.fetches().is_empty() {
                assert!(range.next().now_or_never().is_none());
                reschedule().await;
            }
            let fetch = resolver.fetches().remove(0);
            assert_eq!((fetch.key, fetch.subscriber), request);

            // A peer serves the parent, and the range reads it.
            assert!(resolver.deliver(fetch, parent.encode()).await);
            assert_eq!(
                range.next().await.unwrap().unwrap().digest(),
                parent.digest()
            );

            // Marshal answers a query only after it has finished with the delivery. It did not
            // cache the parent, and epoch 0 is still the only epoch with a cache.
            assert!(mailbox.get_block(&parent.digest()).await.is_none());
            assert_eq!(opened_cache_epochs(&context, "validator_actor_cache"), [0]);

            // Consensus then reaches epoch 64, and the validator stores a candidate of that epoch.
            let reached = Round::new(Epoch::new(64), View::new(1));
            let candidate = block(reached, (0, genesis), height + 2);
            assert!(mailbox.verified(reached, candidate).await);

            // The same request is served again, and the parent is cached under epoch 64.
            let again = mailbox.acquire(parent.commitment());
            while resolver.fetches().len() < 2 {
                reschedule().await;
            }
            let fetch = resolver.fetches().remove(1);
            assert_eq!((fetch.key, fetch.subscriber), request);
            assert!(resolver.deliver(fetch, parent.encode()).await);
            assert_eq!(again.await.map(|block| block.digest()), Ok(parent.digest()));
            assert!(mailbox.get_block(&parent.digest()).await.is_some());
            assert_eq!(
                opened_cache_epochs(&context, "validator_actor_cache"),
                [0, 64]
            );
        });
    }

    #[test_traced("WARN")]
    fn test_coding_certified_ancestry_delivery_skips_recoding() {
        for cached_parent in [false, true] {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let Fixture {
                    participants,
                    schemes,
                    ..
                } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                    context.child("validator"),
                    "certified-ancestry-delivery",
                    ConstantProvider::new(schemes[0].clone()),
                    RecordingCodingBuffer::default(),
                )
                .await;

                // Build genesis <- grandparent <- parent <- child, verify the child
                // locally, and have consensus report that it was certified.
                // Certification implies its ancestors are certified.
                let mut chain = coding_chain(participants[0].clone(), 3);
                let (child_round, child) = chain.pop().expect("child");
                let (parent_round, parent) = chain.pop().expect("parent");
                let (_, grandparent) = chain.pop().expect("grandparent");
                if cached_parent {
                    assert!(mailbox.verified(parent_round, parent.clone()).await);
                }
                assert!(mailbox.verified(child_round, child.clone()).await);
                let notarization = CodingHarness::make_notarization(
                    Proposal::new(child_round, View::new(2), child.commitment()),
                    &schemes,
                    QUORUM,
                );
                mailbox.report(Activity::Certification(notarization));

                // Both local retrieval and remote delivery preserve certification evidence
                if !cached_parent {
                    resolver.respond_to_next_fetch(parent.encode());
                }
                let subscription = mailbox.acquire(parent.commitment());
                let delivered = subscription.await.expect("parent subscription dropped");
                assert!(
                    delivered.shard(0).is_none(),
                    "certified parent should not recompute shards"
                );
                if cached_parent {
                    assert!(resolver.fetches().is_empty());
                } else {
                    assert!(resolver.wait_for_delivery_response().await);
                }

                // Resolving the parent extends the evidence to the grandparent
                resolver.respond_to_next_fetch(grandparent.encode());
                let delivered = mailbox
                    .acquire(grandparent.commitment())
                    .await
                    .expect("grandparent subscription dropped");
                assert!(
                    delivered.shard(0).is_none(),
                    "certified grandparent should not recompute shards"
                );
                assert!(resolver.wait_for_delivery_response().await);

                // Only blocks missing locally are fetched, each by its exact commitment.
                let fetches = resolver.fetches();
                let expected = if cached_parent { 1 } else { 2 };
                assert_eq!(fetches.len(), expected);
                assert!(
                    fetches
                        .iter()
                        .all(|fetch| matches!(fetch.key, handler::Key::Block(_)))
                );
            });
        }
    }

    #[test_traced("WARN")]
    fn test_coding_certification_retention_follows_finalized_tip() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "certification-retention",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Certifying a locally verified child extends trust to its parent, and a fetch for
            // the parent starts while that trust holds.
            let old = coding_chain(participants[0].clone(), 3);
            let (round, child) = &old[2];
            let parent = &old[1].1;
            assert!(mailbox.verified(*round, child.clone()).await);
            let certification = CodingHarness::make_notarization(
                Proposal::new(*round, View::new(2), child.commitment()),
                &schemes,
                QUORUM,
            );
            mailbox.report(Activity::Certification(certification.clone()));
            let subscription = mailbox.acquire(parent.commitment());
            let _ = mailbox.get_processed().await;
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == handler::Key::Block(parent.commitment()))
                .expect("parent fetch must be requested");

            // Finalizing a competing branch retires older certification evidence.
            let finalized = coding_chain(participants[1].clone(), 4);
            for (round, block) in &finalized {
                assert!(mailbox.verified(*round, block.clone()).await);
            }
            let (round, tip) = &finalized[3];
            mailbox.report(Activity::Finalization(CodingHarness::make_finalization(
                Proposal::new(*round, View::new(3), tip.commitment()),
                &schemes,
                QUORUM,
            )));
            while mailbox.get_processed().await != Some(Processed::Block(tip.height())) {
                reschedule().await;
            }
            mailbox.report(Activity::Certification(certification));
            let _ = mailbox.get_processed().await;

            // An outstanding acquisition retains demand, but cannot retain or restore trust.
            assert!(resolver.deliver(fetch, parent.encode()).await);
            let delivered = subscription
                .await
                .expect("acquisition must survive finalization");
            assert_eq!(delivered.commitment(), parent.commitment());
            assert!(
                delivered.shard(0).is_some(),
                "expired certification must require recoding"
            );
        });
    }

    /// An exact-body delivery for a notarized commitment recomputes its coding root.
    #[test_traced("WARN")]
    fn test_coding_exact_delivery_recomputes_root() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "notarized-block-delivery",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            let (candidate_ctx, candidate) = missing_candidate(participants[0].clone());
            let commitment = candidate.commitment();
            let round = candidate_ctx.round;

            // A notarization does not bind the coding root to the block, so the
            // delivery proves it by re-encoding the block.
            let notarization = CodingHarness::make_notarization(
                Proposal::new(round, View::zero(), commitment),
                &schemes,
                QUORUM,
            );
            mailbox.report(Activity::Notarization(notarization));
            resolver.respond_to_next_fetch(candidate.encode());
            let subscription = mailbox.acquire(commitment);

            // Recomputed shards show the delivery proved its root.
            let delivered = subscription.await.expect("subscription dropped");
            assert_eq!(delivered.commitment(), commitment);
            assert!(
                delivered.shard(0).is_some(),
                "exact delivery must recompute shards"
            );
            assert!(
                resolver.wait_for_delivery_response().await,
                "exact delivery must validate"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_coding_untrusted_delivery_rejects_mismatched_root() {
        for notarized in [false, true] {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let Fixture {
                    participants,
                    schemes,
                    ..
                } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                    context.child("validator"),
                    "untrusted-delivery-mismatched-root",
                    ConstantProvider::new(schemes[0].clone()),
                    RecordingCodingBuffer::default(),
                )
                .await;

                let (candidate_ctx, candidate) = missing_candidate(participants[0].clone());
                let config = candidate.config();
                let other: TestCodedBlock = {
                    let block = make_coding_block(
                        candidate_ctx.clone(),
                        genesis_block().digest(),
                        Height::new(1),
                        101,
                    );
                    encode_block(block, config)
                };
                let expected = candidate.commitment();
                let commitment = TestCommitment::from((
                    expected.block(),
                    other.commitment().root(),
                    expected.context(),
                    config,
                ));
                assert_ne!(commitment.root(), expected.root());

                // A leader can obtain notarize votes with valid assigned shards even
                // though their root encodes different bytes from the named block.
                for (index, shard) in other.shards(&Sequential).iter().enumerate() {
                    ReedSolomon::<Sha256>::check(
                        &config,
                        &commitment.root(),
                        index as u16,
                        shard,
                        &Sequential,
                    )
                    .expect("assigned shard should verify against the advertised root");
                }

                if notarized {
                    mailbox.report(Activity::Notarization(CodingHarness::make_notarization(
                        Proposal::new(candidate_ctx.round, View::zero(), commitment),
                        &schemes,
                        QUORUM,
                    )));
                }
                resolver.respond_to_next_fetch(candidate.encode());
                let mut subscription = mailbox.acquire(commitment);
                while resolver.fetches().is_empty() {
                    reschedule().await;
                }
                assert!(
                    !resolver.wait_for_delivery_response().await,
                    "mismatched coding root should be rejected (notarized={notarized})"
                );
                assert!(matches!(
                    subscription.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                assert!(mailbox.get_block(&candidate.digest()).await.is_none());
            });
        }
    }

    /// A floor block whose parent digest disagrees with its parent commitment halts marshal, since
    /// a floor anchor bypasses proposal verification.
    #[test_traced("WARN")]
    #[should_panic(expected = "floor block parent commitment mismatch")]
    fn test_coding_floor_anchor_panics_on_parent_commitment_mismatch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "floor-parent-commitment-mismatch",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_context = CodingCtx {
                round: parent_round,
                leader: participants[0].clone(),
                parent: (View::zero(), genesis_commitment()),
            };
            let parent =
                make_coding_block(parent_context, Sha256::hash(&[b""]), Height::new(1), 100);

            let floor_round = Round::new(Epoch::zero(), View::new(2));
            let bad_context = CodingCtx {
                round: floor_round,
                leader: participants[0].clone(),
                parent: (View::new(1), genesis_commitment()),
            };
            let floor_block = make_coding_block(bad_context, parent.digest(), Height::new(2), 200);
            let coded_floor = encode_block(floor_block.clone(), coding_config);
            assert_ne!(coded_floor.parent(), coded_floor.context().parent.1.block());

            let finalization = CodingHarness::make_finalization(
                Proposal::new(
                    floor_round,
                    View::new(1),
                    CodingHarness::commitment(&coded_floor),
                ),
                &schemes,
                QUORUM,
            );
            resolver.respond_to_next_fetch(coded_floor.encode());
            mailbox.set_floor(finalization);
            context.sleep(Duration::from_secs(5)).await;
        })
    }

    /// The default prepare declines after the marshal's checks fetch the parent.
    #[test_traced("WARN")]
    fn test_coding_default_prepare_declines() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let (marshal, _resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "default-prepare",
                provider.clone(),
                RecordingCodingBuffer::default(),
            )
            .await;
            let shards = start_shard_mailbox(
                context.child("shards"),
                participants.clone(),
                provider.clone(),
            )
            .await;
            let cfg = MarshaledConfig {
                application: WalkingVerifyingApp::default(),
                marshal,
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("declining"), cfg);
            let genesis = CodingHarness::genesis_block(NUM_VALIDATORS as u16);
            let ctx = CodingCtx {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: participants[0].clone(),
                parent: (View::zero(), genesis.commitment()),
            };
            let decision = marshaled
                .prepare(ctx, History::anchored([genesis.commitment()]))
                .await
                .expect("prepare decision missing");
            assert_eq!(decision, Handoff::Wait, "the default prepare declines");
            assert!(
                context
                    .encode()
                    .contains("declining_parent_fetch_duration_count 1"),
                "a declining prepare still fetches the parent"
            );
        });
    }

    /// When the scheme provider has no entry for the current epoch,
    /// `Marshaled::propose` and `Marshaled::verify` must return a dropped
    /// receiver (the consensus engine treats `RecvError` as "abstain").
    #[test_traced("WARN")]
    fn test_marshaled_missing_scheme_skips_propose_and_verify() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();

            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: setup.mailbox,
                shards: setup.extra,
                verifier_provider: EmptyProvider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let ctx = CodingCtx {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: me.clone(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };

            // propose with a missing scheme returns a dropped sender
            let rx = marshaled.propose(ctx.clone(), History::anchored([ctx.parent.1]));
            assert!(rx.await.is_err());

            // verify with a missing scheme returns a dropped sender
            let rx = marshaled.verify(
                ctx.clone(),
                genesis_commitment(),
                History::anchored([ctx.parent.1]),
            );
            assert!(rx.await.is_err());
        });
    }

    /// Regression: a validator must not vote finalize on a block that is not
    /// durably persisted. If `certify` resolves true, the block is on disk for
    /// this validator. We assert this by aborting the marshal actor the
    /// instant `certify` returns true, then restarting from the same partition.
    #[test_traced("WARN")]
    fn test_marshaled_certify_persists_block_before_resolving() {
        for seed in 0u64..16 {
            certify_persists_block_before_resolving_at(seed);
        }
    }

    fn certify_persists_block_before_resolving_at(seed: u64) {
        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(seed)
                .with_timeout(Some(Duration::from_secs(60))),
        );
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;
            let marshal_actor_handle = setup.actor_handle;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);

            // Push parent (height 1) and child (height 2) into the shards
            // engine. These are reconstructable but NOT durably persisted.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_ctx = CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_coding_commitment(&genesis_block())),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            shards.disperse(parent_round, coded_parent);

            let child_round = Round::new(Epoch::zero(), View::new(2));
            let child_ctx = CodingCtx {
                round: child_round,
                leader: me.clone(),
                parent: (View::new(1), parent_commitment),
            };
            let child = make_coding_block(child_ctx.clone(), parent.digest(), Height::new(2), 200);
            let coded_child = encode_block(child.clone(), coding_config);
            let child_commitment = coded_child.commitment();
            let child_digest = coded_child.digest();
            shards.disperse(child_round, coded_child);

            context.sleep(Duration::from_millis(10)).await;

            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Optimistic verify returns shard validity (true).
            let shard_validity = marshaled
                .verify(
                    child_ctx.clone(),
                    child_commitment,
                    History::anchored([
                        genesis_coding_commitment(&genesis_block()),
                        child_ctx.parent.1,
                    ]),
                )
                .await
                .expect("verify result missing");
            assert!(shard_validity, "shard validity should pass");

            // Certify is the safety gate before finalize voting.
            let certify_result = marshaled
                .certify(
                    child_round,
                    child_commitment,
                    History::anchored([
                        genesis_coding_commitment(&genesis_block()),
                        child_ctx.parent.1,
                    ]),
                )
                .await
                .expect("certify result missing");
            assert!(certify_result, "certify should succeed");

            // Abort marshal immediately after certify returns to prove the
            // block is already persisted at that point.
            marshal_actor_handle.abort();
            let _ = marshal_actor_handle.await;
            drop(marshaled);
            drop(marshal);
            drop(shards);

            // Restart from the same partition. The block must be durably persisted, or the
            // validator would have voted finalize for a block it cannot serve from local storage.
            let setup2 = CodingHarness::setup_validator(
                context
                    .child("validator_restart")
                    .with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal2 = setup2.mailbox;

            let post_restart = marshal2.get_block(&child_digest).await;
            assert!(
                post_restart.is_some(),
                "certify resolved true, so block must be durably persisted"
            );
        });
    }

    /// Regression: a leader must be able to recover its own block across an unclean restart.
    /// `propose` registers a certification gate, so the leader establishes durability by
    /// certifying its own proposal. After certify, the block must survive restart even if
    /// `Relay::broadcast` never runs. This is the >= f+1 guarantee for the leader's own block.
    #[test_traced("WARN")]
    fn test_marshaled_proposed_block_persists_across_restart() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;
            let marshal_actor_handle = setup.actor_handle;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            // Build the block we want propose() to return. Its embedded context
            // uses the proper genesis commitment so the parent lookup matches
            // the cached genesis.
            let propose_round = Round::new(Epoch::zero(), View::new(1));
            let propose_context = CodingCtx {
                round: propose_round,
                leader: me.clone(),
                parent: (View::zero(), genesis_parent_commitment),
            };
            let block_to_propose = make_coding_block(
                propose_context.clone(),
                genesis.digest(),
                Height::new(1),
                100,
            );
            let block_digest = block_to_propose.digest();
            let expected_commitment = encode_block::<_, ReedSolomon<Sha256>, Sha256>(
                block_to_propose.clone(),
                coding_config,
            )
            .commitment();

            let mock_app: MockVerifyingApp<CodingB, S> =
                MockVerifyingApp::new().with_propose_result(block_to_propose);
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // Drive the leader-side propose path. `propose` stages the block
            // and returns the commitment. Durability is established by the
            // certify flush below.
            let commitment = marshaled
                .propose(
                    propose_context.clone(),
                    History::anchored([propose_context.parent.1]),
                )
                .await
                .expect("propose should produce a commitment");
            assert_eq!(commitment, expected_commitment);

            // The leader certifies its own proposal, which awaits the deferred propose
            // sync handle and establishes durability before the finalize vote.
            assert!(
                marshaled
                    .certify(
                        propose_round,
                        commitment,
                        History::anchored([propose_context.parent.1])
                    )
                    .await
                    .expect("certify result missing"),
                "certify must succeed for the leader's own proposal"
            );

            // Abort marshal after certify; the leader's own block must be durable.
            marshal_actor_handle.abort();
            let _ = marshal_actor_handle.await;
            drop(marshaled);
            drop(marshal);
            drop(shards);

            let setup2 = CodingHarness::setup_validator(
                context
                    .child("validator_restart")
                    .with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal2 = setup2.mailbox;

            // The proposer must recover its own block after restart. Without
            // the broadcast-path persistence fix, the block lived only in the
            // shards engine's in-memory cache and is now gone.
            let post_restart = marshal2.get_block(&block_digest).await;
            assert!(
                post_restart.is_some(),
                "proposer should recover its own block after restart"
            );
        });
    }

    /// A propose relay with a staged proposal must send it through the shard
    /// engine and complete the durability handshake. The freshly built block
    /// is nowhere persisted at broadcast time, so only the staged proposal can
    /// seed the shard engine.
    #[test_traced("WARN")]
    fn test_marshaled_propose_relay_sends_staged_block() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            let propose_round = Round::new(Epoch::zero(), View::new(1));
            let propose_context = CodingCtx {
                round: propose_round,
                leader: me.clone(),
                parent: (View::zero(), genesis_parent_commitment),
            };
            let block_to_propose = make_coding_block(
                propose_context.clone(),
                genesis.digest(),
                Height::new(1),
                100,
            );
            let block_digest = block_to_propose.digest();
            let expected_commitment = encode_block::<_, ReedSolomon<Sha256>, Sha256>(
                block_to_propose.clone(),
                coding_config,
            )
            .commitment();

            let mock_app: MockVerifyingApp<CodingB, S> =
                MockVerifyingApp::new().with_propose_result(block_to_propose);
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let commitment = marshaled
                .propose(
                    propose_context.clone(),
                    History::anchored([propose_context.parent.1]),
                )
                .await
                .expect("propose should produce a commitment");
            assert_eq!(commitment, expected_commitment);

            // The relay must take the staged proposal and broadcast its
            // shards, seeding the shard engine's local cache.
            let subscription = shards.subscribe(commitment);
            let _ = marshaled.broadcast(
                commitment,
                Plan::Propose {
                    round: propose_round,
                },
            );
            let cached = subscription
                .await
                .expect("shard engine must cache the relayed proposal");
            assert_eq!(cached.digest(), block_digest);

            // The relayed proposal is persisted through the staged ack, so
            // certification resolves durably without a flush.
            assert!(
                marshaled
                    .certify(
                        propose_round,
                        commitment,
                        History::anchored([propose_context.parent.1])
                    )
                    .await
                    .expect("certify result missing"),
                "certify must succeed for the relayed proposal"
            );
        });
    }

    /// A prepare relay sends a held candidate without storing it, so an abandoned candidate
    /// costs no storage write, and a replacement candidate for the same round is sent the same
    /// way. The propose relay that locks the replacement in stores it without sending it again
    /// and completes the durability handshake.
    #[test_traced("WARN")]
    fn test_coding_prepare_relay_sends_once_and_propose_stores() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let buffer = RecordingCodingBuffer::default();
            let (marshal, _resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "prepare-relay",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let shards = start_shard_mailbox(
                context.child("shards"),
                participants.clone(),
                provider.clone(),
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let genesis = genesis_block();
            let round = Round::new(Epoch::zero(), View::new(1));
            let ctx = CodingCtx {
                round,
                leader: me,
                parent: (View::zero(), genesis_coding_commitment(&genesis)),
            };

            // Stage two candidates for the round as prepare would. The mock application
            // builds one fixed block, so each candidate is staged by its own wrapper.
            let mut candidates = Vec::new();
            for data in [100, 200] {
                let block = make_coding_block(ctx.clone(), genesis.digest(), Height::new(1), data);
                let digest = block.digest();
                let commitment =
                    encode_block::<_, ReedSolomon<Sha256>, Sha256>(block.clone(), coding_config)
                        .commitment();
                let mock_app: MockVerifyingApp<CodingB, S> =
                    MockVerifyingApp::new().with_propose_result(block);
                let cfg = MarshaledConfig {
                    application: mock_app,
                    marshal: marshal.clone(),
                    shards: shards.clone(),
                    verifier_provider: provider.clone(),
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: Sequential,
                };
                let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);
                let staged = marshaled
                    .propose(ctx.clone(), History::anchored([ctx.parent.1]))
                    .await
                    .expect("propose should produce a commitment");
                assert_eq!(staged, commitment);
                candidates.push((marshaled, commitment, digest));
            }
            let (mut abandoned, abandoned_commitment, abandoned_digest) = candidates.remove(0);
            let (mut replacement, replacement_commitment, replacement_digest) =
                candidates.remove(0);

            // The early relay sends each held candidate and stores neither.
            let feedback = abandoned.broadcast(abandoned_commitment, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            let feedback = replacement.broadcast(replacement_commitment, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            while buffer.sends.lock().len() < 2 {
                reschedule().await;
            }
            assert!(
                marshal.get_verified(round).await.is_none(),
                "an early relay must not store a candidate"
            );

            // The lock-in stores the replacement without sending it again, and certification
            // resolves through the staged durability handshake.
            let feedback = replacement.broadcast(replacement_commitment, Plan::Propose { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert!(
                replacement
                    .certify(
                        round,
                        replacement_commitment,
                        History::anchored([ctx.parent.1])
                    )
                    .await
                    .expect("certify result missing"),
                "lock-in handshake must resolve certification durably"
            );
            assert_eq!(
                marshal
                    .get_verified(round)
                    .await
                    .map(|block| block.commitment()),
                Some(replacement_commitment),
                "lock-in must store the replacement"
            );
            assert!(
                marshal.get_block(&abandoned_digest).await.is_none(),
                "an abandoned candidate is never stored"
            );
            let sends = buffer.sends.lock();
            assert_eq!(sends.len(), 2, "each candidate is sent once");
            for ((sent_round, block, recipients), digest) in
                sends.iter().zip([abandoned_digest, replacement_digest])
            {
                assert_eq!(*sent_round, round);
                assert_eq!(block.digest(), digest);
                assert!(matches!(recipients, Recipients::All));
            }
        });
    }

    /// A candidate whose shards a prepare relay sent and that certification claimed before the
    /// lock-in goes out once. The propose relay that follows finds nothing staged and sends
    /// nothing.
    #[test_traced("WARN")]
    fn test_coding_propose_relay_after_claim_sends_once() {
        // The runner timeout is only a hang guard.
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let buffer = RecordingCodingBuffer::default();
            let (marshal, _resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "propose-relay-claim",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let shards = start_shard_mailbox(
                context.child("shards"),
                participants.clone(),
                provider.clone(),
            )
            .await;
            let (ctx, candidate) = missing_candidate(participants[0].clone());
            let round = ctx.round;
            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new()
                    .with_propose_result(candidate.inner().clone()),
                marshal: marshal.clone(),
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);
            let commitments: Arc<[TestCommitment]> = Arc::from([ctx.parent.1]);
            let commitment = marshaled
                .propose(ctx, History::anchored(commitments.clone()))
                .await
                .expect("propose should produce a commitment");
            assert_eq!(commitment, candidate.commitment());

            // The early relay sends the candidate's shards. Each lookup below goes through the
            // same marshal mailbox as the relays, so it observes every send they requested.
            let feedback = marshaled.broadcast(commitment, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert!(
                marshal.get_verified(round).await.is_none(),
                "an early relay must not store the candidate"
            );
            assert_eq!(buffer.sends.lock().len(), 1, "early relay must send once");

            // Certification claims the candidate and persists it.
            assert!(
                marshaled
                    .certify(round, commitment, History::anchored(commitments))
                    .await
                    .expect("certify result missing"),
                "certification must persist the claimed candidate"
            );

            // The lock-in finds nothing staged and must not send the candidate again.
            let feedback = marshaled.broadcast(commitment, Plan::Propose { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert_eq!(
                marshal
                    .get_verified(round)
                    .await
                    .map(|block| block.commitment()),
                Some(commitment),
                "certification must store the candidate"
            );
            assert_eq!(
                buffer.sends.lock().len(),
                1,
                "the lock-in must not send a claimed candidate again"
            );
        });
    }

    /// A prepare request builds on a parent that only our own vote may attest to, so it waits
    /// for the parent locally and draws no peer fetch. Local reconstruction or the parent's
    /// certification delivers it and completes the prepare. An ordinary propose fetches the
    /// parent by commitment.
    #[test_traced("WARN")]
    fn test_coding_prepare_waits_for_parent_without_fetching() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let buffer = RecordingCodingBuffer::default();
            let (marshal, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "prepare-parent-wait",
                provider.clone(),
                buffer.clone(),
            )
            .await;
            let shards = start_shard_mailbox(
                context.child("shards"),
                participants.clone(),
                provider.clone(),
            )
            .await;
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let (parent_ctx, parent) = missing_candidate(participants[1].clone());
            let parent_round = parent_ctx.round;
            let parent_commitment = parent.commitment();
            let ctx = CodingCtx {
                round: Round::new(Epoch::zero(), parent_round.view().next()),
                leader: participants[0].clone(),
                parent: (parent_round.view(), parent.commitment()),
            };
            let child = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 7);
            let child_commitment =
                encode_block::<_, ReedSolomon<Sha256>, Sha256>(child.clone(), coding_config)
                    .commitment();
            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new()
                    .with_handoff(Handoff::Stage(()))
                    .with_propose_result(child),
                marshal: marshal.clone(),
                shards,
                verifier_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // The actor issues any peer fetch for a missing block before it registers the local
            // wait, so a registered wait shows the prepare's parent lookup has been handled. The
            // runner timeout is only a hang guard for this loop.
            let commitments: Arc<[TestCommitment]> = Arc::from([parent_ctx.parent.1, ctx.parent.1]);
            let decision = marshaled.prepare(ctx.clone(), History::anchored(commitments.clone()));
            while buffer.commitment_subscription_count() == 0 {
                reschedule().await;
            }
            assert!(
                resolver.fetches().is_empty(),
                "prepare must not fetch its parent"
            );

            // An ordinary propose on the same parent fetches it by commitment. The runner timeout
            // is only a hang guard for this loop.
            let proposal = marshaled.propose(ctx, History::anchored(commitments));
            while resolver.fetches().is_empty() {
                reschedule().await;
            }

            // Local delivery of the parent completes both requests without another fetch.
            assert!(marshal.verified(parent_round, parent).await);
            assert_eq!(
                decision.await.expect("prepare decision missing"),
                Handoff::Stage(child_commitment)
            );
            assert_eq!(
                proposal.await.expect("propose should produce a commitment"),
                child_commitment
            );
            let fetches = resolver.fetches();
            assert_eq!(fetches.len(), 1, "only the propose may fetch the parent");
            assert!(matches!(
                fetches[0].key,
                handler::Key::Block(commitment) if commitment == parent_commitment
            ));
        });
    }

    /// Coding validators vote on a block before reconstructing it, so a notarized or locally
    /// voted parent of a handoff can carry any height. A parent outside the request's epoch,
    /// up to the maximum height, yields no ancestry, as it can never certify, while a parent
    /// inside the epoch still builds.
    #[test_traced("WARN")]
    fn test_coding_prepare_skips_parent_outside_epoch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let genesis = genesis_block();
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            for (view, height, built) in [
                (1, Height::new(u64::MAX), false),
                (3, Height::new(3 * BLOCKS_PER_EPOCH.get()), false),
                (5, Height::new(1), true),
            ] {
                let parent_round = Round::new(Epoch::zero(), View::new(view));
                let parent_ctx = CodingCtx {
                    round: parent_round,
                    leader: participants[1].clone(),
                    parent: (View::zero(), genesis_parent_commitment),
                };
                let parent_block = make_coding_block(parent_ctx, genesis.digest(), height, view);
                let parent_digest = parent_block.digest();
                let parent = encode_block::<_, ReedSolomon<Sha256>, Sha256>(
                    parent_block.clone(),
                    coding_config,
                );
                let parent_commitment = parent.commitment();
                assert!(setup.mailbox.verified(parent_round, parent).await);

                let ctx = CodingCtx {
                    round: Round::new(Epoch::zero(), View::new(view + 1)),
                    leader: me.clone(),
                    parent: (View::new(view), parent_commitment),
                };
                let child = make_coding_block(ctx.clone(), parent_digest, Height::new(2), 7);
                let child_commitment =
                    encode_block::<_, ReedSolomon<Sha256>, Sha256>(child.clone(), coding_config)
                        .commitment();
                let cfg = MarshaledConfig {
                    application: MockVerifyingApp::<CodingB, S>::new()
                        .with_handoff(Handoff::Stage(()))
                        .with_propose_result(child),
                    marshal: setup.mailbox.clone(),
                    shards: setup.extra.clone(),
                    verifier_provider: ConstantProvider::new(schemes[0].clone()),
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    strategy: Sequential,
                };
                let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);
                let decision = marshaled
                    .prepare(
                        ctx,
                        History::anchored([genesis_parent_commitment, parent_commitment]),
                    )
                    .await
                    .expect("prepare must return a decision");
                let expected = if built {
                    Handoff::Stage(child_commitment)
                } else {
                    Handoff::Wait
                };
                assert_eq!(decision, expected, "parent height {height:?}");
            }
        });
    }

    /// The genesis parent of a later epoch is the previous epoch's boundary block, whose
    /// height maps to the previous epoch. A handoff on that parent at view zero must still
    /// build the epoch's first block rather than decline as a parent outside the epoch.
    #[test_traced("WARN")]
    fn test_coding_prepare_builds_on_epoch_genesis() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let genesis = genesis_block();
            let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);

            // Store the last block of epoch 0, which is the genesis of epoch 1.
            let boundary_height = epocher.last(Epoch::zero()).expect("epoch 0 exists");
            let boundary_round = Round::new(Epoch::zero(), View::new(BLOCKS_PER_EPOCH.get()));
            let boundary_ctx = CodingCtx {
                round: boundary_round,
                leader: participants[1].clone(),
                parent: (View::zero(), genesis_coding_commitment(&genesis)),
            };
            let boundary_block =
                make_coding_block(boundary_ctx, genesis.digest(), boundary_height, 1);
            let boundary_digest = boundary_block.digest();
            let boundary = encode_block::<_, ReedSolomon<Sha256>, Sha256>(
                boundary_block.clone(),
                coding_config,
            );
            let boundary_commitment = boundary.commitment();
            assert!(setup.mailbox.verified(boundary_round, boundary).await);

            // The first proposal of epoch 1 names the boundary block at view zero.
            let ctx = CodingCtx {
                round: Round::new(Epoch::new(1), View::new(1)),
                leader: me.clone(),
                parent: (View::zero(), boundary_commitment),
            };
            let child = make_coding_block(ctx.clone(), boundary_digest, boundary_height.next(), 2);
            let child_commitment =
                encode_block::<_, ReedSolomon<Sha256>, Sha256>(child.clone(), coding_config)
                    .commitment();
            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new()
                    .with_handoff(Handoff::Stage(()))
                    .with_propose_result(child),
                marshal: setup.mailbox.clone(),
                shards: setup.extra.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher,
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);
            let decision = marshaled
                .prepare(ctx, History::anchored([boundary_commitment]))
                .await
                .expect("prepare must return a decision");
            assert_eq!(decision, Handoff::Stage(child_commitment));
        });
    }

    /// A leader that crashes between its relay broadcast and the journaling
    /// of its notarize vote holds a verified block for the round on restart.
    /// No vote names that block, so it cannot be notarized, and the restarted
    /// leader builds a fresh one on the recovered context whatever the stored
    /// block's own context says. The request is a handoff, which builds through
    /// the same checks as an ordinary proposal and answers under the
    /// application's decision. The relay persist stores the fresh block beside
    /// the stale one.
    ///
    /// Both blocks must then survive another restart. Reading them back
    /// afterwards checks storage itself, since the in-memory cache that serves
    /// a block right after it is sent does not survive the restart.
    #[test_traced("WARN")]
    fn test_prepare_rebuilds_despite_verified_block_on_restart() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            // The stale block was built on a parent that replay has since
            // replaced, and its relay broadcast persisted it at the round.
            let round = Round::new(Epoch::zero(), View::new(2));
            let stale_ctx = CodingCtx {
                round,
                leader: me.clone(),
                parent: (
                    View::new(1),
                    TestCommitment::from((
                        Sha256::hash(&[b"replaced-parent-block"]),
                        Sha256::hash(&[b"replaced-parent-inner"]),
                        Sha256::hash(&[b"replaced-parent-ctx"]),
                        coding_config,
                    )),
                ),
            };
            let stale = make_coding_block(stale_ctx, genesis.digest(), Height::new(1), 100);
            let stale_digest = stale.digest();
            let coded_stale: CodedBlock<_, ReedSolomon<Sha256>, Sha256> =
                encode_block(stale.clone(), coding_config);
            let stale_commitment = coded_stale.commitment();
            let (ack, persisted) = oneshot::channel();
            let _ = setup
                .mailbox
                .proposed(round, coded_stale, Recipients::All, ack);
            let sync = persisted.await.expect("stale block sync handle missing");
            assert!(sync.durable(round, "stale block").await);
            setup.crash().await;

            let setup = CodingHarness::setup_validator(
                context.child("restarted").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox.clone();
            assert_eq!(
                marshal
                    .get_verified(round)
                    .await
                    .map(|block| block.commitment()),
                Some(stale_commitment),
                "the restarted marshal must restore the stale block"
            );

            let ctx = CodingCtx {
                round,
                leader: me.clone(),
                parent: (View::zero(), genesis_parent_commitment),
            };
            let fresh = make_coding_block(ctx.clone(), genesis.digest(), Height::new(1), 200);
            let fresh_digest = fresh.digest();
            let fresh_commitment =
                encode_block::<_, ReedSolomon<Sha256>, Sha256>(fresh.clone(), coding_config)
                    .commitment();
            let mock_app: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new()
                .with_handoff(Handoff::Vote(()))
                .with_propose_result(fresh);
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: setup.extra.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let decision = marshaled
                .prepare(ctx, History::anchored([genesis_parent_commitment]))
                .await
                .expect("prepare must return a decision");
            assert_eq!(
                decision,
                Handoff::Vote(fresh_commitment),
                "a restarted leader must build a fresh block under the application's decision"
            );

            let _ = marshaled.broadcast(fresh_commitment, Plan::Propose { round });
            assert!(
                marshaled
                    .certify(
                        round,
                        fresh_commitment,
                        History::anchored([genesis_parent_commitment])
                    )
                    .await
                    .expect("certify result missing"),
                "the fresh block must certify through the relay handshake"
            );
            assert_eq!(
                marshal
                    .get_verified(round)
                    .await
                    .map(|block| block.commitment()),
                Some(stale_commitment),
                "the stale block stays stored first at the round"
            );
            setup.crash().await;

            let setup = CodingHarness::setup_validator(
                context.child("recovered").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            for (label, digest) in [("stale", stale_digest), ("fresh", fresh_digest)] {
                assert!(
                    setup.mailbox.get_block(&digest).await.is_some(),
                    "the {label} block must be recoverable from storage"
                );
            }
            let cfg = MarshaledConfig {
                application: MockVerifyingApp::<CodingB, S>::new(),
                marshal: setup.mailbox.clone(),
                shards: setup.extra.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut certifier = Marshaled::new(context.child("certifier"), cfg);
            assert!(
                certifier
                    .certify(
                        round,
                        fresh_commitment,
                        History::anchored([genesis_parent_commitment])
                    )
                    .await
                    .expect("certify result missing"),
                "the fresh block must certify from storage after a restart"
            );
        });
    }

    /// A boundary re-proposal stores the parent block itself at the
    /// re-proposal round, under the parent's original embedded context. A
    /// leader that crashes after that relay broadcast fetches the stored
    /// parent by its commitment on restart and re-proposes it, and the relay
    /// persist deduplicates against the pre-crash write.
    #[test_traced("WARN")]
    fn test_propose_reuses_reproposed_boundary_block_on_restart() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let me = participants[0].clone();
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            // Seed the boundary block at the re-proposal round, where the
            // pre-crash relay broadcast of the re-proposal persisted it.
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_round = Round::new(Epoch::zero(), View::new(boundary_height.get()));
            let boundary_ctx = CodingCtx {
                round: boundary_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_parent_commitment),
            };
            let boundary_block =
                make_coding_block(boundary_ctx, genesis.digest(), boundary_height, 1900);
            let coded_boundary: CodedBlock<_, ReedSolomon<Sha256>, Sha256> =
                encode_block(boundary_block.clone(), coding_config);
            let boundary_commitment = coded_boundary.commitment();
            let round = Round::new(Epoch::zero(), View::new(boundary_height.get() + 1));
            assert!(marshal.verified(round, coded_boundary).await);

            let ctx = CodingCtx {
                round,
                leader: me.clone(),
                parent: (View::new(boundary_height.get()), boundary_commitment),
            };

            // The app cannot build and its verification never completes, so
            // the assertions below hold only if the cached parent is
            // re-proposed as-is.
            let (mock_app, verify_started, _release_verify): (GatedVerifyingApp<CodingB, S>, _, _) =
                GatedVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: mock_app,
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            let commitment = marshaled
                .propose(ctx, History::suffix([boundary_commitment]))
                .await
                .expect("propose must return a commitment");
            assert_eq!(
                commitment, boundary_commitment,
                "propose must re-propose the boundary block marshal already persisted for this round"
            );

            let _ = marshaled.broadcast(commitment, Plan::Propose { round });
            let certify_rx = marshaled.certify(round, commitment, History::suffix([commitment]));
            select! {
                result = certify_rx => {
                    assert!(
                        result.expect("certify result missing"),
                        "re-proposed boundary block must certify through the relay handshake"
                    );
                },
                _ = verify_started => {
                    panic!("certifying a re-proposed boundary block must not run app verification");
                },
            }
        });
    }

    /// A leader that equivocates sends this validator the commitment of block A while the rest
    /// of the network notarizes block B of the same round. Certifying B claims the round, so
    /// the application must not start verifying A once A is reconstructed.
    #[test_traced("WARN")]
    fn test_certify_releases_conflicting_verification() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            // Create the validator set and start the simulated network.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            // Start the marshal and the shard engine of this validator, participant 0.
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let shards = setup.extra;

            // Build the genesis block that the parent extends.
            let genesis_ctx = CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let genesis = make_coding_block(genesis_ctx, Sha256::hash(&[b""]), Height::zero(), 0);
            let genesis_parent_commitment = genesis_coding_commitment(&genesis);

            // The parent at view 1 is available locally.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_ctx = CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_parent_commitment),
            };
            let parent = make_coding_block(parent_ctx, genesis.digest(), Height::new(1), 100);
            let coded_parent: TestCodedBlock = encode_block(parent.clone(), coding_config);
            let parent_commitment = coded_parent.commitment();
            assert!(marshal.verified(parent_round, coded_parent).await);

            // Participant 1 equivocates at view 2. It proposes two different children of the
            // parent, A and B, with the same context. Their commitments differ.
            let round = Round::new(Epoch::zero(), View::new(2));
            let ctx = CodingCtx {
                round,
                leader: participants[1].clone(),
                parent: (View::new(1), parent_commitment),
            };
            let a = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 200);
            let b = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 201);
            let b_digest = b.digest();
            let coded_a: TestCodedBlock = encode_block(a, coding_config);
            let coded_b: TestCodedBlock = encode_block(b, coding_config);
            let (a_commitment, b_commitment) = (coded_a.commitment(), coded_b.commitment());
            assert_ne!(a_commitment, b_commitment);

            // Wrap an application that records each verification it is asked to start and
            // never resolves it, so a started verification stays observable.
            let application: RecordingVerifyingApp<CodingB, S> = RecordingVerifyingApp::new();
            let cfg = MarshaledConfig {
                application: application.clone(),
                marshal: marshal.clone(),
                shards: shards.clone(),
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // The leader withholds the shards of A. Consensus asks to verify it.
            let history = History::anchored([genesis_parent_commitment, parent_commitment]);
            let verify_a = marshaled.verify(ctx, a_commitment, history.clone());
            context.sleep(Duration::from_millis(10)).await;
            assert!(application.observed().is_empty());

            // B is reconstructed and notarized, so consensus asks to certify it.
            assert!(marshal.verified(round, coded_b).await);
            let certify_b = marshaled.certify(round, b_commitment, history);
            context.sleep(Duration::from_millis(50)).await;
            assert_eq!(
                application.observed(),
                vec![Verification::Started(b_digest)]
            );

            // A is reconstructed.
            assert!(marshal.verified(round, coded_a).await);
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(
                application.observed(),
                vec![Verification::Started(b_digest)],
                "the application must not verify a block that conflicts with the certified one"
            );

            // The test keeps both receivers until here, so the wrapper never sees consensus drop
            // a request.
            drop((verify_a, certify_b));
        });
    }

    /// A leader that equivocates re-proposes the epoch boundary block to this validator while
    /// the rest of the network notarizes block B of the same round. Certifying B claims the
    /// round, so the re-proposal must stop waiting for the boundary block.
    #[test_traced("WARN")]
    fn test_certify_releases_conflicting_reproposal() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Create the validator set and start the simulated network.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            // Start the marshal of this validator, participant 0.
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);
            let setup = CodingHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;

            // Wrap an application whose verification passes.
            let application: MockVerifyingApp<CodingB, S> = MockVerifyingApp::new();
            let cfg = MarshaledConfig {
                application,
                marshal: setup.mailbox,
                shards: setup.extra,
                verifier_provider: ConstantProvider::new(schemes[0].clone()),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            };
            let mut marshaled = Marshaled::new(context.child("marshaled"), cfg);

            // The epoch boundary block, which this validator does not hold.
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_view = View::new(boundary_height.get());
            let boundary_ctx = CodingCtx {
                round: Round::new(Epoch::zero(), boundary_view),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            };
            let boundary = make_coding_block(
                boundary_ctx,
                Sha256::hash(&[b"parent"]),
                boundary_height,
                100,
            );
            let boundary_digest = boundary.digest();
            let coded_boundary: TestCodedBlock = encode_block(boundary, coding_config);
            let boundary_commitment = coded_boundary.commitment();

            // The round after the boundary block's view, led by participant 1 with the boundary
            // block as parent. B builds on the boundary block at the next height, and is the
            // block the rest of the network notarizes in this round.
            let round = Round::new(Epoch::zero(), boundary_view.next());
            let ctx = CodingCtx {
                round,
                leader: participants[1].clone(),
                parent: (boundary_view, boundary_commitment),
            };
            let b = make_coding_block(ctx.clone(), boundary_digest, boundary_height.next(), 200);
            let coded_b: TestCodedBlock = encode_block(b, coding_config);
            let b_commitment = coded_b.commitment();
            assert_ne!(boundary_commitment, b_commitment);

            // Consensus asks to verify the re-proposal, which waits for the boundary block.
            let history = History::suffix([boundary_commitment]);
            let mut verify = marshaled.verify(ctx, boundary_commitment, history.clone());
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(verify.try_recv(), Err(TryRecvError::Empty));

            // B is notarized, so consensus asks to certify it.
            let certify_b = marshaled.certify(round, b_commitment, history);
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(
                verify.try_recv(),
                Err(TryRecvError::Closed),
                "the wait for a block that lost its round must end"
            );
            drop(certify_b);
        });
    }

    /// The [`Marshaled`] wrapper the held-marshal proposal tests run.
    type HeldMarshaled = Marshaled<
        deterministic::Context,
        MockVerifyingApp<CodingB, S>,
        CodingB,
        ReedSolomon<Sha256>,
        Sha256,
        harness::P,
        Sequential,
        FixedEpocher,
    >;

    /// Builds a child of `parent` under the consensus context of a proposal request.
    fn build_child(context: CodingCtx, parent: &CodingB) -> CodingB {
        let height = parent.height().next();
        make_coding_block(context, parent.digest(), height, height.get())
    }

    /// Returns a [`Marshaled`] wrapper over `marshal` whose application builds a child of each
    /// parent. No engine serves its shard mailbox, which a proposal does not use.
    fn child_proposer(
        context: deterministic::Context,
        marshal: core::Mailbox<S, TestCodingVariant>,
        scheme: S,
    ) -> HeldMarshaled {
        let (sender, _) = mailbox::new(context.child("shards"), NZUsize!(1));
        Marshaled::new(
            context,
            MarshaledConfig {
                application: MockVerifyingApp::new()
                    .with_build(build_child)
                    .with_handoff(Handoff::Stage(())),
                marshal,
                shards: shards::Mailbox::new(sender),
                verifier_provider: ConstantProvider::new(scheme),
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            },
        )
    }

    /// Propose and prepare build on this wrapper's previous proposal without a marshal request,
    /// so they complete while marshal has not handled the parent.
    #[rstest]
    #[case::propose(false)]
    #[case::prepare(true)]
    #[test_traced("WARN")]
    fn test_coding_build_on_own_proposal_skips_marshal(#[case] prepare: bool) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Create the validator set, whose size fixes the coding configuration.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            // No actor serves the marshal mailbox, so a request stays unanswered unless the
            // test answers it.
            let (marshal, mut held) = held_marshal::<TestCodingVariant>(context.child("marshal"));
            let mut marshaled =
                child_proposer(context.child("marshaled"), marshal, schemes[0].clone());

            // Propose view 1 on a block this node did not build. The wrapper requests that
            // block from marshal, and the test answers.
            let genesis: Arc<TestCodedBlock> =
                Arc::new(encode_block(genesis_block(), coding_config));
            let first_round = Round::new(Epoch::zero(), View::new(1));
            let first = marshaled.propose(
                CodingCtx {
                    round: first_round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.commitment()),
                },
                History::anchored([genesis.commitment()]),
            );
            answer_parent_request(&mut held, &genesis).await;
            let first = first.await.expect("the first proposal must build");

            // Consensus locks the first proposal in, which queues its block for marshal.
            assert!(
                marshaled
                    .broadcast(first, Plan::Propose { round: first_round })
                    .accepted()
            );

            // Build view 2 on the first proposal while its block is still queued.
            let second_round = Round::new(Epoch::zero(), View::new(2));
            let ctx = CodingCtx {
                round: second_round,
                leader: default_leader(),
                parent: (View::new(1), first),
            };
            let second = if prepare {
                let decision = marshaled.prepare(ctx, History::suffix([first]));
                let Handoff::Stage(commitment) = proposed_without_marshal(&context, decision).await
                else {
                    panic!("prepare must stage the child");
                };
                commitment
            } else {
                let proposal = marshaled.propose(ctx, History::suffix([first]));
                proposed_without_marshal(&context, proposal).await
            };

            // The mailbox holds the first block and nothing else, so the second proposal sent
            // no request.
            let (round, parent) = take_proposed(&mut held).await;
            assert_eq!((round, parent.commitment()), (first_round, first));
            assert!(held.try_recv().is_err());

            // The second block extends the first.
            assert!(
                marshaled
                    .broadcast(
                        second,
                        Plan::Propose {
                            round: second_round
                        }
                    )
                    .accepted()
            );
            let (_, block) = take_proposed(&mut held).await;
            assert_eq!(
                (block.commitment(), block.parent(), block.height()),
                (second, parent.digest(), Height::new(2))
            );
        });
    }

    /// A proposal fetches its parent by commitment when the wrapper no longer holds the block.
    #[rstest]
    #[case::restarted(Unheld::Restarted)]
    #[case::finalized(Unheld::Finalized)]
    #[case::replaced(Unheld::Replaced)]
    #[test_traced("WARN")]
    fn test_coding_propose_requests_unheld_parent(#[case] unheld: Unheld) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Create the validator set, whose size fixes the coding configuration and whose
            // schemes sign the finalization one case reports.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            // No actor serves the marshal mailbox, so a request stays unanswered unless the
            // test answers it.
            let (marshal, mut held) = held_marshal::<TestCodingVariant>(context.child("marshal"));
            let mut marshaled = child_proposer(
                context.child("marshaled"),
                marshal.clone(),
                schemes[0].clone(),
            );

            // Build view 1, lock it in, and take its block from the mailbox.
            let genesis: Arc<TestCodedBlock> =
                Arc::new(encode_block(genesis_block(), coding_config));
            let first_round = Round::new(Epoch::zero(), View::new(1));
            let first = marshaled.propose(
                CodingCtx {
                    round: first_round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.commitment()),
                },
                History::anchored([genesis.commitment()]),
            );
            answer_parent_request(&mut held, &genesis).await;
            let first = first.await.expect("the first proposal must build");
            assert!(
                marshaled
                    .broadcast(first, Plan::Propose { round: first_round })
                    .accepted()
            );
            let (_, first_block) = take_proposed(&mut held).await;

            // Make the wrapper lose the block.
            match unheld {
                Unheld::Restarted => {
                    marshaled =
                        child_proposer(context.child("restarted"), marshal, schemes[0].clone());
                }
                Unheld::Finalized => {
                    let finalization = CodingHarness::make_finalization(
                        Proposal::new(first_round, View::zero(), first),
                        &schemes,
                        QUORUM,
                    );
                    assert!(
                        marshaled
                            .report(Activity::Finalization(finalization))
                            .accepted()
                    );
                    assert!(matches!(
                        held.recv().await,
                        Some(core::Message::Finalization { .. })
                    ));
                }
                Unheld::Replaced => {
                    let round = Round::new(Epoch::zero(), View::new(2));
                    let second = marshaled.propose(
                        CodingCtx {
                            round,
                            leader: default_leader(),
                            parent: (View::new(1), first),
                        },
                        History::suffix([first]),
                    );
                    let second = proposed_without_marshal(&context, second).await;
                    assert!(
                        marshaled
                            .broadcast(second, Plan::Propose { round })
                            .accepted()
                    );
                    take_proposed(&mut held).await;
                }
            }

            // Propose view 3 on the first block and answer the request for its parent.
            let round = Round::new(Epoch::zero(), View::new(3));
            let proposal = marshaled.propose(
                CodingCtx {
                    round,
                    leader: default_leader(),
                    parent: (View::new(1), first),
                },
                History::suffix([first]),
            );
            answer_parent_request(&mut held, &first_block).await;
            let commitment = proposal.await.expect("the proposal must build");

            // The built block extends the first block.
            assert!(
                marshaled
                    .broadcast(commitment, Plan::Propose { round })
                    .accepted()
            );
            let (_, block) = take_proposed(&mut held).await;
            assert_eq!(
                (block.parent(), block.height()),
                (first_block.digest(), Height::new(2))
            );
        });
    }

    /// At an epoch boundary the proposer re-proposes the boundary block it built without a
    /// request to marshal. Finalizing the re-proposal's round releases the kept block, so the
    /// first proposal of the next epoch requests it from marshal.
    #[test_traced("WARN")]
    fn test_coding_propose_on_own_boundary_block() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Create the validator set, whose size fixes the coding configuration and whose
            // schemes sign the boundary block's finalization.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

            // No actor serves the marshal mailbox, so a request stays unanswered unless the
            // test answers it.
            let (marshal, mut held) = held_marshal::<TestCodingVariant>(context.child("marshal"));
            let mut marshaled =
                child_proposer(context.child("marshaled"), marshal, schemes[0].clone());

            // Build the last block of epoch 0 on a block this node did not build, lock it in,
            // and take it from the mailbox.
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_view = View::new(boundary_height.get());
            let boundary_round = Round::new(Epoch::zero(), boundary_view);
            let parent_height = boundary_height.previous().unwrap();
            let parent_view = View::new(parent_height.get());
            let parent: Arc<TestCodedBlock> = Arc::new(encode_block(
                make_coding_block(
                    CodingCtx {
                        round: Round::new(Epoch::zero(), parent_view),
                        leader: default_leader(),
                        parent: (View::zero(), genesis_commitment()),
                    },
                    Sha256::hash(&[b"ancestor"]),
                    parent_height,
                    0,
                ),
                coding_config,
            ));
            let boundary = marshaled.propose(
                CodingCtx {
                    round: boundary_round,
                    leader: default_leader(),
                    parent: (parent_view, parent.commitment()),
                },
                History::suffix([parent.commitment()]),
            );
            answer_parent_request(&mut held, &parent).await;
            let boundary = boundary.await.expect("the boundary proposal must build");
            assert!(
                marshaled
                    .broadcast(
                        boundary,
                        Plan::Propose {
                            round: boundary_round
                        }
                    )
                    .accepted()
            );
            let (_, boundary_block) = take_proposed(&mut held).await;
            assert_eq!(boundary_block.height(), boundary_height);

            // The next view names the boundary block as its parent. The wrapper re-proposes
            // the block and sends marshal no request.
            let reproposal_round = Round::new(Epoch::zero(), boundary_view.next());
            let reproposal = marshaled.propose(
                CodingCtx {
                    round: reproposal_round,
                    leader: default_leader(),
                    parent: (boundary_view, boundary),
                },
                History::suffix([boundary]),
            );
            assert_eq!(
                proposed_without_marshal(&context, reproposal).await,
                boundary
            );
            assert!(held.try_recv().is_err());

            // Lock the re-proposal in and finalize it, which ends epoch 0.
            assert!(
                marshaled
                    .broadcast(
                        boundary,
                        Plan::Propose {
                            round: reproposal_round
                        }
                    )
                    .accepted()
            );
            take_proposed(&mut held).await;
            let finalization = CodingHarness::make_finalization(
                Proposal::new(reproposal_round, boundary_view, boundary),
                &schemes,
                QUORUM,
            );
            assert!(
                marshaled
                    .report(Activity::Finalization(finalization))
                    .accepted()
            );
            assert!(matches!(
                held.recv().await,
                Some(core::Message::Finalization { .. })
            ));

            // The first proposal of epoch 1 names the boundary block as its parent at view
            // zero. The wrapper requests the block from marshal and builds on it.
            let round = Round::new(Epoch::new(1), View::new(1));
            let commitment = marshaled.propose(
                CodingCtx {
                    round,
                    leader: default_leader(),
                    parent: (View::zero(), boundary),
                },
                History::anchored([boundary]),
            );
            answer_parent_request(&mut held, &boundary_block).await;
            let commitment = commitment.await.expect("the proposal must build");
            assert!(
                marshaled
                    .broadcast(commitment, Plan::Propose { round })
                    .accepted()
            );
            let (_, block) = take_proposed(&mut held).await;
            assert_eq!(
                (block.parent(), block.height()),
                (boundary_block.digest(), boundary_height.next())
            );
        });
    }

    /// An acquired block is stored under a held notarization only when that notarization names
    /// the block's own commitment. Two encodings of one block share its digest.
    #[rstest::rstest]
    #[test_traced("WARN")]
    fn test_coding_acquired_block_is_stored_only_under_its_notarization(
        #[values(false, true)] stage_other: bool,
    ) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "acquired-other-commitment",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // The same block is encoded under two configurations.
            let (candidate_ctx, notarized) = missing_candidate(participants[0].clone());
            let other = alternate_encoding(&notarized);
            let digest = notarized.digest();

            // Marshal holds a notarization for one encoding and acquires the other.
            let notarization = CodingHarness::make_notarization(
                Proposal::new(candidate_ctx.round, View::zero(), notarized.commitment()),
                &schemes,
                QUORUM,
            );
            mailbox.report(Activity::Notarization(notarization.clone()));
            resolver.respond_to_next_fetch(other.encode());
            let acquired = mailbox.acquire(other.commitment()).await;
            assert_eq!(acquired.unwrap().commitment(), other.commitment());
            assert!(resolver.wait_for_delivery_response().await);
            assert!(
                mailbox.get_block(&digest).await.is_none(),
                "a block must not be stored under a notarization for another commitment"
            );

            // A verification receipt for the other encoding cannot cover this notarization.
            if stage_other {
                assert!(mailbox.verified(candidate_ctx.round, other).await);
            }
            resolver.respond_to_next_fetch(notarized.encode());
            let acquired = mailbox.acquire(notarized.commitment()).await;
            assert_eq!(acquired.unwrap().commitment(), notarized.commitment());
            assert!(resolver.wait_for_delivery_response().await);
            if !stage_other {
                assert_eq!(
                    mailbox.get_block(&digest).await.unwrap().commitment(),
                    notarized.commitment()
                );
            }

            // A legacy peer must receive the exact body named by the proof.
            let _ = mailbox.get_processed().await;
            let (response, rx) = oneshot::channel();
            assert!(
                resolver
                    .sender
                    .as_ref()
                    .unwrap()
                    .enqueue(handler::Message::Produce {
                        key: handler::Key::Notarized {
                            round: candidate_ctx.round
                        },
                        response,
                    })
                    .accepted()
            );
            assert_eq!(rx.await.unwrap(), (notarization, notarized).encode());
        });
    }

    /// A cached finalization authenticates and archives an acquired block only when it names the
    /// block's own commitment. Two encodings of one block share its digest.
    #[test_traced("WARN")]
    fn test_coding_acquired_block_is_finalized_only_under_its_finalization() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "finalized-other-commitment",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // The same block is encoded under two configurations.
            let (candidate_ctx, finalized) = missing_candidate(participants[0].clone());
            let other = alternate_encoding(&finalized);

            // Marshal holds a finalization for one encoding and acquires the other.
            let finalization = CodingHarness::make_finalization(
                Proposal::new(candidate_ctx.round, View::zero(), finalized.commitment()),
                &schemes,
                QUORUM,
            );
            CodingHarness::report_finalization(&mut mailbox, finalization).await;
            let acquisition = mailbox.acquire(other.commitment());
            let _ = mailbox.get_processed().await;
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == handler::Key::Block(other.commitment()))
                .expect("acquired commitment must be requested");
            assert!(resolver.deliver(fetch, other.encode()).await);

            // The finalization does not name the acquired commitment, so the body is neither
            // trusted nor archived at its height.
            let delivered = acquisition.await.expect("acquisition must resolve");
            assert_eq!(delivered.commitment(), other.commitment());
            assert!(
                delivered.shard(0).is_some(),
                "a block must not be trusted under a finalization for another commitment"
            );
            assert!(
                mailbox.get_block(Height::new(1)).await.is_none(),
                "a block must not be archived under a finalization for another commitment"
            );
            assert!(mailbox.get_finalization(Height::new(1)).await.is_none());

            // The proof precedes its body. Finality puts the body only in
            // the finalized archive when it arrives.
            let proof = CodingHarness::make_notarization(
                Proposal::new(candidate_ctx.round, View::zero(), finalized.commitment()),
                &schemes,
                QUORUM,
            );
            CodingHarness::report_notarization(&mut mailbox, proof.clone()).await;
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == handler::Key::Block(finalized.commitment()))
                .expect("finalized commitment must be requested");
            assert!(resolver.deliver(fetch, finalized.encode()).await);
            assert_eq!(
                mailbox
                    .get_block(Height::new(1))
                    .await
                    .unwrap()
                    .commitment(),
                finalized.commitment()
            );

            // A later candidate with the same digest cannot replace the finalized encoding.
            assert!(mailbox.verified(candidate_ctx.round, other).await);
            assert_eq!(
                mailbox
                    .get_block(Identifier::Latest)
                    .await
                    .unwrap()
                    .commitment(),
                finalized.commitment()
            );

            // A peer requesting the proof must get the finalized encoding,
            // even though the verified archive holds only its competitor.
            let (response, rx) = oneshot::channel();
            assert!(
                resolver
                    .sender
                    .as_ref()
                    .unwrap()
                    .enqueue(handler::Message::Produce {
                        key: handler::Key::Notarized {
                            round: candidate_ctx.round
                        },
                        response,
                    })
                    .accepted()
            );
            assert_eq!(rx.await.unwrap(), (proof, finalized).encode());
        });
    }

    /// A finalized-height delivery carries its block under a finalization that marshal verifies,
    /// so decoding trusts the finalized commitment's coding root and the block is stored at its
    /// height.
    #[test_traced("WARN")]
    fn test_coding_finalized_height_delivery_uses_verified_commitment() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, _actor_handle) = start_coding_actor_with_recording(
                context.child("validator"),
                "finalized-height-delivery",
                ConstantProvider::new(schemes[0].clone()),
                RecordingCodingBuffer::default(),
            )
            .await;

            // Hold an acquisition for the candidate and request its finalized height from a peer.
            let (candidate_ctx, candidate) = missing_candidate(participants[0].clone());
            let commitment = candidate.commitment();
            let height = candidate.height();
            let subscription = mailbox.acquire(commitment);
            mailbox.hint_finalized(height, NonEmptyVec::new(participants[1].clone()));
            let _ = mailbox.get_processed().await;
            let fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == handler::Key::Finalized { height })
                .expect("targeted finalized-height fetch must be requested");

            // The peer answers with the candidate under a finalization for its commitment.
            let finalization = CodingHarness::make_finalization(
                Proposal::new(candidate_ctx.round, View::zero(), commitment),
                &schemes,
                QUORUM,
            );
            assert!(
                resolver
                    .deliver(fetch, (finalization, candidate.inner_shared()).encode())
                    .await
            );

            // Verified finality lets marshal trust the commitment and archive the block.
            let delivered = subscription.await.expect("acquisition must resolve");
            assert_eq!(delivered.commitment(), commitment);
            assert!(
                delivered.shard(0).is_none(),
                "verified finalized delivery must not recompute shards"
            );
            assert_eq!(
                mailbox.get_block(height).await.unwrap().commitment(),
                commitment
            );
        });
    }
}
