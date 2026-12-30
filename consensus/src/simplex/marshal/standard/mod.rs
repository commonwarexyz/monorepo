//! Standard variant for Marshal.
//!
//! # Overview
//!
//! The standard variant broadcasts complete blocks to all peers. Each validator
//! receives the full block directly from the proposer or via gossip.
//!
//! # Components
//!
//! - [`Standard`]: The variant marker type that configures marshal for full-block broadcast.
//! - [`Deferred`]: Deferred-verification wrapper that enforces epoch boundaries and
//!   coordinates with the marshal actor.
//! - [`Inline`]: Inline-verification wrapper for applications whose blocks do not
//!   implement [`crate::CertifiableBlock`].
//!
//! # Usage
//!
//! The standard variant uses the core [`super::core::Actor`] and
//! [`super::core::Mailbox`] with [`Standard`] as the variant type parameter.
//! Blocks are broadcast through [`commonware_broadcast::buffered`].
//!
//! # Message Sizes
//!
//! ```text
//! Backfill block, in each buffered broadcast message and in a backfill response:
//!
//! +---------------------------------------------------------+
//! | application block (up to the application block bound)   |
//! +---------------------------------------------------------+
//! ```
//!
//! The buffer broadcasts each block whole and backfill carries it whole in one response, so
//! [`max_payload_size`](crate::simplex::marshal::max_payload_size) for [`Standard`] sizes both from the
//! application block bound.
//!
//! # When to Use
//!
//! Prefer this variant when block sizes are small enough that shipping full blocks
//! to every peer is acceptable or if participants have sufficiently powerful networking
//! and want to avoid encoding / decoding overhead.
//!
//! # Consistency
//!
//! All validators must run the same wrapper for all views in a given epoch. Validators can switch
//! between [`Inline`] and [`Deferred`] at the same epoch boundary.
//!
//! [`Inline`] runs application verification before voting to notarize and trusts the notarization
//! at certification. Certification receives only the block's round and digest, and [`Inline`]
//! blocks aren't required to embed the consensus context needed for application verification.
//! Without that context, a validator that missed the proposal or restarted cannot verify the
//! block itself, so it relies on the honest validators in the notarizing quorum having verified it.
//!
//! [`Deferred`] checks that the block's embedded context matches the proposal and that the block
//! names the proposal's parent before voting to notarize, without waiting for application
//! verification. It certifies only after application verification succeeds, using the embedded
//! context if the validator missed the proposal or restarted. Its notarizations therefore do not
//! guarantee application validity and cannot safely be trusted by [`Inline`] validators.

mod deferred;
pub use deferred::Deferred;

mod inline;
pub use inline::Inline;

mod validation;

mod variant;
pub use variant::Standard;

#[cfg(test)]
mod tests {
    use super::{Deferred, Inline, Standard};
    pub(super) use crate::simplex::marshal::mocks::block::ready;
    use crate::{
        Application as ConsensusApplication, Automaton, Block as _, CertifiableAutomaton, Handoff,
        Heightable, History, Relay, Reporter, Viewable,
        simplex::{
            self, Plan,
            config::{ForwardPolicy, SkipBudget, SkipPolicy},
            elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector},
            marshal::{
                Identifier, Update,
                application::{
                    gates::{GateOutcome, Gates},
                    relay,
                },
                blocks::Ancestry,
                config::{Config, Start},
                core::{
                    Actor, Cutoff, Mailbox, Message, Processed, cache, durability::Durable as _,
                },
                mocks::{
                    application::{Application, ApplicationReporter},
                    block::DigestCounter,
                    harness::{
                        self, B, BLOCKS_PER_EPOCH, Ctx, D, DeferredHarness, EmptyProvider,
                        InlineHarness, LINK, NAMESPACE, NUM_VALIDATORS, P, PAGE_CACHE_SIZE,
                        PAGE_SIZE, QUORUM, S, StandardHarness, TEST_QUOTA, TestHarness,
                        UNRELIABLE_LINK, Unheld, V, ValidatorHandle, answer_parent_request,
                        default_leader, held_marshal, make_raw_block, opened_cache_epochs,
                        parse_processed_height, proposed_without_marshal, seed_processed_height,
                        setup_network_links, setup_network_with_participants, take_proposed,
                        wait_until,
                    },
                    store::{Op, PacedStore, Recording},
                    strategy::{Gate, GatedStrategy},
                    verifying::{
                        MockVerifyingApp, RecordingVerifyingApp, Verification, WalkingVerifyingApp,
                    },
                },
                resolver::handler,
            },
            scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
            types::{
                Activity, Certificate, CertificateActivity, Finalization, Notarization, Notarize,
                Nullification, Nullify, Proposal, Vote,
            },
        },
        types::{
            Epoch, EpochInfo, Epocher, FixedEpocher, Height, Round, TermLength, View, ViewDelta,
        },
    };
    use bytes::{BufMut, Bytes};
    use commonware_actor::Feedback;
    use commonware_broadcast::Broadcaster as _;
    use commonware_codec::{Buf, DecodeExt as _, Encode, FixedSize, Read, Write};
    use commonware_cryptography::{
        Digested, Digestible, Hasher as _,
        certificate::{
            ConstantProvider, Provider, ScopeCfg, Scoped, UnboundedCodec, Verifier, mocks::Fixture,
        },
        ed25519::PublicKey,
        sha256::Sha256,
    };
    use commonware_macros::{select, test_group, test_traced};
    use commonware_p2p::{Manager as _, Receiver, Recipients, Sender as _};
    use commonware_parallel::Sequential;
    use commonware_resolver::{
        Consumer, Delivery, Fetch, Outcome, Resolution, Resolver, TargetedResolver,
    };
    use commonware_runtime::{
        Clock, Handle, Metrics, Quota, Runner, Spawner, Storage, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{
            DeferredRemoveContext, DeferredSync, DelayedReadContext, DelayedSyncContext,
            Gates as ReadGates, MutationFaultContext, MutationFaults, PendingSyncs,
            RecordingContext, drive_pending_syncs, next_pending_sync, release_next_pending_syncs,
            release_pending_syncs,
        },
        utils::reschedule,
    };
    use commonware_storage::{
        archive::{Archive as _, Identifier as ArchiveID, immutable, prunable},
        translator::EightCap,
    };
    use commonware_utils::{
        Acknowledgement as _, NZDuration, NZU8, NZU32, NZU64, NZUsize,
        acknowledgement::Exact,
        channel::{fallible::OneshotExt, mpsc, oneshot, oneshot::error::TryRecvError},
        non_empty,
        ordered::{Quorum as _, Set},
        probability,
        sync::Mutex,
        vec::NonEmptyVec,
    };
    use futures::{FutureExt as _, StreamExt as _};
    use rand_core::Rng;
    use rstest::rstest;
    use std::{
        collections::BTreeMap,
        marker::PhantomData,
        num::{NonZeroU32, NonZeroU64, NonZeroUsize},
        panic::AssertUnwindSafe,
        sync::{
            Arc, Weak,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    /// Locally built blocks keep their identity through persistence and replay restores it once.
    #[test_traced("WARN")]
    fn test_standard_local_blocks_compute_digest_once_and_replay_once() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let validator = participants[0].clone();
                let setup = StandardHarness::setup_validator_with(
                    context.child("validator"),
                    &mut oracle,
                    validator.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(3),
                    Application::manual_ack(),
                )
                .await;
                let marshal = setup.mailbox.clone();
                assert_eq!(setup.application.acknowledged().await, Height::zero());
                while marshal.get_processed().await.map(Processed::height) != Some(Height::zero()) {
                    reschedule().await;
                }

                let mut counter = DigestCounter::default();
                let mut digests = Vec::new();
                let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
                for (built, height) in (1..=3).enumerate() {
                    let built = built + 1;
                    let round = Round::new(Epoch::zero(), View::new(height));
                    let block_context = Ctx {
                        round,
                        leader: validator.clone(),
                        parent: (View::new(height - 1), parent),
                    };
                    let block = B::new::<Sha256>(
                        block_context.clone(),
                        parent,
                        Height::new(height),
                        0x1DE_0000 + height,
                    );
                    counter.track(&block);
                    let app: MockVerifyingApp<B, S> =
                        MockVerifyingApp::new().with_propose_result(block.clone());
                    let mut wrapper = Wrapper::new(
                        kind,
                        context.child("proposal").with_attribute("height", height),
                        app,
                        marshal.clone(),
                    );
                    let digest = wrapper
                        .propose(block_context, History::anchored([parent]))
                        .await
                        .expect("proposal must build a block");
                    assert_eq!(counter.count(), built, "{kind:?} proposal hashing");

                    assert!(
                        wrapper
                            .broadcast(digest, Plan::Propose { round })
                            .accepted()
                    );
                    assert!(
                        wrapper
                            .certify(round, digest, History::anchored([parent]))
                            .await
                            .unwrap()
                    );
                    let cached = marshal.get_block(&digest).await.unwrap();
                    assert_eq!(cached.inner(), &block);
                    assert_eq!(counter.count(), built, "{kind:?} seal and relay hashing");
                    let finalization = StandardHarness::make_finalization(
                        Proposal::new(round, View::new(height - 1), digest),
                        &schemes,
                        QUORUM,
                    );
                    assert!(
                        wrapper
                            .report(Activity::Finalization(finalization))
                            .accepted()
                    );
                    wait_until(&context, Duration::from_secs(1), "block dispatched", || {
                        setup
                            .application
                            .blocks()
                            .contains_key(&Height::new(height))
                    })
                    .await;
                    assert_eq!(counter.count(), built, "{kind:?} live dispatch hashing");
                    parent = digest;
                    digests.push(digest);
                }

                let blocks = marshal.blocks_with_parent(
                    Height::new(3),
                    parent,
                    History::anchored(digests.clone()),
                );
                let mut range = blocks.range(Height::new(1)..=Height::new(3));
                for expected in 1..=3 {
                    let block = range.next().await.unwrap().unwrap();
                    assert_eq!(block.height(), Height::new(expected));
                }
                assert_eq!(counter.count(), 3, "{kind:?} ancestry hashing");
                assert_eq!(setup.application.pending_ack_heights().len(), 3);
                drop(marshal);
                setup.crash().await;

                let restart = StandardHarness::setup_validator_with(
                    context.child("restart"),
                    &mut oracle,
                    validator,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(3),
                    Application::manual_ack(),
                )
                .await;
                assert_eq!(restart.height, Some(Height::zero()));

                // Startup checks the stored successor against its finalization before replay.
                assert_eq!(counter.count(), 4, "{kind:?} successor restoration");
                wait_until(&context, Duration::from_secs(1), "blocks replayed", || {
                    restart.application.pending_ack_heights().len() == 3
                })
                .await;
                assert_eq!(counter.count(), 7, "{kind:?} one restoration per replay");
                for digest in digests {
                    for _ in 0..2 {
                        assert_eq!(
                            restart.mailbox.get_block(&digest).await.unwrap().digest(),
                            digest
                        );
                    }
                }
                assert_eq!(counter.count(), 7, "{kind:?} keyed archive reads");
                restart.crash().await;
            });
        }
    }

    #[derive(Clone)]
    struct VerifierProvider<T> {
        verifier: Arc<T>,
    }

    impl<T> VerifierProvider<T> {
        fn new(verifier: T) -> Self {
            Self {
                verifier: Arc::new(verifier),
            }
        }
    }

    impl<T: UnboundedCodec> Provider for VerifierProvider<T> {
        type Scope = Epoch;
        type Verifier = T;

        fn scoped(&self, _: Epoch) -> Option<Scoped<T>> {
            Some(Scoped::verifier(self.verifier.clone()))
        }

        fn certificate_codec_config_unbounded(
            &self,
        ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
            T::certificate_codec_config_unbounded()
        }
    }

    /// A signing provider whose scopes each survive a fixed number of lookups
    /// and then retire, modeling an application that prunes an epoch between a
    /// delivery's admission and its batched verification.
    #[derive(Clone, Default)]
    struct RetiringProvider {
        scopes: BTreeMap<Epoch, (Arc<S>, Arc<AtomicUsize>)>,
    }

    impl RetiringProvider {
        fn with(mut self, epoch: Epoch, scheme: S, remaining: usize) -> Self {
            self.scopes.insert(
                epoch,
                (Arc::new(scheme), Arc::new(AtomicUsize::new(remaining))),
            );
            self
        }

        /// Returns true once `epoch` has been looked up as many times as allowed,
        /// which confirms the admission path consulted the provider.
        fn retired(&self, epoch: Epoch) -> bool {
            self.scopes[&epoch].1.load(Ordering::Acquire) == 0
        }
    }

    impl Provider for RetiringProvider {
        type Scope = Epoch;
        type Verifier = S;

        fn scoped(&self, epoch: Epoch) -> Option<Scoped<S>> {
            let (scheme, remaining) = self.scopes.get(&epoch)?;
            remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .ok()?;
            Some(Scoped::full(Arc::clone(scheme)))
        }

        fn certificate_codec_config_unbounded(
            &self,
        ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
            S::certificate_codec_config_unbounded()
        }
    }

    fn assert_finalize_deterministic<H: TestHarness>(
        seed: u64,
        link: commonware_p2p::simulated::Link,
        quorum_sees_finalization: bool,
    ) {
        let r1 = harness::finalize::<H>(seed, link.clone(), quorum_sees_finalization);
        let r2 = harness::finalize::<H>(seed, link, quorum_sees_finalization);
        assert_eq!(r1, r2);
    }

    fn assert_hailstorm_deterministic<H: TestHarness>(seed: u64) {
        let r1 = harness::hailstorm::<H>(seed, 4, 4, 1, LINK);
        let r2 = harness::hailstorm::<H>(seed, 4, 4, 1, LINK);
        assert_eq!(r1, r2);
    }

    fn assert_hailstorm_multi_deterministic<H: TestHarness>(seed: u64) {
        let r1 = harness::hailstorm::<H>(seed, 4, 4, 2, LINK);
        let r2 = harness::hailstorm::<H>(seed, 4, 4, 2, LINK);
        assert_eq!(r1, r2);
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_finalize_good_links() {
        for seed in 0..5 {
            assert_finalize_deterministic::<InlineHarness>(seed, LINK, false);
            assert_finalize_deterministic::<DeferredHarness>(seed, LINK, false);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_finalize_bad_links() {
        for seed in 0..5 {
            assert_finalize_deterministic::<InlineHarness>(seed, UNRELIABLE_LINK, false);
            assert_finalize_deterministic::<DeferredHarness>(seed, UNRELIABLE_LINK, false);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_finalize_good_links_quorum_sees_finalization() {
        for seed in 0..5 {
            assert_finalize_deterministic::<InlineHarness>(seed, LINK, true);
            assert_finalize_deterministic::<DeferredHarness>(seed, LINK, true);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_finalize_bad_links_quorum_sees_finalization() {
        for seed in 0..5 {
            assert_finalize_deterministic::<InlineHarness>(seed, UNRELIABLE_LINK, true);
            assert_finalize_deterministic::<DeferredHarness>(seed, UNRELIABLE_LINK, true);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_hailstorm_restarts() {
        for seed in 0..2 {
            assert_hailstorm_deterministic::<InlineHarness>(seed);
            assert_hailstorm_deterministic::<DeferredHarness>(seed);
        }
    }

    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_hailstorm_multi_restarts() {
        for seed in 0..2 {
            assert_hailstorm_multi_deterministic::<InlineHarness>(seed);
            assert_hailstorm_multi_deterministic::<DeferredHarness>(seed);
        }
    }

    /// A longer storm crosses the epoch boundary while validators are down, so
    /// recovery backfills certificates from a later epoch than the one the
    /// restarted validator last stored.
    #[test_group("slow")]
    #[test_traced("WARN")]
    fn test_standard_hailstorm_restarts_across_epochs() {
        let _ = harness::hailstorm::<InlineHarness>(13, 5, 5, 2, LINK);
        let _ = harness::hailstorm::<DeferredHarness>(13, 5, 5, 2, LINK);
    }

    #[test_traced("WARN")]
    fn test_standard_ack_pipeline_backlog() {
        harness::ack_pipeline_backlog::<InlineHarness>();
        harness::ack_pipeline_backlog::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_ack_pipeline_backlog_persists_on_restart() {
        harness::ack_pipeline_backlog_persists_on_restart::<InlineHarness>();
        harness::ack_pipeline_backlog_persists_on_restart::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_genesis_emitted_once() {
        harness::genesis_emitted_once::<InlineHarness>();
        harness::genesis_emitted_once::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_proposed_success_implies_recoverable_after_restart() {
        harness::proposed_success_implies_recoverable_after_restart::<InlineHarness>(0..16);
        harness::proposed_success_implies_recoverable_after_restart::<DeferredHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_standard_verified_success_implies_recoverable_after_restart() {
        harness::verified_success_implies_recoverable_after_restart::<InlineHarness>(0..16);
        harness::verified_success_implies_recoverable_after_restart::<DeferredHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_standard_certify_persists_equivocated_block() {
        harness::certify_persists_equivocated_block::<InlineHarness>();
        harness::certify_persists_equivocated_block::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_verified_after_restart_reverify_same_round_implies_recoverable() {
        harness::verified_after_restart_reverify_same_round_implies_recoverable::<InlineHarness>();
        harness::verified_after_restart_reverify_same_round_implies_recoverable::<DeferredHarness>(
        );
    }

    #[test_traced("WARN")]
    fn test_standard_certify_after_restart_reverify_same_round_implies_recoverable() {
        harness::certify_after_restart_reverify_same_round_implies_recoverable::<InlineHarness>();
        harness::certify_after_restart_reverify_same_round_implies_recoverable::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_certified_success_implies_recoverable_after_restart() {
        harness::certified_success_implies_recoverable_after_restart::<InlineHarness>(0..16);
        harness::certified_success_implies_recoverable_after_restart::<DeferredHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_standard_certify_at_later_view_survives_earlier_view_pruning() {
        harness::certify_at_later_view_survives_earlier_view_pruning::<InlineHarness>();
        harness::certify_at_later_view_survives_earlier_view_pruning::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_delivery_visibility_implies_recoverable_after_restart() {
        harness::delivery_visibility_implies_recoverable_after_restart::<InlineHarness>(0..16);
        harness::delivery_visibility_implies_recoverable_after_restart::<DeferredHarness>(0..16);
    }

    #[test_traced("WARN")]
    fn test_standard_sync_height_floor() {
        harness::sync_height_floor::<InlineHarness>();
        harness::sync_height_floor::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_reject_stale_block_delivery_after_floor_update() {
        harness::reject_stale_block_delivery_after_floor_update::<InlineHarness>();
        harness::reject_stale_block_delivery_after_floor_update::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_prune_finalized_archives() {
        harness::prune_finalized_archives::<InlineHarness>();
        harness::prune_finalized_archives::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_floor_retains_processed_predecessor() {
        harness::floor_retains_processed_predecessor::<InlineHarness>();
        harness::floor_retains_processed_predecessor::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_subscribe_basic_block_delivery() {
        harness::subscribe_basic_block_delivery::<InlineHarness>();
        harness::subscribe_basic_block_delivery::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_subscribe_multiple_subscriptions() {
        harness::subscribe_multiple_subscriptions::<InlineHarness>();
        harness::subscribe_multiple_subscriptions::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_subscribe_canceled_subscriptions() {
        harness::subscribe_canceled_subscriptions::<InlineHarness>();
        harness::subscribe_canceled_subscriptions::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_subscribe_blocks_from_different_sources() {
        harness::subscribe_blocks_from_different_sources::<InlineHarness>();
        harness::subscribe_blocks_from_different_sources::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_get_info_basic_queries_present_and_missing() {
        harness::get_info_basic_queries_present_and_missing::<InlineHarness>();
        harness::get_info_basic_queries_present_and_missing::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_get_info_latest_progression_multiple_finalizations() {
        harness::get_info_latest_progression_multiple_finalizations::<InlineHarness>();
        harness::get_info_latest_progression_multiple_finalizations::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_get_block_by_height_and_latest() {
        harness::get_block_by_height_and_latest::<InlineHarness>();
        harness::get_block_by_height_and_latest::<DeferredHarness>();
    }

    // Directly writes blocks and finalizations into the storage archives
    // used by the marshal, bypassing the normal finalization flow. This lets
    // us manufacture inconsistent on-disk state (a finalization without
    // its corresponding block) to simulate crash-recovery scenarios.
    async fn seed_inconsistent_restart_state(
        context: deterministic::Context,
        partition_prefix: &str,
        blocks: &[B],
        finalizations: &[(Height, Finalization<S, D>)],
    ) {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let replay_buffer = NonZeroUsize::new(1024).unwrap();
        let write_buffer = NonZeroUsize::new(1024).unwrap();
        let items_per_section = NonZeroU64::new(10).unwrap();

        let mut finalizations_by_height = immutable::Archive::init(
            context.child("seed_finalizations_by_height"),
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
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-value"
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-finalizations-by-height-ordinal"),
                items_per_section,
                codec_config: S::certificate_codec_config_unbounded(),
                replay_buffer,
                freezer_key_write_buffer: write_buffer,
                freezer_value_write_buffer: write_buffer,
                ordinal_write_buffer: write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalizations archive for seeded restart state");

        let mut finalized_blocks = immutable::Archive::init(
            context.child("seed_finalized_blocks"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-finalized_blocks-metadata"),
                freezer_table_partition: format!(
                    "{partition_prefix}-finalized_blocks-freezer-table"
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!("{partition_prefix}-finalized_blocks-freezer-key"),
                freezer_key_page_cache: page_cache,
                freezer_value_partition: format!(
                    "{partition_prefix}-finalized_blocks-freezer-value"
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-finalized_blocks-ordinal"),
                items_per_section,
                codec_config: (),
                replay_buffer,
                freezer_key_write_buffer: write_buffer,
                freezer_value_write_buffer: write_buffer,
                ordinal_write_buffer: write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive for seeded restart state");

        for block in blocks {
            finalized_blocks = finalized_blocks
                .put(block.height().get(), block.digest(), block)
                .await
                .expect("failed to seed finalized block");
        }
        finalized_blocks
            .sync()
            .await
            .expect("failed to sync seeded finalized blocks");

        for (height, finalization) in finalizations {
            finalizations_by_height = finalizations_by_height
                .put(height.get(), finalization.proposal.payload, finalization)
                .await
                .expect("failed to seed finalization");
        }
        finalizations_by_height
            .sync()
            .await
            .expect("failed to sync seeded finalizations");
    }

    /// Open a cache with ten views per section for persistence and pruning tests.
    async fn init_seed_cache<R: Rng + Spawner + Metrics + Clock + Storage>(
        context: R,
        partition_prefix: &str,
    ) -> cache::Manager<R, Standard<B>, S> {
        cache::Manager::init(
            context.child("seed_cache"),
            cache::Config {
                partition_prefix: format!("{partition_prefix}-cache"),
                prunable_items_per_section: NZU64!(10),
                replay_buffer: NZUsize!(1024),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            },
            (),
            (),
        )
        .await
    }

    // Writes a block directly into the cache's per-epoch notarized storage,
    // simulating a block that was notarized but never finalized before a crash.
    async fn seed_cache_block(
        context: deterministic::Context,
        partition_prefix: &str,
        epoch: Epoch,
        view: View,
        block: &B,
    ) {
        let cache = init_seed_cache(context, partition_prefix).await;
        let (_cache, synced) = cache
            .put_notarized(
                Round::new(epoch, view),
                block.digest(),
                &ready(block.clone()),
            )
            .await
            .unwrap();
        synced.await.expect("seeded notarized block must sync");
    }

    // Verifies that a validator whose finalized-blocks archive is missing
    // the block at the tip (has finalization for height 2 but only block 1)
    // fetches the missing block from a peer on restart.
    #[test_traced("WARN")]
    fn test_standard_restart_repairs_trailing_missing_finalized_block() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(3),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            setup_network_links(&mut oracle, &participants, LINK).await;

            let recovering_validator = participants[0].clone();
            let peer_validator = participants[1].clone();

            // Build chain: genesis -> block_one -> block_two
            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let block_one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block_two = make_raw_block(block_one.digest(), Height::new(2), 200);
            let finalization_two = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(2)),
                    View::new(1),
                    block_two.digest(),
                ),
                &schemes,
                3,
            );

            // Give the peer all blocks so it can serve them during repair.
            let mut peer_mailbox = StandardHarness::setup_validator(
                context.child("peer_validator"),
                &mut oracle,
                peer_validator.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await
            .mailbox;

            assert!(
                peer_mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(1)),
                        ready(block_one.clone())
                    )
                    .await
            );

            assert!(
                peer_mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(2)),
                        ready(block_two.clone())
                    )
                    .await
            );
            StandardHarness::report_finalization(&mut peer_mailbox, finalization_two.clone()).await;
            context.sleep(Duration::from_millis(200)).await;

            // Seed inconsistent state: has block_one but only a finalization
            // (no block data) for height 2.
            let partition_prefix = format!("validator-{recovering_validator}");
            seed_inconsistent_restart_state(
                context.child("storage"),
                &partition_prefix,
                &[block_one],
                &[(Height::new(2), finalization_two)],
            )
            .await;

            // Start the recovering validator and verify initial state.
            let recovering = StandardHarness::setup_validator_with(
                context.child("recovering_validator"),
                &mut oracle,
                recovering_validator,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                crate::simplex::marshal::mocks::application::Application::manual_ack(),
            )
            .await;
            assert_eq!(recovering.application.acknowledged().await, Height::zero());

            // Walk through all blocks sequentially. Block 2 must be
            // repaired from the peer before it can be dispatched.
            for expected_height in 1..=2 {
                let h = recovering.application.acknowledged().await;
                assert_eq!(h, Height::new(expected_height));
            }
        });
    }

    // Verifies that a validator missing an internal block (has blocks 1 and 3
    // but not 2, with finalizations for both 2 and 3) fetches the gap from a
    // peer on restart.
    #[test_traced("WARN")]
    fn test_standard_restart_repairs_internal_missing_finalized_block() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(3),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            setup_network_links(&mut oracle, &participants, LINK).await;

            let recovering_validator = participants[0].clone();
            let peer_validator = participants[1].clone();

            // Build chain: genesis -> block_one -> block_two -> block_three
            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let block_one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block_two = make_raw_block(block_one.digest(), Height::new(2), 200);
            let block_three = make_raw_block(block_two.digest(), Height::new(3), 300);
            let finalization_two = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(2)),
                    View::new(1),
                    block_two.digest(),
                ),
                &schemes,
                3,
            );
            let finalization_three = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(3)),
                    View::new(2),
                    block_three.digest(),
                ),
                &schemes,
                3,
            );

            // Give the peer all blocks so it can serve them during repair.
            let mut peer_mailbox = StandardHarness::setup_validator(
                context.child("peer_validator"),
                &mut oracle,
                peer_validator.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await
            .mailbox;

            assert!(
                peer_mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(1)),
                        ready(block_one.clone())
                    )
                    .await
            );

            assert!(
                peer_mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(2)),
                        ready(block_two.clone())
                    )
                    .await
            );

            assert!(
                peer_mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(3)),
                        ready(block_three.clone())
                    )
                    .await
            );
            StandardHarness::report_finalization(&mut peer_mailbox, finalization_two.clone()).await;
            StandardHarness::report_finalization(&mut peer_mailbox, finalization_three.clone())
                .await;
            context.sleep(Duration::from_millis(200)).await;

            // Seed inconsistent state: has blocks 1 and 3 but is missing
            // block 2 (an internal gap in the finalized chain).
            let partition_prefix = format!("validator-{recovering_validator}");
            seed_inconsistent_restart_state(
                context.child("storage"),
                &partition_prefix,
                &[block_one, block_three.clone()],
                &[
                    (Height::new(2), finalization_two),
                    (Height::new(3), finalization_three),
                ],
            )
            .await;

            let recovering = StandardHarness::setup_validator_with(
                context.child("recovering_validator"),
                &mut oracle,
                recovering_validator,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                crate::simplex::marshal::mocks::application::Application::manual_ack(),
            )
            .await;
            assert_eq!(recovering.application.acknowledged().await, Height::zero());

            // Walk through all three blocks sequentially. Block 2 must be
            // repaired from the peer before it can be dispatched.
            for expected_height in 1..=3 {
                let h = recovering.application.acknowledged().await;
                assert_eq!(h, Height::new(expected_height));
            }
        });
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_surfaces_block_without_finalization<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_surfaces_block_without_finalization::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_reads_cached_finalization<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_reads_cached_finalization::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_during_view_prune<H: TestHarness>(#[case] _harness: PhantomData<H>) {
        harness::restart_during_view_prune::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_restores_reported_finalization_after_interrupted_sync<
        H: TestHarness,
    >(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_restores_reported_finalization_after_interrupted_sync::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_holds_block_until_delivered_finalization_is_stored<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_holds_block_until_delivered_finalization_is_stored::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_dispatches_through_highest_cached_finalization<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_dispatches_through_highest_cached_finalization::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_delivers_cached_block_below_uncached_block<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_delivers_cached_block_below_uncached_block::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_holds_block_below_lost_finalized_block<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_holds_block_below_lost_finalized_block::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_holds_block_while_restored_finalization_syncs<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_holds_block_while_restored_finalization_syncs::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_keeps_processed_height_above_archived_tip<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_keeps_processed_height_above_archived_tip::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_delivers_covered_block_below_gap<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_delivers_covered_block_below_gap::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_restores_cached_finalization_above_gap<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_restores_cached_finalization_above_gap::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_skips_empty_heights_above_tip<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_skips_empty_heights_above_tip::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_restart_restores_finalization_below_gap_before_floor<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::restart_restores_finalization_below_gap_before_floor::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn issue_5831_regression<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
        #[values(false, true)] gap: bool,
    ) {
        harness::issue_5831_regression::<H>(gap);
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn live_floor_after_anchor<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
        #[values(false, true)] proof_first: bool,
    ) {
        harness::live_floor_after_anchor::<H>(proof_first);
    }

    #[test_traced("WARN")]
    fn test_standard_anchor_and_successor_follow_finalized_storage() {
        harness::anchor_and_successor_follow_finalized_storage::<StandardHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_absent_position_has_no_successor() {
        harness::absent_position_has_no_successor::<StandardHarness>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_start_anchor_starts_above_anchor_and_closes_epoch<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::start_anchor_starts_above_anchor_and_closes_epoch::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_start_anchor_advances_floor_and_keeps_history<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::start_anchor_advances_floor_and_keeps_history::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_pending_anchor_completes_on_restart_without_walkback<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::pending_anchor_completes_on_restart_without_walkback::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_pending_anchor_without_block_clears_on_restart<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::pending_anchor_without_block_clears_on_restart::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_conflicting_start_anchor_keeps_processed_height<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::conflicting_start_anchor_keeps_processed_height::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_genesis_restart_after_height_one_floor_stores_genesis<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::genesis_restart_after_height_one_floor_stores_genesis::<H>();
    }

    #[rstest]
    // The archived tip is the finalization of block three, above the repaired block.
    #[case::inline_below_tip(PhantomData::<InlineHarness>, false)]
    #[case::deferred_below_tip(PhantomData::<DeferredHarness>, false)]
    // The archived tip is the finalization of the repaired block.
    #[case::inline_at_tip(PhantomData::<InlineHarness>, true)]
    #[case::deferred_at_tip(PhantomData::<DeferredHarness>, true)]
    #[test_traced("WARN")]
    fn test_standard_repaired_block_waits_for_durability_at_or_below_tip<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
        #[case] repair_at_tip: bool,
    ) {
        harness::repaired_block_waits_for_durability_at_or_below_tip::<H>(repair_at_tip);
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_block_waits_for_durable_finalization_above_it<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::block_waits_for_durable_finalization_above_it::<H>();
    }

    /// Walkback repair can store the ancestors of a finalized block without their finalizations. A
    /// finalization reported later for one of those processed ancestors is kept, and reporting it
    /// again does not sync the finalized archives.
    #[test_traced("WARN")]
    fn test_standard_keeps_late_finalization_for_repaired_block_once() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Create the validator set and three chained blocks. `finalize` builds the finalization
            // of a block in the view of its height.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let two = make_raw_block(one.digest(), Height::new(2), 200);
            let three = make_raw_block(two.digest(), Height::new(3), 300);
            let finalize = |block: &B| {
                let view = block.height().get();
                StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(view)),
                        View::new(view - 1),
                        block.digest(),
                    ),
                    &schemes,
                    QUORUM,
                )
            };

            // Start marshal with all three blocks in the buffer, so it can repair ancestors without
            // a peer.
            let buffer = RecordingBuffer::default();
            for block in [&one, &two, &three] {
                buffer.insert(block.clone());
            }
            let application = Application::<B>::manual_ack();
            let (mut mailbox, _buffer, _resolver, _handle) = start_standard_actor(
                context.child("validator"),
                "late-finalization-repaired",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(buffer),
                Start::Genesis(genesis),
            )
            .await;
            assert_eq!(application.acknowledged().await, Height::zero());

            // Finalizing block three repairs blocks one and two from the buffer without their
            // finalizations, and the application processes all three.
            StandardHarness::report_finalization(&mut mailbox, finalize(&three)).await;
            for height in 1..=3 {
                assert_eq!(application.acknowledged().await, Height::new(height));
            }
            while mailbox.get_processed().await != Some(Processed::Block(Height::new(3))) {
                reschedule().await;
            }
            assert!(mailbox.get_finalization(Height::new(2)).await.is_none());

            // A late finalization for block two is kept.
            let finalization = finalize(&two);
            StandardHarness::report_finalization(&mut mailbox, finalization.clone()).await;
            let kept = mailbox
                .get_finalization(Height::new(2))
                .await
                .expect("finalization for a repaired block must be kept");
            assert_eq!(kept.proposal, finalization.proposal);

            // Duplicate reports find the finalization already stored, so the finalized archives'
            // sync counts stay unchanged.
            let sync_metrics = |metrics: String| -> Vec<String> {
                metrics
                    .lines()
                    .filter(|line| {
                        !line.starts_with('#')
                            && line.contains("_syncs")
                            && (line.contains("finalized_blocks")
                                || line.contains("finalizations_by_height"))
                    })
                    .map(str::to_owned)
                    .collect()
            };
            let before = sync_metrics(context.encode());
            assert!(
                !before.is_empty(),
                "sync metrics must cover the finalized archives"
            );
            for _ in 0..3 {
                StandardHarness::report_finalization(&mut mailbox, finalization.clone()).await;
                assert!(mailbox.get_finalization(Height::new(2)).await.is_some());
            }

            // The actor answers this request after it handled every report
            let _ = mailbox.get_processed().await;
            assert_eq!(
                sync_metrics(context.encode()),
                before,
                "duplicate reports must not sync the finalized archives"
            );
            assert_eq!(application.tip(), Some((Height::new(3), three.digest())));
        });
    }

    /// A floor installed above a block the node never stored leaves that block at or below the
    /// processed height and absent from the archive. A finalization reported for it is dropped,
    /// even though the buffer holds the block.
    #[test_traced("WARN")]
    fn test_standard_drops_finalization_for_block_below_floor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let two = make_raw_block(one.digest(), Height::new(2), 200);
            let finalize = |block: &B| {
                let view = block.height().get();
                StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(view)),
                        View::new(view - 1),
                        block.digest(),
                    ),
                    &schemes,
                    QUORUM,
                )
            };
            let buffer = RecordingBuffer::default();
            buffer.insert(one.clone());
            buffer.insert(two.clone());
            let application = Application::<B>::manual_ack();
            let (mut mailbox, _buffer, _resolver, _handle) = start_standard_actor(
                context.child("validator"),
                "finalization-below-floor",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(buffer),
                Start::Genesis(genesis),
            )
            .await;
            assert_eq!(application.acknowledged().await, Height::zero());

            // A floor at block two marks height one processed without storing block one.
            mailbox.set_floor(finalize(&two));
            while mailbox.get_processed().await != Some(Processed::Absent(Height::new(1))) {
                reschedule().await;
            }
            assert!(mailbox.get_block(Height::new(1)).await.is_none());

            // The finalization for block one is dropped.
            StandardHarness::report_finalization(&mut mailbox, finalize(&one)).await;
            assert!(
                mailbox.get_finalization(Height::new(1)).await.is_none(),
                "a block the archive lacks must not acquire a finalization"
            );
        });
    }

    /// Prune retains the newest finalization at or below the processed height as the round floor a
    /// restart recovers. A finalization kept for a processed block is durable before prune can
    /// select it, so pruning the older evidence and restarting after an unclean shutdown still
    /// recovers its round.
    #[test_traced("WARN")]
    fn test_standard_kept_finalization_survives_prune_and_restart() {
        const PREFIX: &str = "kept-finalization-prune-restart";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        let (schemes, checkpoint) = runner.start_and_recover(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
            let blocks: Vec<B> = (1..=20)
                .map(|height| {
                    let block = make_raw_block(parent, Height::new(height), height * 100);
                    parent = block.digest();
                    block
                })
                .collect();
            let finalize = |height: u64| {
                StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(height)),
                        View::new(height - 1),
                        blocks[height as usize - 1].digest(),
                    ),
                    &schemes,
                    QUORUM,
                )
            };

            // Blocks 1-20 are stored and processed, and only block 10 has its finalization.
            let (certificates, mut finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, PREFIX).await;
            for block in &blocks {
                finalized = finalized
                    .put(
                        block.height().get(),
                        block.digest(),
                        &Arc::new(block.clone()),
                    )
                    .await
                    .expect("seeded block must be stored");
            }
            let finalized = finalized.sync().await.expect("seeded blocks must sync");
            let certificates = certificates
                .put(10, blocks[9].digest(), &finalize(10))
                .await
                .expect("seeded finalization must be stored")
                .sync()
                .await
                .expect("seeded finalization must sync");
            seed_processed_height(context.child("metadata"), PREFIX, Height::new(20), None).await;

            // The marshal starts with finalization 10 as its only round-floor evidence.
            let config = Config {
                epocher: FixedEpocher::new(NZU64!(100)),
                ..test_config(
                    PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                )
            };
            let (actor, mut mailbox, floor) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("actor"),
                certificates,
                finalized,
                config,
            )
            .await;
            assert_eq!(
                floor.cutoff(),
                Cutoff::Round(Round::new(Epoch::zero(), View::new(10)))
            );
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let _handle =
                actor.start_unbuffered(Application::<B>::manual_ack(), (resolver_rx, resolver));

            // Finalization 20 is kept, and pruning to height 20 removes finalization 10.
            StandardHarness::report_finalization(&mut mailbox, finalize(20)).await;
            assert!(mailbox.get_finalization(Height::new(20)).await.is_some());
            mailbox.prune(Height::new(20));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert!(mailbox.get_finalization(Height::new(10)).await.is_none());
            schemes
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            // Restart after the unclean shutdown recovers the round from finalization 20.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, PREFIX).await;
            assert!(
                certificates
                    .has(ArchiveID::Index(20))
                    .await
                    .expect("kept finalization lookup must succeed"),
                "the kept finalization must survive the unclean shutdown"
            );
            let config = Config {
                epocher: FixedEpocher::new(NZU64!(100)),
                ..test_config(
                    PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                )
            };
            let (_actor, _mailbox, floor) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("actor"),
                certificates,
                finalized,
                config,
            )
            .await;
            assert_eq!(
                floor.cutoff(),
                Cutoff::Round(Round::new(Epoch::zero(), View::new(20))),
                "restart must recover the round of the kept finalization"
            );
        });
    }

    /// A fetch admitted before block one is acknowledged can deliver its late finalization in the
    /// same resolver batch that stores block three. Keeping that finalization must leave block
    /// three's dispatch deferred, so the pooled sync that ends the batch still dispatches it.
    #[test_traced("WARN")]
    fn test_standard_late_finalization_in_batch_keeps_dispatch() {
        const PREFIX: &str = "late-finalization-batch";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                schemes,
                participants,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let two = make_raw_block(one.digest(), Height::new(2), 200);
            let three = make_raw_block(two.digest(), Height::new(3), 300);
            let finalize = |block: &B| {
                let view = block.height().get();
                StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(view)),
                        View::new(view - 1),
                        block.digest(),
                    ),
                    &schemes,
                    QUORUM,
                )
            };

            // Blocks one and two are stored, and only block two has a finalization.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, PREFIX).await;
            let mut finalized = finalized;
            for block in [&one, &two] {
                finalized = finalized
                    .put(
                        block.height().get(),
                        block.digest(),
                        &Arc::new(block.clone()),
                    )
                    .await
                    .expect("seeded block must be stored");
            }
            let finalized = finalized.sync().await.expect("seeded blocks must sync");
            let certificates = certificates
                .put(2, two.digest(), &finalize(&two))
                .await
                .expect("seeded finalization must be stored")
                .sync()
                .await
                .expect("seeded finalization must sync");
            let (actor, mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("actor"),
                certificates,
                finalized,
                test_config(
                    PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(2),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let _handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver.clone()));
            assert_eq!(application.acknowledged().await, Height::zero());
            while application.pending_ack_heights() != vec![Height::new(1), Height::new(2)] {
                reschedule().await;
            }

            // Both fetches are admitted while block one is still unacknowledged, and their
            // responses are queued before the acknowledgement moves the processed height to one.
            mailbox.hint_finalized(Height::new(1), NonEmptyVec::new(participants[1].clone()));
            mailbox.hint_finalized(Height::new(3), NonEmptyVec::new(participants[1].clone()));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::zero()))
            );
            assert_eq!(resolver.targeted().len(), 2);
            let mut responses = Vec::new();
            for block in [&three, &one] {
                let height = block.height();
                let (response, response_rx) = oneshot::channel();
                assert!(
                    resolver
                        .enqueue(handler::Message::Deliver {
                            delivery: Delivery {
                                key: handler::Key::Finalized { height },
                                subscribers: NonEmptyVec::new((
                                    handler::Annotation::Height(height),
                                    tracing::Span::none(),
                                )),
                            },
                            value: (finalize(block), block.clone()).encode(),
                            response,
                        })
                        .accepted()
                );
                responses.push(response_rx);
            }
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));

            // The batch stores block three, then keeps finalization one, and the pooled sync that
            // follows dispatches block three while block two is still unacknowledged.
            for response in responses {
                assert_eq!(
                    response.await.expect("marshal must answer each delivery"),
                    Outcome::Resolved(Resolution::Complete)
                );
            }
            assert!(mailbox.get_finalization(Height::new(1)).await.is_some());
            assert!(mailbox.get_finalization(Height::new(3)).await.is_some());

            wait_until(
                &context,
                Duration::from_secs(1),
                "block three dispatched after the batch",
                || application.pending_ack_heights() == vec![Height::new(2), Height::new(3)],
            )
            .await;
        });
    }

    // Verifies repair when many trailing blocks are missing. Seed state has
    // only block_one's data but finalizations for heights 1-5. The recovering
    // validator must fetch blocks 2-5 from the peer.
    #[test_traced("WARN")]
    fn test_standard_restart_repairs_multiple_trailing_missing_finalized_blocks() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(3),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            setup_network_links(&mut oracle, &participants, LINK).await;

            let recovering_validator = participants[0].clone();
            let peer_validator = participants[1].clone();

            // Build a 5-block chain.
            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let block_one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block_two = make_raw_block(block_one.digest(), Height::new(2), 200);
            let block_three = make_raw_block(block_two.digest(), Height::new(3), 300);
            let block_four = make_raw_block(block_three.digest(), Height::new(4), 400);
            let block_five = make_raw_block(block_four.digest(), Height::new(5), 500);

            let mut finalizations = Vec::new();
            let blocks = [
                &block_one,
                &block_two,
                &block_three,
                &block_four,
                &block_five,
            ];
            for (i, block) in blocks.iter().enumerate() {
                let view = View::new(block.height().get());
                let parent_view = if i == 0 {
                    View::zero()
                } else {
                    View::new(blocks[i - 1].height().get())
                };
                finalizations.push(StandardHarness::make_finalization(
                    Proposal::new(Round::new(Epoch::zero(), view), parent_view, block.digest()),
                    &schemes,
                    3,
                ));
            }

            // Give the peer all blocks and finalizations.
            let mut peer_mailbox = StandardHarness::setup_validator(
                context.child("peer_validator"),
                &mut oracle,
                peer_validator.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await
            .mailbox;
            for (i, block) in blocks.iter().enumerate() {
                assert!(
                    peer_mailbox
                        .verified(
                            Round::new(Epoch::zero(), View::new(block.height().get())),
                            ready((*block).clone()),
                        )
                        .await
                );
                StandardHarness::report_finalization(&mut peer_mailbox, finalizations[i].clone())
                    .await;
            }
            context.sleep(Duration::from_millis(200)).await;

            // Seed inconsistent state: only block_one persisted but all 5
            // finalizations exist, leaving blocks 2-5 missing.
            let partition_prefix = format!("validator-{recovering_validator}");
            seed_inconsistent_restart_state(
                context.child("storage"),
                &partition_prefix,
                &[block_one],
                &finalizations
                    .iter()
                    .enumerate()
                    .map(|(i, f)| (Height::new(i as u64 + 1), f.clone()))
                    .collect::<Vec<_>>(),
            )
            .await;

            let recovering = StandardHarness::setup_validator_with(
                context.child("recovering_validator"),
                &mut oracle,
                recovering_validator,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                crate::simplex::marshal::mocks::application::Application::manual_ack(),
            )
            .await;
            assert_eq!(recovering.application.acknowledged().await, Height::zero());

            // Walk through all five blocks sequentially. Blocks 2-5 must be
            // repaired from the peer before they can be dispatched.
            for expected_height in 1..=5 {
                let h = recovering.application.acknowledged().await;
                assert_eq!(h, Height::new(expected_height));
            }
        });
    }

    // Verifies repair when the finalized tip is far ahead of the last stored
    // block and only the tip has a direct finalization. This forces recovery to
    // walk the chain backwards by block commitment for more than `max_repair`
    // missing heights.
    #[test_traced("WARN")]
    fn test_standard_restart_repairs_large_pending_tip_by_commitment() {
        let runner = deterministic::Runner::timed(Duration::from_secs(120));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(3),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            setup_network_links(&mut oracle, &participants, LINK).await;

            let recovering_validator = participants[0].clone();
            let peer_validator = participants[1].clone();
            let pending_tip = 18;

            let mut blocks = Vec::new();
            let mut parent = Sha256::hash(&[b""]);
            for height in 1..=pending_tip {
                let block = make_raw_block(parent, Height::new(height), height * 100);
                parent = block.digest();
                blocks.push(block);
            }
            let tip_block = blocks.last().expect("tip block exists");
            let tip_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(pending_tip)),
                    View::new(pending_tip - 1),
                    tip_block.digest(),
                ),
                &schemes,
                QUORUM,
            );

            // Give the peer every block, but the recovering validator will only
            // know the tip finalization. The repair loop must fetch blocks
            // 18 down to 2 by commitment.
            let peer_mailbox = StandardHarness::setup_validator(
                context.child("peer_validator"),
                &mut oracle,
                peer_validator.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await
            .mailbox;
            for block in blocks.iter() {
                assert!(
                    peer_mailbox
                        .verified(
                            Round::new(Epoch::zero(), View::new(block.height().get())),
                            ready(block.clone()),
                        )
                        .await
                );
            }
            context.sleep(Duration::from_millis(200)).await;

            let partition_prefix = format!("validator-{recovering_validator}");
            seed_inconsistent_restart_state(
                context.child("storage"),
                &partition_prefix,
                &[blocks[0].clone()],
                &[(Height::new(pending_tip), tip_finalization)],
            )
            .await;

            let recovering = StandardHarness::setup_validator_with(
                context.child("recovering_validator"),
                &mut oracle,
                recovering_validator,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                crate::simplex::marshal::mocks::application::Application::manual_ack(),
            )
            .await;

            for _ in 0..100 {
                if recovering.application.tip().map(|(height, _)| height)
                    == Some(Height::new(pending_tip))
                {
                    break;
                }
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                recovering.application.tip().map(|(height, _)| height),
                Some(Height::new(pending_tip)),
                "restart should surface the pending finalized tip before all blocks are repaired"
            );

            assert_eq!(recovering.application.acknowledged().await, Height::zero());
            for expected_height in 1..=pending_tip {
                let h = recovering.application.acknowledged().await;
                assert_eq!(h, Height::new(expected_height));
            }

            for height in [2, 10, pending_tip] {
                let block = recovering
                    .mailbox
                    .get_block(Height::new(height))
                    .await
                    .unwrap_or_else(|| panic!("block {height} should be recoverable"));
                assert_eq!(block.digest(), blocks[(height - 1) as usize].digest());
            }
        });
    }

    // Verifies that when all finalized blocks are already present on disk,
    // restart completes normally with no repair needed. Acts as a baseline
    // to confirm the repair logic is a no-op in the consistent case.
    #[test_traced("WARN")]
    fn test_standard_restart_no_trailing_finalizations_is_noop() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(3),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            setup_network_links(&mut oracle, &participants, LINK).await;

            let recovering_validator = participants[0].clone();

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let block_one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block_two = make_raw_block(block_one.digest(), Height::new(2), 200);
            let finalization_one = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(1)),
                    View::zero(),
                    block_one.digest(),
                ),
                &schemes,
                3,
            );
            let finalization_two = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(2)),
                    View::new(1),
                    block_two.digest(),
                ),
                &schemes,
                3,
            );

            // Seed fully consistent state: both blocks and both finalizations.
            let partition_prefix = format!("validator-{recovering_validator}");
            seed_inconsistent_restart_state(
                context.child("storage"),
                &partition_prefix,
                &[block_one.clone(), block_two.clone()],
                &[
                    (Height::new(1), finalization_one),
                    (Height::new(2), finalization_two),
                ],
            )
            .await;

            let recovering = StandardHarness::setup_validator_with(
                context.child("recovering_validator"),
                &mut oracle,
                recovering_validator,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                crate::simplex::marshal::mocks::application::Application::manual_ack(),
            )
            .await;
            assert_eq!(recovering.application.acknowledged().await, Height::zero());

            // Walk through sequential acks to confirm no repair was needed.
            for expected_height in 1..=2 {
                let h = recovering.application.acknowledged().await;
                assert_eq!(h, Height::new(expected_height));
            }
        });
    }

    // Verifies that trailing repair can source a missing block from the local
    // cache (notarized storage) instead of fetching from a peer. This covers
    // the case where a block was notarized and cached but the finalized-blocks
    // archive was not updated before a crash.
    #[test_traced("WARN")]
    fn test_standard_restart_repairs_trailing_block_from_local_cache() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            // No network links: forces repair to rely on local cache only.
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(3),
                participants.clone(),
                1024 * 1024,
            )
            .await;

            let recovering_validator = participants[0].clone();

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let block_one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block_two = make_raw_block(block_one.digest(), Height::new(2), 200);
            let finalization_two = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(2)),
                    View::new(1),
                    block_two.digest(),
                ),
                &schemes,
                3,
            );

            let partition_prefix = format!("validator-{recovering_validator}");

            // Seed block_two into the cache's notarized storage so the
            // recovering validator can find it locally during trailing repair,
            // without needing a peer to serve it.
            seed_cache_block(
                context.child("storage"),
                &partition_prefix,
                Epoch::zero(),
                View::new(2),
                &block_two,
            )
            .await;

            // Seed inconsistent state: block_one in the finalized archive,
            // finalization for height 2 but no block_two in the archive.
            // block_two only exists in the cache's notarized storage.
            seed_inconsistent_restart_state(
                context.child("storage"),
                &partition_prefix,
                &[block_one],
                &[(Height::new(2), finalization_two)],
            )
            .await;

            let recovering = StandardHarness::setup_validator_with(
                context.child("recovering_validator"),
                &mut oracle,
                recovering_validator,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                crate::simplex::marshal::mocks::application::Application::manual_ack(),
            )
            .await;
            assert_eq!(recovering.application.acknowledged().await, Height::zero());

            // Walk through both blocks to confirm repair recovered them.
            for expected_height in 1..=2 {
                let h = recovering.application.acknowledged().await;
                assert_eq!(h, Height::new(expected_height));
            }
        });
    }

    // Verifies that cache::Manager::load_persisted_epochs re-opens epoch
    // archives from disk, making blocks written in a prior session findable
    // via find_block after restart.
    #[test_traced("WARN")]
    fn test_cache_load_persisted_epochs_finds_blocks() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let prefix = "test-cache";
            let make_cfg = || cache::Config {
                partition_prefix: prefix.to_string(),
                prunable_items_per_section: NZU64!(10),
                replay_buffer: NonZeroUsize::new(1024).unwrap(),
                key_write_buffer: NonZeroUsize::new(1024).unwrap(),
                value_write_buffer: NonZeroUsize::new(1024).unwrap(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };

            let block = ready(make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100));
            let digest = block.digest();
            let round = Round::new(Epoch::zero(), View::new(1));

            // Write a block into the cache.
            {
                let mgr = cache::Manager::<_, Standard<B>, S>::init(
                    context.child("write"),
                    make_cfg(),
                    (),
                    (),
                )
                .await;
                let (_mgr, handle) = mgr.put_notarized(round, digest, &block).await.unwrap();
                handle.await.expect("failed to sync block");
            }

            // Re-init the cache (simulating restart). find_block should fail
            // before loading persisted epochs.
            let mut mgr = cache::Manager::<_, Standard<B>, S>::init(
                context.child("read"),
                make_cfg(),
                (),
                (),
            )
            .await;
            assert_eq!(
                mgr.find_block_matching(digest, |_| true).await.unwrap(),
                None,
                "cache should not find block before loading persisted epochs"
            );

            mgr = mgr.load_persisted_epochs().await.unwrap();
            assert_eq!(
                mgr.find_block_matching(digest, |_| true)
                    .await
                    .unwrap()
                    .map(|block| block.inner_shared()),
                Some(block.inner_shared()),
                "cache should find block after loading persisted epochs"
            );
        });
    }

    /// A restarted voter reports certificates from sections the cache already deleted. The cache
    /// skips those writes and stores every other report.
    ///
    /// ```text
    /// sections of 10 views, prune epoch 1 to view 25
    ///
    /// view              5         19        20       24     25
    /// before restart    deleted   deleted   hidden          kept
    /// reported again    skipped   skipped   stored   stored
    /// ```
    ///
    /// A prune within the first section, or of an epoch that is not open, deletes nothing.
    #[rstest]
    #[case::sections_deleted(None, &[25, 12], Some(20), &[20, 24, 25])]
    #[case::first_section_kept(None, &[9], None, &[5, 19, 20, 24, 25])]
    #[case::epoch_not_open(Some(25), &[], None, &[5, 19, 20, 24, 25])]
    #[test_traced("WARN")]
    fn test_cache_restart_skips_only_deleted_views(
        #[case] before_open: Option<u64>,
        #[case] prunes: &'static [u64],
        #[case] floor: Option<u64>,
        #[case] kept: &'static [u64],
    ) {
        const PREFIX: &str = "restart-skips-deleted-views";
        const VIEWS: [u64; 5] = [5, 19, 20, 24, 25];
        let epoch = Epoch::new(1);
        let notarize = |schemes: &[S], round: Round| {
            let payload = Sha256::hash(&[&round.encode()]);
            StandardHarness::make_notarization(
                Proposal::new(round, View::zero(), payload),
                schemes,
                QUORUM,
            )
        };

        // Prune a cache that holds a notarization in its first and last sections.
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        let ((schemes, recorded), checkpoint) =
            runner.start_and_recover(|mut context| async move {
                let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let mut cache = init_seed_cache(context, PREFIX).await;
                if let Some(view) = before_open {
                    cache = cache
                        .prune_by_view(Round::new(epoch, View::new(view)))
                        .await
                        .unwrap();
                }
                for view in [5, 25] {
                    let round = Round::new(epoch, View::new(view));
                    let notarization = notarize(&schemes, round);
                    let sync;
                    (cache, sync) = cache
                        .put_notarization(round, notarization.proposal.payload, &notarization)
                        .await
                        .unwrap();
                    sync.await.expect("notarization must sync");
                }
                for &view in prunes {
                    cache = cache
                        .prune_by_view(Round::new(epoch, View::new(view)))
                        .await
                        .unwrap();
                }
                let recorded = cache.view_floor();
                assert_eq!(
                    recorded,
                    floor.map(|view| Round::new(epoch, View::new(view)))
                );
                (schemes, recorded)
            });

        // Report every view again, and one from the next epoch.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let mut cache = init_seed_cache(context, PREFIX).await;
            cache.restore_view_floor(recorded);
            cache = cache.load_persisted_epochs().await.unwrap();
            let next = Round::new(epoch.next(), View::new(5));
            let rounds = VIEWS.map(|view| Round::new(epoch, View::new(view)));
            for round in rounds.into_iter().chain([next]) {
                let notarization = notarize(&schemes, round);
                let sync;
                (cache, sync) = cache
                    .put_notarization(round, notarization.proposal.payload, &notarization)
                    .await
                    .unwrap();
                sync.await.expect("notarization must sync");
                let expected = round == next || kept.contains(&round.view().get());
                assert_eq!(
                    cache.get_notarization(round).await.unwrap(),
                    expected.then_some(notarization),
                    "{round:?}"
                );
            }
        });
    }

    /// Model a runtime that drops a queued removal on shutdown.
    struct Stopped;

    impl Storage for Stopped {
        type Blob = <deterministic::Context as Storage>::Blob;

        async fn open_versioned(
            &self,
            _: &str,
            _: &[u8],
            _: std::ops::RangeInclusive<commonware_runtime::BlobVersion>,
        ) -> Result<(Self::Blob, u64, commonware_runtime::BlobVersion), commonware_runtime::Error>
        {
            unreachable!()
        }

        async fn remove(&self, _: &str, _: Option<&[u8]>) -> Result<(), commonware_runtime::Error> {
            Err(commonware_runtime::Error::Closed)
        }

        async fn scan(&self, _: &str) -> Result<Vec<Vec<u8>>, commonware_runtime::Error> {
            unreachable!()
        }
    }

    /// A stopped deletion worker interrupts the next operation on its archive.
    #[rstest]
    #[case::sync(None)]
    #[case::prune(Some(Epoch::zero()))]
    #[case::destroy(Some(Epoch::new(1)))]
    fn test_cache_interrupted_removal(#[case] prune: Option<Epoch>) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Start deleting one whole section and interrupt its queued removal.
            let (storage, deletes) = DeferredRemoveContext::new(context);
            let cache = init_seed_cache(storage, "interrupted-removal").await;
            let block = ready(make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100));
            let round = Round::new(Epoch::zero(), View::new(1));
            let (cache, sync) = cache
                .put_verified(round, block.digest(), &block)
                .await
                .unwrap();
            sync.await.unwrap();
            let floor = Round::new(Epoch::zero(), View::new(10));
            let cache = cache.prune_by_view(floor).await.unwrap();
            assert_eq!(deletes.len(), 1);
            deletes.release(&Stopped).await;

            // A cache flush, a later prune and epoch teardown all observe the same error.
            if let Some(epoch) = prune {
                assert!(
                    cache
                        .prune_by_view(Round::new(epoch, View::new(11)))
                        .await
                        .is_err()
                );
            } else {
                assert!(cache.start_sync_verified(round).await.is_err());
            }
        });
    }

    /// Undeleted views can return after a crash. Their removal must succeed before teardown.
    #[rstest]
    #[case::removed(false)]
    #[case::failed(true)]
    #[test_traced("WARN")]
    fn test_cache_restarts_during_view_prune_then_waits_before_epoch_destroy(#[case] fail: bool) {
        let prefix = "prune-by-view";
        let block = ready(make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100));
        let digest = block.digest();
        let round = Round::new(Epoch::zero(), View::new(1));
        let floor = Round::new(Epoch::zero(), View::new(10));

        // Prune the notarized block's section and crash before storage runs the batch.
        let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(10))
            .start_and_recover(move |context| async move {
                let (storage, deletes) = DeferredRemoveContext::new(context);
                let cache = init_seed_cache(storage, prefix).await;
                let (cache, receipt) = cache.put_notarized(round, digest, &block).await.unwrap();
                receipt.await.unwrap();
                let cache = cache.prune_by_view(floor).await.unwrap();
                assert_eq!(deletes.len(), 1);
                assert!(
                    cache
                        .find_block_matching(digest, |_| true)
                        .await
                        .unwrap()
                        .is_none()
                );
            });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            // The old block returns on replay. Applying the same floor hides it again.
            let faults = context.storage();
            let (recorded, calls) = RecordingContext::new(context);
            let (storage, deletes) = DeferredRemoveContext::new(recorded);
            let cache = init_seed_cache(storage.child("restart"), prefix)
                .await
                .load_persisted_epochs()
                .await
                .unwrap();
            assert!(
                cache
                    .find_block_matching(digest, |_| true)
                    .await
                    .unwrap()
                    .is_some()
            );
            let cache = cache.prune_by_view(floor).await.unwrap();
            assert!(
                cache
                    .find_block_matching(digest, |_| true)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(deletes.len(), 1);

            // Verified blocks are destroyed first. Even their metadata must remain
            // intact while notarized blocks still have a pending deletion.
            calls.clear();
            let next = Round::new(Epoch::new(1), View::zero());
            let mut prune = std::pin::pin!(cache.prune_by_view(next));
            assert!(futures::poll!(prune.as_mut()).is_pending());
            assert!(calls.snapshot().removes.is_empty());

            // Limit any injected failure to the notarized batch. A later removal from
            // a sibling archive would succeed and appear in the recording.
            faults.set_remove_rate(fail.then_some(probability!(1.0)));
            deletes.release(&storage.inner).await;
            faults.set_remove_rate(None);
            if fail {
                let Err(panic) = AssertUnwindSafe(prune).catch_unwind().await else {
                    panic!("a failed view deletion must stop epoch teardown");
                };
                assert!(panic.downcast_ref::<String>().is_some_and(|msg| {
                    msg.starts_with("view sections must be removed before epoch teardown")
                }));
                assert!(calls.snapshot().removes.is_empty());
                return;
            }

            // Once the batch succeeds, teardown can start removing partitions.
            prune.await.unwrap();
            assert!(
                calls
                    .snapshot()
                    .removes
                    .iter()
                    .any(|(_, name)| name.is_none())
            );
        });
    }

    // A floor finalization cached at epoch 64 before its anchor block arrives
    // is the cache's first write, so it records the epoch range (0, 64).
    // Reopening the cache must open only the epoch that holds data.
    #[test_traced("WARN")]
    fn test_cache_restart_after_far_epoch_write_reopens_only_written_epochs() {
        let executor = deterministic::Runner::timed(Duration::from_secs(60));
        executor.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let prefix = "test-cache-far-epoch";
            let make_cfg = || cache::Config {
                partition_prefix: prefix.to_string(),
                prunable_items_per_section: NZU64!(10),
                replay_buffer: NonZeroUsize::new(1024).unwrap(),
                key_write_buffer: NonZeroUsize::new(1024).unwrap(),
                value_write_buffer: NonZeroUsize::new(1024).unwrap(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };

            let block = make_raw_block(Sha256::hash(&[b"far"]), Height::new(1290), 100);
            let digest = block.digest();
            let round = Round::new(Epoch::new(64), View::new(1290));
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::new(1289), digest),
                &schemes,
                QUORUM,
            );
            {
                let mgr = cache::Manager::<_, Standard<B>, S>::init(
                    context.child("write"),
                    make_cfg(),
                    (),
                    (),
                )
                .await;
                let _mgr = mgr.put_finalization(round, digest, &finalization).await;
            }

            let mgr = cache::Manager::<_, Standard<B>, S>::init(
                context.child("read"),
                make_cfg(),
                (),
                (),
            )
            .await;
            let mgr = mgr.load_persisted_epochs().await.unwrap();
            assert!(
                mgr.get_finalization_for(digest).await.unwrap().is_some(),
                "cached finalization must survive restart"
            );
            assert_eq!(
                opened_cache_epochs(&context, "read"),
                vec![64],
                "reopen must open only the written epoch"
            );
        });
    }

    // A fresh node configured with a `Start::Floor` at epoch 64 caches the
    // floor finalization while the anchor block is still being fetched. A
    // restart in that window must open only the floor's epoch.
    #[test_traced("WARN")]
    fn test_standard_start_floor_restart_before_anchor_reopens_only_floor_epoch() {
        let partition_prefix = "start-floor-far-epoch-restart";
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // Height 1290 sits in epoch 64 of the 20-block test epocher.
            let floor_round = Round::new(Epoch::new(64), View::new(1290));
            let floor_block =
                make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(1290), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(1289), floor_block.digest()),
                &schemes,
                QUORUM,
            );

            // The anchor is never served, so the floor stays pending.
            let (mailbox, _buffer, resolver, handle) = start_standard_actor(
                context.child("first"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization.clone()),
            )
            .await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor fetch issued",
                || !resolver.fetches().is_empty(),
            )
            .await;
            assert_eq!(opened_cache_epochs(&context, "first_actor_cache"), vec![64]);
            handle.abort();
            let _ = handle.await;
            drop(mailbox);

            // The restart reissues the floor fetch with the same cache on disk.
            let (_mailbox, _buffer, resolver, _handle) = start_standard_actor(
                context.child("restarted"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization),
            )
            .await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor fetch reissued",
                || !resolver.fetches().is_empty(),
            )
            .await;
            assert_eq!(
                opened_cache_epochs(&context, "restarted_actor_cache"),
                vec![64],
                "restart must open only the floor's epoch"
            );
        });
    }

    // A restart skips the epochs in the metadata range that hold no data. A
    // later write to one of them initializes its cache on demand, and the
    // next restart finds it.
    #[test_traced("WARN")]
    fn test_cache_write_to_skipped_epoch_initializes_on_demand() {
        let executor = deterministic::Runner::timed(Duration::from_secs(60));
        executor.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let prefix = "test-cache-skipped-epoch";
            let make_cfg = || cache::Config {
                partition_prefix: prefix.to_string(),
                prunable_items_per_section: NZU64!(10),
                replay_buffer: NonZeroUsize::new(1024).unwrap(),
                key_write_buffer: NonZeroUsize::new(1024).unwrap(),
                value_write_buffer: NonZeroUsize::new(1024).unwrap(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };

            // A write at epoch 64 widens the range to (0, 64).
            let far = make_raw_block(Sha256::hash(&[b"far"]), Height::new(1290), 100);
            let far_round = Round::new(Epoch::new(64), View::new(1290));
            let far_finalization = StandardHarness::make_finalization(
                Proposal::new(far_round, View::new(1289), far.digest()),
                &schemes,
                QUORUM,
            );
            {
                let mgr = cache::Manager::<_, Standard<B>, S>::init(
                    context.child("write"),
                    make_cfg(),
                    (),
                    (),
                )
                .await;
                let _mgr = mgr
                    .put_finalization(far_round, far.digest(), &far_finalization)
                    .await;
            }

            // The restart skips the empty epochs below 64.
            let mgr = cache::Manager::<_, Standard<B>, S>::init(
                context.child("reopen"),
                make_cfg(),
                (),
                (),
            )
            .await
            .load_persisted_epochs()
            .await
            .unwrap();
            assert_eq!(opened_cache_epochs(&context, "reopen"), vec![64]);

            // A late notarization for skipped epoch 10 opens that epoch's cache.
            let old = make_raw_block(Sha256::hash(&[b"old"]), Height::new(210), 100);
            let old_round = Round::new(Epoch::new(10), View::new(210));
            let notarization = StandardHarness::make_notarization(
                Proposal::new(old_round, View::new(209), old.digest()),
                &schemes,
                QUORUM,
            );
            let (mgr, synced) = mgr
                .put_notarization(old_round, old.digest(), &notarization)
                .await
                .unwrap();
            synced.await.expect("notarization must sync");
            assert!(mgr.get_notarization(old_round).await.unwrap().is_some());
            assert_eq!(opened_cache_epochs(&context, "reopen"), vec![10, 64]);
            drop(mgr);

            // The next restart finds both written epochs.
            let mgr = cache::Manager::<_, Standard<B>, S>::init(
                context.child("again"),
                make_cfg(),
                (),
                (),
            )
            .await
            .load_persisted_epochs()
            .await
            .unwrap();
            assert_eq!(opened_cache_epochs(&context, "again"), vec![10, 64]);
            assert!(mgr.get_notarization(old_round).await.unwrap().is_some());
            assert!(
                mgr.get_finalization_for(far.digest())
                    .await
                    .unwrap()
                    .is_some()
            );
        });
    }

    // A prune destroys an epoch's archives one after another. Each archive
    // empties and removes its metadata partition, then destroys its two
    // journals concurrently. A crash can therefore leave an empty metadata
    // partition or a single journal as the epoch's only partition. A restart
    // must still reopen that epoch so the next prune past it can finish
    // retiring it.
    #[test_traced("WARN")]
    fn test_cache_restart_reopens_epoch_left_by_interrupted_destroy() {
        for (survivor, emptied) in [("metadata", true), ("key", false), ("value", false)] {
            let executor = deterministic::Runner::timed(Duration::from_secs(60));
            executor.start(|mut context| async move {
                let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let prefix = "test-cache-interrupted-destroy";
                let make_cfg = || cache::Config {
                    partition_prefix: prefix.to_string(),
                    prunable_items_per_section: NZU64!(10),
                    replay_buffer: NonZeroUsize::new(1024).unwrap(),
                    key_write_buffer: NonZeroUsize::new(1024).unwrap(),
                    value_write_buffer: NonZeroUsize::new(1024).unwrap(),
                    key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                };
                let epoch = Epoch::new(64);
                let cfg = make_cfg();
                let partitions: Vec<String> = cache::ARCHIVES
                    .into_iter()
                    .flat_map(|name| {
                        cache::Manager::<deterministic::Context, Standard<B>, S>::partitions(
                            &cfg, epoch, name,
                        )
                    })
                    .collect();
                let remaining = |context: deterministic::Context| {
                    let partitions = partitions.clone();
                    async move {
                        let mut remaining = Vec::new();
                        for partition in partitions {
                            if context.scan(&partition).await.is_ok() {
                                remaining.push(partition);
                            }
                        }
                        remaining
                    }
                };

                // Only the finalizations archive is written, so it is the only
                // archive with journals.
                let block = make_raw_block(Sha256::hash(&[b"far"]), Height::new(1290), 100);
                let digest = block.digest();
                let round = Round::new(epoch, View::new(1290));
                let finalization = StandardHarness::make_finalization(
                    Proposal::new(round, View::new(1289), digest),
                    &schemes,
                    QUORUM,
                );
                {
                    let mgr = cache::Manager::<_, Standard<B>, S>::init(
                        context.child("write"),
                        make_cfg(),
                        (),
                        (),
                    )
                    .await;
                    let _mgr = mgr.put_finalization(round, digest, &finalization).await;
                }

                // Simulate a destroy cut that leaves one finalizations partition. A cut
                // partway through destroying the metadata leaves its partition empty.
                let kept = format!("{prefix}-cache-64-finalizations-{survivor}");
                for partition in partitions.iter().filter(|partition| **partition != kept) {
                    match context.remove(partition, None).await {
                        Ok(()) | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                        Err(err) => panic!("partition must be removable: {err}"),
                    }
                }
                if emptied {
                    for blob in context.scan(&kept).await.expect("kept partition must scan") {
                        context
                            .remove(&kept, Some(&blob))
                            .await
                            .expect("blob must be removable");
                    }
                    assert!(
                        context
                            .scan(&kept)
                            .await
                            .expect("empty partition must scan")
                            .is_empty()
                    );
                }
                assert_eq!(remaining(context.child("remnant")).await, vec![kept]);

                // The leftover partition is enough for a restart to reopen the epoch.
                let mgr = cache::Manager::<_, Standard<B>, S>::init(
                    context.child("reopen"),
                    make_cfg(),
                    (),
                    (),
                )
                .await
                .load_persisted_epochs()
                .await
                .unwrap();
                assert_eq!(opened_cache_epochs(&context, "reopen"), vec![64]);

                // A prune past the epoch finishes retiring it.
                let _mgr = mgr
                    .prune_by_view(Round::new(Epoch::new(65), View::zero()))
                    .await
                    .unwrap();
                assert!(remaining(context.child("retired")).await.is_empty());
            });
        }
    }

    // A prune destroys the archives of every epoch below its round and only then raises
    // the persisted floor. A prune that stops inside those destroys leaves an epoch that
    // is still at or above the floor, so a restart reopens it and the next prune finishes
    // retiring it.
    #[test_traced("WARN")]
    fn test_cache_prune_stopped_inside_epoch_destroy_finishes_after_restart() {
        let prefix = "test-cache-interrupted-prune";
        let make_cfg = || cache::Config {
            partition_prefix: prefix.to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NonZeroUsize::new(1024).unwrap(),
            key_write_buffer: NonZeroUsize::new(1024).unwrap(),
            value_write_buffer: NonZeroUsize::new(1024).unwrap(),
            key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        };
        let epoch = Epoch::new(64);
        let pruned = Round::new(Epoch::new(65), View::zero());
        let cfg = make_cfg();
        let partitions: Vec<String> = cache::ARCHIVES
            .into_iter()
            .flat_map(|name| {
                cache::Manager::<deterministic::Context, Standard<B>, S>::partitions(
                    &cfg, epoch, name,
                )
            })
            .collect();

        // Stop the prune before its first mutation, then its second, and so on until one
        // prune completes.
        let mut interrupted = 0;
        loop {
            let faults = MutationFaults::default();
            let executor = deterministic::Runner::timed(Duration::from_secs(60));
            let (completed, checkpoint) = executor.start_and_recover({
                let faults = faults.clone();
                |mut context| async move {
                    let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                        &mut context,
                        NAMESPACE,
                        NUM_VALIDATORS,
                    );
                    let context = MutationFaultContext {
                        inner: context,
                        faults: faults.clone(),
                    };

                    // Write a finalization into the epoch the prune retires.
                    let block = make_raw_block(Sha256::hash(&[b"far"]), Height::new(1290), 100);
                    let digest = block.digest();
                    let round = Round::new(epoch, View::new(1290));
                    let finalization = StandardHarness::make_finalization(
                        Proposal::new(round, View::new(1289), digest),
                        &schemes,
                        QUORUM,
                    );
                    let mgr = cache::Manager::<_, Standard<B>, S>::init(
                        context.child("write"),
                        make_cfg(),
                        (),
                        (),
                    )
                    .await
                    .put_finalization(round, digest, &finalization)
                    .await;

                    // A storage failure is fatal to the cache, so the prune is stopped by
                    // parking one of its mutations and dropping it.
                    faults.park_after(interrupted);
                    let mut prune = Box::pin(mgr.prune_by_view(pruned));
                    loop {
                        if futures::poll!(prune.as_mut()).is_ready() {
                            break true;
                        }
                        if faults.parked() {
                            break false;
                        }
                        context.sleep(Duration::from_millis(1)).await;
                    }
                }
            });
            assert_eq!(completed, !faults.parked());

            // A restart reopens what the prune left, and pruning again removes every
            // partition of the retired epoch.
            let partitions = partitions.clone();
            deterministic::Runner::from(checkpoint).start(|context| async move {
                let _mgr = cache::Manager::<_, Standard<B>, S>::init(
                    context.child("restart"),
                    make_cfg(),
                    (),
                    (),
                )
                .await
                .load_persisted_epochs()
                .await
                .unwrap()
                .prune_by_view(pruned)
                .await
                .unwrap();
                for partition in partitions {
                    assert!(
                        matches!(
                            context.scan(&partition).await,
                            Err(commonware_runtime::Error::PartitionMissing(_))
                        ),
                        "stopped after {interrupted} mutations: {partition} remains"
                    );
                }
            });
            if completed {
                break;
            }
            interrupted += 1;
        }

        // Destroying the epoch removes the partitions of each of its archives, so the prune
        // can stop at least once before each.
        assert!(interrupted >= partitions.len() as u64, "{interrupted}");
    }

    #[test]
    fn test_interrupted_notarization_lookup_by_digest() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // A delivered block can be stored under its matching notarization.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let reads = ReadGates::default();
            let delayed = DelayedReadContext {
                inner: context.child("delayed"),
                pending: reads.clone(),
            };
            let cache = init_seed_cache(delayed, "interrupted-notarization").await;
            let round = Round::new(Epoch::zero(), View::new(1));
            let digest = Sha256::hash(&[b"delivered"]);
            let proof = StandardHarness::make_notarization(
                Proposal::new(round, View::zero(), digest),
                &schemes,
                QUORUM,
            );
            let (cache, sync) = cache.put_notarization(round, digest, &proof).await.unwrap();
            sync.await.unwrap();

            // Stop the storage worker during the actual archive read.
            let gate = reads.arm();
            drop(gate.release);
            assert!(cache.get_notarization_for(digest).await.is_err());
            gate.blocked.await.unwrap();
        });
    }

    // The certify barrier folds in notarization durability via
    // `start_sync_notarizations`: the handle it returns covers a notarization
    // write accepted earlier (whose own handle was dropped unawaited), so
    // awaiting the barrier guarantees the certificate is recoverable.
    #[test_traced("WARN")]
    fn test_cache_start_sync_notarizations_covers_prior_write() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let prefix = "test-cache-notarizations";
            let make_cfg = || cache::Config {
                partition_prefix: prefix.to_string(),
                prunable_items_per_section: NZU64!(10),
                replay_buffer: NonZeroUsize::new(1024).unwrap(),
                key_write_buffer: NonZeroUsize::new(1024).unwrap(),
                value_write_buffer: NonZeroUsize::new(1024).unwrap(),
                key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            };

            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();
            let round = Round::new(Epoch::zero(), View::new(1));
            let notarization = StandardHarness::make_notarization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );

            {
                let mgr = cache::Manager::<_, Standard<B>, S>::init(
                    context.child("write"),
                    make_cfg(),
                    (),
                    (),
                )
                .await;
                let (mgr, handle) = mgr
                    .put_notarization(round, digest, &notarization)
                    .await
                    .unwrap();
                drop(handle);
                let (_mgr, sync) = mgr.start_sync_notarizations(round).await.unwrap();
                sync.await.expect("failed to sync notarizations");
            }

            let mgr = cache::Manager::<_, Standard<B>, S>::init(
                context.child("read"),
                make_cfg(),
                (),
                (),
            )
            .await;
            let mgr = mgr.load_persisted_epochs().await.unwrap();
            assert!(
                mgr.get_notarization(round).await.unwrap().is_some(),
                "notarization covered by the barrier must be durable"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_get_block_by_commitment_from_sources_and_missing() {
        harness::get_block_by_commitment_from_sources_and_missing::<InlineHarness>();
        harness::get_block_by_commitment_from_sources_and_missing::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_get_finalization_by_height() {
        harness::get_finalization_by_height::<InlineHarness>();
        harness::get_finalization_by_height::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_hint_finalized_triggers_fetch() {
        harness::hint_finalized_triggers_fetch::<InlineHarness>();
        harness::hint_finalized_triggers_fetch::<DeferredHarness>();
    }

    /// Both standard wrappers stream selected blocks forward across finalized history, below an
    /// anchored history, and below a suffix.
    #[test_traced("WARN")]
    fn test_standard_blocks_forward_range() {
        harness::blocks_forward_range::<InlineHarness>();
        harness::blocks_forward_range::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_finalize_same_height_different_views() {
        harness::finalize_same_height_different_views::<InlineHarness>();
        harness::finalize_same_height_different_views::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_init_processed_height() {
        harness::init_processed_height::<InlineHarness>();
        harness::init_processed_height::<DeferredHarness>();
    }

    #[test_traced("INFO")]
    fn test_standard_broadcast_caches_block() {
        harness::broadcast_caches_block::<InlineHarness>();
        harness::broadcast_caches_block::<DeferredHarness>();
    }

    /// Runs [harness::scheme_change] once for the standard marshal. The inline and deferred
    /// harnesses would run the same steps, since each method the case calls is a trait default
    /// or forwards to [StandardHarness].
    #[test_traced("WARN")]
    fn test_standard_scheme_change() {
        harness::scheme_change::<StandardHarness>();
    }

    #[test_traced("INFO")]
    fn test_standard_rejects_block_delivery_below_floor() {
        harness::reject_stale_block_delivery_after_floor_update::<InlineHarness>();
        harness::reject_stale_block_delivery_after_floor_update::<DeferredHarness>();
    }

    #[test_traced("WARN")]
    fn test_standard_buffered_block_installs_floor_anchor() {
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

            // No links are added, so the resolver fetch started by `set_floor`
            // can never complete. The anchor can only arrive through the buffer.
            let setup = StandardHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let app = setup.application;
            let mailbox = setup.mailbox;
            let buffer = setup.extra;

            // Build a chain whose tip is the floor anchor.
            const ANCHOR_HEIGHT: u64 = 5;
            let mut parent = Sha256::hash(&[b""]);
            let mut anchor = None;
            for i in 1..=ANCHOR_HEIGHT {
                let block = make_raw_block(parent, Height::new(i), i);
                parent = block.digest();
                anchor = Some(block);
            }
            let anchor = anchor.unwrap();

            // Subscribe to the anchor, creating a buffer-backed waiter.
            let subscription = mailbox.subscribe(anchor.digest());

            // Set a floor whose anchor block is not yet available locally.
            let round = Round::new(Epoch::zero(), View::new(ANCHOR_HEIGHT));
            let finalization = StandardHarness::make_finalization(
                Proposal {
                    round,
                    parent: View::new(ANCHOR_HEIGHT - 1),
                    payload: anchor.digest(),
                },
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(finalization);

            // Barrier: mailbox messages are FIFO, so this confirms `set_floor`
            // recorded a pending anchor before the buffer delivers the block.
            assert!(
                mailbox
                    .get_block(Identifier::Height(Height::new(ANCHOR_HEIGHT)))
                    .await
                    .is_none()
            );

            // Deliver the anchor through the broadcast buffer, completing the
            // subscription's waiter and the pending floor's waiter.
            let _ = buffer.broadcast(Recipients::All, ready(anchor.clone()));

            // The subscriber must receive the anchor.
            let received = subscription.await.unwrap();
            assert_eq!(received.digest(), anchor.digest());

            // The anchor must also install the floor and resume dispatch.
            while !app.blocks().contains_key(&Height::new(ANCHOR_HEIGHT)) {
                context.sleep(Duration::from_millis(50)).await;
            }
            let (tip_height, tip_digest) = app.tip().unwrap();
            assert_eq!(tip_height, Height::new(ANCHOR_HEIGHT));
            assert_eq!(tip_digest, anchor.digest());
            let stored = mailbox
                .get_block(Identifier::Height(Height::new(ANCHOR_HEIGHT)))
                .await
                .unwrap();
            assert_eq!(stored.digest(), anchor.digest());
        })
    }

    /// A pending floor anchor that reaches the buffer installs the floor. With
    /// `subscribe`, a query queued behind a subscription for the buffered anchor
    /// observes the installed floor.
    fn buffered_anchor_installs_floor(subscribe: bool) {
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

            // No links are added, so the resolver fetch started by `set_floor`
            // can never complete. The anchor can only arrive through the buffer.
            let setup = StandardHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let app = setup.application;
            let mailbox = setup.mailbox;
            let buffer = setup.extra;

            // Record a pending floor whose anchor is unavailable locally.
            let height = Height::new(5);
            let anchor = make_raw_block(Sha256::hash(&[b"floor-parent"]), height, 500);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(5)),
                    View::new(4),
                    anchor.digest(),
                ),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(finalization);

            // Barrier: mailbox messages are FIFO, so this confirms `set_floor`
            // recorded a pending anchor before the buffer receives the block.
            assert!(
                mailbox
                    .get_block(Identifier::Height(height))
                    .await
                    .is_none()
            );

            // The anchor reaches the buffer while only the pending floor's waiter awaits it.
            let _ = buffer.broadcast(Recipients::All, ready(anchor.clone()));

            // A query queued behind the subscription observes the installed floor.
            if subscribe {
                let subscription = mailbox.subscribe(anchor.digest());
                let (_, block) = mailbox.get_anchor().await.unwrap();
                assert_eq!(block.digest(), anchor.digest());
                assert_eq!(subscription.await.unwrap().digest(), anchor.digest());
            }

            // Dispatch resumes at the anchor.
            while !app.blocks().contains_key(&height) {
                reschedule().await;
            }
            assert_eq!(app.tip(), Some((height, anchor.digest())));
        })
    }

    #[test_traced("WARN")]
    fn test_standard_unsubscribed_buffered_anchor_installs_floor() {
        buffered_anchor_installs_floor(false);
    }

    #[test_traced("WARN")]
    fn test_standard_late_subscription_observes_buffered_anchor_floor() {
        buffered_anchor_installs_floor(true);
    }

    /// A floor block found by a commitment subscription can reach marshal
    /// before the buffer notifies the floor's own waiter.
    #[rstest]
    #[test_traced("WARN")]
    fn test_standard_start_floor_buffered_anchor_installs_floor(
        #[values(false, true)] local_hit: bool,
    ) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Start from a floor whose anchor is missing locally.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let anchor = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(5)),
                    View::new(4),
                    anchor.digest(),
                ),
                &schemes,
                QUORUM,
            );
            let (application, started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let buffer = RecordingBuffer::default();
            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "start-floor-buffered-anchor",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(buffer.clone()),
                Start::Floor(finalization),
            )
            .await;

            // The startup floor waits on the buffer for its anchor.
            while buffer.commitment_subscription_count() != 1 {
                reschedule().await;
            }

            // A syncer needs the actor's next reply to confirm installation.
            if local_hit {
                let commitment = anchor.digest();
                buffer.insert(anchor);
                let supplied = mailbox.subscribe(commitment);
                assert_eq!(supplied.await.unwrap().digest(), commitment);
                let (position, stored) =
                    mailbox.get_anchor().await.expect("floor must be installed");
                assert_eq!(position, Processed::Absent(Height::new(4)));
                assert_eq!(stored.digest(), commitment);
            } else {
                assert!(buffer.deliver_commitment_subscription(0, anchor));
            }
            assert_eq!(started_rx.await.unwrap(), Height::new(5));
        });
    }

    /// Closing a pending floor's buffer subscription leaves caller subscriptions on the same
    /// anchor registered, and the anchor still installs the floor through their waiter.
    #[test_traced("WARN")]
    fn test_standard_closed_floor_waiter_preserves_subscriptions() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // A floor whose anchor is missing locally.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let anchor = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let commitment = anchor.digest();
            let (application, started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let buffer = RecordingBuffer::default();
            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "closed-floor-waiter",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(buffer.clone()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            // The floor waits on the buffer for its anchor.
            mailbox.set_floor(StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(5)),
                    View::new(4),
                    commitment,
                ),
                &schemes,
                QUORUM,
            ));
            while buffer.commitment_subscription_count() != 1 {
                reschedule().await;
            }

            // A caller waits on the same anchor through its own buffer waiter.
            let subscription = mailbox.subscribe(commitment);
            while buffer.commitment_subscription_count() != 2 {
                reschedule().await;
            }

            // The buffer closes the floor's subscription. Waiters are polled before the mailbox,
            // so the closure is handled before the query is served.
            buffer.close_commitment_subscription(0);
            assert!(
                mailbox
                    .get_block(Identifier::Height(Height::new(5)))
                    .await
                    .is_none()
            );

            // The caller's subscription is still open, and its anchor reaches both the caller
            // and the floor.
            assert!(!buffer.commitment_subscription_closed(1));
            assert!(buffer.deliver_commitment_subscription(1, anchor.clone()));
            assert_eq!(subscription.await.unwrap().digest(), anchor.digest());
            assert_eq!(started_rx.await.unwrap(), Height::new(5));
        });
    }

    #[test_traced("WARN")]
    fn test_standard_floor_preserves_registered_subscriptions() {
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

            // No links are added. Network fetches cannot complete. Waiters
            // resolve only through the buffer or closure.
            let setup = StandardHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let mailbox = setup.mailbox;
            let buffer = setup.extra;

            // Build a chain whose tip is the floor anchor.
            const ANCHOR_HEIGHT: u64 = 5;
            let mut parent = Sha256::hash(&[b""]);
            let mut anchor = None;
            for i in 1..=ANCHOR_HEIGHT {
                let block = make_raw_block(parent, Height::new(i), i);
                parent = block.digest();
                anchor = Some(block);
            }
            let anchor = anchor.unwrap();
            let anchor_round = Round::new(Epoch::zero(), View::new(ANCHOR_HEIGHT));

            // Independent callers wait for the same commitment while unrelated
            // application progress advances the floor.
            let missing = make_raw_block(Sha256::hash(&[b"missing-parent"]), Height::new(2), 999);
            let missing_digest = missing.digest();
            let mut first = mailbox.acquire(missing_digest);
            let mut second = mailbox.acquire(missing_digest);

            // The anchor subscription resolves when the block arrives.
            let anchor_wait = mailbox.acquire(anchor.digest());

            // Install the floor and deliver the anchor through the buffer.
            let finalization = StandardHarness::make_finalization(
                Proposal {
                    round: anchor_round,
                    parent: View::new(ANCHOR_HEIGHT - 1),
                    payload: anchor.digest(),
                },
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(finalization);
            let _ = buffer.broadcast(Recipients::All, ready(anchor.clone()));
            let received = anchor_wait.await.unwrap();
            assert_eq!(received.digest(), anchor.digest());

            // Wait for the application to process the anchor so the processed
            // floors advance past the subscriptions' fetch coordinates.
            let anchored = Some(Processed::Block(Height::new(ANCHOR_HEIGHT)));
            while mailbox.get_processed().await != anchored {
                context.sleep(Duration::from_millis(50)).await;
            }

            // Parent availability determines subscription lifetime.
            assert!(matches!(first.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(second.try_recv(), Err(TryRecvError::Empty)));

            // A new caller joins acquisition even after progress passed its height.
            let mut late_first = mailbox.acquire(missing_digest);
            let _ = mailbox.get_processed().await;
            assert!(matches!(late_first.try_recv(), Err(TryRecvError::Empty)));

            // Later local availability satisfies every registered caller.
            let _ = buffer.broadcast(Recipients::All, ready(missing.clone()));
            assert_eq!(first.await.unwrap().digest(), missing_digest);
            assert_eq!(second.await.unwrap().digest(), missing_digest);
            assert_eq!(late_first.await.unwrap().digest(), missing_digest);
        })
    }

    #[test_traced("WARN")]
    fn test_standard_resolver_floor_anchor_install_wakes_subscriber() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let victim = participants[0].clone();
            let server = participants[1].clone();
            let peers = vec![victim.clone(), server.clone()];
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                peers.clone(),
                1024 * 1024,
            )
            .await;

            let victim_setup = StandardHarness::setup_validator(
                context.child("victim"),
                &mut oracle,
                victim.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let server_setup = StandardHarness::setup_validator(
                context.child("server"),
                &mut oracle,
                server.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await;
            let app = victim_setup.application;
            let mailbox = victim_setup.mailbox;
            let mut server_handle: ValidatorHandle<StandardHarness> = ValidatorHandle {
                mailbox: server_setup.mailbox,
                extra: server_setup.extra,
            };

            // Build a chain whose tip is the floor anchor.
            const ANCHOR_HEIGHT: u64 = 5;
            let mut parent = Sha256::hash(&[b""]);
            let mut anchor = None;
            for i in 1..=ANCHOR_HEIGHT {
                let block = make_raw_block(parent, Height::new(i), i);
                parent = block.digest();
                anchor = Some(block);
            }
            let anchor = anchor.unwrap();
            let round = Round::new(Epoch::zero(), View::new(ANCHOR_HEIGHT));

            // The server caches the anchor so it can serve the resolver fetch.
            StandardHarness::propose(&mut server_handle, round, &ready(anchor.clone())).await;

            // Subscribe while the anchor is unavailable on the victim.
            let subscription = mailbox.subscribe(anchor.digest());

            // Record a pending floor anchor and start the resolver fetch.
            let finalization = StandardHarness::make_finalization(
                Proposal {
                    round,
                    parent: View::new(ANCHOR_HEIGHT - 1),
                    payload: anchor.digest(),
                },
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(finalization);

            // Barrier: mailbox messages are FIFO, so this confirms `set_floor`
            // recorded the pending anchor.
            assert!(
                mailbox
                    .get_block(Identifier::Height(Height::new(ANCHOR_HEIGHT)))
                    .await
                    .is_none()
            );

            // Links come up only now, so the anchor can only arrive through
            // the resolver fetch started by `set_floor`.
            setup_network_links(&mut oracle, &peers, LINK).await;

            // The delivery installs the floor anchor and must wake subscribers.
            let received = select! {
                result = subscription => {
                    result.expect("subscription should receive the floor anchor")
                },
                _ = context.sleep(Duration::from_secs(10)) => {
                    panic!("subscriber not woken by installed anchor delivery");
                },
            };
            assert_eq!(received.digest(), anchor.digest());

            // The install resumed dispatch at the anchor.
            while !app.blocks().contains_key(&Height::new(ANCHOR_HEIGHT)) {
                context.sleep(Duration::from_millis(50)).await;
            }
            let (tip_height, tip_digest) = app.tip().unwrap();
            assert_eq!(tip_height, Height::new(ANCHOR_HEIGHT));
            assert_eq!(tip_digest, anchor.digest());
        })
    }

    #[test_traced("WARN")]
    fn test_standard_below_floor_anchor_delivery_wakes_subscriber() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let victim = participants[0].clone();
            let server = participants[1].clone();
            let peers = vec![victim.clone(), server.clone()];
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                peers.clone(),
                1024 * 1024,
            )
            .await;

            let victim_setup = StandardHarness::setup_validator(
                context.child("victim"),
                &mut oracle,
                victim.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let server_setup = StandardHarness::setup_validator(
                context.child("server"),
                &mut oracle,
                server.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await;
            let app = victim_setup.application;
            let mut mailbox = victim_setup.mailbox;
            let mut server_handle: ValidatorHandle<StandardHarness> = ValidatorHandle {
                mailbox: server_setup.mailbox,
                extra: server_setup.extra,
            };

            // Advance the victim's processed floor to height 3 on the canonical chain.
            let mut parent = Sha256::hash(&[b""]);
            let mut canonical = Vec::new();
            for i in 1..=3u64 {
                let block = make_raw_block(parent, Height::new(i), i);
                parent = block.digest();
                canonical.push(block);
            }
            for block in &canonical {
                let height = block.height();
                let round = Round::new(Epoch::zero(), View::new(height.get()));
                assert!(mailbox.verified(round, ready(block.clone())).await);
                let finalization = StandardHarness::make_finalization(
                    Proposal {
                        round,
                        parent: View::new(height.get() - 1),
                        payload: block.digest(),
                    },
                    &schemes,
                    QUORUM,
                );
                StandardHarness::report_finalization(&mut mailbox, finalization).await;
            }
            while !app.blocks().contains_key(&Height::new(3)) {
                context.sleep(Duration::from_millis(50)).await;
            }

            // A conflicting finalization commits to a fork block at a height at
            // or below the processed floor (only reachable when a Byzantine
            // quorum double-finalizes).
            let fork = make_raw_block(canonical[0].digest(), Height::new(2), 999);
            let fork_round = Round::new(Epoch::zero(), View::new(4));

            // The server caches the fork block so it can serve the resolver fetch.
            StandardHarness::propose(&mut server_handle, fork_round, &ready(fork.clone())).await;

            // Subscribe while the fork block is unavailable on the victim.
            let subscription = mailbox.subscribe(fork.digest());

            // Record a pending floor anchor for the unavailable fork block and
            // start the resolver fetch.
            let fork_finalization = StandardHarness::make_finalization(
                Proposal {
                    round: fork_round,
                    parent: View::new(1),
                    payload: fork.digest(),
                },
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(fork_finalization);

            // Barrier: mailbox messages are FIFO, so this confirms `set_floor`
            // recorded the pending anchor.
            assert!(mailbox.get_block(&fork.digest()).await.is_none());

            // Links come up only now, so the fork block can only arrive through
            // the resolver fetch started by `set_floor`.
            setup_network_links(&mut oracle, &peers, LINK).await;

            // The delivery takes the at-or-below-floor branch, which must still
            // wake subscribers waiting on the block.
            let received = select! {
                result = subscription => {
                    result.expect("subscription should receive the floor anchor")
                },
                _ = context.sleep(Duration::from_secs(10)) => {
                    panic!("subscriber not woken by below-floor anchor delivery");
                },
            };
            assert_eq!(received.digest(), fork.digest());

            // The pending floor was consumed, so dispatch continues on the
            // canonical chain.
            let next = make_raw_block(canonical[2].digest(), Height::new(4), 4);
            let next_round = Round::new(Epoch::zero(), View::new(5));
            assert!(mailbox.verified(next_round, ready(next.clone())).await);
            let next_finalization = StandardHarness::make_finalization(
                Proposal {
                    round: next_round,
                    parent: View::new(3),
                    payload: next.digest(),
                },
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, next_finalization).await;
            while !app.blocks().contains_key(&Height::new(4)) {
                context.sleep(Duration::from_millis(50)).await;
            }
        })
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum WrapperKind {
        Inline,
        Deferred,
    }

    fn wrapper_kinds() -> [WrapperKind; 2] {
        [WrapperKind::Inline, WrapperKind::Deferred]
    }

    type Runtime = deterministic::Context;
    type App = MockVerifyingApp<B, S>;
    type InlineWrapper = Inline<Runtime, S, App, B, FixedEpocher>;
    type DeferredWrapper = Deferred<Runtime, S, App, B, FixedEpocher>;

    #[derive(Clone)]
    enum Wrapper {
        Inline(InlineWrapper),
        Deferred(DeferredWrapper),
    }

    impl Wrapper {
        fn new(
            kind: WrapperKind,
            context: Runtime,
            app: App,
            marshal: Mailbox<S, Standard<B>>,
        ) -> Self {
            match kind {
                WrapperKind::Inline => Self::Inline(Inline::new(
                    context,
                    app,
                    marshal,
                    FixedEpocher::new(BLOCKS_PER_EPOCH),
                )),
                WrapperKind::Deferred => Self::Deferred(Deferred::new(
                    context,
                    app,
                    marshal,
                    FixedEpocher::new(BLOCKS_PER_EPOCH),
                )),
            }
        }

        fn kind(&self) -> WrapperKind {
            match self {
                Self::Inline(_) => WrapperKind::Inline,
                Self::Deferred(_) => WrapperKind::Deferred,
            }
        }

        const fn gates(&self) -> &Gates<D, Digested<B>> {
            match self {
                Self::Inline(inline) => inline.gates(),
                Self::Deferred(deferred) => deferred.gates(),
            }
        }

        fn report_certificate(&mut self, activity: CertificateActivity<S, D>) -> Feedback {
            match self {
                Self::Inline(inline) => inline.report_certificate(activity),
                Self::Deferred(deferred) => deferred.report_certificate(activity),
            }
        }

        fn propose(&mut self, context: Ctx, history: History<D>) -> oneshot::Receiver<D> {
            match self {
                Self::Inline(inline) => inline.propose(context, history),
                Self::Deferred(deferred) => deferred.propose(context, history),
            }
        }

        fn verify(
            &mut self,
            context: Ctx,
            digest: D,
            history: History<D>,
        ) -> oneshot::Receiver<bool> {
            match self {
                Self::Inline(inline) => inline.verify(context, digest, history),
                Self::Deferred(deferred) => deferred.verify(context, digest, history),
            }
        }

        fn certify(
            &mut self,
            round: Round,
            digest: D,
            history: History<D>,
        ) -> oneshot::Receiver<bool> {
            match self {
                Self::Inline(inline) => inline.certify(round, digest, history),
                Self::Deferred(deferred) => deferred.certify(round, digest, history),
            }
        }
    }

    impl Automaton for Wrapper {
        type Context = Ctx;
        type Digest = D;

        fn propose(
            &mut self,
            context: Self::Context,
            history: History<D>,
        ) -> oneshot::Receiver<Self::Digest> {
            Self::propose(self, context, history)
        }

        fn verify(
            &mut self,
            context: Self::Context,
            digest: Self::Digest,
            history: History<D>,
        ) -> oneshot::Receiver<bool> {
            Self::verify(self, context, digest, history)
        }
    }

    impl CertifiableAutomaton for Wrapper {
        fn prepare(
            &mut self,
            context: Self::Context,
            history: History<D>,
        ) -> oneshot::Receiver<Handoff<Self::Digest>> {
            match self {
                Self::Inline(inline) => inline.prepare(context, history),
                Self::Deferred(deferred) => deferred.prepare(context, history),
            }
        }

        fn certify(
            &mut self,
            round: Round,
            digest: Self::Digest,
            history: History<D>,
        ) -> oneshot::Receiver<bool> {
            Self::certify(self, round, digest, history)
        }
    }

    impl Relay for Wrapper {
        type Digest = D;
        type Name = PublicKey;
        type Plan = Plan<PublicKey>;

        fn broadcast(&mut self, digest: Self::Digest, plan: Self::Plan) -> Feedback {
            match self {
                Self::Inline(inline) => inline.broadcast(digest, plan),
                Self::Deferred(deferred) => deferred.broadcast(digest, plan),
            }
        }
    }

    impl Reporter for Wrapper {
        type Activity = Activity<S, D>;

        fn report(&mut self, activity: Self::Activity) -> Feedback {
            match self {
                Self::Inline(inline) => inline.report(activity),
                Self::Deferred(deferred) => deferred.report(activity),
            }
        }
    }

    fn pending_conflicting_verify_does_not_poison_certification(kind: WrapperKind) {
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
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let setup = StandardHarness::setup_validator(
                context.child("validator"),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let buffer = setup.extra;

            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let certified_round = Round::new(Epoch::zero(), View::new(1));
            let certified_block = B::new::<Sha256>(
                Ctx {
                    round: certified_round,
                    leader: participants[0].clone(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let certified_digest = certified_block.digest();
            assert!(marshal.verified(certified_round, ready(certified_block)).await);

            let skipped_round = Round::new(Epoch::zero(), View::new(2));
            let skipped_block = B::new::<Sha256>(
                Ctx {
                    round: skipped_round,
                    leader: participants[1].clone(),
                    parent: (View::new(1), certified_digest),
                },
                certified_digest,
                Height::new(2),
                200,
            );
            let skipped_digest = skipped_block.digest();
            assert!(marshal.verified(skipped_round, ready(skipped_block)).await);

            let round = Round::new(Epoch::zero(), View::new(3));
            let block = B::new::<Sha256>(
                Ctx {
                    round,
                    leader: participants[1].clone(),
                    parent: (View::new(2), skipped_digest),
                },
                skipped_digest,
                Height::new(3),
                300,
            );
            let digest = block.digest();
            let conflicting_context = Ctx {
                round,
                leader: participants[1].clone(),
                parent: (View::new(1), certified_digest),
            };
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new(),
                marshal,
            );

            // `verify` registers the gate synchronously but cannot resolve it
            // until the leader's block arrives. A notarization can arrive in
            // this window, causing Simplex's sole `certify` request to consume
            // and await that still-pending gate.
            let verify_rx = wrapper.verify(
                conflicting_context,
                digest,
                History::anchored([genesis.digest(), certified_digest]),
            );
            let certify_rx = wrapper.certify(
                round,
                digest,
                History::anchored([genesis.digest(), certified_digest, skipped_digest]),
            );
            assert!(
                buffer
                    .broadcast(Recipients::Some(vec![]), ready(block))
                    .accepted(),
                "candidate broadcast should be accepted"
            );

            select! {
                result = verify_rx => {
                    assert!(
                        !result.expect("verify result missing"),
                        "{kind:?}: the conflicting proposal must be rejected"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("{kind:?}: conflicting verification did not resolve");
                },
            }
            select! {
                result = certify_rx => {
                    assert!(
                        result.expect("certify result missing"),
                        "{kind:?}: pending certification must not adopt the conflicting verification verdict"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("{kind:?}: pending certification did not resolve");
                },
            }
        });
    }

    #[test_traced("WARN")]
    fn test_inline_pending_conflicting_verify_does_not_poison_certification() {
        pending_conflicting_verify_does_not_poison_certification(WrapperKind::Inline);
    }

    #[test_traced("WARN")]
    fn test_deferred_pending_conflicting_verify_does_not_poison_certification() {
        pending_conflicting_verify_does_not_poison_certification(WrapperKind::Deferred);
    }

    fn scripted_byzantine_parent_equivocation(kind: WrapperKind) {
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
            // At epoch 0, round-robin elects participant 3 for view 3. Pin the
            // mapping: with a different leader the scripted proposal never
            // reaches verify, and certification would pass through the no-gate
            // recovery path with or without a poisoned gate.
            let byzantine = participants[3].clone();
            let victim = participants[1].clone();
            let observer = participants[0].clone();
            let elector: RoundRobinElector<S> =
                RoundRobin::<Sha256>::default().build(schemes[1].participants());
            assert_eq!(
                schemes[1]
                    .participants()
                    .key(elector.elect(Round::new(Epoch::zero(), View::new(3)), ())),
                Some(&byzantine),
            );

            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let setup = StandardHarness::setup_validator(
                context.child("marshal"),
                &mut oracle,
                victim.clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await;
            let mut marshal = setup.mailbox;
            let buffer = setup.extra;

            // Start Simplex from a finalized view 1, then skip view 2. The
            // victim may therefore accept a view-3 proposal naming view 1,
            // while validators that certified view 2 build on view 2.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let floor_round = Round::new(Epoch::zero(), View::new(1));
            let floor_block = B::new::<Sha256>(
                Ctx {
                    round: floor_round,
                    leader: byzantine.clone(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let floor_digest = floor_block.digest();
            assert!(marshal.verified(floor_round, ready(floor_block)).await);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::zero(), floor_digest),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut marshal, floor_finalization.clone()).await;

            let skipped_round = Round::new(Epoch::zero(), View::new(2));
            let skipped_block = B::new::<Sha256>(
                Ctx {
                    round: skipped_round,
                    leader: participants[3].clone(),
                    parent: (View::new(1), floor_digest),
                },
                floor_digest,
                Height::new(2),
                200,
            );
            let skipped_digest = skipped_block.digest();
            assert!(marshal.verified(skipped_round, ready(skipped_block)).await);

            let round = Round::new(Epoch::zero(), View::new(3));
            let embedded_context = Ctx {
                round,
                leader: byzantine.clone(),
                parent: (View::new(2), skipped_digest),
            };
            let block = B::new::<Sha256>(
                embedded_context,
                skipped_digest,
                Height::new(3),
                300,
            );
            let digest = block.digest();
            assert!(
                buffer
                    .broadcast(Recipients::Some(vec![]), ready(block))
                    .accepted(),
                "candidate broadcast should be accepted"
            );

            // Channels 1 and 2 are owned by marshal. Keep the three Simplex
            // channels separate, register the Byzantine peer as the scripted
            // sender, and tap the observer's vote receiver.
            let victim_control = oracle.control(victim.clone());
            let vote_network = victim_control.register(3, TEST_QUOTA).await.unwrap();
            let certificate_network = victim_control.register(4, TEST_QUOTA).await.unwrap();
            let resolver_network = victim_control.register(5, TEST_QUOTA).await.unwrap();
            let byzantine_control = oracle.control(byzantine.clone());
            let (mut byzantine_vote_sender, _byzantine_vote_receiver) =
                byzantine_control.register(3, TEST_QUOTA).await.unwrap();
            let (mut byzantine_certificate_sender, _byzantine_certificate_receiver) =
                byzantine_control.register(4, TEST_QUOTA).await.unwrap();
            let _byzantine_resolver = byzantine_control.register(5, TEST_QUOTA).await.unwrap();
            let (_observer_vote_sender, mut observer_vote_receiver) = oracle
                .control(observer)
                .register(3, TEST_QUOTA)
                .await
                .unwrap();
            setup_network_links(&mut oracle, &participants, LINK).await;

            let wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new(),
                marshal.clone(),
            );
            let engine = simplex::Engine::new(
                context.child("simplex"),
                simplex::config::Config {
                    scheme: schemes[1].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(victim.clone()),
                    automaton: wrapper.clone(),
                    relay: wrapper.clone(),
                    reporter: wrapper,
                    strategy: Sequential,
                    partition: format!("scripted-equivocation-{kind:?}"),
                    mailbox_size: NZUsize!(128),
                    epoch: Epoch::zero(),
                    floor: simplex::config::Floor::Finalized(floor_finalization),
                    views_per_section: NZU64!(16),
                    replay_buffer: NZUsize!(1024),
                    write_buffer: NZUsize!(1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: NZDuration!(Duration::from_secs(2)),
                    certification_timeout: Duration::from_secs(4),
                    timeout_retry: NZDuration!(Duration::from_secs(3)),
                    view_retention: ViewDelta::new(10),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(6),
                        budget: SkipBudget::Participants,
                    },
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                },
            );
            let _engine = engine.start(vote_network, certificate_network, resolver_network);

            let nullifies: Vec<_> = [0usize, 2, 3]
                .into_iter()
                .map(|index| Nullify::sign::<D>(&schemes[index], skipped_round).unwrap())
                .collect();
            let nullification =
                Nullification::from_nullifies(&schemes[0], non_empty![@&nullifies], &Sequential).unwrap();
            byzantine_certificate_sender.send(
                Recipients::One(victim.clone()),
                Certificate::<S, D>::Nullification(nullification).encode(),
                true,
            );
            context.sleep(Duration::from_millis(250)).await;

            // The Byzantine leader reuses the honest block commitment in a
            // conflicting header that declares the older certified parent.
            let bad_proposal = Proposal::new(round, View::new(1), digest);
            let good_proposal = Proposal::new(round, View::new(2), digest);
            assert_eq!(bad_proposal.payload, good_proposal.payload);
            assert_ne!(bad_proposal, good_proposal);
            let bad_vote = Notarize::sign(&schemes[3], bad_proposal).unwrap();
            byzantine_vote_sender.send(
                Recipients::One(victim.clone()),
                Vote::<S, D>::Notarize(bad_vote).encode(),
                true,
            );

            // InvalidProposal is the deterministic barrier proving that the
            // conflicting header reached verify and was rejected before the
            // honest notarization arrives.
            select! {
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("{kind:?}: victim did not reject the conflicting proposal");
                },
                result = async {
                    loop {
                        let (_, message) = observer_vote_receiver.recv().await.unwrap();
                        let vote = Vote::<S, D>::decode(message).unwrap();
                        if matches!(vote, Vote::Nullify(ref nullify) if nullify.round == round) {
                            break;
                        }
                    }
                } => result,
            }
            context.sleep(Duration::from_millis(250)).await;

            // The Byzantine validator and the other two honest validators
            // notarize the header naming view 2 without the victim's vote.
            let good_votes: Vec<_> = [0usize, 2, 3]
                .into_iter()
                .map(|index| Notarize::sign(&schemes[index], good_proposal.clone()).unwrap())
                .collect();
            let notarization =
                Notarization::from_notarizes(&schemes[0], non_empty![@&good_votes], &Sequential).unwrap();
            byzantine_certificate_sender.send(
                Recipients::One(victim),
                Certificate::<S, D>::Notarization(notarization).encode(),
                true,
            );

            // Certification is single-shot. The victim already nullified view
            // 3, so same-term vote safety correctly prevents a finalize vote.
            // Successful certification must instead advance it to view 4,
            // where the silent leader eventually causes a new nullify vote.
            let next_round = Round::new(Epoch::zero(), View::new(4));
            select! {
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("{kind:?}: victim did not advance after certification");
                },
                result = async {
                    loop {
                        let (_, message) = observer_vote_receiver.recv().await.unwrap();
                        let vote = Vote::<S, D>::decode(message).unwrap();
                        if matches!(vote, Vote::Nullify(ref nullify) if nullify.round == next_round) {
                            break;
                        }
                    }
                } => result,
            }
        });
    }

    #[test_traced("WARN")]
    fn test_inline_scripted_byzantine_parent_equivocation() {
        scripted_byzantine_parent_equivocation(WrapperKind::Inline);
    }

    #[test_traced("WARN")]
    fn test_deferred_scripted_byzantine_parent_equivocation() {
        scripted_byzantine_parent_equivocation(WrapperKind::Deferred);
    }

    /// Runs a validator with stable leaders and a lookahead of one view against a scripted leader
    /// that proposes a first block in view 1 and a child of that block in view 2. Returns the
    /// views the validator voted to notarize and the views whose block its application was asked
    /// to verify.
    ///
    /// The first block embeds the consensus context of its view and follows genesis in height.
    /// With `linked` it also names genesis as its parent. Otherwise it names an arbitrary digest
    /// that no block has. The child embeds its view's context, names the first block as its
    /// parent, and is one block higher.
    fn optimistic_child(linked: bool) -> (Vec<View>, Vec<View>) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // With terms of two views, round-robin elects participant 1 for views 1 and 2, and
            // a lookahead of one view lets a validator verify view 2 on its vote for view 1.
            let terms = RoundRobin::<Sha256>::default().with_term(
                TermLength::new(NZU32!(2)),
                NZDuration!(Duration::from_secs(60)),
                ViewDelta::new(1),
            );
            let leader = participants[1].clone();
            let victim = participants[0].clone();
            let observer = participants[2].clone();
            let elector: RoundRobinElector<S> = terms.clone().build(schemes[0].participants());
            for view in [1, 2] {
                assert_eq!(
                    schemes[0]
                        .participants()
                        .key(elector.elect(Round::new(Epoch::zero(), View::new(view)), ())),
                    Some(&leader),
                );
            }

            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let setup = StandardHarness::setup_validator(
                context.child("marshal"),
                &mut oracle,
                victim.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let buffer = setup.extra;

            // Build both blocks and cache them in the victim's buffer, as the leader's broadcast
            // would.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let first_round = Round::new(Epoch::zero(), View::new(1));
            let first_parent = if linked {
                genesis.digest()
            } else {
                Sha256::hash(&[b"not the context parent"])
            };
            let first = B::new::<Sha256>(
                Ctx {
                    round: first_round,
                    leader: leader.clone(),
                    parent: (View::zero(), genesis.digest()),
                },
                first_parent,
                Height::new(1),
                100,
            );
            let child_round = Round::new(Epoch::zero(), View::new(2));
            let child = B::new::<Sha256>(
                Ctx {
                    round: child_round,
                    leader: leader.clone(),
                    parent: (View::new(1), first.digest()),
                },
                first.digest(),
                Height::new(2),
                200,
            );
            for block in [&first, &child] {
                assert!(
                    buffer
                        .broadcast(Recipients::Some(vec![]), ready(block.clone()))
                        .accepted(),
                    "candidate broadcast must be accepted"
                );
            }

            // Channels 1 and 2 are owned by marshal. Register the victim's three Simplex
            // channels, the leader as the scripted sender, and a tap on the votes the victim
            // broadcasts.
            let victim_control = oracle.control(victim.clone());
            let vote_network = victim_control.register(3, TEST_QUOTA).await.unwrap();
            let certificate_network = victim_control.register(4, TEST_QUOTA).await.unwrap();
            let resolver_network = victim_control.register(5, TEST_QUOTA).await.unwrap();
            let leader_control = oracle.control(leader);
            let (mut leader_vote_sender, _leader_vote_receiver) =
                leader_control.register(3, TEST_QUOTA).await.unwrap();
            let _leader_certificates = leader_control.register(4, TEST_QUOTA).await.unwrap();
            let _leader_resolver = leader_control.register(5, TEST_QUOTA).await.unwrap();
            let (_observer_vote_sender, mut observer_vote_receiver) = oracle
                .control(observer)
                .register(3, TEST_QUOTA)
                .await
                .unwrap();
            setup_network_links(&mut oracle, &participants, LINK).await;

            // Run the victim's engine from genesis with an application that records every
            // verification it is asked for.
            let application = RecordingVerifyingApp::<B, S>::new();
            let wrapper = Deferred::new(
                context.child("wrapper"),
                application.clone(),
                marshal,
                FixedEpocher::new(BLOCKS_PER_EPOCH),
            );
            let engine = simplex::Engine::new(
                context.child("simplex"),
                simplex::config::Config {
                    scheme: schemes[0].clone(),
                    elector: terms,
                    blocker: oracle.control(victim.clone()),
                    automaton: wrapper.clone(),
                    relay: wrapper.clone(),
                    reporter: wrapper,
                    strategy: Sequential,
                    partition: "optimistic-child".to_string(),
                    mailbox_size: NZUsize!(128),
                    epoch: Epoch::zero(),
                    floor: simplex::config::Floor::Genesis(genesis.digest()),
                    views_per_section: NZU64!(16),
                    replay_buffer: NZUsize!(1024),
                    write_buffer: NZUsize!(1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: NZDuration!(Duration::from_secs(2)),
                    certification_timeout: Duration::from_secs(4),
                    timeout_retry: NZDuration!(Duration::from_secs(3)),
                    view_retention: ViewDelta::new(10),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(6),
                        budget: SkipBudget::Participants,
                    },
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                },
            );
            let _engine = engine.start(vote_network, certificate_network, resolver_network);

            // The leader's own notarize votes carry both proposals to the victim, and the child
            // arrives while the victim is still in view 1.
            for (round, parent, block) in [
                (first_round, View::zero(), &first),
                (child_round, View::new(1), &child),
            ] {
                let proposal = Proposal::new(round, parent, block.digest());
                leader_vote_sender.send(
                    Recipients::One(victim.clone()),
                    Vote::<S, D>::Notarize(Notarize::sign(&schemes[1], proposal).unwrap()).encode(),
                    true,
                );
                context.sleep(Duration::from_millis(250)).await;
            }

            // Collect the victim's notarize votes until view 1 has passed its certification
            // timeout, by which time the victim has acted on both proposals.
            let mut notarized = Vec::new();
            let deadline = context.current() + Duration::from_secs(5);
            loop {
                select! {
                    _ = context.sleep_until(deadline) => break,
                    vote = next_vote(&mut observer_vote_receiver, &victim) => {
                        if let Vote::Notarize(notarize) = vote {
                            notarized.push(notarize.proposal.round.view());
                        }
                    },
                }
            }

            // Map each verification the application started to the view of its block.
            let verified = application
                .observed()
                .into_iter()
                .filter_map(|event| match event {
                    Verification::Started(digest) if digest == first.digest() => {
                        Some(first_round.view())
                    }
                    Verification::Started(digest) if digest == child.digest() => {
                        Some(child_round.view())
                    }
                    _ => None,
                })
                .collect();
            (notarized, verified)
        })
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5714.
    ///
    /// With optimistic validation, consensus verifies a child on this validator's vote for its
    /// parent alone, and the child's ancestry is fetched by following parent digests. A newly
    /// proposed block that names a parent other than its context's gets no vote, so its child never
    /// reaches the application.
    #[test_traced("WARN")]
    fn issue_5714_regression() {
        // A first block that names its context's parent gets the vote, and its child is
        // verified on that vote alone.
        let (notarized, verified) = optimistic_child(true);
        assert_eq!(notarized, [View::new(1), View::new(2)]);
        assert_eq!(verified, [View::new(1), View::new(2)]);

        // A first block that names any other parent gets no vote, so consensus never verifies
        // the child.
        let (notarized, verified) = optimistic_child(false);
        assert!(
            notarized.is_empty(),
            "an unlinked block and its child must get no vote: {notarized:?}"
        );
        assert!(
            verified.is_empty(),
            "an unlinked block and its child must not reach the application: {verified:?}"
        );
    }

    /// A marshal whose own storage and finalized archives flush only when a case releases them.
    struct GatedMarshal {
        provider: P,
        schemes: Vec<S>,
        marshal: harness::Marshal<StandardHarness>,
        buffer: harness::HeldBlocks<StandardHarness>,
        flushes: PendingSyncs,
        archives: PendingSyncs,
    }

    impl GatedMarshal {
        /// Starts on empty stores and waits until genesis is processed.
        async fn start(
            context: &mut deterministic::Context,
            prefix: &str,
            application: Application<B>,
            adjust: impl FnOnce(&mut harness::ActorConfig<StandardHarness>),
        ) -> Self {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let mut config =
                harness::actor_config::<StandardHarness>(prefix, provider.clone(), NZUsize!(1));
            adjust(&mut config);
            let held = |label| {
                let pending = PendingSyncs::default();
                let context = DelayedSyncContext {
                    inner: context.child(label),
                    pending: pending.clone(),
                };
                (context, pending)
            };
            let (node, flushes) = held("node");
            let (stores, archives) = held("stores");
            let buffer = harness::HeldBlocks::default();
            let start = async {
                let (certificates, blocks) = <harness::Prunable as harness::Stores<
                    StandardHarness,
                    _,
                >>::open(&stores, prefix)
                .await;
                let marshal = harness::start_actor::<StandardHarness, _, _, _>(
                    &node,
                    certificates,
                    blocks,
                    config,
                    application.clone(),
                    Some(buffer.clone()),
                )
                .await;
                while marshal.mailbox.get_processed().await
                    != Some(Processed::Block(Height::zero()))
                {
                    application.acknowledge_next();
                    reschedule().await;
                }
                marshal
            };
            let marshal =
                drive_pending_syncs(&flushes, drive_pending_syncs(&archives, start)).await;
            Self {
                provider,
                schemes,
                marshal,
                buffer,
                flushes,
                archives,
            }
        }

        /// Reports a finalization of a block that no store or buffer holds.
        async fn report_missing(&self, epoch: u64, view: u64) {
            let proposal = Proposal::new(
                Round::new(Epoch::new(epoch), View::new(view)),
                View::new(view - 1),
                Sha256::hash(&[&[epoch as u8, view as u8]]),
            );
            let finalization = StandardHarness::make_finalization(proposal, &self.schemes, QUORUM);
            self.report(&finalization).await;
        }

        /// Reports a finalization.
        async fn report(&self, finalization: &Finalization<S, D>) {
            let mut mailbox = self.marshal.mailbox.clone();
            StandardHarness::report_finalization(&mut mailbox, finalization.clone()).await;
        }

        /// Reports a notarization of the block that finalization finalizes.
        async fn notarize(&self, finalization: &Finalization<S, D>) {
            let mut mailbox = self.marshal.mailbox.clone();
            let notarization = StandardHarness::make_notarization(
                finalization.proposal.clone(),
                &self.schemes,
                QUORUM,
            );
            StandardHarness::report_notarization(&mut mailbox, notarization).await;
        }

        /// Hands marshal a finalized block as if a peer had answered its fetch.
        fn deliver(
            &self,
            (block, finalization): &harness::Finalized<StandardHarness>,
        ) -> oneshot::Receiver<Outcome> {
            let height = block.height();
            let (response, verdict) = oneshot::channel();
            let deliver = handler::Message::Deliver {
                delivery: Delivery {
                    key: handler::Key::Finalized { height },
                    subscribers: NonEmptyVec::new((
                        handler::Annotation::Height(height),
                        tracing::Span::none(),
                    )),
                },
                value: harness::finalized_response::<StandardHarness>(block, finalization),
                response,
            };
            assert!(self.marshal.resolver.enqueue(deliver).accepted());
            verdict
        }
    }

    /// Lets the actor run until it waits for a flush or for more input.
    async fn settle(context: &impl Clock) {
        context.sleep(Duration::from_millis(20)).await;
    }

    /// Ends the parked sync with a runtime error. A closed sync loses its writer.
    fn end_sync(sync: DeferredSync, error: commonware_runtime::Error) {
        match error {
            commonware_runtime::Error::Closed => drop(sync.release),
            error => sync.release.send(Err(error)).unwrap(),
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6563.
    ///
    /// Slow storage and a steady flow of reports keep marshal's mailbox from ever emptying. Each
    /// pass over the mailbox still stores a batch of the deliveries that answer marshal's own
    /// fetches. Deliveries do not hold back the mailbox. A peer request waits until both are empty.
    #[test_traced("WARN")]
    fn issue_6563_regression() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // A max_repair of two lets a pass handle at most two deliveries. Only marshal's own
            // storage waits for a release.
            let application = Application::<B>::manual_ack();
            let node = GatedMarshal::start(
                &mut context,
                "busy-mailbox",
                application.clone(),
                |config| config.max_repair = NZUsize!(2),
            )
            .await;
            node.archives.unblock();

            // Queue a peer request for block 7, then the deliveries of blocks 1 to 7.
            let chain = harness::finalized_chain::<StandardHarness, 10>(&node.schemes);
            let (delivered, reported) = chain.split_at(7);
            let last = &delivered[6].0;
            let (response, request) = oneshot::channel();
            let produce = handler::Message::Produce {
                key: handler::Key::Block(last.digest()),
                response,
            };
            assert!(node.marshal.resolver.enqueue(produce).accepted());
            let mut verdicts: Vec<_> = delivered.iter().map(|block| node.deliver(block)).collect();

            // Report blocks 8 to 10. Each report arrives while marshal waits for the flush of the
            // one before it, so the mailbox empties only after the last.
            //
            //   report 8 | blocks 1-2 | report 9 | blocks 3-4 | report 10 | blocks 5-6 | 7 | request
            //   stored:  0            | 2                     | 4                          | block 7
            let mut stored = Vec::new();
            for (before, (_, finalization)) in reported.iter().enumerate() {
                node.report(finalization).await;

                // Marshal fetches the block of each report it handles. Let it handle the earlier
                // reports, then run until it waits for the flush of this one.
                while node.marshal.resolver.fetches().len() < before {
                    release_pending_syncs(&node.flushes);
                    reschedule().await;
                }
                settle(&context).await;

                // The tip rises when marshal stores a delivery. A stored height is readable while
                // the actor waits.
                let tip = application.tip().map_or(0, |(height, _)| height.get());
                let previous = stored.last().copied().unwrap_or(0);
                for verdict in verdicts.drain(..(tip - previous) as usize) {
                    assert_eq!(
                        verdict.await.unwrap(),
                        Outcome::Resolved(Resolution::Complete)
                    );
                }
                if tip > 0 {
                    let block = node.marshal.mailbox.get_block(Height::new(tip)).await;
                    assert!(block.is_some());
                }
                stored.push(tip);
            }
            assert_eq!(stored, [0, 2, 4]);
            for verdict in &mut verdicts {
                assert_eq!(verdict.try_recv(), Err(TryRecvError::Empty));
            }
            let served = drive_pending_syncs(&node.flushes, request)
                .await
                .expect("the request must wait for the last delivery");
            assert_eq!(served, last.encode());
        });
    }

    /// Stops marshal after every number of completed flushes while more reports arrive.
    ///
    /// A block the application received must be in the stores, below a stored finalization.
    /// Reporting the newest finalization again must deliver the rest.
    #[test_traced("WARN")]
    fn test_standard_reports_survive_a_stop_after_any_flush() {
        const PREFIX: &str = "interrupted-pass";
        let mut delivered_by = Vec::new();
        for released in 0.. {
            // Report six blocks that are in the buffer, and let some of the flushes finish.
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            let ((provider, chain, delivered, idle), checkpoint) =
                runner.start_and_recover(move |mut context| async move {
                    let application = Application::<B>::default();
                    let node =
                        GatedMarshal::start(&mut context, PREFIX, application.clone(), |_| ())
                            .await;
                    let chain = harness::finalized_chain::<StandardHarness, 6>(&node.schemes);
                    for (block, _) in &chain {
                        node.buffer.insert(block.clone());
                    }
                    let mut reports = chain.iter();
                    let mut idle = false;
                    for step in 0..=released {
                        // The first two reports share a flush. Each later one arrives after one
                        // more flush, while earlier blocks sync or wait for their acknowledgement.
                        for (_, report) in reports.by_ref().take(if step == 0 { 2 } else { 1 }) {
                            node.report(report).await;
                        }
                        settle(&context).await;

                        // Finish one flush, the oldest of marshal's own storage first.
                        let waiting = [&node.flushes, &node.archives]
                            .into_iter()
                            .find(|pending| !pending.lock().is_empty());
                        idle = waiting.is_none();
                        if let Some(waiting) = waiting.filter(|_| step < released) {
                            release_next_pending_syncs(waiting, 1);
                            settle(&context).await;
                        }
                    }
                    let idle = idle && reports.next().is_none();
                    (node.provider, chain, application.blocks(), idle)
                });
            delivered_by.push(delivered.len());

            // Look into the stores before marshal starts, because its startup can repair them.
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                let (certificates, blocks) =
                    <harness::Prunable as harness::Stores<StandardHarness>>::open(&context, PREFIX)
                        .await;
                for height in delivered.keys().filter(|height| !height.is_zero()) {
                    let block = blocks.get(ArchiveID::Index(height.get())).await.unwrap();
                    assert!(
                        block.is_some(),
                        "block {height} was delivered but is not stored"
                    );
                    let mut covered = false;
                    for above in height.get()..=6 {
                        let certificate = certificates.get(ArchiveID::Index(above)).await.unwrap();
                        covered |= certificate.is_some();
                    }
                    assert!(covered, "no stored finalization covers block {height}");
                }

                // Supply the blocks and report the newest finalization again.
                let buffer = harness::HeldBlocks::default();
                for (block, _) in &chain {
                    buffer.insert(block.clone());
                }
                let marshal = harness::start_actor::<StandardHarness, _, _, _>(
                    &context,
                    certificates,
                    blocks,
                    harness::actor_config::<StandardHarness>(PREFIX, provider, NZUsize!(1)),
                    Application::<B>::default(),
                    Some(buffer),
                )
                .await;
                let mut mailbox = marshal.mailbox.clone();
                let (_, newest) = &chain[5];
                StandardHarness::report_finalization(&mut mailbox, newest.clone()).await;
                while mailbox.get_processed().await != Some(Processed::Block(Height::new(6))) {
                    context.sleep(Duration::from_millis(1)).await;
                }
            });
            if idle {
                break;
            }
        }

        // The stops fell before the first delivery, between deliveries and after the last.
        assert_eq!(delivered_by.first(), Some(&1));
        assert!(delivered_by.iter().any(|count| (2..7).contains(count)));
        assert_eq!(delivered_by.last(), Some(&7), "{delivered_by:?}");
    }

    /// Ends the certificate flush of the higher epoch while the flush of the lower epoch, started
    /// for the same pass, never completes. The actor must end without handling either report.
    async fn end_higher_epoch_flush(
        mut context: deterministic::Context,
        error: commonware_runtime::Error,
    ) {
        // Open the caches of both epochs.
        let application = Application::<B>::default();
        let node =
            GatedMarshal::start(&mut context, "epoch-flushes", application.clone(), |_| ()).await;
        node.archives.unblock();
        for epoch in 0..2 {
            node.report_missing(epoch, 1).await;
        }
        drive_pending_syncs(&node.flushes, settle(&context)).await;
        let fetched = node.marshal.resolver.fetches().len();
        assert_eq!(fetched, 2);

        // Flushes start in epoch order, so the last one belongs to the higher epoch.
        node.report_missing(1, 2).await;
        node.report_missing(0, 2).await;
        settle(&context).await;
        let higher = node.flushes.lock().pop().unwrap();
        end_sync(higher, error);
        select! {
            result = node.marshal.handle => {
                result.expect("an interrupted flush must stop cleanly");
            },
            _ = context.sleep(Duration::from_secs(1)) => {
                panic!("the stalled flush of the lower epoch hides the result of the higher epoch")
            },
        }
        assert_eq!(node.marshal.resolver.fetches().len(), fetched);
        assert_eq!(application.tip(), None);
    }

    #[rstest]
    #[case::closed(commonware_runtime::Error::Closed)]
    #[case::aborted(commonware_runtime::Error::Aborted)]
    fn test_standard_interrupted_epoch_flush_stops_while_another_stalls(
        #[case] error: commonware_runtime::Error,
    ) {
        deterministic::Runner::timed(Duration::from_secs(30))
            .start(|context| end_higher_epoch_flush(context, error));
    }

    #[test]
    #[should_panic(expected = "failed to sync finalization at (1, 2): write failed")]
    fn test_standard_failed_epoch_flush_panics_while_another_stalls() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| {
            end_higher_epoch_flush(context, commonware_runtime::Error::WriteFailed)
        });
    }

    /// A sync that is interrupted while marshal handles the last message of a pass stops the actor
    /// before it answers a waiting delivery.
    #[test_traced("WARN")]
    fn test_standard_interrupted_sync_precedes_deliveries_of_the_pass() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let application = Application::<B>::default();
            let node = GatedMarshal::start(&mut context, "end-of-pass", application, |_| ()).await;
            let chain = harness::finalized_chain::<StandardHarness, 2>(&node.schemes);

            // Park the flush of a notarization, then the write of block 1.
            node.notarize(&chain[0].1).await;
            settle(&context).await;
            assert_eq!(node.flushes.lock().len(), 2);
            let propose = |(block, finalization): &harness::Finalized<StandardHarness>| {
                let (ack, receipt) = oneshot::channel();
                let round = finalization.round();
                let mailbox = &node.marshal.mailbox;
                assert!(
                    mailbox
                        .proposed(round, block.clone(), Recipients::All, ack)
                        .accepted()
                );
                receipt
            };
            let _one = propose(&chain[0]);
            settle(&context).await;
            assert_eq!(node.flushes.lock().len(), 4);

            // Block 2 shares a file with block 1, so its handler waits for that write. Meanwhile a
            // delivery arrives and the notarization flush is interrupted.
            let _two = propose(&chain[1]);
            settle(&context).await;
            let verdict = node.deliver(&chain[0]);
            let notarization: Vec<_> = node.flushes.lock().drain(..2).collect();
            drop(notarization);
            release_pending_syncs(&node.flushes);
            node.marshal
                .handle
                .await
                .expect("an interrupted flush must stop cleanly");
            assert!(verdict.await.is_err(), "a stopped actor must not answer");
        });
    }

    /// Certificates that a pass buffers can fill the write buffer. The write then waits for the
    /// sync that an earlier pass started, and an interruption of that sync must stop the actor.
    async fn end_sync_under_full_buffer(
        mut context: deterministic::Context,
        archived: bool,
        error: commonware_runtime::Error,
    ) {
        // Size the cache buffer for one certificate. The archive buffer holds a few.
        let node = GatedMarshal::start(
            &mut context,
            "full-buffer",
            Application::<B>::default(),
            |config| config.value_write_buffer = NZUsize!(300),
        )
        .await;
        let chain = harness::finalized_chain::<StandardHarness, 9>(&node.schemes);
        let pending = if archived {
            node.flushes.unblock();
            for (block, _) in &chain {
                node.buffer.insert(block.clone());
            }
            node.report(&chain[0].1).await;
            &node.archives
        } else {
            node.archives.unblock();
            node.notarize(&chain[0].1).await;
            &node.flushes
        };
        settle(&context).await;
        assert!(!pending.lock().is_empty());

        // The next pass writes to the same files while that sync is parked.
        for (_, finalization) in &chain[1..] {
            if archived {
                node.report(finalization).await;
            } else {
                node.notarize(finalization).await;
            }
        }
        settle(&context).await;
        let parked: Vec<_> = pending.lock().drain(..).collect();
        for sync in parked {
            end_sync(sync, error.clone());
        }
        node.marshal
            .handle
            .await
            .expect("an interrupted sync must stop cleanly");
    }

    #[rstest]
    #[case::closed(commonware_runtime::Error::Closed)]
    #[case::aborted(commonware_runtime::Error::Aborted)]
    fn test_standard_interrupted_sync_stops_a_full_write_buffer(
        #[case] error: commonware_runtime::Error,
        #[values(false, true)] archived: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(30))
            .start(|context| end_sync_under_full_buffer(context, archived, error));
    }

    #[rstest]
    #[should_panic(expected = "write failed")]
    fn test_standard_failed_sync_panics_under_a_full_write_buffer(
        #[values(false, true)] archived: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| {
            end_sync_under_full_buffer(context, archived, commonware_runtime::Error::WriteFailed)
        });
    }

    /// A reported finalization with a gap below it requests the missing block once.
    #[test_traced("WARN")]
    fn test_standard_report_requests_a_gap_once() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let application = Application::<B>::default();
            let node = GatedMarshal::start(&mut context, "one-request", application, |_| ()).await;
            node.flushes.unblock();
            node.archives.unblock();
            let chain = harness::finalized_chain::<StandardHarness, 3>(&node.schemes);
            node.buffer.insert(chain[2].0.clone());
            node.report(&chain[2].1).await;
            settle(&context).await;

            let fetches = node.marshal.resolver.fetches();
            assert!(!fetches.is_empty());
            for (index, fetch) in fetches.iter().enumerate() {
                assert!(
                    !fetches[..index]
                        .iter()
                        .any(|earlier| earlier.key == fetch.key),
                    "requested twice: {:?}",
                    fetch.key
                );
            }
        });
    }

    /// Returns whether marshal serves the notarized block of each round to a peer.
    async fn served_notarizations(
        marshal: &harness::Marshal<StandardHarness>,
        rounds: [Round; 3],
    ) -> [bool; 3] {
        let mut served = [false; 3];
        for (round, served) in rounds.into_iter().zip(&mut served) {
            let (response, block) = oneshot::channel();
            let produce = handler::Message::Produce {
                key: handler::Key::Notarized { round },
                response,
            };
            assert!(marshal.resolver.enqueue(produce).accepted());
            *served = block.await.is_ok();
        }
        served
    }

    /// A floor can prune views from the cache while the pass still buffers their notarizations.
    /// The retained ones reach storage and survive a restart.
    #[test_traced("WARN")]
    fn test_standard_prune_of_buffered_notarizations_survives_restart() {
        const PREFIX: &str = "prune-notarizations";
        const REPORTED: [usize; 3] = [5, 12, 15];
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        let ((provider, rounds), checkpoint) = runner.start_and_recover(|mut context| async move {
            let application = Application::<B>::default();
            let node = GatedMarshal::start(&mut context, PREFIX, application, |config| {
                config.view_retention = ViewDelta::new(3)
            })
            .await;
            node.flushes.unblock();
            node.archives.unblock();
            let chain = harness::finalized_chain::<StandardHarness, 18>(&node.schemes);
            for (block, _) in &chain {
                node.buffer.insert(block.clone());
            }
            let mailbox = &node.marshal.mailbox;
            mailbox.set_floor(chain[15].1.clone());
            settle(&context).await;

            // The second floor keeps three views before the first one, at view 16. Sections hold ten
            // views, so report 5 loses its section and report 12 is dropped within one.
            for view in REPORTED {
                node.notarize(&chain[view - 1].1).await;
            }
            mailbox.set_floor(chain[17].1.clone());
            settle(&context).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(18)))
            );
            let rounds = REPORTED.map(|view| chain[view - 1].1.round());
            let served = served_notarizations(&node.marshal, rounds).await;
            assert_eq!(served, [false, false, true]);
            (node.provider, rounds)
        });

        // The buffer is empty now, so only storage can serve the blocks. Storage removes whole
        // sections, so report 12 is readable again.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let (certificates, blocks) =
                <harness::Prunable as harness::Stores<StandardHarness>>::open(&context, PREFIX)
                    .await;
            let marshal = harness::start_actor::<StandardHarness, _, _, _>(
                &context,
                certificates,
                blocks,
                harness::actor_config::<StandardHarness>(PREFIX, provider, NZUsize!(1)),
                Application::<B>::default(),
                None,
            )
            .await;
            let served = served_notarizations(&marshal, rounds).await;
            assert_eq!(served, [false, true, true]);
        });
    }

    /// A prune can follow a report in the same pass, before the report's block is flushed. A stop
    /// before or after that flush leaves a store that delivers the block.
    #[rstest]
    fn test_standard_prune_after_buffered_block_survives_restart(
        #[values(false, true)] flushed: bool,
    ) {
        const PREFIX: &str = "prune-blocks";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        let ((provider, chain), checkpoint) =
            runner.start_and_recover(move |mut context| async move {
                let application = Application::<B>::default();
                let node = GatedMarshal::start(&mut context, PREFIX, application, |_| ()).await;
                node.flushes.unblock();
                let chain = harness::finalized_chain::<StandardHarness, 16>(&node.schemes);
                for (block, _) in &chain {
                    node.buffer.insert(block.clone());
                }
                let mailbox = &node.marshal.mailbox;
                let reach = |height| async move {
                    while mailbox.get_processed().await
                        != Some(Processed::Block(Height::new(height)))
                    {
                        reschedule().await;
                    }
                };
                drive_pending_syncs(&node.archives, async {
                    for (_, finalization) in &chain[..15] {
                        node.report(finalization).await;
                    }
                    reach(15).await;
                    settle(&context).await;
                })
                .await;

                // Sections hold ten heights, so the prune also removes a section.
                node.report(&chain[15].1).await;
                mailbox.prune(Height::new(12));
                settle(&context).await;
                assert!(!node.archives.lock().is_empty());
                if flushed {
                    drive_pending_syncs(&node.archives, reach(16)).await;
                }
                (node.provider, chain)
            });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (certificates, blocks) =
                <harness::Prunable as harness::Stores<StandardHarness>>::open(&context, PREFIX)
                    .await;
            let block = blocks.get(ArchiveID::Index(16)).await.unwrap();
            let certificate = certificates.get(ArchiveID::Index(16)).await.unwrap();
            assert_eq!([block.is_some(), certificate.is_some()], [flushed; 2]);
            let buffer = harness::HeldBlocks::default();
            buffer.insert(chain[15].0.clone());
            let marshal = harness::start_actor::<StandardHarness, _, _, _>(
                &context,
                certificates,
                blocks,
                harness::actor_config::<StandardHarness>(PREFIX, provider, NZUsize!(1)),
                Application::<B>::default(),
                Some(buffer),
            )
            .await;

            // Consensus reports its newest finalization again after a restart.
            let mut mailbox = marshal.mailbox.clone();
            StandardHarness::report_finalization(&mut mailbox, chain[15].1.clone()).await;
            while mailbox.get_processed().await != Some(Processed::Block(Height::new(16))) {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert!(mailbox.get_block(Height::new(9)).await.is_none());
            assert!(mailbox.get_block(Height::new(13)).await.is_some());
            assert!(mailbox.get_finalization(Height::new(16)).await.is_some());
        });
    }

    /// Finalizations that wait together share one certificate flush per epoch, and marshal handles
    /// none of them before every flush completes.
    #[test_traced("WARN")]
    fn test_standard_waiting_finalizations_share_a_flush_per_epoch() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Open both caches, and count the flushes that one report costs. The first report of
            // an epoch also creates its files.
            let node = GatedMarshal::start(
                &mut context,
                "shared-certificates",
                Application::<B>::default(),
                |_| (),
            )
            .await;
            node.archives.unblock();
            let flushes = &node.flushes;
            let mut single = 0;
            for (epoch, view) in [(0, 1), (1, 1), (1, 2)] {
                let before = flushes.starts();
                node.report_missing(epoch, view).await;
                drive_pending_syncs(flushes, settle(&context)).await;
                single = flushes.starts() - before;
            }
            let fetched = node.marshal.resolver.fetches().len();
            assert_eq!(fetched, 3);

            // Queue three reports of each epoch. The last one belongs to epoch 1.
            let before = flushes.starts();
            for view in 3..6 {
                for epoch in 0..2 {
                    node.report_missing(epoch, view).await;
                }
            }
            while flushes.lock().len() < 2 * single {
                reschedule().await;
            }
            assert_eq!(flushes.starts() - before, 2 * single);

            // Handling a report fetches its block. One flush is not enough for any of them.
            for remaining in (1..=2 * single).rev() {
                assert_eq!(node.marshal.resolver.fetches().len(), fetched);
                assert_eq!(flushes.lock().len(), remaining);
                release_next_pending_syncs(flushes, 1);
                settle(&context).await;
            }
            assert_eq!(node.marshal.resolver.fetches().len(), fetched + 6);
        });
    }

    /// Notarizations that wait together share one flush. With one flush each, a pass over a slow
    /// validator's mailbox would take longer the further it falls behind.
    #[test_traced("WARN")]
    fn test_standard_waiting_notarizations_share_a_flush() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Compare the cost of one report with that of five that wait together. The first
            // report also creates the files.
            let node = GatedMarshal::start(
                &mut context,
                "shared-notarizations",
                Application::<B>::default(),
                |_| (),
            )
            .await;
            let chain = harness::finalized_chain::<StandardHarness, 7>(&node.schemes);
            let mut costs = Vec::new();
            for waiting in [&chain[..1], &chain[1..2], &chain[2..]] {
                let before = node.flushes.starts();
                for (_, finalization) in waiting {
                    node.notarize(finalization).await;
                }
                drive_pending_syncs(&node.flushes, settle(&context)).await;
                costs.push(node.flushes.starts() - before);
            }
            assert!(costs[1] > 0);
            assert_eq!(costs[1], costs[2]);
        });
    }

    /// A stale floor whose block is gone waits for no peer when a report ahead of it in the same
    /// pass completes the stored blocks above it.
    #[test_traced("WARN")]
    fn test_standard_stale_floor_finds_repairs_of_waiting_reports() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Start above block 9 and verify blocks 11 and 12, so only the cache holds them.
            const PREFIX: &str = "stale-floor-pass";
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let chain = harness::finalized_chain::<StandardHarness, 12>(&schemes);
            let (certificates, blocks) =
                <harness::Prunable as harness::Stores<StandardHarness>>::open(&context, PREFIX)
                    .await;
            let application = Application::<B>::default();
            let marshal = harness::start_actor::<StandardHarness, _, _, _>(
                &context,
                certificates,
                blocks,
                Config {
                    start: Start::Anchor(chain[9].0.clone()),
                    ..harness::actor_config::<StandardHarness>(
                        PREFIX,
                        ConstantProvider::new(schemes[0].clone()),
                        NZUsize!(1),
                    )
                },
                application.clone(),
                None,
            )
            .await;
            let mut mailbox = marshal.mailbox.clone();
            for (block, finalization) in &chain[10..] {
                assert!(mailbox.verified(finalization.round(), block.clone()).await);
            }

            // Queue the report for block 12 ahead of a floor at block 9.
            StandardHarness::report_finalization(&mut mailbox, chain[11].1.clone()).await;
            mailbox.set_floor(chain[8].1.clone());
            while !application.blocks().contains_key(&Height::new(12)) {
                reschedule().await;
            }
        });
    }

    /// Verifies a block below a round that consensus then finalizes, and returns a `kind`
    /// wrapper's certification of that block, requested after the finalization report prunes
    /// the block's gate.
    ///
    /// The block is an ancestor of the finalized block, or with `fork` a block at a later view
    /// on a branch the finalization did not choose.
    fn certify_below_finalized_round(kind: WrapperKind, fork: bool) -> bool {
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
            let setup = StandardHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let reporter = setup.application;

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new(),
                marshal.clone(),
            );

            // genesis <- parent(v1) <- a(v5) <- c(v10). The target is a itself, or with `fork`
            // a sibling of a at view 6.
            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent = B::new::<Sha256>(
                Ctx {
                    round: parent_round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let parent_digest = parent.digest();
            assert!(marshal.verified(parent_round, ready(parent)).await);

            let (target_view, target_timestamp) = if fork { (6, 350) } else { (5, 200) };
            let target_round = Round::new(Epoch::zero(), View::new(target_view));
            let target_ctx = Ctx {
                round: target_round,
                leader: me.clone(),
                parent: (View::new(1), parent_digest),
            };
            let target = B::new::<Sha256>(
                target_ctx.clone(),
                parent_digest,
                Height::new(2),
                target_timestamp,
            );
            let target_digest = target.digest();
            assert!(marshal.verified(target_round, ready(target.clone())).await);

            // The finalized chain runs through block a at view 5.
            let a_round = Round::new(Epoch::zero(), View::new(5));
            let (a_digest, a_block) = if fork {
                let a = B::new::<Sha256>(
                    Ctx {
                        round: a_round,
                        leader: me.clone(),
                        parent: (View::new(1), parent_digest),
                    },
                    parent_digest,
                    Height::new(2),
                    200,
                );
                (a.digest(), a)
            } else {
                (target_digest, target.clone())
            };
            assert!(marshal.verified(a_round, ready(a_block)).await);
            let c_round = Round::new(Epoch::zero(), View::new(10));
            let c = B::new::<Sha256>(
                Ctx {
                    round: c_round,
                    leader: me.clone(),
                    parent: (View::new(5), a_digest),
                },
                a_digest,
                Height::new(3),
                300,
            );
            let c_digest = c.digest();
            assert!(marshal.verified(c_round, ready(c)).await);

            // Verification stages the certification gate for the target.
            assert!(
                wrapper
                    .verify(
                        target_ctx,
                        target_digest,
                        History::anchored([genesis.digest(), parent_digest])
                    )
                    .await
                    .unwrap()
            );

            // Consensus reports the finalization of c to the wrapper, which prunes the target's
            // gate and forwards the report to marshal.
            let finalization = StandardHarness::make_finalization(
                Proposal::new(c_round, View::new(5), c_digest),
                &schemes,
                QUORUM,
            );
            wrapper.report(Activity::Finalization(finalization));
            assert!(
                wrapper.gates().take(target_round, target_digest).is_none(),
                "{kind:?}: the finalization report must prune the gate at or below its round"
            );

            // Certification after the prune finds no gate, once marshal has finalized c.
            while reporter.tip() != Some((Height::new(3), c_digest)) {
                reschedule().await;
            }
            wrapper
                .certify(
                    target_round,
                    target_digest,
                    History::anchored([genesis.digest(), parent_digest]),
                )
                .await
                .expect("certify result")
        })
    }

    /// A finalization report prunes the wrapper's certification gates at or below the finalized
    /// round. Certifying an ancestor of the finalized block afterwards finds no gate and must
    /// still resolve true by recovering and persisting the block.
    #[test_traced("INFO")]
    fn test_inline_certify_ancestor_below_finalized_round_after_prune() {
        assert!(
            certify_below_finalized_round(WrapperKind::Inline, false),
            "certify of an ancestor below the finalized round must still resolve true"
        );
    }

    /// A finalization report prunes the wrapper's certification gates at or below the finalized
    /// round. Certifying an ancestor of the finalized block afterwards finds no gate and must
    /// still resolve true by verifying the block against its embedded context.
    #[test_traced("INFO")]
    fn test_deferred_certify_ancestor_below_finalized_round_after_prune() {
        assert!(
            certify_below_finalized_round(WrapperKind::Deferred, false),
            "certify of an ancestor below the finalized round must still resolve true"
        );
    }

    /// A block on a branch the finalization did not choose stays available locally, so
    /// certifying it after the finalization report prunes its gate still resolves true.
    #[test_traced("INFO")]
    fn test_inline_certify_fork_below_finalized_round_after_prune() {
        assert!(certify_below_finalized_round(WrapperKind::Inline, true));
    }

    /// A block on a branch the finalization did not choose stays available locally, so
    /// certifying it after the finalization report prunes its gate still resolves true.
    #[test_traced("INFO")]
    fn test_deferred_certify_fork_below_finalized_round_after_prune() {
        assert!(certify_below_finalized_round(WrapperKind::Deferred, true));
    }

    /// Stages a proposal, which also registers its certification gate, at view 5 of epoch 0
    /// and at `notarized`, has a `kind` wrapper report a notarization at `notarized`, and
    /// returns whether the proposal and gate at view 5 of epoch 0 remain.
    ///
    /// The wrapper takes the notarization as the activity of an engine, or with `certificate`
    /// as a certificate alone.
    fn epoch_zero_entries_remain(kind: WrapperKind, notarized: Round, certificate: bool) -> bool {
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
            let setup = StandardHarness::setup_validator(
                context.child("validator"),
                &mut oracle,
                participants[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new(),
                setup.mailbox,
            );

            let earlier_round = Round::new(Epoch::zero(), View::new(5));
            let earlier = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let earlier_digest = earlier.digest();
            stage_block(&context, wrapper.gates(), earlier_round, earlier).await;
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(2), 200);
            let digest = block.digest();
            stage_block(&context, wrapper.gates(), notarized, block).await;

            let notarization = StandardHarness::make_notarization(
                Proposal::new(notarized, View::zero(), digest),
                &schemes,
                QUORUM,
            );
            if certificate {
                wrapper.report_certificate(CertificateActivity::Notarization(notarization));
            } else {
                wrapper.report(Activity::Notarization(notarization));
            }

            // Certification of the notarized round follows its notarization, so the report
            // must keep both of its entries.
            let gates = wrapper.gates();
            assert!(
                gates.take(notarized, digest).is_some(),
                "{kind:?}: the notarized round must keep its gate"
            );
            assert!(
                gates.take_staged(notarized, digest).is_some(),
                "{kind:?}: the notarized round must keep its proposal"
            );
            let gate = gates.take(earlier_round, earlier_digest).is_some();
            let staged = gates.take_staged(earlier_round, earlier_digest).is_some();
            assert_eq!(
                gate, staged,
                "{kind:?}: a report must keep or release a round's gate and proposal together"
            );
            gate
        })
    }

    /// An activity of a later epoch shows that the engine of every earlier epoch was retired,
    /// so reporting it releases the gates and proposals of earlier epochs without waiting for
    /// a finalization.
    #[test_traced("WARN")]
    fn test_inline_later_epoch_activity_releases_earlier_epoch() {
        let notarized = Round::new(Epoch::new(1), View::new(1));
        assert!(!epoch_zero_entries_remain(
            WrapperKind::Inline,
            notarized,
            false
        ));
    }

    /// An activity of a later epoch shows that the engine of every earlier epoch was retired,
    /// so reporting it releases the gates and proposals of earlier epochs without waiting for
    /// a finalization.
    #[test_traced("WARN")]
    fn test_deferred_later_epoch_activity_releases_earlier_epoch() {
        let notarized = Round::new(Epoch::new(1), View::new(1));
        assert!(!epoch_zero_entries_remain(
            WrapperKind::Deferred,
            notarized,
            false
        ));
    }

    /// Within an epoch only a finalization prunes, so a notarization at a later view keeps
    /// the gates and proposals of earlier views.
    #[test_traced("WARN")]
    fn test_inline_same_epoch_activity_keeps_gates() {
        let notarized = Round::new(Epoch::zero(), View::new(7));
        assert!(epoch_zero_entries_remain(
            WrapperKind::Inline,
            notarized,
            false
        ));
    }

    /// Within an epoch only a finalization prunes, so a notarization at a later view keeps
    /// the gates and proposals of earlier views.
    #[test_traced("WARN")]
    fn test_deferred_same_epoch_activity_keeps_gates() {
        let notarized = Round::new(Epoch::zero(), View::new(7));
        assert!(epoch_zero_entries_remain(
            WrapperKind::Deferred,
            notarized,
            false
        ));
    }

    /// A certificate reported alone releases what the same certificate releases as the activity
    /// of an engine: every earlier epoch, and nothing within its own epoch.
    #[test_traced("WARN")]
    fn test_standard_certificate_report_releases_earlier_epoch_only() {
        for kind in wrapper_kinds() {
            let later_epoch = Round::new(Epoch::new(1), View::new(1));
            assert!(!epoch_zero_entries_remain(kind, later_epoch, true));
            let same_epoch = Round::new(Epoch::zero(), View::new(7));
            assert!(epoch_zero_entries_remain(kind, same_epoch, true));
        }
    }

    #[test_traced("WARN")]
    fn test_standard_certify_first_block_fetches_genesis_parent() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();

                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let marshal = setup.mailbox;

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                let round = Round::new(Epoch::zero(), View::new(1));
                let block_context = Ctx {
                    round,
                    leader: me,
                    parent: (View::zero(), genesis.digest()),
                };
                let block =
                    B::new::<Sha256>(block_context.clone(), genesis.digest(), Height::new(1), 100);
                let digest = block.digest();
                assert!(marshal.verified(round, ready(block)).await);

                context.sleep(Duration::from_millis(10)).await;

                let verify_result = wrapper
                    .verify(block_context, digest, History::anchored([genesis.digest()]))
                    .await
                    .expect("verify result missing");
                assert!(
                    verify_result,
                    "{kind:?}: height-1 block should verify with genesis as parent"
                );

                let certify_result = wrapper
                    .certify(round, digest, History::anchored([genesis.digest()]))
                    .await
                    .expect("certify result missing");
                assert!(
                    certify_result,
                    "{kind:?}: height-1 block should certify with genesis as parent"
                );
            });
        }
    }

    /// Switching wrappers at an epoch boundary finalizes and delivers the chain across it.
    ///
    /// The old wrapper handles epoch 0 and the new wrapper handles epoch 1 over the same Marshal.
    /// Application-invalid proposals at the last height of epoch 0 and the first height of epoch 1
    /// are rejected before valid proposals at the same heights continue the chain.
    #[test_traced("WARN")]
    fn test_standard_switch_wrapper_at_epoch_boundary() {
        const INVALID: u64 = u64::MAX;
        for (old, new) in [
            (WrapperKind::Inline, WrapperKind::Deferred),
            (WrapperKind::Deferred, WrapperKind::Inline),
        ] {
            let runner = deterministic::Runner::timed(Duration::from_secs(60));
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let setup = StandardHarness::setup_validator(
                    context.child("validator"),
                    &mut oracle,
                    participants[0].clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let app = setup.application;
                let mut marshal = setup.mailbox;
                let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
                let tip = epocher.last(Epoch::new(1)).unwrap();
                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let mut parent = (View::zero(), genesis.digest());
                let mut chain = vec![genesis.digest()];
                for (epoch, kind) in [(Epoch::zero(), old), (Epoch::new(1), new)] {
                    let mut wrapper = Wrapper::new(
                        kind,
                        context.child("wrapper").with_attribute("epoch", epoch.get()),
                        MockVerifyingApp::new().with_reject(|block: &B| block.timestamp == INVALID),
                        marshal.clone(),
                    );
                    let first = epocher.first(epoch).unwrap().max(Height::new(1));
                    let last = epocher.last(epoch).unwrap();
                    let invalid_height = if epoch.is_zero() { last } else { first };
                    let mut rejected = 0;

                    // Each epoch starts at view 1, with genesis or the preceding boundary block
                    // as its view-0 parent.
                    let mut view = View::zero();
                    parent.0 = View::zero();
                    for height in (first.get()..=last.get()).map(Height::new) {
                        view = view.next();

                        // The Byzantine proposal has the correct context but fails application
                        // verification: Inline rejects before notarization, Deferred at certification.
                        if height == invalid_height {
                            let round = Round::new(epoch, view);
                            let block_context = Ctx {
                                round,
                                leader: participants[1].clone(),
                                parent,
                            };
                            let block =
                                B::new::<Sha256>(block_context.clone(), parent.1, height, INVALID);
                            let digest = block.digest();
                            assert!(marshal.verified(round, ready(block)).await);
                            assert_eq!(
                                wrapper
                                    .verify(block_context, digest, History::anchored([parent.1]))
                                    .await
                                    .expect("verify result missing"),
                                kind == WrapperKind::Deferred,
                                "{kind:?}: unexpected verification verdict for Byzantine block at {round}"
                            );
                            if kind == WrapperKind::Deferred {
                                let notarization = StandardHarness::make_notarization(
                                    Proposal {
                                        round,
                                        parent: parent.0,
                                        payload: digest,
                                    },
                                    &schemes,
                                    QUORUM,
                                );
                                StandardHarness::report_notarization(&mut marshal, notarization)
                                    .await;
                                assert!(
                                    !wrapper
                                        .certify(round, digest, History::anchored([parent.1]))
                                        .await
                                        .expect("certify result missing"),
                                    "{kind:?}: Byzantine block at {round} should not certify"
                                );
                            }
                            rejected += 1;
                            view = view.next();
                        }

                        // The honest proposal builds on the last valid block, skipping any
                        // Byzantine view.
                        let round = Round::new(epoch, view);
                        let block_context = Ctx {
                            round,
                            leader: participants[0].clone(),
                            parent,
                        };
                        let block =
                            B::new::<Sha256>(block_context.clone(), parent.1, height, height.get());
                        let digest = block.digest();
                        assert!(marshal.verified(round, ready(block)).await);
                        assert!(
                            wrapper
                                .verify(block_context, digest, History::anchored([parent.1]))
                                .await
                                .expect("verify result missing"),
                            "{kind:?}: block at {round} should verify"
                        );
                        assert!(
                            wrapper
                                .certify(round, digest, History::anchored([parent.1]))
                                .await
                                .expect("certify result missing"),
                            "{kind:?}: block at {round} should certify"
                        );
                        let finalization = StandardHarness::make_finalization(
                            Proposal {
                                round,
                                parent: parent.0,
                                payload: digest,
                            },
                            &schemes,
                            QUORUM,
                        );
                        StandardHarness::report_finalization(&mut marshal, finalization).await;
                        parent = (view, digest);
                        chain.push(digest);
                    }
                    assert_eq!(
                        rejected, 1,
                        "{kind:?}: epoch {epoch} should reject one Byzantine proposal"
                    );
                }

                // The application contains the complete valid chain, including genesis.
                while !app.blocks().contains_key(&tip) {
                    context.sleep(Duration::from_millis(50)).await;
                }
                let delivered: Vec<_> = app.blocks().values().map(|block| block.digest()).collect();
                assert_eq!(delivered, chain, "{old:?} -> {new:?}");
            });
        }
    }

    #[test_traced("WARN")]
    fn test_standard_verify_missing_candidate_waits_without_fetching() {
        for kind in wrapper_kinds() {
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
                let me = participants[0].clone();

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let (marshal, buffer, resolver, _actor_handle) = start_standard_actor(
                    context.child("validator"),
                    &format!("missing-candidate-{kind:?}"),
                    ConstantProvider::new(schemes[0].clone()),
                    Application::<B>::manual_ack(),
                    Some(RecordingBuffer::default()),
                    Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
                )
                .await;
                let buffer = buffer.expect("buffer was provided");
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                let round = Round::new(Epoch::zero(), View::new(1));
                let consensus_context = Ctx {
                    round,
                    leader: me,
                    parent: (View::zero(), genesis.digest()),
                };
                let missing = Sha256::hash(&[b"missing candidate"]);
                let mut verify = wrapper.verify(
                    consensus_context,
                    missing,
                    History::anchored([genesis.digest()]),
                );

                context.sleep(Duration::from_millis(50)).await;
                assert!(
                    buffer.commitment_subscription_count() > 0,
                    "{kind:?}: unavailable candidate verification must register a local wait"
                );
                assert!(
                    resolver.fetches().is_empty(),
                    "{kind:?}: unavailable candidate verification must not fetch from peers"
                );
                assert!(
                    matches!(
                        verify.try_recv(),
                        Err(commonware_utils::channel::oneshot::error::TryRecvError::Empty)
                    ),
                    "{kind:?}: unavailable candidate verification must remain pending"
                );

                drop(verify);
                context.sleep(Duration::from_millis(10)).await;
                assert!(
                    resolver.fetches().is_empty(),
                    "{kind:?}: canceling a missing candidate wait must not fetch from peers"
                );
            });
        }
    }

    /// Certification fetches and persists a candidate when marshal has neither its verification
    /// gate nor a stored body. Simplex can recover a notarized candidate in that state after an
    /// unclean shutdown.
    #[test_traced("WARN")]
    fn test_standard_certify_missing_candidate_fetches_by_commitment() {
        for kind in wrapper_kinds() {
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
                let me = participants[0].clone();

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let (marshal, buffer, resolver, _actor_handle) = start_standard_actor(
                    context.child("validator"),
                    &format!("missing-certify-candidate-{kind:?}"),
                    VerifierProvider::new(schemes[0].clone()),
                    Application::<B>::manual_ack(),
                    Some(RecordingBuffer::default()),
                    Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
                )
                .await;
                let buffer = buffer.expect("buffer was provided");
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                // Marshal has no gate or stored body for the candidate, and the resolver serves the
                // body to the first fetch.
                let round = Round::new(Epoch::zero(), View::new(1));
                let block_context = Ctx {
                    round,
                    leader: me,
                    parent: (View::zero(), genesis.digest()),
                };
                let block = B::new::<Sha256>(block_context, genesis.digest(), Height::new(1), 100);
                let digest = block.digest();
                resolver.respond_to_next_fetch(block.encode());
                let certify = wrapper.certify(round, digest, History::anchored([genesis.digest()]));

                // Certification fetches the exact commitment, also waits for it locally, and
                // succeeds on the delivered body.
                let result = certify.await.expect("certify result missing");
                assert!(
                    result,
                    "{kind:?}: fetched notarized candidate should certify"
                );
                assert!(
                    resolver.wait_for_delivery_response().await,
                    "{kind:?}: block delivery must validate"
                );
                assert!(
                    resolver.subscriptions(digest) > 0,
                    "{kind:?}: certify must fetch the candidate commitment"
                );
                assert!(
                    buffer.commitment_subscription_count() > 0,
                    "{kind:?}: unavailable candidate certification must register a local wait"
                );
            });
        }
    }

    struct CertificationCase {
        wrapper: Wrapper,
        marshal: Mailbox<S, Standard<B>>,
        buffer: RecordingBuffer,
        resolver: RecordingResolver,
        block_context: Ctx,
        block: B,
    }

    async fn certification_case(
        context: &mut Runtime,
        kind: WrapperKind,
        partition_prefix: String,
    ) -> CertificationCase {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
        let me = participants[0].clone();

        let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
        let (marshal, buffer, resolver, _) = start_standard_actor(
            context.child("validator"),
            &partition_prefix,
            ConstantProvider::new(schemes[0].clone()),
            Application::<B>::manual_ack(),
            Some(RecordingBuffer::default()),
            Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
        )
        .await;
        let buffer = buffer.expect("buffer was provided");
        let wrapper = Wrapper::new(
            kind,
            context.child("wrapper"),
            MockVerifyingApp::new(),
            marshal.clone(),
        );

        let round = Round::new(Epoch::zero(), View::new(1));
        let block_context = Ctx {
            round,
            leader: me,
            parent: (View::zero(), genesis.digest()),
        };
        let block = B::new::<Sha256>(block_context.clone(), genesis.digest(), Height::new(1), 100);

        CertificationCase {
            wrapper,
            marshal,
            buffer,
            resolver,
            block_context,
            block,
        }
    }

    /// Certification fetches a candidate that a pending verification waits for locally,
    /// and both complete when its exact body arrives.
    #[test_traced("WARN")]
    fn test_standard_certify_fetches_pending_verification_candidate() {
        for kind in wrapper_kinds() {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let mut case = certification_case(
                    &mut context,
                    kind,
                    format!("certify-fetches-pending-{kind:?}"),
                )
                .await;
                let round = case.block_context.round;
                let digest = case.block.digest();

                // Verification waits for the candidate locally, and the resolver holds its body for
                // the first fetch.
                case.resolver.respond_to_next_fetch(case.block.encode());
                let block_context = case.block_context.clone();
                let commitments: Arc<[D]> = Arc::from([block_context.parent.1]);
                let verify_rx = case.wrapper.verify(
                    block_context,
                    digest,
                    History::anchored(commitments.clone()),
                );

                // The mailbox barrier follows verification's local wait.
                case.marshal.get_processed().await;
                assert!(
                    case.resolver.fetches().is_empty(),
                    "{kind:?}: verification must wait for the candidate without fetching it"
                );

                // Certification fetches the exact candidate, and its delivery completes both the
                // verification gate and certification.
                let certify_rx =
                    case.wrapper
                        .certify(round, digest, History::anchored(commitments));
                assert!(case.wrapper.gates().take(round, digest).is_none());
                select! {
                    result = verify_rx => {
                        assert!(
                            result.expect("verify resolves"),
                            "{kind:?}: verify should accept the fetched block"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!(
                            "{kind:?}: verify must resolve once certification fetches the candidate"
                        );
                    },
                }
                select! {
                    result = certify_rx => {
                        assert!(
                            result.expect("certify resolves"),
                            "{kind:?}: certification must accept the fetched candidate"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("{kind:?}: certify must resolve once it fetches the candidate");
                    },
                }
                assert!(
                    case.resolver.subscriptions(digest) > 0,
                    "{kind:?}: certification must fetch the exact candidate"
                );
            });
        }
    }

    /// Pending verification owns an acquired body across buffer eviction while
    /// certification waits for the same verification gate.
    #[test_traced("WARN")]
    fn test_standard_certify_retains_transient_buffer_hit_through_eviction() {
        for kind in wrapper_kinds() {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let mut case = certification_case(
                    &mut context,
                    kind,
                    format!("certify-transient-buffer-{kind:?}"),
                )
                .await;
                let round = case.block_context.round;
                let digest = case.block.digest();
                case.buffer.insert_transient(case.block.clone());

                // The next lookup returns ownership while removing the buffer entry, modeling
                // same-peer cache pressure.
                let block_context = case.block_context.clone();
                let verify_rx = case.wrapper.verify(
                    block_context,
                    digest,
                    History::anchored([case.block_context.parent.1]),
                );
                let certify_rx = case.wrapper.certify(
                    round,
                    digest,
                    History::anchored([case.block_context.parent.1]),
                );

                // The mailbox barrier follows acquisition of the transient body.
                case.marshal.get_processed().await;
                assert!(
                    !case.buffer.contains(digest),
                    "{kind:?}: the buffered block must be evicted before verification completes"
                );

                select! {
                    result = verify_rx => {
                        assert!(
                            result.expect("verify resolves"),
                            "{kind:?}: verify should retain and accept the transient block"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!(
                            "{kind:?}: verify must survive transient buffer eviction"
                        );
                    },
                }
                select! {
                    result = certify_rx => {
                        assert!(
                            result.expect("certify resolves"),
                            "{kind:?}: certify should succeed via the shared verification gate"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(5)) => {
                        panic!("{kind:?}: certify must survive transient buffer eviction");
                    },
                }
            });
        }
    }

    /// Regression: if consensus drops the optimistic verify receiver before the
    /// block arrives, the registered deferred task can close. Certification must
    /// not return that stale receiver as its final result; it should recover the
    /// notarized block and certify through the embedded-context path.
    #[test_traced("WARN")]
    fn test_standard_deferred_certify_falls_back_after_canceled_verify() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let (marshal, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "deferred-certify-canceled-verify",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
            let mut wrapper = Wrapper::new(
                WrapperKind::Deferred,
                context.child("wrapper"),
                mock_app,
                marshal.clone(),
            );

            let round = Round::new(Epoch::zero(), View::new(1));
            let block_context = Ctx {
                round,
                leader: me,
                parent: (View::zero(), genesis.digest()),
            };
            let block =
                B::new::<Sha256>(block_context.clone(), genesis.digest(), Height::new(1), 100);
            let digest = block.digest();

            let verify_rx =
                wrapper.verify(block_context, digest, History::anchored([genesis.digest()]));
            drop(verify_rx);
            context.sleep(Duration::from_millis(10)).await;

            resolver.respond_to_next_fetch(block.encode());
            let certify_rx = wrapper.certify(round, digest, History::anchored([genesis.digest()]));

            select! {
                result = certify_rx => {
                    assert!(
                        result.expect("certify result missing"),
                        "certify should recover after canceled optimistic verify"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("certify should recover after canceled optimistic verify");
                },
            }
            assert!(
                resolver.wait_for_delivery_response().await,
                "block delivery must validate"
            );
            assert!(
                resolver.subscriptions(digest) > 0,
                "certify must recover by fetching the candidate commitment"
            );
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5718.
    ///
    /// A replayed vote on genesis lets the descendant detect a misplaced anchor. A
    /// parent-only suffix instead needs the missing body. Finalization retires each
    /// verification gate at its own round, so only the suffix keeps the request alive
    /// after the first gate retires.
    #[rstest]
    #[test_traced("WARN")]
    fn issue_5718_regression(#[values(true, false)] anchored: bool) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (marshal, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "issue-5718",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // Each block names its parent's view and digest in its context and its parent's
            // digest in its parent field.
            let block = |view, parent: (u64, D), height, timestamp| {
                let round = Round::new(Epoch::zero(), View::new(view));
                let block = B::new::<Sha256>(
                    Ctx {
                        round,
                        leader: participants[1].clone(),
                        parent: (View::new(parent.0), parent.1),
                    },
                    parent.1,
                    Height::new(height),
                    timestamp,
                );
                (round, block)
            };

            // The leader of views 1 to 3 sent its first block to this validator alone, and the
            // validator lost it in a crash after voting for it. The second block follows the
            // first and claims a height far above it, and the third block follows the second.
            let (_, lost) = block(1, (0, genesis.digest()), 1, 100);
            let (parent_round, parent) = block(2, (1, lost.digest()), 15, 200);
            let (round, candidate) = block(3, (2, parent.digest()), 16, 300);
            assert!(marshal.verified(parent_round, ready(parent.clone())).await);
            assert!(marshal.verified(round, ready(candidate.clone())).await);

            // The validator votes for both blocks it holds, with an application that reads a
            // block's ancestry from genesis.
            let application = WalkingVerifyingApp::<B, S>::default();
            let mut deferred = Deferred::new(
                context.child("deferred"),
                application.clone(),
                marshal.clone(),
                FixedEpocher::new(BLOCKS_PER_EPOCH),
            );
            let gates = deferred.gates().clone();
            let histories = if anchored {
                [
                    History::anchored([genesis.digest(), lost.digest()]),
                    History::anchored([genesis.digest(), lost.digest(), parent.digest()]),
                ]
            } else {
                [
                    History::suffix([lost.digest()]),
                    History::suffix([parent.digest()]),
                ]
            };
            for (block, history) in [&parent, &candidate].into_iter().zip(histories) {
                let vote = deferred.verify(block.context.clone(), block.digest(), history);
                assert!(
                    vote.await.expect("verify must answer"),
                    "a block that follows its context's parent must get the vote"
                );
            }

            // A replayed vote on genesis anchors the history. The unchecked height puts
            // genesis at height 13, so the walk fails there. With only a suffix the walk
            // has to join the parent's wait for the lost body.
            let active = |resolver: &RecordingResolver| {
                let mut active: Vec<_> = resolver
                    .active_fetches()
                    .into_iter()
                    .map(|fetch| (fetch.key, fetch.subscriber))
                    .collect();
                active.sort();
                active
            };
            let lost_request = (
                handler::Key::Block(lost.digest()),
                handler::Annotation::Subscription,
            );
            while active(&resolver).is_empty() {
                reschedule().await;
            }
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(active(&resolver), [lost_request]);
            assert!(application.blocks.lock().is_empty());
            assert_eq!(
                *application.error.lock(),
                anchored.then_some(crate::simplex::marshal::blocks::Error::InvalidHeight)
            );

            // Reports a finalization through the wrapper. The wrapper discards the gates at or
            // below its round and forwards the finalization to marshal. Marshal then processes
            // the block and takes the turns in which it drops callers that went away.
            let mut finalize = async |block: &B, round: Round, parent: View| {
                assert!(marshal.verified(round, ready(block.clone())).await);
                let finalization = StandardHarness::make_finalization(
                    Proposal::new(round, parent, block.digest()),
                    &schemes,
                    QUORUM,
                );
                assert!(
                    deferred
                        .report(Activity::Finalization(finalization))
                        .accepted()
                );
                while marshal.get_processed().await != Some(Processed::Block(block.height())) {
                    reschedule().await;
                }
                context.sleep(Duration::from_millis(100)).await;
                prune_canceled(&marshal).await;
            };

            // Only the suffix still needs the lost block after the parent's gate retires.
            let (_, winner) = block(2, (0, genesis.digest()), 1, 150);
            finalize(&winner, parent_round, View::zero()).await;
            assert!(gates.take(parent_round, parent.digest()).is_none());
            assert_eq!(
                active(&resolver),
                if anchored {
                    Vec::new()
                } else {
                    vec![lost_request]
                }
            );

            // A block built on the winner finalizes in view 4. The candidate was proposed in
            // view 3, so it can never be finalized. The wrapper discards its gate, and the
            // request ends with the read that waited on it.
            let (finalized_round, finalized) = block(4, (2, winner.digest()), 2, 400);
            finalize(&finalized, finalized_round, parent_round.view()).await;
            assert!(gates.take(round, candidate.digest()).is_none());
            assert_eq!(
                active(&resolver),
                [],
                "the request must end once no gate waits on the lost block"
            );
        });
    }

    /// A proposal's application reads the branch selected by the history its request carries,
    /// ending at the parent's height. The range requests the commitments the history supplies
    /// together. A walk from the parent alone would learn the lower one only from the body of
    /// the higher.
    #[test_traced("WARN")]
    fn test_inline_propose_reads_ancestry_through_its_history() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (marshal, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "inline-propose-history",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // Three blocks follow genesis. The validator holds only the last, the parent of its
            // proposal.
            let block = |view, parent: (u64, D), height, timestamp| {
                let round = Round::new(Epoch::zero(), View::new(view));
                let block = B::new::<Sha256>(
                    Ctx {
                        round,
                        leader: participants[1].clone(),
                        parent: (View::new(parent.0), parent.1),
                    },
                    parent.1,
                    Height::new(height),
                    timestamp,
                );
                (round, block)
            };
            let (_, one) = block(1, (0, genesis.digest()), 1, 100);
            let (_, two) = block(2, (1, one.digest()), 2, 200);
            let (parent_round, parent) = block(3, (2, two.digest()), 3, 300);
            assert!(marshal.verified(parent_round, ready(parent.clone())).await);

            // Propose on the parent with a history that names all three blocks, through an
            // application that reads the branch from genesis.
            let application = WalkingVerifyingApp::<B, S>::default();
            let mut inline = Inline::new(
                context.child("inline"),
                application.clone(),
                marshal,
                FixedEpocher::new(BLOCKS_PER_EPOCH),
            );
            let proposal = inline.propose(
                Ctx {
                    round: Round::new(Epoch::zero(), View::new(4)),
                    leader: participants[0].clone(),
                    parent: (parent_round.view(), parent.digest()),
                },
                History::suffix([one.digest(), two.digest(), parent.digest()]),
            );

            // The read requests both missing blocks before either arrives.
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(resolver.active_fetches().len(), 2);
            for block in [&one, &two] {
                assert!(
                    resolver.active_subscription(block.digest()).is_some(),
                    "the read must request every commitment the history supplies"
                );
            }

            // Once both arrive, the application reads the branch through the parent and builds
            // nothing, so the proposal is declined.
            for block in [&one, &two] {
                let fetch = resolver.active_subscription(block.digest()).unwrap();
                deliver_acquisition_test_block(&resolver, fetch, block).await;
            }
            assert!(proposal.await.is_err());
            assert_eq!(
                *application.blocks.lock(),
                [
                    genesis.digest(),
                    one.digest(),
                    two.digest(),
                    parent.digest()
                ]
            );
        });
    }

    /// A child that claims a height beyond its parent's makes verification fetch the parent by its
    /// exact commitment. The height gap then fails inline verification or deferred certification.
    #[test_traced("WARN")]
    fn test_standard_verify_height_lie_parent_fetch_uses_commitment() {
        for kind in wrapper_kinds() {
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
                let me = participants[0].clone();

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let (marshal, _buffer, resolver, _actor_handle) = start_standard_actor(
                    context.child("validator"),
                    &format!("height-lie-{kind:?}"),
                    ConstantProvider::new(schemes[0].clone()),
                    Application::<B>::manual_ack(),
                    Some(RecordingBuffer::default()),
                    Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
                )
                .await;
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                // The stored child names a missing parent at height 1 but claims height 3.
                let parent_round = Round::new(Epoch::zero(), View::new(1));
                let parent_context = Ctx {
                    round: parent_round,
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let parent =
                    B::new::<Sha256>(parent_context, genesis.digest(), Height::new(1), 100);
                let parent_digest = parent.digest();
                let child_round = Round::new(Epoch::zero(), View::new(2));
                let child_context = Ctx {
                    round: child_round,
                    leader: me,
                    parent: (View::new(1), parent_digest),
                };
                let child =
                    B::new::<Sha256>(child_context.clone(), parent_digest, Height::new(3), 200);
                let child_digest = child.digest();
                assert!(marshal.verified(child_round, ready(child)).await);

                // Verification requests only the parent's exact commitment, never a height derived
                // from the child's claim.
                let verify = wrapper.verify(
                    child_context,
                    child_digest,
                    History::anchored([genesis.digest(), parent_digest]),
                );
                wait_until(
                    &context,
                    Duration::from_secs(5),
                    "exact parent commitment fetch",
                    || resolver.subscriptions(parent_digest) > 0,
                )
                .await;
                assert!(
                    resolver.fetches().iter().all(|fetch| {
                        fetch.key == handler::Key::Block(parent_digest)
                            && fetch.subscriber == handler::Annotation::Subscription
                    }),
                    "{kind:?}: malicious child height must not select a different parent"
                );

                // Once the parent arrives, the height gap fails inline verification, or deferred
                // certification after optimistic verification passes.
                assert!(marshal.verified(parent_round, ready(parent)).await);
                let verify_result = verify.await.expect("verify result missing");
                if kind == WrapperKind::Inline {
                    assert!(
                        !verify_result,
                        "inline verify should reject non-contiguous ancestry"
                    );
                } else {
                    assert!(
                        verify_result,
                        "deferred verify should optimistically pass pre-checks"
                    );
                    let certify = wrapper.certify(
                        child_round,
                        child_digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    );
                    assert!(
                        !certify.await.expect("certify result missing"),
                        "deferred certify should reject non-contiguous ancestry"
                    );
                }
            });
        }
    }

    #[test_traced("WARN")]
    fn test_standard_verify_parent_fetch_invalid_first_retries() {
        for kind in wrapper_kinds() {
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
                let victim = participants[0].clone();
                let malicious = participants[1].clone();
                let honest = participants[2].clone();

                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(2),
                    [victim.clone(), malicious.clone()],
                    1024 * 1024,
                )
                .await;
                setup_network_links(
                    &mut oracle,
                    &[victim.clone(), malicious.clone()],
                    LINK,
                )
                .await;

                let victim_setup = StandardHarness::setup_validator(
                    context.child("victim").with_attribute("index", 0),
                    &mut oracle,
                    victim.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let victim_mailbox = victim_setup.mailbox;

                let honest_setup = StandardHarness::setup_validator(
                    context.child("honest").with_attribute("index", 2),
                    &mut oracle,
                    honest.clone(),
                    ConstantProvider::new(schemes[2].clone()),
                )
                .await;
                let mut honest_mailbox = honest_setup.mailbox;

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let parent_round = Round::new(Epoch::zero(), View::new(1));
                let parent_context = Ctx {
                    round: parent_round,
                    leader: victim.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let parent =
                    B::new::<Sha256>(parent_context, genesis.digest(), Height::new(1), 100);
                let parent_digest = parent.digest();

                let parent_proposal = Proposal::new(parent_round, View::zero(), parent_digest);
                let parent_notarization =
                    StandardHarness::make_notarization(parent_proposal, &schemes, QUORUM);
                assert!(honest_mailbox.verified(parent_round, ready(parent.clone())).await);
                StandardHarness::report_notarization(&mut honest_mailbox, parent_notarization)
                    .await;
                assert!(honest_mailbox.get_block(&parent_digest).await.is_some());

                let malicious_backfill = oracle
                    .control(malicious.clone())
                    .register(1, Quota::per_second(NonZeroU32::MAX))
                    .await
                    .unwrap();
                let (malicious_engine, _malicious_mailbox) = commonware_resolver::p2p::Engine::new(
                    context.child("malicious_resolver"),
                    commonware_resolver::p2p::Config {
                        peer_provider: oracle.manager(),
                        blocker: oracle.control(malicious.clone()),
                        consumer: NoopConsumer,
                        producer: StaticProducer::new(
                            handler::Key::Block(parent_digest),
                            Bytes::from_static(b"not a valid block"),
                        ),
                        mailbox_size: NZUsize!(100),
                        me: Some(malicious.clone()),
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(100),
                        priority_requests: false,
                        priority_responses: false,
                    },
                );
                malicious_engine.start(malicious_backfill);

                let child_round = Round::new(Epoch::zero(), View::new(2));
                let child_context = Ctx {
                    round: child_round,
                    leader: victim.clone(),
                    parent: (View::new(1), parent_digest),
                };
                let child =
                    B::new::<Sha256>(child_context.clone(), parent_digest, Height::new(2), 200);
                let child_digest = child.digest();
                assert!(victim_mailbox.verified(child_round, ready(child)).await);

                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper = Wrapper::new(
                    kind,
                    context.child("wrapper"),
                    mock_app,
                    victim_mailbox.clone(),
                );
                let verify = wrapper.verify(
                    child_context,
                    child_digest,
                    History::anchored([genesis.digest(), parent_digest]),
                );
                let verify_or_certify = if kind == WrapperKind::Deferred {
                    let optimistic = verify.await.expect("verify result missing");
                    assert!(optimistic, "deferred verify should optimistically succeed");
                    wrapper.certify(
                        child_round,
                        child_digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    )
                } else {
                    verify
                };

                let start = context.current();
                loop {
                    let blocked = oracle.blocked().await.unwrap();
                    if blocked
                        .iter()
                        .any(|(blocker, blocked)| blocker == &victim && blocked == &malicious)
                    {
                        break;
                    }
                    if context.current().duration_since(start).unwrap_or_default()
                        > Duration::from_secs(5)
                    {
                        panic!("{kind:?}: malicious peer was not blocked");
                    }
                    context.sleep(Duration::from_millis(10)).await;
                }

                oracle
                    .add_link(victim.clone(), honest.clone(), LINK)
                    .await
                    .unwrap();
                oracle
                    .add_link(honest.clone(), victim.clone(), LINK)
                    .await
                    .unwrap();
                let mut manager = oracle.manager();
                manager.track(1, Set::from_iter_dedup([honest.clone()]));

                select! {
                    result = verify_or_certify => {
                        assert!(
                            result.expect("verification result missing"),
                            "{kind:?}: verification should retry against the honest peer and complete"
                        );
                    },
                    _ = context.sleep(Duration::from_secs(10)) => {
                        panic!("{kind:?}: verification did not complete after honest retry");
                    },
                }

                let blocked = oracle.blocked().await.unwrap();
                assert!(
                    blocked
                        .iter()
                        .any(|(blocker, blocked)| blocker == &victim && blocked == &malicious),
                    "{kind:?}: malicious peer should remain blocked"
                );
            });
        }
    }

    #[test_traced("WARN")]
    fn test_propose_paths() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();

                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let marshal = setup.mailbox;

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper = Wrapper::new(
                    kind,
                    context.child("wrapper_under_test"),
                    mock_app,
                    marshal.clone(),
                );

                // Non-boundary propose should drop the response because mock app cannot build.
                let non_boundary_context = Ctx {
                    round: Round::new(Epoch::zero(), View::new(1)),
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let proposal_rx = wrapper.propose(
                    non_boundary_context.clone(),
                    History::anchored([genesis.digest()]),
                );
                assert!(
                    proposal_rx.await.is_err(),
                    "{kind:?}: proposal should be dropped when application returns no block"
                );
                assert!(
                    context
                        .encode()
                        .contains("wrapper_under_test_build_duration_count 0"),
                    "{kind:?}: failed application builds should not be timed"
                );

                // A failed build answers Wait, so consensus can still request an ordinary
                // proposal once the parent certifies.
                let failing_app = MockVerifyingApp::new().with_handoff(Handoff::Stage(()));
                let mut failing =
                    Wrapper::new(kind, context.child("failed"), failing_app, marshal.clone());
                let handoff_rx = failing.prepare(
                    non_boundary_context.clone(),
                    History::anchored([genesis.digest()]),
                );
                assert_eq!(
                    handoff_rx.await.expect("handoff decision missing"),
                    Handoff::Wait,
                    "{kind:?}: a failed handoff build must answer Wait"
                );

                // Dropping a prepare response must cancel the application's build.
                let (gated_app, started, dropped) = MockVerifyingApp::new()
                    .with_handoff(Handoff::Vote(()))
                    .with_proposal_gate();
                let mut gated =
                    Wrapper::new(kind, context.child("cancelled"), gated_app, marshal.clone());
                let response = gated.prepare(
                    non_boundary_context.clone(),
                    History::anchored([genesis.digest()]),
                );
                started.await.expect("handoff build should start");
                drop(response);
                assert!(dropped.await.is_err(), "handoff build should be cancelled");

                // Boundary propose should re-propose the parent block even if the app cannot build.
                let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
                let boundary_round = Round::new(Epoch::zero(), View::new(boundary_height.get()));
                let boundary_block = B::new::<Sha256>(
                    Ctx {
                        round: boundary_round,
                        leader: default_leader(),
                        parent: (View::zero(), genesis.digest()),
                    },
                    genesis.digest(),
                    boundary_height,
                    1900,
                );
                let boundary_digest = boundary_block.digest();

                assert!(
                    marshal
                        .clone()
                        .verified(boundary_round, ready(boundary_block.clone()))
                        .await
                );

                context.sleep(Duration::from_millis(10)).await;

                let reproposal_round =
                    Round::new(Epoch::zero(), View::new(boundary_height.get() + 1));
                let reproposal_context = Ctx {
                    round: reproposal_round,
                    leader: me,
                    parent: (View::new(boundary_height.get()), boundary_digest),
                };
                let reproposal_rx =
                    wrapper.propose(reproposal_context, History::suffix([boundary_digest]));
                assert_eq!(
                    reproposal_rx.await.expect("reproposal result missing"),
                    boundary_digest,
                    "{kind:?}: epoch-boundary proposal should re-propose parent digest"
                );

                // The re-proposal registers a certification gate whose durability
                // certify awaits before the finalize vote.
                let certify_rx = wrapper.certify(
                    reproposal_round,
                    boundary_digest,
                    History::suffix([boundary_digest]),
                );
                assert!(
                    certify_rx.await.expect("certify result missing"),
                    "{kind:?}: certify must succeed for the re-proposed boundary block"
                );
                assert!(
                    marshal.get_verified(reproposal_round).await.is_some(),
                    "{kind:?}: re-proposed boundary block must be stored at the re-proposal round"
                );

                // A handoff takes the automatic boundary re-proposal path without asking the
                // application. The re-proposed block carries no application decision, so it is
                // answered Stage.
                let pipeline_round =
                    Round::new(Epoch::zero(), View::new(boundary_height.get() + 2));
                let pipeline_context = Ctx {
                    round: pipeline_round,
                    leader: default_leader(),
                    parent: (View::new(boundary_height.get()), boundary_digest),
                };
                let unwanted = B::new::<Sha256>(
                    pipeline_context.clone(),
                    boundary_digest,
                    boundary_height.next(),
                    2000,
                );
                let pipeline_app = MockVerifyingApp::new()
                    .with_handoff(Handoff::Vote(()))
                    .with_propose_result(unwanted);
                let mut pipeline = Wrapper::new(
                    kind,
                    context.child("pipeline"),
                    pipeline_app,
                    marshal.clone(),
                );
                let pipeline_rx =
                    pipeline.prepare(pipeline_context.clone(), History::suffix([boundary_digest]));
                assert_eq!(
                    pipeline_rx.await.expect("pipeline result missing"),
                    Handoff::Stage(boundary_digest),
                    "{kind:?}: a re-proposed boundary block is staged regardless of the decision"
                );
                let certify_rx = pipeline.certify(
                    pipeline_round,
                    boundary_digest,
                    History::suffix([boundary_digest]),
                );
                assert!(
                    certify_rx.await.expect("pipeline certify result missing"),
                    "{kind:?}: pipelined boundary re-proposal must certify"
                );
            });
        }
    }

    /// A leader that crashes between its relay broadcast and the journaling of its notarize
    /// vote holds a verified block for the round on restart. No vote names that block, so it
    /// cannot be notarized, and the restarted leader builds a fresh one on the recovered
    /// context whatever the stored block's own context says. The relay persist stores the
    /// fresh block beside the stale one, and certification resolves through it.
    ///
    /// Both blocks must then survive another restart. Reading them back afterwards checks
    /// storage itself, since the in-memory cache that serves a block right after it is sent
    /// does not survive the restart.
    #[test_traced("WARN")]
    fn test_propose_rebuilds_after_restart() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();
                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let round = Round::new(Epoch::zero(), View::new(2));

                // Before the crash, the relay broadcast persisted a block at the round. Replay
                // has since replaced the block's parent.
                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let stale = B::new::<Sha256>(
                    Ctx {
                        round,
                        leader: me.clone(),
                        parent: (View::new(1), Sha256::hash(&[b"replaced parent"])),
                    },
                    genesis.digest(),
                    Height::new(1),
                    100,
                );
                let stale_digest = stale.digest();
                let (ack, persisted) = oneshot::channel();
                let _ = setup
                    .mailbox
                    .proposed(round, ready(stale), Recipients::All, ack);
                let sync = persisted.await.expect("stale block sync handle missing");
                assert!(sync.durable(round, "stale block").await);
                setup.crash().await;

                let setup = StandardHarness::setup_validator(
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
                        .map(|block| block.digest()),
                    Some(stale_digest),
                    "{kind:?}: the restarted marshal must restore the stale block"
                );

                let ctx = Ctx {
                    round,
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let fresh = B::new::<Sha256>(ctx.clone(), genesis.digest(), Height::new(1), 200);
                let fresh_digest = fresh.digest();
                let app: MockVerifyingApp<B, S> =
                    MockVerifyingApp::new().with_propose_result(fresh);
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), app, marshal.clone());
                let digest = wrapper
                    .propose(ctx, History::anchored([genesis.digest()]))
                    .await
                    .expect("propose must return a digest");
                assert_eq!(
                    digest, fresh_digest,
                    "{kind:?}: a restarted leader must build a fresh block"
                );

                let _ = wrapper.broadcast(digest, Plan::Propose { round });
                assert!(
                    wrapper
                        .certify(round, digest, History::anchored([genesis.digest()]))
                        .await
                        .expect("certify result missing"),
                    "{kind:?}: the fresh block must certify through the relay handshake"
                );
                assert_eq!(
                    marshal
                        .get_verified(round)
                        .await
                        .map(|block| block.digest()),
                    Some(stale_digest),
                    "{kind:?}: the stale block stays stored first at the round"
                );
                setup.crash().await;

                let setup = StandardHarness::setup_validator(
                    context.child("recovered").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                for (label, digest) in [("stale", stale_digest), ("fresh", fresh_digest)] {
                    assert!(
                        setup.mailbox.get_block(&digest).await.is_some(),
                        "{kind:?}: the {label} block must be recoverable from storage"
                    );
                }
                let app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut certifier =
                    Wrapper::new(kind, context.child("certifier"), app, setup.mailbox.clone());
                assert!(
                    certifier
                        .certify(round, fresh_digest, History::anchored([genesis.digest()]))
                        .await
                        .expect("certify result missing"),
                    "{kind:?}: the fresh block must certify from storage after a restart"
                );
            });
        }
    }

    /// Returns whether the runtime spawned a task whose label contains `label`.
    fn spawned_task(metrics: &str, label: &str) -> bool {
        metrics
            .lines()
            .any(|line| line.starts_with("runtime_tasks_spawned_total{") && line.contains(label))
    }

    /// A declining application answers `Wait` after the parent is fetched. A block stored for
    /// the round before a restart does not replace the application's build, and an application
    /// that builds on the fetched parent is answered under its decision.
    #[test_traced("WARN")]
    fn test_prepare_paths() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();
                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let marshal = setup.mailbox;
                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let handoff_context = Ctx {
                    round: Round::new(Epoch::zero(), View::new(1)),
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let child = B::new::<Sha256>(
                    handoff_context.clone(),
                    genesis.digest(),
                    Height::new(1),
                    100,
                );

                // The default declines once the parent is fetched.
                let mut declining = Wrapper::new(
                    kind,
                    context.child("declining"),
                    MockVerifyingApp::<B, S>::new(),
                    marshal.clone(),
                );
                let response = declining.prepare(
                    handoff_context.clone(),
                    History::anchored([genesis.digest()]),
                );
                assert_eq!(
                    response.await.expect("prepare decision missing"),
                    Handoff::Wait,
                    "{kind:?}: the default prepare declines"
                );
                assert!(
                    context
                        .encode()
                        .contains("declining_parent_fetch_duration_count 1"),
                    "{kind:?}: a declining prepare still fetches the parent"
                );

                // A block stored for the round before a restart does not decide the view: the
                // application builds on the parent named by the recovered context and is
                // answered under its decision, whatever the stored block's own context says.
                let rebuilt_round = Round::new(Epoch::zero(), View::new(2));
                let stored = B::new::<Sha256>(
                    Ctx {
                        round: rebuilt_round,
                        leader: me.clone(),
                        parent: (View::new(1), Sha256::hash(&[b"replaced parent"])),
                    },
                    genesis.digest(),
                    Height::new(1),
                    101,
                );
                assert!(marshal.clone().verified(rebuilt_round, ready(stored)).await);
                let rebuilt_context = Ctx {
                    round: rebuilt_round,
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let rebuilt = B::new::<Sha256>(
                    rebuilt_context.clone(),
                    genesis.digest(),
                    Height::new(1),
                    102,
                );
                let rebuilding_app = MockVerifyingApp::new()
                    .with_handoff(Handoff::Vote(()))
                    .with_propose_result(rebuilt.clone());
                let mut rebuilding = Wrapper::new(
                    kind,
                    context.child("rebuilding"),
                    rebuilding_app,
                    marshal.clone(),
                );
                let response =
                    rebuilding.prepare(rebuilt_context, History::anchored([genesis.digest()]));
                assert_eq!(
                    response.await.expect("prepare decision missing"),
                    Handoff::Vote(rebuilt.digest()),
                    "{kind:?}: a stored block must not replace the application's build"
                );

                for (label, decision) in [
                    ("staging", Handoff::Stage(())),
                    ("voting", Handoff::Vote(())),
                ] {
                    let building_app = MockVerifyingApp::new()
                        .with_handoff(decision)
                        .with_propose_result(child.clone());
                    let mut building =
                        Wrapper::new(kind, context.child(label), building_app, marshal.clone());
                    let response = building.prepare(
                        handoff_context.clone(),
                        History::anchored([genesis.digest()]),
                    );
                    assert_eq!(
                        response.await.expect("prepare decision missing"),
                        decision.map(|()| child.digest()),
                        "{kind:?}: a prepared block carries the application's {label} decision"
                    );
                    let metrics = context.encode();
                    assert!(
                        metrics.contains(&format!("{label}_parent_fetch_duration_count 1")),
                        "{kind:?}: a prepare fetches the parent once"
                    );
                    assert!(
                        metrics.contains(&format!("{label}_build_duration_count 1")),
                        "{kind:?}: a prepared build is timed"
                    );
                    assert!(
                        spawned_task(&metrics, &format!("{label}_prepare")),
                        "{kind:?}: a prepare is driven by a task"
                    );
                }
            });
        }
    }

    #[test_traced("WARN")]
    fn test_verify_reproposal_validation() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();

                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let marshal = setup.mailbox;

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
                let boundary_round = Round::new(Epoch::zero(), View::new(boundary_height.get()));
                let boundary_block = B::new::<Sha256>(
                    Ctx {
                        round: boundary_round,
                        leader: default_leader(),
                        parent: (View::zero(), genesis.digest()),
                    },
                    genesis.digest(),
                    boundary_height,
                    1900,
                );
                let boundary_digest = boundary_block.digest();

                assert!(
                    marshal
                        .clone()
                        .verified(boundary_round, ready(boundary_block))
                        .await
                );

                context.sleep(Duration::from_millis(10)).await;

                // Valid re-proposal: boundary block in the same epoch.
                let valid_reproposal_context = Ctx {
                    round: Round::new(Epoch::zero(), View::new(boundary_height.get() + 1)),
                    leader: me.clone(),
                    parent: (View::new(boundary_height.get()), boundary_digest),
                };
                assert!(
                    wrapper
                        .verify(
                            valid_reproposal_context,
                            boundary_digest,
                            History::suffix([boundary_digest])
                        )
                        .await
                        .expect("verify result missing"),
                    "{kind:?}: boundary re-proposal should be accepted"
                );

                // Invalid re-proposal: non-boundary block.
                let non_boundary_height = Height::new(10);
                let non_boundary_round =
                    Round::new(Epoch::zero(), View::new(non_boundary_height.get()));
                let non_boundary_block = B::new::<Sha256>(
                    Ctx {
                        round: non_boundary_round,
                        leader: default_leader(),
                        parent: (View::zero(), genesis.digest()),
                    },
                    genesis.digest(),
                    non_boundary_height,
                    1000,
                );
                let non_boundary_digest = non_boundary_block.digest();

                assert!(
                    marshal
                        .clone()
                        .verified(non_boundary_round, ready(non_boundary_block))
                        .await
                );

                context.sleep(Duration::from_millis(10)).await;

                // Attempt to re-propose a non-boundary block.
                let invalid_reproposal_context = Ctx {
                    round: Round::new(Epoch::zero(), View::new(15)),
                    leader: me.clone(),
                    parent: (View::new(non_boundary_height.get()), non_boundary_digest),
                };
                assert!(
                    !wrapper
                        .verify(
                            invalid_reproposal_context,
                            non_boundary_digest,
                            History::suffix([non_boundary_digest])
                        )
                        .await
                        .expect("verify result missing"),
                    "{kind:?}: non-boundary re-proposal should be rejected"
                );

                // Invalid re-proposal: cross-epoch context.
                let cross_epoch_context = Ctx {
                    round: Round::new(Epoch::new(1), View::new(boundary_height.get() + 1)),
                    leader: me,
                    parent: (View::new(boundary_height.get()), boundary_digest),
                };
                assert!(
                    !wrapper
                        .verify(
                            cross_epoch_context,
                            boundary_digest,
                            History::suffix([boundary_digest])
                        )
                        .await
                        .expect("verify result missing"),
                    "{kind:?}: cross-epoch re-proposal should be rejected"
                );

                if wrapper.kind() == WrapperKind::Deferred {
                    // Deferred-only crash-recovery path: certify without prior verify.
                    let certify_only_round = Round::new(Epoch::zero(), View::new(21));
                    let certify_result = wrapper
                        .certify(
                            certify_only_round,
                            boundary_digest,
                            History::suffix([boundary_digest]),
                        )
                        .await;
                    assert!(
                        certify_result.expect("certify result missing"),
                        "deferred certify-only path for re-proposal should succeed"
                    );
                }
            });
        }
    }

    #[test_traced("WARN")]
    fn test_verify_rejects_invalid_ancestry() {
        for kind in wrapper_kinds() {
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
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();

                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let marshal = setup.mailbox;

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let mock_app: MockVerifyingApp<B, S> = MockVerifyingApp::new();
                let mut wrapper =
                    Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                // Test case 1: non-contiguous height.
                // Malformed block: parent is genesis but height skips from 0 to 2.
                let malformed_round = Round::new(Epoch::zero(), View::new(2));
                let malformed_context = Ctx {
                    round: malformed_round,
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let malformed_block = B::new::<Sha256>(
                    malformed_context.clone(),
                    genesis.digest(),
                    Height::new(2),
                    200,
                );
                let malformed_digest = malformed_block.digest();

                assert!(
                    marshal
                        .clone()
                        .verified(malformed_round, ready(malformed_block))
                        .await
                );

                context.sleep(Duration::from_millis(10)).await;

                let malformed_verify = wrapper
                    .verify(
                        malformed_context.clone(),
                        malformed_digest,
                        History::anchored([genesis.digest()]),
                    )
                    .await
                    .expect("verify result missing");
                if kind == WrapperKind::Inline {
                    // Inline verifies fully in `verify`.
                    assert!(
                        !malformed_verify,
                        "inline verify should reject non-contiguous ancestry"
                    );
                } else {
                    // Deferred verify is optimistic; final verdict is observed in `certify`.
                    assert!(
                        malformed_verify,
                        "deferred verify should optimistically pass pre-checks"
                    );
                    let certify = wrapper.certify(
                        malformed_round,
                        malformed_digest,
                        History::anchored([genesis.digest()]),
                    );
                    assert!(
                        !certify.await.expect("certify result missing"),
                        "deferred certify should reject non-contiguous ancestry"
                    );
                }

                // Test case 2: mismatched parent commitment with contiguous heights.
                let parent_round = Round::new(Epoch::zero(), View::new(1));
                let parent_context = Ctx {
                    round: parent_round,
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let parent =
                    B::new::<Sha256>(parent_context, genesis.digest(), Height::new(1), 300);
                let parent_digest = parent.digest();
                assert!(marshal.verified(parent_round, ready(parent)).await);

                let mismatch_round = Round::new(Epoch::zero(), View::new(3));
                let mismatched_context = Ctx {
                    round: mismatch_round,
                    leader: me.clone(),
                    parent: (View::new(1), parent_digest),
                };
                let mismatched_block = B::new::<Sha256>(
                    mismatched_context.clone(),
                    genesis.digest(),
                    Height::new(2),
                    400,
                );
                let mismatched_digest = mismatched_block.digest();

                assert!(
                    marshal
                        .clone()
                        .verified(mismatch_round, ready(mismatched_block))
                        .await
                );

                context.sleep(Duration::from_millis(10)).await;

                let mismatch_verify = wrapper
                    .verify(
                        mismatched_context,
                        mismatched_digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    )
                    .await
                    .expect("verify result missing");

                // Both wrappers refuse to vote for a newly proposed block that names a parent other
                // than its context's.
                assert!(
                    !mismatch_verify,
                    "{kind:?}: verify must reject a mismatched parent digest"
                );
                if kind == WrapperKind::Deferred {
                    let certify = wrapper.certify(
                        mismatch_round,
                        mismatched_digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    );
                    assert!(
                        !certify.await.expect("certify result missing"),
                        "deferred certify should reject mismatched parent digest"
                    );
                }

                // Test case 3: mismatched parent commitment whose context parent is not available.
                // Deferred rejects the vote by comparing the block's parent digest with its
                // context's, so neither the vote nor the certification waits for the parent.
                if kind == WrapperKind::Deferred {
                    let unavailable_round = Round::new(Epoch::zero(), View::new(5));
                    let unavailable_context = Ctx {
                        round: unavailable_round,
                        leader: me,
                        parent: (View::new(4), Sha256::hash(&[b"unavailable parent"])),
                    };
                    let unavailable_block = B::new::<Sha256>(
                        unavailable_context.clone(),
                        genesis.digest(),
                        Height::new(2),
                        500,
                    );
                    let unavailable_digest = unavailable_block.digest();
                    assert!(
                        marshal
                            .verified(unavailable_round, ready(unavailable_block))
                            .await
                    );

                    let history = History::suffix([unavailable_context.parent.1]);
                    let verify =
                        wrapper.verify(unavailable_context, unavailable_digest, history.clone());
                    select! {
                        result = verify => {
                            assert!(
                                !result.expect("verify must resolve"),
                                "deferred verify must reject a mismatched parent digest"
                            );
                        },
                        _ = context.sleep(Duration::from_secs(5)) => {
                            panic!("deferred verify must not wait for the parent");
                        },
                    }
                    let certify = wrapper.certify(unavailable_round, unavailable_digest, history);
                    select! {
                        result = certify => {
                            assert!(
                                !result.expect("certify must resolve"),
                                "deferred certify must reject a mismatched parent digest"
                            );
                        },
                        _ = context.sleep(Duration::from_secs(5)) => {
                            panic!("deferred certify must not wait for the parent");
                        },
                    }
                }
            });
        }
    }

    #[test_traced("WARN")]
    fn test_application_verify_failure() {
        for kind in wrapper_kinds() {
            let runner = deterministic::Runner::timed(Duration::from_secs(30));
            runner.start(|mut context| async move {
                let Fixture {
                    participants,
                    schemes,
                    ..
                } =
                    bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
                let mut oracle = setup_network_with_participants(context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let me = participants[0].clone();

                let setup = StandardHarness::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    ConstantProvider::new(schemes[0].clone()),
                )
                .await;
                let marshal = setup.mailbox;

                let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
                let mock_app: MockVerifyingApp<B, S> =
                    MockVerifyingApp::with_verify_result(false);
                let mut wrapper = Wrapper::new(kind, context.child("wrapper"), mock_app, marshal.clone());

                // 1) Set up a valid parent so structural checks can pass.
                let parent_round = Round::new(Epoch::zero(), View::new(1));
                let parent_context = Ctx {
                    round: parent_round,
                    leader: me.clone(),
                    parent: (View::zero(), genesis.digest()),
                };
                let parent = B::new::<Sha256>(parent_context, genesis.digest(), Height::new(1), 100);
                let parent_digest = parent.digest();
                assert!(marshal.verified(parent_round, ready(parent)).await);

                // 2) Publish a valid child; only application-level verification should fail.
                let round = Round::new(Epoch::zero(), View::new(2));
                let verify_context = Ctx {
                    round,
                    leader: me,
                    parent: (View::new(1), parent_digest),
                };
                let block = B::new::<Sha256>(verify_context.clone(), parent_digest, Height::new(2), 200);
                let digest = block.digest();
                assert!(marshal.verified(round, ready(block)).await);

                context.sleep(Duration::from_millis(10)).await;

                // 3) Compare wrapper behavior:
                //    - Inline fails in `verify` and still certifies, trusting the notarization.
                //    - Deferred returns optimistic success and fails in `certify`.
                let verify_result = wrapper
                    .verify(
                        verify_context,
                        digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    )
                    .await
                    .expect("verify result missing");
                if kind == WrapperKind::Inline {
                    assert!(
                        !verify_result,
                        "inline verify should return application-level failure"
                    );
                    let certify = wrapper.certify(
                        round,
                        digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    );
                    assert!(
                        certify.await.expect("certify result missing"),
                        "inline certify should trust the notarization"
                    );
                } else {
                    assert!(
                        verify_result,
                        "deferred verify should pass pre-checks and schedule deferred verification"
                    );
                    let certify = wrapper.certify(
                        round,
                        digest,
                        History::anchored([genesis.digest(), parent_digest]),
                    );
                    assert!(
                        !certify.await.expect("certify result missing"),
                        "deferred certify should propagate deferred application verification failure"
                    );
                }
            });
        }
    }

    // The sync failure surfaces when `verified` awaits the durable-sync handle, which
    // applies the fatal policy: panic rather than resolve a recoverable verdict.
    #[test_traced("WARN")]
    #[should_panic(expected = "failed to sync verified")]
    fn test_mailbox_verified_sync_failure_panics() {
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

            let application = Application::<B>::manual_ack();
            let setup = StandardHarness::setup_validator_with(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                application.clone(),
            )
            .await;
            let marshal = setup.mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());
            context.sleep(Duration::from_millis(10)).await;

            // Sync failures are fatal to the local storage state. They must not be
            // converted into a `false` certification/verification verdict.
            context.storage().set_sync_rate(Some(probability!(1.0)));

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = B::new::<Sha256>(
                Ctx {
                    round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            // `verified` awaits the durable-sync handle internally; a storage sync
            // failure must panic here (fatal), never resolve to a recoverable verdict.
            let _ = marshal.verified(round, ready(block)).await;
        });
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_reported_finalization_sync_precedes_block_write<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::reported_finalization_sync_precedes_block_write::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_dispatch_while_next_finalization_syncs<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::dispatch_while_next_finalization_syncs::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_archive_shutdown_during_finalization_sync<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
        #[values(false, true)] failed: bool,
    ) {
        harness::archive_shutdown_during_finalization_sync::<H>(failed);
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_shutdown_during_floor_cache_sync<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::shutdown_during_floor_cache_sync::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_shutdown_during_blocking_sync<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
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
        harness::shutdown_during_blocking_sync::<H>(point, error);
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_shutdown_cancels_archive_wait<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
        #[values(false, true)] failed: bool,
    ) {
        harness::shutdown_cancels_archive_wait::<H>(failed);
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_late_notarized_reply_reuses_verified_block<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::late_notarized_reply_reuses_verified_block::<H>();
    }

    #[rstest]
    #[case::inline(PhantomData::<InlineHarness>)]
    #[case::deferred(PhantomData::<DeferredHarness>)]
    #[test_traced("WARN")]
    fn test_standard_delivered_finalization_skips_cache<H: TestHarness>(
        #[case] _harness: PhantomData<H>,
    ) {
        harness::delivered_finalization_skips_cache::<H>();
    }

    // Twin of `test_mailbox_verified_sync_failure_panics` for the certify barrier:
    // `certified` awaits the composed block + notarization sync handle.
    #[test_traced("WARN")]
    #[should_panic(expected = "failed to sync certified")]
    fn test_mailbox_certified_sync_failure_panics() {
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

            let application = Application::<B>::manual_ack();
            let setup = StandardHarness::setup_validator_with(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                application.clone(),
            )
            .await;
            let marshal = setup.mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());
            context.sleep(Duration::from_millis(10)).await;

            context.storage().set_sync_rate(Some(probability!(1.0)));

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = B::new::<Sha256>(
                Ctx {
                    round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let _ = marshal.certified(round, ready(block)).await;
        });
    }

    // A notarization's durable sync is observed by the actor's sync pool rather than
    // a consensus caller. The fatal policy must still apply: a sync failure panics
    // the actor instead of being silently swallowed.
    #[test_traced("WARN")]
    #[should_panic(expected = "failed to sync notarization")]
    fn test_notarization_sync_failure_panics() {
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

            let application = Application::<B>::manual_ack();
            let setup = StandardHarness::setup_validator_with(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                application.clone(),
            )
            .await;
            let mut mailbox = setup.mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());
            context.sleep(Duration::from_millis(10)).await;

            context.storage().set_sync_rate(Some(probability!(1.0)));

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = B::new::<Sha256>(
                Ctx {
                    round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let notarization = StandardHarness::make_notarization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_notarization(&mut mailbox, notarization).await;

            // The failure surfaces asynchronously when the pool observes the sync.
            context.sleep(Duration::from_secs(5)).await;
        });
    }

    // Archive read failures are fatal to the actor: a digest lookup whose read
    // fails panics, and `None` is reserved for a block the archive does not hold.
    #[test_traced("WARN")]
    #[should_panic(expected = "failed to get block")]
    fn test_get_info_by_digest_read_failure_panics() {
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

            let application = Application::<B>::manual_ack();
            let setup = StandardHarness::setup_validator_with(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
                application.clone(),
            )
            .await;
            let marshal = setup.mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());
            context.sleep(Duration::from_millis(10)).await;

            // Fail every blob read. The actor has no timer-driven work, so the digest
            // lookup below is its next archive read.
            context.storage().set_read_rate(Some(probability!(1.0)));

            // Look up the stored genesis anchor by digest. The failed read makes the
            // actor panic, and the runtime propagates that panic to this test. The reply
            // channel merely closes, so the lookup result carries no signal.
            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let _ = marshal.get_info(&genesis.digest()).await;
        });
    }

    // A certified block that the verified archive already holds is not re-written to
    // the notarized archive; the verified archive's sync handle vouches for it. The
    // block must still be recoverable after an unclean restart.
    #[test_traced("WARN")]
    fn test_certified_covered_by_verified_write_recoverable_after_restart() {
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

            let setup = StandardHarness::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal = setup.mailbox;
            let actor_handle = setup.actor_handle;

            let genesis = make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = B::new::<Sha256>(
                Ctx {
                    round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let digest = block.digest();

            // The verified write records the round's digest, so the subsequent
            // certified delivery for the same block skips the notarized-archive
            // copy and leans on the verified archive's durability.
            assert!(marshal.verified(round, ready(block.clone())).await);
            assert!(marshal.certified(round, ready(block)).await);

            actor_handle.abort();
            let _ = actor_handle.await;
            drop(marshal);

            let setup2 = StandardHarness::setup_validator(
                context
                    .child("validator_restart")
                    .with_attribute("index", 0),
                &mut oracle,
                me,
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let marshal2 = setup2.mailbox;

            assert!(
                marshal2.get_block(&digest).await.is_some(),
                "certified block covered by a verified write must survive restart"
            );
        });
    }

    /// Recorded `send` call on the [`RecordingBuffer`].
    type BufferSend = (Round, Digested<B>, Recipients<PublicKey>);

    /// A buffer that records each `send` invocation, holds subscriptions until a test delivers or
    /// closes them, and optionally serves locally inserted blocks. With `lookup_only` set, it
    /// offers no subscriptions.
    #[derive(Clone, Default)]
    struct RecordingBuffer {
        lookup_only: bool,
        blocks: Arc<Mutex<Vec<B>>>,
        last_handed: Arc<Mutex<Option<Weak<B>>>>,
        evict_on_next_hit: Arc<Mutex<bool>>,
        commitment_subscriptions: Arc<Mutex<Vec<oneshot::Sender<Digested<B>>>>>,
        sends: Arc<Mutex<Vec<BufferSend>>>,
    }

    impl RecordingBuffer {
        fn insert(&self, block: B) {
            self.blocks.lock().push(block);
        }

        fn insert_transient(&self, block: B) {
            self.insert(block);
            *self.evict_on_next_hit.lock() = true;
        }

        fn contains(&self, digest: D) -> bool {
            self.blocks
                .lock()
                .iter()
                .any(|block| block.digest() == digest)
        }

        fn find(&self, digest: D) -> Option<Digested<B>> {
            let mut blocks = self.blocks.lock();
            let index = blocks.iter().position(|block| block.digest() == digest)?;
            let block = if std::mem::take(&mut *self.evict_on_next_hit.lock()) {
                blocks.remove(index)
            } else {
                blocks[index].clone()
            };
            let block = ready(block);
            *self.last_handed.lock() = Some(Arc::downgrade(&block.inner_shared()));
            Some(block)
        }

        /// Weak reference to the last block `find` handed to marshal.
        fn last_handed(&self) -> Option<Weak<B>> {
            self.last_handed.lock().clone()
        }

        fn sends(&self) -> Vec<BufferSend> {
            self.sends.lock().clone()
        }

        fn commitment_subscription_count(&self) -> usize {
            self.commitment_subscriptions.lock().len()
        }

        fn commitment_subscription_closed(&self, index: usize) -> bool {
            self.commitment_subscriptions.lock()[index].is_closed()
        }

        /// Closes the commitment subscription at `index` without delivering a block. A closed
        /// sender takes its slot, so indices stay stable.
        fn close_commitment_subscription(&self, index: usize) {
            self.commitment_subscriptions.lock()[index] = oneshot::channel().0;
        }

        /// Sends `block` to the commitment subscription at `index` and reports whether its
        /// receiver was still open. A closed sender takes its slot, so indices stay stable.
        fn deliver_commitment_subscription(&self, index: usize, block: B) -> bool {
            let sender = std::mem::replace(
                &mut self.commitment_subscriptions.lock()[index],
                oneshot::channel().0,
            );
            sender.send(ready(block)).is_ok()
        }
    }

    impl crate::simplex::marshal::core::Buffer<Standard<B>> for RecordingBuffer {
        type Name = PublicKey;

        async fn find_by_digest(&self, digest: D) -> Option<Digested<B>> {
            self.find(digest)
        }

        async fn find_by_commitment(&self, commitment: D) -> Option<Digested<B>> {
            self.find(commitment)
        }

        fn subscribe_by_commitment(
            &self,
            _commitment: D,
        ) -> Option<oneshot::Receiver<Digested<B>>> {
            if self.lookup_only {
                return None;
            }
            let (sender, receiver) = oneshot::channel();
            self.commitment_subscriptions.lock().push(sender);
            Some(receiver)
        }

        fn send(&self, round: Round, block: Digested<B>, recipients: Recipients<PublicKey>) {
            self.sends.lock().push((round, block, recipients));
        }
    }
    type TargetedFetch = (handler::Key<D>, NonEmptyVec<PublicKey>);

    /// Recorded `fetch` call on the [`RecordingResolver`].
    type FetchRecord = Fetch<handler::Key<D>, handler::Annotation>;

    /// A resolver that records each fetch invocation; other methods are no-ops.
    ///
    /// `sender` optionally retains the actor's handler so the actor's receiver
    /// stays open when nothing else owns it.
    #[derive(Clone, Default)]
    struct RecordingResolver {
        fetches: Arc<Mutex<Vec<FetchRecord>>>,
        fetch_batches: Arc<Mutex<Vec<Vec<FetchRecord>>>>,
        active_fetches: Arc<Mutex<Vec<FetchRecord>>>,
        targeted: Arc<Mutex<Vec<TargetedFetch>>>,
        retains: Arc<Mutex<usize>>,
        retains_before_verdict: Arc<Mutex<usize>>,
        auto_delivery: Arc<Mutex<Option<Bytes>>>,
        delivery_responses: Arc<Mutex<Vec<oneshot::Receiver<Outcome>>>>,
        sender: Option<handler::Handler<D>>,
    }

    impl RecordingResolver {
        fn holding(metrics: impl Metrics) -> (handler::Receiver<D>, Self) {
            let (receiver, sender) = handler::init(metrics, NZUsize!(100));
            (
                receiver,
                Self {
                    fetches: Arc::new(Mutex::new(Vec::new())),
                    fetch_batches: Arc::new(Mutex::new(Vec::new())),
                    active_fetches: Arc::new(Mutex::new(Vec::new())),
                    targeted: Arc::new(Mutex::new(Vec::new())),
                    retains: Arc::new(Mutex::new(0)),
                    retains_before_verdict: Arc::new(Mutex::new(0)),
                    auto_delivery: Arc::new(Mutex::new(None)),
                    delivery_responses: Arc::new(Mutex::new(Vec::new())),
                    sender: Some(sender),
                },
            )
        }

        fn record_fetch(&self, fetch: FetchRecord) {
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

        /// Returns whether an automatic delivery awaits [`Self::wait_for_delivery_response`].
        fn delivered(&self) -> bool {
            !self.delivery_responses.lock().is_empty()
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

        fn fetches(&self) -> Vec<FetchRecord> {
            self.fetches.lock().clone()
        }

        fn targeted(&self) -> Vec<TargetedFetch> {
            self.targeted.lock().clone()
        }

        fn targeted_is_empty(&self) -> bool {
            self.targeted.lock().is_empty()
        }

        fn active_fetches(&self) -> Vec<FetchRecord> {
            self.active_fetches.lock().clone()
        }

        /// Returns whether `fetch` is an exact-body request for `commitment`.
        fn is_subscription(fetch: &FetchRecord, commitment: D) -> bool {
            fetch.key == handler::Key::Block(commitment)
                && fetch.subscriber == handler::Annotation::Subscription
        }

        /// Returns the active exact-body request for `commitment`, if any.
        fn active_subscription(&self, commitment: D) -> Option<FetchRecord> {
            let mut active = self.active_fetches().into_iter();
            active.find(|fetch| Self::is_subscription(fetch, commitment))
        }

        /// Returns how many exact-body requests for `commitment` were made.
        fn subscriptions(&self, commitment: D) -> usize {
            let fetches = self.fetches();
            let requests = fetches.iter();
            requests
                .filter(|fetch| Self::is_subscription(fetch, commitment))
                .count()
        }

        fn retain_count(&self) -> usize {
            *self.retains.lock()
        }

        /// Returns how many `retain` calls arrived while an automatic delivery still awaited its
        /// verdict.
        fn retains_before_verdict(&self) -> usize {
            *self.retains_before_verdict.lock()
        }

        fn enqueue(&self, message: handler::Message<D>) -> Feedback {
            self.sender
                .as_ref()
                .expect("recording resolver sender missing")
                .enqueue(message)
        }
    }

    impl Resolver for RecordingResolver {
        type Key = handler::Key<D>;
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
            let fetches: Vec<_> = fetches.into_iter().map(Into::into).collect();
            self.fetch_batches.lock().push(fetches.clone());
            for fetch in fetches {
                self.record_fetch(fetch);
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
            *self.retains.lock() += 1;
            let responses = self.delivery_responses.lock();
            if responses.iter().any(|response| response.is_empty()) {
                *self.retains_before_verdict.lock() += 1;
            }
            Feedback::Ok
        }
    }

    impl TargetedResolver for RecordingResolver {
        type Name = PublicKey;

        fn fetch_targeted(
            &mut self,
            fetch: impl Into<Fetch<Self::Key, Self::Subscriber>> + Send,
            targets: NonEmptyVec<Self::Name>,
        ) -> Feedback {
            let fetch = fetch.into();
            self.targeted.lock().push((fetch.key, targets));
            self.record_fetch(fetch);
            Feedback::Ok
        }

        fn fetch_all_targeted<F>(
            &mut self,
            fetches: impl IntoIterator<Item = (F, NonEmptyVec<Self::Name>)>,
        ) -> Feedback
        where
            F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        {
            for (fetch, targets) in fetches {
                self.fetch_targeted(fetch, targets);
            }
            Feedback::Ok
        }
    }

    #[derive(Clone)]
    struct NoopConsumer;

    impl Consumer for NoopConsumer {
        type Key = handler::Key<D>;
        type Value = Bytes;
        type Subscriber = handler::Annotation;
        type Outcome = bool;

        fn deliver(
            &mut self,
            _delivery: Delivery<Self::Key, Self::Subscriber>,
            _value: Self::Value,
        ) -> oneshot::Receiver<bool> {
            let (sender, receiver) = oneshot::channel();
            sender.send_lossy(false);
            receiver
        }
    }

    #[derive(Clone)]
    struct StaticProducer {
        key: handler::Key<D>,
        value: Bytes,
    }

    impl StaticProducer {
        fn new(key: handler::Key<D>, value: Bytes) -> Self {
            Self { key, value }
        }
    }

    impl commonware_resolver::p2p::Producer for StaticProducer {
        type Key = handler::Key<D>;

        fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
            let (sender, receiver) = oneshot::channel();
            if key == self.key {
                sender.send_lossy(self.value.clone());
            }
            receiver
        }
    }

    /// Returns once marshal has removed the callers and leases canceled before this call. Marshal
    /// removes them at the start of a loop turn, so the helper makes two mailbox round trips, and
    /// the second shows that a turn started after the first.
    async fn prune_canceled(mailbox: &Mailbox<S, Standard<B>>) {
        let _ = mailbox.get_processed().await;
        let _ = mailbox.get_processed().await;
    }

    /// A reporter that signals when application delivery starts and holds the
    /// block acknowledgement open.
    #[derive(Clone)]
    struct HoldingBlockReporter {
        started: Arc<Mutex<Option<oneshot::Sender<Height>>>>,
        pending: Arc<Mutex<Vec<Exact>>>,
        min_signal_height: Height,
    }

    impl HoldingBlockReporter {
        fn new() -> (Self, oneshot::Receiver<Height>) {
            Self::new_from(Height::zero())
        }

        fn new_after(height: Height) -> (Self, oneshot::Receiver<Height>) {
            Self::new_from(height.next())
        }

        fn new_from(min_signal_height: Height) -> (Self, oneshot::Receiver<Height>) {
            let (started_tx, started_rx) = oneshot::channel();
            (
                Self {
                    started: Arc::new(Mutex::new(Some(started_tx))),
                    pending: Arc::new(Mutex::new(Vec::new())),
                    min_signal_height,
                },
                started_rx,
            )
        }
    }

    impl Reporter for HoldingBlockReporter {
        type Activity = Update<B>;

        fn report(&mut self, activity: Self::Activity) -> Feedback {
            match activity {
                Update::Block(block, ack) => {
                    if block.height() < self.min_signal_height {
                        ack.acknowledge();
                        return Feedback::Ok;
                    }
                    if let Some(started) = self.started.lock().take() {
                        started.send_lossy(block.height());
                    }
                    self.pending.lock().push(ack);
                }
                Update::Tip(_, _, _) => {}
            }
            Feedback::Ok
        }
    }

    async fn start_standard_actor<R, Buf, P>(
        context: deterministic::Context,
        partition_prefix: &str,
        provider: P,
        application: R,
        buffer: Option<Buf>,
        start: Start<P::Verifier, D, Digested<B>>,
    ) -> (
        Mailbox<P::Verifier, Standard<B>, PublicKey>,
        Option<Buf>,
        RecordingResolver,
        commonware_runtime::Handle<()>,
    )
    where
        R: Reporter<Activity = Update<B>>,
        P: Provider<
                Scope = Epoch,
                Verifier: simplex::scheme::CertificateVerifier<
                    D,
                    Certificate: Read<Cfg: ScopeCfg<Epoch>>,
                >,
            >,
        Buf: crate::simplex::marshal::core::Buffer<Standard<B>, Name = PublicKey>,
    {
        let config = Config {
            provider,
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start,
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
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            strategy: Sequential,
        };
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
                codec_config: config.provider.certificate_codec_config_unbounded(),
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
        let (actor, mailbox, _) = Actor::init(
            context.child("actor"),
            finalizations_by_height,
            finalized_blocks,
            config,
        )
        .await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("mailbox"));
        let actor_handle = if let Some(buffer) = buffer.clone() {
            actor.start(application, buffer, (resolver_rx, resolver.clone()))
        } else {
            actor.start_unbuffered(application, (resolver_rx, resolver.clone()))
        };
        (mailbox, buffer, resolver, actor_handle)
    }

    /// The standard marshal runs on a provider of the group-key verifier, which names no
    /// participant. It checks a delivered finalization against the group key alone.
    ///
    /// ```text
    ///   another group   --finalization, block-->  marshal on the group key  --> invalid
    ///   the group       --finalization, block-->  marshal on the group key  --> application
    /// ```
    #[test_traced("WARN")]
    fn test_standard_runs_on_group_key_verifier() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Two groups finalize the same block.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let Fixture { schemes: other, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            assert_ne!(schemes[0].identity(), other[0].identity());
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let height = Height::new(1);
            let block = make_raw_block(genesis.digest(), height, 100);
            let proposal = Proposal::new(
                Round::new(Epoch::zero(), View::new(1)),
                View::zero(),
                block.digest(),
            );
            let finalization =
                StandardHarness::make_finalization(proposal.clone(), &schemes, QUORUM);
            let forged = StandardHarness::make_finalization(proposal, &other, QUORUM);

            // Start marshal on the group key of the first group.
            let application = Application::<B>::default();
            let (mailbox, _buffer, resolver, _handle) = start_standard_actor(
                context.child("validator"),
                "group-key-verifier",
                ConstantProvider::new(bls12381_threshold_vrf::CertificateVerifier::<V>::new(
                    NAMESPACE,
                    *schemes[0].identity(),
                )),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis),
            )
            .await;
            let deliver = |finalization: &Finalization<S, D>| {
                let (response, response_rx) = oneshot::channel();
                assert!(
                    resolver
                        .enqueue(handler::Message::Deliver {
                            delivery: Delivery {
                                key: handler::Key::Finalized { height },
                                subscribers: NonEmptyVec::new((
                                    handler::Annotation::Height(height),
                                    tracing::Span::none(),
                                )),
                            },
                            value: (finalization.clone(), block.clone()).encode(),
                            response,
                        })
                        .accepted()
                );
                response_rx
            };

            // The other group's certificate does not verify against the group key.
            assert_eq!(
                deliver(&forged).await.expect("delivery response missing"),
                Outcome::Invalid
            );
            assert!(mailbox.get_finalization(height).await.is_none());
            assert!(application.tip().is_none());

            // The group's own certificate verifies, and the application receives the block.
            assert_eq!(
                deliver(&finalization)
                    .await
                    .expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete)
            );
            while application.tip() != Some((height, block.digest())) {
                reschedule().await;
            }
            let kept = mailbox
                .get_finalization(height)
                .await
                .expect("the finalization must be stored");
            assert_eq!(kept.proposal, finalization.proposal);
        });
    }

    #[test_traced("WARN")]
    fn test_standard_application_shutdown_redelivers_pending_ack_after_restart() {
        const PARTITION_PREFIX: &str = "application-shutdown-with-pending-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        let first_run = |mut context: deterministic::Context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);

            // Model an application that handles genesis normally, then owns the first
            // non-genesis acknowledgement while its work remains in flight.
            let (updates, mut application_mailbox) = mpsc::unbounded_channel::<Update<B>>();
            let (delivered, delivery) = oneshot::channel();
            let application_handle = context.child("application").spawn(move |_| async move {
                let mut delivered = Some(delivered);
                while let Some(update) = application_mailbox.recv().await {
                    let Update::Block(block, acknowledgement) = update else {
                        continue;
                    };
                    if block.height() == Height::zero() {
                        acknowledgement.acknowledge();
                        continue;
                    }

                    delivered
                        .take()
                        .expect("normal block should only be delivered once")
                        .send_lossy(block.height());

                    // Keep the acknowledgement in the suspended future so aborting this task
                    // exercises application-owned cancellation during shutdown.
                    std::future::pending::<()>().await;
                    acknowledgement.acknowledge();
                }
            });

            // Retain marshal's mailbox, buffer, and resolver until the exit assertion so no other
            // input closing can account for the actor's exit.
            let (mut mailbox, _buffer, _resolver, marshal_handle) = start_standard_actor(
                context.child("validator"),
                PARTITION_PREFIX,
                provider.clone(),
                ApplicationReporter { updates },
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // Deliver a normal finalized block and wait until the application owns its
            // acknowledgement before beginning shutdown.
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block_digest = block.digest();
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(round, ready(block)).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            assert_eq!(
                delivery.await.expect("normal block should be delivered"),
                Height::new(1)
            );

            // Drop the application first; the pending acknowledgement must stop marshal cleanly.
            application_handle.abort();
            let _ = application_handle.await;
            marshal_handle
                .await
                .expect("application shutdown should stop marshal cleanly");

            (provider, genesis, block_digest)
        };

        // Shut down with a pending acknowledgement, then recover the runtime.
        let ((provider, genesis, block_digest), checkpoint) = runner.start_and_recover(first_run);
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            // The canceled acknowledgement must leave the processed floor behind the block so the
            // recovered application receives the same finalized block again.
            let restart_application = Application::<B>::manual_ack();
            let (_mailbox, _buffer, _resolver, _marshal_handle) = start_standard_actor(
                context.child("validator").with_attribute("restart", 0),
                PARTITION_PREFIX,
                provider,
                restart_application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis),
            )
            .await;
            select! {
                height = restart_application.acknowledged() => {
                    assert_eq!(height, Height::new(1));
                    assert_eq!(
                        restart_application
                            .blocks()
                            .get(&height)
                            .expect("redelivered block must be recorded")
                            .digest(),
                        block_digest,
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("unacknowledged block was not redelivered after restart");
                },
            }
        });
    }

    #[test_traced("WARN")]
    fn test_standard_actor_starts_without_buffer() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "standard-no-buffer",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                None::<RecordingBuffer>,
                Start::Genesis(genesis.clone()),
            )
            .await;

            let stored_genesis = mailbox
                .get_block(Identifier::Height(Height::zero()))
                .await
                .expect("genesis should be available without a buffer");
            assert_eq!(stored_genesis.digest(), genesis.digest());

            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let digest = block.digest();
            assert!(mailbox.verified(round, ready(block)).await);
            mailbox.forward(
                round,
                digest,
                Recipients::Some(vec![participants[1].clone()]),
            );
            let verified = mailbox
                .get_verified(round)
                .await
                .expect("verified block should remain available without a buffer");
            assert_eq!(verified.digest(), digest);
        });
    }

    #[test_traced("WARN")]
    #[should_panic(expected = "floor finalization must verify")]
    fn test_standard_start_floor_rejects_invalid_finalization() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let Fixture {
                schemes: wrong_schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let (application, _started_rx) = HoldingBlockReporter::new();
            let (_mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "start-floor-invalid",
                ConstantProvider::new(wrong_schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization),
            )
            .await;
            context.sleep(Duration::from_secs(1)).await;
        });
    }

    #[test_traced("WARN")]
    #[should_panic(expected = "floor finalization must verify")]
    fn test_standard_set_floor_rejects_invalid_finalization() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let Fixture {
                schemes: wrong_schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-invalid",
                ConstantProvider::new(wrong_schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            mailbox.set_floor(floor_finalization);
            context.sleep(Duration::from_secs(1)).await;
        });
    }

    #[test_traced("WARN")]
    fn test_standard_start_floor_fetches_async_and_serves_requests() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let (application, mut started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "start-floor-async",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization),
            )
            .await;

            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            let served = make_raw_block(Sha256::hash(&[b"served-parent"]), Height::new(1), 100);
            let served_round = Round::new(Epoch::zero(), View::new(1));
            assert!(mailbox.verified(served_round, ready(served.clone())).await);
            let (response, response_rx) = oneshot::channel();
            resolver.enqueue(handler::Message::Produce {
                key: handler::Key::Block(served.digest()),
                response,
            });
            assert_eq!(response_rx.await.unwrap(), served.encode());

            let next = make_raw_block(floor_block.digest(), Height::new(6), 600);
            let next_round = Round::new(Epoch::zero(), View::new(6));
            assert!(mailbox.verified(next_round, ready(next.clone())).await);
            let next_finalization = StandardHarness::make_finalization(
                Proposal::new(next_round, View::new(5), next.digest()),
                &schemes,
                QUORUM,
            );
            let mut mailbox_for_report = mailbox.clone();
            StandardHarness::report_finalization(&mut mailbox_for_report, next_finalization).await;
            context.sleep(Duration::from_millis(100)).await;
            assert!(matches!(started_rx.try_recv(), Err(TryRecvError::Empty)));

            assert!(mailbox.verified(floor_round, ready(floor_block)).await);
            assert_eq!(started_rx.await.unwrap(), Height::new(5));
        });
    }

    #[test_traced("WARN")]
    fn test_standard_start_floor_applies_local_anchor_without_fetch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block =
                make_raw_block(Sha256::hash(&[b"local-floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let buffer = RecordingBuffer::default();
            buffer.insert(floor_block.clone());

            let (application, started_rx) = HoldingBlockReporter::new();
            let (mailbox, _buffer, resolver, actor_handle) = start_standard_actor(
                context.child("validator"),
                "start-floor-local-anchor",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(buffer),
                Start::Floor(floor_finalization.clone()),
            )
            .await;
            let mut mailbox = mailbox;

            wait_until(
                &context,
                Duration::from_secs(5),
                "local floor anchor application",
                || resolver.retain_count() >= 2,
            )
            .await;
            assert!(
                resolver.fetches().is_empty(),
                "local startup floor anchor must not be fetched"
            );
            assert_eq!(
                mailbox.get_block(Height::new(5)).await.unwrap().digest(),
                floor_block.digest()
            );

            // Without local history, the processed height has no stored block and the floor
            // block backs it instead.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(4)))
            );
            assert!(mailbox.get_block(Height::new(4)).await.is_none());
            assert_eq!(
                mailbox
                    .get_anchor()
                    .await
                    .map(|(processed, block)| (processed, block.digest())),
                Some((Processed::Absent(Height::new(4)), floor_block.digest()))
            );

            let next = make_raw_block(floor_block.digest(), Height::new(6), 600);
            let next_round = Round::new(Epoch::zero(), View::new(6));
            assert!(mailbox.verified(next_round, ready(next.clone())).await);
            let next_finalization = StandardHarness::make_finalization(
                Proposal::new(next_round, View::new(5), next.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, next_finalization).await;
            assert_eq!(started_rx.await.unwrap(), Height::new(5));

            // Restarting before block 5 is acknowledged classifies the processed height from
            // storage and finds the same floor.
            actor_handle.abort();
            let _ = actor_handle.await;
            let (application, _started_rx) = HoldingBlockReporter::new();
            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("restart"),
                "start-floor-local-anchor",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization),
            )
            .await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(4)))
            );
            assert_eq!(
                mailbox
                    .get_anchor()
                    .await
                    .map(|(processed, block)| (processed, block.digest())),
                Some((Processed::Absent(Height::new(4)), floor_block.digest()))
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_start_floor_height_one_without_metadata_delivers_anchor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let partition_prefix = "start-floor-height-one-without-metadata";

            let floor_round = Round::new(Epoch::zero(), View::new(1));
            let floor_block =
                make_raw_block(Sha256::hash(&[b"genesis-parent"]), Height::new(1), 100);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::zero(), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let blocks = [floor_block.clone()];
            let finalizations = [(Height::new(1), floor_finalization.clone())];
            seed_inconsistent_restart_state(
                context.child("seed_restart_state"),
                partition_prefix,
                &blocks,
                &finalizations,
            )
            .await;

            let (application, started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let (_mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization),
            )
            .await;

            select! {
                height = started_rx => {
                    assert_eq!(
                        height.expect("floor anchor delivery signal missing"),
                        Height::new(1),
                        "height-one startup floor must be delivered without prior metadata"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("height-one startup floor was not delivered");
                },
            }
            assert!(
                resolver.fetches().is_empty(),
                "stored startup floor anchor must not be fetched"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_set_floor_holds_dispatch_until_anchor_arrives() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let (application, mut started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-holds-dispatch",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;

            mailbox.set_floor(floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            let next = make_raw_block(floor_block.digest(), Height::new(6), 600);
            let next_round = Round::new(Epoch::zero(), View::new(6));
            assert!(mailbox.verified(next_round, ready(next.clone())).await);
            let next_finalization = StandardHarness::make_finalization(
                Proposal::new(next_round, View::new(5), next.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, next_finalization).await;
            context.sleep(Duration::from_millis(100)).await;
            assert!(matches!(started_rx.try_recv(), Err(TryRecvError::Empty)));

            let floor_fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| {
                    matches!(
                        fetch.key,
                        handler::Key::Block(commitment)
                            if commitment == floor_block.digest()
                    )
                })
                .expect("floor fetch missing");
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: floor_fetch.key,
                            subscribers: NonEmptyVec::new((
                                floor_fetch.subscriber,
                                tracing::Span::none()
                            )),
                        },
                        value: floor_block.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete),
                "floor block delivery should validate"
            );

            assert_eq!(started_rx.await.unwrap(), Height::new(5));
        });
    }

    #[test_traced("WARN")]
    fn test_standard_floor_jump_ignores_stale_application_ack() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let prefix = "floor-jump-ignores-stale-ack";
            let (certificates, blocks) = prunable_finalized_stores(&context, prefix).await;
            let config = test_config(
                prefix,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            );
            let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("actor"),
                certificates,
                blocks,
                config,
            )
            .await;
            let (rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let _actor_handle = actor.start_unbuffered(application.clone(), (rx, resolver.clone()));
            assert_eq!(application.acknowledged().await, Height::zero());

            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(Sha256::hash(&[b"block1-parent"]), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization.clone()).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "first block dispatch",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;

            assert_eq!(
                mailbox.get_finalization(block1.height()).await,
                Some(block1_finalization)
            );

            let floor_round = Round::new(Epoch::zero(), View::new(15));
            let floor_block =
                make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(15), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(14), floor_block.digest()),
                &schemes,
                QUORUM,
            );

            // The anchor is not local yet, so SetFloor must install a pending
            // floor before the old height 1 ack can be released.
            mailbox.set_floor(floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            assert!(
                mailbox
                    .verified(floor_round, ready(floor_block.clone()))
                    .await
            );
            assert_eq!(
                mailbox
                    .get_block(floor_block.height())
                    .await
                    .expect("floor block missing")
                    .digest(),
                floor_block.digest()
            );

            // The old height has been pruned, even though its ack is still held.
            assert!(mailbox.get_block(block1.height()).await.is_none());
            assert!(mailbox.get_finalization(block1.height()).await.is_none());

            // The floor records height 14 as processed while its anchor awaits acknowledgement. A
            // stale ack for height 1 must leave that position unchanged.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(14)))
            );
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(14))),
                "stale pre-floor ack must not lower the processed height floor"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_local_floor_jump_ignores_stale_application_ack() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let buffer = RecordingBuffer::default();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "local-floor-jump-ignores-stale-ack",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(buffer.clone()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(Sha256::hash(&[b"block1-parent"]), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1)).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "first block dispatch",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block =
                make_raw_block(Sha256::hash(&[b"local-floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );

            // The anchor is already local, so this covers the immediate
            // install path where no pending-anchor fetch is started.
            buffer.insert(floor_block.clone());
            mailbox.set_floor(floor_finalization);
            assert_eq!(
                mailbox
                    .get_block(Height::new(5))
                    .await
                    .expect("floor block missing")
                    .digest(),
                floor_block.digest()
            );
            assert!(
                resolver.fetches().is_empty(),
                "local floor anchor must not be fetched"
            );

            // The floor records height 4 as processed while its anchor awaits acknowledgement. A
            // stale ack for height 1 must leave that position unchanged.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(4)))
            );
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(4))),
                "stale pre-floor ack must not lower a locally installed floor"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_set_floor_repairs_gap_after_anchor_arrives() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-repairs-gap-after-anchor",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;

            mailbox.set_floor(floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            let missing = make_raw_block(floor_block.digest(), Height::new(6), 600);
            let later = make_raw_block(missing.digest(), Height::new(7), 700);
            let later_round = Round::new(Epoch::zero(), View::new(7));
            assert!(mailbox.verified(later_round, ready(later.clone())).await);
            let later_finalization = StandardHarness::make_finalization(
                Proposal::new(later_round, View::new(6), later.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, later_finalization).await;
            assert!(mailbox.get_finalization(Height::new(7)).await.is_some());
            assert!(
                resolver.fetches().iter().all(|fetch| {
                    !matches!(
                        (&fetch.key, &fetch.subscriber),
                        (
                            handler::Key::Block(commitment),
                            handler::Annotation::Height(height)
                        ) if *commitment == missing.digest() && *height == Height::new(6)
                    )
                }),
                "gap repair must wait until the floor anchor is resolved"
            );

            assert!(mailbox.verified(floor_round, ready(floor_block)).await);
            wait_until(
                &context,
                Duration::from_secs(5),
                "missing post-floor parent fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            (&fetch.key, &fetch.subscriber),
                            (
                                handler::Key::Block(commitment),
                                handler::Annotation::Height(height)
                            ) if *commitment == missing.digest() && *height == Height::new(6)
                        )
                    })
                },
            )
            .await;
        });
    }

    #[test_traced("WARN")]
    fn test_standard_local_floor_anchor_resumes_gap_repair() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );

            let next_round = Round::new(Epoch::zero(), View::new(6));
            let next_block = make_raw_block(floor_block.digest(), Height::new(6), 600);
            let next_finalization = StandardHarness::make_finalization(
                Proposal::new(next_round, View::new(5), next_block.digest()),
                &schemes,
                QUORUM,
            );

            let partition_prefix = "local-floor-anchor-resumes-gap-repair";
            seed_inconsistent_restart_state(
                context.child("storage"),
                partition_prefix,
                &[],
                &[(Height::new(6), next_finalization)],
            )
            .await;

            let (application, _started_rx) = HoldingBlockReporter::new();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Floor(floor_finalization),
            )
            .await;

            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            assert!(mailbox.verified(floor_round, ready(floor_block)).await);
            wait_until(
                &context,
                Duration::from_secs(5),
                "gap repair after local floor anchor",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == next_block.digest()
                        )
                    })
                },
            )
            .await;
        });
    }

    #[test_traced("WARN")]
    fn test_standard_newer_pending_floor_supersedes_older_anchor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let (application, mut started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-supersedes-pending",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;

            let old_floor_round = Round::new(Epoch::zero(), View::new(5));
            let old_floor_block =
                make_raw_block(Sha256::hash(&[b"old-floor-parent"]), Height::new(5), 500);
            let old_floor_finalization = StandardHarness::make_finalization(
                Proposal::new(old_floor_round, View::new(4), old_floor_block.digest()),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(old_floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "old floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == old_floor_block.digest()
                        )
                    })
                },
            )
            .await;

            let new_floor_round = Round::new(Epoch::zero(), View::new(7));
            let new_floor_block =
                make_raw_block(Sha256::hash(&[b"new-floor-parent"]), Height::new(7), 700);
            let new_floor_finalization = StandardHarness::make_finalization(
                Proposal::new(new_floor_round, View::new(6), new_floor_block.digest()),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(new_floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "new floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == new_floor_block.digest()
                        )
                    })
                },
            )
            .await;

            let old_next_round = Round::new(Epoch::zero(), View::new(6));
            let old_next = make_raw_block(old_floor_block.digest(), Height::new(6), 600);
            assert!(
                mailbox
                    .verified(old_next_round, ready(old_next.clone()))
                    .await
            );
            let old_next_finalization = StandardHarness::make_finalization(
                Proposal::new(old_next_round, View::new(5), old_next.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, old_next_finalization).await;
            assert!(mailbox.get_finalization(Height::new(6)).await.is_some());

            let new_next_round = Round::new(Epoch::zero(), View::new(8));
            let new_next = make_raw_block(new_floor_block.digest(), Height::new(8), 800);
            assert!(
                mailbox
                    .verified(new_next_round, ready(new_next.clone()))
                    .await
            );
            let new_next_finalization = StandardHarness::make_finalization(
                Proposal::new(new_next_round, View::new(7), new_next.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, new_next_finalization).await;
            assert!(mailbox.get_finalization(Height::new(8)).await.is_some());

            let old_floor_fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| {
                    matches!(
                        fetch.key,
                        handler::Key::Block(commitment)
                            if commitment == old_floor_block.digest()
                    )
                })
                .expect("old floor fetch missing");
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: old_floor_fetch.key,
                            subscribers: NonEmptyVec::new((
                                old_floor_fetch.subscriber,
                                tracing::Span::none()
                            )),
                        },
                        value: old_floor_block.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx
                    .await
                    .expect("old floor delivery response missing"),
                Outcome::Resolved(Resolution::Complete),
                "old floor block delivery should validate"
            );
            context.sleep(Duration::from_millis(100)).await;
            assert!(matches!(started_rx.try_recv(), Err(TryRecvError::Empty)));

            let new_floor_fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| {
                    matches!(
                        fetch.key,
                        handler::Key::Block(commitment)
                            if commitment == new_floor_block.digest()
                    )
                })
                .expect("new floor fetch missing");
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: new_floor_fetch.key,
                            subscribers: NonEmptyVec::new((
                                new_floor_fetch.subscriber,
                                tracing::Span::none()
                            )),
                        },
                        value: new_floor_block.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx
                    .await
                    .expect("new floor delivery response missing"),
                Outcome::Resolved(Resolution::Complete),
                "new floor block delivery should validate"
            );
            assert_eq!(started_rx.await.unwrap(), Height::new(7));
        });
    }

    #[test_traced("WARN")]
    fn test_standard_set_floor_applies_buffered_anchor_on_notarization() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_proposal = Proposal::new(floor_round, View::new(4), floor_block.digest());
            let floor_finalization =
                StandardHarness::make_finalization(floor_proposal.clone(), &schemes, QUORUM);
            let (application, mut started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let buffer = RecordingBuffer::default();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-buffered-anchor-notarization",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(buffer.clone()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;

            mailbox.set_floor(floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            let next = make_raw_block(floor_block.digest(), Height::new(6), 600);
            let next_round = Round::new(Epoch::zero(), View::new(6));
            assert!(mailbox.verified(next_round, ready(next.clone())).await);
            let next_finalization = StandardHarness::make_finalization(
                Proposal::new(next_round, View::new(5), next.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, next_finalization).await;
            context.sleep(Duration::from_millis(100)).await;
            assert!(matches!(started_rx.try_recv(), Err(TryRecvError::Empty)));

            buffer.insert(floor_block);
            let floor_notarization =
                StandardHarness::make_notarization(floor_proposal, &schemes, QUORUM);
            StandardHarness::report_notarization(&mut mailbox, floor_notarization).await;
            assert_eq!(started_rx.await.unwrap(), Height::new(5));
        });
    }

    /// A pending floor releases its buffer waiter when a newer floor replaces it,
    /// whether or not the newer anchor is local, and when its anchor installs
    /// through another path.
    #[test_traced("WARN")]
    fn test_standard_pending_floor_releases_buffer_waiter() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Two floors whose anchors are missing locally.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let old = make_raw_block(Sha256::hash(&[b"old-parent"]), Height::new(5), 500);
            let new = make_raw_block(Sha256::hash(&[b"new-parent"]), Height::new(6), 600);
            let old_proposal = Proposal::new(
                Round::new(Epoch::zero(), View::new(5)),
                View::new(4),
                old.digest(),
            );
            let new_proposal = Proposal::new(
                Round::new(Epoch::zero(), View::new(6)),
                View::new(5),
                new.digest(),
            );
            let (application, started_rx) = HoldingBlockReporter::new_after(Height::zero());
            let buffer = RecordingBuffer::default();
            let (mut mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "pending-floor-releases-waiter",
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(buffer.clone()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            // The first floor waits on the buffer for its anchor.
            mailbox.set_floor(StandardHarness::make_finalization(
                old_proposal,
                &schemes,
                QUORUM,
            ));
            while buffer.commitment_subscription_count() != 1 {
                reschedule().await;
            }

            // A newer floor replaces it and releases the first waiter.
            mailbox.set_floor(StandardHarness::make_finalization(
                new_proposal.clone(),
                &schemes,
                QUORUM,
            ));
            while !buffer.commitment_subscription_closed(0) {
                reschedule().await;
            }
            assert_eq!(buffer.commitment_subscription_count(), 2);
            assert!(!buffer.commitment_subscription_closed(1));

            // A notarization that finds the newer anchor installs the floor and
            // releases the second waiter.
            buffer.insert(new);
            StandardHarness::report_notarization(
                &mut mailbox,
                StandardHarness::make_notarization(new_proposal, &schemes, QUORUM),
            )
            .await;
            assert_eq!(started_rx.await.unwrap(), Height::new(6));
            while !buffer.commitment_subscription_closed(1) {
                reschedule().await;
            }

            // A third floor waits on the buffer for its anchor.
            let missing = make_raw_block(Sha256::hash(&[b"missing-parent"]), Height::new(7), 700);
            mailbox.set_floor(StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(7)),
                    View::new(6),
                    missing.digest(),
                ),
                &schemes,
                QUORUM,
            ));
            while buffer.commitment_subscription_count() != 3 {
                reschedule().await;
            }

            // A newer floor whose anchor is local replaces it without subscribing
            // and releases the third waiter.
            let local = make_raw_block(Sha256::hash(&[b"local-parent"]), Height::new(8), 800);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(8)),
                    View::new(7),
                    local.digest(),
                ),
                &schemes,
                QUORUM,
            );
            buffer.insert(local);
            mailbox.set_floor(finalization);
            while !buffer.commitment_subscription_closed(2) {
                reschedule().await;
            }
            assert_eq!(buffer.commitment_subscription_count(), 3);
        });
    }

    #[test_traced("WARN")]
    fn test_standard_pending_floor_drops_in_flight_ack_before_anchor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "pending-floor-drops-in-flight-ack",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(Sha256::hash(&[b"block1-parent"]), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "first block dispatch",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"stale-floor"]), Height::zero(), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );

            // Keep the anchor missing so SetFloor has to wait on a pending
            // floor fetch while the height 1 application ack is in flight.
            mailbox.set_floor(floor_finalization);
            wait_until(
                &context,
                Duration::from_secs(5),
                "stale floor fetch",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment)
                                if commitment == floor_block.digest()
                        )
                    })
                },
            )
            .await;

            // Finalize the successor while the pending floor is waiting. It
            // should not dispatch until the anchor is installed.
            let block2_round = Round::new(Epoch::zero(), View::new(2));
            let block2 = make_raw_block(block1.digest(), Height::new(2), 200);
            let block2_finalization = StandardHarness::make_finalization(
                Proposal::new(block2_round, View::new(1), block2.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block2_round, ready(block2)).await);
            StandardHarness::report_finalization(&mut mailbox, block2_finalization).await;
            assert!(mailbox.get_finalization(Height::new(2)).await.is_some());
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(application.pending_ack_heights(), vec![Height::new(1)]);

            // This ack is released while the anchor is still unknown. The
            // pending floor should have removed it from the active waiters.
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
            context.sleep(Duration::from_millis(100)).await;

            // Once the anchor arrives, dispatch restarts at the floor
            // successor instead of treating the stale ack as progress.
            assert!(mailbox.verified(floor_round, ready(floor_block)).await);
            select! {
                height = application.acknowledged() => {
                    assert_eq!(
                        height,
                        Height::new(1),
                        "floor install must ignore acks released while the anchor is pending"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("pending floor anchor did not restart dispatch at its successor");
                },
            }
            assert_eq!(application.acknowledged().await, Height::new(2));
        });
    }

    #[test_traced("WARN")]
    fn test_standard_local_floor_below_in_flight_keeps_pending_ack() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "local-floor-below-in-flight-keeps-pending-ack",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1)).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "first block dispatch",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), genesis.digest()),
                &schemes,
                QUORUM,
            );

            // The genesis anchor is already local and below the in-flight
            // height 1 ack, so applying it must not touch pending acks.
            mailbox.set_floor(floor_finalization);
            assert!(mailbox.get_block(Height::zero()).await.is_some());

            assert_eq!(
                application.pending_ack_heights(),
                vec![Height::new(1)],
                "local floor below the in-flight block must not clear or duplicate its ack"
            );

            let retain_before_ack = resolver.retain_count();
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
            wait_until(
                &context,
                Duration::from_secs(5),
                "first ack processed",
                || resolver.retain_count() > retain_before_ack,
            )
            .await;
            assert!(application.pending_ack_heights().is_empty());
        });
    }

    #[test_traced("WARN")]
    fn test_standard_set_floor_below_processed_height_preserves_in_flight_ack() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-below-processed-height-preserves-in-flight-ack",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(genesis.digest(), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "first block dispatch",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;

            let retain_before_block1_ack = resolver.retain_count();
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
            wait_until(
                &context,
                Duration::from_secs(5),
                "first ack processed",
                || resolver.retain_count() > retain_before_block1_ack,
            )
            .await;

            let block2_round = Round::new(Epoch::zero(), View::new(2));
            let block2 = make_raw_block(block1.digest(), Height::new(2), 200);
            let block2_finalization = StandardHarness::make_finalization(
                Proposal::new(block2_round, View::new(1), block2.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block2_round, ready(block2)).await);
            StandardHarness::report_finalization(&mut mailbox, block2_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "second block dispatch",
                || application.pending_ack_heights() == vec![Height::new(2)],
            )
            .await;

            // Keep a round-bound resolver request live so the stale floor's
            // round-floor side effect is covered separately from ack handling.
            let stale_floor_round = Round::new(Epoch::zero(), View::new(5));
            let missing = Sha256::hash(&[b"missing-before-stale-lower-floor"]);
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                stale_floor_round,
                View::zero(),
                missing,
            )
            .await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "round-bound fetch before stale lower floor",
                || {
                    resolver.active_fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment) if commitment == missing
                        )
                    })
                },
            )
            .await;

            let stale_floor_finalization = StandardHarness::make_finalization(
                Proposal::new(stale_floor_round, View::new(4), genesis.digest()),
                &schemes,
                QUORUM,
            );

            // This lower local anchor is already behind processed height. It
            // may advance the round floor, but must leave height 2 in flight.
            mailbox.set_floor(stale_floor_finalization);
            assert!(mailbox.get_block(Height::zero()).await.is_some());

            assert_eq!(
                application.pending_ack_heights(),
                vec![Height::new(2)],
                "stale lower floor must not clear or duplicate in-flight acks"
            );
            wait_until(
                &context,
                Duration::from_secs(5),
                "stale lower floor round-bound prune",
                || {
                    resolver.active_fetches().iter().all(|fetch| {
                        !matches!(
                            fetch.key,
                            handler::Key::Block(commitment) if commitment == missing
                        )
                    })
                },
            )
            .await;
        });
    }

    /// Installing a floor above a stored predecessor reports that predecessor as a stored block.
    #[test_traced("WARN")]
    fn test_standard_floor_with_stored_predecessor_reports_block() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let application = Application::<B>::manual_ack();
            let (mut mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "floor-stored-predecessor",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            assert_eq!(application.acknowledged().await, Height::zero());

            // Finalize and acknowledge block 1.
            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(Sha256::hash(&[b"block1-parent"]), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization).await;
            assert_eq!(application.acknowledged().await, Height::new(1));
            while mailbox.get_processed().await != Some(Processed::Block(Height::new(1))) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Install a floor at block 2. Block 1 stays stored, so marshal reports it as the
            // processed block while block 2 awaits acknowledgement.
            let block2_round = Round::new(Epoch::zero(), View::new(2));
            let block2 = make_raw_block(block1.digest(), Height::new(2), 200);
            let block2_finalization = StandardHarness::make_finalization(
                Proposal::new(block2_round, View::new(1), block2.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block2_round, ready(block2)).await);
            mailbox.set_floor(block2_finalization);
            while application.pending_ack_heights() != vec![Height::new(2)] {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(1)))
            );
            assert_eq!(
                mailbox
                    .get_anchor()
                    .await
                    .map(|(processed, block)| (processed, block.digest())),
                Some((Processed::Block(Height::new(1)), block1.digest()))
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_same_height_floor_anchor_keeps_pending_ack() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "same-height-floor-keeps-pending-ack",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            let block1_round = Round::new(Epoch::zero(), View::new(1));
            let block1 = make_raw_block(Sha256::hash(&[b"block1-parent"]), Height::new(1), 100);
            let block1_finalization = StandardHarness::make_finalization(
                Proposal::new(block1_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block1_round, ready(block1.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, block1_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "first block dispatch",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;

            let retain_before_ack = resolver.retain_count();
            assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
            wait_until(
                &context,
                Duration::from_secs(5),
                "first ack processed",
                || resolver.retain_count() > retain_before_ack,
            )
            .await;

            let block2_round = Round::new(Epoch::zero(), View::new(2));
            let block2 = make_raw_block(block1.digest(), Height::new(2), 200);
            let block2_finalization = StandardHarness::make_finalization(
                Proposal::new(block2_round, View::new(1), block2.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block2_round, ready(block2)).await);
            StandardHarness::report_finalization(&mut mailbox, block2_finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "second block dispatch",
                || application.pending_ack_heights() == vec![Height::new(2)],
            )
            .await;

            let same_height_round = Round::new(Epoch::zero(), View::new(5));
            let same_height_finalization = StandardHarness::make_finalization(
                Proposal::new(same_height_round, View::zero(), block1.digest()),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(same_height_finalization);
            assert!(mailbox.get_block(Height::new(1)).await.is_some());

            assert_eq!(
                application.pending_ack_heights(),
                vec![Height::new(2)],
                "same-height floor anchor must not clear or duplicate in-flight acks"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_stale_floor_anchor_advances_round_floor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "stale-floor-anchor-round-floor",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            let block_round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b"processed-parent"]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(block_round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            assert!(mailbox.verified(block_round, ready(block.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            assert_eq!(application.acknowledged().await, Height::new(1));

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let missing = Sha256::hash(&[b"missing-before-stale-floor"]);
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                floor_round,
                View::zero(),
                missing,
            )
            .await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "round-bound fetch before stale floor",
                || {
                    resolver.active_fetches().iter().any(|fetch| {
                        matches!(
                            fetch.key,
                            handler::Key::Block(commitment) if commitment == missing
                        )
                    })
                },
            )
            .await;

            let stale_floor = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(stale_floor);
            wait_until(
                &context,
                Duration::from_secs(5),
                "stale floor round-bound prune",
                || {
                    resolver.active_fetches().iter().all(|fetch| {
                        !matches!(
                            fetch.key,
                            handler::Key::Block(commitment) if commitment == missing
                        )
                    })
                },
            )
            .await;

            let fetches_before = resolver.fetches().len();
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                floor_round,
                View::zero(),
                Sha256::hash(&[b"missing-after-stale-floor"]),
            )
            .await;
            let barrier = make_raw_block(block.digest(), Height::new(2), 200);

            assert!(
                mailbox
                    .verified(Round::new(Epoch::zero(), View::new(2)), ready(barrier))
                    .await
            );
            assert_eq!(
                resolver.fetches().len(),
                fetches_before,
                "stale floor anchor must apply its round floor to future fetches"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_floor_anchor_uses_parent_digest_as_commitment() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "standard-floor-parent-digest-commitment",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            let parent_round = Round::new(Epoch::zero(), View::new(1));
            let parent_context = Ctx {
                round: parent_round,
                leader: me.clone(),
                parent: (
                    View::zero(),
                    StandardHarness::genesis_parent_commitment(NUM_VALIDATORS as u16),
                ),
            };
            let parent =
                B::new::<Sha256>(parent_context, Sha256::hash(&[b""]), Height::new(1), 100);

            let floor_round = Round::new(Epoch::zero(), View::new(2));
            let bad_context = Ctx {
                round: floor_round,
                leader: me,
                parent: (
                    View::new(1),
                    StandardHarness::genesis_parent_commitment(NUM_VALIDATORS as u16),
                ),
            };
            let floor_block = B::new::<Sha256>(bad_context, parent.digest(), Height::new(2), 200);
            assert_ne!(floor_block.parent, floor_block.context.parent.1);

            // Standard commitments are digests, so the generic floor-anchor
            // parent check uses the block's parent digest. Context-parent
            // mismatches are rejected by the standard verification wrappers.
            let finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(1), floor_block.digest()),
                &schemes,
                QUORUM,
            );
            resolver.respond_to_next_fetch(floor_block.encode());
            mailbox.set_floor(finalization);

            wait_until(
                &context,
                Duration::from_secs(5),
                "floor block fetch",
                || !resolver.fetches().is_empty(),
            )
            .await;
            assert!(
                resolver.wait_for_delivery_response().await,
                "floor block delivery should be accepted at the resolver boundary"
            );

            assert!(
                mailbox.get_block(Height::new(2)).await.is_some(),
                "standard floor anchor should be archived using its parent digest"
            );
            assert!(
                mailbox.get_finalization(Height::new(2)).await.is_some(),
                "standard floor finalization should be archived by height"
            );
        });
    }

    /// A finalized block delivered under a verify-only scope is dispatched and survives restart
    /// with its finalization. The finalization arrives with the block, or `body_only` delivers
    /// the block alone for a finalization that was reported first.
    fn finalized_delivery_survives_recovery(body_only: bool) {
        const PARTITION_PREFIX: &str = "finalized-delivery-verify-only";

        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        let (fixture, checkpoint) = runner.start_and_recover(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let height = Height::new(1);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), height, 100);
            let proposal = Proposal::new(round, View::zero(), block.digest());
            let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);
            let verifier = schemes[0].clone();
            let application = Application::<B>::manual_ack();

            let (mailbox, _buffer, resolver, actor_handle) = start_standard_actor(
                context.child("validator"),
                PARTITION_PREFIX,
                VerifierProvider::new(verifier.clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            // Marshal accepts the block in the form `body_only` selects and dispatches it.
            let (key, subscriber, value) = if body_only {
                let mut reporter = mailbox.clone();
                StandardHarness::report_finalization(&mut reporter, finalization.clone()).await;
                let _ = mailbox.get_processed().await;
                let [fetch] = resolver.fetches().try_into().expect("one block request");
                assert_eq!(fetch.key, handler::Key::Block(block.digest()));
                assert_eq!(fetch.subscriber, handler::Annotation::Round(round));
                (fetch.key, fetch.subscriber, block.encode())
            } else {
                let value = (finalization.clone(), block.clone()).encode();
                (
                    handler::Key::Finalized { height },
                    handler::Annotation::Height(height),
                    value,
                )
            };
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key,
                            subscribers: NonEmptyVec::new((subscriber, tracing::Span::none(),)),
                        },
                        value,
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete),
                "finalization verified through a verify-only scope should be accepted"
            );
            assert_eq!(application.acknowledged().await, Height::zero());
            assert_eq!(application.acknowledged().await, height);
            assert_eq!(
                application.blocks().get(&height).unwrap().digest(),
                block.digest()
            );

            // Stop the actor without a clean shutdown.
            actor_handle.abort();
            let _ = actor_handle.await;
            drop(mailbox);
            (verifier, block, finalization)
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            // Restart marshal on the same storage.
            let (verifier, block, finalization) = fixture;
            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("recovered"),
                PARTITION_PREFIX,
                VerifierProvider::new(verifier),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            // The restarted actor serves the block and its finalization from storage.
            let recovered_block = mailbox
                .get_block(Height::new(1))
                .await
                .expect("delivered finalized block must be durable");
            assert_eq!(recovered_block.digest(), block.digest());
            let recovered_finalization = mailbox
                .get_finalization(Height::new(1))
                .await
                .expect("delivered finalization must be durable");
            assert_eq!(recovered_finalization.proposal, finalization.proposal);
        });
    }

    /// A finalized-height delivery verified under a verify-only scope is dispatched and survives
    /// restart.
    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_verifies_with_verify_only_scope() {
        finalized_delivery_survives_recovery(false);
    }

    /// A block delivered by commitment for a finalization reported first is dispatched and
    /// survives restart.
    #[test_traced("WARN")]
    fn test_standard_finalized_commitment_delivery_survives_recovery() {
        finalized_delivery_survives_recovery(true);
    }

    /// A valid certificate only authorizes the bytes whose digest it commits to.
    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_rejects_different_block_bytes() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let height = Height::new(1);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(genesis.digest(), height, 100);
            let other = make_raw_block(genesis.digest(), height, 200);
            let digest = block.digest();
            let other_digest = other.digest();
            assert_eq!(block.height(), other.height());
            assert_ne!(digest, other_digest);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), digest),
                &schemes,
                QUORUM,
            );
            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "finalized-delivery-different-bytes",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis),
            )
            .await;
            assert_eq!(application.acknowledged().await, Height::zero());
            let mut subscriber = mailbox.subscribe(digest);
            let mut other_subscriber = mailbox.subscribe(other_digest);

            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (finalization.clone(), other).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Invalid
            );
            assert!(mailbox.get_block(height).await.is_none());
            assert!(mailbox.get_block(&digest).await.is_none());
            assert!(mailbox.get_block(&other_digest).await.is_none());
            assert!(mailbox.get_finalization(height).await.is_none());
            assert!(!application.blocks().contains_key(&height));
            assert!(application.tip().is_none());
            assert!(matches!(subscriber.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(
                other_subscriber.try_recv(),
                Err(TryRecvError::Empty)
            ));

            // The same certificate accepts its own block, isolating the rejected byte binding.
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (finalization, block.clone()).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete)
            );
            assert_eq!(subscriber.await.unwrap().inner(), &block);
            assert_eq!(application.acknowledged().await, height);
            assert!(matches!(
                other_subscriber.try_recv(),
                Err(TryRecvError::Empty)
            ));
        });
    }

    /// Identity work must finish before the block is published.
    #[test_traced("WARN")]
    fn test_standard_resolver_delivery_waits_for_identity_job() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let prefix = "gated-finalized-identity";
            let strategy = GatedStrategy::new(context.child("strategy"));
            let (finalizations, blocks) = prunable_finalized_stores(&context, prefix).await;
            let blocks = Recording::new(blocks, |block: &Arc<B>| Arc::as_ptr(block) as usize);
            let operations = blocks.ops();
            let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("actor"),
                finalizations,
                blocks,
                Config {
                    provider: ConstantProvider::new(schemes[0].clone()),
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    start: Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
                    mailbox_size: NZUsize!(100),
                    view_retention: ViewDelta::new(10),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    block_codec_config: (),
                    partition_prefix: prefix.to_string(),
                    prunable_items_per_section: NZU64!(10),
                    replay_buffer: NZUsize!(1024),
                    key_write_buffer: NZUsize!(1024),
                    value_write_buffer: NZUsize!(1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    strategy: strategy.clone(),
                },
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let actor_handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver.clone()));
            assert_eq!(application.acknowledged().await, Height::zero());
            while mailbox.get_processed().await.map(Processed::height) != Some(Height::zero()) {
                reschedule().await;
            }

            let height = Height::new(1);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(
                StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest(),
                height,
                0x1DE_1000,
            );
            let digest = block.digest();
            let mut counter = DigestCounter::default();
            counter.track(&block);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), digest),
                &schemes,
                QUORUM,
            );
            let mut subscriber = mailbox.subscribe(digest);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            let _ = mailbox.get_processed().await;
            let Gate { started, release } = strategy.arm();
            let (response, mut response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(digest),
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: block.encode(),
                        response,
                    })
                    .accepted()
            );
            started.await.expect("identity job must start");
            context.sleep(Duration::from_millis(10)).await;
            assert_eq!(counter.count(), 0);
            assert!(matches!(response_rx.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(subscriber.try_recv(), Err(TryRecvError::Empty)));
            assert!(!application.blocks().contains_key(&height));
            assert!(
                !operations
                    .lock()
                    .iter()
                    .any(|op| matches!(op, Op::Put(h, _) if *h == height))
            );

            release.send(()).expect("identity job remains alive");
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete)
            );
            assert_eq!(subscriber.await.unwrap().inner(), &block);
            assert_eq!(application.acknowledged().await, height);
            assert_eq!(counter.count(), 2);
            assert!(
                operations
                    .lock()
                    .iter()
                    .any(|op| matches!(op, Op::Put(h, _) if *h == height))
            );
            actor_handle.abort();
            let _ = actor_handle.await;
        });
    }

    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_rejects_epoch_mismatch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // Height 1 lives in epoch 0 under `FixedEpocher`, but the finalization claims epoch 1.
            // The certificate decodes against epoch 0's config, so the epoch-equality guard must
            // reject it and blame the peer before any verification.
            let height = Height::new(1);
            let round = Round::new(Epoch::new(1), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), height, 100);
            let proposal = Proposal::new(round, View::zero(), block.digest());
            let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);

            let (_mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "finalized-delivery-epoch-mismatch",
                VerifierProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (finalization, block).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Invalid,
                "finalization whose epoch mismatches the height's epoch must blame the peer"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_verifies_after_scope_retires() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let height = Height::new(1);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), height, 100);
            let proposal = Proposal::new(round, View::zero(), block.digest());
            let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);
            let application = Application::<B>::manual_ack();

            // The scope survives exactly the admission lookup, so it is gone by
            // the time the batched verification runs.
            let provider = RetiringProvider::default().with(Epoch::zero(), schemes[0].clone(), 1);
            let (_mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "finalized-delivery-scope-retires",
                provider.clone(),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            assert!(
                !provider.retired(Epoch::zero()),
                "no lookup may consume the scope before admission"
            );

            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (finalization, block.clone()).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete),
                "finalization admitted under a live scope must not blame the peer"
            );
            assert!(
                provider.retired(Epoch::zero()),
                "admission must have consumed the scope"
            );
            assert_eq!(application.acknowledged().await, Height::zero());
            assert_eq!(application.acknowledged().await, height);
            assert_eq!(
                application.blocks().get(&height).unwrap().digest(),
                block.digest()
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_rejects_foreign_certificate_after_scope_retires() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let Fixture {
                schemes: foreign, ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // The certificate decodes under epoch 0's scope but was signed by a
            // committee marshal does not know.
            let height = Height::new(1);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), height, 100);
            let proposal = Proposal::new(round, View::zero(), block.digest());
            let finalization = StandardHarness::make_finalization(proposal, &foreign, QUORUM);

            // Retiring the scope after admission must not turn the rejection into
            // an acceptance: the retained scope still verifies the certificate.
            let provider = RetiringProvider::default().with(Epoch::zero(), schemes[0].clone(), 1);
            let (_mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "finalized-delivery-foreign-certificate-scope-retires",
                provider.clone(),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            assert!(
                !provider.retired(Epoch::zero()),
                "no lookup may consume the scope before admission"
            );

            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (finalization, block).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Invalid,
                "certificate from a foreign committee must be rejected"
            );
            assert!(
                provider.retired(Epoch::zero()),
                "admission must have consumed the scope"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_finalized_batch_verifies_each_epoch_under_admission_scope() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Distinct committees per epoch, so a certificate only verifies under
            // its own epoch's scope.
            let Fixture { schemes: first, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let Fixture {
                schemes: second, ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let early_height = Height::new(1);
            let early_block = make_raw_block(Sha256::hash(&[b""]), early_height, 100);
            let early_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(1)),
                    View::zero(),
                    early_block.digest(),
                ),
                &first,
                QUORUM,
            );
            let late_height = Height::new(BLOCKS_PER_EPOCH.get() + 1);
            let late_block = make_raw_block(Sha256::hash(&[b"late"]), late_height, 2100);
            let late_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::new(1), View::new(late_height.get())),
                    View::zero(),
                    late_block.digest(),
                ),
                &second,
                QUORUM,
            );
            let application = Application::<B>::manual_ack();

            // Epoch 0 retires right after its admission lookup while epoch 1
            // stays live. Both deliveries land in one batch, so each epoch group
            // must be verified under the scope its own items were admitted with.
            let provider = RetiringProvider::default()
                .with(Epoch::zero(), first[0].clone(), 1)
                .with(Epoch::new(1), second[0].clone(), usize::MAX);
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "finalized-batch-mixed-scopes",
                provider.clone(),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            assert!(
                !provider.retired(Epoch::zero()),
                "no lookup may consume the scope before admission"
            );

            let mut responses = Vec::new();
            for (height, finalization, block) in [
                (early_height, early_finalization, early_block.clone()),
                (late_height, late_finalization, late_block.clone()),
            ] {
                let (response, response_rx) = oneshot::channel();
                assert!(
                    resolver
                        .enqueue(handler::Message::Deliver {
                            delivery: Delivery {
                                key: handler::Key::Finalized { height },
                                subscribers: NonEmptyVec::new((
                                    handler::Annotation::Height(height),
                                    tracing::Span::none(),
                                )),
                            },
                            value: (finalization, block).encode(),
                            response,
                        })
                        .accepted()
                );
                responses.push(response_rx);
            }
            for response_rx in responses {
                assert_eq!(
                    response_rx.await.expect("delivery response missing"),
                    Outcome::Resolved(Resolution::Complete),
                    "every delivery admitted under a live scope must be accepted"
                );
            }
            assert!(
                provider.retired(Epoch::zero()),
                "admission must have consumed the retired scope"
            );
            assert_eq!(application.acknowledged().await, Height::zero());
            assert_eq!(application.acknowledged().await, early_height);
            assert_eq!(
                mailbox
                    .get_finalization(late_height)
                    .await
                    .map(|finalization| finalization.proposal.payload),
                Some(late_block.digest()),
                "finalization verified under the live epoch's scope must be stored"
            );
        });
    }

    /// A stale finalization at the processed round requests nothing, while a live acquire of a
    /// commitment from that round still fetches it and local ingress satisfies it.
    #[test_traced("WARN")]
    fn test_standard_processed_round_skips_stale_fetch_and_serves_acquisition() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let proposal = Proposal::new(round, View::zero(), block.digest());
            let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);
            let application = Application::<B>::manual_ack();
            let (mailbox, buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "fetch-notarized-processed-round",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            // Processing finalized block 1 prunes round-bound requests through its round.
            assert!(
                mailbox.verified(round, ready(block.clone())).await,
                "verified block should persist before finalization"
            );
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            let retain_floor = resolver.retain_count() + 2;
            assert_eq!(
                application.acknowledged().await,
                Height::new(1),
                "application should receive the finalized block"
            );
            wait_until(
                &context,
                Duration::from_secs(5),
                "processed-round pruning",
                || resolver.retain_count() >= retain_floor,
            )
            .await;

            // A later finalization at the processed round is stale and requests nothing.
            let fetches_before = resolver.fetches().len();
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                round,
                View::zero(),
                Sha256::hash(&[b"missing-at-processed-round"]),
            )
            .await;
            let _ = mailbox.get_processed().await;
            assert_eq!(
                resolver.fetches().len(),
                fetches_before,
                "processed round must suppress stale finalization acquisition"
            );

            // A live caller still acquires a commitment from that round. The barrier verification
            // orders the check after the acquire.
            let missing = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 101);
            let missing_digest = missing.digest();
            let mut subscription = mailbox.acquire(missing_digest);
            let barrier = make_raw_block(block.digest(), Height::new(2), 200);
            assert!(
                mailbox
                    .verified(Round::new(Epoch::zero(), View::new(2)), ready(barrier))
                    .await,
                "barrier verification should be processed"
            );
            assert_eq!(
                resolver.fetches().len(),
                fetches_before + 1,
                "a live caller must acquire despite the processed round"
            );
            assert!(matches!(subscription.try_recv(), Err(TryRecvError::Empty)));

            // Local ingress satisfies the acquisition.
            buffer
                .commitment_subscriptions
                .lock()
                .pop()
                .expect("commitment subscription should be registered")
                .send_lossy(ready(missing));
            assert_eq!(subscription.await.unwrap().digest(), missing_digest);
        });
    }

    #[test_traced("WARN")]
    fn test_standard_finalization_rejects_processed_round_block_fetch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "finalization-processed-round-fetch",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            assert!(mailbox.verified(round, ready(block.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            let retain_floor = resolver.retain_count() + 2;
            assert_eq!(application.acknowledged().await, Height::new(1));
            wait_until(
                &context,
                Duration::from_secs(5),
                "processed-round pruning",
                || resolver.retain_count() >= retain_floor,
            )
            .await;

            let fetches_before = resolver.fetches().len();
            let stale_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    round,
                    View::zero(),
                    Sha256::hash(&[b"missing-finalized-at-processed-round"]),
                ),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, stale_finalization).await;

            let barrier = make_raw_block(block.digest(), Height::new(2), 200);

            assert!(
                mailbox
                    .verified(Round::new(Epoch::zero(), View::new(2)), ready(barrier))
                    .await
            );
            assert_eq!(
                resolver.fetches().len(),
                fetches_before,
                "stale finalization must not enqueue a round-bound block fetch"
            );
        });
    }

    #[test_traced("WARN")]
    #[should_panic(expected = "stored genesis block does not match configured anchor")]
    fn test_standard_restart_rejects_mismatched_genesis_anchor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let partition_prefix = "restart-keeps-existing-genesis";

            let original_genesis =
                make_raw_block(Sha256::hash(&[b"original-genesis"]), Height::zero(), 0);
            let replacement_genesis =
                make_raw_block(Sha256::hash(&[b"replacement-genesis"]), Height::zero(), 1);
            assert_ne!(original_genesis.digest(), replacement_genesis.digest());

            let (mailbox, buffer, resolver, actor_handle) = start_standard_actor(
                context.child("validator"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(ready(original_genesis.clone())),
            )
            .await;
            assert_eq!(
                mailbox.get_block(Height::zero()).await.unwrap().digest(),
                original_genesis.digest()
            );

            actor_handle.abort();
            let _ = actor_handle.await;
            drop(mailbox);
            drop(buffer);
            drop(resolver);

            let (_mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator_restart"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(ready(replacement_genesis.clone())),
            )
            .await;
        });
    }

    #[test_traced("WARN")]
    fn test_standard_processed_round_restored_after_restart() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let partition_prefix = format!("processed-round-restart-{me}");

            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let mut mailbox = mailbox;
            assert_eq!(application.acknowledged().await, Height::zero());

            assert!(mailbox.verified(round, ready(block.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            let retain_floor = resolver.retain_count() + 2;
            assert_eq!(application.acknowledged().await, Height::new(1));
            wait_until(
                &context,
                Duration::from_secs(5),
                "processed-round pruning",
                || resolver.retain_count() >= retain_floor,
            )
            .await;
            assert_eq!(
                mailbox.get_info(Identifier::Latest).await,
                Some((Height::new(1), block.digest()))
            );

            actor_handle.abort();
            let _ = actor_handle.await;
            drop(mailbox);

            let (mailbox, buffer, resolver, _actor_handle) = start_standard_actor(
                context
                    .child("validator_restart")
                    .with_attribute("index", 0),
                &partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            // Restored progress makes a finalization at the processed round stale, while a live
            // caller still acquires a commitment from that round.
            let fetches_before = resolver.fetches().len();
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                round,
                View::zero(),
                Sha256::hash(&[b"missing-after-restart"]),
            )
            .await;
            let _ = mailbox.get_processed().await;
            assert_eq!(
                resolver.fetches().len(),
                fetches_before,
                "processed round must suppress stale finalization acquisition"
            );
            let missing = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 101);
            let missing_digest = missing.digest();
            let mut subscription = mailbox.acquire(missing_digest);
            let barrier = make_raw_block(block.digest(), Height::new(2), 200);
            assert!(
                mailbox
                    .verified(Round::new(Epoch::zero(), View::new(2)), ready(barrier))
                    .await
            );
            assert_eq!(
                resolver.fetches().len(),
                fetches_before + 1,
                "a live caller must acquire despite restored progress"
            );
            assert!(matches!(subscription.try_recv(), Err(TryRecvError::Empty)));

            // Local ingress satisfies the same commitment acquisition.
            buffer
                .commitment_subscriptions
                .lock()
                .pop()
                .expect("commitment subscription should be registered")
                .send_lossy(ready(missing));
            assert_eq!(subscription.await.unwrap().digest(), missing_digest);
        });
    }

    #[test_traced("WARN")]
    fn test_standard_round_floor_does_not_restore_missing_next_block() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let partition_prefix = "round-floor-missing-next-block";

            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let proposal = Proposal::new(round, View::zero(), block.digest());
            let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);

            seed_processed_height(
                context.child("metadata"),
                partition_prefix,
                Height::zero(),
                None,
            )
            .await;
            seed_inconsistent_restart_state(
                context.child("storage"),
                partition_prefix,
                &[],
                &[(Height::new(1), finalization.clone())],
            )
            .await;

            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            StandardHarness::report_finalization(&mut mailbox.clone(), finalization).await;
            let mut subscription = mailbox.acquire(block.digest());
            context.sleep(Duration::from_millis(100)).await;
            assert!(
                matches!(subscription.try_recv(), Err(TryRecvError::Empty)),
                "missing next block must not advance the restored round floor"
            );
            wait_until(
                &context,
                Duration::from_secs(5),
                "commitment fetch after missing-next restart",
                || {
                    resolver.fetches().iter().any(|fetch| {
                        matches!(
                            (&fetch.key, &fetch.subscriber),
                            (
                                handler::Key::Block(commitment),
                                handler::Annotation::Round(request_round),
                            ) if *commitment == block.digest() && *request_round == round
                        )
                    })
                },
            )
            .await;

            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(block.digest()),
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Subscription,
                                tracing::Span::none(),
                            )),
                        },
                        value: block.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("delivery response missing"),
                Outcome::Resolved(Resolution::Complete),
                "block delivery must validate"
            );
            select! {
                result = subscription => {
                    let delivered = result.expect("block subscription should resolve");
                    assert_eq!(delivered.digest(), block.digest());
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("round-floor subscription did not resolve");
                },
            }
        });
    }

    #[test_traced("WARN")]
    fn test_standard_round_floor_restores_unacknowledged_anchor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let partition_prefix = "round-floor-before-anchor-ack";

            let floor_round = Round::new(Epoch::zero(), View::new(5));
            let floor_block = make_raw_block(Sha256::hash(&[b"floor-parent"]), Height::new(5), 500);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(4), floor_block.digest()),
                &schemes,
                QUORUM,
            );

            let (application, started) = HoldingBlockReporter::new_after(Height::zero());
            let (mailbox, buffer, resolver, actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            assert!(
                mailbox
                    .verified(floor_round, ready(floor_block.clone()))
                    .await
            );
            mailbox.set_floor(floor_finalization);
            select! {
                height = started => {
                    assert_eq!(
                        height.expect("floor anchor delivery signal missing"),
                        Height::new(5),
                        "floor anchor should be delivered before the simulated crash"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("floor anchor was not delivered before restart");
                },
            }

            actor_handle.abort();
            let _ = actor_handle.await;
            drop(mailbox);
            drop(buffer);
            drop(resolver);

            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context
                    .child("validator_restart")
                    .with_attribute("index", 0),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            // The restored floor makes a finalization at its round stale, while a live caller still
            // acquires a commitment.
            let fetches_before = resolver.fetches().len();
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                floor_round,
                View::zero(),
                Sha256::hash(&[b"stale-finality-before-anchor-ack"]),
            )
            .await;
            let _ = mailbox.get_processed().await;
            assert_eq!(resolver.fetches().len(), fetches_before);
            let mut subscription = mailbox.acquire(Sha256::hash(&[b"missing-before-anchor-ack"]));
            let barrier = make_raw_block(floor_block.digest(), Height::new(6), 600);
            assert!(
                mailbox
                    .verified(Round::new(Epoch::zero(), View::new(6)), ready(barrier))
                    .await,
                "barrier verification should be processed"
            );
            assert_eq!(
                resolver.fetches().len(),
                fetches_before + 1,
                "live acquisition must survive the restored floor"
            );
            assert!(
                matches!(subscription.try_recv(), Err(TryRecvError::Empty)),
                "durable floor round must preserve local subscriptions after restart"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_set_floor_prunes_round_bound_fetches() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "set-floor-round-prune",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let missing = Sha256::hash(&[b"missing-before-set-floor"]);
            report_finalized(&mut mailbox.clone(), &schemes, round, View::zero(), missing).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "round-bound fetch",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| fetch.key == handler::Key::Block(missing))
                },
            )
            .await;

            mailbox.set_floor(finalization.clone());
            assert!(mailbox.verified(round, ready(block.clone())).await);
            wait_until(
                &context,
                Duration::from_secs(5),
                "round-bound prune",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .all(|fetch| fetch.key != handler::Key::Block(missing))
                },
            )
            .await;
            assert!(
                resolver
                    .active_fetches()
                    .iter()
                    .all(|fetch| fetch.key != handler::Key::Block(missing)),
                "processed finalization after set_floor must prune existing round-bound fetches"
            );

            let fetches_before = resolver.fetches().len();
            report_finalized(
                &mut mailbox.clone(),
                &schemes,
                round,
                View::zero(),
                Sha256::hash(&[b"missing-after-set-floor"]),
            )
            .await;
            let barrier = make_raw_block(block.digest(), Height::new(2), 200);

            assert!(
                mailbox
                    .verified(Round::new(Epoch::zero(), View::new(2)), ready(barrier))
                    .await
            );
            assert_eq!(
                resolver.fetches().len(),
                fetches_before,
                "set_floor must apply the round floor to future fetches"
            );
        });
    }

    /// A finalization for a processed block or a block that closes the gap can
    /// supersede a pending floor. Both must retire its fetch and buffer waiter.
    #[rstest]
    #[test_traced("WARN")]
    fn test_standard_round_floor_advance_releases_superseded_pending_floor(
        #[values(false, true)] close_gap: bool,
    ) {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let partition_prefix = "round-floor-releases-pending-floor";

            // Heights 3 and 4 have no direct finalization. The gap at 5 separates
            // them from the first higher finalization at 6.
            let anchor_round = Round::new(Epoch::zero(), View::new(2));
            let anchor = make_raw_block(Sha256::hash(&[b"anchor-parent"]), Height::new(2), 200);
            let anchor_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    anchor_round,
                    View::new(1),
                    anchor.digest(),
                ),
                &schemes,
                QUORUM,
            );
            let processed_round = Round::new(Epoch::zero(), View::new(3));
            let processed = make_raw_block(anchor.digest(), Height::new(3), 300);
            let processed_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    processed_round,
                    View::new(2),
                    processed.digest(),
                ),
                &schemes,
                QUORUM,
            );
            let next = make_raw_block(processed.digest(), Height::new(4), 400);
            let missing = make_raw_block(next.digest(), Height::new(5), 500);
            let tip = make_raw_block(missing.digest(), Height::new(6), 600);
            let tip_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(6)),
                    View::new(5),
                    tip.digest(),
                ),
                &schemes,
                QUORUM,
            );
            seed_processed_height(
                context.child("metadata"),
                partition_prefix,
                Height::new(3),
                None,
            )
            .await;
            seed_inconsistent_restart_state(
                context.child("storage"),
                partition_prefix,
                &[processed.clone(), next.clone(), tip],
                &[(Height::new(6), tip_finalization)],
            )
            .await;

            // A configured floor for the pruned height 2 block is above the
            // recovered round floor, so marshal fetches it as a pending anchor.
            let application = Application::<B>::manual_ack();
            let buffer = RecordingBuffer::default();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(buffer.clone()),
                Start::Floor(anchor_finalization),
            )
            .await;
            let mut mailbox = mailbox;
            let is_anchor_fetch = |fetch: &FetchRecord| {
                matches!(
                    (&fetch.key, &fetch.subscriber),
                    (
                        handler::Key::Block(commitment),
                        handler::Annotation::Round(round),
                    ) if *commitment == anchor.digest()
                        && *round == anchor_round
                )
            };
            wait_until(
                &context,
                Duration::from_secs(5),
                "floor anchor fetch",
                || resolver.active_fetches().iter().any(is_anchor_fetch),
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
            assert!(
                application.pending_ack_heights().is_empty(),
                "pending floor must hold dispatch until the anchor resolves"
            );

            // The startup floor still waits on the buffer for its anchor.
            assert!(!buffer.commitment_subscription_closed(0));

            // Either certify the processed block or complete the stored run above it.
            //
            //   requested   processed   stored   missing   certified
            //       2           3          4        5          6
            let retains_before = resolver.retain_count();
            let proof = if close_gap {
                let proof = StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(5)),
                        View::new(4),
                        missing.digest(),
                    ),
                    &schemes,
                    QUORUM,
                );
                buffer.insert(missing);
                proof
            } else {
                processed_finalization
            };
            StandardHarness::report_finalization(&mut mailbox, proof).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "round floor advance",
                || resolver.retain_count() > retains_before,
            )
            .await;

            // The superseded anchor releases its buffer waiter.
            assert_eq!(buffer.commitment_subscription_count(), 1);
            while !buffer.commitment_subscription_closed(0) {
                reschedule().await;
            }

            // Delivery resumes without the missing anchor.
            assert!(!resolver.active_fetches().iter().any(is_anchor_fetch));
            select! {
                height = application.acknowledged() => {
                    assert_eq!(height, Height::new(4));
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!(
                        "superseded pending floor stranded dispatch: anchor fetch pruned without releasing the floor"
                    );
                },
            }
        });
    }

    /// When the provider has no verifier for an epoch, in-flight deliveries for that epoch
    /// cannot be validated. They retire their keys without being attributed to the serving
    /// peer, so it is neither credited for bytes marshal could not check nor blamed for them.
    #[test_traced("WARN")]
    fn test_standard_unverifiable_delivery_is_ignored() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|context| async move {
            let (_mailbox, _buffer, resolver, _actor) = start_standard_actor(
                context.child("validator"),
                "stale-finalized-delivery",
                EmptyProvider,
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized {
                                height: Height::new(5)
                            },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(Height::new(5)),
                                tracing::Span::none()
                            )),
                        },
                        value: Bytes::from_static(b"unverifiable"),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(response_rx.await.unwrap(), Outcome::Ignored);
        });
    }

    /// Regression: application delivery of a finalized block must only happen
    /// after the finalized archives are durably synced. Otherwise a crash after
    /// the application observes the block, but before it acknowledges it, can
    /// expose derived state ahead of marshal's height-indexed finalization.
    #[test_traced("WARN")]
    fn test_standard_dispatches_finalized_blocks_after_sync() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let partition_prefix = format!("validator-{me}");
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );

            let (application, started) = HoldingBlockReporter::new_after(Height::zero());
            let (mut mailbox, _buffer, _resolver, actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                application,
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            assert!(mailbox.verified(round, ready(block.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            select! {
                height = started => {
                    assert_eq!(
                        height.expect("delivery signal missing"),
                        Height::new(1),
                        "application should observe the first finalized block"
                    );
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("application should observe block delivery promptly");
                },
            }

            actor_handle.abort();
            let _ = actor_handle.await;
            drop(mailbox);

            let (mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context
                    .child("validator_restart")
                    .with_attribute("index", 0),
                &partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            let recovered = mailbox
                .get_block(Height::new(1))
                .await
                .expect("finalized block must be durable before delivery");
            assert_eq!(
                recovered.digest(),
                block.digest(),
                "restart should recover the delivered finalized block by height"
            );
            assert_eq!(
                mailbox.get_info(Identifier::Latest).await,
                Some((Height::new(1), block.digest())),
                "the delivered finalization must survive restart in the height archive"
            );
        });
    }

    type Finalizations<E = deterministic::Context> =
        prunable::Archive<EightCap, E, D, Finalization<S, D>>;
    type FinalizedBlocks<T = Arc<B>> = prunable::Archive<EightCap, deterministic::Context, D, T>;

    /// Initialize prunable finalized stores for direct actor tests.
    async fn prunable_finalized_stores<T: crate::Block<Digest = D> + Read<Cfg = ()>>(
        context: &deterministic::Context,
        partition_prefix: &str,
    ) -> (Finalizations, FinalizedBlocks<T>) {
        with_certificate_storage(
            context,
            partition_prefix,
            context.child("finalizations_by_height"),
            NZU64!(10),
        )
        .await
    }

    /// The certificate store can use a separate storage worker and section size.
    async fn with_certificate_storage<T, E>(
        context: &deterministic::Context,
        partition_prefix: &str,
        certificates: E,
        items_per_section: NonZeroU64,
    ) -> (Finalizations<E>, FinalizedBlocks<T>)
    where
        T: crate::Block<Digest = D> + Read<Cfg = ()>,
        E: commonware_storage::Context,
    {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let finalizations_by_height = prunable::Archive::init(
            certificates,
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-fbh-metadata"),
                key_partition: format!("{partition_prefix}-fbh-key"),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-fbh-value"),
                compression: None,
                codec_config: S::certificate_codec_config_unbounded(),
                items_per_section,
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-fb-metadata"),
                key_partition: format!("{partition_prefix}-fb-key"),
                key_page_cache: page_cache,
                value_partition: format!("{partition_prefix}-fb-value"),
                compression: None,
                codec_config: (),
                items_per_section: NZU64!(10),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        (finalizations_by_height, finalized_blocks)
    }

    /// Initialize paced prunable finalized stores for direct actor tests.
    async fn paced_finalized_stores(
        context: &deterministic::Context,
        partition_prefix: &str,
        pace: Duration,
    ) -> (PacedStore<Finalizations>, PacedStore<FinalizedBlocks>) {
        let (finalizations_by_height, finalized_blocks) =
            prunable_finalized_stores(context, partition_prefix).await;
        (
            PacedStore {
                inner: finalizations_by_height,
                context: context.child("finalizations_pacer"),
                pace,
            },
            PacedStore {
                inner: finalized_blocks,
                context: context.child("blocks_pacer"),
                pace,
            },
        )
    }

    /// Builds a marshal actor configuration for tests.
    fn test_config<P: Provider<Scope = Epoch, Verifier = S>>(
        partition_prefix: &str,
        provider: P,
        max_pending_acks: NonZeroUsize,
    ) -> Config<P, FixedEpocher, Sequential, B, Digested<B>, D> {
        Config {
            provider,
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks,
            block_codec_config: (),
            partition_prefix: partition_prefix.to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            strategy: Sequential,
        }
    }

    /// Counts full block clones through a zero-byte mock context.
    #[derive(Debug, Default)]
    struct CloneCounter(Arc<AtomicUsize>);

    impl Clone for CloneCounter {
        fn clone(&self) -> Self {
            self.0.fetch_add(1, Ordering::Relaxed);
            Self(Arc::clone(&self.0))
        }
    }

    impl FixedSize for CloneCounter {
        const SIZE: usize = 0;
    }

    impl Write for CloneCounter {
        fn write(&self, _: &mut impl BufMut) {}
    }

    impl Read for CloneCounter {
        type Cfg = ();

        fn read_cfg(_: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
            Ok(Self::default())
        }
    }

    #[test_traced("WARN")]
    fn test_standard_cache_writes_do_not_clone_block_payloads() {
        type CountedBlock = crate::simplex::marshal::mocks::block::Block<D, CloneCounter>;
        const PREFIX: &str = "shared-cache";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = CountedBlock::new::<Sha256>(
                CloneCounter::default(),
                Sha256::hash(&[b""]),
                Height::zero(),
                0,
            );
            let parent = genesis.digest();
            let (finalizations, blocks) = prunable_finalized_stores(&context, PREFIX).await;
            let (actor, mailbox, _) = Actor::<_, Standard<CountedBlock>, _, _, _, _, _>::init(
                context.child("actor"),
                finalizations,
                blocks,
                Config {
                    provider: ConstantProvider::new(schemes[0].clone()),
                    epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                    start: Start::Genesis(ready(genesis)),
                    mailbox_size: NZUsize!(100),
                    view_retention: ViewDelta::new(10),
                    max_repair: NZUsize!(10),
                    max_pending_acks: NZUsize!(1),
                    block_codec_config: (),
                    partition_prefix: PREFIX.to_string(),
                    prunable_items_per_section: NZU64!(10),
                    replay_buffer: NZUsize!(1024),
                    key_write_buffer: NZUsize!(1024),
                    value_write_buffer: NZUsize!(1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    strategy: Sequential,
                },
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let _actor_handle = actor.start_unbuffered(
                Application::<CountedBlock>::default(),
                (resolver_rx, resolver),
            );

            for (view, certified) in [(1, false), (2, true)] {
                let round = Round::new(Epoch::zero(), View::new(view));
                let block = Arc::new(CountedBlock::new::<Sha256>(
                    CloneCounter::default(),
                    parent,
                    Height::new(1),
                    view,
                ));

                // Keep an external owner through both insertion and duplicate delivery
                for _ in 0..2 {
                    let durable = if certified {
                        mailbox
                            .certified(
                                round,
                                Digested::precomputed(Arc::clone(&block), block.digest()),
                            )
                            .await
                    } else {
                        mailbox
                            .verified(
                                round,
                                Digested::precomputed(Arc::clone(&block), block.digest()),
                            )
                            .await
                    };
                    assert!(durable);
                    assert_eq!(
                        block.context.0.load(Ordering::Relaxed),
                        0,
                        "cache persistence must not clone the block payload (certified={certified})"
                    );
                    assert_eq!(
                        mailbox.get_block(&block.digest()).await.unwrap().digest(),
                        block.digest()
                    );
                }
            }
        });
    }

    /// A slow finalized-archive sync must not block the marshal mailbox.
    ///
    /// Processing a finalization requires making the finalized archives
    /// durable before the block is dispatched to the application, but the
    /// sync itself must not serialize unrelated mailbox traffic: a
    /// `get_verified` (a pure prunable-cache read) issued while the sync is in
    /// flight must be answered immediately.
    ///
    /// Paces both finalized stores so sync completion takes 100ms of
    /// deterministic time, processes a finalization, issues `get_verified` 1ms
    /// later, and asserts that (1) the read is served while the sync is still
    /// in flight and (2) the finalized block reaches the application only
    /// after the paced sync completes (the durability barrier).
    #[test_traced("WARN")]
    fn test_standard_finalization_sync_does_not_block_mailbox() {
        const PACE: Duration = Duration::from_millis(100);
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let config = test_config(
                "paced-finalized-sync",
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            );
            let (finalizations_by_height, finalized_blocks) =
                paced_finalized_stores(&context, "paced-finalized-sync", PACE).await;
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                config,
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::default();
            let _actor_handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver));

            // Wait for the genesis block to flow through dispatch so the ack
            // pipeline is idle before the measurement starts.
            wait_until(
                &context,
                Duration::from_secs(1),
                "genesis dispatched",
                || application.blocks().contains_key(&Height::zero()),
            )
            .await;

            // Store a verified block for round 1 in the (unpaced) prunable cache.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            assert!(mailbox.verified(round, ready(block.clone())).await);

            // Report the finalization: the actor buffers the block into the
            // finalized archives and starts the paced 100ms sync.
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            let finalized_at = context.current();
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            // Issue a get_verified 1ms later: it must not queue behind the sync.
            context.sleep(Duration::from_millis(1)).await;
            let requested_at = context.current();
            let verified = mailbox.get_verified(round).await;
            let elapsed = context
                .current()
                .duration_since(requested_at)
                .expect("time went backwards");
            assert_eq!(
                verified.expect("verified block missing").digest(),
                block.digest()
            );
            tracing::info!(?elapsed, "get_verified answered");
            assert!(
                elapsed < Duration::from_millis(5),
                "get_verified queued behind the finalized-archive sync: took {elapsed:?}"
            );

            // Durability barrier: the finalized block must not reach the
            // application until the paced sync completes.
            assert!(
                !application.blocks().contains_key(&Height::new(1)),
                "block dispatched before the finalized archives were durable"
            );
            context.sleep(Duration::from_millis(90)).await;
            assert!(
                !application.blocks().contains_key(&Height::new(1)),
                "block dispatched before the finalized archives were durable"
            );
            wait_until(
                &context,
                Duration::from_millis(50),
                "finalized block dispatched",
                || application.blocks().contains_key(&Height::new(1)),
            )
            .await;
            let dispatched = context
                .current()
                .duration_since(finalized_at)
                .expect("time went backwards");
            tracing::info!(?dispatched, "finalized block dispatched");
            assert!(
                dispatched >= PACE,
                "block dispatched before the paced sync completed: {dispatched:?}"
            );
        });
    }

    /// A buffered finalized-archive write must freeze dispatch even when a
    /// stale floor anchor triggers dispatch before the batch's sync starts.
    ///
    /// Within one resolver batch, a repair delivery can buffer a block at the
    /// dispatch frontier and a later delivery can resolve a pending floor
    /// anchor whose height is at or below the processed height. That anchor
    /// path calls `try_dispatch_blocks` mid-batch, before the batch-end
    /// `start_finalized_sync` runs, so dispatch must be gated by the write
    /// itself (via `DispatchGate::defer`) rather than by a started sync.
    /// Without the gate, the frontier block reaches the application while its
    /// archive write is still buffered, and a crash after the application ack
    /// could durably advance the processed floor past a lost write.
    ///
    /// The stale anchor models adversarial input: a verified finalization at
    /// a round above the round floor naming a block marshal never stored at a
    /// height it already processed. Marshal cannot cross-check certificates
    /// against each other, so it must stay crash-safe when one lands in
    /// `apply_floor`'s stale-anchor branch.
    ///
    /// The two repair blocks are delivered in ascending height order, so the
    /// batch entry must keep the lowest written height. Tracking the latest
    /// write instead would leave the gate above the first block and let it
    /// dispatch non-durably.
    #[test_traced("WARN")]
    fn test_standard_stale_floor_anchor_holds_dispatch_until_durable() {
        const PACE: Duration = Duration::from_millis(100);
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let config = test_config(
                "stale-floor-anchor",
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(4),
            );

            // The finalization of the higher repair block is durable before the actor starts, so
            // the finalization barrier admits both repair blocks and only the dispatch gate holds
            // them.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let next = make_raw_block(block.digest(), Height::new(2), 200);
            let above = make_raw_block(next.digest(), Height::new(3), 300);
            let above_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(3)),
                    View::new(2),
                    above.digest(),
                ),
                &schemes,
                QUORUM,
            );
            let (seeded, _) =
                prunable_finalized_stores::<Arc<B>>(&context, "stale-floor-anchor").await;
            seeded
                .put(3, above.digest(), &above_finalization)
                .await
                .expect("seeded finalization must be stored")
                .sync()
                .await
                .expect("seeded finalization must sync");
            let storage = context.child("paced");
            let (finalizations_by_height, finalized_blocks) =
                paced_finalized_stores(&storage, "stale-floor-anchor", PACE).await;
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                config,
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::default();
            let _actor_handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver.clone()));

            // Finalize block 1 and wait until the application has acknowledged
            // it, so the processed height reaches the anchor height below.
            let round = Round::new(Epoch::zero(), View::new(1));
            assert!(mailbox.verified(round, ready(block.clone())).await);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "block 1 processed",
                || parse_processed_height(&context.encode()) == Some(1),
            )
            .await;

            // Install a pending floor anchor for a forked block at height 1:
            // a valid certificate at a round above the round floor whose block
            // is unknown locally, so marshal fetches it. Its height (at or
            // below the processed height) routes the arriving anchor into the
            // stale-anchor branch.
            let fork = make_raw_block(genesis.digest(), Height::new(1), 999);
            let fork_finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(5)),
                    View::new(4),
                    fork.digest(),
                ),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(fork_finalization);
            wait_until(&context, Duration::from_secs(5), "anchor fetch", || {
                resolver.fetches().iter().any(|fetch| {
                    matches!(
                        fetch.key,
                        handler::Key::Block(commitment)
                            if commitment == fork.digest()
                    )
                })
            })
            .await;
            let anchor_fetch = resolver
                .fetches()
                .into_iter()
                .find(|fetch| {
                    matches!(
                        fetch.key,
                        handler::Key::Block(commitment)
                            if commitment == fork.digest()
                    )
                })
                .expect("anchor fetch missing");

            // Finalizations of heights 2 and 3 start round-bound requests for their bodies.
            let next = make_raw_block(block.digest(), Height::new(2), 200);
            let above = make_raw_block(next.digest(), Height::new(3), 300);
            for block in [&next, &above] {
                let round = Round::new(Epoch::zero(), View::new(block.height().get()));
                report_finalized(&mut mailbox, &schemes, round, View::zero(), block.digest()).await;
            }
            let _ = mailbox.get_processed().await;
            for block in [&next, &above] {
                assert!(resolver.fetches().iter().any(|fetch| {
                    fetch.key == handler::Key::Block(block.digest())
                        && matches!(fetch.subscriber, handler::Annotation::Round(_))
                }));
            }

            // Enqueue all deliveries back-to-back (no intervening await) so
            // the actor drains them in a single resolver batch: two repair
            // blocks at and above the dispatch frontier (buffered
            // finalized-archive writes, ascending), then the stale floor
            // anchor.
            let (next_response, next_response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(next.digest()),
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(Height::new(2)),
                                tracing::Span::none(),
                            )),
                        },
                        value: next.encode(),
                        response: next_response,
                    })
                    .accepted()
            );
            let (above_response, above_response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(above.digest()),
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(Height::new(3)),
                                tracing::Span::none(),
                            )),
                        },
                        value: above.encode(),
                        response: above_response,
                    })
                    .accepted()
            );
            let (anchor_response, anchor_response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: anchor_fetch.key,
                            subscribers: NonEmptyVec::new((
                                anchor_fetch.subscriber,
                                tracing::Span::none()
                            )),
                        },
                        value: fork.encode(),
                        response: anchor_response,
                    })
                    .accepted()
            );
            let delivered_at = context.current();
            assert_eq!(
                next_response_rx.await.expect("repair response missing"),
                Outcome::Resolved(Resolution::Complete),
                "repair block delivery should validate"
            );
            assert_eq!(
                above_response_rx.await.expect("repair response missing"),
                Outcome::Resolved(Resolution::Complete),
                "repair block delivery should validate"
            );
            assert_eq!(
                anchor_response_rx.await.expect("anchor response missing"),
                Outcome::Resolved(Resolution::Complete),
                "anchor delivery should validate"
            );

            // Durability barrier: the stale-anchor branch runs dispatch before
            // the batch's sync starts, so the repair block at height 2 must
            // stay held until the paced sync completes.
            context.sleep(Duration::from_millis(1)).await;
            assert!(
                !application.blocks().contains_key(&Height::new(2)),
                "block dispatched before the finalized archives were durable"
            );
            context.sleep(Duration::from_millis(90)).await;
            assert!(
                !application.blocks().contains_key(&Height::new(2)),
                "block dispatched before the finalized archives were durable"
            );
            wait_until(
                &context,
                Duration::from_millis(50),
                "repair blocks dispatched",
                || application.blocks().contains_key(&Height::new(3)),
            )
            .await;
            assert!(application.blocks().contains_key(&Height::new(2)));
            let dispatched = context
                .current()
                .duration_since(delivered_at)
                .expect("time went backwards");
            tracing::info!(?dispatched, "repair blocks dispatched");
            assert!(
                dispatched >= PACE,
                "block dispatched before the paced sync completed: {dispatched:?}"
            );
        });
    }

    /// Overlapping pooled syncs must release the dispatch gate per batch.
    ///
    /// Two finalizations arrive 50ms apart, each starting its own paced 100ms
    /// sync. The first sync covers only the first write, so block 1 must
    /// dispatch as soon as that sync completes while block 2 stays held until
    /// the second sync completes. This pins the batch accounting in
    /// `start_finalized_sync`: if the second write were folded into the first
    /// sync's batch, that sync's completion would release a write it never
    /// covered.
    #[test_traced("WARN")]
    fn test_standard_overlapping_finalized_syncs_release_per_batch() {
        const PACE: Duration = Duration::from_millis(100);
        const STAGGER: Duration = Duration::from_millis(50);
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let config = test_config(
                "overlapping-finalized-syncs",
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(4),
            );
            let (finalizations_by_height, finalized_blocks) =
                paced_finalized_stores(&context, "overlapping-finalized-syncs", PACE).await;
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                config,
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::default();
            let _actor_handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            wait_until(
                &context,
                Duration::from_secs(5),
                "genesis processed",
                || application.blocks().contains_key(&Height::zero()),
            )
            .await;

            // Stagger the finalizations so their pooled syncs overlap.
            let [first, second] = verified_pair(&mailbox, &schemes).await;
            let started_at = context.current();
            StandardHarness::report_finalization(&mut mailbox, first).await;
            context.sleep(STAGGER).await;
            StandardHarness::report_finalization(&mut mailbox, second).await;

            // Block 1 dispatches as soon as the first sync completes, without
            // waiting for the second sync.
            wait_until(
                &context,
                Duration::from_millis(150),
                "first block dispatched",
                || application.blocks().contains_key(&Height::new(1)),
            )
            .await;
            let first_dispatched = context
                .current()
                .duration_since(started_at)
                .expect("time went backwards");
            tracing::info!(?first_dispatched, "first block dispatched");
            assert!(
                first_dispatched >= PACE,
                "block dispatched before its sync completed: {first_dispatched:?}"
            );
            assert!(
                first_dispatched < STAGGER + PACE,
                "first block waited for the second sync: {first_dispatched:?}"
            );

            // Block 2 stays held until its own sync completes.
            assert!(
                !application.blocks().contains_key(&Height::new(2)),
                "block dispatched before its sync completed"
            );
            context.sleep(Duration::from_millis(20)).await;
            assert!(
                !application.blocks().contains_key(&Height::new(2)),
                "block dispatched before its sync completed"
            );
            wait_until(
                &context,
                Duration::from_millis(50),
                "second block dispatched",
                || application.blocks().contains_key(&Height::new(2)),
            )
            .await;
            let second_dispatched = context
                .current()
                .duration_since(started_at)
                .expect("time went backwards");
            tracing::info!(?second_dispatched, "second block dispatched");
            assert!(
                second_dispatched >= STAGGER + PACE,
                "block dispatched before its sync completed: {second_dispatched:?}"
            );
        });
    }

    /// Store two consecutive blocks and sign their finalizations without reporting them.
    async fn verified_pair(
        mailbox: &Mailbox<S, Standard<B>>,
        schemes: &[S],
    ) -> [Finalization<S, D>; 2] {
        let [(one, first), (two, second)] = harness::finalized_chain::<StandardHarness, 2>(schemes);
        assert!(mailbox.verified(first.round(), one).await);
        assert!(mailbox.verified(second.round(), two).await);
        [first, second]
    }

    /// A floor or pooled flush can observe a stopped recovery marker. The actor
    /// must stop using the archive and leave the affected block undelivered.
    #[rstest]
    #[case::closed(commonware_runtime::Error::Closed)]
    #[case::aborted(commonware_runtime::Error::Aborted)]
    #[case::failure(commonware_runtime::Error::WriteFailed)]
    fn test_standard_sync_observes_marker_shutdown(
        #[case] error: commonware_runtime::Error,
        #[values(true, false)] floor: bool,
    ) {
        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_catch_panics(true)
                .with_timeout(Some(Duration::from_secs(15))),
        );
        runner.start(|mut context| async move {
            // Keep each certificate in its own section so it has its own recovery marker.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let prefix = "floor-marker";
            let pending = PendingSyncs::default();
            let certificates = DelayedSyncContext {
                inner: context.child("certificates"),
                pending: pending.clone(),
            };
            let (certificates, blocks) =
                with_certificate_storage(&context, prefix, certificates, NZU64!(1)).await;
            let pace = Duration::from_millis(100);
            let blocks = PacedStore {
                inner: blocks,
                context: context.child("pace"),
                pace,
            };
            let config = test_config(
                prefix,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(4),
            );
            let (actor, mut mailbox, _) =
                Actor::init(context.child("actor"), certificates, blocks, config).await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::default();
            let actor = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));

            // Only section 1 has proven data when the covering sync starts.
            //
            // floor    start 1, start 2 -> finish 1 -> set floor 2
            // pooled   start 1          -> finish 1 -> start 2
            let [first, second] = verified_pair(&mailbox, &schemes).await;
            StandardHarness::report_finalization(&mut mailbox, first).await;
            let _ = mailbox.get_processed().await;
            if floor {
                StandardHarness::report_finalization(&mut mailbox, second.clone()).await;
                let _ = mailbox.get_processed().await;
            }
            let _ = mailbox.get_processed().await;
            assert_eq!(pending.starts(), if floor { 4 } else { 2 });
            release_next_pending_syncs(&pending, 2);
            context.sleep(pace).await;
            while mailbox.get_processed().await != Some(Processed::Block(Height::new(1))) {
                reschedule().await;
            }

            // Lose the marker for 1 before the certificate data for 2 finishes.
            let started = context.current();
            if floor {
                mailbox.set_floor(second);
            } else {
                StandardHarness::report_finalization(&mut mailbox, second).await;
            }
            wait_until(
                &context,
                Duration::from_secs(5),
                "first marker submitted",
                || pending.starts() >= 5,
            )
            .await;
            assert_eq!(pending.starts(), 5);
            assert_eq!(pending.completions(), 2);
            let marker = pending.lock().pop().unwrap();
            let fatal = matches!(error, commonware_runtime::Error::WriteFailed);
            if matches!(error, commonware_runtime::Error::Closed) {
                drop(marker.release);
            } else {
                marker.release.send(Err(error)).unwrap();
            }
            release_next_pending_syncs(&pending, 2);

            // Latest always reads on the actor. Even while the block sync is
            // outstanding, the failed certificate store cannot serve a lookup.
            marker.blocked.await.unwrap();
            assert!(context.current() < started + pace);
            assert!(mailbox.get_info(Identifier::Latest).await.is_none());

            // Only an actual storage failure should panic the actor.
            let result = actor.await;
            assert_eq!(pending.completions(), 4);
            assert!(!application.blocks().contains_key(&Height::new(2)));
            if fatal {
                assert!(matches!(result, Err(commonware_runtime::Error::Exited)));
            } else {
                result.expect("an interrupted sync must stop cleanly");
            }
        });
    }

    const BLOCK_PACE: Duration = Duration::from_secs(1);

    /// Start an actor with independently gated cache and certificate writes and a paced block store.
    async fn delayed_cache(
        context: &mut deterministic::Context,
        buffer: RecordingBuffer,
        finalized: PendingSyncs,
    ) -> (Vec<S>, PendingSyncs, Mailbox<S, Standard<B>>, Handle<()>) {
        // Cache and finalization writes can complete independently.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
        let prefix = "cache-marker";
        let pending = PendingSyncs::default();
        let cache = DelayedSyncContext {
            inner: context.child("actor"),
            pending: pending.clone(),
        };
        let certificates = DelayedSyncContext {
            inner: context.child("certificates"),
            pending: finalized,
        };
        let (certificates, blocks) =
            with_certificate_storage(context, prefix, certificates, NZU64!(10)).await;
        let blocks = PacedStore {
            inner: blocks,
            context: context.child("blocks"),
            pace: BLOCK_PACE,
        };
        let mut config = test_config(
            prefix,
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(4),
        );
        config.prunable_items_per_section = NZU64!(1);
        let (actor, mailbox, _) =
            drive_pending_syncs(&pending, Actor::init(cache, certificates, blocks, config)).await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let actor = actor.start(Application::<B>::default(), buffer, (resolver_rx, resolver));
        drive_pending_syncs(&pending, async {
            while mailbox.get_processed().await != Some(Processed::Block(Height::zero())) {
                reschedule().await;
            }
        })
        .await;

        (schemes, pending, mailbox, actor)
    }

    /// Two reports share a certificate. Only the second also writes a block.
    #[rstest]
    fn test_overlapping_notarization_shutdown(#[values(true, false)] failed: bool) {
        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_catch_panics(true)
                .with_timeout(Some(Duration::from_secs(15))),
        );
        runner.start(|mut context| async move {
            // Keep an unrelated finalized archive write parked through shutdown.
            let buffer = RecordingBuffer::default();
            let finalized = PendingSyncs::default();
            let (schemes, pending, mut mailbox, actor) =
                delayed_cache(&mut context, buffer.clone(), finalized.clone()).await;
            let [(one, first), (block, second)] =
                harness::finalized_chain::<StandardHarness, 2>(&schemes);
            drive_pending_syncs(&pending, async {
                assert!(mailbox.verified(first.proposal.round, one).await);
                StandardHarness::report_finalization(&mut mailbox, first).await;
                assert!(mailbox.get_processed().await.is_some());
                assert!(mailbox.get_processed().await.is_some());
            })
            .await;
            assert_eq!(finalized.lock().len(), 2);

            // The next certificate arrives without its block.
            let report = StandardHarness::make_notarization(second.proposal, &schemes, QUORUM);
            let starts = pending.starts();
            StandardHarness::report_notarization(&mut mailbox, report.clone()).await;
            for _ in 0..2 {
                assert!(mailbox.get_processed().await.is_some());
            }
            assert_eq!(pending.starts(), starts + 2);

            // The duplicate covers the same certificate and starts the block writes.
            buffer.insert(block.inner().clone());
            StandardHarness::report_notarization(&mut mailbox, report).await;
            for _ in 0..2 {
                assert!(mailbox.get_processed().await.is_some());
            }
            assert_eq!(pending.starts(), starts + 4);

            // Interrupt the shared certificate or fail the block while the other write waits.
            //
            //                 certificate   block
            // index and value     0  1       2  3
            if failed {
                let block = pending.lock().remove(2);
                block
                    .release
                    .send(Err(commonware_runtime::Error::WriteFailed))
                    .unwrap();
            } else {
                drop(next_pending_sync(&pending).release);
            }

            // Neither outcome depends on the stalled archive.
            let result = actor.await;
            if failed {
                assert!(
                    matches!(result, Err(commonware_runtime::Error::Exited)),
                    "a duplicate report must surface its block write failure"
                );
            } else {
                result.expect("interrupted certificate must stop cleanly");
            }
        });
    }

    /// A stalled certificate must not delay a ready failure on a later report.
    #[test]
    fn test_notarization_failure_while_earlier_report_is_pending() {
        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_catch_panics(true)
                .with_timeout(Some(Duration::from_secs(15))),
        );
        runner.start(|mut context| async move {
            // Only the first report has a local block.
            let buffer = RecordingBuffer::default();
            let (schemes, pending, mut mailbox, actor) =
                delayed_cache(&mut context, buffer.clone(), PendingSyncs::default()).await;
            let [(block, first), (_, second)] =
                harness::finalized_chain::<StandardHarness, 2>(&schemes);
            buffer.insert(block.inner().clone());
            for certificate in [first, second] {
                let report =
                    StandardHarness::make_notarization(certificate.proposal, &schemes, QUORUM);
                StandardHarness::report_notarization(&mut mailbox, report).await;
                assert!(mailbox.get_processed().await.is_some());
            }

            // Fail only the second report. Both writes in the first stay pending.
            //
            //                   certificate 1    block 1    certificate 2
            // index and value       0  1          2  3          4  5
            assert_eq!(pending.lock().len(), 6);
            let failed = pending.lock().remove(4);
            failed
                .release
                .send(Err(commonware_runtime::Error::WriteFailed))
                .unwrap();

            // The actor drives all reports concurrently.
            select! {
                result = actor => assert!(matches!(result, Err(commonware_runtime::Error::Exited))),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("the second failure must surface while the first write is pending")
                },
            }
        });
    }

    /// A floor interruption ends the actor even when a notarization supplied its block. The
    /// notarization is still buffered then, and no flush of it starts.
    #[test]
    fn test_interrupted_floor_abandons_notarization() {
        deterministic::Runner::timed(Duration::from_secs(15)).start(|mut context| async move {
            // Request a floor whose block is missing.
            let buffer = RecordingBuffer::default();
            let finalized = PendingSyncs::default();
            let (schemes, cache, mut mailbox, actor) =
                delayed_cache(&mut context, buffer.clone(), finalized.clone()).await;
            let [(block, first)] = harness::finalized_chain::<StandardHarness, 1>(&schemes);
            let report =
                StandardHarness::make_notarization(first.proposal.clone(), &schemes, QUORUM);
            mailbox.set_floor(first);
            let processed = drive_pending_syncs(&cache, mailbox.get_processed()).await;
            assert_eq!(processed, Some(Processed::Block(Height::zero())));
            assert_eq!(buffer.commitment_subscription_count(), 1);

            // Only the notarization's lookup can supply the block, which then waits on the floor
            // archives.
            let before = cache.starts();
            cache.unblock();
            buffer.insert(block.inner().clone());
            let earliest_block_sync = context.current() + BLOCK_PACE;
            StandardHarness::report_notarization(&mut mailbox, report).await;
            while finalized.starts() < 2 {
                reschedule().await;
            }
            assert_eq!(cache.starts(), before);

            // Interrupt the floor proof while the block write is still pending.
            drop(next_pending_sync(&finalized).release);
            release_next_pending_syncs(&finalized, 1);
            actor.await.expect("interrupted floor must stop cleanly");
            assert!(context.current() < earliest_block_sync);
        });
    }

    /// An interrupted marker stops the actor even if the report also started a block write.
    #[rstest]
    fn test_cache_marker_shutdown(#[values(false, true)] with_block: bool) {
        deterministic::Runner::timed(Duration::from_secs(15)).start(|mut context| async move {
            // Settle view 1 so the next sync starts its recovery marker.
            let buffer = RecordingBuffer::default();
            let (schemes, pending, mut mailbox, actor) =
                delayed_cache(&mut context, buffer.clone(), PendingSyncs::default()).await;
            let [(block, first), (_, second)] =
                harness::finalized_chain::<StandardHarness, 2>(&schemes);
            let first = StandardHarness::make_notarization(first.proposal, &schemes, QUORUM);
            let before = pending.completions();
            StandardHarness::report_notarization(&mut mailbox, first.clone()).await;
            for _ in 0..2 {
                let _ = mailbox.get_processed().await;
            }
            release_next_pending_syncs(&pending, 2);
            while pending.completions() < before + 2 {
                reschedule().await;
            }

            if with_block {
                // Close the earlier marker and leave the newly available block pending.
                buffer.insert(block.inner().clone());
                let starts = pending.starts();
                pending.arm();
                let marker = next_pending_sync(&pending);
                drop(marker.release);
                StandardHarness::report_notarization(&mut mailbox, first).await;
                marker.blocked.await.unwrap();
                assert_eq!(pending.starts(), starts + 3);
            } else {
                // A new view writes two data blobs before starting the marker.
                let next = StandardHarness::make_notarization(second.proposal, &schemes, QUORUM);
                StandardHarness::report_notarization(&mut mailbox, next).await;
                for _ in 0..2 {
                    let _ = mailbox.get_processed().await;
                }
                assert_eq!(pending.lock().len(), 3);
                let marker = pending.lock().pop().unwrap();
                drop(marker.release);
                release_next_pending_syncs(&pending, 2);
                marker.blocked.await.unwrap();
                assert_eq!(pending.completions(), before + 4);
                assert!(mailbox.get_processed().await.is_none());
            }

            actor.await.expect("interrupted cache must stop cleanly");
        });
    }

    /// A stopped notarization marker cannot hide a block write failure from the certifier.
    #[rstest]
    #[case::closed(commonware_runtime::Error::Closed)]
    #[case::aborted(commonware_runtime::Error::Aborted)]
    #[should_panic(expected = "failed to sync certified")]
    fn test_certified_reports_block_failure_during_shutdown(
        #[case] error: commonware_runtime::Error,
    ) {
        deterministic::Runner::timed(Duration::from_secs(15)).start(|mut context| async move {
            let (schemes, pending, mut mailbox, _actor) = delayed_cache(
                &mut context,
                RecordingBuffer::default(),
                PendingSyncs::default(),
            )
            .await;

            // The certificate arrives without the block. Its data is durable
            // before the certify request starts its recovery marker.
            let [(block, certificate)] = harness::finalized_chain::<StandardHarness, 1>(&schemes);
            let round = certificate.round();
            let notarization =
                StandardHarness::make_notarization(certificate.proposal, &schemes, QUORUM);
            let before = pending.completions();
            StandardHarness::report_notarization(&mut mailbox, notarization).await;
            let _ = mailbox.get_processed().await;
            release_next_pending_syncs(&pending, 2);
            while pending.completions() < before + 2 {
                reschedule().await;
            }

            // Let the actor hand off both results before the caller observes either.
            let mut certify = Box::pin(mailbox.certified(round, block));
            assert!(futures::poll!(&mut certify).is_pending());
            let _ = mailbox.get_processed().await;
            assert_eq!(pending.lock().len(), 3);
            let index = next_pending_sync(&pending);
            let value = next_pending_sync(&pending);
            let marker = next_pending_sync(&pending);
            marker.release.send(Err(error)).unwrap();
            index
                .release
                .send(Err(commonware_runtime::Error::WriteFailed))
                .unwrap();
            value.release.send(Ok(())).unwrap();
            let _ = certify.await;
        });
    }

    /// Dispatch preserves the buffered block object without rereading it from the archive.
    #[test_traced("WARN")]
    fn test_standard_dispatch_delivers_staged_block_without_archive_read() {
        const PARTITION_PREFIX: &str = "staged-dispatch";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (finalizations_by_height, finalized_blocks) =
                prunable_finalized_stores(&context, PARTITION_PREFIX).await;
            let finalized_blocks =
                Recording::new(finalized_blocks, |block: &Arc<B>| Arc::as_ptr(block).addr());
            let ops = finalized_blocks.ops();
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                test_config(
                    PARTITION_PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::default();
            let buffer = RecordingBuffer::default();
            let _actor_handle =
                actor.start(application.clone(), buffer.clone(), (resolver_rx, resolver));

            // Genesis is dispatched from the archive and acknowledged on
            // delivery, so the pipeline is idle before the finalization arrives.
            while !application.blocks().contains_key(&Height::zero()) {
                reschedule().await;
            }

            // Finalize a block the buffer serves.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            buffer.insert(block.clone());
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            while !application.blocks().contains_key(&Height::new(1)) {
                reschedule().await;
            }

            let delivered = application
                .blocks()
                .get(&Height::new(1))
                .cloned()
                .expect("finalized block dispatched");
            assert_eq!(delivered.digest(), block.digest());
            assert!(
                buffer
                    .last_handed()
                    .and_then(|handed| handed.upgrade())
                    .is_some_and(|handed| Arc::ptr_eq(&handed, &delivered)),
                "dispatch must deliver the block object the buffer handed to marshal"
            );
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

    fn staged_dispatch_deduplicates_finalizations(preexisting: bool) {
        const PARTITION_PREFIX: &str = "staged-dedup";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let (finalizations_by_height, mut finalized_blocks) =
                prunable_finalized_stores(&context, PARTITION_PREFIX).await;
            if preexisting {
                finalized_blocks = finalized_blocks
                    .put_sync(
                        block.height().get(),
                        block.digest(),
                        &Arc::new(block.clone()),
                    )
                    .await
                    .unwrap();
            }
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                test_config(
                    PARTITION_PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let buffer = RecordingBuffer::default();
            let _actor_handle =
                actor.start(application.clone(), buffer.clone(), (resolver_rx, resolver));

            // Hold genesis so both finalizations precede dispatch at height one
            while application.pending_ack_heights() != vec![Height::zero()] {
                reschedule().await;
            }

            // Repeated finalizations retain the first staged object
            buffer.insert(block.clone());
            let finalization = StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(1)),
                    View::zero(),
                    block.digest(),
                ),
                &schemes,
                QUORUM,
            );
            let mut handed = Vec::new();
            for _ in 0..2 {
                StandardHarness::report_finalization(&mut mailbox, finalization.clone()).await;

                // The actor answers this request after the finalization arm has run
                let _ = mailbox.get_processed().await;
                let archived = mailbox.get_block(Height::new(1)).await.unwrap();
                assert_eq!(archived.digest(), block.digest());
                handed.push(
                    buffer
                        .last_handed()
                        .expect("buffer must have served the finalized block"),
                );
            }
            assert!(
                handed[0].upgrade().is_some(),
                "the first buffered object must remain staged even if already archived"
            );
            assert!(
                handed[1].upgrade().is_none(),
                "a duplicate finalization must not replace the staged object"
            );

            assert_eq!(application.acknowledged().await, Height::zero());
            while !application.blocks().contains_key(&Height::new(1)) {
                reschedule().await;
            }
            let delivered = application.blocks()[&Height::new(1)].clone();
            assert!(
                handed[0]
                    .upgrade()
                    .is_some_and(|block| Arc::ptr_eq(&block, &delivered)),
                "dispatch must reuse the first staged object"
            );
            let archived = mailbox.get_block(Height::new(1)).await.unwrap();
            assert_eq!(
                delivered.digest(),
                archived.digest(),
                "dispatch must deliver the block retained by the archive"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_staged_dispatch_deduplicates_finalizations() {
        staged_dispatch_deduplicates_finalizations(false);
    }

    #[test_traced("WARN")]
    fn test_standard_staged_dispatch_deduplicates_preexisting_block() {
        staged_dispatch_deduplicates_finalizations(true);
    }

    /// Staging retains at most twice the ack capacity until dispatch or a floor skips the blocks.
    fn staged_blocks_bounded(skip_to_floor: bool) {
        const PARTITION_PREFIX: &str = "staged-bounded";
        const ANCHOR_HEIGHT: u64 = 5;
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (finalizations_by_height, finalized_blocks) =
                prunable_finalized_stores(&context, PARTITION_PREFIX).await;
            let finalized_blocks =
                Recording::new(finalized_blocks, |block: &Arc<B>| Arc::as_ptr(block).addr());
            let ops = finalized_blocks.ops();
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                test_config(
                    PARTITION_PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let buffer = RecordingBuffer::default();
            let _actor_handle =
                actor.start(application.clone(), buffer.clone(), (resolver_rx, resolver));

            // Hold the genesis acknowledgement so nothing else can dispatch
            while application.pending_ack_heights() != vec![Height::zero()] {
                reschedule().await;
            }

            // Build a chain whose tip is the floor anchor
            let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
            let mut chain = Vec::new();
            for i in 1..=ANCHOR_HEIGHT {
                let block = make_raw_block(parent, Height::new(i), i);
                parent = block.digest();
                chain.push(block);
            }

            // Two blocks fit in staging. A third must not displace either.
            let mut handed = Vec::new();
            for block in &chain[..3] {
                let height = block.height();
                let round = Round::new(Epoch::zero(), View::new(height.get()));
                buffer.insert(block.clone());
                let finalization = StandardHarness::make_finalization(
                    Proposal::new(round, View::new(height.get() - 1), block.digest()),
                    &schemes,
                    QUORUM,
                );
                StandardHarness::report_finalization(&mut mailbox, finalization).await;

                // The actor answers this request after the finalization arm has run
                let _ = mailbox.get_processed().await;
                assert!(mailbox.get_block(height).await.is_some());
                handed.push(
                    buffer
                        .last_handed()
                        .expect("buffer must have served the finalized block"),
                );
            }
            assert!(
                handed[..2].iter().all(|block| block.upgrade().is_some()),
                "staging must retain two blocks without evicting either on overflow"
            );
            assert!(
                handed[2].upgrade().is_none(),
                "staging must stop at twice the pending-ack capacity"
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::zero()]);

            if skip_to_floor {
                // A floor anchor releases the blocks it skips
                let anchor = chain.last().unwrap();
                let anchor_round = Round::new(Epoch::zero(), View::new(ANCHOR_HEIGHT));
                buffer.insert(anchor.clone());
                let finalization = StandardHarness::make_finalization(
                    Proposal::new(anchor_round, View::new(ANCHOR_HEIGHT - 1), anchor.digest()),
                    &schemes,
                    QUORUM,
                );
                mailbox.set_floor(finalization);
                while !application
                    .blocks()
                    .contains_key(&Height::new(ANCHOR_HEIGHT))
                {
                    reschedule().await;
                }
                assert!(
                    handed.iter().all(|block| block.upgrade().is_none()),
                    "floor transition must release skipped staged blocks"
                );
                for block in &chain[..3] {
                    assert!(!application.blocks().contains_key(&block.height()));
                }
            } else {
                // Drain the backlog: only the overflow block needs an archive read
                ops.lock().clear();
                for height in 0..=3 {
                    assert_eq!(application.acknowledged().await, Height::new(height));
                }
                let ops = ops.lock();
                for height in 1..=3 {
                    let reads = ops
                        .iter()
                        .filter(|op| **op == Op::Get(Some(Height::new(height))))
                        .count();
                    assert_eq!(reads, usize::from(height == 3), "archive reads at {height}");
                }
            }
        });
    }

    #[test_traced("WARN")]
    fn test_standard_staged_blocks_bounded_drain() {
        staged_blocks_bounded(false);
    }

    #[test_traced("WARN")]
    fn test_standard_staged_blocks_bounded_floor() {
        staged_blocks_bounded(true);
    }

    /// Repeated finalization of an in-flight block must not consume staging capacity.
    #[test_traced("WARN")]
    fn test_standard_does_not_restage_dispatched_block() {
        const PARTITION_PREFIX: &str = "restaged-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (finalizations_by_height, finalized_blocks) =
                prunable_finalized_stores(&context, PARTITION_PREFIX).await;
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                test_config(
                    PARTITION_PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let buffer = RecordingBuffer::default();
            let _actor_handle =
                actor.start(application.clone(), buffer.clone(), (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::zero());

            // Finalize block 1 and hold its acknowledgement once dispatched.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            buffer.insert(block.clone());
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, finalization.clone()).await;
            while application.pending_ack_heights() != vec![Height::new(1)] {
                reschedule().await;
            }

            // The block is already in flight, so another finalization needs no retained copy
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            // The actor handles its mailbox in order, so it answers this
            // request after the finalization arm has run.
            let _ = mailbox.get_processed().await;
            assert!(
                mailbox.get_block(Height::new(1)).await.is_some(),
                "finalized block must be stored"
            );
            let repeated = buffer
                .last_handed()
                .expect("buffer must have served the finalized block again");
            assert_eq!(application.pending_ack_heights(), vec![Height::new(1)]);
            assert!(
                repeated.upgrade().is_none(),
                "an already-dispatched block must not consume staging capacity"
            );
        });
    }

    /// Regression test for the [`crate::simplex::marshal::Update::Block`] pruning
    /// contract.
    ///
    /// Asserts that for every block at height `H` the application has
    /// received, marshal's `processed_height` gauge is at least
    /// `H - max_pending_acks`. Because `processed_height` is monotonic, the
    /// invariant holds at *every* observation point, so the test simply
    /// drives the pipeline (fill, drain, refill) and re-checks the bound
    /// after each step.
    #[test_traced("WARN")]
    fn test_standard_update_block_processed_height_invariant() {
        const MAX_PENDING_ACKS: u64 = 4;
        const NUM_BLOCKS: u64 = 12;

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

            let validator = participants[0].clone();
            let application = Application::<B>::manual_ack();
            let setup = StandardHarness::setup_validator_with(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                validator,
                ConstantProvider::new(schemes[0].clone()),
                NonZeroUsize::new(MAX_PENDING_ACKS as usize).unwrap(),
                application,
            )
            .await;
            let application = setup.application;
            let mut handle = ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            };
            let mut handles = vec![handle.clone()];
            assert_eq!(application.acknowledged().await, Height::zero());

            // Submit finalizations; marshal dispatches up to MAX_PENDING_ACKS
            // blocks at a time and stalls until the application acks.
            let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
            let mut parent = Sha256::hash(&[b""]);
            let mut parent_commitment =
                StandardHarness::genesis_parent_commitment(NUM_VALIDATORS as u16);
            for i in 1..=NUM_BLOCKS {
                let block = StandardHarness::make_test_block(
                    parent,
                    parent_commitment,
                    Height::new(i),
                    i,
                    NUM_VALIDATORS as u16,
                );
                let commitment = block.digest();
                parent = StandardHarness::digest(&block);
                parent_commitment = commitment;
                let round = Round::new(
                    epocher
                        .containing(StandardHarness::height(&block))
                        .unwrap()
                        .epoch(),
                    View::new(i),
                );
                StandardHarness::verify(&mut handle, round, &block, &mut handles).await;
                let proposal = Proposal {
                    round,
                    parent: View::new(i.saturating_sub(1)),
                    payload: commitment,
                };
                let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);
                StandardHarness::report_finalization(&mut handle.mailbox, finalization).await;
            }

            let check_invariant = |label: &str| {
                let Some(highest) = application.blocks().keys().max().copied() else {
                    return;
                };
                let processed = parse_processed_height(&context.encode())
                    .expect("processed_height gauge missing");
                let gap = highest.get().saturating_sub(processed);
                assert!(
                    gap <= MAX_PENDING_ACKS,
                    "{label}: highest={} processed={} gap={} > max_pending_acks={}",
                    highest.get(),
                    processed,
                    gap,
                    MAX_PENDING_ACKS,
                );
            };

            // Wait until marshal has dispatched up to the pipeline limit
            // (we submitted more than MAX_PENDING_ACKS finalizations above,
            // so the pipeline must stall at MAX_PENDING_ACKS unacked blocks).
            // This is the peak-gap observation point.
            while (application.blocks().len() as u64) < MAX_PENDING_ACKS {
                context.sleep(Duration::from_millis(10)).await;
            }
            check_invariant("pipeline full");

            // Drain: acknowledge blocks as they arrive; re-check the bound
            // after each dispatch cycle.
            loop {
                let acked = application.acknowledged().await;
                check_invariant(&format!("after ack {acked}"));
                if acked.get() == NUM_BLOCKS {
                    break;
                }
            }
        });
    }

    /// `Forward` for an unknown commitment must early-return without
    /// dispatching, even when peers are provided.
    #[test_traced("WARN")]
    fn test_standard_forward_unknown_block_is_noop() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let unknown = Sha256::hash(&[b"unknown-block"]);

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("forward-unknown-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            mailbox.forward(
                round,
                unknown,
                Recipients::Some(vec![participants[1].clone()]),
            );
            context.sleep(Duration::from_millis(50)).await;

            assert!(
                buffer.sends().is_empty(),
                "forward for an unknown block must not dispatch"
            );
        });
    }

    /// A block relayed via `Proposed` must be dispatched to the buffer and
    /// persisted, with the sync handle resolving durable. A subsequent
    /// `Forward` for the same `(round, commitment)` serves the persisted
    /// block from storage.
    #[test_traced("WARN")]
    fn test_standard_proposed_broadcasts_then_persists() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("proposed-cache-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            let targets = vec![participants[1].clone()];
            let (ack, persist) = oneshot::channel();
            mailbox.proposed(
                round,
                ready(block.clone()),
                Recipients::Some(targets.clone()),
                ack,
            );
            wait_until(&context, Duration::from_secs(5), "proposed send", || {
                !buffer.sends.lock().is_empty()
            })
            .await;

            let sends = buffer.sends();
            assert_eq!(sends.len(), 1, "proposal must dispatch exactly once");
            assert_eq!(sends[0].0, round);
            assert_eq!(sends[0].1.digest(), digest);

            // The message persists the block after broadcasting it, so the
            // sync handle must resolve durable.
            let sync = persist.await.expect("proposed sync handle missing");
            assert!(sync.durable(round, "proposed").await);

            // A forward for the same commitment must serve the persisted
            // block from storage.
            mailbox.forward(round, digest, Recipients::Some(targets));
            wait_until(&context, Duration::from_secs(5), "forward send", || {
                buffer.sends.lock().len() >= 2
            })
            .await;

            let sends = buffer.sends();
            assert_eq!(sends.len(), 2);
            assert_eq!(sends[1].1.digest(), digest);
        });
    }

    /// Stages `block` for `round` in `gates` as a prepare or propose build does, and returns
    /// the staging task, which ends once the block is durable or its staged ack is dropped.
    async fn stage_block(
        context: &deterministic::Context,
        gates: &Gates<D, Digested<B>>,
        round: Round,
        block: B,
    ) -> Handle<()> {
        let digest = block.digest();
        let (tx, rx) = oneshot::channel();
        let stager = context.child("stager").spawn({
            let gates = gates.clone();
            move |_| async move {
                gates
                    .stage(round, digest, ready(block), (tx, digest), "test")
                    .await;
            }
        });
        assert_eq!(
            rx.await.expect("staging must publish the block digest"),
            digest
        );
        stager
    }

    /// A direct certification can arrive before lock-in has persisted the leader's block.
    #[rstest]
    #[case::inline(WrapperKind::Inline)]
    #[case::deferred(WrapperKind::Deferred)]
    #[test_traced("WARN")]
    fn certification_claims_the_staged_block_before_acquiring(#[case] kind: WrapperKind) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // The staged proposal is the only local copy.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, _, resolver, _actor) = start_standard_actor(
                context.child("validator"),
                "claim-before-fetch",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                None::<RecordingBuffer>,
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new(),
                mailbox.clone(),
            );
            stage_block(&context, wrapper.gates(), round, block).await;

            // The mailbox read fences the acquisition even if the gate answered immediately.
            assert!(
                wrapper
                    .certify(round, digest, History::suffix([]))
                    .await
                    .unwrap()
            );
            assert!(mailbox.get_verified(round).await.is_some());
            assert!(
                resolver.fetches().is_empty(),
                "a staged proposal needs no peer request"
            );
        });
    }

    /// A candidate that a prepare relay sent and that certification claimed before the lock-in
    /// goes out once. The propose relay that follows finds nothing staged and sends nothing.
    #[test_traced("WARN")]
    fn test_standard_propose_relay_after_claim_sends_once() {
        // The runner timeout is only a hang guard.
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("relay-claim-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            // The early relay sends the candidate. Each lookup below goes through the same
            // marshal mailbox as the relays, so it observes every send they requested.
            let gates = Gates::new();
            stage_block(&context, &gates, round, block).await;
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert!(
                mailbox.get_verified(round).await.is_none(),
                "an early relay must not store the candidate"
            );
            assert_eq!(buffer.sends().len(), 1, "early relay must send once");

            // Certification claims the candidate and persists it.
            let gate = gates
                .claim(round, digest, |block, ack| {
                    mailbox.verified_deferred(round, block, ack)
                })
                .expect("gate registered");
            assert_eq!(
                gate.await.expect("gate resolved"),
                GateOutcome::Ready(true),
                "certify must persist the staged block and resolve the gate durably",
            );

            // The lock-in finds nothing staged and must not send the candidate again.
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Propose { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert!(
                mailbox.get_verified(round).await.is_some(),
                "certify must store the candidate"
            );
            assert_eq!(
                buffer.sends().len(),
                1,
                "the lock-in must not send a claimed candidate again"
            );
        });
    }

    /// Pruning a decided round discards its staged candidate together with the mark that a
    /// prepare relay sent it. A candidate staged again for that round must not go out from
    /// either relay, and the lock-in still persists it and completes its durability handshake.
    #[test_traced("WARN")]
    fn test_standard_restage_after_prune_sends_once() {
        // The runner timeout is only a hang guard.
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("relay-restage-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            // The early relay sends the candidate. Each lookup below goes through the same
            // marshal mailbox as the relays, so it observes every send they requested.
            let gates = Gates::new();
            let stager = stage_block(&context, &gates, round, block.clone()).await;
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert!(
                mailbox.get_verified(round).await.is_none(),
                "an early relay must not store the candidate"
            );
            assert_eq!(buffer.sends().len(), 1, "early relay must send once");

            // A finalization past the round prunes the candidate, which ends its staging.
            gates.retain_after(Round::new(Epoch::zero(), View::new(2)));
            stager.await.expect("pruning must end the staging");

            // The candidate is staged again for the decided round. Neither relay sends it, and
            // the lock-in persists it through the staged ack.
            stage_block(&context, &gates, round, block).await;
            let gate = gates.take(round, digest).expect("gate registered");
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Propose { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert_eq!(
                gate.await.expect("gate resolved"),
                GateOutcome::Ready(true),
                "lock-in handshake must resolve the gate durably",
            );
            assert!(
                mailbox.get_verified(round).await.is_some(),
                "lock-in must store the candidate"
            );
            assert_eq!(
                buffer.sends().len(),
                1,
                "a candidate staged again for a decided round must not be sent again"
            );
        });
    }

    /// A propose relay with a staged proposal must dispatch it through the
    /// `Proposed` message and complete the durability handshake. The block is
    /// never persisted beforehand, so only the staged proposal can produce the
    /// send.
    #[test_traced("WARN")]
    fn test_standard_propose_relay_sends_staged_block() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("relay-hit-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            // Stage the proposal as propose would.
            let gates = Gates::new();
            stage_block(&context, &gates, round, block).await;
            let gate = gates.take(round, digest).expect("gate registered");

            // The relay must take the staged proposal and dispatch it.
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Propose { round });
            assert!(matches!(feedback, Feedback::Ok));
            wait_until(&context, Duration::from_secs(5), "staged send", || {
                !buffer.sends.lock().is_empty()
            })
            .await;

            let sends = buffer.sends();
            assert_eq!(sends.len(), 1, "staged proposal must dispatch exactly once");
            assert_eq!(sends[0].0, round);
            assert_eq!(sends[0].1.digest(), digest);
            assert!(matches!(sends[0].2, Recipients::All));
            assert!(
                gates.take_staged(round, digest).is_none(),
                "relay must consume the staged proposal"
            );

            // The relayed proposal is persisted through the staged ack, so
            // the certification gate resolves durably.
            assert_eq!(
                gate.await.expect("gate resolved"),
                GateOutcome::Ready(true),
                "relay handshake must resolve the gate durably",
            );
        });
    }

    /// A prepare relay sends the staged candidate without storing it, so an abandoned
    /// candidate costs no storage write. A repeated prepare relay does not send it again.
    /// The propose relay that locks the candidate in stores it without sending it again
    /// and completes the durability handshake.
    #[test_traced("WARN")]
    fn test_standard_prepare_relay_sends_once_and_propose_stores() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("relay-prepare-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            // Stage the candidate as prepare would.
            let gates = Gates::new();
            stage_block(&context, &gates, round, block).await;
            let gate = gates.take(round, digest).expect("gate registered");

            // The early relay sends the candidate and keeps it staged, unstored.
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));
            while buffer.sends().is_empty() {
                reschedule().await;
            }
            assert_eq!(buffer.sends().len(), 1, "early relay must send once");
            assert!(
                mailbox.get_verified(round).await.is_none(),
                "an early relay must not store the candidate"
            );
            let mut gate = gate;
            assert!(
                gate.try_recv().is_err(),
                "an early relay must not resolve the certification gate"
            );

            // A repeated prepare relay must not send the candidate again. The lock-in below
            // goes through the same marshal mailbox, so its handshake orders this relay first.
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Prepare { round });
            assert!(matches!(feedback, Feedback::Ok));

            // The lock-in stores the candidate without sending it again.
            let feedback = relay::broadcast(&gates, &mailbox, digest, Plan::Propose { round });
            assert!(matches!(feedback, Feedback::Ok));
            assert!(
                gates.take_staged(round, digest).is_none(),
                "lock-in must consume the staged candidate"
            );
            assert_eq!(
                gate.await.expect("gate resolved"),
                GateOutcome::Ready(true),
                "lock-in handshake must resolve the gate durably",
            );
            assert!(
                mailbox.get_verified(round).await.is_some(),
                "lock-in must store the candidate"
            );
            let sends = buffer.sends();
            assert_eq!(
                sends.len(),
                1,
                "neither a repeated prepare relay nor the lock-in may send a relayed candidate again"
            );
            assert_eq!(sends[0].0, round);
            assert_eq!(sends[0].1.digest(), digest);
            assert!(matches!(sends[0].2, Recipients::All));
        });
    }

    /// A boundary payload relayed before parent replacement is not sent again at lock-in.
    #[test_traced("WARN")]
    fn test_standard_boundary_restage_sends_once() {
        for kind in wrapper_kinds() {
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
                let outgoing = participants[0].clone();
                let incoming = participants[1].clone();
                let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                let (mut marshal, buffer, _resolver, _actor_handle) = start_standard_actor(
                    context.child("validator").with_attribute("index", 1),
                    "boundary-restage",
                    ConstantProvider::new(schemes[1].clone()),
                    Application::<B>::manual_ack(),
                    Some(RecordingBuffer::default()),
                    Start::Genesis(genesis.clone()),
                )
                .await;
                let buffer = buffer.expect("buffer was provided");
                let mut wrapper = Wrapper::new(
                    kind,
                    context.child("wrapper"),
                    MockVerifyingApp::new().with_handoff(Handoff::Stage(())),
                    marshal.clone(),
                );

                let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
                let boundary_round = Round::new(Epoch::zero(), View::new(boundary_height.get()));
                let mut chain = vec![genesis.digest()];
                let mut boundary = genesis;
                for height in 1..=boundary_height.get() {
                    let parent = boundary.digest();
                    let round = Round::new(Epoch::zero(), View::new(height));
                    boundary = ready(B::new::<Sha256>(
                        Ctx {
                            round,
                            leader: outgoing.clone(),
                            parent: (View::new(height - 1), parent),
                        },
                        parent,
                        Height::new(height),
                        height * 100,
                    ));
                    assert!(marshal.verified(round, boundary.clone()).await);
                    chain.push(boundary.digest());
                }
                let digest = boundary.digest();
                let selected: Arc<[D]> = Arc::from(chain);
                let below: Arc<[D]> = Arc::from(&selected[..selected.len() - 1]);
                let notarization = StandardHarness::make_notarization(
                    Proposal::new(boundary_round, View::new(boundary_height.get() - 1), digest),
                    &schemes,
                    QUORUM,
                );
                StandardHarness::report_notarization(&mut marshal, notarization).await;
                assert!(
                    wrapper
                        .certify(boundary_round, digest, History::anchored(below))
                        .await
                        .unwrap(),
                    "{kind:?}: boundary must certify"
                );
                assert!(
                    marshal.get_info(boundary_height).await.is_none(),
                    "the boundary is not finalized"
                );

                let outgoing_round = Round::new(Epoch::zero(), boundary_round.view().next());
                let outgoing_context = Ctx {
                    round: outgoing_round,
                    leader: outgoing,
                    parent: (boundary_round.view(), digest),
                };
                assert!(
                    wrapper
                        .verify(
                            outgoing_context,
                            digest,
                            History::anchored(selected.clone())
                        )
                        .await
                        .unwrap(),
                    "{kind:?}: the outgoing boundary re-proposal must verify"
                );

                let round = Round::new(Epoch::zero(), outgoing_round.view().next());
                let held_context = Ctx {
                    round,
                    leader: incoming,
                    parent: (outgoing_round.view(), digest),
                };
                assert_eq!(
                    wrapper
                        .prepare(held_context.clone(), History::anchored(selected.clone()))
                        .await
                        .unwrap(),
                    Handoff::Stage(digest),
                    "{kind:?}: prepare must reuse the boundary payload"
                );
                assert!(matches!(
                    wrapper.broadcast(digest, Plan::Prepare { round }),
                    Feedback::Ok
                ));
                while buffer.sends().is_empty() {
                    reschedule().await;
                }
                assert_eq!(buffer.sends().len(), 1);
                assert!(
                    marshal.get_verified(round).await.is_none(),
                    "the held candidate must not be stored"
                );

                // After the outgoing view is nullified, the incoming leader proposes on the
                // certified predecessor. Both parent contexts name the boundary block.
                let replacement_context = Ctx {
                    parent: (boundary_round.view(), digest),
                    ..held_context.clone()
                };
                assert_ne!(held_context.parent, replacement_context.parent);
                assert_eq!(
                    wrapper
                        .propose(replacement_context, History::anchored(selected.clone()))
                        .await
                        .unwrap(),
                    digest,
                    "{kind:?}: the replacement must reuse the same payload"
                );
                assert!(
                    marshal.get_verified(round).await.is_none(),
                    "restaging must not store the replacement before lock-in"
                );
                assert!(matches!(
                    wrapper.broadcast(digest, Plan::Propose { round }),
                    Feedback::Ok
                ));

                let notarization = StandardHarness::make_notarization(
                    Proposal::new(round, boundary_round.view(), digest),
                    &schemes,
                    QUORUM,
                );
                StandardHarness::report_notarization(&mut marshal, notarization).await;

                // Certification must await the replacement stage's durability acknowledgement.
                assert!(
                    wrapper
                        .certify(round, digest, History::anchored(selected))
                        .await
                        .unwrap(),
                    "{kind:?}: the replacement durability gate must complete"
                );
                assert_eq!(
                    marshal.get_verified(round).await.unwrap().digest(),
                    digest,
                    "{kind:?}: the replacement must be stored at the incoming round"
                );
                let sends = buffer.sends();
                assert_eq!(
                    sends.len(),
                    1,
                    "{kind:?}: replacing the parent must not resend the same boundary payload"
                );
                assert_eq!(sends[0].0, round);
                assert_eq!(sends[0].1.digest(), digest);
                assert!(matches!(sends[0].2, Recipients::All));
            });
        }
    }

    /// A proposer that relays conflicting blocks for the same round must not
    /// be blocked by its own conflict: a leader that crashes after the send
    /// may legitimately propose a different block for the round after
    /// restart. The verified archive stores candidates with multi-put
    /// semantics, so both `Proposed` handshakes must broadcast and resolve
    /// durable.
    #[test_traced("WARN")]
    fn test_standard_proposed_conflicting_blocks_both_ack() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block_a = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let block_b = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 200);
            assert_ne!(block_a.digest(), block_b.digest());

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("proposed-conflict-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            let (ack_a, persist_a) = oneshot::channel();
            mailbox.proposed(round, ready(block_a.clone()), Recipients::All, ack_a);
            let (ack_b, persist_b) = oneshot::channel();
            mailbox.proposed(round, ready(block_b.clone()), Recipients::All, ack_b);

            let sync_a = persist_a.await.expect("first proposed sync handle missing");
            assert!(sync_a.durable(round, "proposed").await);
            let sync_b = persist_b
                .await
                .expect("second proposed sync handle missing");
            assert!(sync_b.durable(round, "proposed").await);

            let sends = buffer.sends();
            assert_eq!(sends.len(), 2, "both conflicting proposals must dispatch");
            assert_eq!(sends[0].1.digest(), block_a.digest());
            assert_eq!(sends[1].1.digest(), block_b.digest());
        });
    }

    /// `Forward` for a block that marshal has cached must dispatch that block
    /// to exactly the provided peer set via the buffer.
    #[test_traced("WARN")]
    fn test_standard_forward_cached_block_sends_to_peers() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let digest = block.digest();

            let (mailbox, buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("forward-cached-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.expect("buffer was provided");

            assert!(mailbox.verified(round, ready(block.clone())).await);

            let targets = vec![participants[1].clone(), participants[2].clone()];
            mailbox.forward(round, digest, Recipients::Some(targets.clone()));
            wait_until(&context, Duration::from_secs(5), "buffer.send", || {
                !buffer.sends.lock().is_empty()
            })
            .await;

            let sends = buffer.sends();
            assert_eq!(sends.len(), 1);
            let (sent_round, sent_block, sent_recipients) = &sends[0];
            assert_eq!(*sent_round, round);
            assert_eq!(sent_block.digest(), digest);
            match sent_recipients {
                Recipients::Some(peers) => assert_eq!(peers, &targets),
                other => panic!("expected Recipients::Some, got {other:?}"),
            }
        });
    }

    #[test_traced("WARN")]
    fn test_standard_hint_finalized_below_floor_is_noop() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();

            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("hint-below-floor-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            // Raise the floor above the hint we are about to send.
            let floor_anchor = StandardHarness::make_test_block(
                Sha256::hash(&[b"floor-parent"]),
                StandardHarness::genesis_parent_commitment(NUM_VALIDATORS as u16),
                Height::new(10),
                10,
                NUM_VALIDATORS as u16,
            );
            let floor_round = Round::new(Epoch::zero(), View::new(10));
            let finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::new(9), floor_anchor.digest()),
                &schemes,
                QUORUM,
            );
            mailbox.set_floor(finalization);
            assert!(mailbox.verified(floor_round, floor_anchor).await);
            context.sleep(Duration::from_millis(50)).await;

            mailbox.hint_finalized(Height::new(5), NonEmptyVec::new(participants[1].clone()));
            context.sleep(Duration::from_millis(50)).await;

            assert!(
                resolver.targeted_is_empty(),
                "hint at or below floor must not fetch"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_hint_finalized_skips_when_already_finalized() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );

            let (mut mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("hint-already-final-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            assert!(mailbox.verified(round, ready(block.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            // Wait until marshal has durably stored the finalization.
            while mailbox.get_finalization(Height::new(1)).await.is_none() {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Peers can repeat hints for a stored height, so the check must not
            // read the stored certificate.
            let archive_gets = |metrics: String| -> u64 {
                metrics
                    .lines()
                    .filter(|line| line.starts_with("validator_finalizations_by_height_gets"))
                    .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
                    .sum()
            };
            let gets = archive_gets(context.encode());
            assert!(gets > 0, "finalization lookups must be observable");
            mailbox.hint_finalized(Height::new(1), NonEmptyVec::new(participants[1].clone()));
            context.sleep(Duration::from_millis(50)).await;

            assert_eq!(
                archive_gets(context.encode()),
                gets,
                "hint for a locally-finalized height must not read the archive"
            );
            assert!(
                resolver.targeted_is_empty(),
                "hint for a locally-finalized height must not fetch"
            );
        });
    }

    #[test_traced("WARN")]
    fn test_standard_hint_finalized_emits_targeted_fetch() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();

            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("hint-targets-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            let target = participants[1].clone();
            mailbox.hint_finalized(Height::new(7), NonEmptyVec::new(target.clone()));
            wait_until(&context, Duration::from_secs(5), "fetch_targeted", || {
                !resolver.targeted.lock().is_empty()
            })
            .await;

            let targeted = resolver.targeted();
            assert_eq!(targeted.len(), 1);
            let (request, targets) = &targeted[0];
            assert_eq!(
                request,
                &handler::Key::Finalized {
                    height: Height::new(7)
                }
            );
            assert_eq!(&targets[..], &[target]);
        });
    }

    /// `Prune` for a height above the floor must be rejected (warn + continue)
    /// and must not advance the floor or alter the finalized archive contents.
    #[test_traced("WARN")]
    fn test_standard_prune_above_floor_is_rejected() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let me = participants[0].clone();
            let round = Round::new(Epoch::zero(), View::new(1));
            let block = make_raw_block(Sha256::hash(&[b""]), Height::new(1), 100);
            let finalization = StandardHarness::make_finalization(
                Proposal::new(round, View::zero(), block.digest()),
                &schemes,
                QUORUM,
            );

            let (mut mailbox, _buffer, _resolver, _actor_handle) = start_standard_actor(
                context.child("validator").with_attribute("index", 0),
                &format!("prune-above-floor-{me}"),
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::manual_ack(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            assert!(mailbox.verified(round, ready(block.clone())).await);
            StandardHarness::report_finalization(&mut mailbox, finalization).await;

            while mailbox.get_finalization(Height::new(1)).await.is_none() {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Wait for the actor to reject the prune above the processed height.
            mailbox.prune(Height::new(100));
            let _ = mailbox.get_processed().await;

            // The finalized block and its finalization must still be retrievable.
            assert!(mailbox.get_block(Height::new(1)).await.is_some());
            assert!(mailbox.get_finalization(Height::new(1)).await.is_some());
        });
    }

    /// The outcome of the concurrent handoff build and parent certification.
    #[derive(Clone, Copy, Debug)]
    enum Pipeline {
        /// The parent certifies while the handoff build is still running.
        Certification,
        /// The handoff build completes while the parent is still uncertified.
        Build,
        /// The completed handoff is abandoned and a replacement finalizes.
        Abandon,
    }

    /// The victim's application. Its first verification (the parent's) and its single handoff
    /// build each wait on a test-controlled gate.
    ///
    /// A second build request panics because the retained handoff must never be rebuilt.
    /// `prepares` counts how often a prepare request reaches the application.
    #[derive(Clone)]
    struct PipelineApp {
        verify_started: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        verify_release: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
        build_started: Arc<Mutex<Option<oneshot::Sender<Ctx>>>>,
        build_release: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
        build_completed: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        prepares: Arc<AtomicUsize>,
        block: B,
    }

    impl ConsensusApplication<Runtime> for PipelineApp {
        type Block = B;
        type Context = Ctx;
        type Verifier = S;
        type Input = ();

        async fn prepare(
            &mut self,
            context: (Runtime, Ctx),
            ancestry: Ancestry<B>,
            input: (),
        ) -> Handoff<Digested<B>> {
            self.prepares.fetch_add(1, Ordering::SeqCst);
            self.propose(context, ancestry, input)
                .await
                .map_or(Handoff::Wait, Handoff::Stage)
        }

        async fn propose(
            &mut self,
            (_, context): (Runtime, Ctx),
            _: Ancestry<B>,
            _: (),
        ) -> Option<Digested<B>> {
            self.build_started
                .lock()
                .take()
                .expect("the retained handoff must not be replaced by an ordinary build")
                .send_lossy(context);
            let release = self.build_release.lock().take().unwrap();
            release.await.unwrap();
            self.build_completed.lock().take().unwrap().send_lossy(());
            Some(ready(self.block.clone()))
        }

        async fn verify(&mut self, _: (Runtime, Ctx), _: Digested<B>, _: Ancestry<B>) -> bool {
            let started = self.verify_started.lock().take();
            if let Some(started) = started {
                let release = self.verify_release.lock().take().unwrap();
                started.send_lossy(());
                release.await.unwrap();
            }
            true
        }
    }

    /// Receives the next vote from `victim`.
    async fn next_vote(
        receiver: &mut impl Receiver<Name = PublicKey>,
        victim: &PublicKey,
    ) -> Vote<S, D> {
        let (sender, message) = receiver.recv().await.unwrap();
        assert_eq!(&sender, victim);
        Vote::decode(message).unwrap()
    }

    /// A held handoff votes only after parent certification and releases its staging
    /// resources after a replacement finalizes.
    fn pipeline_handoff(outcome: Pipeline) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Only the victim runs marshal and consensus. The peer supplies votes and certificates.
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let victim = participants[3].clone();
            let peer = participants[2].clone();
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let reporter = Application::<B>::default();
            let setup = StandardHarness::setup_validator_with(
                context.child("marshal"),
                &mut oracle,
                victim.clone(),
                ConstantProvider::new(schemes[3].clone()),
                NZUsize!(1),
                reporter.clone(),
            )
            .await;
            let mut marshal = setup.mailbox;

            // Verify and finalize view 1 in marshal so the engine starts from it as its floor.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let floor_round = Round::new(Epoch::zero(), View::new(1));
            let floor_block = B::new::<Sha256>(
                Ctx {
                    round: floor_round,
                    leader: participants[1].clone(),
                    parent: (View::zero(), genesis.digest()),
                },
                genesis.digest(),
                Height::new(1),
                100,
            );
            let floor_digest = floor_block.digest();
            assert!(marshal.verified(floor_round, ready(floor_block)).await);
            let floor_finalization = StandardHarness::make_finalization(
                Proposal::new(floor_round, View::zero(), floor_digest),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut marshal, floor_finalization.clone()).await;

            // Cache the peer's view 2 block in the victim's buffer without sending it, so the
            // victim can verify the parent while it remains uncertified.
            let parent_round = Round::new(Epoch::zero(), View::new(2));
            let parent_block = B::new::<Sha256>(
                Ctx {
                    round: parent_round,
                    leader: peer.clone(),
                    parent: (View::new(1), floor_digest),
                },
                floor_digest,
                Height::new(2),
                200,
            );
            let parent_digest = parent_block.digest();
            assert!(
                setup
                    .extra
                    .broadcast(Recipients::Some(vec![]), ready(parent_block))
                    .accepted()
            );

            // The victim leads view 3, and its handoff candidate builds on the parent.
            let round = Round::new(Epoch::zero(), View::new(3));
            let expected_context = Ctx {
                round,
                leader: victim.clone(),
                parent: (View::new(2), parent_digest),
            };
            let block =
                B::new::<Sha256>(expected_context.clone(), parent_digest, Height::new(3), 300);
            let digest = block.digest();

            // Gates that let the test pace the parent's verification and the handoff build.
            let (verify_tx, verify_rx) = oneshot::channel();
            let (verify_release_tx, verify_release_rx) = oneshot::channel();
            let (build_tx, build_rx) = oneshot::channel();
            let (build_release_tx, build_release_rx) = oneshot::channel();
            let (completed_tx, completed_rx) = oneshot::channel();
            let prepares = Arc::new(AtomicUsize::new(0));
            let app = PipelineApp {
                verify_started: Arc::new(Mutex::new(Some(verify_tx))),
                verify_release: Arc::new(Mutex::new(Some(verify_release_rx))),
                build_started: Arc::new(Mutex::new(Some(build_tx))),
                build_release: Arc::new(Mutex::new(Some(build_release_rx))),
                build_completed: Arc::new(Mutex::new(Some(completed_tx))),
                prepares: prepares.clone(),
                block,
            };

            // Register the victim's engine channels and the peer's matching channels, then link
            // every participant.
            let control = oracle.control(victim.clone());
            let vote_network = control.register(3, TEST_QUOTA).await.unwrap();
            let certificate_network = control.register(4, TEST_QUOTA).await.unwrap();
            let resolver_network = control.register(5, TEST_QUOTA).await.unwrap();
            let control = oracle.control(peer);
            let (mut vote_sender, mut vote_receiver) =
                control.register(3, TEST_QUOTA).await.unwrap();
            let (mut certificate_sender, _certificate_receiver) =
                control.register(4, TEST_QUOTA).await.unwrap();
            let _resolver = control.register(5, TEST_QUOTA).await.unwrap();
            setup_network_links(&mut oracle, &participants, LINK).await;

            // Run the engine from the finalized floor with the gated application behind Deferred.
            let wrapper = Deferred::new(
                context.child("wrapper"),
                app,
                marshal.clone(),
                FixedEpocher::new(BLOCKS_PER_EPOCH),
            );
            let engine = simplex::Engine::new(
                context.child("simplex"),
                simplex::config::Config {
                    scheme: schemes[3].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(victim.clone()),
                    automaton: wrapper.clone(),
                    relay: wrapper.clone(),
                    reporter: wrapper.clone(),
                    strategy: Sequential,
                    partition: format!("pipeline-{outcome:?}"),
                    mailbox_size: NZUsize!(128),
                    epoch: Epoch::zero(),
                    floor: simplex::config::Floor::Finalized(floor_finalization),
                    views_per_section: NZU64!(16),
                    replay_buffer: NZUsize!(1024),
                    write_buffer: NZUsize!(1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: NZDuration!(Duration::from_secs(10)),
                    certification_timeout: Duration::from_secs(15),
                    timeout_retry: NZDuration!(Duration::from_secs(3)),
                    view_retention: ViewDelta::new(10),
                    skip: SkipPolicy::Enabled {
                        timeout: Duration::from_secs(20),
                        budget: SkipBudget::Participants,
                    },
                    fetch_timeout: NZDuration!(Duration::from_secs(1)),
                    fetch_retry_delay: Duration::from_millis(100),
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: false,
                },
            );
            let engine = engine.start(vote_network, certificate_network, resolver_network);

            // Start parent verification before delivering its notarization.
            let parent = Proposal::new(parent_round, View::new(1), parent_digest);
            vote_sender.send(
                Recipients::One(victim.clone()),
                Vote::<S, D>::Notarize(Notarize::sign(&schemes[2], parent.clone()).unwrap())
                    .encode(),
                true,
            );
            verify_rx.await.unwrap();
            let notarization = StandardHarness::make_notarization(parent.clone(), &schemes, QUORUM);
            certificate_sender.send(
                Recipients::One(victim.clone()),
                Certificate::<S, D>::Notarization(notarization).encode(),
                true,
            );
            let built_context = build_rx.await.expect("handoff build should start");
            assert_eq!(built_context, expected_context);

            match outcome {
                Pipeline::Abandon => {
                    build_release_tx.send_lossy(());
                    completed_rx.await.unwrap();

                    // This block exists in the buffer only after the real early relay runs.
                    let relayed = setup.extra.subscribe(digest).await.unwrap();
                    assert_eq!(relayed.digest(), digest);
                    drop(relayed);
                    assert!(marshal.get_verified(round).await.is_none());
                    assert_eq!(
                        commonware_runtime::telemetry::metrics::count_running_tasks(
                            &context,
                            "wrapper_prepare",
                        ),
                        1,
                    );

                    // The other three validators can time out view 3 while this node still
                    // verifies view 2. No validator has voted for the held candidate.
                    let nullifies: Vec<_> = schemes[..QUORUM as usize]
                        .iter()
                        .map(|scheme| Nullify::sign::<D>(scheme, round).unwrap())
                        .collect();
                    let nullification = Nullification::from_nullifies(
                        &schemes[0],
                        non_empty![@&nullifies],
                        &Sequential,
                    )
                    .unwrap();
                    certificate_sender.send(
                        Recipients::One(victim.clone()),
                        Certificate::<S, D>::Nullification(nullification).encode(),
                        true,
                    );
                    while !context.encode().lines().any(|line| {
                        line.contains("handoff_abandoned_total{")
                            && line.contains("reason=\"ViewExit\"")
                            && line
                                .rsplit(' ')
                                .next()
                                .and_then(|v| v.parse::<u64>().ok())
                                .is_some_and(|count| count > 0)
                    }) {
                        reschedule().await;
                    }

                    // The replacement extends the same valid parent at view 4. Its quorum
                    // excludes this node, whose application verification is still pending.
                    let replacement_round = Round::new(Epoch::zero(), View::new(4));
                    let replacement = B::new::<Sha256>(
                        Ctx {
                            round: replacement_round,
                            leader: participants[0].clone(),
                            parent: (View::new(2), parent_digest),
                        },
                        parent_digest,
                        Height::new(3),
                        400,
                    );
                    let replacement_digest = replacement.digest();
                    assert!(
                        setup
                            .extra
                            .broadcast(Recipients::Some(vec![]), ready(replacement))
                            .accepted()
                    );
                    let finalization = StandardHarness::make_finalization(
                        Proposal::new(replacement_round, View::new(2), replacement_digest),
                        &schemes,
                        QUORUM,
                    );
                    certificate_sender.send(
                        Recipients::One(victim.clone()),
                        Certificate::<S, D>::Finalization(finalization).encode(),
                        true,
                    );
                    while reporter.tip() != Some((Height::new(3), replacement_digest)) {
                        reschedule().await;
                    }
                    assert!(marshal.get_verified(round).await.is_none());
                    assert_eq!(prepares.load(Ordering::SeqCst), 1);

                    // Match the orchestrator's engine retirement while its wrapper remains
                    // alive. The wrapper context belongs to the enclosing validator task.
                    verify_release_tx.send_lossy(());
                    engine.abort();
                    let _ = engine.await;

                    while commonware_runtime::telemetry::metrics::count_running_tasks(
                        &context,
                        "wrapper_prepare",
                    ) != 0
                    {
                        reschedule().await;
                    }
                    return;
                }
                Pipeline::Certification => {
                    verify_release_tx.send_lossy(());
                    loop {
                        if let Vote::Finalize(vote) = next_vote(&mut vote_receiver, &victim).await
                            && vote.proposal == parent
                        {
                            break;
                        }
                    }
                    build_release_tx.send_lossy(());
                    completed_rx.await.unwrap();
                }
                Pipeline::Build => {
                    build_release_tx.send_lossy(());
                    completed_rx.await.unwrap();

                    // Keep the parent uncertified for three link delays so the
                    // peer receives any vote cast when the build completes.
                    let quiet_until = context.current() + 3 * LINK.latency;
                    loop {
                        select! {
                            vote = next_vote(&mut vote_receiver, &victim) => {
                                assert_ne!(
                                    vote.view(),
                                    round.view(),
                                    "staged handoff must not vote before parent certification"
                                );
                            },
                            _ = context.sleep_until(quiet_until) => break,
                        }
                    }
                    assert!(
                        marshal.get_verified(round).await.is_none(),
                        "the completed candidate must remain staged until its parent certifies"
                    );
                    verify_release_tx.send_lossy(());
                }
            }

            assert_eq!(
                prepares.load(Ordering::SeqCst),
                1,
                "one handoff request reaches the application once"
            );

            let proposal = loop {
                if let Vote::Notarize(vote) = next_vote(&mut vote_receiver, &victim).await
                    && vote.proposal.round == round
                {
                    break vote.proposal;
                }
            };
            assert_eq!(proposal, Proposal::new(round, View::new(2), digest));
            assert!(marshal.get_verified(round).await.is_some());
            let notarization =
                StandardHarness::make_notarization(proposal.clone(), &schemes, QUORUM);
            certificate_sender.send(
                Recipients::One(victim.clone()),
                Certificate::<S, D>::Notarization(notarization).encode(),
                true,
            );
            loop {
                if let Vote::Finalize(vote) = next_vote(&mut vote_receiver, &victim).await
                    && vote.proposal.round == round
                {
                    assert_eq!(vote.proposal, proposal);
                    break;
                }
            }
        });
    }

    #[test_traced("WARN")]
    fn test_pipelined_handoff_retains_completed_build_until_parent_certification() {
        pipeline_handoff(Pipeline::Build);
    }

    #[test_traced("WARN")]
    fn test_pipelined_handoff_retains_build_across_parent_certification() {
        pipeline_handoff(Pipeline::Certification);
    }

    #[test_traced("WARN")]
    fn test_pipelined_handoff_releases_abandoned_build_after_finalization() {
        pipeline_handoff(Pipeline::Abandon);
    }

    /// Builds a configuration that starts from `floor` with every test height in epoch zero.
    fn configured_floor_config<P: Provider<Scope = Epoch, Verifier = S>>(
        partition_prefix: &str,
        provider: P,
        floor: Finalization<S, D>,
    ) -> Config<P, FixedEpocher, Sequential, B, Digested<B>, D> {
        Config {
            epocher: FixedEpocher::new(NZU64!(100)),
            start: Start::Floor(floor),
            ..test_config(partition_prefix, provider, NZUsize!(1))
        }
    }

    /// Starts from a configured floor at height 10, repairs heights 11..=29 by walking back
    /// from a finalization at height 30, processes through height 20, and prunes below 20. A
    /// restart whose metadata holds only the processed height must recover the floor's round
    /// from the certificate the prune kept, treat the same configured floor as superseded, and
    /// resume dispatch at height 21 without verifying the floor, since its block is pruned and
    /// its epoch has been retired from the provider.
    #[test_traced("WARN")]
    fn test_standard_prune_keeps_round_floor_evidence_for_configured_floor_restart() {
        let partition_prefix = "prune-configured-floor-restart";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
            let blocks: Vec<B> = (1..=30)
                .map(|height| {
                    let block = make_raw_block(parent, Height::new(height), height * 100);
                    parent = block.digest();
                    block
                })
                .collect();
            let finalize = |height: u64| {
                StandardHarness::make_finalization(
                    Proposal::new(
                        Round::new(Epoch::zero(), View::new(height)),
                        View::new(height - 1),
                        blocks[height as usize - 1].digest(),
                    ),
                    &schemes,
                    QUORUM,
                )
            };
            let floor = finalize(10);

            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("first"),
                certificates,
                finalized,
                configured_floor_config(
                    partition_prefix,
                    ConstantProvider::new(schemes[0].clone()),
                    floor.clone(),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer::default();
            for block in &blocks[9..] {
                buffer.insert(block.clone());
            }
            let application = Application::<B>::manual_ack();
            let handle = actor.start(application.clone(), buffer, (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::new(10));

            // Heights 11..=29 are repaired from the buffer without certificates.
            StandardHarness::report_finalization(&mut mailbox, finalize(30)).await;
            for height in 11..=20 {
                assert_eq!(application.acknowledged().await, Height::new(height));
            }
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            mailbox.prune(Height::new(20));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert!(mailbox.get_block(Height::new(10)).await.is_none());
            handle.abort();
            let _ = handle.await;

            // Drop the persisted round floor so the restart can recover the floor's round only
            // from the certificate archive.
            seed_processed_height(
                context.child("metadata"),
                partition_prefix,
                Height::new(20),
                None,
            )
            .await;

            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, _mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                configured_floor_config(partition_prefix, EmptyProvider, floor),
            )
            .await;
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("restarted_resolver"));
            let application = Application::<B>::manual_ack();
            let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::new(21));
        });
    }

    /// Epoch length that makes block 10 the last block of epoch zero, so its re-proposals stay in
    /// epoch zero and every later block belongs to a later epoch.
    const REPROPOSAL_EPOCH_LENGTH: NonZeroU64 = NZU64!(11);

    /// Builds a configuration that starts from `floor` with [`REPROPOSAL_EPOCH_LENGTH`] epochs.
    fn reproposal_floor_config<P: Provider<Scope = Epoch, Verifier = S>>(
        partition_prefix: &str,
        provider: P,
        floor: Finalization<S, D>,
    ) -> Config<P, FixedEpocher, Sequential, B, Digested<B>, D> {
        Config {
            epocher: FixedEpocher::new(REPROPOSAL_EPOCH_LENGTH),
            ..configured_floor_config(partition_prefix, provider, floor)
        }
    }

    /// A marshal started by [`start_reproposal_processed_through_20`].
    struct ReproposalRun {
        /// Runs the actor until aborted.
        handle: Handle<()>,
        /// Mailbox of the running actor.
        mailbox: Mailbox<S, Standard<B>>,
        /// Holds the actor's resolver channel, so a test can deliver responses through it.
        resolver: RecordingResolver,
        /// Holds block 21, dispatched and not yet acknowledged.
        application: Application<B>,
        /// Schemes of the validators that certify the chain.
        schemes: Vec<S>,
        /// Blocks 1 through 30, chained from genesis.
        blocks: Vec<B>,
    }

    impl ReproposalRun {
        /// Scheme for a `ConstantProvider` that verifies the chain's certificates.
        fn scheme(&self) -> S {
            self.schemes[0].clone()
        }

        /// Returns the block at `height`.
        fn block(&self, height: u64) -> B {
            self.blocks[height as usize - 1].clone()
        }

        /// Finalizes the block at `height` at `view` of the epoch containing the height.
        fn finalize(&self, height: u64, view: u64) -> Finalization<S, D> {
            finalize_in_epoch(&self.schemes, &self.blocks, height, view)
        }
    }

    /// Finalizes `blocks[height - 1]` at `view` of the [`REPROPOSAL_EPOCH_LENGTH`] epoch
    /// containing `height`.
    fn finalize_in_epoch(
        schemes: &[S],
        blocks: &[B],
        height: u64,
        view: u64,
    ) -> Finalization<S, D> {
        let epoch = FixedEpocher::new(REPROPOSAL_EPOCH_LENGTH)
            .containing(Height::new(height))
            .expect("test heights must be covered by the epocher")
            .epoch();
        StandardHarness::make_finalization(
            Proposal::new(
                Round::new(epoch, View::new(view)),
                View::new(view - 1),
                blocks[height as usize - 1].digest(),
            ),
            schemes,
            QUORUM,
        )
    }

    /// Rebuilds `config` with `epocher` in place of its fixed-length epocher.
    fn with_epocher<P: Provider<Scope = Epoch, Verifier = S>, ES: Epocher>(
        config: Config<P, FixedEpocher, Sequential, B, Digested<B>, D>,
        epocher: ES,
    ) -> Config<P, ES, Sequential, B, Digested<B>, D> {
        Config {
            provider: config.provider,
            epocher,
            start: config.start,
            mailbox_size: config.mailbox_size,
            view_retention: config.view_retention,
            max_repair: config.max_repair,
            max_pending_acks: config.max_pending_acks,
            block_codec_config: config.block_codec_config,
            partition_prefix: config.partition_prefix,
            prunable_items_per_section: config.prunable_items_per_section,
            replay_buffer: config.replay_buffer,
            key_write_buffer: config.key_write_buffer,
            value_write_buffer: config.value_write_buffer,
            page_cache: config.page_cache,
            strategy: config.strategy,
        }
    }

    /// An epocher that has retired every height at or below `retired`, as an application may do
    /// for processed heights.
    #[derive(Clone)]
    struct RetiredThrough<E> {
        epocher: E,
        retired: Height,
    }

    impl<E: Epocher> Epocher for RetiredThrough<E> {
        fn containing(&self, height: Height) -> Option<EpochInfo> {
            if height <= self.retired {
                return None;
            }
            self.epocher.containing(height)
        }

        fn first(&self, epoch: Epoch) -> Option<Height> {
            self.epocher.first(epoch)
        }

        fn last(&self, epoch: Epoch) -> Option<Height> {
            self.epocher.last(epoch)
        }
    }

    /// The last block of epoch zero under [`REPROPOSAL_EPOCH_LENGTH`], built without its chain,
    /// and the validators that certify it.
    struct BoundaryBlock {
        schemes: Vec<S>,
        block: B,
    }

    impl BoundaryBlock {
        fn new(context: &mut deterministic::Context) -> Self {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
            let block = make_raw_block(Sha256::hash(&[b"parent"]), Height::new(10), 1_000);
            Self { schemes, block }
        }

        /// Scheme for a `ConstantProvider` that verifies the block's certificates.
        fn scheme(&self) -> S {
            self.schemes[0].clone()
        }

        /// Finalizes the block at `view` of epoch zero.
        fn finalize(&self, view: u64) -> Finalization<S, D> {
            StandardHarness::make_finalization(
                Proposal::new(
                    Round::new(Epoch::zero(), View::new(view)),
                    View::new(view - 1),
                    self.block.digest(),
                ),
                &self.schemes,
                QUORUM,
            )
        }
    }

    /// Starts marshal from the first finalization of block 10, at round (0, 10), with
    /// [`REPROPOSAL_EPOCH_LENGTH`] epochs and a buffer holding blocks 10 through 30. A finalization
    /// at height 30 repairs heights 11 through 29 by walking back through the buffer, and the
    /// application acknowledges through height 20. Walkback stores the repaired blocks without
    /// finalizations, so the (0, 10) finalization is still the newest one archived at or below
    /// height 20.
    async fn start_reproposal_processed_through_20(
        context: &mut deterministic::Context,
        partition_prefix: &str,
    ) -> ReproposalRun {
        // Chain blocks 1 through 30 from genesis.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
        let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
        let blocks: Vec<B> = (1..=30)
            .map(|height| {
                let block = make_raw_block(parent, Height::new(height), height * 100);
                parent = block.digest();
                block
            })
            .collect();
        let finalize = |height: u64, view: u64| finalize_in_epoch(&schemes, &blocks, height, view);

        // Start from the first finalization of block 10 with blocks 10 through 30 in the buffer.
        let (certificates, finalized) =
            prunable_finalized_stores::<Arc<B>>(context, partition_prefix).await;
        let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
            context.child("first"),
            certificates,
            finalized,
            reproposal_floor_config(
                partition_prefix,
                ConstantProvider::new(schemes[0].clone()),
                finalize(10, 10),
            ),
        )
        .await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let buffer = RecordingBuffer::default();
        for block in &blocks[9..] {
            buffer.insert(block.clone());
        }
        let application = Application::<B>::manual_ack();
        let handle = actor.start(application.clone(), buffer, (resolver_rx, resolver.clone()));

        // Process block 10, then repair the gap below block 30 and process through height 20.
        assert_eq!(application.acknowledged().await, Height::new(10));
        StandardHarness::report_finalization(&mut mailbox, finalize(30, 30)).await;
        for height in 11..=20 {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(20)))
        );
        ReproposalRun {
            handle,
            mailbox,
            resolver,
            application,
            schemes,
            blocks,
        }
    }

    /// Restarts marshal under `partition_prefix` with `floor` configured and a provider that
    /// holds no epochs, then asserts that the restored round floor covers the floor's round and
    /// that dispatch resumes at `next`. Verifying the floor would need its retired epoch, so
    /// marshal starts only when the durable round floor already supersedes it.
    async fn restart_with_retired_floor_resumes_at(
        context: &deterministic::Context,
        partition_prefix: &str,
        floor: Finalization<S, D>,
        next: Height,
    ) {
        let round = floor.round();
        let (certificates, finalized) =
            prunable_finalized_stores::<Arc<B>>(context, partition_prefix).await;
        let (actor, _mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
            context.child("restarted"),
            certificates,
            finalized,
            reproposal_floor_config(partition_prefix, EmptyProvider, floor),
        )
        .await;
        assert!(
            restored.cutoff().covers(round),
            "restart must restore a round floor covering the finalization: {:?} misses {round:?}",
            restored.cutoff()
        );
        let (resolver_rx, resolver) =
            RecordingResolver::holding(context.child("restarted_resolver"));
        let application = Application::<B>::manual_ack();
        let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
        assert_eq!(application.acknowledged().await, next);
    }

    /// An epoch-boundary block is re-proposed until its epoch ends, so it can be finalized at
    /// several rounds while the certificate archive keeps only the first finalization stored at
    /// its height. A later finalization of an already processed block, configured as the floor,
    /// must stay superseded after a prune and restart, so marshal neither verifies it against a
    /// retired epoch nor fetches its pruned block.
    #[test_traced("WARN")]
    fn test_standard_reproposal_floor_below_processed_is_covered_after_prune_restart() {
        let partition_prefix = "reproposal-floor-prune-restart";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let scheme = run.scheme();
            let reproposal = run.finalize(10, 40);
            run.handle.abort();
            let _ = run.handle.await;

            // Restart with the later finalization of block 10. The round floor already covers
            // epoch zero, so the floor is skipped. Prune below 20, so the archives keep only the
            // (0, 10) finalization and cannot supply the later round on the next restart.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("reproposal"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(scheme),
                    reproposal.clone(),
                ),
            )
            .await;
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("reproposal_resolver"));
            let application = Application::<B>::manual_ack();
            let handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            mailbox.prune(Height::new(20));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert!(mailbox.get_block(Height::new(10)).await.is_none());
            handle.abort();
            let _ = handle.await;

            // Restart again with the same floor and a provider holding no epochs.
            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                reproposal,
                Height::new(21),
            )
            .await;
        });
    }

    /// A later finalization of an already processed epoch-boundary block, reported through the
    /// mailbox, stores nothing because the certificate archive already holds the block's first
    /// finalization. The round floor already covers every round of the epoch that block ends, so
    /// the report leaves it unchanged and a restart configured with that finalization skips it
    /// without verifying it against its retired epoch.
    #[test_traced("WARN")]
    fn test_standard_reproposal_reported_below_processed_survives_restart_before_ack() {
        let partition_prefix = "reproposal-reported-restart-before-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let reproposal = run.finalize(10, 40);
            let ReproposalRun {
                handle,
                mut mailbox,
                application,
                ..
            } = run;

            // Report the later finalization of block 10 through the mailbox. The archive already
            // holds the finalization at round (0, 10), so the archive stores nothing. The actor
            // answers `get_processed` after handling the report, and the test stops before the
            // application acknowledges height 21.
            StandardHarness::report_finalization(&mut mailbox, reproposal.clone()).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);
            handle.abort();
            let _ = handle.await;

            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                reproposal,
                Height::new(21),
            )
            .await;
        });
    }

    /// A later finalization of an already processed epoch-boundary block can also arrive with its
    /// block as the resolver response for that height. Verifying and ingesting the delivery stores
    /// nothing. The round floor already covers every round of the epoch that block ends, so a
    /// restart configured with the finalization skips it without verifying it against its retired
    /// epoch.
    #[test_traced("WARN")]
    fn test_standard_reproposal_delivered_below_processed_survives_restart_before_ack() {
        let partition_prefix = "reproposal-delivered-restart-before-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let boundary = run.block(10);
            let reproposal = run.finalize(10, 40);
            let ReproposalRun {
                handle,
                mailbox,
                resolver,
                application,
                ..
            } = run;

            // Deliver the later finalization of block 10 with its block as the response to a
            // finalized-by-height fetch. Marshal answers the delivery once the certificate
            // verifies and before it ingests the finalization, so the `get_processed` round trip
            // confirms the ingest finished. The test stops before the application acknowledges
            // height 21.
            let height = Height::new(10);
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (reproposal.clone(), boundary).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("marshal must answer the delivery"),
                Outcome::Resolved(Resolution::Complete)
            );
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);
            handle.abort();
            let _ = handle.await;

            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                reproposal,
                Height::new(21),
            )
            .await;
        });
    }

    /// Walkback can store a block without its finalization, and the application can then process
    /// and prune the block. When a late finalization of that block is reported through the mailbox,
    /// marshal caches it and fetches the block by commitment. Delivering the block alone pairs it
    /// with the cached finalization, raises the round floor, and stores nothing because the block
    /// is pruned. The raised round must be durable before the next acknowledgement, so a restart
    /// configured with that finalization skips it without verifying it against its retired epoch.
    #[test_traced("WARN")]
    fn test_standard_late_finalization_block_delivered_below_processed_survives_restart_before_ack()
    {
        let partition_prefix = "late-finalization-block-delivered-restart-before-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let scheme = run.scheme();
            let first = run.finalize(10, 10);
            let repaired = run.block(11);
            let late = run.finalize(11, 11);
            run.handle.abort();
            let _ = run.handle.await;

            // Restart without a buffer, configured with the first finalization of block 10. The
            // restored round floor already supersedes that floor. Pruning below height 20 removes
            // block 11 and keeps block 10's finalization, because it is the newest one at or below
            // the processed height.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mut mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("pruned"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, ConstantProvider::new(scheme), first),
            )
            .await;
            assert!(
                restored
                    .cutoff()
                    .covers(Round::new(Epoch::zero(), View::new(10)))
            );
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver.clone()));
            mailbox.prune(Height::new(20));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert!(mailbox.get_block(Height::new(11)).await.is_none());
            assert!(mailbox.get_finalization(Height::new(11)).await.is_none());
            assert!(mailbox.get_finalization(Height::new(10)).await.is_some());
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);

            // Report the late finalization of block 11. Its block is not local, so marshal caches
            // the finalization and fetches the block by its commitment.
            StandardHarness::report_finalization(&mut mailbox, late.clone()).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            let round = late.round();
            let digest = repaired.digest();
            assert!(resolver.fetches().iter().any(|fetch| {
                fetch.key == handler::Key::Block(digest)
                    && fetch.subscriber == handler::Annotation::Round(round)
            }));

            // Deliver the block alone. Marshal pairs it with the cached finalization, raises the
            // round floor, and stores nothing because the block is pruned. Marshal answers the
            // delivery after ingesting it, and the test stops before the application acknowledges
            // height 21.
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(digest),
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Round(round),
                                tracing::Span::none(),
                            )),
                        },
                        value: repaired.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("marshal must answer the delivery"),
                Outcome::Resolved(Resolution::Complete)
            );
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert!(mailbox.get_finalization(Height::new(11)).await.is_none());
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);
            handle.abort();
            let _ = handle.await;

            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                late,
                Height::new(21),
            )
            .await;
        });
    }

    /// A configured floor whose block is not local stays pending until a fetch delivers the
    /// block, and a finalized-by-height response can deliver it with a later finalization than
    /// the floor's. Installing the anchor closes its epoch, so the round floor covers the later
    /// finalization and a restart configured with it skips it without verifying it against its
    /// retired epoch.
    #[test_traced("WARN")]
    fn test_standard_reproposal_delivered_as_pending_floor_anchor_survives_restart_before_ack() {
        let partition_prefix = "reproposal-delivered-pending-anchor-restart-before-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Finalize the last block of epoch zero at round (0, 30) and again at round (0, 40).
            let boundary = BoundaryBlock::new(&mut context);
            let pending = boundary.finalize(30);
            let reproposal = boundary.finalize(40);

            // Start from the (0, 30) finalization with no block available. The floor verifies and
            // stays pending with a fetch for its block, and dispatch waits for the anchor.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("pending"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    pending.clone(),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver.clone()));
            assert_eq!(mailbox.get_processed().await, None);
            let digest = boundary.block.digest();
            assert!(resolver.fetches().iter().any(|fetch| {
                fetch.key == handler::Key::Block(digest)
                    && fetch.subscriber == handler::Annotation::Round(pending.round())
            }));
            assert!(application.pending_ack_heights().is_empty());

            // Deliver block 10 with its (0, 40) finalization as the response to a
            // finalized-by-height fetch. The block anchors the pending floor, and the test stops
            // before the application acknowledges it.
            let height = Height::new(10);
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Finalized { height },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Height(height),
                                tracing::Span::none(),
                            )),
                        },
                        value: (reproposal.clone(), boundary.block.clone()).encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx.await.expect("marshal must answer the delivery"),
                Outcome::Resolved(Resolution::Complete)
            );
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(10)]);
            handle.abort();
            let _ = handle.await;

            // Restart with the later finalization as the floor and a provider holding no epochs.
            // Marshal skips the floor and dispatches block 10 from the archive.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, _mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, EmptyProvider, reproposal.clone()),
            )
            .await;
            assert!(restored.cutoff().covers(reproposal.round()));
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("restarted_resolver"));
            let application = Application::<B>::manual_ack();
            let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::new(10));
        });
    }

    /// A later finalization of a processed epoch-boundary block whose block has been pruned needs
    /// no fetch. Processing the block closed its epoch, so the round floor already covers every
    /// round of that epoch. Reporting the finalization issues no block-keyed fetch, and a restart
    /// configured with it skips it without verifying it against its retired epoch.
    #[test_traced("WARN")]
    fn test_standard_reproposal_reported_for_pruned_block_is_covered_without_fetch() {
        let partition_prefix = "reproposal-reported-pruned-covered";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let scheme = run.scheme();
            let boundary = run.block(10);
            let first = run.finalize(10, 10);
            let reproposal = run.finalize(10, 40);
            run.handle.abort();
            let _ = run.handle.await;

            // Restart without a buffer, configured with the first finalization of block 10, and
            // prune below height 20 so block 10 is no longer local.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mut mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("pruned"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, ConstantProvider::new(scheme), first),
            )
            .await;
            assert!(restored.cutoff().covers(reproposal.round()));
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let handle =
                actor.start_unbuffered(application.clone(), (resolver_rx, resolver.clone()));
            mailbox.prune(Height::new(20));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert!(mailbox.get_block(Height::new(10)).await.is_none());

            // Report the later finalization of block 10. Its round is covered, so marshal does
            // not fetch the block by commitment, and dispatch stays at height 21.
            StandardHarness::report_finalization(&mut mailbox, reproposal.clone()).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            let digest = boundary.digest();
            assert!(
                resolver
                    .fetches()
                    .iter()
                    .all(|fetch| fetch.key != handler::Key::Block(digest))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);
            handle.abort();
            let _ = handle.await;

            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                reproposal,
                Height::new(21),
            )
            .await;
        });
    }

    /// Installing an epoch's last block as a floor anchor above the processed height closes that
    /// epoch. A later finalization of the anchor, set as the floor while the anchor's
    /// acknowledgement is pending, is covered and skipped. Applying it again would drop the
    /// pending acknowledgement and dispatch the anchor a second time.
    #[test_traced("WARN")]
    fn test_standard_set_floor_for_installed_anchor_is_covered() {
        let partition_prefix = "set-floor-installed-anchor-covered";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Finalize the last block of epoch zero at round (0, 10) and again at round (0, 40).
            let boundary = BoundaryBlock::new(&mut context);
            let first = boundary.finalize(10);
            let reproposal = boundary.finalize(40);

            // Install the first finalization as the floor. Block 10 is dispatched and not yet
            // acknowledged.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("first"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    first,
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer::default();
            buffer.insert(boundary.block.clone());
            let application = Application::<B>::manual_ack();
            let _handle = actor.start(application.clone(), buffer, (resolver_rx, resolver));
            wait_until(&context, Duration::from_secs(5), "floor dispatch", || {
                application.pending_ack_heights() == [Height::new(10)]
            })
            .await;

            // Set the later finalization as the floor. It is covered, so the pending
            // acknowledgement survives and block 10 is not dispatched again.
            mailbox.set_floor(reproposal);
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(10)]);
        });
    }

    /// Acknowledges through height 20, then restarts from metadata that holds that processed
    /// height and, when given, `round` as the round floor, with no epoch cutoff. Checks that the
    /// start derives the cutoff for the epoch that height 20 closes and writes it back for a later
    /// start whose epocher has retired that height.
    async fn restored_closed_epoch_floor_is_written_back(
        context: &mut deterministic::Context,
        partition_prefix: &str,
        round: Option<Round>,
    ) {
        // Acknowledge through height 20, then stop marshal.
        let run = start_reproposal_processed_through_20(context, partition_prefix).await;
        let reproposal = run.finalize(10, 40);
        run.handle.abort();
        let _ = run.handle.await;

        // Replace the metadata with one that holds no epoch cutoff. Starting derives the cutoff
        // for epoch zero from the processed height and the epocher.
        seed_processed_height(
            context.child("metadata"),
            partition_prefix,
            Height::new(20),
            round,
        )
        .await;
        let (certificates, finalized) =
            prunable_finalized_stores::<Arc<B>>(context, partition_prefix).await;
        let (actor, mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
            context.child("derived"),
            certificates,
            finalized,
            reproposal_floor_config(partition_prefix, EmptyProvider, reproposal.clone()),
        )
        .await;
        assert!(restored.cutoff().covers(reproposal.round()));
        drop((actor, mailbox));

        // Start again with an epocher that has retired every processed height, so only the
        // written-back metadata can supply the floor.
        let (certificates, finalized) =
            prunable_finalized_stores::<Arc<B>>(context, partition_prefix).await;
        let (_actor, _mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
            context.child("persisted"),
            certificates,
            finalized,
            with_epocher(
                reproposal_floor_config(partition_prefix, EmptyProvider, reproposal.clone()),
                RetiredThrough {
                    epocher: FixedEpocher::new(REPROPOSAL_EPOCH_LENGTH),
                    retired: Height::new(20),
                },
            ),
        )
        .await;
        assert!(
            restored.cutoff().covers(reproposal.round()),
            "the epoch cutoff derived on the first start must be persisted: {}",
            restored.cutoff()
        );
    }

    /// When the metadata holds only the processed height, a start derives the round floor from
    /// the epochs that end at or below that height and writes it back. A later start whose
    /// epocher cannot derive that floor recovers it from the metadata.
    #[test_traced("WARN")]
    fn test_standard_restored_closed_epoch_floor_is_written_back() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            restored_closed_epoch_floor_is_written_back(
                &mut context,
                "closed-epoch-floor-written-back",
                None,
            )
            .await;
        });
    }

    /// When the metadata holds the processed height and a round floor that does not cover the
    /// epoch that height closes, a start raises the floor to cover that epoch and writes it back.
    /// A later start whose epocher cannot derive that floor recovers it from the metadata.
    #[test_traced("WARN")]
    fn test_standard_restored_closed_epoch_floor_is_written_back_over_round_floor() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            restored_closed_epoch_floor_is_written_back(
                &mut context,
                "closed-epoch-floor-written-back-over-round-floor",
                Some(Round::new(Epoch::zero(), View::new(10))),
            )
            .await;
        });
    }

    /// A boundary block archived with its finalization but not yet acknowledged is the durable
    /// successor of the processed height. A start derives the epoch it closes from that
    /// successor, so a later finalization of it reported before the acknowledgement is covered
    /// after a restart from metadata that holds only the processed height.
    #[test_traced("WARN")]
    fn test_standard_closed_epoch_floor_restores_from_unacknowledged_successor() {
        let partition_prefix = "closed-epoch-floor-unacknowledged-successor";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let boundary_late = run.finalize(21, 25);
            let boundary_reproposal = run.finalize(21, 50);
            let ReproposalRun {
                handle,
                mut mailbox,
                application,
                ..
            } = run;

            // Archive block 21's first finalization, then stop before it is acknowledged.
            StandardHarness::report_finalization(&mut mailbox, boundary_late).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);
            handle.abort();
            let _ = handle.await;

            // Restart from metadata holding only the processed height, with the later
            // finalization as the floor and a provider holding no epochs.
            seed_processed_height(
                context.child("metadata"),
                partition_prefix,
                Height::new(20),
                None,
            )
            .await;
            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                boundary_reproposal,
                Height::new(21),
            )
            .await;
        });
    }

    /// A finalization archived for the block above the processed height without that block is
    /// not a durable successor, so it closes no epoch. A floor for that block still installs and
    /// fetches it.
    #[test_traced("WARN")]
    fn test_standard_certificate_only_successor_closes_no_epoch() {
        let partition_prefix = "certificate-only-successor-closes-no-epoch";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let boundary = BoundaryBlock::new(&mut context);
            let first = boundary.finalize(10);

            // Seed processed height 9 and archive only block 10's finalization above it.
            seed_processed_height(
                context.child("metadata"),
                partition_prefix,
                Height::new(9),
                None,
            )
            .await;
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let certificates = certificates
                .put(10, boundary.block.digest(), &first)
                .await
                .expect("seeded finalization must be stored")
                .sync()
                .await
                .expect("seeded finalization must sync");
            let (actor, mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    first.clone(),
                ),
            )
            .await;
            assert!(!restored.cutoff().covers(first.round()));

            // The floor is above the restored round floor, so it verifies and fetches its block.
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let _handle = actor.start_unbuffered(application, (resolver_rx, resolver.clone()));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );

            // The actor serves the seeded finalization but holds no block at that height.
            assert!(mailbox.get_finalization(Height::new(10)).await.is_some());
            assert!(mailbox.get_block(Height::new(10)).await.is_none());
            let digest = boundary.block.digest();
            assert!(resolver.fetches().iter().any(|fetch| {
                fetch.key == handler::Key::Block(digest)
                    && fetch.subscriber == handler::Annotation::Round(first.round())
            }));
        });
    }

    /// An installed floor anchor that is dispatched but not yet acknowledged is the durable
    /// successor of the processed height. A start from metadata holding only that height derives
    /// the epoch the anchor closes from the successor, so a later finalization of the anchor is
    /// covered without a persisted epoch cutoff.
    #[test_traced("WARN")]
    fn test_standard_closed_epoch_floor_restores_from_installed_anchor() {
        let partition_prefix = "closed-epoch-floor-installed-anchor";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let boundary = BoundaryBlock::new(&mut context);
            let first = boundary.finalize(10);
            let reproposal = boundary.finalize(40);

            // Install the first finalization as the floor and stop before block 10 is
            // acknowledged.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("first"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    first,
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer::default();
            buffer.insert(boundary.block.clone());
            let application = Application::<B>::manual_ack();
            let handle = actor.start(application.clone(), buffer, (resolver_rx, resolver));
            wait_until(&context, Duration::from_secs(5), "floor dispatch", || {
                application.pending_ack_heights() == [Height::new(10)]
            })
            .await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );
            handle.abort();
            let _ = handle.await;

            // Restart from metadata holding only the processed height, with the later
            // finalization as the floor and a provider holding no epochs. Block 10 is dispatched
            // from the archive.
            seed_processed_height(
                context.child("metadata"),
                partition_prefix,
                Height::new(9),
                None,
            )
            .await;
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, _mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, EmptyProvider, reproposal.clone()),
            )
            .await;
            assert!(restored.cutoff().covers(reproposal.round()));
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("restarted_resolver"));
            let application = Application::<B>::manual_ack();
            let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::new(10));
        });
    }

    /// Re-proposals of a processed epoch-boundary block keep arriving while the epoch transition
    /// stalls. The round floor already covers them and stays put, but cache retention follows the
    /// newest witnessed finalization round, so the cache keeps pruning behind the re-proposals.
    #[test_traced("WARN")]
    fn test_standard_cache_prunes_behind_covered_reproposals() {
        let partition_prefix = "cache-prunes-behind-covered-reproposals";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let scheme = run.scheme();
            let first = run.finalize(10, 10);
            let reproposals: Vec<_> = [40, 60, 80].map(|view| run.finalize(10, view)).into();
            run.handle.abort();
            let _ = run.handle.await;

            // Restart with the round floor covering epoch zero and the witnessed round restored
            // from the archives.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, ConstantProvider::new(scheme), first),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let handle = actor.start_unbuffered(application, (resolver_rx, resolver));

            // Counts the finalization indices pruned from the epoch-zero cache.
            let pruned = |context: &deterministic::Context| -> u64 {
                context
                    .encode()
                    .lines()
                    .filter(|line| {
                        line.contains("cache_finalizations_indices_pruned_total")
                            && line.contains("epoch=\"0\"")
                    })
                    .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
                    .sum()
            };

            // Each re-proposal is cached in epoch zero and becomes the newest finalization round
            // witnessed for a processed block. The cache then prunes views beyond the retention
            // window behind the previously witnessed round while the round floor stays put. The
            // (0, 10) finalization goes at the second report and the (0, 40) one at the third.
            let before = pruned(&context);
            for reproposal in reproposals {
                StandardHarness::report_finalization(&mut mailbox, reproposal).await;
            }
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert_eq!(
                pruned(&context),
                before + 2,
                "the cache must prune exactly the views behind the previously witnessed round"
            );
            handle.abort();
            let _ = handle.await;
        });
    }

    /// The newest witnessed finalization round is restored from the archives on start, so the
    /// first finalization witnessed after a restart prunes the cache behind that round.
    #[test_traced("WARN")]
    fn test_standard_restored_witnessed_round_prunes_cache_after_restart() {
        let partition_prefix = "restored-witnessed-round-prunes-cache";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let scheme = run.scheme();
            let first = run.finalize(10, 10);
            let early = run.finalize(11, 11);
            let boundary = run.finalize(21, 50);
            let reproposal = run.finalize(21, 70);
            let ReproposalRun {
                handle,
                mut mailbox,
                application,
                ..
            } = run;

            // Archive block 11's finalization at round (1, 11) and block 21's at round (1, 50),
            // then acknowledge block 21, so the newest finalization round of a processed block
            // sits a full retention window above the cached (1, 11) finalization.
            StandardHarness::report_finalization(&mut mailbox, early).await;
            StandardHarness::report_finalization(&mut mailbox, boundary).await;
            assert_eq!(application.acknowledge_next(), Some(Height::new(21)));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(21)))
            );
            handle.abort();
            let _ = handle.await;

            // Restart. The archives restore (1, 50) as the newest witnessed finalization round.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, ConstantProvider::new(scheme), first),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let handle = actor.start_unbuffered(application, (resolver_rx, resolver));

            // Counts the finalization indices pruned from the epoch-one cache.
            let pruned = |context: &deterministic::Context| -> u64 {
                context
                    .encode()
                    .lines()
                    .filter(|line| {
                        line.contains("cache_finalizations_indices_pruned_total")
                            && line.contains("epoch=\"1\"")
                    })
                    .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
                    .sum()
            };

            // The re-proposal of block 21 at round (1, 70) is the first finalization witnessed
            // after the restart. The cache prunes the views beyond the retention window behind the
            // restored round, so the (1, 11) finalization goes.
            let before = pruned(&context);
            StandardHarness::report_finalization(&mut mailbox, reproposal).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(21)))
            );
            assert_eq!(
                pruned(&context),
                before + 1,
                "the cache must prune the views behind the restored witnessed round"
            );
            handle.abort();
            let _ = handle.await;
        });
    }

    /// Drives a fresh marshal configured with `epocher` and `view_retention` through `blocks`
    /// finalized heights in epochs of `epoch_length` blocks, verifying each block at its
    /// finalization view so the cache holds it. Epoch zero finalizes each height at the view of the
    /// same number, and later epochs count views from one. The blocks are laid out by
    /// `epoch_length`, not `epocher`. `epocher` may leave some heights out, but any height it
    /// places must fall in the same epoch as in that layout.
    ///
    /// Returns the last processed round after which the verified entry of `watched`'s last block
    /// was still cached, asserting that the entry does not reappear once it is gone.
    async fn epoch_retention<ES: Epocher>(
        context: &mut deterministic::Context,
        partition_prefix: &str,
        epocher: ES,
        epoch_length: NonZeroU64,
        view_retention: ViewDelta,
        watched: Epoch,
        blocks: u64,
    ) -> Option<Round> {
        // Start a marshal that keeps `view_retention` views under `epocher`. Its application
        // acknowledges each block only when the test asks, starting with genesis.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
        let (certificates, finalized) =
            prunable_finalized_stores::<Arc<B>>(context, partition_prefix).await;
        let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
            context.child("actor"),
            certificates,
            finalized,
            Config {
                view_retention,
                ..with_epocher(
                    test_config(
                        partition_prefix,
                        ConstantProvider::new(schemes[0].clone()),
                        NZUsize!(1),
                    ),
                    epocher,
                )
            },
        )
        .await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let application = Application::<B>::manual_ack();
        let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
        assert_eq!(application.acknowledged().await, Height::zero());

        // Map each height to the round it is finalized in, and find the round of the watched
        // epoch's last block.
        let layout = FixedEpocher::new(epoch_length);
        let round_of = |height: Height| {
            let info = layout
                .containing(height)
                .expect("the layout must cover every height");
            let offset = height.get() - info.first().get();
            let view = if info.epoch().is_zero() {
                offset
            } else {
                offset + 1
            };
            Round::new(info.epoch(), View::new(view))
        };
        let boundary = layout
            .last(watched)
            .expect("the layout must cover the watched epoch");
        let boundary_round = round_of(boundary);

        // Build the chain from genesis one height at a time, tracking whether the watched block is
        // still cached.
        let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
        let mut last_kept = None;
        let mut gone = false;
        for height in 1..=blocks {
            // Mark the block verified at its round so the cache holds it before it is finalized.
            let block = make_raw_block(parent, Height::new(height), height * 100);
            parent = block.digest();
            let round = round_of(Height::new(height));
            assert!(mailbox.verified(round, ready(block.clone())).await);

            // Finalize the block and wait until marshal processes it. Processing a finalization
            // prunes the cache behind the previous one.
            let finalization = StandardHarness::make_finalization(
                Proposal::new(
                    round,
                    round
                        .view()
                        .previous()
                        .expect("the view must be above zero"),
                    block.digest(),
                ),
                &schemes,
                QUORUM,
            );
            StandardHarness::report_finalization(&mut mailbox, finalization).await;
            assert_eq!(application.acknowledged().await, Height::new(height));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(height)))
            );

            // Once the watched epoch has ended, record the last round after which its last block
            // was still cached, and check that it never returns after it is pruned.
            if height < boundary.get() {
                continue;
            }
            if mailbox.get_verified(boundary_round).await.is_some() {
                assert!(
                    !gone,
                    "the cache of epoch {watched} must not reappear after it was destroyed, at {round}"
                );
                last_kept = Some(round);
            } else {
                gone = true;
            }
        }
        last_kept
    }

    /// With epochs longer than the retention window, the previous epoch's cache survives the first
    /// `view_retention` finalizations of the new epoch and goes with the next one.
    #[test_traced("WARN")]
    fn test_standard_cache_keeps_previous_epoch_through_retention_window() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            // Epoch one spans views 1..=20, so the window of ten views is measurable from its
            // tenth finalization on, and the next one destroys epoch zero.
            let kept = epoch_retention(
                &mut context,
                "cache-keeps-previous-epoch",
                FixedEpocher::new(BLOCKS_PER_EPOCH),
                BLOCKS_PER_EPOCH,
                ViewDelta::new(10),
                Epoch::zero(),
                31,
            )
            .await;
            assert_eq!(kept, Some(Round::new(Epoch::new(1), View::new(10))));
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/pull/5646.
    ///
    /// When epochs span fewer views than the retention window, the window reaches through several
    /// of them, one view per height, and every epoch below the lowest one it reaches is destroyed.
    #[test_traced("WARN")]
    fn pr_5646_regression() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            // Each epoch after the first spans ten views. After the finalization at (10, 10), the
            // ninety views the window lacks are covered by the heights of epochs nine through one,
            // so the next finalization destroys epoch zero. Each later epoch is destroyed ten
            // finalizations after the one before it.
            for (watched, last) in [(0, 10), (1, 11)] {
                let kept = epoch_retention(
                    &mut context,
                    &format!("cache-retention-short-epochs-{watched}"),
                    FixedEpocher::new(NZU64!(10)),
                    NZU64!(10),
                    ViewDelta::new(100),
                    Epoch::new(watched),
                    125,
                )
                .await;
                assert_eq!(kept, Some(Round::new(Epoch::new(last), View::new(10))));
            }
        });
    }

    /// Heights the epocher has retired cannot be placed, so each epoch below the witnessed one
    /// stands in for a single view of the retention window.
    #[test_traced("WARN")]
    fn test_standard_cache_retention_counts_retired_epochs_once() {
        let runner = deterministic::Runner::timed(Duration::from_secs(60));
        runner.start(|mut context| async move {
            // The epocher places none of the processed heights. After the finalization at (8, 3),
            // seven views of the window remain and are covered by epochs seven through one, so
            // the next finalization destroys epoch zero.
            let kept = epoch_retention(
                &mut context,
                "cache-retention-retired-heights",
                RetiredThrough {
                    epocher: FixedEpocher::new(NZU64!(3)),
                    retired: Height::new(30),
                },
                NZU64!(3),
                ViewDelta::new(10),
                Epoch::zero(),
                30,
            )
            .await;
            assert_eq!(kept, Some(Round::new(Epoch::new(8), View::new(3))));
        });
    }

    /// The last block of an epoch can be finalized again after marshal archived it with an
    /// earlier finalization and dispatched it, while the application has not yet acknowledged
    /// it. The certificate archive keeps only the first finalization, so the later round reaches
    /// the round floor through the epoch the acknowledgement closes. Once the block is
    /// acknowledged, a restart configured with the later finalization skips it without verifying
    /// it against its retired epoch.
    #[test_traced("WARN")]
    fn test_standard_reproposal_reported_above_processed_before_ack_survives_restart() {
        let partition_prefix = "reproposal-reported-above-processed-before-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let boundary_late = run.finalize(21, 25);
            let boundary_reproposal = run.finalize(21, 50);
            let ReproposalRun {
                handle,
                mut mailbox,
                resolver,
                application,
                ..
            } = run;

            // Block 21 was stored by walkback without a finalization and is dispatched. The
            // archive stores the first reported finalization and ignores the later one, and
            // neither raises the round floor while block 21 is unacknowledged.
            StandardHarness::report_finalization(&mut mailbox, boundary_late).await;
            StandardHarness::report_finalization(&mut mailbox, boundary_reproposal.clone()).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);

            // Acknowledging block 21 closes epoch one, so the round floor covers every round of
            // that epoch and a round-bound request for a later view of it is canceled. The test
            // stops before block 22 is acknowledged.
            let covered = Round::new(Epoch::new(1), View::new(60));
            resolver.record_fetch(
                handler::Request::finalized_by_round(Sha256::hash(&[b"covered"]), covered)
                    .into_inner(),
            );
            assert_eq!(application.acknowledge_next(), Some(Height::new(21)));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(21)))
            );
            assert!(
                resolver
                    .active_fetches()
                    .iter()
                    .all(|fetch| fetch.subscriber != handler::Annotation::Round(covered))
            );
            handle.abort();
            let _ = handle.await;

            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                boundary_reproposal,
                Height::new(22),
            )
            .await;
        });
    }

    /// A later finalization of an installed floor anchor can arrive before the anchor is
    /// acknowledged, while it is still above the processed height. Installing the anchor closed
    /// its epoch, so the round floor covers that finalization, and after the acknowledgement a
    /// restart configured with it skips it without verifying it against its retired epoch.
    #[test_traced("WARN")]
    fn test_standard_reproposal_reported_for_installed_anchor_before_ack_survives_restart() {
        let partition_prefix = "reproposal-reported-installed-anchor-before-ack";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Finalize the last block of epoch zero at round (0, 10) and again at round (0, 40).
            let boundary = BoundaryBlock::new(&mut context);
            let first = boundary.finalize(10);
            let reproposal = boundary.finalize(40);

            // Install the first finalization as the floor. Block 10 is dispatched and not yet
            // acknowledged, so the processed height stays at its missing predecessor.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mut mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("first"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    first,
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer::default();
            buffer.insert(boundary.block.clone());
            let application = Application::<B>::manual_ack();

            // Marshal starts with a round-bound request active for a later view of epoch zero, and
            // dispatches floor block 10.
            let covered = Round::new(Epoch::zero(), View::new(60));
            resolver.record_fetch(
                handler::Request::finalized_by_round(Sha256::hash(&[b"covered"]), covered)
                    .into_inner(),
            );
            let handle = actor.start(application.clone(), buffer, (resolver_rx, resolver.clone()));
            wait_until(&context, Duration::from_secs(5), "floor dispatch", || {
                application.pending_ack_heights() == [Height::new(10)]
            })
            .await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );

            // Report the later finalization before the acknowledgement, then acknowledge block 10.
            StandardHarness::report_finalization(&mut mailbox, reproposal.clone()).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );
            assert_eq!(application.acknowledge_next(), Some(Height::new(10)));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(10)))
            );

            // Epoch zero is covered, so a round-bound request for a later view of it is canceled.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(10)))
            );
            assert!(
                resolver
                    .active_fetches()
                    .iter()
                    .all(|fetch| fetch.subscriber != handler::Annotation::Round(covered))
            );
            handle.abort();
            let _ = handle.await;

            // Restart with the later finalization as the floor and a provider holding no epochs.
            // Marshal skips the floor without verifying it and serves requests from block 10.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, EmptyProvider, reproposal.clone()),
            )
            .await;
            assert!(
                restored.cutoff().covers(reproposal.round()),
                "restart must restore a round floor covering the re-proposal: {:?}",
                restored.cutoff()
            );
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("restarted_resolver"));
            let application = Application::<B>::manual_ack();
            let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(10)))
            );
        });
    }

    /// A floor installed above the processed height stores its block and finalization as the
    /// processed height's successor. A later finalization of that block, configured as the floor
    /// on restart, is covered because the installed anchor closed its epoch. It must stay
    /// superseded across a further restart whose provider has retired its epoch, even though the
    /// archive holds only the first finalization.
    #[test_traced("WARN")]
    fn test_standard_reproposal_floor_above_processed_is_covered_on_restart() {
        let partition_prefix = "reproposal-floor-above-processed-restart";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Finalize the last block of epoch zero at round (0, 10) and again at round (0, 40).
            let boundary = BoundaryBlock::new(&mut context);
            let first = boundary.finalize(10);
            let reproposal = boundary.finalize(40);

            // Install the first finalization as the floor. Block 10 is delivered but never
            // acknowledged, so the processed height stays at its missing predecessor.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("first"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    first,
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer::default();
            buffer.insert(boundary.block.clone());
            let application = Application::<B>::manual_ack();
            let handle = actor.start(application.clone(), buffer, (resolver_rx, resolver));
            wait_until(&context, Duration::from_secs(5), "floor dispatch", || {
                application.pending_ack_heights() == [Height::new(10)]
            })
            .await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );
            handle.abort();
            let _ = handle.await;

            // Restart with the later finalization. The installed anchor closed epoch zero, so
            // the round floor covers the floor and marshal skips it, dispatching block 10 from
            // the archive.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, mailbox, restored) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("reproposal"),
                certificates,
                finalized,
                reproposal_floor_config(
                    partition_prefix,
                    ConstantProvider::new(boundary.scheme()),
                    reproposal.clone(),
                ),
            )
            .await;
            assert!(restored.cutoff().covers(reproposal.round()));
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("reproposal_resolver"));
            let application = Application::<B>::manual_ack();
            let handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            wait_until(&context, Duration::from_secs(5), "floor redispatch", || {
                application.pending_ack_heights() == [Height::new(10)]
            })
            .await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(9)))
            );
            handle.abort();
            let _ = handle.await;

            // Restart again with the same floor and a provider that holds no epochs. The durable
            // round floor supersedes the floor, so marshal dispatches block 10 from the archive
            // without verifying the floor.
            let (certificates, finalized) =
                prunable_finalized_stores::<Arc<B>>(&context, partition_prefix).await;
            let (actor, _mailbox, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                context.child("restarted"),
                certificates,
                finalized,
                reproposal_floor_config(partition_prefix, EmptyProvider, reproposal),
            )
            .await;
            let (resolver_rx, resolver) =
                RecordingResolver::holding(context.child("restarted_resolver"));
            let application = Application::<B>::manual_ack();
            let _handle = actor.start_unbuffered(application.clone(), (resolver_rx, resolver));
            assert_eq!(application.acknowledged().await, Height::new(10));
        });
    }

    /// Walkback stores an epoch's last block without its finalization. Acknowledging that block
    /// closes its epoch all the same, so a notarized hint for a later view of the epoch issues
    /// no fetch.
    #[test_traced("WARN")]
    fn test_standard_ack_of_certificate_less_boundary_block_closes_its_epoch() {
        let partition_prefix = "ack-certificate-less-boundary-block";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let ReproposalRun {
                handle,
                mailbox,
                resolver,
                application,
                ..
            } = start_reproposal_processed_through_20(&mut context, partition_prefix).await;

            // Block 21 was stored by walkback without a finalization. Acknowledge it as is.
            let covered = Round::new(Epoch::new(1), View::new(60));
            resolver.record_fetch(
                handler::Request::finalized_by_round(Sha256::hash(&[b"covered"]), covered)
                    .into_inner(),
            );
            assert_eq!(application.acknowledge_next(), Some(Height::new(21)));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(21)))
            );
            assert!(mailbox.get_finalization(Height::new(21)).await.is_none());

            // Epoch one ended at block 21, so a round-bound request for a later view of it is
            // canceled.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(21)))
            );
            assert!(
                resolver
                    .active_fetches()
                    .iter()
                    .all(|fetch| fetch.subscriber != handler::Annotation::Round(covered)),
                "acknowledging the certificate-less boundary block must close its epoch"
            );
            handle.abort();
            let _ = handle.await;
        });
    }

    /// A floor applied at or below the processed height in an epoch that is still open is not
    /// covered, so marshal raises the round floor through it. The raised floor is durable before
    /// the actor handles its next event, so a restart whose provider retired the epoch skips the
    /// floor without verifying it.
    #[test_traced("WARN")]
    fn test_standard_floor_applied_below_processed_in_open_epoch_survives_restart_before_ack() {
        let partition_prefix = "floor-below-processed-open-epoch";
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let run = start_reproposal_processed_through_20(&mut context, partition_prefix).await;
            let floor = run.finalize(15, 15);
            let ReproposalRun {
                handle,
                mailbox,
                application,
                ..
            } = run;

            // Block 15 is processed and local, and epoch one is still open, so the floor is not
            // covered. Marshal verifies it, applies it below the processed height, and raises the
            // round floor to (1, 15). The test stops before height 21 is acknowledged.
            mailbox.set_floor(floor.clone());
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::new(20)))
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::new(21)]);
            handle.abort();
            let _ = handle.await;

            restart_with_retired_floor_resumes_at(
                &context,
                partition_prefix,
                floor,
                Height::new(21),
            )
            .await;
        });
    }

    /// Builds a child of `parent` under the consensus context of a proposal request.
    fn build_child(context: Ctx, parent: &B) -> B {
        let height = parent.height().next();
        B::new::<Sha256>(context, parent.digest(), height, height.get())
    }

    /// A verification canceled before the worker starts needs no parent fetch.
    #[rstest]
    #[case::inline(WrapperKind::Inline)]
    #[case::deferred(WrapperKind::Deferred)]
    #[test_traced("WARN")]
    fn verification_acquires_the_parent_only_while_live(
        #[case] kind: WrapperKind,
        #[values(false, true)] cancel: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Hold the candidate subscription without yielding to the worker.
            let (marshal, mut held) = held_marshal::<Standard<B>>(context.child("marshal"));
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new(),
                marshal,
            );
            let parent = Sha256::hash(&[b"parent"]);
            let candidate = Sha256::hash(&[b"candidate"]);
            let request = wrapper.verify(
                Ctx {
                    round: Round::new(Epoch::zero(), View::new(2)),
                    leader: default_leader(),
                    parent: (View::new(1), parent),
                },
                candidate,
                History::suffix([parent]),
            );
            let Ok(Message::Acquire {
                fetch: false,
                commitment,
                mut response,
                ..
            }) = held.try_recv()
            else {
                panic!("expected the candidate subscription");
            };
            assert_eq!(commitment, candidate);

            // A live worker must acquire the parent while the candidate is still missing.
            if !cancel {
                let Some(Message::Acquire {
                    fetch: true,
                    commitment,
                    ..
                }) = held.recv().await
                else {
                    panic!("expected a parent acquisition");
                };
                assert_eq!(commitment, parent);
            }
            drop(request);
            response.closed().await;
            assert!(held.try_recv().is_err(), "unexpected parent acquisition");
        });
    }

    /// Propose and prepare build on this wrapper's previous proposal without a marshal request,
    /// so they complete while marshal has not handled the parent.
    #[rstest]
    #[case::inline(WrapperKind::Inline)]
    #[case::deferred(WrapperKind::Deferred)]
    #[test_traced("WARN")]
    fn test_standard_build_on_own_proposal_skips_marshal(
        #[case] kind: WrapperKind,
        #[values(false, true)] prepare: bool,
    ) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|context| async move {
            // No actor serves the marshal mailbox, so a request stays unanswered unless the
            // test answers it.
            let (marshal, mut held) = held_marshal::<Standard<B>>(context.child("marshal"));
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new()
                    .with_build(build_child)
                    .with_handoff(Handoff::Stage(())),
                marshal,
            );

            // Propose view 1 on a block this node did not build. The wrapper requests that
            // block from marshal, and the test answers.
            let genesis = ready(make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0));
            let first_round = Round::new(Epoch::zero(), View::new(1));
            let first = wrapper.propose(
                Ctx {
                    round: first_round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                History::anchored([genesis.digest()]),
            );
            answer_parent_request(&mut held, &genesis).await;
            let first = first.await.expect("the first proposal must build");

            // Consensus locks the first proposal in, which queues its block for marshal.
            assert!(
                wrapper
                    .broadcast(first, Plan::Propose { round: first_round })
                    .accepted()
            );

            // Build view 2 on the first proposal while its block is still queued.
            let second_round = Round::new(Epoch::zero(), View::new(2));
            let ctx = Ctx {
                round: second_round,
                leader: default_leader(),
                parent: (View::new(1), first),
            };
            let second = if prepare {
                let decision = wrapper.prepare(ctx, History::suffix([first]));
                let Handoff::Stage(digest) = proposed_without_marshal(&context, decision).await
                else {
                    panic!("prepare must stage the child");
                };
                digest
            } else {
                let proposal = wrapper.propose(ctx, History::suffix([first]));
                proposed_without_marshal(&context, proposal).await
            };

            // The mailbox holds the first block and nothing else, so the second proposal sent
            // no request.
            let (round, parent) = take_proposed(&mut held).await;
            assert_eq!((round, parent.digest()), (first_round, first));
            assert!(held.try_recv().is_err());

            // The second block extends the first.
            assert!(
                wrapper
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
                (block.digest(), block.parent(), block.height()),
                (second, first, Height::new(2))
            );
        });
    }

    /// A proposal requests its parent from marshal when the wrapper does not hold the block,
    /// even though this node built it.
    #[rstest]
    #[case::restarted(Unheld::Restarted)]
    #[case::finalized(Unheld::Finalized)]
    #[case::replaced(Unheld::Replaced)]
    #[test_traced("WARN")]
    fn test_standard_propose_requests_unheld_parent(
        #[values(WrapperKind::Inline, WrapperKind::Deferred)] kind: WrapperKind,
        #[case] unheld: Unheld,
    ) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Create the validator set, whose schemes sign the finalization one case reports.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // No actor serves the marshal mailbox, so a request stays unanswered unless the
            // test answers it.
            let (marshal, mut held) = held_marshal::<Standard<B>>(context.child("marshal"));
            let app = MockVerifyingApp::new().with_build(build_child);
            let mut wrapper =
                Wrapper::new(kind, context.child("wrapper"), app.clone(), marshal.clone());

            // Build view 1, lock it in, and take its block from the mailbox.
            let genesis = ready(make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0));
            let first_round = Round::new(Epoch::zero(), View::new(1));
            let first = wrapper.propose(
                Ctx {
                    round: first_round,
                    leader: default_leader(),
                    parent: (View::zero(), genesis.digest()),
                },
                History::anchored([genesis.digest()]),
            );
            answer_parent_request(&mut held, &genesis).await;
            let first = first.await.expect("the first proposal must build");
            assert!(
                wrapper
                    .broadcast(first, Plan::Propose { round: first_round })
                    .accepted()
            );
            let (_, first_block) = take_proposed(&mut held).await;

            // Make the wrapper lose the block.
            match unheld {
                Unheld::Restarted => {
                    wrapper = Wrapper::new(kind, context.child("restarted"), app, marshal);
                }
                Unheld::Finalized => {
                    let finalization = StandardHarness::make_finalization(
                        Proposal::new(first_round, View::zero(), first),
                        &schemes,
                        QUORUM,
                    );
                    assert!(
                        wrapper
                            .report(Activity::Finalization(finalization))
                            .accepted()
                    );
                    assert!(matches!(
                        held.recv().await,
                        Some(Message::Finalization { .. })
                    ));
                }
                Unheld::Replaced => {
                    let round = Round::new(Epoch::zero(), View::new(2));
                    let second = wrapper.propose(
                        Ctx {
                            round,
                            leader: default_leader(),
                            parent: (View::new(1), first),
                        },
                        History::suffix([first]),
                    );
                    let second = proposed_without_marshal(&context, second).await;
                    assert!(
                        wrapper
                            .broadcast(second, Plan::Propose { round })
                            .accepted()
                    );
                    take_proposed(&mut held).await;
                }
            }

            // Propose view 3 on the first block. The wrapper requests it from marshal by the
            // block's round and builds once the test answers.
            let round = Round::new(Epoch::zero(), View::new(3));
            let digest = wrapper.propose(
                Ctx {
                    round,
                    leader: default_leader(),
                    parent: (View::new(1), first),
                },
                History::suffix([first]),
            );
            answer_parent_request(&mut held, &first_block).await;
            let digest = digest.await.expect("the proposal must build");

            // The built block extends the first block.
            assert!(
                wrapper
                    .broadcast(digest, Plan::Propose { round })
                    .accepted()
            );
            let (_, block) = take_proposed(&mut held).await;
            assert_eq!((block.parent(), block.height()), (first, Height::new(2)));
        });
    }

    /// At an epoch boundary the proposer re-proposes the boundary block it built without a
    /// request to marshal. Finalizing the re-proposal's round releases the kept block, so the
    /// first proposal of the next epoch requests it from marshal.
    #[rstest]
    #[case::inline(WrapperKind::Inline)]
    #[case::deferred(WrapperKind::Deferred)]
    #[test_traced("WARN")]
    fn test_standard_propose_on_own_boundary_block(#[case] kind: WrapperKind) {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            // Create the validator set, whose schemes sign the boundary block's finalization.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // No actor serves the marshal mailbox, so a request stays unanswered unless the
            // test answers it.
            let (marshal, mut held) = held_marshal::<Standard<B>>(context.child("marshal"));
            let mut wrapper = Wrapper::new(
                kind,
                context.child("wrapper"),
                MockVerifyingApp::new().with_build(build_child),
                marshal,
            );

            // Build the last block of epoch 0 on a block this node did not build, lock it in,
            // and take it from the mailbox.
            let boundary_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let boundary_view = View::new(boundary_height.get());
            let boundary_round = Round::new(Epoch::zero(), boundary_view);
            let parent = ready(make_raw_block(
                Sha256::hash(&[b"ancestor"]),
                boundary_height.previous().unwrap(),
                0,
            ));
            let parent_view = View::new(parent.height().get());
            let boundary = wrapper.propose(
                Ctx {
                    round: boundary_round,
                    leader: default_leader(),
                    parent: (parent_view, parent.digest()),
                },
                History::suffix([parent.digest()]),
            );
            answer_parent_request(&mut held, &parent).await;
            let boundary = boundary.await.expect("the boundary proposal must build");
            assert!(
                wrapper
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
            let reproposal = wrapper.propose(
                Ctx {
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
                wrapper
                    .broadcast(
                        boundary,
                        Plan::Propose {
                            round: reproposal_round
                        }
                    )
                    .accepted()
            );
            take_proposed(&mut held).await;
            let finalization = StandardHarness::make_finalization(
                Proposal::new(reproposal_round, boundary_view, boundary),
                &schemes,
                QUORUM,
            );
            assert!(
                wrapper
                    .report(Activity::Finalization(finalization))
                    .accepted()
            );
            assert!(matches!(
                held.recv().await,
                Some(Message::Finalization { .. })
            ));

            // The first proposal of epoch 1 names the boundary block as its parent at view
            // zero. The wrapper requests the block from marshal and builds on it.
            let round = Round::new(Epoch::new(1), View::new(1));
            let digest = wrapper.propose(
                Ctx {
                    round,
                    leader: default_leader(),
                    parent: (View::zero(), boundary),
                },
                History::anchored([boundary]),
            );
            answer_parent_request(&mut held, &boundary_block).await;
            let digest = digest.await.expect("the proposal must build");
            assert!(
                wrapper
                    .broadcast(digest, Plan::Propose { round })
                    .accepted()
            );
            let (_, block) = take_proposed(&mut held).await;
            assert_eq!(
                (block.parent(), block.height()),
                (boundary, boundary_height.next())
            );
        });
    }

    /// Local gap repair of a prefetched parent retires its speculative request and frees the only
    /// slot for the next leased commitment.
    #[test_traced("WARN")]
    fn test_standard_local_gap_repair_retires_speculative_fetch() {
        const PARTITION: &str = "local-gap-repair-retires-prefetch";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mut mailbox, resolver, buffer, application, _actor) =
                start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
            wait_until(
                &context,
                Duration::from_secs(1),
                "held genesis acknowledgement",
                || application.pending_ack_heights() == vec![Height::zero()],
            )
            .await;

            // A lease on the parent and a later commitment fills the only slot with the parent's
            // request.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let parent = make_raw_block(genesis.digest(), Height::new(1), 100);
            let child = make_raw_block(parent.digest(), Height::new(2), 101);
            let next = Sha256::hash(&[b"prefetch after locally repaired parent"]);
            let mut lease = mailbox.prefetch(Arc::from([parent.digest(), next]), 0..2);
            wait_until(
                &context,
                Duration::from_secs(1),
                "speculative parent fetch",
                || resolver.active_subscription(parent.digest()).is_some(),
            )
            .await;
            assert_eq!(buffer.commitment_subscription_count(), 0);

            // Speculation registers no buffer wait, so canonical repair must retire its resolver
            // request when the parent becomes available locally.
            buffer.insert(parent.clone());
            buffer.insert(child.clone());
            let finalized_parent = mailbox.finalized(parent.height());
            report_finalized(
                &mut mailbox,
                &schemes,
                Round::new(Epoch::zero(), View::new(2)),
                View::new(1),
                child.digest(),
            )
            .await;
            assert_eq!(finalized_parent.await.unwrap().digest(), parent.digest());

            // The freed slot goes to the next commitment, and the lease stays open.
            wait_until(
                &context,
                Duration::from_secs(1),
                "local repair releases speculative capacity",
                || resolver.active_subscription(next).is_some(),
            )
            .await;
            assert!(
                resolver.active_subscription(parent.digest()).is_none(),
                "local repair must retire the parent's speculative request",
            );
            assert!(matches!(lease.try_recv(), Err(TryRecvError::Empty)));
        });
    }

    /// Gap repair that archives a block from a buffer without notifications answers the callers
    /// already waiting for its commitment and cancels the request the acquiring caller owned.
    #[test_traced("WARN")]
    fn test_standard_local_gap_repair_answers_exact_callers() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mut mailbox, buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "local-gap-repair-exact-callers",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer {
                    lookup_only: true,
                    ..RecordingBuffer::default()
                }),
                Start::Genesis(genesis.clone()),
            )
            .await;
            let buffer = buffer.unwrap();

            // An acquiring caller, a waiting caller, and a finalized waiter register before the
            // parent is available anywhere. The buffer offers no notification for it.
            let parent = make_raw_block(genesis.digest(), Height::new(1), 100);
            let child = make_raw_block(parent.digest(), Height::new(2), 101);
            let acquired = mailbox.acquire(parent.digest());
            let subscribed = mailbox.subscribe(parent.digest());
            let finalized_parent = mailbox.finalized(parent.height());
            assert!(mailbox.get_block(&parent.digest()).await.is_none());
            assert!(resolver.active_subscription(parent.digest()).is_some());
            assert_eq!(buffer.commitment_subscription_count(), 0);

            // The parent and its child reach the buffer, and the child's finalization lets gap
            // repair archive the parent from there.
            buffer.insert(parent.clone());
            buffer.insert(child.clone());
            report_finalized(
                &mut mailbox,
                &schemes,
                Round::new(Epoch::zero(), View::new(2)),
                View::new(1),
                child.digest(),
            )
            .await;
            assert_eq!(finalized_parent.await.unwrap().digest(), parent.digest());

            // Both callers receive the archived parent, and the acquiring caller's request is
            // canceled.
            let (acquired, subscribed) = select! {
                result = async { (acquired.await, subscribed.await) } => result,
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("local repair must answer the callers waiting for the block");
                },
            };
            assert_eq!(acquired.unwrap().digest(), parent.digest());
            assert_eq!(subscribed.unwrap().digest(), parent.digest());
            assert!(resolver.active_subscription(parent.digest()).is_none());
        });
    }

    /// Delivers `block` in response to `fetch` and asserts that marshal accepts it.
    async fn deliver_acquisition_test_block(
        resolver: &RecordingResolver,
        fetch: FetchRecord,
        block: &B,
    ) {
        assert_eq!(fetch.key, handler::Key::Block(block.digest()));
        let (response, response_rx) = oneshot::channel();
        assert!(
            resolver
                .enqueue(handler::Message::Deliver {
                    delivery: Delivery {
                        key: fetch.key,
                        subscribers: NonEmptyVec::new((fetch.subscriber, tracing::Span::none())),
                    },
                    value: block.encode(),
                    response,
                })
                .accepted()
        );
        assert_eq!(
            response_rx
                .await
                .expect("exact block delivery must receive a verdict"),
            Outcome::Resolved(Resolution::Complete)
        );
    }

    /// Callers for one commitment share a single request that lasts until the last caller drops
    /// its receiver, even if no more messages arrive.
    #[test_traced("WARN")]
    fn test_standard_acquire_coalesces_and_cancels_last_caller() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "acquire-shared-cancel",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            let buffer = buffer.unwrap();

            // Two callers for a missing commitment share one buffer wait and one resolver request.
            let commitment = Sha256::hash(&[b"shared-acquisition"]);
            let first = mailbox.acquire(commitment);
            let mut second = mailbox.acquire(commitment);
            assert!(mailbox.get_block(&commitment).await.is_none());
            assert_eq!(buffer.commitment_subscription_count(), 1);
            assert_eq!(resolver.subscriptions(commitment), 1);

            // Dropping the first caller keeps the request for the second.
            drop(first);
            prune_canceled(&mailbox).await;
            assert!(matches!(second.try_recv(), Err(TryRecvError::Empty)));
            assert!(resolver.active_subscription(commitment).is_some());
            assert!(!buffer.commitment_subscription_closed(0));

            // The final drop must wake an idle actor without another mailbox message.
            context.sleep(Duration::from_millis(10)).await;
            drop(second);
            wait_until(
                &context,
                Duration::from_secs(1),
                "last acquire canceled",
                || {
                    resolver.active_subscription(commitment).is_none()
                        && buffer.commitment_subscription_closed(0)
                },
            )
            .await;
            assert!(resolver.active_subscription(commitment).is_none());
            assert!(buffer.commitment_subscription_closed(0));
            assert_eq!(resolver.subscriptions(commitment), 1);
        });
    }

    /// An acquire takes over an active speculative request, and a lease never keeps a dropped
    /// direct caller's request alive. Only a request's current owner can cancel it.
    #[test_traced("WARN")]
    fn test_standard_prefetch_direct_transfer_preserves_cancellation_ownership() {
        const PARTITION: &str = "prefetch-direct-transfer";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, buffer, application, _actor) =
                start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
            wait_until(
                &context,
                Duration::from_secs(1),
                "held genesis acknowledgement",
                || application.pending_ack_heights() == vec![Height::zero()],
            )
            .await;
            let _ = mailbox.get_processed().await;

            // With one slot, a two-body lease activates its first commitment and queues the second.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let first = make_raw_block(genesis.digest(), Height::new(1), 100);
            let first_key = handler::Key::Block(first.digest());
            let second = Sha256::hash(&[b"queued behind first prefetch"]);
            let second_key = handler::Key::Block(second);
            let old = mailbox.prefetch(Arc::from([first.digest(), second]), 0..2);
            wait_until(
                &context,
                Duration::from_secs(1),
                "first speculative request",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| fetch.key == first_key)
                },
            )
            .await;
            assert!(
                !resolver
                    .fetches()
                    .iter()
                    .any(|fetch| fetch.key == second_key)
            );

            // A direct acquire takes over the first request and frees the slot for the second.
            // A later lease on the first commitment issues no new request.
            let mut direct = mailbox.acquire(first.digest());
            wait_until(
                &context,
                Duration::from_secs(1),
                "direct claim releases speculative capacity",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| fetch.key == second_key)
                },
            )
            .await;
            let duplicate = mailbox.prefetch(Arc::from([first.digest()]), 0..1);
            let _ = mailbox.get_processed().await;
            assert_eq!(
                resolver
                    .fetches()
                    .iter()
                    .filter(|fetch| fetch.key == first_key)
                    .count(),
                1
            );

            // Closing both leases retires the second request. The first request belongs to the
            // direct caller and stays active.
            drop(old);
            drop(duplicate);
            prune_canceled(&mailbox).await;
            assert!(
                !resolver
                    .active_fetches()
                    .iter()
                    .any(|fetch| fetch.key == second_key),
                "closed leases must release their speculative request"
            );
            assert!(matches!(direct.try_recv(), Err(TryRecvError::Empty)));
            assert!(!buffer.commitment_subscription_closed(0));

            // The direct caller receives the body through the request it took over.
            let fetch = resolver
                .active_fetches()
                .into_iter()
                .find(|fetch| fetch.key == first_key)
                .expect("old leases must not cancel the direct request");
            assert_eq!(fetch.subscriber, handler::Annotation::Subscription);
            deliver_acquisition_test_block(&resolver, fetch, &first).await;
            select! {
                result = direct => assert_eq!(result.unwrap().digest(), first.digest()),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("direct caller must receive its block");
                },
            }

            // A lease on a commitment that a direct caller already fetches issues no new request.
            let inverse = Sha256::hash(&[b"direct before speculative lease"]);
            let inverse_key = handler::Key::Block(inverse);
            let direct = mailbox.acquire(inverse);
            wait_until(
                &context,
                Duration::from_secs(1),
                "inverse direct request",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| fetch.key == inverse_key)
                },
            )
            .await;
            let old = mailbox.prefetch(Arc::from([inverse]), 0..1);
            let _ = mailbox.get_processed().await;
            assert_eq!(
                resolver
                    .fetches()
                    .iter()
                    .filter(|fetch| fetch.key == inverse_key)
                    .count(),
                1
            );

            // A best-effort lease cannot extend a direct caller's lifetime.
            drop(direct);
            prune_canceled(&mailbox).await;
            assert!(
                !resolver
                    .active_fetches()
                    .iter()
                    .any(|fetch| fetch.key == inverse_key),
                "a lease must not keep a dropped caller's request"
            );
            assert!(
                buffer
                    .commitment_subscriptions
                    .lock()
                    .iter()
                    .all(|sender| sender.is_closed())
            );

            // A later lease requests the commitment again and owns its cancellation. Dropping the
            // older lease leaves the renewed request active.
            let mut renewed = mailbox.prefetch(Arc::from([inverse]), 0..1);
            wait_until(
                &context,
                Duration::from_secs(1),
                "renewed speculative request",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| fetch.key == inverse_key)
                },
            )
            .await;
            assert_eq!(
                resolver
                    .fetches()
                    .iter()
                    .filter(|fetch| fetch.key == inverse_key)
                    .count(),
                2
            );
            drop(old);
            prune_canceled(&mailbox).await;
            assert!(
                resolver
                    .active_fetches()
                    .iter()
                    .any(|fetch| fetch.key == inverse_key)
            );
            assert!(matches!(renewed.try_recv(), Err(TryRecvError::Empty)));
            drop(renewed);
            prune_canceled(&mailbox).await;
            assert!(
                !resolver
                    .active_fetches()
                    .iter()
                    .any(|fetch| fetch.key == inverse_key),
                "the renewed lease must cancel its own request"
            );
        });
    }

    /// Dropping the only caller for a commitment cancels its exact request and buffer wait. A
    /// finalization's request and a height request for the same commitment survive, and the
    /// finalization's request still delivers the block.
    #[test_traced("WARN")]
    fn test_standard_acquire_cancellation_preserves_shared_finality_request() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let application = Application::<B>::manual_ack();
            let (mut mailbox, buffer, mut resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "acquire-cancel-preserves-finality",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;
            let buffer = buffer.unwrap();
            assert_eq!(application.acknowledged().await, Height::zero());

            // An acquire and a finalization each request the same commitment. Only the acquire
            // registers a buffer wait.
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let commitment = block.digest();
            let round = Round::new(Epoch::zero(), View::new(1));
            let acquisition = mailbox.acquire(commitment);
            report_finalized(&mut mailbox, &schemes, round, View::zero(), commitment).await;
            let is_finality = |fetch: &FetchRecord| {
                fetch.key == handler::Key::Block(commitment)
                    && fetch.subscriber == handler::Annotation::Round(round)
            };
            wait_until(
                &context,
                Duration::from_secs(1),
                "shared acquisition and finality",
                || {
                    resolver.active_fetches().iter().any(is_finality)
                        && resolver.active_subscription(commitment).is_some()
                },
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(buffer.commitment_subscription_count(), 1);
            assert!(!buffer.commitment_subscription_closed(0));

            // Dropping the caller retires its request and the buffer wait, but not the
            // finalization's request or a height request for the same commitment.
            let is_height = |fetch: &FetchRecord| {
                fetch.key == handler::Key::Block(commitment)
                    && fetch.subscriber == handler::Annotation::Height(block.height())
            };
            resolver.fetch(handler::Request::finalized_by_height(
                commitment,
                block.height(),
            ));
            drop(acquisition);
            prune_canceled(&mailbox).await;
            assert!(resolver.active_fetches().iter().any(is_finality));
            assert!(resolver.active_fetches().iter().any(is_height));
            assert!(resolver.active_subscription(commitment).is_none());
            assert!(buffer.commitment_subscription_closed(0));

            // The finalization's request still delivers the block, and marshal dispatches it.
            let fetch = resolver
                .active_fetches()
                .into_iter()
                .find(is_finality)
                .unwrap();
            deliver_acquisition_test_block(&resolver, fetch, &block).await;
            wait_until(
                &context,
                Duration::from_secs(1),
                "finalized body after acquisition cancellation",
                || application.pending_ack_heights() == vec![Height::new(1)],
            )
            .await;
            assert_eq!(application.blocks()[&Height::new(1)].digest(), commitment);
            assert_eq!(
                mailbox
                    .get_finalization(Height::new(1))
                    .await
                    .unwrap()
                    .proposal
                    .payload,
                commitment
            );
        });
    }

    /// An exact resolver delivery answers its caller and cancels the caller's request, as local
    /// ingress does. The verdict is sent first, because a resolver may discard a verdict that
    /// follows the cancellation. Marshal does not store a block that no evidence backs, so a later
    /// acquisition of it starts a new request.
    #[test_traced("WARN")]
    fn test_standard_acquire_delivery_retires_demand() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mailbox, _, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "acquire-delivery-verdict",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // Marshal sends the verdict of an accepted delivery, answers the caller, and then
            // cancels the caller's request.
            let delivered = make_raw_block(genesis.digest(), Height::new(1), 100);
            resolver.respond_to_next_fetch(delivered.encode());
            let acquisition = mailbox.acquire(delivered.digest());
            assert_eq!(acquisition.await.unwrap().digest(), delivered.digest());
            assert!(resolver.wait_for_delivery_response().await);
            assert!(
                resolver.active_subscription(delivered.digest()).is_none(),
                "an answered delivery must cancel its caller's request"
            );
            assert_eq!(
                resolver.retains_before_verdict(),
                0,
                "the verdict must be sent before the request is canceled"
            );

            // The block was not stored, so a second acquisition starts a request of its own.
            let _again = mailbox.acquire(delivered.digest());
            wait_until(
                &context,
                Duration::from_secs(1),
                "second acquisition",
                || resolver.active_subscription(delivered.digest()).is_some(),
            )
            .await;
            assert_eq!(resolver.subscriptions(delivered.digest()), 2);

            // A locally verified block satisfies its caller without a resolver verdict.
            let verified = make_raw_block(genesis.digest(), Height::new(1), 200);
            let acquisition = mailbox.acquire(verified.digest());
            wait_until(
                &context,
                Duration::from_secs(1),
                "verified acquisition",
                || resolver.active_subscription(verified.digest()).is_some(),
            )
            .await;
            assert!(
                mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(1)),
                        ready(verified.clone())
                    )
                    .await
            );
            assert_eq!(acquisition.await.unwrap().digest(), verified.digest());
            assert!(
                resolver.active_subscription(verified.digest()).is_none(),
                "local ingress must retire satisfied demand"
            );
        });
    }

    /// An exact delivery that carries no finality evidence is archived as finalized when the
    /// finalized archives name its commitment. Here the stored block above names it as its parent.
    #[test_traced("WARN")]
    fn test_standard_acquire_delivery_fills_finalized_gap() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let application = Application::<B>::default();
            let (mut mailbox, _, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "acquire-delivery-fills-gap",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // The child finalizes while its parent is missing, so the finalized archive holds
            // height 2 above a gap at height 1.
            let parent = make_raw_block(genesis.digest(), Height::new(1), 100);
            let child = make_raw_block(parent.digest(), Height::new(2), 101);
            let child_round = Round::new(Epoch::zero(), View::new(2));
            assert!(mailbox.verified(child_round, ready(child.clone())).await);
            report_finalized(
                &mut mailbox,
                &schemes,
                child_round,
                View::new(1),
                child.digest(),
            )
            .await;
            assert_eq!(
                mailbox.get_block(Height::new(2)).await.unwrap().digest(),
                child.digest()
            );
            assert!(mailbox.get_block(Height::new(1)).await.is_none());

            // A caller acquires the parent, and a peer answers the caller's own request. That
            // request carries no finality evidence.
            let acquisition = mailbox.acquire(parent.digest());
            wait_until(
                &context,
                Duration::from_secs(1),
                "parent acquisition",
                || resolver.active_subscription(parent.digest()).is_some(),
            )
            .await;
            let fetch = resolver.active_subscription(parent.digest()).unwrap();
            deliver_acquisition_test_block(&resolver, fetch, &parent).await;
            assert_eq!(acquisition.await.unwrap().digest(), parent.digest());

            // The delivery fills the gap, and both heights reach the application.
            assert_eq!(
                mailbox.get_block(Height::new(1)).await.unwrap().digest(),
                parent.digest()
            );
            wait_until(
                &context,
                Duration::from_secs(1),
                "dispatch above the filled gap",
                || application.blocks().contains_key(&Height::new(2)),
            )
            .await;
            assert_eq!(
                application.blocks()[&Height::new(1)].digest(),
                parent.digest()
            );
        });
    }

    /// Marshal never requests a notarization by round, so it ignores a delivery keyed by one
    /// without judging the peer that served it.
    #[test_traced("WARN")]
    fn test_standard_notarized_delivery_is_ignored() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (_mailbox, _, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "notarized-delivery-ignored",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;

            let round = Round::new(Epoch::zero(), View::new(1));
            let (response, response_rx) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Notarized { round },
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Subscription,
                                tracing::Span::none()
                            )),
                        },
                        value: Bytes::from_static(b"unrequested"),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                response_rx
                    .await
                    .expect("notarized delivery must receive a verdict"),
                Outcome::Ignored
            );
        });
    }

    /// A caller's request that marshal issued while a delivery of the same block was queued is
    /// canceled when that delivery answers the caller.
    #[test_traced("WARN")]
    fn test_standard_acquire_behind_queued_delivery_leaves_no_request() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mut mailbox, _, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "acquire-behind-queued-delivery",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // A finalization requests the missing block under its round.
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let commitment = block.digest();
            let round = Round::new(Epoch::zero(), View::new(1));
            report_finalized(&mut mailbox, &schemes, round, View::zero(), commitment).await;
            let is_finality = |fetch: &FetchRecord| {
                fetch.key == handler::Key::Block(commitment)
                    && fetch.subscriber == handler::Annotation::Round(round)
            };
            wait_until(&context, Duration::from_secs(1), "finality request", || {
                resolver.active_fetches().iter().any(is_finality)
            })
            .await;

            // An acquisition and the response to the finality request are both queued before
            // marshal runs. Marshal handles its mailbox first, so the acquisition issues its own
            // request, and the delivery then answers the caller.
            let acquisition = mailbox.acquire(commitment);
            let (response, verdict) = oneshot::channel();
            assert!(
                resolver
                    .enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(commitment),
                            subscribers: NonEmptyVec::new((
                                handler::Annotation::Round(round),
                                tracing::Span::none(),
                            )),
                        },
                        value: block.encode(),
                        response,
                    })
                    .accepted()
            );
            assert_eq!(
                verdict.await.expect("delivery must receive a verdict"),
                Outcome::Resolved(Resolution::Complete)
            );
            assert_eq!(acquisition.await.unwrap().digest(), commitment);
            assert_eq!(resolver.subscriptions(commitment), 1);

            // The delivered subscribers did not include the caller's request, so the verdict
            // cannot retire it, and marshal cancels it.
            assert!(
                resolver.active_subscription(commitment).is_none(),
                "an answered caller's request must be canceled"
            );
        });
    }

    /// Local ingress racing the last caller's cancellation leaves no peer request.
    #[test_traced("WARN")]
    fn test_standard_local_ingress_cancels_dropped_caller_request() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mailbox, _, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "local-ingress-dropped-caller",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // The only caller for the commitment owns its request.
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let acquisition = mailbox.acquire(block.digest());
            wait_until(&context, Duration::from_secs(1), "acquisition", || {
                resolver.active_subscription(block.digest()).is_some()
            })
            .await;

            // Queue local ingress before Marshal can process the cancellation.
            drop(acquisition);
            assert!(
                mailbox
                    .verified(
                        Round::new(Epoch::zero(), View::new(1)),
                        ready(block.clone())
                    )
                    .await
            );
            assert!(
                resolver.active_subscription(block.digest()).is_none(),
                "local ingress must cancel the request of a dropped caller it has not pruned"
            );
        });
    }

    /// A floor closes skipped canonical waits while exact callers retain their demand.
    #[test_traced("WARN")]
    fn test_standard_floor_closes_missing_predecessor_waiter() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let application = Application::<B>::manual_ack();
            let (mailbox, _buffer, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "floor-closes-missing-predecessor",
                ConstantProvider::new(schemes[0].clone()),
                application.clone(),
                Some(RecordingBuffer::default()),
                Start::Genesis(StandardHarness::genesis_block(NUM_VALIDATORS as u16)),
            )
            .await;
            assert_eq!(application.acknowledged().await, Height::zero());
            while mailbox.get_processed().await != Some(Processed::Block(Height::zero())) {
                reschedule().await;
            }

            // A canonical wait, a range read, and an exact caller all wait for the missing parent
            // of a future floor anchor.
            let missing_height = Height::new(4);
            let missing = make_raw_block(Sha256::hash(&[b"missing-parent"]), missing_height, 400);
            let anchor = make_raw_block(missing.digest(), Height::new(5), 500);
            let mut finalized = mailbox.finalized(missing_height);
            let source = mailbox.blocks_with_parent(
                anchor.height(),
                anchor.digest(),
                History::anchored([anchor.digest()]),
            );
            let mut range = source.range(missing_height..=missing_height);
            let mut read = Box::pin(range.next());
            assert!(read.as_mut().now_or_never().is_none());
            let mut exact = mailbox.acquire(missing.digest());

            // FIFO processing registers both canonical waits and the independent exact caller.
            // Only the exact caller requests the predecessor.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::zero()))
            );
            assert!(matches!(finalized.try_recv(), Err(TryRecvError::Empty)));
            assert!(matches!(exact.try_recv(), Err(TryRecvError::Empty)));
            let fetch = resolver
                .active_subscription(missing.digest())
                .expect("the exact caller must request the predecessor");
            assert_eq!(
                resolver.fetches().len(),
                1,
                "canonical waits must not fetch"
            );

            // A floor at the anchor skips the missing height without storing it.
            let round = Round::new(Epoch::zero(), View::new(5));
            assert!(mailbox.verified(round, ready(anchor.clone())).await);
            mailbox.set_floor(StandardHarness::make_finalization(
                Proposal::new(round, View::new(4), anchor.digest()),
                &schemes,
                QUORUM,
            ));
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(missing_height))
            );
            assert_eq!(
                mailbox
                    .get_anchor()
                    .await
                    .map(|(processed, block)| (processed, block.digest())),
                Some((Processed::Absent(missing_height), anchor.digest())),
            );
            assert_eq!(application.pending_ack_heights(), vec![anchor.height()]);
            assert!(mailbox.get_block(missing_height).await.is_none());

            // The skip closes the canonical waits but keeps the exact caller's request.
            select! {
                result = finalized => assert!(result.is_err(), "skipped predecessor must close"),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("floor must close the pre-existing missing-predecessor waiter");
                },
            }
            select! {
                result = read => assert!(matches!(
                    result, Some(Err(crate::simplex::marshal::blocks::Error::Unavailable))
                )),
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("floor must end the canonical range at its missing predecessor");
                },
            }
            assert!(range.next().await.is_none());
            assert!(mailbox.finalized(missing_height).await.is_err());
            assert_eq!(
                mailbox.finalized(anchor.height()).await.unwrap().digest(),
                anchor.digest()
            );
            assert!(matches!(exact.try_recv(), Err(TryRecvError::Empty)));
            assert!(resolver.active_fetches().iter().any(|current| {
                current.key == fetch.key && current.subscriber == fetch.subscriber
            }));

            // A canonical skip does not prevent later exact-body ingress for a live caller.
            deliver_acquisition_test_block(&resolver, fetch, &missing).await;
            select! {
                result = exact => assert_eq!(result.unwrap().digest(), missing.digest()),
                _ = context.sleep(Duration::from_secs(1)) => panic!("floor must keep exact demand"),
            }
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(missing_height))
            );
            assert_eq!(application.pending_ack_heights(), vec![anchor.height()]);
        });
    }

    /// A finalized-height response is rejected when its block is at another height, it carries
    /// trailing bytes, or its certificate is truncated. A rejected response publishes nothing and
    /// leaves its waiters for a valid response.
    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_rejects_unbound_response() {
        for case in ["height", "trailing", "truncated-certificate"] {
            deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
                let Fixture {
                    participants,
                    schemes,
                    ..
                } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );

                // Each case builds a response for height 1 that marshal must reject.
                let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                let height = Height::new(1);
                let valid = make_raw_block(genesis.digest(), height, 100);
                let offered = match case {
                    "height" => make_raw_block(valid.digest(), Height::new(2), 200),
                    "trailing" | "truncated-certificate" => valid.clone(),
                    _ => unreachable!(),
                };
                let finalization = finalize_test_block(&schemes, &valid);
                let certificate = if case == "height" {
                    finalize_test_block(&schemes, &offered)
                } else {
                    finalization.clone()
                };
                let application = Application::<B>::manual_ack();
                let (mailbox, _buffer, resolver, _actor) = start_standard_actor(
                    context.child("validator"),
                    &format!("finalized-unbound-{case}"),
                    ConstantProvider::new(schemes[0].clone()),
                    application.clone(),
                    Some(RecordingBuffer::default()),
                    Start::Genesis(genesis),
                )
                .await;
                assert_eq!(application.acknowledged().await, Height::zero());

                // An exact caller for the offered block and a canonical waiter for the height wait
                // while a hint requests the height from a peer.
                let mut exact = mailbox.acquire(offered.digest());
                let mut canonical = mailbox.finalized(height);
                mailbox.hint_finalized(height, NonEmptyVec::new(participants[1].clone()));
                assert!(mailbox.get_block(height).await.is_none());

                // Marshal rejects the unbound response.
                let mut value = if case == "truncated-certificate" {
                    let mut encoded = certificate.encode().to_vec();
                    encoded.pop().unwrap();
                    encoded
                } else {
                    (certificate, offered.clone()).encode().to_vec()
                };
                if case == "trailing" {
                    value.push(0);
                }
                let (response, response_rx) = oneshot::channel();
                assert!(
                    resolver
                        .enqueue(handler::Message::Deliver {
                            delivery: Delivery {
                                key: handler::Key::Finalized { height },
                                subscribers: NonEmptyVec::new((
                                    handler::Annotation::Height(height),
                                    tracing::Span::none(),
                                )),
                            },
                            value: Bytes::from(value),
                            response,
                        })
                        .accepted()
                );
                let verdict = response_rx.await.expect("delivery must receive a verdict");
                assert_eq!(verdict, Outcome::Invalid, "{case}");

                // A rejected response publishes nothing.
                assert!(mailbox.get_block(height).await.is_none(), "{case}");
                assert!(
                    mailbox.get_block(offered.height()).await.is_none(),
                    "{case}"
                );
                assert!(mailbox.get_finalization(height).await.is_none(), "{case}");
                assert!(
                    matches!(exact.try_recv(), Err(TryRecvError::Empty)),
                    "{case}"
                );
                assert!(
                    matches!(canonical.try_recv(), Err(TryRecvError::Empty)),
                    "{case}"
                );
                assert!(!application.blocks().contains_key(&height), "{case}");

                // A valid response then satisfies the height, and the exact caller only when it
                // asked for the valid block.
                let valid_exact = mailbox.acquire(valid.digest());
                deliver_finalized_test_block(&resolver, finalization.clone(), &valid).await;
                assert_eq!(valid_exact.await.unwrap().digest(), valid.digest());
                assert_eq!(canonical.await.unwrap().digest(), valid.digest());
                assert_eq!(
                    mailbox.get_block(height).await.unwrap().digest(),
                    valid.digest()
                );
                assert_eq!(
                    mailbox.get_finalization(height).await.unwrap().proposal,
                    finalization.proposal
                );
                if offered.digest() == valid.digest() {
                    assert_eq!(exact.await.unwrap().digest(), valid.digest());
                } else {
                    assert!(matches!(exact.try_recv(), Err(TryRecvError::Empty)));
                }
            });
        }
    }

    /// Starts a marshal actor on prunable stores whose speculative capacity is `max_repair`,
    /// with a recording resolver and buffer and an application that holds acknowledgements.
    async fn start_capped_actor(
        context: &deterministic::Context,
        partition: &str,
        schemes: &[S],
        max_repair: NonZeroUsize,
    ) -> (
        Mailbox<S, Standard<B>>,
        RecordingResolver,
        RecordingBuffer,
        Application<B>,
        Handle<()>,
    ) {
        let (finalizations, blocks) = prunable_finalized_stores(context, partition).await;
        let provider = ConstantProvider::new(schemes[0].clone());
        let mut config = test_config(partition, provider, NZUsize!(1));
        config.max_repair = max_repair;
        let (actor, mailbox, _) =
            Actor::init(context.child("actor"), finalizations, blocks, config).await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let buffer = RecordingBuffer::default();
        let application = Application::<B>::manual_ack();
        let handle = actor.start(
            application.clone(),
            buffer.clone(),
            (resolver_rx, resolver.clone()),
        );
        (mailbox, resolver, buffer, application, handle)
    }

    #[test_traced("WARN")]
    fn test_standard_last_lease_releases_an_idle_slot() {
        for buffered in [false, true] {
            deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
                // An active fetch and a ready body each occupy the only speculative slot.
                let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let (mailbox, resolver, buffer, application, _actor) =
                    start_capped_actor(&context, "idle-lease", &schemes, NZUsize!(1)).await;
                assert_eq!(application.acknowledged().await, Height::zero());
                let block = make_raw_block(Sha256::fill(0), Height::new(1), 100);
                let first = block.digest();
                let next = Sha256::hash(&[b"waiting for a slot"]);
                if buffered {
                    buffer.insert_transient(block);
                }
                let lease = mailbox.prefetch(Arc::from([first]), 0..1);
                let _queued = mailbox.prefetch(Arc::from([next]), 0..1);
                wait_until(&context, Duration::from_secs(1), "slot occupied", || {
                    if buffered {
                        !buffer.contains(first)
                    } else {
                        resolver.active_subscription(first).is_some()
                    }
                })
                .await;
                context.sleep(Duration::from_millis(10)).await;
                assert_eq!(resolver.subscriptions(next), 0);

                // Only dropping the lease can make the queued fetch runnable.
                drop(lease);
                wait_until(&context, Duration::from_secs(1), "slot reused", || {
                    resolver.active_subscription(next).is_some()
                })
                .await;
                assert!(resolver.active_subscription(first).is_none());
                assert_eq!(resolver.subscriptions(next), 1);
            });
        }
    }

    #[test_traced("WARN")]
    fn test_standard_prefetch_installs_pending_floor_from_buffer() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Neither a peer reply nor a buffer notification can install this floor.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (application, started) = HoldingBlockReporter::new_after(Height::zero());
            let prefix = "prefetched-floor";
            let (proofs, blocks) = prunable_finalized_stores(&context, prefix).await;
            let provider = ConstantProvider::new(schemes[0].clone());
            let mut config = test_config(prefix, provider, NZUsize!(1));
            config.max_repair = NZUsize!(1);
            let (actor, mailbox, _) =
                Actor::init(context.child("validator"), proofs, blocks, config).await;
            let (requests, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer {
                lookup_only: true,
                ..RecordingBuffer::default()
            };
            let _actor = actor.start(application, buffer.clone(), (requests, resolver.clone()));

            // Install a proof before its body is available.
            let anchor = make_raw_block(Sha256::fill(0), Height::new(5), 500);
            let digest = anchor.digest();
            mailbox.set_floor(finalize_test_block(&schemes, &anchor));
            wait_until(&context, Duration::from_secs(1), "pending floor", || {
                resolver
                    .fetches()
                    .iter()
                    .any(|f| f.key == handler::Key::Block(digest))
            })
            .await;
            assert_eq!(buffer.commitment_subscription_count(), 0);

            // Height 4 fills the direct window. Only prefetch can find the anchor at 5.
            let source =
                mailbox.blocks_with_parent(anchor.height(), digest, History::anchored([digest]));
            let mut range = source.range(Height::new(4)..=anchor.height());
            buffer.insert_transient(anchor);
            assert!(range.next().now_or_never().is_none());
            wait_until(&context, Duration::from_secs(1), "anchor read", || {
                !buffer.contains(digest)
            })
            .await;

            // The durable floor releases the skipped read and dispatches the anchor.
            let floor = select! {
                result = mailbox.wait_for_floor() => result.unwrap(),
                _ = context.sleep(Duration::from_secs(1)) => panic!("floor still pending"),
            };
            assert_eq!(floor.processed(), Some(Processed::Absent(Height::new(4))));
            assert!(matches!(
                range.next().await,
                Some(Err(crate::simplex::marshal::blocks::Error::Unavailable))
            ));
            assert_eq!(started.await.unwrap(), Height::new(5));
            assert_eq!(resolver.subscriptions(digest), 0);
        });
    }

    /// A wait-only subscriber receives a ready prefetched body without consuming it, so a later
    /// acquire needs no fetch. The subscriber registers before or after the body arrives.
    #[test_traced("WARN")]
    fn test_standard_wait_only_subscriber_preserves_prefetch() {
        const PARTITION: &str = "wait-only-subscriber-prefetch";
        for subscribe_first in [true, false] {
            deterministic::Runner::timed(Duration::from_secs(30)).start(
                move |mut context| async move {
                    let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                        &mut context,
                        NAMESPACE,
                        NUM_VALIDATORS,
                    );
                    let (mailbox, resolver, _, application, _actor) =
                        start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
                    assert_eq!(application.acknowledged().await, Height::zero());

                    let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                    let block = make_raw_block(genesis.digest(), Height::new(1), 100);
                    let commitment = block.digest();

                    // A wait-only subscriber receives the prefetched body whether it registers
                    // before or after the delivery.
                    let waiter = subscribe_first.then(|| mailbox.subscribe(commitment));
                    resolver.respond_to_next_fetch(block.encode());
                    let _lease = mailbox.prefetch(Arc::from([commitment]), 0..1);
                    wait_until(
                        &context,
                        Duration::from_secs(1),
                        "prefetched body delivered",
                        || resolver.delivered(),
                    )
                    .await;
                    assert!(resolver.wait_for_delivery_response().await);
                    let waiter = waiter.unwrap_or_else(|| mailbox.subscribe(commitment));
                    assert_eq!(waiter.await.expect("waiter must wake").digest(), commitment);
                    assert_eq!(resolver.fetches().len(), 1);

                    // A later acquire finds the same body without another fetch.
                    let acquired = mailbox.acquire(commitment);
                    let _ = mailbox.get_processed().await;
                    assert_eq!(
                        resolver.fetches().len(),
                        1,
                        "acquire must reuse the prefetched body without another fetch"
                    );
                    select! {
                        result = acquired => {
                            assert_eq!(result.expect("acquire must resolve").digest(), commitment);
                        },
                        _ = context.sleep(Duration::from_secs(1)) => {
                            panic!("acquire must find the prefetched body");
                        },
                    }
                },
            );
        }
    }

    /// A speculative fetch that finds its body only in the buffer answers the callers already
    /// waiting for it and keeps it in the reserved slot, so a later exact acquisition needs no
    /// peer fetch after the buffer evicts it.
    #[test_traced("WARN")]
    fn test_standard_prefetch_retains_buffer_hit_after_eviction() {
        const PARTITION: &str = "prefetch-retains-buffer-hit";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, buffer, application, _actor) =
                start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
            assert_eq!(application.acknowledged().await, Height::zero());

            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let block = make_raw_block(genesis.digest(), Height::new(1), 100);
            let commitment = block.digest();

            // A caller waits for the commitment before the buffer holds its body. The buffer
            // never fires the waiter it gave marshal.
            let waiter = mailbox.subscribe(commitment);
            let _ = mailbox.get_processed().await;
            assert_eq!(buffer.commitment_subscription_count(), 1);

            // The buffer serves the body once, then evicts it.
            buffer.insert_transient(block);
            let _lease = mailbox.prefetch(Arc::from([commitment]), 0..1);
            wait_until(
                &context,
                Duration::from_secs(1),
                "prefetch consumed the buffered body",
                || !buffer.contains(commitment),
            )
            .await;

            // The buffered body answers the waiting caller.
            select! {
                result = waiter => {
                    assert_eq!(result.expect("waiter must wake").digest(), commitment);
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("a buffered prefetch hit must answer waiting callers");
                },
            }

            // An acquire takes the body from its slot without a peer fetch.
            let acquired = mailbox.acquire(commitment);
            let _ = mailbox.get_processed().await;
            assert!(
                resolver.fetches().is_empty(),
                "acquire must reuse the buffered prefetch without a peer fetch"
            );
            select! {
                result = acquired => {
                    assert_eq!(result.expect("acquire must resolve").digest(), commitment);
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("acquire must find the prefetched body");
                },
            }
        });
    }

    /// Stored bodies and later local writes release speculative capacity without an acquire. A
    /// pruned write stores nothing, so the ready body keeps its slot.
    #[test_traced("WARN")]
    fn test_standard_prefetch_durable_body_does_not_occupy_slot() {
        for (writer, pruned) in [
            ("stored", false),
            ("verified", false),
            ("proposed", false),
            ("certified", false),
            ("notarization", false),
            ("verified", true),
        ] {
            deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
                let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let partition = format!("prefetch-durable-{writer}-{pruned}");
                let (mut mailbox, resolver, buffer, application, _actor) =
                    start_capped_actor(&context, &partition, &schemes, NZUsize!(1)).await;
                assert_eq!(application.acknowledged().await, Height::zero());

                let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                if pruned {
                    // Processing two newer rounds prunes the old candidate's round.
                    let mut parent = genesis.digest();
                    for height in 1..=2 {
                        let block = make_raw_block(parent, Height::new(height), height);
                        parent = block.digest();
                        buffer.insert(block.clone());
                        let round = Round::new(Epoch::zero(), View::new(19 + height));
                        let finalization = StandardHarness::make_finalization(
                            Proposal::new(round, View::zero(), block.digest()),
                            &schemes,
                            QUORUM,
                        );
                        StandardHarness::report_finalization(&mut mailbox, finalization).await;
                        assert_eq!(application.acknowledged().await, Height::new(height));
                        wait_until(
                            &context,
                            Duration::from_secs(1),
                            "processed finalization",
                            || parse_processed_height(&context.encode()) == Some(height),
                        )
                        .await;
                    }
                }

                // A lease on a body and its missing child holds the only slot. The body is already
                // stored, or the buffer serves it once.
                let stored = make_raw_block(genesis.digest(), Height::new(3), 100);
                let missing = make_raw_block(stored.digest(), Height::new(4), 200);
                let round = Round::new(Epoch::zero(), View::new(1));
                if writer == "stored" {
                    assert!(mailbox.verified(round, ready(stored.clone())).await);
                    buffer.insert(stored.clone());
                } else {
                    buffer.insert_transient(stored.clone());
                }
                let _lease = mailbox.prefetch(Arc::from([stored.digest(), missing.digest()]), 0..2);

                // After the lease consumes the buffered body, the writer under test hands it to
                // marshal.
                if writer != "stored" {
                    wait_until(
                        &context,
                        Duration::from_secs(1),
                        "prefetch consumed transient body",
                        || !buffer.contains(stored.digest()),
                    )
                    .await;
                    assert!(resolver.fetches().is_empty());
                    match writer {
                        "verified" => assert!(mailbox.verified(round, ready(stored.clone())).await),
                        "proposed" => {
                            let (ack, persisted) = oneshot::channel();
                            mailbox.proposed(round, ready(stored.clone()), Recipients::All, ack);
                            assert!(persisted.await.unwrap().durable(round, "proposed").await);
                        }
                        "certified" => {
                            assert!(mailbox.certified(round, ready(stored.clone())).await)
                        }
                        "notarization" => {
                            let notarization = StandardHarness::make_notarization(
                                Proposal::new(round, View::zero(), stored.digest()),
                                &schemes,
                                QUORUM,
                            );
                            StandardHarness::report_notarization(&mut mailbox, notarization).await;
                            let _ = mailbox.get_processed().await;
                        }
                        _ => unreachable!(),
                    }
                }

                // A pruned write stores nothing, so the ready body keeps its slot and serves the
                // acquire. Any other write frees the slot for the missing child.
                if pruned {
                    assert!(
                        mailbox.get_block(&stored.digest()).await.is_none(),
                        "a pruned write must not store the body"
                    );
                    context.sleep(Duration::from_millis(100)).await;
                    assert!(
                        resolver.fetches().is_empty(),
                        "a pruned write must keep the only ready body"
                    );
                    let acquired = mailbox.acquire(stored.digest());
                    let _ = mailbox.get_processed().await;
                    assert!(
                        !resolver
                            .fetches()
                            .iter()
                            .any(|fetch| fetch.key == handler::Key::Block(stored.digest())),
                        "acquire must not fetch the retained body from peers"
                    );
                    select! {
                        result = acquired => assert_eq!(result.unwrap().digest(), stored.digest()),
                        _ = context.sleep(Duration::from_secs(1)) => {
                            panic!("the ready body must survive a pruned {writer} write");
                        },
                    }
                } else {
                    wait_until(
                        &context,
                        Duration::from_secs(1),
                        "durable body releases the only speculative slot",
                        || resolver.active_subscription(missing.digest()).is_some(),
                    )
                    .await;
                }

                // No path fetches the local body from peers.
                assert!(
                    !resolver
                        .fetches()
                        .iter()
                        .any(|fetch| fetch.key == handler::Key::Block(stored.digest())),
                    "a local body must not be fetched from peers ({writer}, pruned={pruned})"
                );
            });
        }
    }

    /// Only active speculative demand owns a resolver request. A body that arrives while the
    /// request is active cancels it, whether it comes from local ingress or from the resolver.
    /// Retiring queued or completed demand needs no resolver cancellation.
    #[test_traced("WARN")]
    fn test_standard_prefetch_demand_cancels_resolver_only_while_active() {
        const PARTITION: &str = "prefetch-cancels-only-active";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, buffer, application, _actor) =
                start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
            assert_eq!(application.acknowledged().await, Height::zero());

            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let active_fetch = |key| {
                resolver.active_fetches().into_iter().find(|fetch| {
                    fetch.key == key && fetch.subscriber == handler::Annotation::Subscription
                })
            };

            // A body ingested locally while its speculative request is active retires that
            // request. Consuming the completed body afterwards needs no cancellation.
            let local = make_raw_block(genesis.digest(), Height::new(1), 100);
            let local_key = handler::Key::Block(local.digest());
            let _local_lease = mailbox.prefetch(Arc::from([local.digest()]), 0..1);
            wait_until(
                &context,
                Duration::from_secs(1),
                "active local prefetch",
                || active_fetch(local_key).is_some(),
            )
            .await;
            let retains = resolver.retain_count();
            let round = Round::new(Epoch::zero(), View::new(1));
            assert!(mailbox.verified(round, ready(local.clone())).await);
            assert_eq!(resolver.retain_count(), retains + 1);
            assert!(active_fetch(local_key).is_none());
            assert_eq!(
                mailbox.acquire(local.digest()).await.unwrap().digest(),
                local.digest()
            );
            assert_eq!(resolver.retain_count(), retains + 1);

            // A resolver delivery cancels the active request it answers. A local body for queued
            // demand, a local re-ingest of the completed body, and its consumption then leave the
            // resolver untouched.
            let completed = make_raw_block(local.digest(), Height::new(2), 200);
            let queued = make_raw_block(completed.digest(), Height::new(3), 300);
            let ready_key = handler::Key::Block(completed.digest());
            let queued_key = handler::Key::Block(queued.digest());
            let _lease = mailbox.prefetch(Arc::from([completed.digest(), queued.digest()]), 0..2);
            wait_until(
                &context,
                Duration::from_secs(1),
                "active ready prefetch",
                || active_fetch(ready_key).is_some(),
            )
            .await;
            assert!(
                !resolver
                    .fetches()
                    .iter()
                    .any(|fetch| fetch.key == queued_key)
            );
            let retains = resolver.retain_count();
            let fetch = active_fetch(ready_key).unwrap();
            deliver_acquisition_test_block(&resolver, fetch, &completed).await;
            assert_eq!(resolver.retain_count(), retains + 1);
            assert!(active_fetch(ready_key).is_none());
            let retains = resolver.retain_count();
            let round = Round::new(Epoch::zero(), View::new(3));
            assert!(mailbox.verified(round, ready(queued.clone())).await);
            assert_eq!(
                resolver.retain_count(),
                retains,
                "a local body for queued demand must not cancel requests"
            );
            let round = Round::new(Epoch::zero(), View::new(2));
            assert!(mailbox.verified(round, ready(completed.clone())).await);
            assert_eq!(
                resolver.retain_count(),
                retains,
                "re-ingesting a completed body must not cancel requests"
            );
            assert_eq!(
                mailbox.acquire(completed.digest()).await.unwrap().digest(),
                completed.digest()
            );
            assert_eq!(
                resolver.retain_count(),
                retains,
                "consuming a completed body must not cancel requests"
            );
            assert!(
                !resolver
                    .fetches()
                    .iter()
                    .any(|fetch| fetch.key == queued_key)
            );

            // An acquire can find a newly buffered body while its peer request is still
            // active. It must cancel that request and release the slot for queued demand.
            let buffered = make_raw_block(queued.digest(), Height::new(4), 400);
            let next = make_raw_block(buffered.digest(), Height::new(5), 500);
            let buffered_key = handler::Key::Block(buffered.digest());
            let next_key = handler::Key::Block(next.digest());
            let fetches = resolver.fetches().len();
            let _buffered_lease =
                mailbox.prefetch(Arc::from([buffered.digest(), next.digest()]), 0..2);
            wait_until(
                &context,
                Duration::from_secs(1),
                "active buffered prefetch",
                || active_fetch(buffered_key).is_some(),
            )
            .await;
            assert_eq!(resolver.fetches().len(), fetches + 1);
            assert!(active_fetch(next_key).is_none());
            let retains = resolver.retain_count();
            buffer.insert(buffered.clone());
            assert_eq!(
                mailbox.acquire(buffered.digest()).await.unwrap().digest(),
                buffered.digest()
            );
            assert_eq!(resolver.retain_count(), retains + 1);
            assert!(active_fetch(buffered_key).is_none());
            wait_until(
                &context,
                Duration::from_secs(1),
                "buffered acquire releases the speculative slot",
                || active_fetch(next_key).is_some(),
            )
            .await;
            let recorded = resolver.fetches();
            assert_eq!(recorded.len(), fetches + 2);
            for key in [buffered_key, next_key] {
                assert_eq!(
                    recorded.iter().filter(|fetch| fetch.key == key).count(),
                    1,
                    "each commitment must be fetched exactly once"
                );
            }
            assert_eq!(resolver.retain_count(), retains + 1);
        });
    }

    /// Builds `block`'s finalization in the view equal to its height, parented by the view below.
    fn finalize_test_block(schemes: &[S], block: &B) -> Finalization<S, D> {
        StandardHarness::make_finalization(
            Proposal::new(
                Round::new(Epoch::zero(), View::new(block.height().get())),
                View::new(block.height().previous().unwrap().get()),
                block.digest(),
            ),
            schemes,
            QUORUM,
        )
    }

    /// Reports a finalization of `payload` at `round` with `parent` as the proposal's parent view.
    async fn report_finalized(
        mailbox: &mut Mailbox<S, Standard<B>>,
        schemes: &[S],
        round: Round,
        parent: View,
        payload: D,
    ) {
        let proposal = Proposal::new(round, parent, payload);
        let finalization = StandardHarness::make_finalization(proposal, schemes, QUORUM);
        StandardHarness::report_finalization(mailbox, finalization).await;
    }

    /// Delivers `block` with `finalization` for its finalized-height request and asserts that
    /// marshal accepts it.
    async fn deliver_finalized_test_block(
        resolver: &RecordingResolver,
        finalization: Finalization<S, D>,
        block: &B,
    ) {
        let (response, response_rx) = oneshot::channel();
        assert!(
            resolver
                .enqueue(handler::Message::Deliver {
                    delivery: Delivery {
                        key: handler::Key::Finalized {
                            height: block.height(),
                        },
                        subscribers: NonEmptyVec::new((
                            handler::Annotation::Height(block.height()),
                            tracing::Span::none(),
                        )),
                    },
                    value: (finalization, block.clone()).encode(),
                    response,
                })
                .accepted()
        );
        assert_eq!(
            response_rx
                .await
                .expect("finalized delivery must receive a verdict"),
            Outcome::Resolved(Resolution::Complete)
        );
    }

    /// A finalized delivery satisfies speculative demand in every phase. It cancels an active
    /// request, retires queued demand without the resolver, and frees a ready body's slot once
    /// canonical storage holds the body.
    #[test_traced("WARN")]
    fn test_standard_finalized_delivery_satisfies_prefetch_demand() {
        const PARTITION: &str = "finalized-prefetch-demand";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, _, application, _actor) =
                start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
            assert_eq!(application.acknowledged().await, Height::zero());
            let finalization = |block: &B| finalize_test_block(&schemes, block);
            let active = |block: &B| resolver.active_subscription(block.digest());
            let fetched = |block: &B| resolver.subscriptions(block.digest()) > 0;

            // A lease over three heights activates the first in the only slot and queues the rest.
            let anchor = make_raw_block(Sha256::hash(&[b"predecessor"]), Height::new(5), 500);
            let next = make_raw_block(anchor.digest(), Height::new(6), 600);
            let queued = make_raw_block(next.digest(), Height::new(7), 700);
            let lease = mailbox.prefetch(
                Arc::from([anchor.digest(), next.digest(), queued.digest()]),
                0..3,
            );
            wait_until(
                &context,
                Duration::from_secs(1),
                "active anchor prefetch",
                || active(&anchor).is_some(),
            )
            .await;

            // A finalized delivery of the first body as the floor anchor cancels its active request
            // and frees the slot.
            let canonical = mailbox.finalized(anchor.height());
            mailbox.set_floor(finalization(&anchor));
            mailbox.hint_finalized(anchor.height(), NonEmptyVec::new(participants[1].clone()));
            let _ = mailbox.get_processed().await;
            deliver_finalized_test_block(&resolver, finalization(&anchor), &anchor).await;
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Absent(Height::new(4)))
            );
            assert_eq!(canonical.await.unwrap().digest(), anchor.digest());
            assert!(
                active(&anchor).is_none(),
                "finalized anchor must cancel active exact demand"
            );
            assert!(resolver.active_fetches().iter().any(|fetch| {
                fetch.key
                    == handler::Key::Finalized {
                        height: anchor.height(),
                    }
                    && fetch.subscriber == handler::Annotation::Height(anchor.height())
            }));
            wait_until(
                &context,
                Duration::from_secs(1),
                "anchor releases prefetch slot",
                || active(&next).is_some(),
            )
            .await;

            // Queued demand owns no resolver request, so a finalized body retires it locally.
            assert!(!fetched(&queued));
            mailbox.hint_finalized(queued.height(), NonEmptyVec::new(participants[1].clone()));
            let _ = mailbox.get_processed().await;
            let retains = resolver.retain_count();
            deliver_finalized_test_block(&resolver, finalization(&queued), &queued).await;
            let _ = mailbox.get_processed().await;
            assert_eq!(
                resolver.retain_count(),
                retains,
                "a finalized body for queued demand must not cancel requests"
            );
            assert!(!fetched(&queued));

            // Closing the lease cancels the next height's request.
            drop(lease);
            prune_canceled(&mailbox).await;
            assert!(active(&next).is_none());

            // A delivered body occupies capacity until canonical storage claims it.
            let completed = make_raw_block(queued.digest(), Height::new(8), 800);
            let tail = make_raw_block(completed.digest(), Height::new(9), 900);
            let _lease = mailbox.prefetch(Arc::from([completed.digest(), tail.digest()]), 0..2);
            wait_until(
                &context,
                Duration::from_secs(1),
                "ready body prefetch",
                || active(&completed).is_some(),
            )
            .await;
            let fetch = active(&completed).unwrap();
            deliver_acquisition_test_block(&resolver, fetch, &completed).await;
            let _ = mailbox.get_processed().await;
            assert!(!fetched(&tail));
            mailbox.hint_finalized(
                completed.height(),
                NonEmptyVec::new(participants[1].clone()),
            );
            let _ = mailbox.get_processed().await;
            let retains = resolver.retain_count();
            deliver_finalized_test_block(&resolver, finalization(&completed), &completed).await;
            let _ = mailbox.get_processed().await;
            assert_eq!(
                resolver.retain_count(),
                retains,
                "a finalized body for ready demand must not cancel requests"
            );
            wait_until(
                &context,
                Duration::from_secs(1),
                "canonical storage releases ready slot",
                || active(&tail).is_some(),
            )
            .await;
            assert!(!fetched(&queued));
            assert_eq!(
                mailbox.acquire(completed.digest()).await.unwrap().digest(),
                completed.digest()
            );
            assert_eq!(resolver.retain_count(), retains);
        });
    }

    /// A forward range fetches through its own window of `max_repair` bodies while an unrelated
    /// lease fills the shared speculative capacity, and the window advances only as its head is
    /// consumed.
    #[test_traced("WARN")]
    fn test_standard_ranges_use_max_repair_with_parked_leases() {
        const LENGTH: u64 = 10;
        for max_repair in [NZUsize!(1), NZUsize!(3)] {
            deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
                let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let partition = format!("range-window-{max_repair}");
                let (finalizations, stored) = prunable_finalized_stores(&context, &partition).await;
                let mut config = test_config(
                    &partition,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                );
                config.max_repair = max_repair;
                let (actor, mailbox, _) =
                    Actor::init(context.child("actor"), finalizations, stored, config).await;
                let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
                let (application, started) = HoldingBlockReporter::new();
                let _actor = actor.start(
                    application,
                    RecordingBuffer::default(),
                    (resolver_rx, resolver.clone()),
                );
                assert_eq!(started.await.unwrap(), Height::zero());
                let _ = mailbox.get_processed().await;

                // An unrelated lease fills the shared speculative capacity. The selected range must
                // still fetch through its own window of `max_repair` bodies.
                let parked: Arc<[_]> = (0..max_repair.get())
                    .map(|index| Sha256::hash(&[b"parked dependency", &index.to_be_bytes()]))
                    .collect();
                let parked_keys: Vec<_> = parked.iter().copied().map(handler::Key::Block).collect();
                let mut lease = mailbox.prefetch(parked, 0..max_repair.get());
                wait_until(&context, Duration::from_secs(1), "parked prefetch", || {
                    resolver.active_fetches().len() == max_repair.get()
                })
                .await;

                // A range over an anchored history of unstored blocks requests the lowest
                // `max_repair` bodies.
                let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                let mut selected = vec![genesis.digest()];
                let blocks: Vec<_> = (1..=LENGTH)
                    .map(|height| {
                        let block =
                            make_raw_block(*selected.last().unwrap(), Height::new(height), height);
                        selected.push(block.digest());
                        block
                    })
                    .collect();
                let source = mailbox.blocks_with_parent(
                    Height::new(LENGTH),
                    *selected.last().unwrap(),
                    History::anchored(selected),
                );
                let mut range = source.range(Height::new(1)..=Height::new(LENGTH));
                assert!(range.next().now_or_never().is_none());
                let _ = mailbox.get_processed().await;
                let fetched_keys = || {
                    resolver
                        .fetches()
                        .iter()
                        .map(|fetch| fetch.key)
                        .collect::<Vec<_>>()
                };
                let mut expected = parked_keys.clone();
                expected.extend(
                    blocks[..max_repair.get()]
                        .iter()
                        .map(|block| handler::Key::Block(block.digest())),
                );
                assert_eq!(fetched_keys(), expected);
                assert_eq!(
                    resolver
                        .active_fetches()
                        .iter()
                        .map(|fetch| fetch.key)
                        .collect::<Vec<_>>(),
                    expected
                );

                // Completed positions still occupy the window until the head
                // is consumed, even when their bodies arrive in reverse order.
                for block in blocks[1..max_repair.get()].iter().rev() {
                    let fetch = resolver
                        .active_fetches()
                        .into_iter()
                        .find(|fetch| fetch.key == handler::Key::Block(block.digest()))
                        .expect("selected request must exist");
                    deliver_acquisition_test_block(&resolver, fetch, block).await;
                    assert!(range.next().now_or_never().is_none());
                    let _ = mailbox.get_processed().await;
                    assert_eq!(fetched_keys(), expected);
                }
                assert!(range.next().now_or_never().is_none());
                let _ = mailbox.get_processed().await;
                assert_eq!(fetched_keys(), expected);

                // Delivering the head lets the range yield the whole window. The window then
                // advances by `max_repair` bodies.
                let head = &blocks[0];
                let fetch = resolver
                    .active_fetches()
                    .into_iter()
                    .find(|fetch| fetch.key == handler::Key::Block(head.digest()))
                    .expect("head request must exist");
                deliver_acquisition_test_block(&resolver, fetch, head).await;
                assert_eq!(range.next().await.unwrap().unwrap().digest(), head.digest());
                let _ = mailbox.get_processed().await;
                assert_eq!(fetched_keys(), expected);
                for block in &blocks[1..max_repair.get()] {
                    assert_eq!(
                        range
                            .next()
                            .now_or_never()
                            .unwrap()
                            .unwrap()
                            .unwrap()
                            .digest(),
                        block.digest()
                    );
                }
                assert!(range.next().now_or_never().is_none());
                let next_key = handler::Key::Block(blocks[max_repair.get()].digest());
                wait_until(
                    &context,
                    Duration::from_secs(1),
                    "range window advances",
                    || {
                        resolver
                            .active_fetches()
                            .iter()
                            .any(|fetch| fetch.key == next_key)
                    },
                )
                .await;
                let _ = mailbox.get_processed().await;
                expected.extend(
                    blocks[max_repair.get()..2 * max_repair.get()]
                        .iter()
                        .map(|block| handler::Key::Block(block.digest())),
                );
                assert_eq!(fetched_keys(), expected);

                // Dropping the range cancels its own requests but not the parked lease's.
                drop(range);
                prune_canceled(&mailbox).await;
                assert_eq!(
                    resolver
                        .active_fetches()
                        .iter()
                        .map(|fetch| fetch.key)
                        .collect::<Vec<_>>(),
                    parked_keys
                );
                assert!(matches!(lease.try_recv(), Err(TryRecvError::Empty)));
                drop(lease);
                prune_canceled(&mailbox).await;
                assert!(resolver.active_fetches().is_empty());
                assert_eq!(fetched_keys(), expected);
            });
        }
    }

    /// A range that reads the body of its suffix's first commitment from the walk registers no
    /// speculative demand for it. Marshal requests that body once, and the only speculative slot
    /// goes to a commitment above it while the range waits on the body in between.
    #[test_traced("WARN")]
    fn test_standard_range_leaves_walked_body_out_of_prefetch() {
        const PARTITION: &str = "walked-body-not-prefetched";
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let (mailbox, resolver, _, application, _actor) =
                start_capped_actor(&context, PARTITION, &schemes, NZUsize!(1)).await;
            assert_eq!(application.acknowledged().await, Height::zero());

            // A suffix history supplies heights 2 through 4, and marshal stores none of them.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let two = make_raw_block(one.digest(), Height::new(2), 200);
            let three = make_raw_block(two.digest(), Height::new(3), 300);
            let four = make_raw_block(three.digest(), Height::new(4), 400);
            let history = History::suffix([two.digest(), three.digest(), four.digest()]);
            let source = mailbox.blocks_with_parent(four.height(), four.digest(), history);

            // Resolving the digest below the suffix walks through the body of its first
            // commitment, and the walk retains that body.
            let mut resolve = Box::pin(source.resolve_digest(one.height()));
            while resolver.subscriptions(two.digest()) == 0 {
                assert!(resolve.as_mut().now_or_never().is_none());
                let _ = mailbox.get_processed().await;
            }
            let fetch = resolver.active_subscription(two.digest()).unwrap();
            deliver_acquisition_test_block(&resolver, fetch, &two).await;
            assert_eq!(resolve.await, Ok(Some(one.digest())));
            assert!(mailbox.get_block(&two.digest()).await.is_none());

            // A range from the suffix's first height takes that body from the walk, then waits
            // on the body above it.
            let mut range = source.range(two.height()..=four.height());
            assert_eq!(range.next().await.unwrap().unwrap().digest(), two.digest());
            assert!(range.next().now_or_never().is_none());
            context.sleep(Duration::from_millis(100)).await;
            assert!(resolver.active_subscription(three.digest()).is_some());

            // The walked body is not requested again, and the slot goes to the next commitment.
            assert_eq!(
                resolver.subscriptions(two.digest()),
                1,
                "a body read from the walk must not be requested again"
            );
            assert!(
                resolver.active_subscription(four.digest()).is_some(),
                "the speculative slot must go to the commitment above the stalled body"
            );

            // The range yields the remaining bodies, each requested once.
            for block in [&three, &four] {
                let fetch = resolver.active_subscription(block.digest()).unwrap();
                deliver_acquisition_test_block(&resolver, fetch, block).await;
                assert_eq!(
                    range.next().await.unwrap().unwrap().digest(),
                    block.digest()
                );
                assert_eq!(resolver.subscriptions(block.digest()), 1);
            }
            assert!(range.next().await.is_none());
        });
    }

    /// A range over locally stored blocks that its consumer stops polling decodes at most a window
    /// of bodies, so a stalled application cannot make marshal read the whole range.
    #[test_traced("WARN")]
    fn test_standard_parked_local_range_bounds_body_reads() {
        const PARTITION: &str = "parked-local-range-body-reads";
        const LENGTH: u64 = 64;
        const BODY_WINDOW: usize = 8;
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // The finalized archive holds a 64-block chain and records every body read.
            let (finalizations, mut stored) = prunable_finalized_stores(&context, PARTITION).await;
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let mut selected = vec![genesis.digest()];
            for height in 1..=LENGTH {
                let block = Arc::new(make_raw_block(
                    *selected.last().unwrap(),
                    Height::new(height),
                    height,
                ));
                selected.push(block.digest());
                stored = stored
                    .put_sync(height, block.digest(), &block)
                    .await
                    .unwrap();
            }
            let stored = Recording::new(stored, |block: &Arc<B>| Arc::as_ptr(block).addr());
            let operations = stored.ops();
            let mut config = test_config(
                PARTITION,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            );
            config.max_repair = NZUsize!(BODY_WINDOW);
            assert!(LENGTH as usize > config.max_repair.get());
            let (actor, mailbox, _) =
                Actor::init(context.child("actor"), finalizations, stored, config).await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let application = Application::<B>::manual_ack();
            let _actor = actor.start(
                application.clone(),
                RecordingBuffer::default(),
                (resolver_rx, resolver.clone()),
            );
            wait_until(
                &context,
                Duration::from_secs(1),
                "held genesis acknowledgement",
                || application.pending_ack_heights() == vec![Height::zero()],
            )
            .await;
            let _ = mailbox.get_processed().await;
            operations.lock().clear();

            // The application takes the first body of a range over the whole chain.
            let expected = selected[1];
            let source = mailbox.blocks_with_parent(
                Height::new(LENGTH),
                *selected.last().unwrap(),
                History::anchored(selected),
            );
            let mut range = source.range(Height::new(1)..=Height::new(LENGTH));
            let first = range.next().await.unwrap().unwrap();
            assert_eq!(first.digest(), expected);

            // Keep the range alive without polling it again. Marshal decodes at most one window of
            // stored bodies ahead of the consumer and fetches none from peers.
            context.sleep(Duration::from_millis(100)).await;
            let reads = operations
                .lock()
                .iter()
                .filter(|op| matches!(op, Op::Get(None)))
                .count();
            assert!(
                reads <= BODY_WINDOW,
                "a parked range must decode at most {BODY_WINDOW} stored bodies, decoded {reads}"
            );
            assert!(
                reads > 0,
                "the range must acquire bodies from recorded storage"
            );
            assert!(
                resolver.fetches().is_empty(),
                "locally stored bodies must not be fetched"
            );
            assert_eq!(application.pending_ack_heights(), vec![Height::zero()]);
            drop(range);
        });
    }

    /// Forward repair fills internal gaps in height order within each pass's request bound.
    #[test_traced("WARN")]
    fn test_standard_forward_gap_repair_batches_lowest_missing_heights() {
        for floor in [false, true] {
            deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
                let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                    &mut context,
                    NAMESPACE,
                    NUM_VALIDATORS,
                );
                let partition = format!("forward-repair-batches-{floor}");
                let max_repair = if floor { 3 } else { 4 };
                let (mut mailbox, resolver, buffer, application, _actor) =
                    start_capped_actor(&context, &partition, &schemes, NZUsize!(max_repair)).await;
                assert_eq!(application.acknowledged().await, Height::zero());
                while mailbox.get_processed().await != Some(Processed::Block(Height::zero())) {
                    reschedule().await;
                }

                // Each forward repair batch must request the lowest missing heights between the
                // processed height and the newest finalized block, at most `max_repair` at a time.
                let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                let mut chain = vec![genesis.inner().clone()];
                for height in 1..=9 {
                    chain.push(make_raw_block(
                        chain.last().unwrap().digest(),
                        Height::new(height),
                        height,
                    ));
                }
                let finalize = |block: &B| finalize_test_block(&schemes, block);
                let processed = if floor { 4 } else { 0 };
                let assert_batches = |offset: usize, expected: &[u64], last: u64| {
                    let batches = resolver.fetch_batches.lock();
                    let observed = &batches[offset..];
                    if expected.is_empty() {
                        assert!(
                            observed.is_empty(),
                            "a repaired archive must not fetch trailing heights"
                        );
                        return;
                    }
                    assert!(!observed.is_empty(), "forward repair must issue a batch");
                    for batch in observed {
                        assert!(
                            batch.len() <= max_repair,
                            "forward repair must respect its per-pass bound"
                        );
                        let heights: Vec<_> = batch
                            .iter()
                            .map(|fetch| {
                                let handler::Key::Finalized { height } = fetch.key else {
                                    panic!("forward batch must contain finalized-height requests");
                                };
                                assert_eq!(fetch.subscriber, handler::Annotation::Height(height));
                                assert!(height.get() > processed && height.get() < last);
                                height.get()
                            })
                            .collect();
                        assert_eq!(
                            heights, expected,
                            "forward repair must select the lowest missing heights"
                        );
                    }
                };

                // A floor at height 5 sets the processed height to 4. Without a floor, finalizing
                // height 4 makes repair request heights 1 through 3.
                if floor {
                    buffer.insert(chain[5].clone());
                    mailbox.set_floor(finalize(&chain[5]));
                    assert_eq!(
                        mailbox.get_processed().await,
                        Some(Processed::Absent(Height::new(4)))
                    );
                } else {
                    let offset = resolver.fetch_batches.lock().len();
                    buffer.insert(chain[4].clone());
                    StandardHarness::report_finalization(&mut mailbox, finalize(&chain[4])).await;
                    assert!(mailbox.get_block(Height::new(4)).await.is_some());
                    assert_batches(offset, &[1, 2, 3], 4);
                }

                // Finalizing height 9 makes repair request the lowest missing heights below it.
                let offset = resolver.fetch_batches.lock().len();
                buffer.insert(chain[9].clone());
                StandardHarness::report_finalization(&mut mailbox, finalize(&chain[9])).await;
                assert!(mailbox.get_block(Height::new(9)).await.is_some());
                assert_batches(offset, if floor { &[6, 7, 8] } else { &[1, 2, 3, 5] }, 9);

                // Each delivery stores its height, and the next batch requests the lowest heights
                // still missing.
                let deliveries: Vec<(usize, &[u64])> = if floor {
                    vec![(6, &[7, 8]), (7, &[8]), (8, &[])]
                } else {
                    vec![
                        (1, &[2, 3, 5, 6]),
                        (2, &[3, 5, 6, 7]),
                        (3, &[5, 6, 7, 8]),
                        (5, &[6, 7, 8]),
                        (6, &[7, 8]),
                        (7, &[8]),
                        (8, &[]),
                    ]
                };
                for (height, expected) in deliveries {
                    let offset = resolver.fetch_batches.lock().len();
                    let block = &chain[height];
                    deliver_finalized_test_block(&resolver, finalize(block), block).await;
                    assert_eq!(
                        mailbox.get_block(block.height()).await.unwrap().digest(),
                        block.digest()
                    );
                    assert_batches(offset, expected, 9);
                }
            });
        }
    }

    /// Exact deliveries unrelated to finalized gap repair do not read the gap's boundary block.
    #[test_traced("WARN")]
    fn test_standard_unrelated_deliveries_skip_gap_boundary_read() {
        const PARTITION_PREFIX: &str = "unrelated-delivery-gap-boundary";
        const DELIVERIES: u64 = 5;
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // Marshal runs on a finalized block archive that records every read.
            let (finalizations_by_height, finalized_blocks) =
                prunable_finalized_stores(&context, PARTITION_PREFIX).await;
            let finalized_blocks =
                Recording::new(finalized_blocks, |block: &Arc<B>| Arc::as_ptr(block).addr());
            let ops = finalized_blocks.ops();
            let (actor, mut mailbox, _) = Actor::init(
                context.child("actor"),
                finalizations_by_height,
                finalized_blocks,
                test_config(
                    PARTITION_PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                ),
            )
            .await;
            let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
            let buffer = RecordingBuffer::default();
            let _actor_handle = actor.start(
                Application::<B>::default(),
                buffer.clone(),
                (resolver_rx, resolver.clone()),
            );

            // Finalize the tip of a chain whose ancestors are missing, opening a gap below it.
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let mut parent = genesis.digest();
            let mut chain = Vec::new();
            for height in 1..=6 {
                let block = make_raw_block(parent, Height::new(height), height);
                parent = block.digest();
                chain.push(block);
            }
            let boundary = chain[5].clone();
            buffer.insert(boundary.clone());
            report_finalized(
                &mut mailbox,
                &schemes,
                Round::new(Epoch::zero(), View::new(6)),
                View::new(5),
                boundary.digest(),
            )
            .await;
            let is_repair = |fetch: &FetchRecord, block: &B| {
                fetch.key == handler::Key::Block(block.digest())
                    && fetch.subscriber == handler::Annotation::Height(block.height())
            };
            wait_until(
                &context,
                Duration::from_secs(1),
                "gap repair request",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| is_repair(fetch, &chain[4]))
                },
            )
            .await;

            // Acquire unfinalized blocks above the gap.
            let unrelated: Vec<_> = (0..DELIVERIES)
                .map(|i| make_raw_block(genesis.digest(), Height::new(10 + i), 1000 + i))
                .collect();
            let acquisitions: Vec<_> = unrelated
                .iter()
                .map(|block| mailbox.acquire(block.digest()))
                .collect();
            wait_until(
                &context,
                Duration::from_secs(1),
                "unrelated acquisitions",
                || {
                    let active = resolver.active_fetches();
                    unrelated.iter().all(|block| {
                        active
                            .iter()
                            .any(|fetch| fetch.key == handler::Key::Block(block.digest()))
                    })
                },
            )
            .await;

            // Deliver every unrelated block in one resolver batch. Only the batch's gap repair
            // pass may read the boundary.
            ops.lock().clear();
            let responses: Vec<_> = unrelated
                .iter()
                .map(|block| {
                    let (response, response_rx) = oneshot::channel();
                    assert!(
                        resolver
                            .enqueue(handler::Message::Deliver {
                                delivery: Delivery {
                                    key: handler::Key::Block(block.digest()),
                                    subscribers: NonEmptyVec::new((
                                        handler::Annotation::Subscription,
                                        tracing::Span::none(),
                                    )),
                                },
                                value: block.encode(),
                                response,
                            })
                            .accepted()
                    );
                    response_rx
                })
                .collect();
            for response in responses {
                assert_eq!(
                    response.await.unwrap(),
                    Outcome::Resolved(Resolution::Complete)
                );
            }
            for (acquisition, block) in acquisitions.into_iter().zip(&unrelated) {
                assert_eq!(acquisition.await.unwrap().digest(), block.digest());
            }

            // Marshal answers the floor query only after the batch's gap repair pass.
            mailbox.wait_for_floor().await.unwrap();
            let reads = ops
                .lock()
                .iter()
                .filter(|op| **op == Op::Get(Some(boundary.height())))
                .count();
            assert!(
                reads <= 1,
                "unrelated deliveries must read the boundary at most once, read {reads} times"
            );

            // The delivered gap parent is stored, and repair advances to its parent.
            let fetch = resolver
                .active_fetches()
                .into_iter()
                .find(|fetch| is_repair(fetch, &chain[4]))
                .unwrap();
            deliver_acquisition_test_block(&resolver, fetch, &chain[4]).await;
            wait_until(
                &context,
                Duration::from_secs(1),
                "next gap repair request",
                || {
                    resolver
                        .active_fetches()
                        .iter()
                        .any(|fetch| is_repair(fetch, &chain[3]))
                },
            )
            .await;
            assert_eq!(
                mailbox.get_block(Height::new(5)).await.unwrap().digest(),
                chain[4].digest()
            );
        });
    }

    /// A prune above the processed height that arrives through mailbox overflow is ignored, so it
    /// neither closes finalized-height waiters nor ends canonical reads, whether it is sent before
    /// or after they register.
    #[test_traced("WARN")]
    fn test_standard_rejected_overflow_prune_preserves_canonical_waiters() {
        for prune_first in [true, false] {
            deterministic::Runner::timed(Duration::from_secs(30)).start(
                move |mut context| async move {
                    const PREFIX: &str = "rejected-overflow-prune";
                    let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                        &mut context,
                        NAMESPACE,
                        NUM_VALIDATORS,
                    );

                    // A one-message mailbox makes later messages overflow until the actor starts.
                    let (finalizations, blocks) = prunable_finalized_stores(&context, PREFIX).await;
                    let mut config = test_config(
                        PREFIX,
                        ConstantProvider::new(schemes[0].clone()),
                        NZUsize!(1),
                    );
                    config.mailbox_size = NZUsize!(1);
                    let (actor, mut mailbox, floor) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
                        context.child("actor"),
                        finalizations,
                        blocks,
                        config,
                    )
                    .await;
                    assert_eq!(floor.processed(), None);
                    let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
                    let height = Height::new(1);
                    let round = Round::new(Epoch::zero(), View::new(1));
                    let block = make_raw_block(genesis.digest(), height, 100);
                    let finalization = StandardHarness::make_finalization(
                        Proposal::new(round, View::zero(), block.digest()),
                        &schemes,
                        QUORUM,
                    );

                    // Before the actor starts, this acquire fills the mailbox, and canonical
                    // waiters for height 1 register around a prune to height 10.
                    let pending = mailbox.acquire(genesis.digest());
                    if prune_first {
                        mailbox.prune(Height::new(10));
                    }
                    let mut direct = mailbox.finalized(height);
                    let source = mailbox.finalized_blocks(height);
                    let mut range = source.range(height..=height);
                    let mut read = Box::pin(range.next());
                    let early = read.as_mut().now_or_never();
                    let mut canceled = mailbox.finalized(Height::new(10));
                    assert!(matches!(canceled.try_recv(), Err(TryRecvError::Empty)));
                    drop(canceled);
                    if !prune_first {
                        mailbox.prune(Height::new(10));
                    }
                    let (resolver_rx, resolver) =
                        RecordingResolver::holding(context.child("resolver"));
                    let _actor = actor
                        .start_unbuffered(Application::<B>::manual_ack(), (resolver_rx, resolver));

                    // This read follows the overflowed prune in the actor mailbox.
                    assert!(mailbox.get_verified(round).await.is_none());
                    assert_eq!(pending.await.unwrap().digest(), genesis.digest());
                    assert_eq!(mailbox.get_processed().await, None);
                    assert_eq!(
                        mailbox.get_block(Height::zero()).await.unwrap().digest(),
                        genesis.digest(),
                    );
                    assert!(mailbox.get_block(height).await.is_none());
                    assert!(mailbox.get_finalization(height).await.is_none());
                    let direct_before = direct.try_recv();
                    let canonical_before = early.or_else(|| read.as_mut().now_or_never());

                    // Finalization stores the verified block at height 1.
                    assert!(mailbox.verified(round, ready(block.clone())).await);
                    assert!(mailbox.get_block(height).await.is_none());
                    StandardHarness::report_finalization(&mut mailbox, finalization).await;
                    assert_eq!(
                        mailbox
                            .get_finalization(height)
                            .await
                            .unwrap()
                            .proposal
                            .payload,
                        block.digest(),
                    );
                    assert_eq!(
                        mailbox.get_block(height).await.unwrap().digest(),
                        block.digest(),
                    );
                    assert_eq!(mailbox.get_processed().await, None);

                    // The canonical waiters stayed open through the prune and receive the block.
                    assert!(
                        canonical_before.is_none(),
                        "canonical read must stay pending ({prune_first}): {canonical_before:?}",
                    );
                    assert!(
                        matches!(direct_before, Err(TryRecvError::Empty)),
                        "finalized waiter must stay open (prune_first={prune_first})",
                    );
                    assert_eq!(direct.await.unwrap().digest(), block.digest());
                    assert_eq!(read.await.unwrap().unwrap().digest(), block.digest());
                    assert!(range.next().await.is_none());
                },
            );
        }
    }

    /// A validator that learns only the tip finalization repairs a 64-block gap from one peer
    /// within ten round trips. Gap repair must keep many heights in flight to meet that bound.
    #[test_traced("WARN")]
    fn test_standard_catch_up_gap_latency() {
        const HEIGHTS: u64 = 64;
        const LATENCY: Duration = Duration::from_millis(100);
        const SAMPLE: Duration = Duration::from_millis(1);
        deterministic::Runner::timed(Duration::from_secs(120)).start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

            // A peer finalizes and processes a 64-block chain before any network link exists.
            let peers = vec![participants[0].clone(), participants[1].clone()];
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                peers.clone(),
                1024 * 1024,
            )
            .await;
            let peer = StandardHarness::setup_validator(
                context.child("peer"),
                &mut oracle,
                peers[1].clone(),
                ConstantProvider::new(schemes[1].clone()),
            )
            .await;
            let mut peer_handle: ValidatorHandle<StandardHarness> = ValidatorHandle {
                mailbox: peer.mailbox,
                extra: peer.extra,
            };
            let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
            let mut parent = StandardHarness::genesis_block(NUM_VALIDATORS as u16).digest();
            let mut tip_finalization = None;
            for height in 1..=HEIGHTS {
                let block = ready(make_raw_block(parent, Height::new(height), height));
                parent = block.digest();
                let round = Round::new(
                    epocher.containing(Height::new(height)).unwrap().epoch(),
                    View::new(height),
                );
                StandardHarness::propose(&mut peer_handle, round, &block).await;
                StandardHarness::verify(&mut peer_handle, round, &block, &mut []).await;
                let proposal = Proposal::new(round, View::new(height - 1), block.digest());
                let notarization =
                    StandardHarness::make_notarization(proposal.clone(), &schemes, QUORUM);
                StandardHarness::report_notarization(&mut peer_handle.mailbox, notarization).await;
                let finalization = StandardHarness::make_finalization(proposal, &schemes, QUORUM);
                StandardHarness::report_finalization(
                    &mut peer_handle.mailbox,
                    finalization.clone(),
                )
                .await;
                let processed = Some(Height::new(height));
                while peer_handle
                    .mailbox
                    .get_processed()
                    .await
                    .map(Processed::height)
                    != processed
                {
                    context.sleep(SAMPLE).await;
                }
                let stored = peer_handle
                    .mailbox
                    .get_finalization(Height::new(height))
                    .await;
                assert!(stored.is_some());
                tip_finalization = Some(finalization);
            }

            // The victim starts at genesis, then links with one-way `LATENCY` join it to the peer.
            let victim = StandardHarness::setup_validator(
                context.child("victim"),
                &mut oracle,
                peers[0].clone(),
                ConstantProvider::new(schemes[0].clone()),
            )
            .await;
            let mut victim_mailbox = victim.mailbox;
            let at_genesis = Some(Height::zero());
            while victim_mailbox.get_processed().await.map(Processed::height) != at_genesis {
                context.sleep(SAMPLE).await;
            }
            assert_eq!(victim.application.blocks().len(), 1);
            let link = commonware_p2p::simulated::Link {
                latency: LATENCY,
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            setup_network_links(&mut oracle, &peers, link).await;

            // Reporting only the tip finalization makes the victim repair the whole gap.
            let started = context.current();
            StandardHarness::report_finalization(&mut victim_mailbox, tip_finalization.unwrap())
                .await;
            let caught_up = Some(Height::new(HEIGHTS));
            while victim_mailbox.get_processed().await.map(Processed::height) != caught_up {
                context.sleep(SAMPLE).await;
            }
            let elapsed = context.current().duration_since(started).unwrap();

            // The victim dispatches every height within ten round trips.
            assert_eq!(victim.application.blocks().len(), HEIGHTS as usize + 1);
            for height in 0..=HEIGHTS {
                assert!(
                    victim
                        .application
                        .blocks()
                        .contains_key(&Height::new(height))
                );
            }
            assert!(
                elapsed < Duration::from_secs(2),
                "cold gap repair must finish within ten round trips: {elapsed:?}"
            );
        });
    }

    /// A range below a history suffix requests each missing body once, although the walk and the
    /// range both read it. Nothing notarizes these bodies, so marshal does not store them and a
    /// second reader would download them again.
    #[test_traced("WARN")]
    fn test_standard_range_requests_walked_body_once() {
        deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let genesis = StandardHarness::genesis_block(NUM_VALIDATORS as u16);
            let (mailbox, _, resolver, _actor_handle) = start_standard_actor(
                context.child("validator"),
                "walked-body-requested-once",
                ConstantProvider::new(schemes[0].clone()),
                Application::<B>::default(),
                Some(RecordingBuffer::default()),
                Start::Genesis(genesis.clone()),
            )
            .await;

            // Marshal holds the bound parent alone, and nothing notarizes the blocks below it.
            let one = make_raw_block(genesis.digest(), Height::new(1), 100);
            let two = make_raw_block(one.digest(), Height::new(2), 200);
            let three = make_raw_block(two.digest(), Height::new(3), 300);
            let round = Round::new(Epoch::zero(), View::new(3));
            assert!(mailbox.verified(round, ready(three.clone())).await);
            let history = History::suffix([three.digest()]);
            let source = mailbox.blocks_with_parent(three.height(), three.digest(), history);
            let mut range = source.range(one.height()..=three.height());

            // The body is delivered as soon as its first request reaches the resolver, before
            // the range is polled again. Marshal does not store it.
            for block in [&two, &one] {
                while resolver.subscriptions(block.digest()) == 0 {
                    assert!(range.next().now_or_never().is_none());
                    let _ = mailbox.get_processed().await;
                    assert!(
                        resolver.subscriptions(two.digest()) <= 1,
                        "a walked body must be requested once"
                    );
                }
                let fetch = resolver.active_subscription(block.digest()).unwrap();
                deliver_acquisition_test_block(&resolver, fetch, block).await;
                assert!(mailbox.get_block(&block.digest()).await.is_none());
            }

            // The range yields every block in height order without another request.
            for block in [&one, &two, &three] {
                assert_eq!(
                    range.next().await.unwrap().unwrap().digest(),
                    block.digest()
                );
            }
            assert!(range.next().await.is_none());
            assert_eq!(resolver.subscriptions(one.digest()), 1);
            assert_eq!(resolver.subscriptions(two.digest()), 1);
            assert_eq!(resolver.subscriptions(three.digest()), 0);
        });
    }
}
