//! Tests for Marshal under non-transferable (unsigned) certificate schemes,
//! plus transferable-scheme coverage for `Key::Finalized` and `Key::Notarized`.

use crate::{
    Application as AppTrait, Automaton as _, CertifiableAutomaton as _, Heightable as _, Reporter,
    marshal::{
        Config, Identifier, Start,
        ancestry::Ancestry,
        coding::{
            Coding, Marshaled, MarshaledConfig, shards,
            types::{CodedBlock, StoredCodedBlock, coding_config_for_participants},
        },
        core::{Actor, CommitmentFallback, Cutoff, DigestFallback, Mailbox, Processed},
        mocks::{
            application::Application as MockDeliveryApp,
            block::{encode_block, ready},
            harness::{
                B, BLOCKS_PER_EPOCH, CodingB, CodingCtx, Ctx, D, K, LINK, NAMESPACE,
                NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE, QUORUM, RECORDS, S as SignedScheme,
                StandardHarness, TEST_QUOTA, TestHarness as _, V as BlsVariant, default_leader,
                genesis_commitment, make_coding_block, make_raw_block, setup_network_links,
                setup_network_with_participants,
            },
            resolver::RecordingResolver,
            verifying::{GatedVerifyingApp, MockVerifyingApp},
        },
        resolver::{handler, p2p as marshal_resolver},
        standard::{Deferred, Inline, Standard},
    },
    simplex::{
        Plan,
        elector::{Config as _, Elector as _, RoundRobin},
        scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
        types::{Activity, Finalization, Notarization, Proposal},
        unsigned::{
            Batch, Candidate, Config as UnsignedEngineConfig, Engine as UnsignedEngine,
            Finalizer as UnsignedFinalizer, Floor as UnsignedFloor, Id as UnsignedId,
            Scheme as UnsignedScheme, Signed as UnsignedSigned, Statement,
            max_payload_size as unsigned_max_payload_size,
            scheme::{
                Certificate as UnsignedCertificate, bls12381_multisig as u_bls_m,
                bls12381_threshold as u_bls_t, ed25519 as unsigned_ed25519,
                fixture as unsigned_fixture, secp256r1 as u_secp, signed_ed25519_fixture,
            },
        },
    },
    types::{Epoch, FixedEpocher, Height, Participant, Round, View, ViewDelta, coding::Commitment},
};
use bytes::Bytes;
use commonware_broadcast::{Broadcaster as _, buffered};
use commonware_codec::{DecodeExt as _, Encode as _, Read as _};
use commonware_coding::ReedSolomon;
use commonware_cryptography::{
    Committable as _, Digested, Digestible as _, Hasher as _, Sha256,
    bls12381::primitives::variant::{MinPk, MinSig},
    certificate::{ConstantProvider, Provider, Scheme as _, Scoped, Verifier as _, mocks::Fixture},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::{select, test_traced};
use commonware_p2p::{
    Manager as _, Recipients, Sender as P2pSender, max_message_size,
    simulated::{Link, Oracle},
};
use commonware_parallel::Sequential;
use commonware_resolver::{Consumer, Delivery, Outcome, Resolution};
use commonware_runtime::{
    Clock, Handle, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::archive::immutable;
use commonware_utils::{
    NZDuration, NZU64, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
    probability,
    sync::Mutex,
    vec::NonEmptyVec,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

type UScheme = UnsignedScheme<K>;
type UStandard = Standard<B>;

/// Provider that returns `None` for every epoch under the unsigned scheme.
#[derive(Clone)]
struct EmptyUnsignedProvider;

impl Provider for EmptyUnsignedProvider {
    type Scope = Epoch;
    type Scheme = UScheme;

    fn scoped(&self, _scope: Epoch) -> Option<Scoped<UScheme>> {
        None
    }
}

fn genesis_block() -> Digested<B> {
    ready(make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0))
}

fn make_unsigned_cert(participants: u32, signers: &[u32]) -> UnsignedCertificate {
    UnsignedCertificate::new(participants, signers.iter().copied().map(Participant::new))
        .expect("valid non-empty signer bitmap")
}

fn make_unsigned_finalization(
    round: Round,
    parent_view: View,
    payload: D,
    participants: u32,
    signers: &[u32],
) -> Finalization<UScheme, D> {
    Finalization {
        proposal: Proposal::new(round, parent_view, payload),
        certificate: make_unsigned_cert(participants, signers),
    }
}

fn make_unsigned_notarization(
    round: Round,
    parent_view: View,
    payload: D,
    participants: u32,
    signers: &[u32],
) -> Notarization<UScheme, D> {
    Notarization {
        proposal: Proposal::new(round, parent_view, payload),
        certificate: make_unsigned_cert(participants, signers),
    }
}

async fn init_archives<S: crate::simplex::scheme::Scheme<D>>(
    context: &deterministic::Context,
    prefix: &str,
    page_cache: &CacheRef,
) -> (
    immutable::Archive<deterministic::Context, D, Finalization<S, D>>,
    immutable::Archive<deterministic::Context, D, Arc<B>>,
) {
    let finalizations = immutable::Archive::init(
        context.child("finalizations_by_height"),
        immutable::Config {
            metadata_partition: format!("{prefix}-finalizations-metadata"),
            freezer_table_partition: format!("{prefix}-finalizations-freezer-table"),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: 10,
            freezer_table_resize_chunk_size: 10,
            freezer_key_partition: format!("{prefix}-finalizations-freezer-key"),
            freezer_key_page_cache: page_cache.clone(),
            freezer_value_partition: format!("{prefix}-finalizations-freezer-value"),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!("{prefix}-finalizations-ordinal"),
            items_per_section: NZU64!(10),
            codec_config: S::certificate_codec_config_unbounded(),
            replay_buffer: NZUsize!(1024),
            freezer_key_write_buffer: NZUsize!(1024),
            freezer_value_write_buffer: NZUsize!(1024),
            ordinal_write_buffer: NZUsize!(1024),
        },
    )
    .await
    .expect("init finalizations archive");

    let blocks = immutable::Archive::init(
        context.child("finalized_blocks"),
        immutable::Config {
            metadata_partition: format!("{prefix}-blocks-metadata"),
            freezer_table_partition: format!("{prefix}-blocks-freezer-table"),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: 10,
            freezer_table_resize_chunk_size: 10,
            freezer_key_partition: format!("{prefix}-blocks-freezer-key"),
            freezer_key_page_cache: page_cache.clone(),
            freezer_value_partition: format!("{prefix}-blocks-freezer-value"),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!("{prefix}-blocks-ordinal"),
            items_per_section: NZU64!(10),
            codec_config: (),
            replay_buffer: NZUsize!(1024),
            freezer_key_write_buffer: NZUsize!(1024),
            freezer_value_write_buffer: NZUsize!(1024),
            ordinal_write_buffer: NZUsize!(1024),
        },
    )
    .await
    .expect("init finalized blocks archive");

    (finalizations, blocks)
}

async fn start_recording_actor<P, S>(
    context: deterministic::Context,
    prefix: &str,
    provider: P,
    start: Start<S, D, Digested<B>>,
    application: MockDeliveryApp<B>,
) -> (Mailbox<S, UStandard>, RecordingResolver<D>, Handle<()>)
where
    S: crate::simplex::scheme::Scheme<D, PublicKey = K>,
    P: Provider<Scope = Epoch, Scheme = S>,
{
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let (finalizations, blocks) = init_archives::<S>(&context, prefix, &page_cache).await;
    let config = Config {
        provider,
        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        start,
        mailbox_size: NZUsize!(100),
        view_retention: ViewDelta::new(10),
        max_repair: NZUsize!(10),
        max_pending_acks: NZUsize!(10),
        block_codec_config: (),
        partition_prefix: prefix.to_string(),
        prunable_items_per_section: NZU64!(10),
        replay_buffer: NZUsize!(1024),
        key_write_buffer: NZUsize!(1024),
        value_write_buffer: NZUsize!(1024),
        page_cache,
        strategy: Sequential,
    };
    let (actor, mailbox, _) =
        Actor::init(context.child("actor"), finalizations, blocks, config).await;
    let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
    let handle = actor.start_unbuffered(application, (resolver_rx, resolver.clone()));
    (mailbox, resolver, handle)
}

async fn deliver_block(
    resolver: &RecordingResolver<D>,
    commitment: D,
    annotation: handler::Annotation,
    block: &Digested<B>,
) -> Outcome {
    let (tx, rx) = oneshot::channel();
    resolver.enqueue(handler::Message::Deliver {
        delivery: Delivery {
            key: handler::Key::Block(commitment),
            subscribers: NonEmptyVec::new((annotation, tracing::Span::none())),
        },
        value: block.encode(),
        response: tx,
    });
    rx.await.expect("delivery outcome")
}

/// Builds a linear chain `[genesis, b1, ..., bN]` in epoch 0.
fn build_chain(len: u64) -> Vec<Digested<B>> {
    let mut blocks = vec![genesis_block()];
    for h in 1..=len {
        let parent = blocks.last().unwrap().digest();
        blocks.push(ready(make_raw_block(parent, Height::new(h), h * 100)));
    }
    blocks
}

// ---------------------------------------------------------------------------
// Non-transferable actor, resolver, floor, and wrapper unit tests
// ---------------------------------------------------------------------------

/// Local reports with small signer bitmaps and repeated finalizations after restart.
#[test_traced("WARN")]
fn test_unsigned_local_reports_small_and_repeated_finalizations() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let chain = build_chain(4);
        let prefix = "unsigned-point1";

        // Start actor, deliver local blocks and report finalizations with Q, W (f+1), and 1 signer.
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        let f1 = make_unsigned_finalization(
            Round::new(Epoch::zero(), View::new(1)),
            View::zero(),
            chain[1].digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        );
        let f2 = make_unsigned_finalization(
            Round::new(Epoch::zero(), View::new(2)),
            View::new(1),
            chain[2].digest(),
            NUM_VALIDATORS,
            &[0, 1], // f + 1 signers from Finalized statements
        );
        let f3 = make_unsigned_finalization(
            Round::new(Epoch::zero(), View::new(3)),
            View::new(2),
            chain[3].digest(),
            NUM_VALIDATORS,
            &[0], // minimal 1-signer bitmap accepted by Certificate
        );

        for (h, fin) in [(1usize, f1.clone()), (2, f2.clone()), (3, f3.clone())] {
            let round = fin.round();
            assert!(mailbox.verified(round, chain[h].clone()).await);
            let not = make_unsigned_notarization(
                round,
                fin.proposal.parent,
                chain[h].digest(),
                NUM_VALIDATORS,
                &[0, 1, 2],
            );
            mailbox.report(Activity::Notarization(not.clone()));
            mailbox.report(Activity::Certification(not));
            mailbox.report(Activity::Finalization(fin));
        }

        // Wait until blocks 0..=3 are delivered in order.
        while app.blocks().len() < 4 {
            context.sleep(Duration::from_millis(5)).await;
        }
        for (h, block) in chain.iter().take(4).enumerate() {
            assert_eq!(
                app.blocks()[&Height::new(h as u64)].digest(),
                block.digest()
            );
        }
        assert_eq!(
            mailbox.get_finalization(Height::new(1)).await,
            Some(f1.clone())
        );
        assert_eq!(
            mailbox.get_finalization(Height::new(2)).await,
            Some(f2.clone())
        );
        assert_eq!(
            mailbox.get_finalization(Height::new(3)).await,
            Some(f3.clone())
        );
        assert!(resolver.fetches().is_empty());

        // Stop actor cleanly to release storage before restarting.
        handle.abort();
        let _ = handle.await;

        // Restart over the same partition and replay all prior finalizations.
        let app2 = MockDeliveryApp::<B>::default();
        let (mut mailbox2, resolver2, handle2) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(chain[0].clone()),
            app2.clone(),
        )
        .await;

        mailbox2.report(Activity::Finalization(f1));
        mailbox2.report(Activity::Finalization(f2));
        mailbox2.report(Activity::Finalization(f3));

        // Finalize block 4 after the replayed reports.
        let round4 = Round::new(Epoch::zero(), View::new(4));
        assert!(mailbox2.verified(round4, chain[4].clone()).await);
        let f4 = make_unsigned_finalization(
            round4,
            View::new(3),
            chain[4].digest(),
            NUM_VALIDATORS,
            &[1, 2],
        );
        mailbox2.report(Activity::Finalization(f4));

        while !app2.blocks().contains_key(&Height::new(4)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app2.blocks()[&Height::new(4)].digest(), chain[4].digest());
        assert!(
            resolver2.fetches().is_empty(),
            "replayed finalizations must not trigger peer fetches"
        );

        handle2.abort();
        let _ = handle2.await;
    });
}

/// FetchByRound, hint_notarized, and wrapper certify fallback emit round-bound
/// Key::Block(commitment) requests pruned by the same round floor, never Key::Notarized.
#[test_traced("WARN")]
fn test_unsigned_round_bound_fetches_and_pruning() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|context| async move {
        let chain = build_chain(4);

        // Use EmptyUnsignedProvider so caching a delivered round-bound block also
        // verifies that the provider is not consulted on this path.
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "unsigned-point2",
            EmptyUnsignedProvider,
            Start::Genesis(chain[0].clone()),
            app,
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(5));
        let r2 = Round::new(Epoch::zero(), View::new(6));
        let r3 = Round::new(Epoch::zero(), View::new(7));
        let r4 = Round::new(Epoch::zero(), View::new(8));

        // 1. SubscribeByCommitment with FetchByRound issues Key::Block + Annotation::Notarization.
        let sub1 = mailbox.subscribe_by_commitment(
            chain[1].digest(),
            CommitmentFallback::FetchByRound { round: r1 },
        );

        // 2. hint_notarized issues Key::Block + Annotation::Notarization.
        mailbox.hint_notarized(r2, chain[2].digest());

        // 3. Inline::certify fallback (no gate) issues Key::Block + Annotation::Notarization.
        let mut inline = Inline::new(
            context.child("inline"),
            MockVerifyingApp::<B, UScheme>::new(),
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let _cert_inline = inline.certify(r3, chain[3].digest()).await;

        // 4. Deferred::certify fallback (no gate) issues Key::Block + Annotation::Notarization.
        let mut deferred = Deferred::new(
            context.child("deferred"),
            MockVerifyingApp::<B, UScheme>::new(),
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let _cert_deferred = deferred.certify(r4, chain[4].digest()).await;

        // 5. SubscribeByDigest with FetchByRound must never emit Key::Notarized.
        let _sub_digest = mailbox.subscribe_by_digest(
            Sha256::hash(&[b"digest-only"]),
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(9)),
            },
        );

        // Wait until all 4 commitment-keyed fetches are recorded.
        while resolver.fetches().len() < 4 {
            context.sleep(Duration::from_millis(5)).await;
        }
        let _ = mailbox.get_processed().await;
        let fetches = resolver.fetches();
        assert_eq!(fetches.len(), 4);
        assert!(
            fetches
                .iter()
                .all(|f| matches!(f.key, handler::Key::Block(_))),
            "unsigned marshal must never issue Key::Notarized or Key::Finalized: {fetches:?}"
        );
        for (expected_c, expected_r) in [
            (chain[1].digest(), r1),
            (chain[2].digest(), r2),
            (chain[3].digest(), r3),
            (chain[4].digest(), r4),
        ] {
            assert!(
                fetches.iter().any(|f| {
                    f.key == handler::Key::Block(expected_c)
                        && f.subscriber == handler::Annotation::Notarization { round: expected_r }
                }),
                "missing round-bound Key::Block fetch for ({expected_r}, {expected_c}): {fetches:?}"
            );
        }

        // Round-floor predicate prunes (Key::Block, Annotation::Notarization) identically to Key::Notarized.
        let pred_round = handler::above_round_floor::<D>(Cutoff::Round(r1));
        assert!(!pred_round(&fetches[0].key, &fetches[0].subscriber));
        assert!(pred_round(&fetches[1].key, &fetches[1].subscriber));
        let pred_epoch = handler::above_round_floor::<D>(Cutoff::Epoch(Epoch::zero()));
        assert!(!pred_epoch(&fetches[1].key, &fetches[1].subscriber));
        assert!(pred_epoch(
            &handler::Key::Block(chain[1].digest()),
            &handler::Annotation::Notarization {
                round: Round::new(Epoch::new(1), View::zero()),
            }
        ));

        // Delivering Key::Block(c1) with Annotation::Notarization wakes sub1 and caches the block.
        let outcome = deliver_block(
            &resolver,
            chain[1].digest(),
            handler::Annotation::Notarization { round: r1 },
            &chain[1],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        assert_eq!(sub1.await.expect("sub1 delivered").digest(), chain[1].digest());
        assert_eq!(
            mailbox
                .get_block(Identifier::Digest(chain[1].digest()))
                .await
                .map(|b| b.digest()),
            Some(chain[1].digest()),
            "delivered notarized block must be cached locally"
        );

        // Advance processed past r1 so Cutoff::Round(r1) is active, then verify
        // Request::above_round_floor denies new NotarizedBlock fetches at or below r1.
        let mut reporter = mailbox.clone();
        reporter.report(Activity::Finalization(make_unsigned_finalization(
            r1,
            View::zero(),
            chain[1].digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        )));
        while mailbox.get_processed().await.map(|p| p.height()) != Some(Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        let fetches_before_round_floor = resolver.fetches().len();
        let stale_r0 = Round::new(Epoch::zero(), View::new(4));
        let stale_a = Sha256::hash(&[b"stale-round-hint"]);
        let stale_b = Sha256::hash(&[b"stale-round-sub"]);
        mailbox.hint_notarized(stale_r0, stale_a);
        let _stale_sub = mailbox.subscribe_by_commitment(
            stale_b,
            CommitmentFallback::FetchByRound { round: r1 },
        );
        let _ = mailbox.get_processed().await;
        assert_eq!(
            resolver.fetches().len(),
            fetches_before_round_floor,
            "Request::above_round_floor must reject NotarizedBlock fetches at or below Cutoff::Round"
        );

        // Advance processed across the epoch-0 boundary (BLOCKS_PER_EPOCH - 1 = 19) so
        // Cutoff::Epoch(0) is active, then verify epoch-0 NotarizedBlock fetches are denied
        // while epoch-1 fetches remain permitted.
        let full_chain = build_chain(BLOCKS_PER_EPOCH.get());
        for h in 2..BLOCKS_PER_EPOCH.get() {
            let r = Round::new(Epoch::zero(), View::new(10 + h));
            assert!(mailbox.verified(r, full_chain[h as usize].clone()).await);
            reporter.report(Activity::Finalization(make_unsigned_finalization(
                r,
                View::new(9 + h),
                full_chain[h as usize].digest(),
                NUM_VALIDATORS,
                &[0, 1, 2],
            )));
        }
        let boundary = Height::new(BLOCKS_PER_EPOCH.get() - 1);
        while mailbox.get_processed().await.map(|p| p.height()) != Some(boundary) {
            context.sleep(Duration::from_millis(5)).await;
        }
        let fetches_before_epoch_floor = resolver.fetches().len();
        let stale_epoch_round = Round::new(Epoch::zero(), View::new(999));
        mailbox.hint_notarized(stale_epoch_round, Sha256::hash(&[b"stale-epoch-hint"]));
        let _stale_epoch_sub = mailbox.subscribe_by_commitment(
            Sha256::hash(&[b"stale-epoch-sub"]),
            CommitmentFallback::FetchByRound {
                round: stale_epoch_round,
            },
        );
        let _ = mailbox.get_processed().await;
        assert_eq!(
            resolver.fetches().len(),
            fetches_before_epoch_floor,
            "Request::above_round_floor must reject epoch-0 NotarizedBlock fetches below Cutoff::Epoch(0)"
        );

        let next_epoch_round = Round::new(Epoch::new(1), View::new(1));
        let next_epoch_digest = Sha256::hash(&[b"epoch-1-hint"]);
        mailbox.hint_notarized(next_epoch_round, next_epoch_digest);
        while resolver.fetches().len() == fetches_before_epoch_floor {
            context.sleep(Duration::from_millis(5)).await;
        }
        let last = resolver.fetches().pop().expect("epoch-1 fetch recorded");
        assert_eq!(last.key, handler::Key::Block(next_epoch_digest));
        assert_eq!(
            last.subscriber,
            handler::Annotation::Notarization {
                round: next_epoch_round,
            }
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// Gap repair walks parent commitments via Key::Block only and never requests Key::Finalized.
#[test_traced("WARN")]
fn test_unsigned_gap_repair_hash_chain_only() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let chain = build_chain(5);

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "unsigned-point3",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        // Report finalization at height 5 while blocks 1..=5 are missing.
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let f5 = make_unsigned_finalization(
            r5,
            View::new(4),
            chain[5].digest(),
            NUM_VALIDATORS,
            &[0, 1],
        );
        mailbox.report(Activity::Finalization(f5));

        while resolver.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            resolver.fetches()[0].key,
            handler::Key::Block(chain[5].digest())
        );

        // Deliver block 5, then walk back 4 -> 3 -> 2 -> 1 one Key::Block at a time.
        let outcome = deliver_block(
            &resolver,
            chain[5].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 }),
            &chain[5],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));

        for missing_h in (1usize..=4).rev() {
            let expected_key = handler::Key::Block(chain[missing_h].digest());
            while !resolver.fetches().iter().any(|f| f.key == expected_key) {
                context.sleep(Duration::from_millis(5)).await;
            }
            // No Key::Finalized or Key::Notarized may ever appear.
            assert!(
                resolver
                    .fetches()
                    .iter()
                    .all(|f| matches!(f.key, handler::Key::Block(_))),
                "gap repair must only request Key::Block: {:?}",
                resolver.fetches()
            );
            let outcome = deliver_block(
                &resolver,
                chain[missing_h].digest(),
                handler::Annotation::Finalized(handler::Finalized::ByHeight {
                    height: Height::new(missing_h as u64),
                }),
                &chain[missing_h],
            )
            .await;
            assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        }

        // Every block 0..=5 is delivered in height order.
        while app.blocks().len() < 6 {
            context.sleep(Duration::from_millis(5)).await;
        }
        for (h, block) in chain.iter().enumerate() {
            assert_eq!(
                app.blocks()[&Height::new(h as u64)].digest(),
                block.digest()
            );
        }
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|f| matches!(f.key, handler::Key::Block(_)))
        );
        assert!(resolver.targeted_is_empty());

        handle.abort();
        let _ = handle.await;
    });
}

/// Never serves Key::Finalized or Key::Notarized (answers unavailable without
/// faulting the requesting peer), while still serving Key::Block.
#[test_traced("WARN")]
fn test_unsigned_never_serves_certs() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let chain = build_chain(2);

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "unsigned-point4",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        // Populate a finalized block at height 1 and a notarized block at round 2.
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        assert!(mailbox.verified(r1, chain[1].clone()).await);
        let f1 = make_unsigned_finalization(
            r1,
            View::zero(),
            chain[1].digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        );
        mailbox.report(Activity::Finalization(f1.clone()));
        while !app.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(mailbox.verified(r2, chain[2].clone()).await);
        let n2 = make_unsigned_notarization(
            r2,
            View::new(1),
            chain[2].digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        );
        mailbox.report(Activity::Notarization(n2.clone()));
        assert!(mailbox.certified(r2, chain[2].clone()).await);

        // Produce(Key::Finalized) drops the response (unavailable).
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Finalized {
                height: Height::new(1),
            },
            response: tx,
        });
        assert!(rx.await.is_err(), "Key::Finalized must not be served");

        // Produce(Key::Notarized) drops the response (unavailable).
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Notarized { round: r2 },
            response: tx,
        });
        assert!(rx.await.is_err(), "Key::Notarized must not be served");

        // Produce(Key::Block) serves the encoded block.
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Block(chain[1].digest()),
            response: tx,
        });
        let served = rx.await.expect("Key::Block must be served");
        assert_eq!(served, chain[1].encode());

        handle.abort();
        let _ = handle.await;
    });
}

/// Start::Floor and set_floor install without cryptographic verification.
#[test_traced("WARN")]
fn test_unsigned_trusted_floor_start_and_set_floor() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|context| async move {
        let chain = build_chain(10);

        // Even with EmptyUnsignedProvider (no epoch scheme), Start::Floor installs without panic.
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let floor5 =
            make_unsigned_finalization(r5, View::new(4), chain[5].digest(), NUM_VALIDATORS, &[0]);

        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "unsigned-point5",
            EmptyUnsignedProvider,
            Start::Floor(floor5),
            app.clone(),
        )
        .await;

        while resolver.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            resolver.fetches()[0].key,
            handler::Key::Block(chain[5].digest())
        );
        assert_eq!(
            resolver.fetches()[0].subscriber,
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 })
        );

        let outcome = deliver_block(
            &resolver,
            chain[5].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 }),
            &chain[5],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));

        while !app.blocks().contains_key(&Height::new(5)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app.blocks().len(), 1);
        assert_eq!(app.blocks()[&Height::new(5)].digest(), chain[5].digest());
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(5)))
        );

        // Runtime set_floor with a 1-signer finalization at height 10 also installs without verify.
        let r10 = Round::new(Epoch::zero(), View::new(10));
        let floor10 =
            make_unsigned_finalization(r10, View::new(9), chain[10].digest(), NUM_VALIDATORS, &[2]);
        mailbox.set_floor(floor10);

        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(chain[10].digest()))
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        let outcome = deliver_block(
            &resolver,
            chain[10].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r10 }),
            &chain[10],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));

        while !app.blocks().contains_key(&Height::new(10)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app.blocks()[&Height::new(10)].digest(), chain[10].digest());
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|f| matches!(f.key, handler::Key::Block(_)))
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// hint_finalized logs a warning and issues no fetch on non-transferable schemes.
#[test_traced("WARN")]
fn test_unsigned_hint_finalized_is_noop() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "unsigned-point6",
            provider,
            Start::Genesis(genesis_block()),
            app,
        )
        .await;

        mailbox.hint_finalized(Height::new(5), NonEmptyVec::new(fx.participants[1].clone()));
        let _ = mailbox.get_processed().await;

        assert!(resolver.targeted_is_empty());
        assert!(resolver.fetches().is_empty());

        handle.abort();
        let _ = handle.await;
    });
}

/// Inline preserves a sibling certification gate in the same round under a non-transferable
/// scheme, and drops it under a transferable scheme.
#[test_traced("WARN")]
fn test_unsigned_inline_preserves_sibling_gate() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let genesis = genesis_block();
        let parent = ready(make_raw_block(genesis.digest(), Height::new(1), 100));
        let round = Round::new(Epoch::zero(), View::new(2));
        let ctx = Ctx {
            round,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            200,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            201,
        ));
        assert_ne!(block_a.digest(), block_b.digest());

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("inline_actor"),
            "unsigned-two-nots-inline",
            provider,
            Start::Genesis(genesis.clone()),
            app,
        )
        .await;

        // Seed parent locally.
        assert!(
            mailbox
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );

        let mut inline = Inline::new(
            context.child("inline"),
            MockVerifyingApp::<B, UScheme>::new(),
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );

        // Verify A so Inline stores A and publishes GateOutcome::Ready(true) into A's gate.
        let verify_a = inline.verify(ctx.clone(), block_a.digest()).await;
        assert!(mailbox.verified(round, block_a.clone()).await);
        assert!(verify_a.await.expect("verify A completes"));
        context.sleep(Duration::from_millis(50)).await;

        // Report both notarizations for the same round.
        let not_a = make_unsigned_notarization(
            round,
            View::new(1),
            block_a.digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        );
        let not_b = make_unsigned_notarization(
            round,
            View::new(1),
            block_b.digest(),
            NUM_VALIDATORS,
            &[1, 2, 3],
        );
        mailbox.report(Activity::Notarization(not_a));
        mailbox.report(Activity::Notarization(not_b));

        // Certify B first (no gate for B). On a non-transferable scheme this must not drop A's gate.
        let cert_b = inline.certify(round, block_b.digest()).await;
        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(block_b.digest()))
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        let outcome = deliver_block(
            &resolver,
            block_b.digest(),
            handler::Annotation::Notarization { round },
            &block_b,
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        assert!(cert_b.await.expect("certify B succeeds"));

        // Stop Marshal so Inline's recovery fallback cannot succeed. Certifying A still resolves
        // to true only if B left A's ready gate intact.
        handle.abort();
        let _ = handle.await;
        let cert_a = inline.certify(round, block_a.digest()).await;
        assert_eq!(
            cert_a.await,
            Ok(true),
            "certify A must resolve from its preserved gate without recovery"
        );

        // Signed-path twin: under a transferable scheme, certifying B drops A's sibling gate, so
        // certifying A after stopping Marshal cannot resolve from a gate.
        let Fixture {
            schemes: signed_schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<BlsVariant, _>(
            &mut context,
            NAMESPACE,
            NUM_VALIDATORS,
        );
        let signed_provider = ConstantProvider::new(signed_schemes[0].clone());
        let (signed_mailbox, _signed_resolver, signed_handle) = start_recording_actor(
            context.child("inline_signed_actor"),
            "signed-two-nots-inline",
            signed_provider,
            Start::Genesis(genesis.clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert!(
            signed_mailbox
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );
        let mut signed_inline = Inline::new(
            context.child("inline_signed"),
            MockVerifyingApp::<B, SignedScheme>::new(),
            signed_mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let signed_verify_a = signed_inline.verify(ctx.clone(), block_a.digest()).await;
        assert!(signed_mailbox.verified(round, block_a.clone()).await);
        assert!(signed_verify_a.await.expect("signed verify A completes"));
        context.sleep(Duration::from_millis(50)).await;
        let _signed_cert_b = signed_inline.certify(round, block_b.digest()).await;
        signed_handle.abort();
        let _ = signed_handle.await;
        let signed_cert_a = signed_inline.certify(round, block_a.digest()).await;
        assert!(
            signed_cert_a.await.is_err(),
            "transferable Inline::certify(B) must drop sibling gate A"
        );
    });
}

/// Deferred preserves a sibling verification gate in the same round under a non-transferable
/// scheme when another payload of that round is certified first.
#[test_traced("WARN")]
fn test_unsigned_deferred_preserves_sibling_gate() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let genesis = genesis_block();
        let parent = ready(make_raw_block(genesis.digest(), Height::new(1), 100));
        let round = Round::new(Epoch::zero(), View::new(2));
        let ctx = Ctx {
            round,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            200,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            201,
        ));
        assert_ne!(block_a.digest(), block_b.digest());

        let app2 = MockDeliveryApp::<B>::default();
        let (mailbox2, resolver2, handle2) = start_recording_actor(
            context.child("deferred_actor"),
            "unsigned-two-nots-deferred",
            provider,
            Start::Genesis(genesis),
            app2,
        )
        .await;
        assert!(
            mailbox2
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );
        assert!(mailbox2.verified(round, block_a.clone()).await);

        let (gated_app, started_rx, release_tx) = GatedVerifyingApp::<B, UScheme>::new();
        let mut deferred = Deferred::new(
            context.child("deferred"),
            gated_app,
            mailbox2.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );

        // Start deferred verification of A (pauses inside app.verify until release_tx fires).
        let verify_a = deferred.verify(ctx, block_a.digest()).await;
        assert!(verify_a.await.expect("optimistic verify A returns true"));
        started_rx.await.expect("app.verify for A started");

        // Certify B in the SAME round while A's verification is still in flight.
        let _cert_b = deferred.certify(round, block_b.digest()).await;
        while !resolver2
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(block_b.digest()))
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        // Release A's verification and certify A: its gate must NOT have been dropped by B!
        let _ = release_tx.send(());
        let cert_a = deferred.certify(round, block_a.digest()).await;
        assert!(
            cert_a
                .await
                .expect("certify A resolves from preserved gate")
        );

        handle2.abort();
        let _ = handle2.await;
    });
}

// ---------------------------------------------------------------------------
// Transferable-scheme Key::Finalized and Key::Notarized verification
// ---------------------------------------------------------------------------

/// Verifies that a transferable Marshal issues and serves Key::Finalized
/// and Key::Notarized.
#[test_traced("WARN")]
fn test_signed_path_still_issues_and_serves_finalized_and_notarized() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<BlsVariant, _>(
            &mut context,
            NAMESPACE,
            NUM_VALIDATORS,
        );
        assert_eq!(
            <SignedScheme as crate::simplex::scheme::Scheme<D>>::TRANSFER,
            crate::simplex::scheme::Transfer::All
        );
        let provider = ConstantProvider::new(schemes[0].clone());
        let chain = build_chain(4);

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("signed_actor"),
            "signed-guard",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let r4 = Round::new(Epoch::zero(), View::new(4));

        // 1. FetchByRound and hint_notarized still issue Key::Notarized { round }.
        let _sub = mailbox.subscribe_by_commitment(
            chain[2].digest(),
            CommitmentFallback::FetchByRound { round: r2 },
        );
        mailbox.hint_notarized(Round::new(Epoch::zero(), View::new(3)), chain[3].digest());

        // 2. hint_finalized still issues targeted Key::Finalized { height }.
        mailbox.hint_finalized(Height::new(7), NonEmptyVec::new(participants[1].clone()));

        // 3. Gap repair (finalizing block 4 while blocks 1..=3 are missing) still issues Key::Finalized.
        assert!(mailbox.verified(r4, chain[4].clone()).await);
        let f4 = StandardHarness::make_finalization(
            Proposal::new(r4, View::new(3), chain[4].digest()),
            &schemes,
            QUORUM,
        );
        mailbox.report(Activity::Finalization(f4.clone()));

        while !resolver.fetches().iter().any(|f| {
            f.key
                == handler::Key::Finalized {
                    height: Height::new(1),
                }
        }) {
            context.sleep(Duration::from_millis(5)).await;
        }
        let fetches = resolver.fetches();
        assert!(
            fetches
                .iter()
                .any(|f| f.key == handler::Key::Notarized { round: r2 })
        );
        assert!(fetches.iter().any(|f| f.key
            == handler::Key::Notarized {
                round: Round::new(Epoch::zero(), View::new(3))
            }));
        assert!(fetches.iter().any(|f| f.key
            == handler::Key::Finalized {
                height: Height::new(1)
            }));
        assert!(resolver.targeted().iter().any(|(f, _)| f.key
            == handler::Key::Finalized {
                height: Height::new(7)
            }));

        // 4. Signed Marshal still serves Key::Finalized and Key::Notarized via Produce.
        assert!(mailbox.verified(r1, chain[1].clone()).await);
        let n1 = StandardHarness::make_notarization(
            Proposal::new(r1, View::zero(), chain[1].digest()),
            &schemes,
            QUORUM,
        );
        mailbox.report(Activity::Notarization(n1.clone()));
        assert!(mailbox.certified(r1, chain[1].clone()).await);

        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Finalized {
                height: Height::new(4),
            },
            response: tx,
        });
        let mut fin_bytes = rx.await.expect("signed marshal must serve Key::Finalized");
        let decoded_f = Finalization::<SignedScheme, D>::read_cfg(
            &mut fin_bytes,
            &schemes[0].certificate_codec_config(),
        )
        .expect("decode served finalization");
        let decoded_b = B::decode(&mut fin_bytes).expect("decode served finalized block");
        assert_eq!(decoded_f, f4);
        assert_eq!(decoded_b.digest(), chain[4].digest());

        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Notarized { round: r1 },
            response: tx,
        });
        let mut not_bytes = rx.await.expect("signed marshal must serve Key::Notarized");
        let decoded_n = Notarization::<SignedScheme, D>::read_cfg(
            &mut not_bytes,
            &schemes[0].certificate_codec_config(),
        )
        .expect("decode served notarization");
        let decoded_nb = B::decode(&mut not_bytes).expect("decode served notarized block");
        assert_eq!(decoded_n, n1);
        assert_eq!(decoded_nb.digest(), chain[1].digest());

        handle.abort();
        let _ = handle.await;
    });
}

// ---------------------------------------------------------------------------
// End-to-end unsigned Simplex engine with Marshal (Standard, Inline)
// ---------------------------------------------------------------------------

/// Minimal chain-building application for end-to-end unsigned Simplex + Marshal Inline tests.
#[derive(Clone, Default)]
struct ChainApp;

impl AppTrait<deterministic::Context> for ChainApp {
    type Block = B;
    type Context = Ctx;
    type SigningScheme = UScheme;
    type Input = ();

    async fn propose(
        &mut self,
        (_context, consensus_context): (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let parent = ancestry.peek()?;
        let height = parent.height().next();
        let timestamp = consensus_context.round.view().get() * 1000 + height.get();
        let block = B::new::<Sha256>(consensus_context, parent.digest(), height, timestamp);
        Some(Digested::compute(block, &Sequential).await)
    }

    async fn verify(
        &mut self,
        _context: (deterministic::Context, Self::Context),
        _ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        true
    }
}

/// Thin reporter wrapper around `Inline` that records notarized payloads per view while
/// forwarding every activity unchanged to `Inline`.
#[derive(Clone)]
struct ObservingInline {
    inner: Inline<deterministic::Context, UScheme, ChainApp, B, FixedEpocher>,
    notarizations: Arc<Mutex<BTreeMap<View, BTreeSet<D>>>>,
}

impl ObservingInline {
    fn new(inner: Inline<deterministic::Context, UScheme, ChainApp, B, FixedEpocher>) -> Self {
        Self {
            inner,
            notarizations: Arc::default(),
        }
    }

    fn notarized_payloads(&self, view: View) -> BTreeSet<D> {
        self.notarizations
            .lock()
            .get(&view)
            .cloned()
            .unwrap_or_default()
    }
}

impl crate::Automaton for ObservingInline {
    type Digest = D;
    type Context = Ctx;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        self.inner.propose(context).await
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        self.inner.verify(context, payload).await
    }
}

impl crate::CertifiableAutomaton for ObservingInline {
    async fn certify(&mut self, round: Round, payload: Self::Digest) -> oneshot::Receiver<bool> {
        self.inner.certify(round, payload).await
    }
}

impl crate::Relay for ObservingInline {
    type Digest = D;
    type PublicKey = K;
    type Plan = Plan<K>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> commonware_actor::Feedback {
        self.inner.broadcast(payload, plan)
    }
}

impl Reporter for ObservingInline {
    type Activity = Activity<UScheme, D>;

    fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
        if let Activity::Notarization(ref not) = activity {
            self.notarizations
                .lock()
                .entry(not.proposal.round.view())
                .or_default()
                .insert(not.proposal.payload);
        }
        self.inner.report(activity)
    }
}

struct E2eNode {
    delivery: MockDeliveryApp<B>,
    mailbox: Mailbox<UScheme, UStandard>,
    observer: ObservingInline,
    _handles: Vec<Handle<()>>,
}

#[allow(clippy::too_many_arguments)]
async fn spawn_e2e_validator(
    context: &deterministic::Context,
    oracle: &mut Oracle<K, deterministic::Context>,
    me: K,
    scheme: UScheme,
    epoch: Epoch,
    genesis: Digested<B>,
    app: ChainApp,
    partition_prefix: &str,
    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
) -> E2eNode {
    spawn_e2e_validator_with_epoch_length(
        context,
        oracle,
        me,
        scheme,
        epoch,
        NZU64!(1000),
        genesis,
        app,
        partition_prefix,
        leader_timeout,
        certification_timeout,
        summary_interval,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_e2e_validator_with_epoch_length(
    context: &deterministic::Context,
    oracle: &mut Oracle<K, deterministic::Context>,
    me: K,
    scheme: UScheme,
    epoch: Epoch,
    epoch_length: std::num::NonZeroU64,
    genesis: Digested<B>,
    app: ChainApp,
    partition_prefix: &str,
    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
) -> E2eNode {
    let vctx = context.child("validator").with_attribute("public_key", &me);
    let control = oracle.control(me.clone());
    let consensus_ch = control.register(0, TEST_QUOTA).await.unwrap();
    let backfill_ch = control.register(1, TEST_QUOTA).await.unwrap();
    let broadcast_ch = control.register(2, TEST_QUOTA).await.unwrap();

    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let (finalizations, blocks) =
        init_archives::<UScheme>(&vctx, partition_prefix, &page_cache).await;

    let epocher = FixedEpocher::new(epoch_length);
    let marshal_cfg = Config {
        provider: ConstantProvider::new(scheme.clone()),
        epocher: epocher.clone(),
        start: Start::Genesis(genesis.clone()),
        mailbox_size: NZUsize!(128),
        view_retention: ViewDelta::new(32),
        max_repair: NZUsize!(10),
        max_pending_acks: NZUsize!(16),
        block_codec_config: (),
        partition_prefix: format!("{partition_prefix}-marshal"),
        prunable_items_per_section: NZU64!(16),
        replay_buffer: NZUsize!(1024 * 64),
        key_write_buffer: NZUsize!(1024 * 64),
        value_write_buffer: NZUsize!(1024 * 64),
        page_cache: page_cache.clone(),
        strategy: Sequential,
    };

    let resolver_cfg = marshal_resolver::Config {
        public_key: me.clone(),
        peer_provider: oracle.manager(),
        blocker: control.clone(),
        mailbox_size: marshal_cfg.mailbox_size,
        fetch_timeout: NZDuration!(Duration::from_secs(2)),
        fetch_retry_delay: Duration::from_millis(100),
        priority_requests: false,
        priority_responses: false,
    };
    let resolver = marshal_resolver::init(vctx.child("resolver"), resolver_cfg, backfill_ch);

    let broadcast_cfg = buffered::Config {
        public_key: me.clone(),
        mailbox_size: marshal_cfg.mailbox_size,
        deque_size: 64,
        priority: false,
        codec_config: (),
        peer_provider: oracle.manager(),
        blocker: control.clone(),
        strategy: Sequential,
    };
    let (broadcast_engine, buffer) = buffered::Engine::new(vctx.child("broadcast"), broadcast_cfg);
    let broadcast_handle = broadcast_engine.start(broadcast_ch);

    let delivery = MockDeliveryApp::<B>::default();
    let (marshal_actor, marshal_mailbox, _) =
        Actor::init(vctx.child("marshal"), finalizations, blocks, marshal_cfg).await;
    let marshal_handle = marshal_actor.start(delivery.clone(), buffer, resolver);

    let inline = Inline::new(vctx.child("inline"), app, marshal_mailbox.clone(), epocher);
    let observer = ObservingInline::new(inline);

    let engine_cfg = UnsignedEngineConfig {
        scheme,
        elector: RoundRobin::<Sha256>::default(),
        blocker: control,
        automaton: observer.clone(),
        relay: observer.clone(),
        reporter: observer.clone(),
        partition: format!("{partition_prefix}-consensus"),
        epoch,
        floor: UnsignedFloor::Genesis(genesis.digest()),
        replay_buffer: NZUsize!(1024 * 64),
        write_buffer: NZUsize!(1024 * 64),
        page_cache,
        leader_timeout,
        certification_timeout,
        summary_interval,
    };
    let engine = UnsignedEngine::new(vctx.child("consensus"), engine_cfg);
    let engine_handle = engine.start(consensus_ch);

    E2eNode {
        delivery,
        mailbox: marshal_mailbox,
        observer,
        _handles: vec![broadcast_handle, marshal_handle, engine_handle],
    }
}

/// End-to-end: N validators run unsigned Simplex + Marshal (Standard, Inline), finalize M
/// blocks in order, then one validator goes offline for many heights, returns, learns finality
/// from consensus statements, repairs the gap via Key::Block hash-chain walk, and delivers
/// every block in order with zero honest peers blocked.
#[test_traced("WARN")]
fn test_e2e_unsigned_engine_with_marshal_inline_offline_catchup() {
    let n = 4u32;
    let epoch = Epoch::zero();
    let initial_target = 10u64;
    let catchup_target = 25u64;
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, n);
        let max_msg = max_message_size([
            unsigned_max_payload_size::<Sha256Digest, crate::simplex::unsigned::Unsigned>(n),
            1024 * 1024,
        ]);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            max_msg,
        )
        .await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        setup_network_links(&mut oracle, &fx.participants, link.clone()).await;

        let genesis = genesis_block();
        let mut nodes = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let node = spawn_e2e_validator(
                &context,
                &mut oracle,
                pk.clone(),
                fx.schemes[idx].clone(),
                epoch,
                genesis.clone(),
                ChainApp,
                &format!("e2e-offline-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .await;
            nodes.push(node);
        }

        // Phase 1: all N validators finalize and deliver M = 10 ordered blocks.
        while nodes.iter().any(|node| {
            !node
                .delivery
                .blocks()
                .contains_key(&Height::new(initial_target))
        }) {
            context.sleep(Duration::from_millis(20)).await;
        }
        for h in 0..=initial_target {
            let expected = nodes[0].delivery.blocks()[&Height::new(h)].digest();
            for node in &nodes[1..] {
                assert_eq!(node.delivery.blocks()[&Height::new(h)].digest(), expected);
            }
        }

        // Phase 2: disconnect validator 0 from all peers while validators 1..3 advance to height 25.
        let offline = fx.participants[0].clone();
        for peer in &fx.participants[1..] {
            oracle
                .remove_link(offline.clone(), peer.clone())
                .await
                .unwrap();
            oracle
                .remove_link(peer.clone(), offline.clone())
                .await
                .unwrap();
        }
        let offline_before = nodes[0]
            .delivery
            .blocks()
            .keys()
            .next_back()
            .copied()
            .unwrap();

        while nodes[1..].iter().any(|node| {
            !node
                .delivery
                .blocks()
                .contains_key(&Height::new(catchup_target))
        }) {
            context.sleep(Duration::from_millis(20)).await;
        }
        let offline_during = nodes[0]
            .delivery
            .blocks()
            .keys()
            .next_back()
            .copied()
            .unwrap();
        assert!(
            offline_during.get() <= offline_before.get() + 1,
            "disconnected validator must lag behind online validators"
        );

        // Phase 3: reconnect validator 0. It learns finality from Finalized statements, walks
        // the hash chain with Key::Block, and delivers every block 0..=25 in order.
        for peer in &fx.participants[1..] {
            oracle
                .add_link(offline.clone(), peer.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(peer.clone(), offline.clone(), link.clone())
                .await
                .unwrap();
        }
        while !nodes[0]
            .delivery
            .blocks()
            .contains_key(&Height::new(catchup_target))
        {
            context.sleep(Duration::from_millis(20)).await;
        }

        for h in 0..=catchup_target {
            let height = Height::new(h);
            let expected = nodes[1].delivery.blocks()[&height].digest();
            for node in &nodes {
                let block = &node.delivery.blocks()[&height];
                assert_eq!(block.height(), height);
                assert_eq!(block.digest(), expected);
            }
        }

        // No honest peer was ever blocked.
        let blocked = oracle.blocked().await.unwrap();
        assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    });
}

/// End-to-end: a Byzantine leader (with an accomplice under N = 7, f = 2, Q = 5, W = 3)
/// produces TWO distinct notarized payloads in view 1. Honest validators certify both without
/// confusing Marshal delivery, then finalize and deliver M ordered blocks identically.
#[test_traced("WARN")]
fn test_e2e_unsigned_engine_with_marshal_inline_two_notarizations_in_one_view() {
    let n = 7u32;
    let epoch = Epoch::zero();
    let target_height = 10u64;
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, n);
        let max_msg = max_message_size([
            unsigned_max_payload_size::<Sha256Digest, crate::simplex::unsigned::Unsigned>(n),
            1024 * 1024,
        ]);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            max_msg,
        )
        .await;
        // Zero jitter so both branches reach grade-2/grade-3 quorums in lockstep during view 1.
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        setup_network_links(&mut oracle, &fx.participants, link).await;

        let elector: crate::simplex::elector::RoundRobinElector<UScheme> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let view1 = Round::new(epoch, View::new(1));
        let byz0_idx = usize::try_from(elector.elect(view1, ()).get()).unwrap();
        let byz1_idx = (byz0_idx + 1) % (n as usize);
        let honest_indices: Vec<usize> = (0..(n as usize))
            .filter(|&i| i != byz0_idx && i != byz1_idx)
            .collect();
        assert_eq!(honest_indices.len(), 5);

        let genesis = genesis_block();
        let mut honest_nodes = Vec::new();
        for &idx in &honest_indices {
            let pk = fx.participants[idx].clone();
            let node = spawn_e2e_validator(
                &context,
                &mut oracle,
                pk,
                fx.schemes[idx].clone(),
                epoch,
                genesis.clone(),
                ChainApp,
                &format!("e2e-byz-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .await;
            honest_nodes.push(node);
        }

        // Register Byzantine peers' consensus + broadcast channels.
        let byz0_pk = fx.participants[byz0_idx].clone();
        let byz1_pk = fx.participants[byz1_idx].clone();
        let (mut byz0_cons_tx, _byz0_cons_rx) = oracle
            .control(byz0_pk.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        let byz0_bcast_ch = oracle
            .control(byz0_pk.clone())
            .register(2, TEST_QUOTA)
            .await
            .unwrap();
        let (mut byz1_cons_tx, _byz1_cons_rx) = oracle
            .control(byz1_pk.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();

        let (byz0_bcast_engine, byz0_buffer) = buffered::Engine::new(
            context.child("byz0_broadcast"),
            buffered::Config {
                public_key: byz0_pk.clone(),
                mailbox_size: NZUsize!(64),
                deque_size: 16,
                priority: false,
                codec_config: (),
                peer_provider: oracle.manager(),
                blocker: oracle.control(byz0_pk.clone()),
                strategy: Sequential,
            },
        );
        let _byz0_bcast_handle = byz0_bcast_engine.start(byz0_bcast_ch);

        // Let honest engines finish startup replay and enter view 1.
        context.sleep(Duration::from_millis(20)).await;

        // Build two distinct valid blocks for view 1 extending genesis.
        let ctx1 = Ctx {
            round: view1,
            leader: byz0_pk.clone(),
            parent: (View::zero(), genesis.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx1.clone(),
            genesis.digest(),
            Height::new(1),
            111,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx1,
            genesis.digest(),
            Height::new(1),
            222,
        ));
        assert_ne!(block_a.digest(), block_b.digest());

        let genesis_cand = Candidate::genesis(epoch, genesis.digest());
        let cand_a = Candidate::new(view1, View::zero(), genesis_cand.id(), block_a.digest());
        let cand_b = Candidate::new(view1, View::zero(), genesis_cand.id(), block_b.digest());

        // Broadcast both blocks so all honest peers can verify and certify either payload.
        byz0_buffer.broadcast(Recipients::All, block_a.clone());
        byz0_buffer.broadcast(Recipients::All, block_b.clone());
        context.sleep(Duration::from_millis(20)).await;

        // Split honest peers: {H0, H1, H2} receive Notarize(A) from leader byz0 and Notarize(B)
        // from accomplice byz1. {H3, H4} receive Notarize(B) from leader byz0.
        let group_a: Vec<K> = honest_indices[..3]
            .iter()
            .map(|&i| fx.participants[i].clone())
            .collect();
        let group_b: Vec<K> = honest_indices[3..]
            .iter()
            .map(|&i| fx.participants[i].clone())
            .collect();

        let batch_a = Batch::<Sha256Digest>::new(vec![Statement::Notarize(cand_a)])
            .unwrap()
            .encode();
        let batch_b = Batch::<Sha256Digest>::new(vec![Statement::Notarize(cand_b)])
            .unwrap()
            .encode();

        let _ = byz0_cons_tx.send(Recipients::Some(group_a.clone()), batch_a, true);
        let _ = byz0_cons_tx.send(Recipients::Some(group_b), batch_b.clone(), true);
        let _ = byz1_cons_tx.send(Recipients::Some(group_a), batch_b, true);

        // Wait for all 5 honest validators to finalize and deliver blocks 0..=target_height.
        while honest_nodes.iter().any(|node| {
            !node
                .delivery
                .blocks()
                .contains_key(&Height::new(target_height))
        }) {
            context.sleep(Duration::from_millis(20)).await;
        }

        // Confirm that view 1 genuinely produced TWO distinct notarized payloads at honest nodes.
        let saw_two = honest_nodes.iter().any(|node| {
            let payloads = node.observer.notarized_payloads(View::new(1));
            payloads.contains(&block_a.digest()) && payloads.contains(&block_b.digest())
        });
        assert!(
            saw_two,
            "expected honest validators to observe two distinct notarizations in view 1"
        );

        // Every honest validator delivered the exact same ordered chain 0..=target_height.
        for h in 0..=target_height {
            let height = Height::new(h);
            let expected = honest_nodes[0].delivery.blocks()[&height].digest();
            for node in &honest_nodes[1..] {
                let block = &node.delivery.blocks()[&height];
                assert_eq!(block.height(), height);
                assert_eq!(block.digest(), expected);
            }
        }

        // No honest peer was blocked.
        let honest_set: BTreeSet<K> = honest_indices
            .iter()
            .map(|&i| fx.participants[i].clone())
            .collect();
        for (blocker, blocked_peer) in oracle.blocked().await.unwrap() {
            assert!(
                !honest_set.contains(&blocked_peer),
                "honest peer {blocked_peer:?} was blocked by {blocker:?}"
            );
        }
    });
}

/// Two distinct blocks notarized in one view without prior verified writes must both persist
/// durably across restart via put_notarized multi-put, and finalizing a child of the second
/// sibling must walk back to that sibling rather than the first.
#[test_traced("WARN")]
fn test_unsigned_two_notarized_blocks_durable_in_one_round() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let genesis = genesis_block();
        let parent = ready(make_raw_block(genesis.digest(), Height::new(1), 100));
        let round2 = Round::new(Epoch::zero(), View::new(2));
        let round3 = Round::new(Epoch::zero(), View::new(3));
        let ctx2 = Ctx {
            round: round2,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx2.clone(),
            parent.digest(),
            Height::new(2),
            200,
        ));
        let block_b = ready(B::new::<Sha256>(ctx2, parent.digest(), Height::new(2), 201));
        assert_ne!(block_a.digest(), block_b.digest());
        let child_of_b = ready(B::new::<Sha256>(
            Ctx {
                round: round3,
                leader: fx.participants[2].clone(),
                parent: (View::new(2), block_b.digest()),
            },
            block_b.digest(),
            Height::new(3),
            300,
        ));
        let prefix = "unsigned-two-notarized-durable";

        // Store neither block_a nor block_b in verified_blocks, so both certified() calls write
        // through cache.put_notarized at the same view.
        let (mailbox, _resolver, handle) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(genesis.clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert!(mailbox.certified(round2, block_a.clone()).await);
        assert!(mailbox.certified(round2, block_b.clone()).await);
        assert_eq!(
            mailbox
                .get_block(Identifier::Digest(block_a.digest()))
                .await
                .map(|b| b.digest()),
            Some(block_a.digest()),
        );
        assert_eq!(
            mailbox
                .get_block(Identifier::Digest(block_b.digest()))
                .await
                .map(|b| b.digest()),
            Some(block_b.digest()),
        );

        // Restart on the same partition so only durable archive contents remain.
        handle.abort();
        let _ = handle.await;

        let app2 = MockDeliveryApp::<B>::default();
        let (mut mailbox2, resolver2, handle2) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(genesis),
            app2.clone(),
        )
        .await;
        assert_eq!(
            mailbox2
                .get_block(Identifier::Digest(block_a.digest()))
                .await
                .map(|b| b.digest()),
            Some(block_a.digest()),
            "first notarized block must survive restart"
        );
        assert_eq!(
            mailbox2
                .get_block(Identifier::Digest(block_b.digest()))
                .await
                .map(|b| b.digest()),
            Some(block_b.digest()),
            "second notarized block in the same view must survive restart"
        );

        // Finalize child_of_b after seeding parent and child_of_b. Marshal must walk back to
        // durable block_b (not block_a) without any peer fetches and deliver 0..=3 in order.
        assert!(
            mailbox2
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );
        assert!(mailbox2.verified(round3, child_of_b.clone()).await);
        let f3 = make_unsigned_finalization(
            round3,
            View::new(2),
            child_of_b.digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        );
        mailbox2.report(Activity::Finalization(f3));

        while !app2.blocks().contains_key(&Height::new(3)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app2.blocks()[&Height::new(1)].digest(), parent.digest());
        assert_eq!(app2.blocks()[&Height::new(2)].digest(), block_b.digest());
        assert_eq!(app2.blocks()[&Height::new(3)].digest(), child_of_b.digest());
        assert!(
            resolver2.fetches().is_empty(),
            "parent walkback must find durable block_b locally without fetching"
        );

        handle2.abort();
        let _ = handle2.await;
    });
}

/// Coding Marshaled wrapper preserves a sibling verification gate in the same round under a
/// non-transferable scheme when another payload of that round is certified first.
#[test_traced("WARN")]
fn test_unsigned_coding_marshaled_preserves_sibling_gate() {
    type CodingVariant = Coding<CodingB, ReedSolomon<Sha256>, Sha256, K>;
    type TestCodedBlock = CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>;
    type TestCommitment = Commitment<CodingB, ReedSolomon<Sha256>, Sha256>;

    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = fx.participants[0].clone();
        let control = oracle.control(me.clone());
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

        let genesis = make_coding_block(
            CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            },
            Sha256::hash(&[b""]),
            Height::zero(),
            0,
        );
        let coded_genesis: TestCodedBlock = encode_block(genesis.clone(), coding_config);

        let finalizations = immutable::Archive::<
            deterministic::Context,
            D,
            Finalization<UScheme, TestCommitment>,
        >::init(
            context.child("coding_finalizations"),
            immutable::Config {
                metadata_partition: "unsigned-coding-fin-meta".into(),
                freezer_table_partition: "unsigned-coding-fin-table".into(),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: 10,
                freezer_table_resize_chunk_size: 10,
                freezer_key_partition: "unsigned-coding-fin-key".into(),
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: "unsigned-coding-fin-val".into(),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: "unsigned-coding-fin-ord".into(),
                items_per_section: NZU64!(10),
                codec_config: UScheme::certificate_codec_config_unbounded(),
                replay_buffer: NZUsize!(1024),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("init coding finalizations archive");

        let blocks = immutable::Archive::<
            deterministic::Context,
            D,
            StoredCodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>,
        >::init(
            context.child("coding_blocks"),
            immutable::Config {
                metadata_partition: "unsigned-coding-blk-meta".into(),
                freezer_table_partition: "unsigned-coding-blk-table".into(),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: 10,
                freezer_table_resize_chunk_size: 10,
                freezer_key_partition: "unsigned-coding-blk-key".into(),
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: "unsigned-coding-blk-val".into(),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: "unsigned-coding-blk-ord".into(),
                items_per_section: NZU64!(10),
                codec_config: (),
                replay_buffer: NZUsize!(1024),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("init coding blocks archive");

        let marshal_cfg = Config {
            provider: provider.clone(),
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(Arc::new(coded_genesis)),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(10),
            block_codec_config: (),
            partition_prefix: "unsigned-coding".into(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache,
            strategy: Sequential,
        };
        let (actor, mailbox, _) = Actor::<_, CodingVariant, _, _, _, _, _, _>::init(
            context.child("coding_actor"),
            finalizations,
            blocks,
            marshal_cfg,
        )
        .await;

        let (shard_engine, shard_mailbox) = shards::Engine::new(
            context.child("shards"),
            shards::Config {
                scheme_provider: provider.clone(),
                blocker: oracle.control(me.clone()),
                block_codec_config: (),
                strategy: Sequential,
                mailbox_size: NZUsize!(10),
                peer_buffer_size: NZUsize!(64),
                records: RECORDS,
                peer_provider: oracle.manager(),
            },
        );
        let shard_net = control.register(2, TEST_QUOTA).await.unwrap();
        let shard_handle = shard_engine.start(shard_net);

        let (resolver_rx, resolver) =
            RecordingResolver::<TestCommitment>::holding(context.child("coding_resolver"));
        let actor_handle = actor.start(
            MockDeliveryApp::<CodingB>::default(),
            shard_mailbox.clone(),
            (resolver_rx, resolver.clone()),
        );

        // Seed parent at view 1 and block A at view 2.
        let parent_round = Round::new(Epoch::zero(), View::new(1));
        let parent = make_coding_block(
            CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            },
            genesis.digest(),
            Height::new(1),
            100,
        );
        let coded_parent: TestCodedBlock = encode_block(parent.clone(), coding_config);
        let parent_commitment = coded_parent.commitment();
        assert!(mailbox.verified(parent_round, coded_parent).await);

        let round = Round::new(Epoch::zero(), View::new(2));
        let ctx = CodingCtx {
            round,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent_commitment),
        };
        let block_a = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 200);
        let block_b = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 201);
        let coded_a: TestCodedBlock = encode_block(block_a, coding_config);
        let coded_b: TestCodedBlock = encode_block(block_b, coding_config);
        let (a_commitment, b_commitment) = (coded_a.commitment(), coded_b.commitment());
        assert_ne!(a_commitment, b_commitment);
        assert!(mailbox.verified(round, coded_a).await);

        let (gated_app, started_rx, release_tx) = GatedVerifyingApp::<CodingB, UScheme>::new();
        let mut marshaled = Marshaled::new(
            context.child("marshaled"),
            MarshaledConfig {
                application: gated_app,
                marshal: mailbox,
                shards: shard_mailbox,
                scheme_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            },
        );

        // Start deferred verification of A (pauses inside GatedVerifyingApp::verify).
        // Keep verify_a alive without awaiting shard validity, which waits for assigned shards.
        let _verify_a = marshaled.verify(ctx, a_commitment).await;
        started_rx.await.expect("app.verify for A started");

        // Certify sibling B in the same round while A is still verifying.
        let _cert_b = marshaled.certify(round, b_commitment).await;
        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(b_commitment))
        {
            context.sleep(Duration::from_millis(5)).await;
        }

        // Release A's verification and certify A. If certify(B) had dropped A's gate, certify(A)
        // would re-enter GatedVerifyingApp::verify and panic on the missing release receiver.
        let _ = release_tx.send(());
        let cert_a = marshaled.certify(round, a_commitment).await;
        assert!(
            cert_a
                .await
                .expect("coding certify A resolves from preserved gate")
        );

        actor_handle.abort();
        let _ = actor_handle.await;
        shard_handle.abort();
        let _ = shard_handle.await;
    });
}

/// Restarting between a local Finalization report and the block write leaves the finalization
/// cached without the block. When the consensus engine repeats the report after restart, Marshal
/// reissues Key::Block and delivers the block once it arrives.
#[test_traced("WARN")]
fn test_unsigned_restart_between_finalization_and_block_write() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let chain = build_chain(2);
        let prefix = "unsigned-restart-before-write";

        // Run 1: report Finalization(f1) when chain[1] is missing, wait for the Key::Block fetch
        // (proving f1 is durable in the view cache), and stop before chain[1] is delivered.
        let app1 = MockDeliveryApp::<B>::default();
        let (mut mailbox1, resolver1, handle1) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(chain[0].clone()),
            app1.clone(),
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(1));
        let f1 = make_unsigned_finalization(
            r1,
            View::zero(),
            chain[1].digest(),
            NUM_VALIDATORS,
            &[0, 1],
        );
        mailbox1.report(Activity::Finalization(f1.clone()));

        while resolver1.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            resolver1.fetches()[0].key,
            handler::Key::Block(chain[1].digest())
        );
        assert!(!app1.blocks().contains_key(&Height::new(1)));

        handle1.abort();
        let _ = handle1.await;

        // Run 2: restart on the same partition. Startup alone does not fetch missing block 1.
        let app2 = MockDeliveryApp::<B>::default();
        let (mut mailbox2, resolver2, handle2) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(chain[0].clone()),
            app2.clone(),
        )
        .await;
        context.sleep(Duration::from_millis(20)).await;
        assert!(!app2.blocks().contains_key(&Height::new(1)));
        assert!(resolver2.fetches().is_empty());

        // The restarted engine repeats the finalization report. Marshal reissues Key::Block.
        mailbox2.report(Activity::Finalization(f1.clone()));
        while resolver2.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            resolver2.fetches()[0].key,
            handler::Key::Block(chain[1].digest())
        );
        assert_eq!(
            resolver2.fetches()[0].subscriber,
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r1 })
        );

        let outcome = deliver_block(
            &resolver2,
            chain[1].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r1 }),
            &chain[1],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));

        while !app2.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app2.blocks()[&Height::new(1)].digest(), chain[1].digest());
        assert_eq!(mailbox2.get_finalization(Height::new(1)).await, Some(f1));

        handle2.abort();
        let _ = handle2.await;
    });
}

#[derive(Clone)]
struct NoopBlockConsumer;

impl Consumer for NoopBlockConsumer {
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
struct StaticBlockProducer {
    key: handler::Key<D>,
    value: Bytes,
}

impl commonware_resolver::p2p::Producer for StaticBlockProducer {
    type Key = handler::Key<D>;

    fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
        let (sender, receiver) = oneshot::channel();
        if key == self.key {
            sender.send_lossy(self.value.clone());
        }
        receiver
    }
}

/// A Byzantine peer answering Key::Block with a wrong block is blocked by the resolver, and the
/// fetch retries against an honest peer and completes.
#[test_traced("WARN")]
fn test_unsigned_byzantine_block_peer_blocked_and_retry_succeeds() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, 3);
        let victim = fx.participants[0].clone();
        let malicious = fx.participants[1].clone();
        let honest = fx.participants[2].clone();

        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(2),
            vec![victim.clone(), malicious.clone()],
            1024 * 1024,
        )
        .await;
        oracle
            .add_link(victim.clone(), malicious.clone(), LINK)
            .await
            .unwrap();
        oracle
            .add_link(malicious.clone(), victim.clone(), LINK)
            .await
            .unwrap();

        let chain = build_chain(2);
        let wrong_block = ready(make_raw_block(chain[0].digest(), Height::new(1), 999));
        assert_ne!(wrong_block.digest(), chain[1].digest());

        // Start victim and honest Marshal actors over real p2p resolvers.
        let start_p2p_marshal =
            |subctx: deterministic::Context,
             pk: K,
             scheme: UScheme,
             prefix: String,
             oracle: &mut Oracle<K, deterministic::Context>| {
                let genesis = chain[0].clone();
                let control = oracle.control(pk.clone());
                let manager = oracle.manager();
                async move {
                    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
                    let (finalizations, blocks) =
                        init_archives::<UScheme>(&subctx, &prefix, &page_cache).await;
                    let config = Config {
                        provider: ConstantProvider::new(scheme),
                        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                        start: Start::Genesis(genesis),
                        mailbox_size: NZUsize!(100),
                        view_retention: ViewDelta::new(10),
                        max_repair: NZUsize!(10),
                        max_pending_acks: NZUsize!(10),
                        block_codec_config: (),
                        partition_prefix: prefix,
                        prunable_items_per_section: NZU64!(10),
                        replay_buffer: NZUsize!(1024),
                        key_write_buffer: NZUsize!(1024),
                        value_write_buffer: NZUsize!(1024),
                        page_cache,
                        strategy: Sequential,
                    };
                    let backfill = control.register(1, TEST_QUOTA).await.unwrap();
                    let resolver = marshal_resolver::init(
                        subctx.child("resolver"),
                        marshal_resolver::Config {
                            public_key: pk,
                            peer_provider: manager,
                            blocker: control,
                            mailbox_size: config.mailbox_size,
                            fetch_timeout: NZDuration!(Duration::from_secs(2)),
                            fetch_retry_delay: Duration::from_millis(100),
                            priority_requests: false,
                            priority_responses: false,
                        },
                        backfill,
                    );
                    let (actor, mailbox, _) =
                        Actor::init(subctx.child("actor"), finalizations, blocks, config).await;
                    let handle = actor.start_unbuffered(MockDeliveryApp::<B>::default(), resolver);
                    (mailbox, handle)
                }
            };

        let (victim_mailbox, victim_handle): (Mailbox<UScheme, UStandard>, _) = start_p2p_marshal(
            context.child("victim"),
            victim.clone(),
            fx.schemes[0].clone(),
            "byz-block-victim".into(),
            &mut oracle,
        )
        .await;
        let (honest_mailbox, honest_handle): (Mailbox<UScheme, UStandard>, _) = start_p2p_marshal(
            context.child("honest"),
            honest.clone(),
            fx.schemes[2].clone(),
            "byz-block-honest".into(),
            &mut oracle,
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(1));
        assert!(honest_mailbox.verified(r1, chain[1].clone()).await);

        // Start a Byzantine resolver peer answering Key::Block(chain[1]) with wrong_block.
        let mal_backfill = oracle
            .control(malicious.clone())
            .register(1, TEST_QUOTA)
            .await
            .unwrap();
        let (mal_engine, _mal_mailbox) = commonware_resolver::p2p::Engine::new(
            context.child("malicious_resolver"),
            commonware_resolver::p2p::Config {
                peer_provider: oracle.manager(),
                blocker: oracle.control(malicious.clone()),
                consumer: NoopBlockConsumer,
                producer: StaticBlockProducer {
                    key: handler::Key::Block(chain[1].digest()),
                    value: wrong_block.encode(),
                },
                mailbox_size: NZUsize!(100),
                me: Some(malicious.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_millis(100),
                priority_requests: false,
                priority_responses: false,
            },
        );
        let mal_handle = mal_engine.start(mal_backfill);

        // Victim requests chain[1] via round-bound Key::Block. Only malicious is tracked so far.
        let sub = victim_mailbox.subscribe_by_commitment(
            chain[1].digest(),
            CommitmentFallback::FetchByRound { round: r1 },
        );

        let start = context.current();
        loop {
            let blocked = oracle.blocked().await.unwrap();
            if blocked
                .iter()
                .any(|(blocker, peer)| blocker == &victim && peer == &malicious)
            {
                break;
            }
            assert!(
                context.current().duration_since(start).unwrap_or_default()
                    <= Duration::from_secs(5),
                "Byzantine peer serving wrong Key::Block must be blocked"
            );
            context.sleep(Duration::from_millis(10)).await;
        }

        // Bring honest peer online. Victim retries Key::Block against honest and completes.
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
            result = sub => {
                let block: Digested<B> = result.expect("block subscription resolved");
                assert_eq!(block.digest(), chain[1].digest());
            },
            _ = context.sleep(Duration::from_secs(10)) => {
                panic!("fetch did not complete from honest peer after blocking Byzantine peer");
            },
        }

        assert_eq!(
            victim_mailbox
                .get_block(Identifier::Digest(chain[1].digest()))
                .await
                .map(|b| b.digest()),
            Some(chain[1].digest()),
        );
        let blocked = oracle.blocked().await.unwrap();
        assert!(
            blocked
                .iter()
                .any(|(blocker, peer)| blocker == &victim && peer == &malicious)
        );
        assert!(
            !blocked.iter().any(|(_, peer)| peer == &honest),
            "honest peer must not be blocked"
        );

        victim_handle.abort();
        let _ = victim_handle.await;
        honest_handle.abort();
        let _ = honest_handle.await;
        mal_handle.abort();
        let _ = mal_handle.await;
    });
}

/// End-to-end: a validator that misses a long parent chain (50+ heights) learns a later
/// finalization from peers' Finalized statements for an unseen block, repairs the entire missing
/// parent chain via the hash-chain walk, and delivers every block in height order.
#[test_traced("WARN")]
fn test_e2e_unsigned_engine_statement_finality_long_parent_chain_repair() {
    let n = 4u32;
    let epoch = Epoch::zero();
    let initial_target = 2u64;
    let catchup_target = 55u64;
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, n);
        let max_msg = max_message_size([
            unsigned_max_payload_size::<Sha256Digest, crate::simplex::unsigned::Unsigned>(n),
            1024 * 1024,
        ]);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            max_msg,
        )
        .await;
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        setup_network_links(&mut oracle, &fx.participants, link.clone()).await;

        let genesis = genesis_block();
        let mut nodes = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let node = spawn_e2e_validator(
                &context,
                &mut oracle,
                pk.clone(),
                fx.schemes[idx].clone(),
                epoch,
                genesis.clone(),
                ChainApp,
                &format!("e2e-long-repair-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .await;
            nodes.push(node);
        }

        // Phase 1: all validators finalize heights 0..=2.
        while nodes
            .iter()
            .any(|node| !node.delivery.blocks().contains_key(&Height::new(initial_target)))
        {
            context.sleep(Duration::from_millis(20)).await;
        }

        // Phase 2: disconnect validator 0 while validators 1..3 finalize 50+ blocks ahead.
        let offline = fx.participants[0].clone();
        for peer in &fx.participants[1..] {
            oracle.remove_link(offline.clone(), peer.clone()).await.unwrap();
            oracle.remove_link(peer.clone(), offline.clone()).await.unwrap();
        }
        let offline_before = nodes[0]
            .delivery
            .blocks()
            .keys()
            .next_back()
            .copied()
            .unwrap();

        while nodes[1..]
            .iter()
            .any(|node| !node.delivery.blocks().contains_key(&Height::new(catchup_target)))
        {
            context.sleep(Duration::from_millis(20)).await;
        }
        let offline_during = nodes[0]
            .delivery
            .blocks()
            .keys()
            .next_back()
            .copied()
            .unwrap();
        assert!(
            catchup_target - offline_during.get() >= 50,
            "expected at least 50 missing heights (before={offline_before}, during={offline_during})"
        );

        // Phase 3: reconnect validator 0 and wait for hash-chain repair through height 55.
        for peer in &fx.participants[1..] {
            oracle
                .add_link(offline.clone(), peer.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(peer.clone(), offline.clone(), link.clone())
                .await
                .unwrap();
        }
        while !nodes[0]
            .delivery
            .blocks()
            .contains_key(&Height::new(catchup_target))
        {
            context.sleep(Duration::from_millis(20)).await;
        }

        for h in 0..=catchup_target {
            let height = Height::new(h);
            let expected = nodes[1].delivery.blocks()[&height].digest();
            for node in &nodes {
                let block = &node.delivery.blocks()[&height];
                assert_eq!(block.height(), height);
                assert_eq!(block.digest(), expected);
            }
        }
        // Ancestors repaired via the hash-chain walk have no stored finalization of their own.
        assert_eq!(
            nodes[0].mailbox.get_finalization(Height::new(25)).await,
            None,
            "repaired mid-chain ancestor must have been filled by Key::Block walkback"
        );
        let blocked = oracle.blocked().await.unwrap();
        assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    });
}

/// End-to-end epoch boundary catch-up with `FixedEpocher(11)`: 3 of 4 (>= f + 1) validators
/// finalize the epoch's last block (height 10) while Marshal's boundary re-proposal keeps
/// re-proposing height 10 without building height 11. Validator 0, cut off at height 5,
/// reconnects afterwards, learns height 10 finality from the running peers' periodic summaries,
/// and Marshal walks back and delivers every block through height 10.
#[test_traced("WARN")]
fn test_e2e_unsigned_epoch_boundary_catchup_from_summaries() {
    let n = 4u32;
    let epoch = Epoch::zero();
    let cutoff_height = 5u64;
    let last_height = 10u64;
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, n);
        let max_msg = max_message_size([
            unsigned_max_payload_size::<Sha256Digest, crate::simplex::unsigned::Unsigned>(n),
            1024 * 1024,
        ]);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            max_msg,
        )
        .await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        setup_network_links(&mut oracle, &fx.participants, link.clone()).await;

        let genesis = genesis_block();
        let mut nodes = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let node = spawn_e2e_validator_with_epoch_length(
                &context,
                &mut oracle,
                pk.clone(),
                fx.schemes[idx].clone(),
                epoch,
                NZU64!(last_height + 1),
                genesis.clone(),
                ChainApp,
                &format!("e2e-epoch-end-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .await;
            nodes.push(node);
        }

        // Phase 1: all validators finalize through cutoff_height.
        while nodes.iter().any(|node| {
            !node
                .delivery
                .blocks()
                .contains_key(&Height::new(cutoff_height))
        }) {
            context.sleep(Duration::from_millis(20)).await;
        }

        // Phase 2: cut off validator 0 before the epoch's last block is finalized.
        let lagging = fx.participants[0].clone();
        for peer in &fx.participants[1..] {
            oracle
                .remove_link(lagging.clone(), peer.clone())
                .await
                .unwrap();
            oracle
                .remove_link(peer.clone(), lagging.clone())
                .await
                .unwrap();
        }

        // Wait until validators 1..3 finalize last_height, then keep their engines and Marshal
        // wrappers running across several summary intervals (Marshal re-proposes height 10
        // rather than building height 11).
        while nodes[1..].iter().any(|node| {
            !node
                .delivery
                .blocks()
                .contains_key(&Height::new(last_height))
        }) {
            context.sleep(Duration::from_millis(20)).await;
        }
        context.sleep(Duration::from_secs(6)).await;

        assert!(
            !nodes[0]
                .delivery
                .blocks()
                .contains_key(&Height::new(last_height)),
            "lagging validator must not have the epoch's last block before reconnecting"
        );
        for node in &nodes[1..] {
            let max_delivered = node.delivery.blocks().keys().next_back().copied().unwrap();
            assert_eq!(
                max_delivered,
                Height::new(last_height),
                "no new payload may finalize after the epoch's last block"
            );
        }

        // Phase 3: reconnect validator 0. At least f + 1 = 3 running peers hold last_height as
        // final and keep advertising it in summaries, so validator 0 adopts finality and walks
        // back all missing blocks through Marshal.
        for peer in &fx.participants[1..] {
            oracle
                .add_link(lagging.clone(), peer.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(peer.clone(), lagging.clone(), link.clone())
                .await
                .unwrap();
        }

        while !nodes[0]
            .delivery
            .blocks()
            .contains_key(&Height::new(last_height))
        {
            context.sleep(Duration::from_millis(20)).await;
        }

        for h in 0..=last_height {
            let height = Height::new(h);
            let expected = nodes[1].delivery.blocks()[&height].digest();
            for node in &nodes {
                let block = &node.delivery.blocks()[&height];
                assert_eq!(block.height(), height);
                assert_eq!(block.digest(), expected);
            }
        }
        for node in &nodes {
            let max_delivered = node.delivery.blocks().keys().next_back().copied().unwrap();
            assert_eq!(max_delivered, Height::new(last_height));
        }

        let blocked = oracle.blocked().await.unwrap();
        assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    });
}

// ---------------------------------------------------------------------------
// Signed-finalize (Transfer::Finalizations) Marshal tests
// ---------------------------------------------------------------------------

const SF_MARSHAL_NS: &[u8] = b"marshal_signed_finalize_tests";
type SFEd = UnsignedSigned<unsigned_ed25519::Scheme>;
type SFScheme = UnsignedScheme<K, SFEd>;
type SFCert = UnsignedCertificate<<SFEd as UnsignedFinalizer>::Certificate>;

fn make_sf_finalization(
    schemes: &[SFScheme],
    round: Round,
    parent_view: View,
    parent_id: UnsignedId,
    payload: D,
    signers: &[u32],
) -> Finalization<SFScheme, D> {
    let cand = Candidate::new(round, parent_view, parent_id, payload);
    let id = cand.id();
    let votes = signers.iter().map(|&idx| {
        let sig = schemes[idx as usize]
            .finalizer()
            .sign(&id)
            .expect("signer signs");
        (Participant::new(idx), sig)
    });
    let inner = schemes[0]
        .finalizer()
        .assemble(votes)
        .expect("quorum assembles");
    Finalization {
        proposal: cand.proposal(),
        certificate: UnsignedCertificate::Finalization {
            parent_id,
            certificate: inner,
        },
    }
}

fn make_sf_notarization(
    round: Round,
    parent_view: View,
    payload: D,
    participants: u32,
    signers: &[u32],
) -> Notarization<SFScheme, D> {
    Notarization {
        proposal: Proposal::new(round, parent_view, payload),
        certificate: SFCert::new(participants, signers.iter().copied().map(Participant::new))
            .expect("valid receipt"),
    }
}

#[derive(Clone, Default)]
struct SFChainApp;

impl AppTrait<deterministic::Context> for SFChainApp {
    type Block = B;
    type Context = Ctx;
    type SigningScheme = SFScheme;
    type Input = ();

    async fn propose(
        &mut self,
        (_context, consensus_context): (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let parent = ancestry.peek()?;
        let height = parent.height().next();
        let timestamp = consensus_context.round.view().get() * 1000 + height.get();
        let block = B::new::<Sha256>(consensus_context, parent.digest(), height, timestamp);
        Some(Digested::compute(block, &Sequential).await)
    }

    async fn verify(
        &mut self,
        _context: (deterministic::Context, Self::Context),
        _ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        true
    }
}

/// Transfer::Finalizations serves and verifies Key::Finalized, rejects tampered or Receipt
/// Key::Finalized deliveries, refuses to serve Key::Notarized, keeps FetchByRound on Key::Block,
/// and preserves sibling certification gates.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_serving_verifying_and_notarized_gate() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        assert_eq!(
            <SFScheme as crate::simplex::scheme::Scheme<D>>::TRANSFER,
            crate::simplex::scheme::Transfer::Finalizations
        );
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(4);
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-serve",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let r3 = Round::new(Epoch::zero(), View::new(3));
        let genesis_id = Candidate::genesis(Epoch::zero(), chain[0].digest()).id();
        let f1 = make_sf_finalization(
            &fx.schemes,
            r1,
            View::zero(),
            genesis_id,
            chain[1].digest(),
            &[0, 1, 2],
        );
        let c1_id = Candidate::new(r1, View::zero(), genesis_id, chain[1].digest()).id();
        let f2 = make_sf_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            c1_id,
            chain[2].digest(),
            &[0, 1, 2],
        );

        assert!(mailbox.verified(r1, chain[1].clone()).await);
        mailbox.report(Activity::Finalization(f1.clone()));
        while !app.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }

        // Serve Key::Finalized { height: 1 } and verify decoded certificate.
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Finalized {
                height: Height::new(1),
            },
            response: tx,
        });
        let mut fin_bytes = rx
            .await
            .expect("Transfer::Finalizations must serve Key::Finalized");
        let decoded_f = Finalization::<SFScheme, D>::read_cfg(
            &mut fin_bytes,
            &fx.verifier.certificate_codec_config(),
        )
        .expect("decode served finalization");
        let decoded_b = B::decode(&mut fin_bytes).expect("decode served block");
        assert_eq!(decoded_f, f1);
        assert_eq!(decoded_b.digest(), chain[1].digest());
        assert!(decoded_f.verify(&mut context, &fx.verifier, &Sequential));

        // Notarized block at r2 is NOT served via Key::Notarized.
        assert!(mailbox.verified(r2, chain[2].clone()).await);
        let n2 = make_sf_notarization(
            r2,
            View::new(1),
            chain[2].digest(),
            NUM_VALIDATORS,
            &[0, 1, 2],
        );
        mailbox.report(Activity::Notarization(n2));
        assert!(mailbox.certified(r2, chain[2].clone()).await);
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Produce {
            key: handler::Key::Notarized { round: r2 },
            response: tx,
        });
        assert!(rx.await.is_err(), "Key::Notarized must not be served");

        // FetchByRound and hint_notarized use Key::Block, never Key::Notarized.
        let _sub = mailbox.subscribe_by_commitment(
            chain[3].digest(),
            CommitmentFallback::FetchByRound { round: r3 },
        );
        let _sub_dig = mailbox.subscribe_by_digest(
            Sha256::hash(&[b"sf-digest-only"]),
            DigestFallback::FetchByRound { round: r3 },
        );
        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(chain[3].digest()))
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|f| !matches!(f.key, handler::Key::Notarized { .. })),
            "Transfer::Finalizations must never request Key::Notarized"
        );

        // Delivering a tampered Key::Finalized (wrong parent_id) returns Outcome::Invalid.
        let mut forged = f2.clone();
        if let UnsignedCertificate::Finalization {
            ref mut parent_id, ..
        } = forged.certificate
        {
            *parent_id = UnsignedId::new(Sha256::hash(&[b"tampered"]));
        }
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Deliver {
            delivery: Delivery {
                key: handler::Key::Finalized {
                    height: Height::new(2),
                },
                subscribers: NonEmptyVec::new((
                    handler::Annotation::Finalized(handler::Finalized::ByHeight {
                        height: Height::new(2),
                    }),
                    tracing::Span::none(),
                )),
            },
            value: (forged, chain[2].clone()).encode(),
            response: tx,
        });
        assert_eq!(
            rx.await.unwrap(),
            Outcome::Invalid,
            "tampered Key::Finalized must be Invalid"
        );

        // Delivering a Receipt Key::Finalized also returns Outcome::Invalid.
        let receipt_fin = Finalization::<SFScheme, D> {
            proposal: f2.proposal.clone(),
            certificate: SFCert::new(NUM_VALIDATORS, [0, 1, 2].map(Participant::new)).unwrap(),
        };
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Deliver {
            delivery: Delivery {
                key: handler::Key::Finalized {
                    height: Height::new(2),
                },
                subscribers: NonEmptyVec::new((
                    handler::Annotation::Finalized(handler::Finalized::ByHeight {
                        height: Height::new(2),
                    }),
                    tracing::Span::none(),
                )),
            },
            value: (receipt_fin, chain[2].clone()).encode(),
            response: tx,
        });
        assert_eq!(
            rx.await.unwrap(),
            Outcome::Invalid,
            "Receipt Key::Finalized must be Invalid"
        );

        // Delivering the genuine Key::Finalized verifies and stores the certificate.
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Deliver {
            delivery: Delivery {
                key: handler::Key::Finalized {
                    height: Height::new(2),
                },
                subscribers: NonEmptyVec::new((
                    handler::Annotation::Finalized(handler::Finalized::ByHeight {
                        height: Height::new(2),
                    }),
                    tracing::Span::none(),
                )),
            },
            value: (f2.clone(), chain[2].clone()).encode(),
            response: tx,
        });
        assert_eq!(rx.await.unwrap(), Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(2)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(Height::new(2)).await, Some(f2));

        // Sibling certification gate preservation under Transfer::Finalizations.
        let r4 = Round::new(Epoch::zero(), View::new(4));
        let ctx = Ctx {
            round: r4,
            leader: fx.participants[1].clone(),
            parent: (View::new(2), chain[2].digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx.clone(),
            chain[2].digest(),
            Height::new(3),
            400,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx.clone(),
            chain[2].digest(),
            Height::new(3),
            401,
        ));
        let mut inline = Inline::new(
            context.child("inline_sf"),
            MockVerifyingApp::<B, SFScheme>::new(),
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let va = inline.verify(ctx, block_a.digest()).await;
        assert!(mailbox.verified(r4, block_a.clone()).await);
        assert!(va.await.unwrap());
        context.sleep(Duration::from_millis(50)).await;
        let _cb = inline.certify(r4, block_b.digest()).await;
        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(block_b.digest()))
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        handle.abort();
        let _ = handle.await;
        assert_eq!(
            inline.certify(r4, block_a.digest()).await.await,
            Ok(true),
            "Transfer::Finalizations must preserve sibling certification gate"
        );
    });
}

/// hint_finalized issues targeted Key::Finalized to one peer and verified floors install cleanly.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_hint_finalized_and_verified_floor() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(6);

        let r5 = Round::new(Epoch::zero(), View::new(5));
        let r6 = Round::new(Epoch::zero(), View::new(6));
        let parent5 = UnsignedId::new(Sha256::hash(&[b"p5"]));
        let f5 = make_sf_finalization(
            &fx.schemes,
            r5,
            View::new(4),
            parent5,
            chain[5].digest(),
            &[0, 1, 2],
        );
        let c5_id = Candidate::new(r5, View::new(4), parent5, chain[5].digest()).id();
        let f6 = make_sf_finalization(
            &fx.schemes,
            r6,
            View::new(5),
            c5_id,
            chain[6].digest(),
            &[0, 1, 2],
        );

        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-floor",
            provider,
            Start::Floor(f5.clone()),
            app.clone(),
        )
        .await;

        while resolver.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            resolver.fetches()[0].key,
            handler::Key::Block(chain[5].digest())
        );
        let out = deliver_block(
            &resolver,
            chain[5].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 }),
            &chain[5],
        )
        .await;
        assert_eq!(out, Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(5)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(Height::new(5)).await, Some(f5));

        // hint_finalized targets the single requested peer with Key::Finalized { height: 6 }.
        mailbox.hint_finalized(Height::new(6), NonEmptyVec::new(fx.participants[1].clone()));
        while resolver.targeted_is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        let targeted = resolver.targeted();
        assert_eq!(
            targeted[0].0.key,
            handler::Key::Finalized {
                height: Height::new(6)
            }
        );
        assert_eq!(targeted[0].1, NonEmptyVec::new(fx.participants[1].clone()));

        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Deliver {
            delivery: Delivery {
                key: handler::Key::Finalized {
                    height: Height::new(6),
                },
                subscribers: NonEmptyVec::new((
                    handler::Annotation::Finalized(handler::Finalized::ByHeight {
                        height: Height::new(6),
                    }),
                    tracing::Span::none(),
                )),
            },
            value: (f6.clone(), chain[6].clone()).encode(),
            response: tx,
        });
        assert_eq!(rx.await.unwrap(), Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(6)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(Height::new(6)).await, Some(f6));

        handle.abort();
        let _ = handle.await;
    });
}

/// A forged floor finalization is refused at Marshal startup under Transfer::Finalizations.
#[test_traced("WARN")]
#[should_panic(expected = "floor finalization must verify")]
fn test_signed_finalize_marshal_forged_floor_refused() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(3);
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let parent_id = UnsignedId::new(Sha256::hash(&[b"real-p"]));
        let mut forged = make_sf_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            parent_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        if let UnsignedCertificate::Finalization {
            ref mut parent_id, ..
        } = forged.certificate
        {
            *parent_id = UnsignedId::new(Sha256::hash(&[b"forged-p"]));
        }
        let app = MockDeliveryApp::<B>::default();
        let (_mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-forged-floor",
            provider,
            Start::Floor(forged),
            app,
        )
        .await;
        let _ = handle.await;
    });
}

/// A Receipt floor finalization is refused at Marshal startup under Transfer::Finalizations.
#[test_traced("WARN")]
#[should_panic(expected = "floor finalization must verify")]
fn test_signed_finalize_marshal_receipt_floor_refused() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(3);
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let receipt_floor = Finalization::<SFScheme, D> {
            proposal: Proposal::new(r2, View::new(1), chain[2].digest()),
            certificate: SFCert::new(NUM_VALIDATORS, [0, 1, 2].map(Participant::new)).unwrap(),
        };
        let app = MockDeliveryApp::<B>::default();
        let (_mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-receipt-floor",
            provider,
            Start::Floor(receipt_floor),
            app,
        )
        .await;
        let _ = handle.await;
    });
}

struct SFE2eNode {
    delivery: MockDeliveryApp<B>,
    mailbox: Mailbox<SFScheme, UStandard>,
    _handles: Vec<Handle<()>>,
}

#[allow(clippy::too_many_arguments)]
async fn spawn_sf_e2e_validator(
    context: &deterministic::Context,
    oracle: &mut Oracle<K, deterministic::Context>,
    me: K,
    scheme: SFScheme,
    epoch: Epoch,
    genesis: Digested<B>,
    partition_prefix: &str,
) -> SFE2eNode {
    let vctx = context.child("validator").with_attribute("public_key", &me);
    let control = oracle.control(me.clone());
    let consensus_ch = control.register(0, TEST_QUOTA).await.unwrap();
    let backfill_ch = control.register(1, TEST_QUOTA).await.unwrap();
    let broadcast_ch = control.register(2, TEST_QUOTA).await.unwrap();

    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let (finalizations, blocks) =
        init_archives::<SFScheme>(&vctx, partition_prefix, &page_cache).await;
    let epocher = FixedEpocher::new(NZU64!(1000));
    let marshal_cfg = Config {
        provider: ConstantProvider::new(scheme.clone()),
        epocher: epocher.clone(),
        start: Start::Genesis(genesis.clone()),
        mailbox_size: NZUsize!(128),
        view_retention: ViewDelta::new(32),
        max_repair: NZUsize!(10),
        max_pending_acks: NZUsize!(16),
        block_codec_config: (),
        partition_prefix: format!("{partition_prefix}-marshal"),
        prunable_items_per_section: NZU64!(16),
        replay_buffer: NZUsize!(1024 * 64),
        key_write_buffer: NZUsize!(1024 * 64),
        value_write_buffer: NZUsize!(1024 * 64),
        page_cache: page_cache.clone(),
        strategy: Sequential,
    };
    let resolver_cfg = marshal_resolver::Config {
        public_key: me.clone(),
        peer_provider: oracle.manager(),
        blocker: control.clone(),
        mailbox_size: marshal_cfg.mailbox_size,
        fetch_timeout: NZDuration!(Duration::from_secs(2)),
        fetch_retry_delay: Duration::from_millis(100),
        priority_requests: false,
        priority_responses: false,
    };
    let resolver = marshal_resolver::init(vctx.child("resolver"), resolver_cfg, backfill_ch);
    let broadcast_cfg = buffered::Config {
        public_key: me,
        mailbox_size: marshal_cfg.mailbox_size,
        deque_size: 64,
        priority: false,
        codec_config: (),
        peer_provider: oracle.manager(),
        blocker: control.clone(),
        strategy: Sequential,
    };
    let (broadcast_engine, buffer) = buffered::Engine::new(vctx.child("broadcast"), broadcast_cfg);
    let broadcast_handle = broadcast_engine.start(broadcast_ch);

    let delivery = MockDeliveryApp::<B>::default();
    let (marshal_actor, marshal_mailbox, _) =
        Actor::init(vctx.child("marshal"), finalizations, blocks, marshal_cfg).await;
    let marshal_handle = marshal_actor.start(delivery.clone(), buffer, resolver);
    let inline = Inline::new(
        vctx.child("inline"),
        SFChainApp,
        marshal_mailbox.clone(),
        epocher,
    );

    let engine_cfg = UnsignedEngineConfig {
        scheme,
        elector: RoundRobin::<Sha256>::default(),
        blocker: control,
        automaton: inline.clone(),
        relay: inline.clone(),
        reporter: inline,
        partition: format!("{partition_prefix}-consensus"),
        epoch,
        floor: UnsignedFloor::Genesis(genesis.digest()),
        replay_buffer: NZUsize!(1024 * 64),
        write_buffer: NZUsize!(1024 * 64),
        page_cache,
        leader_timeout: Duration::from_secs(1),
        certification_timeout: Duration::from_secs(2),
        summary_interval: Duration::from_millis(300),
    };
    let engine = UnsignedEngine::new(vctx.child("consensus"), engine_cfg);
    let engine_handle = engine.start(consensus_ch);

    SFE2eNode {
        delivery,
        mailbox: marshal_mailbox,
        _handles: vec![broadcast_handle, marshal_handle, engine_handle],
    }
}

/// End-to-end signed-finalize Simplex with Marshal Inline delivers blocks in order with
/// verified certificates stored, a returning validator repairs its gap via Key::Finalized by
/// height (asserted via stored verified certificates on repaired heights), and hint_finalized
/// fetches a certificate from a single peer and delivers.
#[test_traced("WARN")]
fn test_e2e_signed_finalize_engine_with_marshal_inline_returning_gap_repair() {
    let n = 4u32;
    let epoch = Epoch::zero();
    let initial_target = 6u64;
    let catchup_target = 20u64;
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, n);
        let observer_sk = <commonware_cryptography::ed25519::PrivateKey as commonware_cryptography::Signer>::from_seed(9999);
        let observer_pk = commonware_cryptography::Signer::public_key(&observer_sk);
        let mut all_peers = fx.participants.clone();
        all_peers.push(observer_pk.clone());
        let max_msg = max_message_size([
            unsigned_max_payload_size::<Sha256Digest, SFEd>(n),
            1024 * 1024,
        ]);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            all_peers.clone(),
            max_msg,
        )
        .await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        setup_network_links(&mut oracle, &fx.participants, link.clone()).await;
        // Connect observer to validator 1 ONLY.
        oracle.add_link(observer_pk.clone(), fx.participants[1].clone(), link.clone()).await.unwrap();
        oracle.add_link(fx.participants[1].clone(), observer_pk.clone(), link.clone()).await.unwrap();

        let genesis = genesis_block();
        let mut nodes = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let node = spawn_sf_e2e_validator(
                &context,
                &mut oracle,
                pk.clone(),
                fx.schemes[idx].clone(),
                epoch,
                genesis.clone(),
                &format!("sf-e2e-{idx}"),
            )
            .await;
            nodes.push(node);
        }

        // Phase 1: all 4 finalize and deliver blocks 0..=initial_target with verified certs.
        while nodes
            .iter()
            .any(|node| !node.delivery.blocks().contains_key(&Height::new(initial_target)))
        {
            context.sleep(Duration::from_millis(20)).await;
        }
        for h in 1..=initial_target {
            let height = Height::new(h);
            let expected = nodes[0].delivery.blocks()[&height].digest();
            for node in &nodes {
                assert_eq!(node.delivery.blocks()[&height].digest(), expected);
            }
            let fin = nodes[1]
                .mailbox
                .get_finalization(height)
                .await
                .expect("stored finalization cert");
            assert!(fin.certificate.is_finalization());
            assert!(fin.verify(&mut context, &fx.verifier, &Sequential));
        }

        // Phase 2: disconnect validator 0 while validators 1..3 advance to catchup_target.
        let offline = fx.participants[0].clone();
        for peer in &fx.participants[1..] {
            oracle.remove_link(offline.clone(), peer.clone()).await.unwrap();
            oracle.remove_link(peer.clone(), offline.clone()).await.unwrap();
        }
        let offline_before = nodes[0].delivery.blocks().keys().next_back().copied().unwrap();

        while nodes[1..]
            .iter()
            .any(|node| !node.delivery.blocks().contains_key(&Height::new(catchup_target)))
        {
            context.sleep(Duration::from_millis(20)).await;
        }
        let offline_during = nodes[0].delivery.blocks().keys().next_back().copied().unwrap();
        assert!(offline_during.get() <= offline_before.get() + 1);

        // Phase 3: reconnect validator 0. It catches up via consensus statements and repairs
        // the missing heights using Key::Finalized by height.
        for peer in &fx.participants[1..] {
            oracle.add_link(offline.clone(), peer.clone(), link.clone()).await.unwrap();
            oracle.add_link(peer.clone(), offline.clone(), link.clone()).await.unwrap();
        }
        while !nodes[0].delivery.blocks().contains_key(&Height::new(catchup_target)) {
            context.sleep(Duration::from_millis(20)).await;
        }
        for h in 0..=catchup_target {
            let height = Height::new(h);
            let expected = nodes[1].delivery.blocks()[&height].digest();
            for node in &nodes {
                let block = &node.delivery.blocks()[&height];
                assert_eq!(block.height(), height);
                assert_eq!(block.digest(), expected);
            }
        }

        // Assert that repaired gap heights on validator 0 hold verified certificates fetched
        // via Key::Finalized by height (whereas pure unsigned Marshal stores None on walked
        // ancestors).
        let gap_start = offline_during.get() + 1;
        let gap_end = catchup_target - 1;
        let mut repaired_with_cert = 0usize;
        for h in gap_start..=gap_end {
            if let Some(fin) = nodes[0].mailbox.get_finalization(Height::new(h)).await {
                assert!(fin.certificate.is_finalization());
                assert!(
                    fin.verify(&mut context, &fx.verifier, &Sequential),
                    "repaired finalization at height {h} must verify"
                );
                repaired_with_cert += 1;
            }
        }
        assert!(
            repaired_with_cert > 0,
            "returning validator must repair gap via Key::Finalized by height (gap {gap_start}..={gap_end})"
        );

        // Phase 4: a standalone observer Marshal (connected only to validator 1) uses
        // hint_finalized(height 1, [validator 1]) to fetch one certificate from one peer and deliver.
        let octx = context.child("observer");
        let ocontrol = oracle.control(observer_pk.clone());
        let o_backfill = ocontrol.register(1, TEST_QUOTA).await.unwrap();
        let o_broadcast = ocontrol.register(2, TEST_QUOTA).await.unwrap();
        let o_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (o_fins, o_blocks) = init_archives::<SFScheme>(&octx, "sf-e2e-observer", &o_cache).await;
        let o_cfg = Config {
            provider: ConstantProvider::new(fx.verifier.clone()),
            epocher: FixedEpocher::new(NZU64!(1000)),
            start: Start::Genesis(genesis.clone()),
            mailbox_size: NZUsize!(64),
            view_retention: ViewDelta::new(32),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(16),
            block_codec_config: (),
            partition_prefix: "sf-e2e-observer-marshal".to_string(),
            prunable_items_per_section: NZU64!(16),
            replay_buffer: NZUsize!(1024 * 64),
            key_write_buffer: NZUsize!(1024 * 64),
            value_write_buffer: NZUsize!(1024 * 64),
            page_cache: o_cache,
            strategy: Sequential,
        };
        let o_res = marshal_resolver::init(
            octx.child("resolver"),
            marshal_resolver::Config {
                public_key: observer_pk.clone(),
                peer_provider: oracle.manager(),
                blocker: ocontrol.clone(),
                mailbox_size: o_cfg.mailbox_size,
                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_millis(100),
                priority_requests: false,
                priority_responses: false,
            },
            o_backfill,
        );
        let (o_bcast, o_buf) = buffered::Engine::new(
            octx.child("broadcast"),
            buffered::Config {
                public_key: observer_pk,
                mailbox_size: o_cfg.mailbox_size,
                deque_size: 16,
                priority: false,
                codec_config: (),
                peer_provider: oracle.manager(),
                blocker: ocontrol,
                strategy: Sequential,
            },
        );
        let _o_bcast_h = o_bcast.start(o_broadcast);
        let o_app = MockDeliveryApp::<B>::default();
        let (o_actor, o_mailbox, _) = Actor::init(octx.child("marshal"), o_fins, o_blocks, o_cfg).await;
        let _o_actor_h = o_actor.start(o_app.clone(), o_buf, o_res);

        o_mailbox.hint_finalized(Height::new(1), NonEmptyVec::new(fx.participants[1].clone()));
        while !o_app.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            o_app.blocks()[&Height::new(1)].digest(),
            nodes[1].delivery.blocks()[&Height::new(1)].digest()
        );
        let o_fin = o_mailbox.get_finalization(Height::new(1)).await.expect("observer stored cert");
        assert!(o_fin.verify(&mut context, &fx.verifier, &Sequential));

        let blocked = oracle.blocked().await.unwrap();
        assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    });
}

/// Under Transfer::Finalizations, Marshal repairs a finalized gap across intermediate heights
/// that have no certificate of their own by walking parent links from a certified height above.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_gap_repair_uncertified_intermediate_heights() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(5);
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-uncertified-gap",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        // Only height 5 has a finalization certificate. Heights 1..=4 have none.
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let p4_id = UnsignedId::new(Sha256::hash(&[b"uncertified-parent-4"]));
        let f5 = make_sf_finalization(
            &fx.schemes,
            r5,
            View::new(4),
            p4_id,
            chain[5].digest(),
            &[0, 1, 2],
        );
        assert!(mailbox.verified(r5, chain[5].clone()).await);
        mailbox.report(Activity::Finalization(f5.clone()));

        // Walk back heights 4 -> 3 -> 2 -> 1 solely via Key::Block deliveries (no Key::Finalized).
        for h in (1..=4usize).rev() {
            let expected_key = handler::Key::Block(chain[h].digest());
            while !resolver.fetches().iter().any(|f| f.key == expected_key) {
                context.sleep(Duration::from_millis(5)).await;
            }
            let out = deliver_block(
                &resolver,
                chain[h].digest(),
                handler::Annotation::Finalized(handler::Finalized::ByHeight {
                    height: Height::new(h as u64),
                }),
                &chain[h],
            )
            .await;
            assert_eq!(out, Outcome::Resolved(Resolution::Complete));
        }

        while !app.blocks().contains_key(&Height::new(5)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        for (h, blk) in chain.iter().enumerate().take(6) {
            assert_eq!(app.blocks()[&Height::new(h as u64)].digest(), blk.digest());
        }
        assert_eq!(mailbox.get_finalization(Height::new(5)).await, Some(f5));
        for h in 1..=4u64 {
            assert_eq!(
                mailbox.get_finalization(Height::new(h)).await,
                None,
                "walked uncertified height {h} must have no stored finalization"
            );
        }

        handle.abort();
        let _ = handle.await;
    });
}

/// Under Transfer::Finalizations, the Deferred wrapper preserves sibling certification gates in
/// the same round because Transfer::Finalizations has notarizations() == false.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_deferred_preserves_sibling_gates() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let genesis = genesis_block();
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let parent_ctx = Ctx {
            round: r1,
            leader: fx.participants[0].clone(),
            parent: (View::zero(), genesis.digest()),
        };
        let parent = ready(B::new::<Sha256>(
            parent_ctx,
            genesis.digest(),
            Height::new(1),
            10,
        ));
        let ctx = Ctx {
            round: r2,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            11,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            12,
        ));

        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-deferred",
            provider,
            Start::Genesis(genesis),
            app,
        )
        .await;
        assert!(mailbox.verified(r1, parent).await);
        assert!(mailbox.verified(r2, block_a.clone()).await);

        let (gated_app, started_rx, release_tx) = GatedVerifyingApp::<B, SFScheme>::new();
        let mut deferred = Deferred::new(
            context.child("deferred_sf"),
            gated_app,
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );

        let verify_a = deferred.verify(ctx, block_a.digest()).await;
        assert!(verify_a.await.expect("optimistic verify A returns true"));
        started_rx.await.expect("app.verify for A started");

        // Certify sibling B in the same round while A's verification is still in flight.
        let _cert_b = deferred.certify(r2, block_b.digest()).await;
        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(block_b.digest()))
        {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|f| !matches!(f.key, handler::Key::Notarized { .. }))
        );

        let _ = release_tx.send(());
        let cert_a = deferred.certify(r2, block_a.digest()).await;
        assert!(
            cert_a
                .await
                .expect("certify A resolves from preserved Deferred gate"),
            "Transfer::Finalizations must preserve sibling Deferred certification gates"
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// Mixed-validity Key::Finalized delivery batch exercises verify_certificates_bisect under
/// Transfer::Finalizations, accepting valid certificates and rejecting Receipt/tampered entries.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_mixed_validity_delivery_batch() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(4);
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-mixed-batch",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let r3 = Round::new(Epoch::zero(), View::new(3));
        let g_id = Candidate::genesis(Epoch::zero(), chain[0].digest()).id();
        let f1 = make_sf_finalization(
            &fx.schemes,
            r1,
            View::zero(),
            g_id,
            chain[1].digest(),
            &[0, 1, 2],
        );
        let c1_id = Candidate::new(r1, View::zero(), g_id, chain[1].digest()).id();
        let f2 = make_sf_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            c1_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        let c2_id = Candidate::new(r2, View::new(1), c1_id, chain[2].digest()).id();
        let f3 = make_sf_finalization(
            &fx.schemes,
            r3,
            View::new(2),
            c2_id,
            chain[3].digest(),
            &[0, 1, 2],
        );

        let mut tampered_f2 = f2.clone();
        if let UnsignedCertificate::Finalization {
            ref mut parent_id, ..
        } = tampered_f2.certificate
        {
            *parent_id = UnsignedId::new(Sha256::hash(&[b"bad-parent"]));
        }
        let receipt_f2 = Finalization::<SFScheme, D> {
            proposal: f2.proposal.clone(),
            certificate: SFCert::new(NUM_VALIDATORS, [0, 1, 2].map(Participant::new)).unwrap(),
        };

        // Enqueue all four deliveries before awaiting so Marshal batches them into one
        // verify_certificates_bisect pass.
        let enqueue = |height: u64, fin: Finalization<SFScheme, D>, blk: &Digested<B>| {
            let (tx, rx) = oneshot::channel();
            resolver.enqueue(handler::Message::Deliver {
                delivery: Delivery {
                    key: handler::Key::Finalized {
                        height: Height::new(height),
                    },
                    subscribers: NonEmptyVec::new((
                        handler::Annotation::Finalized(handler::Finalized::ByHeight {
                            height: Height::new(height),
                        }),
                        tracing::Span::none(),
                    )),
                },
                value: (fin, blk.clone()).encode(),
                response: tx,
            });
            rx
        };

        let rx1 = enqueue(1, f1.clone(), &chain[1]);
        let rx_bad = enqueue(2, tampered_f2, &chain[2]);
        let rx_rcpt = enqueue(2, receipt_f2, &chain[2]);
        let rx3 = enqueue(3, f3.clone(), &chain[3]);

        assert_eq!(rx1.await.unwrap(), Outcome::Resolved(Resolution::Complete));
        assert_eq!(rx_bad.await.unwrap(), Outcome::Invalid);
        assert_eq!(rx_rcpt.await.unwrap(), Outcome::Invalid);
        assert_eq!(rx3.await.unwrap(), Outcome::Resolved(Resolution::Complete));

        // Deliver valid f2 so heights 1..=3 all deliver in order.
        let rx2 = enqueue(2, f2.clone(), &chain[2]);
        assert_eq!(rx2.await.unwrap(), Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(3)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(Height::new(1)).await, Some(f1));
        assert_eq!(mailbox.get_finalization(Height::new(2)).await, Some(f2));
        assert_eq!(mailbox.get_finalization(Height::new(3)).await, Some(f3));

        handle.abort();
        let _ = handle.await;
    });
}

/// Mailbox::set_floor refuses a forged certificate under Transfer::Finalizations.
#[test_traced("WARN")]
#[should_panic(expected = "floor finalization must verify")]
fn test_signed_finalize_marshal_forged_set_floor_refused() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SF_MARSHAL_NS, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(3);
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let p_id = UnsignedId::new(Sha256::hash(&[b"p-set-floor"]));
        let mut forged = make_sf_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            p_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        if let UnsignedCertificate::Finalization {
            ref mut parent_id, ..
        } = forged.certificate
        {
            *parent_id = UnsignedId::new(Sha256::hash(&[b"forged-set-floor"]));
        }
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-set-floor",
            provider,
            Start::Genesis(chain[0].clone()),
            app,
        )
        .await;
        mailbox.set_floor(forged);
        let _ = handle.await;
    });
}

/// marshal::max_payload_size covers encoded Finalization + Block for every Signed<I> inner scheme.
#[test]
fn test_signed_finalize_marshal_max_payload_size_all_inner_schemes() {
    fn check<I>(
        schemes: Vec<UnsignedScheme<I::PublicKey, UnsignedSigned<I>>>,
        verifier: UnsignedScheme<I::PublicKey, UnsignedSigned<I>>,
    ) where
        I: commonware_cryptography::certificate::Scheme
            + for<'a> commonware_cryptography::certificate::Verifier<
                Subject<'a, Sha256Digest> = crate::simplex::unsigned::FinalizeSubject<'a>,
                Faults = commonware_utils::N3f1,
            >,
        I::Certificate: 'static,
    {
        let n = u32::try_from(verifier.participants().len()).unwrap();
        let limit = crate::marshal::max_payload_size::<
            UStandard,
            UnsignedScheme<I::PublicKey, UnsignedSigned<I>>,
        >(n, &());
        let chain = build_chain(2);
        let r2 = Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1));
        let p_id = UnsignedId::new(Sha256::hash(&[b"limits-parent"]));
        let cand = Candidate::new(r2, View::new(u64::MAX - 2), p_id, chain[2].digest());
        let id = cand.id();
        let votes = schemes
            .iter()
            .enumerate()
            .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()));
        let inner = verifier.finalizer().assemble(votes).unwrap();
        let fin = Finalization::<UnsignedScheme<I::PublicKey, UnsignedSigned<I>>, D> {
            proposal: cand.proposal(),
            certificate: UnsignedCertificate::finalization(p_id, inner),
        };
        let encoded = (fin, chain[2].clone()).encode();
        assert!(
            encoded.len() + commonware_resolver::p2p::MAX_RESPONSE_OVERHEAD <= limit,
            "encoded finalized response {} + overhead exceeded marshal::max_payload_size {}",
            encoded.len(),
            limit
        );
    }

    let mut rng = commonware_utils::test_rng();
    let fx_ed = signed_ed25519_fixture(&mut rng, SF_MARSHAL_NS, NUM_VALIDATORS);
    check(fx_ed.schemes, fx_ed.verifier);

    let fx_secp = u_secp::fixture(&mut rng, SF_MARSHAL_NS, NUM_VALIDATORS);
    check(
        fx_secp
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_secp.verifier),
    );

    let fx_mpk = u_bls_m::fixture::<MinPk, _>(&mut rng, SF_MARSHAL_NS, NUM_VALIDATORS);
    check(
        fx_mpk
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_mpk.verifier),
    );

    let fx_msig = u_bls_m::fixture::<MinSig, _>(&mut rng, SF_MARSHAL_NS, NUM_VALIDATORS);
    check(
        fx_msig
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_msig.verifier),
    );

    let fx_tpk = u_bls_t::fixture::<MinPk, _>(&mut rng, SF_MARSHAL_NS, NUM_VALIDATORS);
    check(
        fx_tpk
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_tpk.verifier),
    );

    let fx_tsig = u_bls_t::fixture::<MinSig, _>(&mut rng, SF_MARSHAL_NS, NUM_VALIDATORS);
    check(
        fx_tsig
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_tsig.verifier),
    );
}
