//! These tests run Marshal with signature-free Simplex. [`super::transfer_tests`] covers the same
//! Marshal paths with mock schemes.

use super::transfer_tests::{build_chain, genesis_block, init_archives, start_recording_actor};
use crate::{
    Application as AppTrait, Heightable as _, Reporter,
    simplex::{
        Plan,
        elector::{Config as _, Elector as _, RoundRobin},
        marshal::{
            Config, Start,
            ancestry::Ancestry,
            core::{Actor, Mailbox},
            mocks::{
                application::Application as MockDeliveryApp,
                block::ready,
                harness::{
                    B, Ctx, D, K, NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE, TEST_QUOTA,
                    setup_network_links, setup_network_with_participants,
                },
            },
            resolver::{handler, p2p as marshal_resolver},
            standard::{Inline, Standard},
        },
        types::{Activity, Finalization, Notarization, Proposal},
        unsigned::{
            Batch, Candidate, Config as UnsignedEngineConfig, Engine as UnsignedEngine,
            Floor as UnsignedFloor, Scheme as UnsignedScheme, Statement,
            max_payload_size as unsigned_max_payload_size,
            scheme::{Certificate as UnsignedCertificate, fixture as unsigned_fixture},
        },
    },
    types::{Epoch, FixedEpocher, Height, Participant, Round, View, ViewDelta},
};
use commonware_broadcast::{Broadcaster as _, buffered};
use commonware_codec::Encode as _;
use commonware_cryptography::{
    Digested, Digestible as _, Sha256,
    certificate::{ConstantProvider, Scheme as _},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::test_traced;
use commonware_p2p::{
    Recipients, Sender as P2pSender, max_message_size,
    simulated::{Link, Oracle},
};
use commonware_parallel::Sequential;
use commonware_resolver::{Fetch, Resolver, TargetedResolver};
use commonware_runtime::{
    Clock, Handle, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{
    NZDuration, NZU64, NZUsize, channel::oneshot, probability, sync::Mutex, vec::NonEmptyVec,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

type UScheme = UnsignedScheme<K>;
type UStandard = Standard<B>;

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

/// Local finalizations with receipts of Q, W and 1 signers go through the finalization archive,
/// and the archive returns them after a restart. Reports repeated after the restart cause no
/// fetch. Fails if the archive rejects a receipt of fewer than Q signers.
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

        // The archive returns the receipts of 3, 2 and 1 signers after the restart.
        for (height, fin) in [(1, &f1), (2, &f2), (3, &f3)] {
            assert_eq!(
                mailbox2
                    .get_finalization(Height::new(height))
                    .await
                    .as_ref(),
                Some(fin)
            );
        }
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

// ---------------------------------------------------------------------------
// End-to-end unsigned Simplex engine with Marshal (Standard, Inline)
// ---------------------------------------------------------------------------

/// Chain-building application for Marshal's signature-free Simplex tests.
#[derive(Clone)]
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
/// forwarding every activity unchanged to `Inline`. It also records each propose call: the view,
/// the parent view, and whether a notarization of the parent view was reported before the call.
#[derive(Clone)]
struct ObservingInline {
    inner: ChainInline,
    notarizations: Arc<Mutex<BTreeMap<View, BTreeSet<D>>>>,
    proposals: Arc<Mutex<Vec<(View, View, bool)>>>,
}

type ChainInline = Inline<deterministic::Context, UScheme, ChainApp, B, FixedEpocher>;

impl ObservingInline {
    fn new(inner: ChainInline) -> Self {
        Self {
            inner,
            notarizations: Arc::default(),
            proposals: Arc::default(),
        }
    }

    fn proposals(&self) -> Vec<(View, View, bool)> {
        self.proposals.lock().clone()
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
        let parent = context.parent.0;
        let reported = self.notarizations.lock().contains_key(&parent);
        self.proposals
            .lock()
            .push((context.round.view(), parent, reported));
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

/// The key and the subscriber of each fetch that Marshal issued, in order.
type Fetches = Arc<Mutex<Vec<(handler::Key<D>, handler::Annotation)>>>;

/// Records the key and the subscriber of each fetch that Marshal issues, and forwards it.
#[derive(Clone)]
struct FetchLog<R> {
    inner: R,
    fetches: Fetches,
}

impl<R> FetchLog<R> {
    fn record(&self, fetch: &Fetch<handler::Key<D>, handler::Annotation>) {
        self.fetches.lock().push((fetch.key, fetch.subscriber));
    }
}

impl<R> Resolver for FetchLog<R>
where
    R: Resolver<Key = handler::Key<D>, Subscriber = handler::Annotation>,
{
    type Key = handler::Key<D>;
    type Subscriber = handler::Annotation;

    fn fetch<F>(&mut self, fetch: F) -> commonware_actor::Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        let fetch = fetch.into();
        self.record(&fetch);
        self.inner.fetch(fetch)
    }

    fn fetch_all<F>(&mut self, fetches: impl IntoIterator<Item = F>) -> commonware_actor::Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        let fetches: Vec<Fetch<Self::Key, Self::Subscriber>> =
            fetches.into_iter().map(Into::into).collect();
        for fetch in &fetches {
            self.record(fetch);
        }
        self.inner.fetch_all(fetches)
    }

    fn retain(
        &mut self,
        predicate: impl Fn(&Self::Key, &Self::Subscriber) -> bool + Send + 'static,
    ) -> commonware_actor::Feedback {
        self.inner.retain(predicate)
    }
}

impl<R> TargetedResolver for FetchLog<R>
where
    R: TargetedResolver<Key = handler::Key<D>, Subscriber = handler::Annotation>,
{
    type PublicKey = R::PublicKey;

    fn fetch_targeted(
        &mut self,
        fetch: impl Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        targets: NonEmptyVec<Self::PublicKey>,
    ) -> commonware_actor::Feedback {
        let fetch = fetch.into();
        self.record(&fetch);
        self.inner.fetch_targeted(fetch, targets)
    }

    fn fetch_all_targeted<F>(
        &mut self,
        fetches: impl IntoIterator<Item = (F, NonEmptyVec<Self::PublicKey>)>,
    ) -> commonware_actor::Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        let fetches: Vec<_> = fetches
            .into_iter()
            .map(|(fetch, targets)| (fetch.into(), targets))
            .collect();
        for (fetch, _) in &fetches {
            self.record(fetch);
        }
        self.inner.fetch_all_targeted(fetches)
    }
}

struct E2eNode {
    delivery: MockDeliveryApp<B>,
    mailbox: Mailbox<UScheme, UStandard>,
    observer: ObservingInline,
    fetches: Fetches,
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
    let (resolver_rx, resolver) =
        marshal_resolver::init(vctx.child("resolver"), resolver_cfg, backfill_ch);
    let resolver = FetchLog {
        inner: resolver,
        fetches: Arc::default(),
    };
    let fetches = resolver.fetches.clone();
    let resolver = (resolver_rx, resolver);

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
        fetches,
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
        let max_msg = max_message_size([unsigned_max_payload_size::<Sha256Digest>(), 1024 * 1024]);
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
        let max_msg = max_message_size([unsigned_max_payload_size::<Sha256Digest>(), 1024 * 1024]);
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

        // A wire message is a bare batch.
        let wire = |cand| {
            Batch::new(vec![Statement::Notarize(cand)])
                .unwrap()
                .encode()
        };
        let batch_a = wire(cand_a);
        let batch_b = wire(cand_b);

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
        let max_msg = max_message_size([unsigned_max_payload_size::<Sha256Digest>(), 1024 * 1024]);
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
        let max_msg = max_message_size([unsigned_max_payload_size::<Sha256Digest>(), 1024 * 1024]);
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

/// Early proposals of the next leader through the Inline wrapper and Marshal. Each leader makes at
/// most one propose call for each view, and the leader L makes at least one before it reports the
/// notarization of the parent view: it builds on a parent that it certified and has not reported
/// as notarized. The link from L to the follower X is cut while the others advance, so X receives
/// no payload that L relays. The others decide the views of L. Before the link returns, X fetches
/// the block of such a view by its commitment, bound to the round of that view. X fetches no
/// notarization and no finalization. After the link returns, every validator delivers the same
/// blocks.
#[test_traced("WARN")]
fn test_e2e_unsigned_engine_early_payload_at_a_lagging_follower() {
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = unsigned_fixture(&mut context, NUM_VALIDATORS);
        let max_msg = max_message_size([unsigned_max_payload_size::<Sha256Digest>(), 1024 * 1024]);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            max_msg,
        )
        .await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        };
        setup_network_links(&mut oracle, &fx.participants, link.clone()).await;
        // The link from L to X is cut before any validator starts.
        let (l, x) = (1usize, 0usize);
        oracle
            .remove_link(fx.participants[l].clone(), fx.participants[x].clone())
            .await
            .unwrap();
        let genesis = genesis_block();
        let mut nodes = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let node = spawn_e2e_validator(
                &context,
                &mut oracle,
                pk.clone(),
                fx.schemes[idx].clone(),
                Epoch::zero(),
                genesis.clone(),
                ChainApp,
                &format!("early-lagging-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .await;
            nodes.push(node);
        }

        let cut_target = Height::new(12);
        while nodes
            .iter()
            .enumerate()
            .any(|(i, node)| i != x && !node.delivery.blocks().contains_key(&cut_target))
        {
            context.sleep(Duration::from_millis(20)).await;
        }
        let cut_fetches = nodes[x].fetches.lock().clone();
        oracle
            .add_link(fx.participants[l].clone(), fx.participants[x].clone(), link)
            .await
            .unwrap();
        let target = Height::new(20);
        while nodes
            .iter()
            .any(|node| !node.delivery.blocks().contains_key(&target))
        {
            context.sleep(Duration::from_millis(20)).await;
        }

        for h in 0..=target.get() {
            let expected = nodes[l].delivery.blocks()[&Height::new(h)].digest();
            for node in &nodes {
                assert_eq!(node.delivery.blocks()[&Height::new(h)].digest(), expected);
            }
        }
        for node in &nodes {
            let proposals = node.observer.proposals();
            let views: BTreeSet<View> = proposals.iter().map(|(v, _, _)| *v).collect();
            assert_eq!(
                views.len(),
                proposals.len(),
                "two calls for one view: {proposals:?}"
            );
        }
        assert!(
            nodes[l]
                .observer
                .proposals()
                .iter()
                .any(|(_, parent, reported)| !parent.is_zero() && !reported),
            "L never asked before it reported the notarization of the parent view"
        );
        // The blocks of the views of L that the others decided during the cut.
        let blocks = nodes[l].delivery.blocks();
        let cut_blocks: Vec<_> = (1..=cut_target.get())
            .map(|h| &blocks[&Height::new(h)])
            .filter(|block| block.context.leader == fx.participants[l])
            .collect();
        assert!(!cut_blocks.is_empty());
        assert!(
            cut_blocks.iter().any(|block| cut_fetches.contains(&(
                handler::Key::Block(block.digest()),
                handler::Annotation::Notarization {
                    round: block.context.round
                },
            ))),
            "X fetched no block of L by commitment bound to its round: {cut_fetches:?}"
        );
        let fetches = nodes[x].fetches.lock().clone();
        assert!(!fetches.iter().any(|(key, _)| matches!(
            key,
            handler::Key::Notarized { .. } | handler::Key::Finalized { .. }
        )));
        let blocked = oracle.blocked().await.unwrap();
        assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    });
}
