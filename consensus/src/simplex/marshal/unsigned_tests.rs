//! These tests run Marshal with the signature-free Simplex engine. [`super::transfer_tests`] covers
//! the same Marshal paths without an engine.

use super::transfer_tests::{build_chain, genesis_block, init_archives, start_recording_actor};
use crate::{
    Application as AppTrait, Heightable as _,
    simplex::{
        elector::{Config as _, Elector as _, RoundRobin},
        marshal::{
            Config, Start,
            ancestry::Ancestry,
            core::{Actor, Mailbox},
            counted::Network as CountedNetwork,
            mocks::{
                application::Application as MockDeliveryApp,
                block::ready,
                harness::{
                    B, Ctx, D, K, NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE, TEST_QUOTA,
                    setup_network_links, setup_network_with_participants,
                },
            },
            resolver::p2p as marshal_resolver,
            standard::{Inline, Standard},
        },
        types::{CertificateActivity, Finalization, Notarization, Proposal},
        unsigned::{
            Batch, Candidate, Config as UnsignedEngineConfig, Engine as UnsignedEngine,
            Floor as UnsignedFloor, Statement, Verifier as UnsignedVerifier,
            max_payload_size as unsigned_max_payload_size, reporter as unsigned_reporter,
            verifier::{
                Certificate as UnsignedCertificate, Finalizer, Unsigned,
                fixture as unsigned_fixture,
            },
        },
    },
    types::{Epoch, FixedEpocher, Height, Participant, Round, View, ViewDelta},
};
use commonware_broadcast::{Broadcaster as _, buffered};
use commonware_codec::{Encode as _, Read};
use commonware_cryptography::{
    Digested, Digestible as _, Sha256,
    certificate::{ConstantProvider, Roster as _, ScopeCfg},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::test_traced;
use commonware_p2p::{
    Recipients, Sender as P2pSender, max_message_size,
    simulated::{Link, Oracle},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, Handle, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{NZDuration, NZU64, NZUsize, probability, sync::Mutex};
use std::{
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
    sync::Arc,
    time::Duration,
};

mod signed;

type UVerifier = UnsignedVerifier<K>;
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
) -> Finalization<UVerifier, D> {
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
) -> Notarization<UVerifier, D> {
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
        let prefix = "unsigned-small-receipts";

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
            mailbox.report_certificate(CertificateActivity::Notarization(not.clone()));
            mailbox.report_certificate(CertificateActivity::Certification(not));
            mailbox.report_certificate(CertificateActivity::Finalization(fin));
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
        mailbox2.report_certificate(CertificateActivity::Finalization(f1));
        mailbox2.report_certificate(CertificateActivity::Finalization(f2));
        mailbox2.report_certificate(CertificateActivity::Finalization(f3));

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
        mailbox2.report_certificate(CertificateActivity::Finalization(f4));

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
struct ChainApp<F>(PhantomData<F>);

impl<F: Finalizer> AppTrait<deterministic::Context> for ChainApp<F> {
    type Block = B;
    type Context = Ctx;
    type Verifier = UnsignedVerifier<K, F>;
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

struct E2eNode<F: Finalizer = Unsigned> {
    delivery: MockDeliveryApp<B>,
    mailbox: Mailbox<UnsignedVerifier<K, F>, UStandard>,
    notarizations: Arc<Mutex<BTreeMap<View, BTreeSet<D>>>>,
    _handles: Vec<Handle<()>>,
}

#[allow(clippy::too_many_arguments)]
async fn spawn_e2e_validator<F: Finalizer>(
    context: &deterministic::Context,
    oracle: &mut Oracle<K, deterministic::Context>,
    me: K,
    verifier: UnsignedVerifier<K, F>,
    epoch: Epoch,
    genesis: Digested<B>,
    partition_prefix: &str,
    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
) -> E2eNode<F>
where
    F::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    spawn_e2e_validator_with_epoch_length(
        context,
        oracle,
        me,
        verifier,
        epoch,
        NZU64!(1000),
        genesis,
        partition_prefix,
        leader_timeout,
        certification_timeout,
        summary_interval,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_e2e_validator_with_epoch_length<F: Finalizer>(
    context: &deterministic::Context,
    oracle: &mut Oracle<K, deterministic::Context>,
    me: K,
    verifier: UnsignedVerifier<K, F>,
    epoch: Epoch,
    epoch_length: std::num::NonZeroU64,
    genesis: Digested<B>,
    partition_prefix: &str,
    leader_timeout: Duration,
    certification_timeout: Duration,
    summary_interval: Duration,
    counted: bool,
) -> E2eNode<F>
where
    F::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    let vctx = context.child("validator").with_attribute("public_key", &me);
    let control = oracle.control(me.clone());
    let consensus_ch = control.register(0, TEST_QUOTA).await.unwrap();
    let backfill_ch = control.register(1, TEST_QUOTA).await.unwrap();
    let broadcast_ch = control.register(2, TEST_QUOTA).await.unwrap();

    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let (finalizations, blocks) =
        init_archives::<UnsignedVerifier<K, F>>(&vctx, partition_prefix, &page_cache).await;

    let epocher = FixedEpocher::new(epoch_length);
    let marshal_cfg = Config {
        provider: ConstantProvider::new(verifier.clone()),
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
        name: me.clone(),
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
        name: me.clone(),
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
    let marshal_handle = if counted {
        let (sender, receiver) = control.register(3, TEST_QUOTA).await.unwrap();
        marshal_actor.start_counted(
            delivery.clone(),
            buffer,
            resolver,
            CountedNetwork {
                sender,
                receiver,
                blocker: control.clone(),
                retry: NZDuration!(Duration::from_millis(300)),
            },
        )
    } else {
        marshal_actor.start(delivery.clone(), buffer, resolver)
    };

    let inline = Inline::new(
        vctx.child("inline"),
        ChainApp(PhantomData),
        marshal_mailbox.clone(),
        epocher,
    );

    // The reporter records the payloads notarized in each view and passes every activity to the
    // wrapper.
    let notarizations: Arc<Mutex<BTreeMap<View, BTreeSet<D>>>> = Arc::default();
    let reporter = {
        let notarizations = notarizations.clone();
        let mut inline = inline.clone();
        unsigned_reporter(move |activity| {
            if let CertificateActivity::Notarization(ref not) = activity {
                notarizations
                    .lock()
                    .entry(not.proposal.round.view())
                    .or_default()
                    .insert(not.proposal.payload);
            }
            inline.report_certificate(activity)
        })
    };

    let engine_cfg = UnsignedEngineConfig {
        verifier,
        elector: RoundRobin::<Sha256>::default(),
        blocker: control,
        automaton: inline.clone(),
        relay: inline,
        reporter,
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
        notarizations,
        _handles: vec![broadcast_handle, marshal_handle, engine_handle],
    }
}

/// An Inline validator goes offline after the cluster finalizes a prefix. When it returns, it
/// learns finality from consensus statements and repairs the gap by walking parent commitments.
/// It must deliver the same chain as its peers without blocking an honest peer.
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

/// A Byzantine leader and an accomplice split the vote in view 1. An honest validator reports
/// both notarizations. All honest validators deliver the same chain.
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

        let elector: crate::simplex::elector::RoundRobinElector<UVerifier> =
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
                name: byz0_pk.clone(),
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

        // The first three honest peers receive Notarize(A) from leader byz0 and Notarize(B)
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
            Batch::<D>::new(vec![Statement::Notarize(cand)])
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
            let payloads = node
                .notarizations
                .lock()
                .get(&View::new(1))
                .cloned()
                .unwrap_or_default();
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

/// A validator misses more than 50 blocks. It learns finality from peers' `Finalized` statements,
/// walks the parent chain and delivers the missing blocks.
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
                &format!("e2e-epoch-end-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
                false,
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

        // Three peers advertise finality for the last block. Validator 0 needs matching
        // statements from two of them. After it reconnects, Marshal walks back through the
        // missing blocks.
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

/// Runs the offline catch-up of validator 0 with counted pages: `n` validators run signature-free
/// Simplex and Marshal, validator 0 goes offline for at least 100 heights and reconnects. The
/// validators `1..=silent` run Marshal without the counted channel. Returns the time from the
/// first block of the gap delivered to validator 0 to the delivery of the target.
async fn counted_catch_up(context: &mut deterministic::Context, n: u32, silent: usize) -> Duration {
    let epoch = Epoch::zero();
    let initial_target = 3u64;
    let fx = unsigned_fixture(context, n);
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
            context,
            &mut oracle,
            pk.clone(),
            fx.schemes[idx].clone(),
            epoch,
            NZU64!(1_000_000),
            genesis.clone(),
            &format!("e2e-counted-{n}-{idx}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_millis(300),
            idx == 0 || idx > silent,
        )
        .await;
        nodes.push(node);
    }
    let delivered = |node: &E2eNode| {
        node.delivery
            .blocks()
            .keys()
            .next_back()
            .map_or(0, |h| h.get())
    };
    while nodes.iter().any(|node| delivered(node) < initial_target) {
        context.sleep(Duration::from_millis(20)).await;
    }

    // Validator 0 goes offline while the others finalize at least 100 more heights.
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
    let lagging = delivered(&nodes[0]);
    while nodes[1..]
        .iter()
        .any(|node| delivered(node) < lagging + 100)
    {
        context.sleep(Duration::from_millis(20)).await;
    }
    let target = nodes[1..].iter().map(delivered).min().unwrap();
    let lagging = delivered(&nodes[0]);

    // Validator 0 reconnects and repairs the gap.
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
    let mut first = None;
    while delivered(&nodes[0]) < target {
        if first.is_none() && delivered(&nodes[0]) > lagging {
            first = Some(context.current());
        }
        context.sleep(Duration::from_millis(5)).await;
    }
    let done = context.current();

    for h in 0..=target {
        let height = Height::new(h);
        let expected = nodes[1].delivery.blocks()[&height].digest();
        assert_eq!(nodes[0].delivery.blocks()[&height].digest(), expected);
    }
    let blocked = oracle.blocked().await.unwrap();
    assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    done.duration_since(first.expect("a block of the gap was delivered"))
        .unwrap()
}

/// With four or seven validators, a returning validator receives part of the missing chain before
/// it reaches the target. No peer is blocked.
#[test_traced("WARN")]
fn test_e2e_unsigned_offline_catchup_by_counted_pages() {
    for n in [4, 7] {
        let runner = deterministic::Runner::timed(Duration::from_secs(600));
        let spread =
            runner.start(|mut context| async move { counted_catch_up(&mut context, n, 0).await });
        assert!(
            spread >= Duration::from_millis(100),
            "n = {n}: first and last block at once ({spread:?})"
        );
    }
}

/// With seven members, pages still decide when two members stay silent on the counted channel.
#[test_traced("WARN")]
fn test_e2e_unsigned_counted_pages_with_f_silent_members() {
    let runner = deterministic::Runner::timed(Duration::from_secs(600));
    let spread =
        runner.start(|mut context| async move { counted_catch_up(&mut context, 7, 2).await });
    assert!(
        spread >= Duration::from_millis(100),
        "first and last block at once ({spread:?})"
    );
}
