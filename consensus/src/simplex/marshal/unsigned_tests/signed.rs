use super::spawn_e2e_validator;
use crate::{
    Heightable as _,
    simplex::{
        marshal::{
            Config, Identifier, Start,
            core::{Actor, Processed},
            mocks::{
                application::Application as MockDeliveryApp,
                block::ready,
                harness::{
                    B, D, K, NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE, TEST_QUOTA,
                    make_raw_block, setup_network_links, setup_network_with_participants,
                },
                resolver::RecordingResolver,
            },
            resolver::{handler, p2p as marshal_resolver},
            standard::Standard,
            transfer_tests::{build_chain, genesis_block, init_archives, start_recording_actor},
        },
        types::{CertificateActivity, Finalization, Notarization, Proposal},
        unsigned::{
            Candidate, Id, Verifier as UnsignedVerifier, signed_max_payload_size,
            verifier::{
                Certificate, FinalizeSubject, Finalizer, Signed, bls12381_multisig,
                bls12381_threshold, ed25519, fn_dsa, ml_dsa, secp256r1, signed_ed25519_fixture,
            },
        },
    },
    types::{Epoch, FixedEpocher, Height, Participant, Round, View, ViewDelta},
};
use bytes::Bytes;
use commonware_broadcast::buffered;
use commonware_codec::Encode as _;
use commonware_cryptography::{
    Digested, Digestible as _, Hasher as _, Sha256, Signer as _,
    bls12381::primitives::variant::{MinPk, MinSig},
    certificate::{ConstantProvider, Signer, UnboundedCodec, Verifier, mocks::Fixture},
    ed25519::PrivateKey,
};
use commonware_macros::test_traced;
use commonware_p2p::{max_message_size, simulated::Link};
use commonware_parallel::Sequential;
use commonware_resolver::{Delivery, Outcome, Resolution};
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{
    N3f1, NZDuration, NZU64, NZUsize, channel::oneshot, probability, test_rng, vec::NonEmptyVec,
};
use std::time::Duration;

const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MARSHAL_SIGNED_FINALIZE_TESTS";

type Ed25519 = ed25519::Scheme<K>;
type SignedVerifier = UnsignedVerifier<K, Signed<Ed25519>>;

fn make_finalization(
    voters: &[SignedVerifier],
    round: Round,
    parent_view: View,
    parent_id: Id,
    payload: D,
    signers: &[u32],
) -> Finalization<SignedVerifier, D> {
    let candidate = Candidate::new(round, parent_view, parent_id, payload);
    let id = candidate.id();
    let votes = signers.iter().map(|&idx| {
        let sig = voters[idx as usize]
            .finalizer()
            .sign(&id)
            .expect("signer signs");
        (Participant::new(idx), sig)
    });
    let inner = voters[0]
        .finalizer()
        .assemble(votes)
        .expect("quorum assembles");
    Finalization {
        proposal: candidate.proposal(),
        certificate: Certificate::finalization(parent_id, inner),
    }
}

fn change_parent(
    mut finalization: Finalization<SignedVerifier, D>,
) -> Finalization<SignedVerifier, D> {
    let Certificate::Finalization { parent_id, .. } = &mut finalization.certificate else {
        panic!("expected a signed finalization");
    };
    *parent_id = Id::new(Sha256::hash(&[b"wrong-parent"]));
    finalization
}

fn enqueue_delivery(
    resolver: &RecordingResolver<D>,
    key: handler::Key<D>,
    annotation: handler::Annotation,
    value: Bytes,
) -> oneshot::Receiver<Outcome> {
    let (response, rx) = oneshot::channel();
    resolver.enqueue(handler::Message::Deliver {
        delivery: Delivery {
            key,
            subscribers: NonEmptyVec::new((annotation, tracing::Span::none())),
        },
        value,
        response,
    });
    rx
}

async fn produce(resolver: &RecordingResolver<D>, key: handler::Key<D>) -> Option<Bytes> {
    let (response, rx) = oneshot::channel();
    resolver.enqueue(handler::Message::Produce { key, response });
    rx.await.ok()
}

/// Marshal refuses a startup floor backed by a local receipt.
#[test_traced("WARN")]
#[should_panic(expected = "floor finalization must verify")]
fn test_signed_finalize_marshal_receipt_floor_refused() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier);
        let chain = build_chain(3);
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let receipt_floor = Finalization::<SignedVerifier, D> {
            proposal: Proposal::new(r2, View::new(1), chain[2].digest()),
            certificate: Certificate::new(NUM_VALIDATORS, [0, 1, 2].map(Participant::new)).unwrap(),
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

/// Marshal refuses a startup floor whose certificate names another parent.
#[test_traced("WARN")]
#[should_panic(expected = "floor finalization must verify")]
fn test_signed_finalize_marshal_forged_floor_refused() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier);
        let chain = build_chain(3);
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let parent_id = Id::new(Sha256::hash(&[b"real-p"]));
        let floor = make_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            parent_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        let app = MockDeliveryApp::<B>::default();
        let (_mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-forged-floor",
            provider,
            Start::Floor(change_parent(floor)),
            app,
        )
        .await;
        let _ = handle.await;
    });
}

/// Marshal checks the certificate of a floor set at runtime.
#[test_traced("WARN")]
#[should_panic(expected = "floor finalization must verify")]
fn test_signed_finalize_marshal_forged_set_floor_refused() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier);
        let chain = build_chain(3);
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let p_id = Id::new(Sha256::hash(&[b"p-set-floor"]));
        let floor = make_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            p_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-set-floor",
            provider,
            Start::Genesis(chain[0].clone()),
            app,
        )
        .await;
        mailbox.set_floor(change_parent(floor));
        let _ = handle.await;
    });
}

/// Marshal verifies a configured floor and waits for the block named by its certificate.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_recovers_authenticated_floor() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier);
        let chain = build_chain(2);
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let genesis_id = Candidate::genesis(Epoch::zero(), chain[0].digest()).id();
        let parent_id = Candidate::new(r1, View::zero(), genesis_id, chain[1].digest()).id();
        let floor = make_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            parent_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-authenticated-floor",
            provider,
            Start::Floor(floor.clone()),
            app.clone(),
        )
        .await;

        while resolver.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        let key = handler::Key::Block(chain[2].digest());
        let annotation = handler::Annotation::Finalized(handler::Finalized::ByRound { round: r2 });
        let fetch = &resolver.fetches()[0];
        assert_eq!(fetch.key, key);
        assert_eq!(fetch.subscriber, annotation);
        let wrong_block = make_raw_block(chain[1].digest(), Height::new(2), 201);
        assert_eq!(
            enqueue_delivery(&resolver, key, annotation, wrong_block.encode())
                .await
                .unwrap(),
            Outcome::Invalid
        );
        assert!(app.blocks().is_empty());
        assert_eq!(
            enqueue_delivery(&resolver, key, annotation, chain[2].encode())
                .await
                .unwrap(),
            Outcome::Resolved(Resolution::Complete)
        );
        while !app.blocks().contains_key(&Height::new(2)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app.blocks().len(), 1);
        assert_eq!(app.blocks()[&Height::new(2)].digest(), chain[2].digest());
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(2)))
        );
        assert_eq!(mailbox.get_finalization(Height::new(2)).await, Some(floor));

        handle.abort();
        let _ = handle.await;
    });
}

/// Marshal fetches notarized blocks by commitment and serves their bodies. A peer cannot
/// fetch or install their local notarization receipts.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_recovers_notarized_bodies() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = build_chain(2);
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "sf-marshal-notarized-body",
            ConstantProvider::new(fx.verifier),
            Start::Genesis(chain[0].clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        let receipt = |round, parent, payload| Notarization::<SignedVerifier, D> {
            proposal: Proposal::new(round, parent, payload),
            certificate: Certificate::new(NUM_VALIDATORS, [0, 1, 2].map(Participant::new)).unwrap(),
        };

        assert!(mailbox.verified(r1, chain[1].clone()).await);
        mailbox.report_certificate(CertificateActivity::Notarization(receipt(
            r1,
            View::zero(),
            chain[1].digest(),
        )));
        assert!(mailbox.certified(r1, chain[1].clone()).await);
        assert_eq!(
            produce(&resolver, handler::Key::Notarized { round: r1 }).await,
            None
        );
        assert_eq!(
            produce(&resolver, handler::Key::Block(chain[1].digest())).await,
            Some(chain[1].encode())
        );

        let commitment = chain[2].digest();
        let key = handler::Key::Block(commitment);
        let annotation = handler::Annotation::Notarization { round: r2 };
        mailbox.hint_notarized(r2, commitment);
        while resolver.fetches().is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        for fetch in resolver.fetches() {
            assert_eq!(fetch.key, key);
            assert_eq!(fetch.subscriber, annotation);
        }

        let remote = receipt(r2, View::new(1), commitment);
        let outcome = enqueue_delivery(
            &resolver,
            handler::Key::Notarized { round: r2 },
            annotation,
            (remote, chain[2].clone()).encode(),
        )
        .await
        .unwrap();
        assert!(!matches!(outcome, Outcome::Resolved(_)));
        assert!(
            mailbox
                .get_block(Identifier::Digest(commitment))
                .await
                .is_none()
        );

        assert_eq!(
            enqueue_delivery(&resolver, key, annotation, chain[2].encode())
                .await
                .unwrap(),
            Outcome::Resolved(Resolution::Complete)
        );
        assert_eq!(
            mailbox
                .get_block(Identifier::Digest(commitment))
                .await
                .unwrap()
                .digest(),
            commitment
        );
        assert!(mailbox.get_finalization(Height::new(2)).await.is_none());

        handle.abort();
        let _ = handle.await;
    });
}

/// Marshal keeps both certified siblings in a round across restart. A signed finalization
/// for a child selects the right sibling and lets Marshal recover its ancestry locally.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_retains_certified_siblings() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier);
        let chain = build_chain(1);
        let epoch = Epoch::zero();
        let r1 = Round::new(epoch, View::new(1));
        let r2 = Round::new(epoch, View::new(2));
        let r3 = Round::new(epoch, View::new(3));
        let a = ready(make_raw_block(chain[1].digest(), Height::new(2), 200));
        let b = ready(make_raw_block(chain[1].digest(), Height::new(2), 201));
        let child = ready(make_raw_block(b.digest(), Height::new(3), 300));

        let prefix = "sf-marshal-certified-siblings";
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("before_restart"),
            prefix,
            provider.clone(),
            Start::Genesis(chain[0].clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert!(mailbox.certified(r2, a.clone()).await);
        assert!(mailbox.certified(r2, b.clone()).await);
        assert!(resolver.fetches().is_empty());
        handle.abort();
        let _ = handle.await;

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("after_restart"),
            prefix,
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;
        for block in [&a, &b] {
            let digest = block.digest();
            assert_eq!(
                mailbox
                    .get_block(Identifier::Digest(digest))
                    .await
                    .unwrap()
                    .digest(),
                digest
            );
        }

        assert!(mailbox.verified(r1, chain[1].clone()).await);
        assert!(mailbox.verified(r3, child.clone()).await);
        let genesis_id = Candidate::genesis(epoch, chain[0].digest()).id();
        let parent_id = Candidate::new(r1, View::zero(), genesis_id, chain[1].digest()).id();
        let sibling_id = Candidate::new(r2, View::new(1), parent_id, b.digest()).id();
        let finalization = make_finalization(
            &fx.schemes,
            r3,
            View::new(2),
            sibling_id,
            child.digest(),
            &[0, 1, 2],
        );
        mailbox.report_certificate(CertificateActivity::Finalization(finalization.clone()));
        while !app.blocks().contains_key(&Height::new(3)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app.blocks()[&Height::new(1)].digest(), chain[1].digest());
        assert_eq!(app.blocks()[&Height::new(2)].digest(), b.digest());
        assert_eq!(app.blocks()[&Height::new(3)].digest(), child.digest());
        assert_eq!(
            mailbox.get_finalization(Height::new(3)).await,
            Some(finalization)
        );
        assert!(resolver.fetches().is_empty());

        handle.abort();
        let _ = handle.await;
    });
}

/// A returning validator recovers the missing block bodies using a newer finalization. A
/// standalone observer can also request a historical finalization by height from one peer.
#[test_traced("WARN")]
fn test_e2e_signed_finalize_engine_with_marshal_inline_returning_gap_repair() {
    let n = 4u32;
    let epoch = Epoch::zero();
    let initial_target = 6u64;
    let catchup_target = 20u64;
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, n);
        let observer_pk = PrivateKey::from_seed(9999).public_key();
        let mut all_peers = fx.participants.clone();
        all_peers.push(observer_pk.clone());
        let max_msg = max_message_size([signed_max_payload_size::<D, Ed25519>(n), 1024 * 1024]);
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
        oracle
            .add_link(
                observer_pk.clone(),
                fx.participants[1].clone(),
                link.clone(),
            )
            .await
            .unwrap();
        oracle
            .add_link(
                fx.participants[1].clone(),
                observer_pk.clone(),
                link.clone(),
            )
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
                epoch,
                genesis.clone(),
                &format!("sf-e2e-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .await;
            nodes.push(node);
        }

        // Phase 1: all 4 finalize and deliver blocks 0..=initial_target with verified certs.
        while nodes.iter().any(|node| {
            !node
                .delivery
                .blocks()
                .contains_key(&Height::new(initial_target))
        }) {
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
        assert!(offline_during.get() <= offline_before.get() + 1);

        // A newer finalization lets validator 0 start repairing the gap by commitment.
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

        let middle = Height::new(offline_during.get().midpoint(catchup_target));
        assert!(offline_during < middle && middle < Height::new(catchup_target));
        assert_eq!(
            nodes[0].mailbox.get_finalization(middle).await,
            None,
            "the missing ancestor must be recovered without fetching its certificate"
        );

        // Only validator 1 can serve this observer's historical request.
        let octx = context.child("observer");
        let ocontrol = oracle.control(observer_pk.clone());
        let o_backfill = ocontrol.register(1, TEST_QUOTA).await.unwrap();
        let o_broadcast = ocontrol.register(2, TEST_QUOTA).await.unwrap();
        let o_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (o_fins, o_blocks) =
            init_archives::<SignedVerifier>(&octx, "sf-e2e-observer", &o_cache).await;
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
                name: observer_pk.clone(),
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
                name: observer_pk,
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
        let (o_actor, o_mailbox, _) =
            Actor::init(octx.child("marshal"), o_fins, o_blocks, o_cfg).await;
        let _o_actor_h = o_actor.start(o_app.clone(), o_buf, o_res);

        o_mailbox.hint_finalized(Height::new(1), NonEmptyVec::new(fx.participants[1].clone()));
        while !o_app.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            o_app.blocks()[&Height::new(1)].digest(),
            nodes[1].delivery.blocks()[&Height::new(1)].digest()
        );
        let o_fin = o_mailbox
            .get_finalization(Height::new(1))
            .await
            .expect("observer stored cert");
        assert!(o_fin.verify(&mut context, &fx.verifier, &Sequential));

        let blocked = oracle.blocked().await.unwrap();
        assert!(blocked.is_empty(), "unexpected blocked peers: {blocked:?}");
    });
}

/// Finalization deliveries check the certificate, the requested height, and the block commitment.
/// Invalid deliveries in the same batch do not prevent valid deliveries.
#[test_traced("WARN")]
fn test_signed_finalize_marshal_mixed_validity_delivery_batch() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier);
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
        let f1 = make_finalization(
            &fx.schemes,
            r1,
            View::zero(),
            g_id,
            chain[1].digest(),
            &[0, 1, 2],
        );
        let c1_id = Candidate::new(r1, View::zero(), g_id, chain[1].digest()).id();
        let f2 = make_finalization(
            &fx.schemes,
            r2,
            View::new(1),
            c1_id,
            chain[2].digest(),
            &[0, 1, 2],
        );
        let c2_id = Candidate::new(r2, View::new(1), c1_id, chain[2].digest()).id();
        let f3 = make_finalization(
            &fx.schemes,
            r3,
            View::new(2),
            c2_id,
            chain[3].digest(),
            &[0, 1, 2],
        );

        let tampered_f2 = change_parent(f2.clone());
        let receipt_f2 = Finalization::<SignedVerifier, D> {
            proposal: f2.proposal.clone(),
            certificate: Certificate::new(NUM_VALIDATORS, [0, 1, 2].map(Participant::new)).unwrap(),
        };

        // Enqueue all four deliveries before awaiting so Marshal verifies them in one batch.
        let enqueue = |height: u64, fin: Finalization<SignedVerifier, D>, block: &Digested<B>| {
            let height = Height::new(height);
            enqueue_delivery(
                &resolver,
                handler::Key::Finalized { height },
                handler::Annotation::Finalized(handler::Finalized::ByHeight { height }),
                (fin, block.clone()).encode(),
            )
        };

        let rx1 = enqueue(1, f1.clone(), &chain[1]);
        let rx_bad = enqueue(2, tampered_f2, &chain[2]);
        let rx_rcpt = enqueue(2, receipt_f2, &chain[2]);
        let rx3 = enqueue(3, f3.clone(), &chain[3]);

        assert_eq!(rx1.await.unwrap(), Outcome::Resolved(Resolution::Complete));
        assert_eq!(rx_bad.await.unwrap(), Outcome::Invalid);
        assert_eq!(rx_rcpt.await.unwrap(), Outcome::Invalid);
        assert_eq!(rx3.await.unwrap(), Outcome::Resolved(Resolution::Complete));

        let sibling = ready(make_raw_block(chain[1].digest(), Height::new(2), 201));
        assert_eq!(
            enqueue(2, f2.clone(), &sibling).await.unwrap(),
            Outcome::Invalid
        );
        assert_eq!(
            enqueue(2, f3.clone(), &chain[3]).await.unwrap(),
            Outcome::Invalid
        );
        assert_eq!(mailbox.get_finalization(Height::new(2)).await, None);
        let key = handler::Key::Block(chain[2].digest());
        while !resolver.fetches().iter().any(|fetch| fetch.key == key) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|fetch| matches!(fetch.key, handler::Key::Block(_)))
        );
        assert!(resolver.targeted_is_empty());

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

/// The backfill limit covers a full finalization and block for every inner scheme.
#[test]
fn test_signed_finalize_marshal_max_payload_size_all_inner_schemes() {
    fn check<I>(fixture: Fixture<I>)
    where
        I: Signer
            + UnboundedCodec
            + for<'a> Verifier<Subject<'a, D> = FinalizeSubject<'a>, Faults = N3f1>,
        I::Certificate: 'static,
    {
        let n = u32::try_from(fixture.participants.len()).unwrap();
        let limit = crate::simplex::marshal::max_payload_size::<
            Standard<B>,
            UnsignedVerifier<I::Name, Signed<I>>,
        >(n, &());
        let verifier = UnsignedVerifier::signed(fixture.verifier);
        let voters: Vec<_> = fixture
            .schemes
            .into_iter()
            .map(UnsignedVerifier::signed)
            .collect();
        let chain = build_chain(2);
        let round = Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1));
        let parent_id = Id::new(Sha256::hash(&[b"limits-parent"]));
        let candidate =
            Candidate::new(round, View::new(u64::MAX - 2), parent_id, chain[2].digest());
        let id = candidate.id();
        let votes = voters.iter().enumerate().map(|(i, voter)| {
            (
                Participant::from_usize(i),
                voter.finalizer().sign(&id).unwrap(),
            )
        });
        let inner = verifier.finalizer().assemble(votes).unwrap();
        let finalization = Finalization::<UnsignedVerifier<I::Name, Signed<I>>, D> {
            proposal: candidate.proposal(),
            certificate: Certificate::finalization(parent_id, inner),
        };
        let encoded = (finalization, chain[2].clone()).encode();
        assert!(
            encoded.len() + commonware_resolver::p2p::MAX_RESPONSE_OVERHEAD <= limit,
            "encoded response of {} bytes exceeded the {limit} byte limit with overhead",
            encoded.len(),
        );
    }

    let mut rng = test_rng();
    check(ed25519::fixture(&mut rng, NAMESPACE, NUM_VALIDATORS));
    check(secp256r1::fixture(&mut rng, NAMESPACE, NUM_VALIDATORS));
    check(bls12381_multisig::fixture::<MinPk, _>(
        &mut rng,
        NAMESPACE,
        NUM_VALIDATORS,
    ));
    check(bls12381_multisig::fixture::<MinSig, _>(
        &mut rng,
        NAMESPACE,
        NUM_VALIDATORS,
    ));
    check(bls12381_threshold::fixture::<MinPk, _>(
        &mut rng,
        NAMESPACE,
        NUM_VALIDATORS,
    ));
    check(bls12381_threshold::fixture::<MinSig, _>(
        &mut rng,
        NAMESPACE,
        NUM_VALIDATORS,
    ));
    check(
        ml_dsa::fixture::<commonware_cryptography_ml_dsa::MlDsa65, _>(
            &mut rng,
            NAMESPACE,
            NUM_VALIDATORS,
        ),
    );
    check(
        fn_dsa::fixture::<commonware_cryptography_fn_dsa::FnDsa512, _>(
            &mut rng,
            NAMESPACE,
            NUM_VALIDATORS,
        ),
    );
}
