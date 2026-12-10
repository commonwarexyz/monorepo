use super::*;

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
        let max_msg = max_message_size([unsigned_max_payload_size::<Sha256Digest, SFEd>(n), 1024 * 1024]);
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
            let node = spawn_e2e_validator(
                &context,
                &mut oracle,
                pk.clone(),
                fx.schemes[idx].clone(),
                epoch,
                genesis.clone(),
                ChainApp::default(),
                &format!("sf-e2e-{idx}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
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

        // Phase 3: reconnect validator 0. It catches up through certificates that peers hand
        // over at their periodic ticks, and repairs the missing heights using Key::Finalized by
        // height.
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

    let fx_ml = u_ml_dsa::fixture::<commonware_cryptography_ml_dsa::MlDsa65, _>(
        &mut rng,
        SF_MARSHAL_NS,
        NUM_VALIDATORS,
    );
    check(
        fx_ml
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_ml.verifier),
    );

    let fx_fn = u_fn_dsa::fixture::<commonware_cryptography_fn_dsa::FnDsa512, _>(
        &mut rng,
        SF_MARSHAL_NS,
        NUM_VALIDATORS,
    );
    check(
        fx_fn
            .schemes
            .into_iter()
            .map(UnsignedScheme::signed)
            .collect(),
        UnsignedScheme::signed(fx_fn.verifier),
    );
}
