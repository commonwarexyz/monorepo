//! Deterministic tests for trusted checkpoints, bounded identity history, prior participation,
//! identity-based seal remapping, carried-block forgery rejection, and archive eviction.

use super::*;
use crate::multimmit::{
    config::{LeaderSchedule, Parameters},
    marshal::{self, Config as MarshalConfig, OpenError as MarshalOpenError, ordering_commitment},
    mocks::{Ed25519, MockBody},
    scheme::bls12381::{self, Threshold},
    types::{CertificateId, TransactionBlock},
};
use commonware_broadcast::buffered;
use commonware_cryptography::{
    bls12381::primitives::variant::{MinPk, MinSig},
    ed25519,
};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_p2p::simulated;
use commonware_utils::ordered::Set;

fn ordinary_committee<S: Fixture>(
    epoch: u64,
    participants: u32,
    producers: Vec<Participant>,
) -> Committee<S> {
    let mut c = Committee::<S>::builder(epoch, participants)
        .producers(producers)
        .build();
    let genesis = c.config.genesis().clone();
    let params = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<S, D>(NonZeroU64::new(5).unwrap())
        .unwrap();
    configure(
        &mut c,
        Protocol::from_parameters(Arc::new(params), genesis).unwrap(),
    );
    c
}

fn copy_roster<A: Fixture, B: Fixture>(dst: &mut Committee<A>, src: &Committee<B>, count: usize) {
    dst.network_keys = src.network_keys[..count].to_vec();
    dst.identities = src.identities[..count].to_vec();
}

fn close_no_payments<S: Fixture>(c: &Committee<S>) -> Arc<Candidate<D>> {
    let chains = c.codec().chains();
    let genesis = c.config.genesis();
    let block = LeaderBlock::closing::<Sha256>(
        Round::new(c.config.epoch(), View::new(5)),
        genesis.vqc(),
        c.codec().successor.then_some(genesis.vqc()),
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec()).unwrap(),
        c.codec(),
    )
    .unwrap();
    let subject = DigestedLeader::new::<Sha256>(&block);
    let body = VoteBody::for_leader(
        subject,
        vec![Position::new(0); chains],
        vec![Extension::empty(); chains],
        c.codec(),
    )
    .unwrap()
    .with_reports(empty_report(c));
    let votes: Vec<_> = c
        .signers
        .iter()
        .take(c.codec().view_quorum())
        .map(|s| s.sign_vote(body.clone()).unwrap())
        .collect();
    let proof = c
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), block, &votes, &Sequential)
        .unwrap();
    Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
        .unwrap()
        .finish()
        .unwrap()
}

fn select_and_adopt<S: Fixture>(c: &mut Committee<S>) -> Selected<D> {
    let chains = c.codec().chains();
    let genesis = c.config.genesis();
    let proposals = genesis
        .tips()
        .iter()
        .map(|&tip| ChainProposal::new(tip.chain(), Anchor::Tip(tip), vec![], 0).unwrap())
        .collect();
    let block = LeaderBlock::with_predecessor(
        Round::new(c.config.epoch(), View::new(1)),
        genesis.vqc(),
        Some(genesis.vqc()),
        genesis_tip_commitment::<Sha256>(genesis),
        proposals,
        c.codec(),
    )
    .unwrap();
    let subject = DigestedLeader::new::<Sha256>(&block);
    let body = VoteBody::for_leader(
        subject,
        vec![Position::new(0); chains],
        vec![Extension::empty(); chains],
        c.codec(),
    )
    .unwrap();
    let votes: Vec<_> = c
        .signers
        .iter()
        .take(c.codec().view_quorum())
        .map(|s| s.sign_vote(body.clone()).unwrap())
        .collect();
    let proof = c
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), block, &votes, &Sequential)
        .unwrap();
    let selected =
        Selected::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
            .unwrap();
    let active = c.config.clone().adopt(&selected).unwrap();
    configure(c, active);
    selected
}

fn open_and_adopt<S: Fixture>(
    c: &mut Committee<S>,
    sources: &[Option<ChainId>],
    prior: PriorParticipation,
    candidates: &[Arc<Candidate<D>>],
) -> Selected<D> {
    let opening = c
        .config
        .clone()
        .open_successor(sources, prior, candidates, |_| true)
        .unwrap();
    configure(c, opening);
    select_and_adopt(c)
}

struct DepartedPaymentFixture {
    e9: Committee<Next>,
    base_e9_params: Arc<Parameters>,
    shorter: Arc<Candidate<D>>,
    longer: Arc<Candidate<D>>,
    selected_9: Selected<D>,
}

/// Epoch 8 runs a 2-block payment chain (slot 0) and an ordinary chain (slot 1);
/// epoch 9 (FnDsa) drops the payment chain and continues producer 1 on slot 0.
fn departed_payment_fixture() -> DepartedPaymentFixture {
    let mut e8 = Committee::<Old>::builder(8, 6)
        .payments(true)
        .producers(vec![Participant::new(0), Participant::new(1)])
        .chain_limits(vec![
            PathLimits::new(0, 0).with_pipeline_window(4).unwrap(),
            PathLimits::new(2, 1),
        ])
        .build();
    let g8 = e8.config.genesis().clone();
    let p8 = e8
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Old, D>(NonZeroU64::new(5).unwrap())
        .unwrap();
    configure(
        &mut e8,
        Protocol::from_parameters(Arc::new(p8), g8).unwrap(),
    );

    let one = child(&e8, e8.config.genesis().tips()[0], 1);
    let two = child(&e8, one.block_ref::<Sha256>(), 2);
    let close_e8 = |supporters: usize| {
        let block = LeaderBlock::closing::<Sha256>(
            Round::new(e8.config.epoch(), View::new(5)),
            e8.config.genesis().vqc(),
            None,
            TipRecord::at_tips(
                genesis_history::<Sha256>(e8.config.genesis()),
                e8.config.genesis().tips().to_vec(),
            )
            .unwrap(),
            e8.codec(),
        )
        .unwrap();
        let subject = DigestedLeader::new::<Sha256>(&block);
        let votes: Vec<_> = e8
            .signers
            .iter()
            .take(e8.codec().view_quorum())
            .enumerate()
            .map(|(i, s)| {
                let path = [one.clone(), two.clone()];
                let body = VoteBody::for_leader(
                    subject,
                    vec![Position::new(0), Position::new(0)],
                    vec![Extension::empty(), Extension::empty()],
                    e8.codec(),
                )
                .unwrap()
                .with_reports(inherited_report::<Old>(
                    e8.config.genesis().tips()[0],
                    &path[..if i < supporters { 2 } else { 1 }],
                ));
                s.sign_vote(body).unwrap()
            })
            .collect();
        let proof = e8
            .verifier
            .assemble_lqc::<_, Sha256, _>(&mut test_rng(), block, &votes, &Sequential)
            .unwrap();
        Candidate::verify::<Sha256, _>(
            &e8.config,
            &e8.verifier,
            &proof,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap()
        .finish()
        .unwrap()
    };
    let shorter = close_e8(2);
    let longer = close_e8(3);
    assert_eq!((shorter.through(), longer.through()), (1, 2));

    let mut e9 = ordinary_committee::<Next>(9, 6, vec![Participant::new(1)]);
    copy_roster(&mut e9, &e8, 6);
    let base_e9_params = e9.config.parameters().clone();
    let opening_9 = e9
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(1))],
            PriorParticipation::ImmediatePredecessor,
            &[longer.clone(), shorter.clone()],
            |_| true,
        )
        .unwrap();
    assert!(opening_9.candidate(shorter.id()).is_some());
    assert!(opening_9.candidate(longer.id()).is_some());
    configure(&mut e9, opening_9);
    let selected_9 = select_and_adopt(&mut e9);
    DepartedPaymentFixture {
        e9,
        base_e9_params,
        shorter,
        longer,
        selected_9,
    }
}

fn tamper_start_index(cp: &Checkpoint<D>, delta: u64) -> Checkpoint<D> {
    Checkpoint::new_checked(
        cp.namespace().clone(),
        cp.profile(),
        cp.suite_keys(),
        cp.identities().to_vec(),
        cp.predecessor(),
        cp.genesis().clone(),
        cp.start_index() + delta,
        cp.since().to_vec(),
        cp.last_participation().to_vec(),
    )
    .unwrap()
}

#[test]
fn resume_from_trusted_checkpoint_matches_full_replay_and_drops_orphans() {
    let fx = departed_payment_fixture();
    let active_9 = &fx.e9.config;
    assert!(!active_9.opening());
    assert!(active_9.candidate(fx.shorter.id()).is_none());
    assert!(active_9.candidate(fx.longer.id()).is_none());
    assert_eq!(active_9.predecessor(), Some(fx.longer.id()));
    assert_eq!(active_9.start_index(), 2);
    assert_eq!(
        active_9.producer_since(ChainId::new(0)),
        Some(Epoch::new(8))
    );
    assert_eq!(active_9.checkpoint(), Some(fx.selected_9.checkpoint()));

    let cp_9 = Checkpoint::from_active(active_9, &fx.e9.verifier).unwrap();
    let cfg = CheckpointConfig::for_parameters::<ed25519::PublicKey>(&fx.base_e9_params);
    let decoded = Checkpoint::<D>::decode_cfg(cp_9.encode(), &cfg).unwrap();
    assert_eq!(decoded, cp_9);

    let resumed_9 = Protocol::resume(fx.base_e9_params, decoded).unwrap();
    assert_eq!(&resumed_9, active_9);

    let (signers, verifier) = Next::committee(
        &mut TestRng::new(resumed_9.epoch().get()),
        resumed_9.parameters(),
        &fx.e9.network_keys,
    );
    assert!(resumed_9.matches_committee(&verifier));
    assert_eq!(
        ordering_commitment::<Sha256>(&resumed_9, genesis_history::<Sha256>(resumed_9.genesis())),
        ordering_commitment::<Sha256>(active_9, genesis_history::<Sha256>(active_9.genesis())),
    );
    assert_eq!(
        resumed_9
            .authority_binding::<Sha256, _>(&signers[0])
            .unwrap(),
        active_9
            .authority_binding::<Sha256, _>(&fx.e9.signers[0])
            .unwrap(),
    );

    // Resumed epoch 9 closes into epoch 10 with no epoch 8 proofs.
    let resumed_committee = Committee::<Next> {
        config: resumed_9,
        identities: fx.e9.identities.clone(),
        network_keys: fx.e9.network_keys.clone(),
        signers,
        verifier,
    };
    let closing_9 = close_no_payments(&resumed_committee);
    assert_eq!(closing_9.through(), 2);
    let mut e10 = ordinary_committee::<Old>(10, 6, vec![Participant::new(1)]);
    copy_roster(&mut e10, &fx.e9, 6);
    let selected_10 = open_and_adopt(
        &mut e10,
        &[Some(ChainId::new(0))],
        PriorParticipation::ImmediatePredecessor,
        &[closing_9],
    );
    assert_eq!(e10.config.start_index(), 2);
    assert_eq!(
        e10.config.producer_since(ChainId::new(0)),
        Some(Epoch::new(8))
    );
    assert_eq!(selected_10.checkpoint().since(), &[Epoch::new(8)]);
}

#[test]
fn marshal_and_authority_bind_checkpoint_on_restart() {
    deterministic::Runner::default().start(|context| async move {
        let fx = departed_payment_fixture();
        let cp_9 = Checkpoint::from_active(&fx.e9.config, &fx.e9.verifier).unwrap();
        let resumed_9 = Protocol::resume(fx.base_e9_params.clone(), cp_9.clone()).unwrap();
        let tampered_9 = Protocol::resume(fx.base_e9_params, tamper_start_index(&cp_9, 1)).unwrap();
        let (resumed_signers, _) = Next::committee(
            &mut TestRng::new(resumed_9.epoch().get()),
            resumed_9.parameters(),
            &fx.e9.network_keys,
        );

        seal::bind::<_, Sha256, _>(
            context.child("auth_full"),
            "auth_cp",
            &fx.e9.config,
            &fx.e9.signers[0],
        )
        .await
        .unwrap();
        seal::bind::<_, Sha256, _>(
            context.child("auth_resume"),
            "auth_cp",
            &resumed_9,
            &resumed_signers[0],
        )
        .await
        .unwrap();
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("auth_tampered"),
                "auth_cp",
                &tampered_9,
                &resumed_signers[0],
            )
            .await,
            Err(crate::multimmit::OpenError::InvalidArtifact)
        ));

        let (_network, oracle) = simulated::Network::<_, ed25519::PublicKey>::new(
            context.child("net"),
            simulated::Config {
                max_size: 1 << 20,
                max_peers_per_set: NZUsize!(8),
                disconnect_on_block: false,
                tracked_peer_sets: NZUsize!(4),
            },
        );
        let (_broadcast, buffer) = buffered::Engine::<
            _,
            ed25519::PublicKey,
            TransactionBlock<Sha256, MockBody>,
            _,
            _,
            _,
        >::new(
            context.child("broadcast"),
            buffered::Config {
                name: fx.e9.identities[0].clone(),
                mailbox_size: NZUsize!(8),
                deque_size: 4,
                priority: false,
                codec_config: (),
                peer_provider: oracle.manager(),
                blocker: oracle.control(fx.e9.identities[0].clone()),
                strategy: Sequential,
            },
        );
        let cache = CacheRef::new(paged::page_size(4096), NZUsize!(8));
        let open_marshal = |label: &'static str, proto: Protocol<D>| {
            let ctx = context.child(label);
            let buf = buffer.clone();
            let page_cache = cache.clone();
            async move {
                marshal::open::<_, Sha256, Next, MockBody, ed25519::PublicKey>(
                    ctx,
                    MarshalConfig::new(&proto, "marshal_cp".to_string(), page_cache, ()),
                    buf,
                )
                .await
            }
        };
        drop(open_marshal("m_full", fx.e9.config.clone()).await.unwrap());
        drop(open_marshal("m_resumed", resumed_9).await.unwrap());
        assert!(matches!(
            open_marshal("m_tampered", tampered_9).await,
            Err(MarshalOpenError::Ordering)
        ));
    });
}

#[test]
fn checkpoint_codec_rejects_bad_version_truncation_trailing_and_bounds() {
    let c = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
    let cp = Checkpoint::from_active(&c.config, &c.verifier).unwrap();
    let cfg = CheckpointConfig::for_parameters::<ed25519::PublicKey>(c.config.parameters());
    let raw = cp.encode();
    assert_eq!(Checkpoint::<D>::decode_cfg(raw.clone(), &cfg).unwrap(), cp);

    for bad_version in [0u8, 2u8, 255u8] {
        let mut bytes = raw.to_vec();
        bytes[0] = bad_version;
        assert!(Checkpoint::<D>::decode_cfg(Bytes::from(bytes), &cfg).is_err());
    }
    assert!(Checkpoint::<D>::decode_cfg(raw.slice(..raw.len() - 1), &cfg).is_err());
    let mut trailing = raw.to_vec();
    trailing.push(0);
    assert!(Checkpoint::<D>::decode_cfg(Bytes::from(trailing), &cfg).is_err());

    let small_ns = CheckpointConfig {
        max_namespace_bytes: c.config.namespace().len().saturating_sub(1),
        ..cfg
    };
    assert!(Checkpoint::<D>::decode_cfg(raw.clone(), &small_ns).is_err());
    let small_id = CheckpointConfig {
        max_identity_bytes: 1,
        ..cfg
    };
    assert!(Checkpoint::<D>::decode_cfg(raw, &small_id).is_err());
}

#[test]
fn checkpoint_validation_rejects_malformed_and_overflowing_fields() {
    let c = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
    let cp = Checkpoint::from_active(&c.config, &c.verifier).unwrap();
    let check = |ids, pred, genesis, start, since, prior| {
        Checkpoint::new_checked(
            cp.namespace().clone(),
            cp.profile(),
            cp.suite_keys(),
            ids,
            pred,
            genesis,
            start,
            since,
            prior,
        )
    };

    let mut dup_ids = cp.identities().to_vec();
    dup_ids[1] = dup_ids[0].clone();
    assert_eq!(
        check(
            dup_ids,
            None,
            cp.genesis().clone(),
            0,
            cp.since().to_vec(),
            cp.last_participation().to_vec()
        ),
        Err(Error::Configuration)
    );
    assert_eq!(
        check(
            cp.identities().to_vec(),
            None,
            cp.genesis().clone(),
            1,
            cp.since().to_vec(),
            cp.last_participation().to_vec()
        ),
        Err(Error::Configuration)
    );
    assert_eq!(
        check(
            cp.identities().to_vec(),
            None,
            cp.genesis().clone(),
            0,
            vec![Epoch::new(7), Epoch::new(8)],
            cp.last_participation().to_vec()
        ),
        Err(Error::Configuration)
    );
    assert_eq!(
        check(
            cp.identities().to_vec(),
            None,
            cp.genesis().clone(),
            0,
            cp.since().to_vec(),
            vec![Some(Epoch::new(7)), None, None, None, None, None]
        ),
        Err(Error::Configuration)
    );

    let pred = CertificateId::new(digest(b"pred", 1));
    let overflow_genesis = c.config.genesis().inherit(
        pred,
        vec![
            BlockRef::new(ChainId::new(0), Height::new(u64::MAX), digest(b"t0", 1)),
            BlockRef::new(ChainId::new(1), Height::new(1), digest(b"t1", 1)),
        ],
    );
    assert_eq!(
        check(
            cp.identities().to_vec(),
            Some(pred),
            overflow_genesis,
            u64::MAX,
            vec![Epoch::new(7); 2],
            vec![None; 6]
        ),
        Err(Error::Overflow)
    );

    let succ_genesis = c.config.genesis().inherit(
        pred,
        vec![
            BlockRef::new(ChainId::new(0), Height::new(3), digest(b"t0", 2)),
            BlockRef::new(ChainId::new(1), Height::new(2), digest(b"t1", 2)),
        ],
    );
    // sum(3 + 2) > start_index(4), non-zero tip with since == epoch, and prior >= epoch.
    assert_eq!(
        check(
            cp.identities().to_vec(),
            Some(pred),
            succ_genesis.clone(),
            4,
            vec![Epoch::new(7); 2],
            vec![None; 6]
        ),
        Err(Error::Configuration)
    );
    assert_eq!(
        check(
            cp.identities().to_vec(),
            Some(pred),
            succ_genesis.clone(),
            5,
            vec![Epoch::new(8), Epoch::new(7)],
            vec![None; 6]
        ),
        Err(Error::Configuration)
    );
    assert_eq!(
        check(
            cp.identities().to_vec(),
            Some(pred),
            succ_genesis,
            5,
            vec![Epoch::new(7); 2],
            vec![Some(Epoch::new(8)), None, None, None, None, None]
        ),
        Err(Error::Configuration)
    );
}

#[test]
fn resume_rejects_mismatched_parameters_and_suite_confusion() {
    let c = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
    let cp = Checkpoint::from_active(&c.config, &c.verifier).unwrap();

    let wrong_ns = Parameters::new(
        Epoch::new(8),
        b"_DIFFERENT_NAMESPACE",
        6,
        vec![Participant::new(0), Participant::new(1)],
        PathLimits::new(2, 1),
    )
    .unwrap();
    assert_eq!(
        Protocol::resume(Arc::new(wrong_ns), cp.clone()),
        Err(Error::Configuration)
    );

    let alt_leaders = LeaderSchedule::from_order(
        [5, 4, 3, 2, 1, 0]
            .into_iter()
            .map(Participant::new)
            .collect(),
        6,
    )
    .unwrap();
    let wrong_leaders = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_leaders(alt_leaders)
        .unwrap();
    assert_eq!(
        Protocol::resume(Arc::new(wrong_leaders), cp.clone()),
        Err(Error::Configuration)
    );

    let wrong_payments = c.config.parameters().as_ref().clone().with_payments(true);
    assert_eq!(
        Protocol::resume(Arc::new(wrong_payments), cp.clone()),
        Err(Error::Configuration)
    );

    let resumed = Protocol::resume(c.config.parameters().clone(), cp).unwrap();
    assert!(resumed.matches_committee(&c.verifier));

    let (_, other_keys) = Old::committee(
        &mut TestRng::new(999),
        resumed.parameters(),
        &c.network_keys,
    );
    assert!(!resumed.matches_committee(&other_keys));

    // Distinct suite IDs across BLS roles/variants, Ed25519, and FN-DSA parameter sets.
    let ids = Set::try_from(c.identities.clone()).unwrap();
    let thresh = bls12381::Scheme::<ed25519::PublicKey, MinPk, Threshold>::deal(
        &mut TestRng::new(8),
        resumed.parameters(),
        &ids,
    )
    .unwrap();
    assert!(!resumed.matches_committee(&thresh.verifier));
    let cert_verifier =
        bls12381::Scheme::<ed25519::PublicKey, MinPk, Threshold>::certificate_verifier(
            resumed.parameters(),
            thresh.roster.clone(),
            *thresh.da.public(),
            *thresh.nullification.public(),
        )
        .unwrap();
    assert_eq!(
        thresh.signers[0].suite_keys_commitment(),
        thresh.verifier.suite_keys_commitment()
    );
    assert_eq!(
        thresh.verifier.suite_keys_commitment(),
        cert_verifier.suite_keys_commitment()
    );

    let minsig = bls12381::Scheme::<ed25519::PublicKey, MinSig, Aggregate>::deal(
        &mut TestRng::new(8),
        resumed.parameters(),
        &ids,
    )
    .unwrap();
    assert!(!resumed.matches_committee(&minsig.verifier));

    let ed_verifier =
        crate::multimmit::scheme::ed25519::Scheme::verifier(resumed.parameters(), ids).unwrap();
    assert!(!resumed.matches_committee(&ed_verifier));

    let f512 = ordinary_committee::<FnDsa<FnDsa512>>(12, 6, vec![Participant::new(0)]);
    let mut f1024 = ordinary_committee::<FnDsa<FnDsa1024>>(12, 6, vec![Participant::new(0)]);
    copy_roster(&mut f1024, &f512, 6);
    let f1024_cfg = f1024.config.clone();
    configure(&mut f1024, f1024_cfg);
    assert_ne!(
        f512.verifier.suite_keys_commitment(),
        f1024.verifier.suite_keys_commitment()
    );
    assert!(
        !Checkpoint::from_active(&f512.config, &f512.verifier)
            .unwrap()
            .matches_scheme(&f1024.verifier)
    );

    let ed = ordinary_committee::<Ed25519>(13, 6, vec![Participant::new(0)]);
    let cp_ed = Checkpoint::from_active(&ed.config, &ed.verifier).unwrap();
    assert!(cp_ed.matches_scheme(&ed.verifier));
    assert!(!cp_ed.matches_scheme(&c.verifier));
}

#[test]
fn prior_participation_fails_closed_on_missing_or_wrong_declarations() {
    let e8 = ordinary_committee::<Old>(8, 7, vec![Participant::new(0)]);
    let end8 = close_no_payments(&e8);
    let mut e9 = ordinary_committee::<Old>(9, 6, vec![Participant::new(0)]);
    copy_roster(&mut e9, &e8, 6);

    // Immediate predecessor members cannot be declared fresh or older.
    for bad_prior in [
        PriorParticipation::fresh(6),
        PriorParticipation::Explicit(vec![Some(Epoch::new(7)); 6]),
    ] {
        let open = e9
            .config
            .clone()
            .open_successor(
                &[Some(ChainId::new(0))],
                bad_prior,
                std::slice::from_ref(&end8),
                |_| true,
            )
            .unwrap();
        let mut bad = e9.clone();
        configure(&mut bad, open);
        assert!(!bad.config.matches_committee(&bad.verifier));
    }

    open_and_adopt(
        &mut e9,
        &[Some(ChainId::new(0))],
        PriorParticipation::ImmediatePredecessor,
        &[end8],
    );
    let end9 = close_no_payments(&e9);

    // Participant 6 was absent in epoch 9 and returns in epoch 10.
    let mut e10 = ordinary_committee::<Old>(10, 7, vec![Participant::new(0)]);
    copy_roster(&mut e10, &e8, 7);

    let missing = e10
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&end9),
            |_| true,
        )
        .unwrap();
    let mut test_e10 = e10.clone();
    configure(&mut test_e10, missing);
    assert!(!test_e10.config.matches_committee(&test_e10.verifier));

    // Wrong explicit length, future epoch, or >= predecessor override are rejected.
    for bad in [
        PriorParticipation::Explicit(vec![Some(Epoch::new(9)); 6]),
        PriorParticipation::Explicit(vec![
            Some(Epoch::new(9)),
            Some(Epoch::new(9)),
            Some(Epoch::new(9)),
            Some(Epoch::new(9)),
            Some(Epoch::new(9)),
            Some(Epoch::new(9)),
            Some(Epoch::new(10)),
        ]),
    ] {
        assert_eq!(
            e10.config.clone().open_successor(
                &[Some(ChainId::new(0))],
                bad,
                std::slice::from_ref(&end9),
                |_| true
            ),
            Err(Error::Configuration)
        );
    }
    assert_eq!(
        PriorParticipation::with_returning(
            7,
            Epoch::new(9),
            [(Participant::new(6), Some(Epoch::new(9)))]
        ),
        Err(Error::Configuration)
    );

    let returning = PriorParticipation::with_returning(
        7,
        Epoch::new(9),
        [(Participant::new(6), Some(Epoch::new(8)))],
    )
    .unwrap();
    let selected10 = open_and_adopt(&mut e10, &[Some(ChainId::new(0))], returning, &[end9]);
    assert_eq!(
        selected10
            .checkpoint()
            .prior_participation(Participant::new(6)),
        Some(Some(Epoch::new(8)))
    );
}

#[test]
fn sealed_choices_remap_by_stable_identity_across_absence_and_slot_changes() {
    let e8 = ordinary_committee::<Old>(8, 7, vec![Participant::new(0), Participant::new(1)]);
    let end8 = close_no_payments(&e8);
    let p0_block = e8.transaction_header(ChainId::new(0), digest(b"p0_retained", 1));
    let p1_block = e8.transaction_header(ChainId::new(1), digest(b"p1_retained", 1));

    // Epoch 9: voter 6 absent; P0 and P1 swap slots.
    let mut e9 = ordinary_committee::<Old>(9, 6, vec![Participant::new(1), Participant::new(0)]);
    copy_roster(&mut e9, &e8, 6);
    open_and_adopt(
        &mut e9,
        &[Some(ChainId::new(1)), Some(ChainId::new(0))],
        PriorParticipation::ImmediatePredecessor,
        &[end8],
    );
    let end9 = close_no_payments(&e9);

    // Epoch 10: voter 6 returns; P2 starts fresh on slot 0, P0 continues on slot 1.
    let mut e10 = ordinary_committee::<Old>(10, 7, vec![Participant::new(2), Participant::new(0)]);
    copy_roster(&mut e10, &e8, 7);
    let returning = PriorParticipation::with_returning(
        7,
        Epoch::new(9),
        [(Participant::new(6), Some(Epoch::new(8)))],
    )
    .unwrap();
    open_and_adopt(&mut e10, &[None, Some(ChainId::new(1))], returning, &[end9]);
    assert_eq!(
        e10.config.producer_since(ChainId::new(0)),
        Some(Epoch::new(10))
    );
    assert_eq!(
        e10.config.producer_since(ChainId::new(1)),
        Some(Epoch::new(8))
    );

    let producers8 = vec![
        Bytes::copy_from_slice(e8.identities[0].as_ref()),
        Bytes::copy_from_slice(e8.identities[1].as_ref()),
    ];
    let seal8 = Sealed {
        epoch: Epoch::new(8),
        signer: Bytes::copy_from_slice(e8.identities[6].as_ref()),
        producers: producers8.clone(),
        choices: BTreeMap::from([
            (
                (ChainId::new(0), Height::new(1)),
                p0_block.digest::<Sha256>(),
            ),
            (
                (ChainId::new(1), Height::new(1)),
                p1_block.digest::<Sha256>(),
            ),
        ]),
        produced: BTreeMap::new(),
        signed: BTreeMap::new(),
    };

    assert_eq!(
        e10.config
            .source_chain_for(&e10.verifier, ChainId::new(1), Epoch::new(8), &producers8)
            .unwrap(),
        Some(ChainId::new(0))
    );
    assert_eq!(
        e10.config
            .source_chain_for(&e10.verifier, ChainId::new(0), Epoch::new(8), &producers8)
            .unwrap(),
        None
    );

    // Missing expected continuous producer or duplicate entry fails closed.
    for bad_producers in [
        vec![producers8[1].clone()],
        vec![producers8[0].clone(), producers8[0].clone()],
    ] {
        assert_eq!(
            e10.config.source_chain_for(
                &e10.verifier,
                ChainId::new(1),
                Epoch::new(8),
                &bad_producers
            ),
            Err(Error::Configuration)
        );
        let mut bad_seal = seal8.clone();
        bad_seal.producers = bad_producers;
        assert_eq!(
            e10.config.clone().import(&bad_seal),
            Err(Error::Configuration)
        );
    }

    let locked = e10.config.clone().import(&seal8).unwrap();
    let profile = Profile::new::<Old>(
        locked,
        Role::Validator(Participant::new(6)),
        Tuning::default(),
    )
    .unwrap();
    let state = ChainState::<Old, D>::new(&profile);
    let good_p0 = p0_block.carry(Epoch::new(10), ChainId::new(1)).unwrap();
    assert!(state.permits_vote::<Sha256>(&good_p0));
    assert!(!state.permits_vote::<Sha256>(&good_p0.context().header(digest(b"p0_conflict", 1))));
    assert!(
        state.permits_vote::<Sha256>(
            &e10.transaction_header(ChainId::new(0), digest(b"p2_fresh", 1))
        )
    );
}

struct CarriedChainFixture {
    e8: Committee<Old>,
    e10: Committee<Old>,
    orig_p0: Header,
    signed_p0: Bytes,
    orig_p1: Header,
    signed_p1: Bytes,
    archive: Epochs<Sha256>,
}

/// Epoch 8 has P0 (slot 0) and P1 (slot 1); epoch 9 drops P1; epoch 10 has P0 (since=8) and P1 (since=10).
fn carried_chain_fixture() -> CarriedChainFixture {
    let e8 = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
    let end8 = close_no_payments(&e8);
    let orig_p0 = e8.transaction_header(ChainId::new(0), digest(b"orig_p0", 1));
    let signed_p0 = e8.signers[0]
        .sign_transaction_block(orig_p0.clone())
        .unwrap()
        .encode();
    let orig_p1 = e8.transaction_header(ChainId::new(1), digest(b"orig_p1", 1));
    let signed_p1 = e8.signers[1]
        .sign_transaction_block(orig_p1.clone())
        .unwrap()
        .encode();

    let mut e9 = ordinary_committee::<Next>(9, 6, vec![Participant::new(0)]);
    copy_roster(&mut e9, &e8, 6);
    open_and_adopt(
        &mut e9,
        &[Some(ChainId::new(0))],
        PriorParticipation::ImmediatePredecessor,
        &[end8],
    );
    let end9 = close_no_payments(&e9);

    let mut e10 = ordinary_committee::<Old>(10, 6, vec![Participant::new(0), Participant::new(1)]);
    copy_roster(&mut e10, &e8, 6);
    open_and_adopt(
        &mut e10,
        &[Some(ChainId::new(0)), None],
        PriorParticipation::ImmediatePredecessor,
        &[end9],
    );

    let cp10 = Checkpoint::from_active(&e10.config, &e10.verifier).unwrap();
    let resumed10 = Protocol::resume(e10.config.parameters().clone(), cp10).unwrap();
    let (_, verifier10) = Old::committee(
        &mut TestRng::new(10),
        resumed10.parameters(),
        &e10.network_keys,
    );
    let mut archive = Epochs::<Sha256>::default();
    archive
        .register(e8.config.clone(), e8.verifier.clone())
        .unwrap();
    archive.register(resumed10, verifier10).unwrap();
    CarriedChainFixture {
        e8,
        e10,
        orig_p0,
        signed_p0,
        orig_p1,
        signed_p1,
        archive,
    }
}

#[test]
fn carried_block_rejects_pre_since_and_hostile_slot_forgery() {
    let fx = carried_chain_fixture();
    let mut rng = test_rng();

    // Valid carried block on continuous P0 chain passes scheme and custody.
    let carried_p0 = fx.orig_p0.carry(Epoch::new(10), ChainId::new(0)).unwrap();
    assert!(fx.e10.signers[0].sign_da_vote(carried_p0.clone()).is_ok());
    assert_eq!(
        fx.archive
            .verify_carried(&carried_p0, fx.signed_p0.clone(), &mut rng, &Sequential),
        Ok(())
    );

    // Pre-since forgery on P1 (since = 10) fails both scheme and custody.
    let pre_since = fx.orig_p1.carry(Epoch::new(10), ChainId::new(1)).unwrap();
    assert!(fx.e10.signers[1].sign_da_vote(pre_since.clone()).is_err());
    assert_eq!(
        fx.archive
            .verify_carried(&pre_since, fx.signed_p1.clone(), &mut rng, &Sequential),
        Err(Error::Proof)
    );

    // Hostile slot: valid P1 envelope from (epoch 8, slot 1) wrapped onto P0's active slot 0.
    let hostile_slot = fx.orig_p1.carry(Epoch::new(10), ChainId::new(0)).unwrap();
    assert_eq!(
        fx.archive
            .verify_carried(&hostile_slot, fx.signed_p1.clone(), &mut rng, &Sequential),
        Err(Error::Proof)
    );
    assert_eq!(
        fx.archive
            .verify_carried(&carried_p0, fx.signed_p1, &mut rng, &Sequential),
        Err(Error::Proof)
    );
}

#[test]
fn epochs_retire_returns_retryable_missing_and_reregister_recovers() {
    let mut fx = carried_chain_fixture();
    let mut rng = test_rng();
    let carried_p0 = fx.orig_p0.carry(Epoch::new(10), ChainId::new(0)).unwrap();

    assert!(fx.archive.retire(Epoch::new(8)));
    assert!(!fx.archive.retire(Epoch::new(8)));
    assert_eq!(
        fx.archive
            .verify_carried(&carried_p0, fx.signed_p0.clone(), &mut rng, &Sequential),
        Err(Error::Missing)
    );
    assert_eq!(
        fx.archive
            .ordinary(fx.signed_p0.clone(), &mut rng, &Sequential),
        Err(Error::Missing)
    );

    let cp8 = Checkpoint::from_active(&fx.e8.config, &fx.e8.verifier).unwrap();
    let resumed8 = Protocol::resume(fx.e8.config.parameters().clone(), cp8).unwrap();
    fx.archive
        .register(resumed8, fx.e8.verifier.clone())
        .unwrap();
    assert_eq!(
        fx.archive
            .verify_carried(&carried_p0, fx.signed_p0, &mut rng, &Sequential),
        Ok(())
    );
}
