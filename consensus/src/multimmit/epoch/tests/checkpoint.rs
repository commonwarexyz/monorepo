//! Deterministic tests for trusted checkpoints, bounded identity history, prior participation,
//! identity-based seal remapping, carried-block forgery rejection, and archive eviction.

use super::*;
use crate::multimmit::{
    config::{LeaderSchedule, Parameters},
    marshal::{self, Config as MarshalConfig, OpenError as MarshalOpenError, ordering_commitment},
    mocks::{FnDsa, MockBody},
    types::{CertificateId, TransactionBlock},
};
use commonware_broadcast::buffered;
use commonware_codec::{EncodeSize as _, Error as CodecError};
use commonware_cryptography::ed25519;
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_p2p::simulated;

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

fn select_and_adopt<S: Fixture>(c: &mut Committee<S>) -> Selected<D> {
    let proof = quorum(c, leader(c, 1), &[]);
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
    e8: Committee<Old>,
    e9: Committee<Next>,
    base_e9_params: Arc<Parameters>,
    shorter: Arc<Candidate<D>>,
    longer: Arc<Candidate<D>>,
    selected_9: Selected<D>,
}

/// Epoch 8 runs a 2-block payment chain on slot 0 and an ordinary chain on slot 1. Epoch 9
/// switches to the `Next` suite, drops the payment chain, continues producer 1 on slot 0, and
/// adopts the longer candidate.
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

    let shorter = close(&e8, 2);
    let longer = close(&e8, 3);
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
        e8,
        e9,
        base_e9_params,
        shorter,
        longer,
        selected_9,
    }
}

/// Returns `cp` with its start index raised by `delta`.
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

/// Resuming epoch 9 from its checkpoint yields the same protocol, Marshal ordering commitment,
/// and authority binding as adoption, without orphan candidates. The resumed epoch then closes
/// into epoch 10.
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

    // The checkpoint survives a codec round trip and resumes to the adopted protocol.
    let cp_9 = Checkpoint::from_active(active_9, &fx.e9.verifier).unwrap();
    let cfg = CheckpointConfig::for_parameters::<ed25519::PublicKey>(&fx.base_e9_params);
    let decoded = Checkpoint::<D>::decode_cfg(cp_9.encode(), &cfg).unwrap();
    assert_eq!(decoded, cp_9);

    let resumed_9 = Protocol::resume(fx.base_e9_params, decoded).unwrap();
    assert_eq!(&resumed_9, active_9);

    // Keys rebuilt for the resumed epoch match its committee, ordering commitment, and
    // authority binding.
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
    let closing_9 = close_empty_ordinary(&resumed_committee);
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

/// After a restart, the authority record and Marshal accept a resumed epoch 9 and reject one
/// whose checkpoint has a tampered start index.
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

        // Bind the authority from the full adoption, then rebind it from the resumed and the
        // tampered checkpoints.
        let export = seal::<_, Sha256, _>(
            context.child("prior"),
            SealConfig {
                prefix: "prior",
                protocol: &fx.e8.config,
                scheme: &fx.e8.signers[0],
                tuning: Tuning::default(),
                page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(8)),
                max_choices: NZUsize!(4),
                max_bytes: NZUsize!(65536),
            },
            &fx.longer,
        )
        .await
        .unwrap();
        let limits = bind_limits(&fx.e9.config, &fx.e9.signers[0]);
        seal::bind::<_, Sha256, _>(
            context.child("auth_full"),
            "auth_cp",
            fx.e9.config.clone().import(&export).unwrap(),
            &fx.e9.signers[0],
            limits,
        )
        .await
        .unwrap();
        seal::bind::<_, Sha256, _>(
            context.child("auth_resume"),
            "auth_cp",
            resumed_9.clone(),
            &resumed_signers[0],
            limits,
        )
        .await
        .unwrap();
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("auth_tampered"),
                "auth_cp",
                tampered_9.clone(),
                &resumed_signers[0],
                limits,
            )
            .await,
            Err(crate::multimmit::OpenError::InvalidArtifact)
        ));

        // Marshal opens for the full and resumed protocols and rejects the tampered ordering.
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

        // Until a predecessor is selected there is no order to resume.
        let opening_9 = ordinary_committee::<Next>(9, 6, vec![Participant::new(1)])
            .config
            .open_successor(
                &[Some(ChainId::new(1))],
                PriorParticipation::ImmediatePredecessor,
                std::slice::from_ref(&fx.longer),
                |_| true,
            )
            .unwrap();
        assert!(matches!(
            open_marshal("m_opening", opening_9).await,
            Err(MarshalOpenError::Epoch)
        ));
    });
}

/// Checkpoint decoding rejects unknown versions, truncation, trailing bytes, and fields over the
/// configured bounds.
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

/// Checkpoint validation rejects inconsistent root and successor fields and inherited heights
/// that overflow.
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

    // A root checkpoint rejects duplicate identities, a nonzero start index, `since` before
    // the epoch, and prior participation.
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

    // A successor rejects inherited heights whose sum overflows.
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

    // Inherited heights 3 + 2 exceed start index 4, a nonzero tip cannot have `since` equal to
    // the epoch, and prior participation must precede the epoch.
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

/// `Protocol::resume` rejects parameters that differ from the checkpoint, and a checkpoint
/// matches no scheme with other keys or another suite.
#[test]
fn resume_rejects_mismatched_parameters_and_suite_confusion() {
    let c = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
    let cp = Checkpoint::from_active(&c.config, &c.verifier).unwrap();

    // A different namespace, leader schedule, or payment setting fails to resume.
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

    let wrong_payments = Parameters::new(
        c.config.epoch(),
        c.config.parameters().namespace(),
        6,
        vec![Participant::new(0), Participant::new(1)],
        PathLimits::new(2, 1),
    )
    .unwrap()
    .with_payments(true)
    .unwrap()
    .with_closing_view::<Old, D>(NonZeroU64::new(5).unwrap())
    .unwrap();
    assert_eq!(
        Protocol::resume(Arc::new(wrong_payments), cp.clone()),
        Err(Error::Configuration)
    );

    // The resumed protocol matches only the original keys.
    let resumed = Protocol::resume(c.config.parameters().clone(), cp).unwrap();
    assert!(resumed.matches_committee(&c.verifier));

    let (_, other_keys) = Old::committee(
        &mut TestRng::new(999),
        resumed.parameters(),
        &c.network_keys,
    );
    assert!(!resumed.matches_committee(&other_keys));

    // FN-DSA 512 and 1024 committees over the same roster commit to different suites and keys.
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
}

/// Successor opening fails closed when prior participation is missing or misdeclared, and the
/// checkpoint records a returning member's earlier epoch.
#[test]
fn prior_participation_fails_closed_on_missing_or_wrong_declarations() {
    let e8 = ordinary_committee::<Old>(8, 7, vec![Participant::new(0)]);
    let end8 = close_empty_ordinary(&e8);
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
    let end9 = close_empty_ordinary(&e9);

    // Participant 6 was absent in epoch 9 and returns in epoch 10, so `ImmediatePredecessor`
    // does not match the committee.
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

    // An explicit list of the wrong length or with a future epoch, and an override at or after
    // the predecessor, are rejected.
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

    // Declaring participant 6 as returning from epoch 8 succeeds, and the checkpoint records it.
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

/// Sealed choices follow their producer's stable identity across a validator's absence and
/// producer slot changes.
#[test]
fn sealed_choices_remap_by_stable_identity_across_absence_and_slot_changes() {
    let e8 = ordinary_committee::<Old>(8, 7, vec![Participant::new(0), Participant::new(1)]);
    let end8 = close_empty_ordinary(&e8);
    let p0_block = e8.transaction_header(ChainId::new(0), digest(b"p0_retained", 1));
    let p1_block = e8.transaction_header(ChainId::new(1), digest(b"p1_retained", 1));

    // In epoch 9, voter 6 is absent and P0 and P1 swap slots.
    let mut e9 = ordinary_committee::<Old>(9, 6, vec![Participant::new(1), Participant::new(0)]);
    copy_roster(&mut e9, &e8, 6);
    open_and_adopt(
        &mut e9,
        &[Some(ChainId::new(1)), Some(ChainId::new(0))],
        PriorParticipation::ImmediatePredecessor,
        &[end8],
    );
    let end9 = close_empty_ordinary(&e9);

    // In epoch 10, voter 6 returns, P2 starts fresh on slot 0, and P0 continues on slot 1.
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

    // Voter 6 sealed DA choices for P0 and P1 at height 1 in epoch 8.
    let producers8 = vec![
        Bytes::copy_from_slice(e8.identities[0].as_ref()),
        Bytes::copy_from_slice(e8.identities[1].as_ref()),
    ];
    let seal8 = Sealed {
        producers: producers8.clone(),
        transfer: seal::Transfer {
            epoch: Epoch::new(8),
            signer: Bytes::copy_from_slice(e8.identities[6].as_ref()),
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
        },
    };

    // A producer roster that lacks the continuing producer or repeats an entry fails closed.
    for bad_producers in [
        vec![producers8[1].clone()],
        vec![producers8[0].clone(), producers8[0].clone()],
    ] {
        let mut bad_seal = seal8.clone();
        bad_seal.producers = bad_producers;
        assert_eq!(
            e10.config.clone().import(&bad_seal),
            Err(Error::Configuration)
        );
    }

    // The import moves P0's lock to slot 1. P1 does not produce in epoch 10, so the fresh P2
    // chain on slot 0 stays unlocked.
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

/// Peers serve closing certificates, so a changed one must not decide where an epoch ends.
#[test]
fn a_changed_closing_certificate_is_rejected() {
    let c = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
    let reports = vec![empty_report(&c); c.codec().view_quorum()];
    let proof = quorum(&c, leader(&c, 5), &reports);
    let bytes = proof.encode().to_vec();
    let decode = |bytes: Vec<u8>| Lqc::<Old, D>::decode_cfg(Bytes::from(bytes), &c.codec());
    let verify = |bytes| {
        let proof = decode(bytes).unwrap();
        Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
            .map(|_| ())
    };
    assert_eq!(verify(bytes.clone()), Ok(()));
    let mut forged = bytes.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(verify(forged), Err(Error::Proof));

    // A closing vote extends nothing. The tally starts with one empty extension per chain.
    let at = proof.leader().encode_size() + 1;
    assert_eq!(bytes[at - 1..=at], [1, 0]);
    let mut extended = bytes;
    extended.splice(at..=at, std::iter::once(1).chain([7; 32]));
    assert!(matches!(
        decode(extended),
        Err(CodecError::Wrapped("Tally", _))
    ));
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

/// Epoch 8 has P0 on slot 0 and P1 on slot 1, and epoch 9 drops P1. In epoch 10, P0 continues
/// with `since` 8 and P1 returns with `since` 10.
fn carried_chain_fixture() -> CarriedChainFixture {
    let e8 = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
    let end8 = close_empty_ordinary(&e8);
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
    let end9 = close_empty_ordinary(&e9);

    let mut e10 = ordinary_committee::<Old>(10, 6, vec![Participant::new(0), Participant::new(1)]);
    copy_roster(&mut e10, &e8, 6);
    open_and_adopt(
        &mut e10,
        &[Some(ChainId::new(0)), None],
        PriorParticipation::ImmediatePredecessor,
        &[end9],
    );

    // The archive holds epoch 8 and a resumed epoch 10, without epoch 9.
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

/// A carried block verifies only on its producer's continuous chain. Carrying a block from
/// before the chain's `since` or onto another producer's slot fails.
#[test]
fn carried_block_rejects_pre_since_and_hostile_slot_forgery() {
    let fx = carried_chain_fixture();
    let mut rng = test_rng();

    // A carried block on P0's continuous chain passes the scheme and custody checks.
    let carried_p0 = fx.orig_p0.carry(Epoch::new(10), ChainId::new(0)).unwrap();
    assert!(fx.e10.signers[0].sign_da_vote(carried_p0.clone()).is_ok());
    assert_eq!(
        fx.archive
            .verify_carried(&carried_p0, fx.signed_p0.clone(), &mut rng, &Sequential),
        Ok(())
    );

    // A carried P1 block from before its `since` of 10 fails both checks.
    let pre_since = fx.orig_p1.carry(Epoch::new(10), ChainId::new(1)).unwrap();
    assert!(fx.e10.signers[1].sign_da_vote(pre_since.clone()).is_err());
    assert_eq!(
        fx.archive
            .verify_carried(&pre_since, fx.signed_p1.clone(), &mut rng, &Sequential),
        Err(Error::Proof)
    );

    // A valid P1 envelope from epoch 8 slot 1 fails custody when carried onto P0's slot 0 or
    // paired with P0's carried header.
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

/// Retiring an epoch makes its envelopes fail with the retryable `Error::Missing`, and
/// registering it again from a checkpoint restores verification.
#[test]
fn epochs_retire_returns_retryable_missing_and_reregister_recovers() {
    let mut fx = carried_chain_fixture();
    let mut rng = test_rng();
    let carried_p0 = fx.orig_p0.carry(Epoch::new(10), ChainId::new(0)).unwrap();

    // An epoch registers once, so nothing replaces the committee its proofs verify under.
    assert_eq!(
        fx.archive
            .register(fx.e8.config.clone(), fx.e8.verifier.clone()),
        Err(Error::Configuration)
    );

    // An answer proves exactly the certificate it was asked for, within the size of one.
    let lqc = fx.e8.lqc(View::new(1));
    let (id, bytes) = (lqc.id::<Sha256>(), lqc.encode());
    let other = CertificateId::new(digest(b"other", 1));
    let limit = fx.e8.codec().max_artifact_bytes::<Old, D>().unwrap();
    let mut padded = bytes.to_vec();
    padded.resize(limit.get() + 1, 0);
    let mut verify = |id, bytes| {
        fx.archive
            .verify(Epoch::new(8), id, bytes, &mut rng, &Sequential)
            .map(|_| ())
    };
    assert_eq!(verify(id, bytes.clone()), Ok(()));
    assert_eq!(verify(other, bytes), Err(Error::Proof));
    assert_eq!(verify(id, padded.into()), Err(Error::Proof));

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

    // Registering epoch 8 again from its checkpoint restores verification.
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
