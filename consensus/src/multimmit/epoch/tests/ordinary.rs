use super::*;
use crate::multimmit::{
    machine::{Change, Cursor, DurableEffect, EffectId, Machine, SignRequest},
    mocks::MockBody,
};
use commonware_codec::{DecodeExt as _, RangeCfg};
use commonware_cryptography::{Digestible as _, Signer as _, ed25519};
use commonware_macros::select;
use commonware_p2p::{Receiver as _, Recipients, Sender as _};
use commonware_runtime::Spawner as _;
use commonware_utils::sync::AsyncMutex;

/// A carried header keeps the original block's identity under a new slot and epoch, and
/// availability proofs from another epoch or slot are rejected.
#[test]
fn carried_header_preserves_identity_and_rejects_foreign_availability() {
    let mut prior = Committee::<Old>::builder(8, 6)
        .producers(vec![Participant::new(0)])
        .build();
    let old = prior.config.clone();
    let params = old
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Old, D>(NonZeroU64::new(5).unwrap())
        .unwrap();
    configure(
        &mut prior,
        Protocol::from_parameters(Arc::new(params), old.genesis().clone()).unwrap(),
    );

    // Producer 0 signs and certifies a block on slot 0 in epoch 8. Epoch 9 moves it to slot 1.
    let ending = close_empty_ordinary(&prior);
    let old_slot = ChainId::new(0);
    let here = ChainId::new(1);
    let original = prior.transaction_header(old_slot, digest(b"original", 1));
    let signed = prior.signers[0]
        .sign_transaction_block(original.clone())
        .unwrap();
    let old_cert = prior.da_certificate(original.clone());
    let mut next = Committee::<Next>::builder(9, 6)
        .producers(vec![Participant::new(1), Participant::new(0)])
        .build();
    next.network_keys.clone_from(&prior.network_keys);
    let proposal = next
        .config
        .clone()
        .open_successor(
            &[None, Some(old_slot)],
            PriorParticipation::ImmediatePredecessor,
            &[ending],
            |_| true,
        )
        .unwrap();

    // The archive authenticates the original envelope. Carrying keeps the block digest and
    // records its origin.
    let mut index = Epochs::<Sha256>::default();
    index
        .register(prior.config.clone(), prior.verifier.clone())
        .unwrap();
    assert_eq!(
        index
            .ordinary(signed.encode(), &mut test_rng(), &Sequential)
            .unwrap(),
        original
    );
    let carried = original.carry(proposal.epoch(), here).unwrap();
    assert_eq!(carried.original(), original);
    assert_eq!(carried.digest::<Sha256>(), original.digest::<Sha256>());
    assert_eq!(carried.context().origin(), Some((old.epoch(), old_slot)));

    // The successor certifies the carried header with the same digest. The old certificate, a
    // vote on the original or wrongly placed header, and a certificate forged over the
    // original all fail.
    configure(&mut next, proposal);
    let cert = next.da_certificate(carried);
    assert_eq!(
        cert.block_ref::<Sha256>().digest(),
        old_cert.block_ref::<Sha256>().digest()
    );
    assert_eq!(cert.epoch(), next.config.epoch());
    assert!(
        next.verifier
            .verify_da_certificate(&mut test_rng(), &cert, &Sequential)
    );
    assert!(DaCertificate::<Next, D>::decode_cfg(old_cert.encode(), &next.codec()).is_err());
    assert!(next.signers[0].sign_da_vote(original.clone()).is_err());
    assert!(
        next.signers[0]
            .sign_da_vote(original.carry(next.config.epoch(), old_slot).unwrap())
            .is_err()
    );
    let forged = DaCertificate::new(original, cert.certificate().clone());
    assert!(
        !next
            .verifier
            .verify_da_certificate(&mut test_rng(), &forged, &Sequential)
    );
}

/// Runs epoch 8 with producer 0 cut off on the data plane, closes it, and seals every validator.
/// Producer 0's block stays unplaced.
async fn seal_isolated_epoch(
    context: &deterministic::Context,
) -> (Committee<Old>, Arc<Candidate<D>>, Vec<Sealed<D>>) {
    let mut c = Committee::<Old>::builder(8, 6)
        .producers(vec![Participant::new(0)])
        .limits(PathLimits::new(0, 0))
        .build();
    let genesis = c.config.genesis().clone();
    let params = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Old, D>(NonZeroU64::new(6).unwrap())
        .unwrap();
    configure(
        &mut c,
        Protocol::from_parameters(Arc::new(params), genesis).unwrap(),
    );

    // Isolate producer 0 on the data plane and produce one block.
    let options = ClusterOptions {
        min_view_duration: Some(Duration::from_millis(100)),
        ..ClusterOptions::new(8, 6)
    };
    let old_context = context.child("old");
    let mut old = Cluster::from_committee(&old_context, options, c.clone()).await;
    old.set_checkpoint_interval(NonZeroU64::new(2).unwrap());
    let reports = RecordingReporter::default();
    old.launch(LaunchSpec::new(0).reporter(reports.clone()))
        .await;
    for i in 1..6 {
        old.start_one(i).await;
        old.block(Plane::Data, 0, i);
    }
    old.await_ready(&old.all_nodes()).await;
    old.app(0).log().lock().body = Some(|_| MockBody(42).digest());
    old.produce_once();
    old.wait_produced(&[0], 1, Duration::from_secs(5)).await;

    // Run past the closing view until the journal prunes the producer's reservation. Sealing
    // must still recover it.
    let before = old.journal_sections(0).await;
    old.wait_view(&old.all_nodes(), View::new(9), Duration::from_secs(10))
        .await;
    assert!(old.checkpoint_blobs(0).await > 0);
    let after = old.journal_sections(0).await;
    assert!(!before.is_empty());
    assert!(before.iter().all(|section| !after.contains(section)));
    let closing = reports
        .activities()
        .into_iter()
        .find_map(|activity| match activity {
            Activity::Proven { proof, .. } if c.codec().closing(proof.lqc().view()) => {
                Some(proof.lqc().clone())
            }
            _ => None,
        })
        .expect("consensus must close while data is isolated");
    let ending = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &closing,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(ending.through(), 0);

    // Seal every validator. A sealed partition refuses to reopen.
    let mut seals = Vec::new();
    for i in 0..6 {
        old.crash(i).await;
        let seal = seal::<_, Sha256, _>(
            context.child("seal"),
            SealConfig {
                prefix: &old.partition_prefix(i),
                protocol: &c.config,
                scheme: &c.signers[i],
                tuning: old.tuning(),
                page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(8)),
                max_choices: NZUsize!(4),
                max_bytes: NZUsize!(65536),
            },
            &ending,
        )
        .await
        .unwrap();
        seals.push(seal);
    }
    assert!(matches!(
        seal::bind::<_, Sha256, _>(
            context.child("reopen"),
            &old.partition_prefix(0),
            c.config.clone(),
            &c.signers[0],
            bind_limits(&c.config, &c.signers[0]),
        )
        .await,
        Err(crate::multimmit::OpenError::Sealed)
    ));
    (c, ending, seals)
}

/// Producer 0's header stays off the wire until the old committee closes. The returning producer
/// must resend that exact block under the new keys.
#[test]
fn isolated_ordinary_producer_resumes_its_sealed_tail() {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(713)
            .with_timeout(Some(Duration::from_secs(60))),
    )
    .start(|context| async move {
        let (c, ending, seals) = seal_isolated_epoch(&context).await;
        let original = seals[0]
            .signed_blocks()
            .next()
            .expect("producer seal must hold the unplaced block")
            .clone();
        let mut index = Epochs::<Sha256>::default();
        index.register(c.config, c.verifier).unwrap();
        let header = index
            .ordinary(original.clone(), &mut test_rng(), &Sequential)
            .unwrap();

        // Epoch 9 adds one validator that never participated in epoch 8.
        let mut next = Committee::<Next>::builder(9, 7)
            .producers(vec![Participant::new(0)])
            .limits(PathLimits::new(0, 0))
            .build();
        next.network_keys = c.network_keys;
        let newcomer = (1000..)
            .map(ed25519::PrivateKey::from_seed)
            .find(|key| key.public_key() > c.identities[5])
            .unwrap();
        next.network_keys.push(newcomer);
        next.identities = next
            .network_keys
            .iter()
            .map(|key| key.public_key())
            .collect();

        // Open and activate epoch 9. The carried header verifies against the original envelope,
        // and a substituted body fails.
        let opening = next
            .config
            .clone()
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::with_returning(7, Epoch::new(8), [(Participant::new(6), None)])
                    .unwrap(),
                &[ending],
                |_| true,
            )
            .unwrap();
        configure(&mut next, opening.clone());
        let first = quorum(&next, leader(&next, 1), &[]);
        let selected = Selected::verify::<Sha256, _>(
            &opening,
            &next.verifier,
            &first,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("boundary"),
            "ordinary",
            selected,
            OutputIndex::zero(),
            |_| async { panic!("every selected header must be embedded") },
        )
        .await
        .unwrap();
        let marker = handoff.pending().unwrap();
        let active = handoff
            .acknowledge(marker)
            .await
            .unwrap()
            .activate(opening)
            .unwrap();
        configure(&mut next, active);
        index
            .register(next.config.clone(), next.verifier.clone())
            .unwrap();
        let carried = header.carry(next.config.epoch(), ChainId::new(0)).unwrap();
        index
            .verify_carried(&carried, original.clone(), &mut test_rng(), &Sequential)
            .unwrap();
        let other = carried.context().header(digest(b"substitution", 1));
        assert!(
            index
                .verify_carried(&other, original.clone(), &mut test_rng(), &Sequential)
                .is_err()
        );

        // A certificate can advance the returning producer's validator before
        // production resumes. Its parent is already in the sealed tail.
        let imported = next.config.clone().import(&seals[0]).unwrap();
        let profile = Profile::new::<Next>(
            imported,
            Role::Validator(Participant::new(0)),
            Tuning::default(),
        )
        .unwrap();
        let machine = Machine::<Sha256, Next>::new(profile);
        let history = machine.parent_history(carried.block_ref::<Sha256>());
        assert_eq!(
            history.commitments().as_ref(),
            &[carried.parent_ref().digest(), carried.digest::<Sha256>()]
        );
        assert!(history.is_anchored());
        assert!(machine.recovered_payloads().is_empty());

        // Validators without the envelope fetch it from the producer, and the producer validates
        // with its sealed copy. The producer then restarts and recovers its import from storage.
        let new_context = context.child("new");
        let mut new = Cluster::from_committee(&new_context, ClusterOptions::new(9, 7), next).await;
        let events = RecordingReporter::default();
        let archive = Arc::new(index);
        let producer = new.identity(0);
        let (mut sender, mut requests) = new.tap(0, 10).await;
        let envelope = original.clone();
        let expected = header.digest::<Sha256>();
        let server = context.child("original").spawn(move |_| async move {
            while let Ok((peer, request)) = requests.recv().await {
                assert_eq!(D::decode(request).unwrap(), expected);
                let reply = (MockBody(42), envelope.clone()).encode();
                sender.send(Recipients::One(peer), reply, false);
            }
        });
        for (i, seal) in seals.into_iter().map(Some).chain([None]).enumerate() {
            assert_eq!(new.reserve_slot(""), i);
            let archive = Arc::clone(&archive);
            let local = seal
                .as_ref()
                .and_then(|s| s.signed_blocks().next())
                .cloned();
            let channel = if local.is_none() {
                Some(Arc::new(AsyncMutex::new(new.tap(i, 10).await)))
            } else {
                None
            };
            let producer = producer.clone();
            let validation = context.child("validate");
            new.app(i).log().lock().validate = Some(Arc::new(move |ctx, payload, mut response| {
                let archive = Arc::clone(&archive);
                let channel = channel.clone();
                let producer = producer.clone();
                let local = local.clone();
                let check = async move {
                    let header = ctx.header(payload);
                    let (body, envelope) = if let Some(original) = local {
                        (MockBody(42), original)
                    } else {
                        let mut channel = channel.as_ref().unwrap().lock().await;
                        channel.0.send(
                            Recipients::One(producer.clone()),
                            header.digest::<Sha256>().encode(),
                            false,
                        );
                        let (peer, reply) = channel.1.recv().await.unwrap();
                        assert_eq!(peer, producer);
                        <(MockBody, Bytes)>::decode_cfg(reply, &((), RangeCfg::from(1..=4096)))
                            .unwrap()
                    };
                    body.digest() == payload
                        && archive
                            .verify_carried(&header, envelope, &mut test_rng(), &Sequential)
                            .is_ok()
                };
                validation.child("carried").spawn(move |_| async move {
                    select! {
                        () = response.closed() => {},
                        valid = check => { let _ = response.send(valid); },
                    }
                });
            }));
            let mut spec = LaunchSpec::new(i).reporter(events.clone());
            if let Some(seal) = seal {
                spec = spec.transfer(seal);
            }
            new.launch(spec).await;
            if i == 0 {
                new.await_ready(&[i]).await;
                new.crash(i).await;
            }
        }
        new.launch(LaunchSpec::new(0).reporter(events.clone()))
            .await;
        new.await_ready(&new.all_nodes()).await;
        new.wait_finalized_all(1, Duration::from_secs(15)).await;
        server.abort();

        // Every validator verified the carried header, and each DA certificate at height 1 is
        // from epoch 9 and covers the original block.
        for i in 0..7 {
            assert!(
                new.app(i)
                    .log()
                    .lock()
                    .verifications
                    .iter()
                    .any(|(ctx, payload)| ctx.header(*payload) == carried)
            );
        }
        let certificates = events
            .activities()
            .into_iter()
            .filter_map(|event| match event {
                Activity::ProtocolAccepted { artifact, .. } => match artifact.as_ref() {
                    crate::multimmit::Artifact::DaCertificate(cert)
                        if cert.header().height() == Height::new(1) =>
                    {
                        Some(cert.clone())
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(!certificates.is_empty());
        for certificate in certificates {
            assert_eq!(certificate.epoch().get(), 9);
            assert_eq!(certificate.header().original(), header);
            assert_eq!(
                certificate.header().digest::<Sha256>(),
                header.digest::<Sha256>()
            );
        }
    });
}

/// Builds an ordinary committee with one producer whose epoch closes at view 5.
fn ordinary(epoch: u64, participants: u32) -> Committee<Old> {
    let mut c = Committee::<Old>::builder(epoch, participants)
        .producers(vec![Participant::new(0)])
        .build();
    let genesis = c.config.genesis().clone();
    let parameters = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Old, D>(NonZeroU64::new(5).unwrap())
        .unwrap();
    configure(
        &mut c,
        Protocol::from_parameters(Arc::new(parameters), genesis).unwrap(),
    );
    c
}

/// Opens and adopts `c`'s successor from `ending` with prior participation `prior`.
fn open_ordinary(c: &mut Committee<Old>, prior: PriorParticipation, ending: Arc<Candidate<D>>) {
    let opening = c
        .config
        .clone()
        .open_successor(&[Some(ChainId::new(0))], prior, &[ending], |_| true)
        .unwrap();
    configure(c, opening);
    let proof = quorum(c, leader(c, 1), &[]);
    let selected =
        Selected::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
            .unwrap();
    let active = c.config.clone().adopt(&selected).unwrap();
    configure(c, active);
}

/// A voter absent from epoch 9 keeps its epoch 8 DA vote lock when it returns in epoch 10.
#[test]
fn a_rejoining_voter_keeps_its_ordinary_lock_across_an_absence() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary(8, 7);
        let mut middle = ordinary(9, 6);
        let mut last = ordinary(10, 7);
        middle.network_keys = old.network_keys[..6].to_vec();
        last.network_keys.clone_from(&old.network_keys);
        open_ordinary(
            &mut middle,
            PriorParticipation::ImmediatePredecessor,
            close_empty_ordinary(&old),
        );
        let returning = PriorParticipation::with_returning(
            7,
            middle.config.epoch(),
            [(Participant::new(6), Some(old.config.epoch()))],
        )
        .unwrap();
        open_ordinary(&mut last, returning, close_empty_ordinary(&middle));

        // Validator 6 DA-votes in epoch 8 and seals without a closing candidate.
        let name = old.identities.last().unwrap().as_ref();
        let slot = ChainId::new(0);
        let block = old.transaction_header(slot, digest(b"retained", 1));
        let signer = &old.signers[6];
        let prefix = "absent_voter";
        seal::bind::<_, Sha256, _>(
            context.child("bind"),
            prefix,
            old.config.clone(),
            signer,
            bind_limits(&old.config, signer),
        )
        .await
        .unwrap();
        let envelope = old.signers[0]
            .sign_transaction_block(block.clone())
            .unwrap();
        authority::write_journal_changes(
            &context,
            prefix,
            &old,
            6,
            vec![Change::OutboxQueued {
                id: EffectId::from_cursor(Cursor::new(1)),
                effect: Box::new(DurableEffect::sign(SignRequest::DaVote(Arc::new(envelope)))),
            }],
        )
        .await;
        let seal = seal_for(
            context.child("seal"),
            authority::seal_config(prefix, &old.config, &old.verifier),
            None,
            Participant::new(6),
        )
        .await
        .unwrap();

        // Only the application-authenticated checkpoint and local signing partition are
        // available, so epoch 8's close and log are never fetched. The resumed epoch requires
        // the import.
        let checkpoint = Checkpoint::from_active(&last.config, &last.verifier).unwrap();
        let resumed = Protocol::resume(last.config.parameters().clone(), checkpoint).unwrap();
        assert!(resumed.transfer_for(name).is_err());

        // A retry in the same mode returns the same seal, and switching to a closing candidate
        // fails.
        let retry = seal_for(
            context.child("retry"),
            authority::seal_config(prefix, &old.config, &old.verifier),
            None,
            Participant::new(6),
        )
        .await
        .unwrap();
        assert_eq!(seal, retry);
        assert!(matches!(
            seal_for(
                context.child("switch_mode"),
                authority::seal_config(prefix, &old.config, &old.verifier),
                Some(&close_empty_ordinary(&old)),
                Participant::new(6),
            )
            .await,
            Err(crate::multimmit::OpenError::InvalidArtifact)
        ));

        // The import must come from the voter's last participation epoch, and it restores the
        // lock.
        let mut wrong = seal.clone();
        wrong.transfer.epoch = middle.config.epoch();
        assert!(last.config.clone().import(&wrong).is_err());
        let locked = resumed.import(&seal).unwrap();
        assert!(locked.transfer_for(name).unwrap().is_some());
        let profile = Profile::new::<Old>(
            locked,
            Role::Validator(Participant::new(6)),
            Tuning::default(),
        )
        .unwrap();
        let state = ChainState::<Old, D>::new(&profile);
        let good = block.carry(profile.protocol().epoch(), slot).unwrap();
        let bad = good.context().header(digest(b"conflict", 1));
        assert!(state.permits_vote::<Sha256>(&good));
        assert!(!state.permits_vote::<Sha256>(&bad));
    });
}

/// A signer with no journal entry can seal, with or without a prior bind. A retry returns the
/// same seal, and the partition then refuses to reopen.
#[test]
fn an_offline_signer_can_seal_once_even_without_a_journal_entry() {
    deterministic::Runner::default().start(|context| async move {
        let c = ordinary(8, 6);
        let ending = close_empty_ordinary(&c);
        let signer = &c.signers[5];
        for (prefix, bound) in [("offline", false), ("interrupted", true)] {
            let bind = || {
                seal::bind::<_, Sha256, _>(
                    context.child("open"),
                    prefix,
                    c.config.clone(),
                    signer,
                    bind_limits(&c.config, signer),
                )
            };
            if bound {
                bind().await.unwrap();
            }
            let finish = || {
                seal_for::<_, Sha256, _>(
                    context.child("seal"),
                    SealConfig {
                        prefix,
                        protocol: &c.config,
                        scheme: &c.verifier,
                        tuning: Tuning::default(),
                        page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(8)),
                        max_choices: NZUsize!(4),
                        max_bytes: NZUsize!(65536),
                    },
                    Some(&ending),
                    Participant::new(5),
                )
            };
            let sealed = finish().await.unwrap();
            assert!(sealed.transfer.choices.is_empty());
            assert_eq!(sealed, finish().await.unwrap());
            assert!(matches!(
                bind().await,
                Err(crate::multimmit::OpenError::Sealed)
            ));
        }
    });
}
