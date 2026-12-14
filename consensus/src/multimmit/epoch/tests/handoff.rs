use super::*;
use crate::multimmit::{
    scheme::BatchError,
    types::{Artifact, ViewMessage, Vote, Vqc},
};

#[test]
fn successor_selects_the_exact_quorum_after_transfer() {
    let c = committee::<Old>(8);
    let shorter = close(&c, 2);
    let longer = close(&c, 3);
    assert_eq!(shorter.through(), 1);
    assert_eq!(longer.through(), 2);
    assert_ne!(shorter.id(), longer.id());
    let mut next = committee::<Next>(9);
    next.network_keys.clone_from(&c.network_keys);
    let sources = [Some(ChainId::new(0))];
    let alternatives = [longer.clone(), shorter.clone()];
    let single = next
        .config
        .clone()
        .open_successor(&sources, std::slice::from_ref(&longer), |_| true)
        .unwrap();
    let mut archive = Epochs::<Sha256>::default();
    let mut first = next.clone();
    configure(&mut first, single.clone());
    archive.register(single.clone(), first.verifier).unwrap();
    assert_eq!(
        next.config
            .clone()
            .open_successor(&sources, &alternatives, |q| q.id() != shorter.id()),
        Err(Error::Missing)
    );
    let preferred = next
        .config
        .clone()
        .open_successor(&sources, &alternatives, |_| true)
        .unwrap();
    assert!(preferred.opening());
    let other = next
        .config
        .clone()
        .open_successor(&sources, &[shorter.clone(), longer], |_| true)
        .unwrap();
    configure(&mut next, other);
    let proof = quorum(&next, leader(&next, 1), &[]);
    assert_eq!(
        archive.select(proof.encode(), &mut test_rng(), &Sequential),
        Err(Error::Missing)
    );
    let fetch = std::slice::from_ref(&shorter);
    assert_eq!(
        archive.acquire(single.epoch(), fetch, |_| false),
        Err(Error::Missing)
    );
    assert_eq!(
        archive.acquire(single.epoch(), fetch, |_| true).unwrap(),
        preferred
    );
    let name = c.identities[0].as_ref();
    let seal = Sealed {
        signer: Bytes::copy_from_slice(name),
        epoch: c.config.epoch(),
        choices: BTreeMap::new(),
        produced: BTreeMap::new(),
        signed: BTreeMap::new(),
    };
    let imported = single.import(&seal).unwrap();
    let expanded = imported.acquire(fetch, |_| true).unwrap();
    assert_eq!(expanded, preferred.clone().import(&seal).unwrap());
    assert_eq!(
        expanded.clone().acquire(fetch, |_| unreachable!()).unwrap(),
        expanded
    );
    let mut inconsistent = shorter.clone();
    Arc::make_mut(&mut inconsistent).last_seen.clear();
    assert_eq!(
        expanded.clone().acquire(&[inconsistent], |_| true),
        Err(Error::Conflict)
    );
    let from_archive = archive
        .select(proof.encode(), &mut test_rng(), &Sequential)
        .unwrap();
    configure(&mut next, preferred);
    let selected = Selected::verify::<Sha256, _>(
        &next.config,
        &next.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    assert_eq!(selected, from_archive);
    assert_eq!(
        expanded
            .adopt(&selected)
            .unwrap()
            .transfer_for(name)
            .unwrap(),
        Some(&seal)
    );
    assert_eq!(selected.candidate().id(), shorter.id());
    let active = next.config.adopt(&selected).unwrap();
    assert!(!active.opening());
    assert_eq!(active.start_index(), 1);
    assert_eq!(active.genesis().tips(), shorter.tips());
    assert_eq!(active.clone().adopt(&selected).unwrap(), active);
}

#[test]
fn boundary_reopens_with_the_same_prefix_and_new_keys() {
    deterministic::Runner::default().start(|context| async move {
        let old = committee::<Old>(8);
        let c = close(&old, 3);
        let mut next = committee::<Next>(9);
        next.network_keys.clone_from(&old.network_keys);
        let opening = next
            .config
            .clone()
            .open_successor(&[Some(ChainId::new(0))], std::slice::from_ref(&c), |_| true)
            .unwrap();
        configure(&mut next, opening.clone());
        let witness = quorum(&next, leader(&next, 1), &[]);
        let mut archive = Epochs::<Sha256>::default();
        archive
            .register(old.config.clone(), old.verifier.clone())
            .unwrap();
        archive
            .register(next.config.clone(), next.verifier.clone())
            .unwrap();
        let mut rng = test_rng();
        let first = archive
            .select(witness.encode(), &mut rng, &Sequential)
            .unwrap();
        let open = |selected| {
            Handoff::open(
                context.child("boundary"),
                "handoff",
                selected,
                OutputIndex::zero(),
            )
        };
        let mut transfer = open(first).await.unwrap();
        assert_eq!(transfer.activate(opening.clone()), Err(Error::Missing));
        let payment = Delivery::Payment {
            index: OutputIndex::new(1),
            block: c.tail()[0],
        };
        assert_eq!(transfer.pending(), Some(payment));
        transfer = transfer.acknowledge(payment).await.unwrap();
        drop(transfer);
        let (stored, witness) = Handoff::<_, D>::proofs(
            context.child("read"),
            "handoff",
            old.config.epoch(),
            1 << 20,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            archive
                .close(stored.clone(), &BTreeMap::new(), &mut rng, &Sequential)
                .unwrap(),
            c
        );
        let selected = archive.select(witness, &mut rng, &Sequential).unwrap();
        let mut transfer = open(selected.clone()).await.unwrap();
        let payment = Delivery::Payment {
            index: OutputIndex::new(2),
            block: c.tail()[1],
        };
        assert_eq!(transfer.pending(), Some(payment));
        transfer = transfer.acknowledge(payment).await.unwrap();
        let end = transfer.pending().unwrap();
        assert_eq!(
            end,
            Delivery::End {
                epoch: c.epoch(),
                through: OutputIndex::new(2),
                proof: c.id()
            }
        );
        drop(transfer);
        let transfer = open(selected).await.unwrap();
        assert_eq!(transfer.pending(), Some(end));
        let transfer = transfer.acknowledge(end).await.unwrap();
        let active = archive.activate(opening.epoch(), &transfer).unwrap();
        assert_eq!(active.start_index(), 2);
        configure(&mut next, active);
        check_payment_reference(&next, &archive, stored.clone());
        let third = finish_empty_epoch(&context, &mut archive, &next).await;
        check_historical_proof(&archive, &c, third, stored);
    });
}

type Archive = Epochs<Sha256>;

fn check_payment_reference(next: &Committee<Next>, archive: &Archive, stored: Bytes) {
    let active = &next.config;
    let mut rng = test_rng();
    let cut = active.genesis().tips()[0];
    let proof = quorum(next, leader(next, 1), &[]);
    let payment = |parent| {
        crate::multimmit::types::Context::new(active.epoch(), cut.chain(), Height::new(3), parent)
            .unwrap()
            .payment(proof.id::<Sha256>())
            .header(digest(b"successor", 3))
    };
    archive
        .payment_reference(
            &payment(cut.digest()),
            proof.encode(),
            &mut rng,
            &Sequential,
        )
        .unwrap();
    assert!(
        archive
            .payment_reference(
                &payment(digest(b"other cut", 2)),
                proof.encode(),
                &mut rng,
                &Sequential
            )
            .is_err()
    );
    assert!(
        archive
            .payment_reference(&payment(cut.digest()), stored, &mut rng, &Sequential)
            .is_err()
    );
}

async fn finish_empty_epoch(
    context: &deterministic::Context,
    archive: &mut Archive,
    next: &Committee<Next>,
) -> Epoch {
    let mut rng = test_rng();

    let empty = quorum(next, leader(next, 5), &vec![report(None, &[]); 5]);
    let closed = archive
        .close(empty.encode(), &BTreeMap::new(), &mut rng, &Sequential)
        .unwrap();
    assert_eq!(closed.through(), 2);
    assert!(closed.tail().is_empty());
    let mut last = committee::<Old>(10);
    // Disjoint successor. The old payment producer leaves.
    let third = last
        .config
        .clone()
        .open_successor(&[None], std::slice::from_ref(&closed), |_| true)
        .unwrap();
    configure(&mut last, third);
    let third_proof = quorum(&last, leader(&last, 1), &[]);
    archive
        .register(last.config.clone(), last.verifier.clone())
        .unwrap();
    let selected = archive
        .select(third_proof.encode(), &mut rng, &Sequential)
        .unwrap();
    let empty = Handoff::open(
        context.child("empty"),
        "handoff",
        selected,
        OutputIndex::new(2),
    )
    .await
    .unwrap();
    let end = empty.pending().unwrap();
    assert!(matches!(end, Delivery::End { through, .. } if through.get() == 2));
    let third = empty
        .acknowledge(end)
        .await
        .unwrap()
        .activate(last.config)
        .unwrap();
    assert_eq!(third.genesis().tips()[0].height(), Height::zero());
    assert_eq!(third.start_index(), 2);
    third.epoch()
}

fn check_historical_proof(archive: &Archive, c: &Candidate<D>, third: Epoch, stored: Bytes) {
    let mut rng = test_rng();
    let verified = archive
        .verify(c.epoch(), c.id(), stored.clone(), &mut rng, &Sequential)
        .unwrap();
    assert_eq!(verified.bytes(), &stored);
    for n in 0..stored.len() {
        assert!(
            archive
                .verify(c.epoch(), c.id(), stored.slice(..n), &mut rng, &Sequential)
                .is_err()
        );
    }
    let mut forged = stored.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    assert!(
        archive
            .verify(c.epoch(), c.id(), forged.into(), &mut rng, &Sequential)
            .is_err()
    );
    assert!(
        archive
            .verify(third, c.id(), stored, &mut rng, &Sequential)
            .is_err()
    );
}

#[test]
fn the_first_successor_lqc_can_itself_be_a_closing_proof() {
    let old = committee::<Old>(8);
    let predecessor = close(&old, 3);
    let mut next = committee::<Next>(9);
    next.network_keys = old.network_keys;
    let opening = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            std::slice::from_ref(&predecessor),
            |_| true,
        )
        .unwrap();
    configure(&mut next, opening.clone());
    let proof = quorum(&next, leader(&next, 5), &vec![report(None, &[]); 5]);
    // Possession permits voting, but does not authorize payment delivery.
    let mut rng = test_rng();
    assert!(
        Candidate::verify::<Sha256, _>(
            &opening,
            &next.verifier,
            &proof,
            &BTreeMap::new(),
            &mut rng,
            &Sequential
        )
        .is_err()
    );
    let selected =
        Selected::verify::<Sha256, _>(&opening, &next.verifier, &proof, &mut rng, &Sequential)
            .unwrap();
    let active = opening.adopt(&selected).unwrap();
    configure(&mut next, active);
    let closing = Candidate::verify::<Sha256, _>(
        &next.config,
        &next.verifier,
        &proof,
        &BTreeMap::new(),
        &mut rng,
        &Sequential,
    )
    .unwrap();
    assert_eq!(closing.frozen(), predecessor.tips());
    assert_eq!(closing.through(), predecessor.through());
    assert!(closing.tail().is_empty());
}

#[test]
fn a_closing_report_extends_the_named_candidate_regardless_of_local_preference() {
    let old = committee::<Old>(8);
    let short = close(&old, 2);
    let long = close(&old, 3);
    let mut next = committee::<Old>(9);
    next.network_keys = old.network_keys;
    let open = |choices: &[Arc<Candidate<D>>]| {
        next.config
            .clone()
            .open_successor(&[Some(ChainId::new(0))], choices, |_| true)
            .unwrap()
    };
    let missing = open(std::slice::from_ref(&short));
    let a = open(&[short.clone(), long.clone()]);
    let b = open(&[long.clone(), short.clone()]);
    configure(&mut next, b.clone());
    let block = leader(&next, 5);
    let forged = child(&next, short.tips()[0], 9);
    let good = child(&next, long.tips()[0], 10);
    // The quorum authenticates the missing ID, but its nonempty report
    // must not pass verification until the named base has been acquired.
    let mut reports = vec![report(None, &[]); 5];
    reports[0] = report(None, std::slice::from_ref(&good));
    let proof = Artifact::Lqc(quorum(&next, block.clone(), &reports));
    configure(&mut next, missing);
    assert!(matches!(
        next.verifier
            .verify_artifacts_expanded::<_, Sha256, _>(&mut test_rng(), &[&proof], &[], &Sequential)
            .as_slice(),
        [Err(BatchError::UnverifiedReports)]
    ));
    assert_eq!(
        next.verifier.verify_artifacts::<_, Sha256, _>(
            &mut test_rng(),
            &[&proof],
            &[],
            &Sequential
        ),
        [false]
    );
    for protocol in [a, b] {
        configure(&mut next, protocol);
        assert_eq!(
            next.verifier.verify_artifacts::<_, Sha256, _>(
                &mut test_rng(),
                &[&proof],
                &[],
                &Sequential
            ),
            [true]
        );
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&block),
            vec![Position::new(0)],
            vec![Extension::empty()],
            next.codec(),
        )
        .unwrap();
        for (header, valid) in [(&forged, false), (&good, true)] {
            let raw = report(None, std::slice::from_ref(header));
            let mut signed = crate::multimmit::types::report_buffer(block.predecessor());
            signed.extend_from_slice(&raw[1..]);
            let vote = next.signers[0]
                .sign_vote(body.clone().with_reports(signed.freeze()))
                .unwrap();
            assert_eq!(
                next.verifier
                    .verify_vote::<_, Sha256, _>(&mut test_rng(), &vote, &Sequential),
                valid
            );
        }
    }
}

#[test]
fn a_conflicting_vote_does_not_require_the_losing_candidate() {
    let old = committee::<Old>(8);
    let winner = close(&old, 2);
    let loser = close(&old, 3);
    let mut next = committee::<Old>(9);
    next.network_keys = old.network_keys;
    let open = |choices: &[Arc<Candidate<D>>]| {
        let mut c = next.clone();
        let protocol = c
            .config
            .clone()
            .open_successor(&[Some(ChainId::new(0))], choices, |_| true)
            .unwrap();
        configure(&mut c, protocol);
        c
    };
    let mut both = open(&[winner.clone(), loser.clone()]);
    let mut single = open(std::slice::from_ref(&winner));
    let rival = open(std::slice::from_ref(&loser));

    // Both validators adopt the same log. Only one acquired the rival log.
    let witness = quorum(&both, leader(&both, 1), &[]);
    let mut rng = test_rng();
    for c in [&mut both, &mut single] {
        let selected =
            Selected::verify::<Sha256, _>(&c.config, &c.verifier, &witness, &mut rng, &Sequential)
                .unwrap();
        let active = c.config.clone().adopt(&selected).unwrap();
        configure(c, active);
        assert_eq!(c.config.predecessor(), Some(winner.id()));
    }

    // One signer votes for a different leader with a nonempty payment report.
    let block = leader(&both, 5);
    let empty = report(None, &[]);
    let body = vote_body(&both, DigestedLeader::new::<Sha256>(&block), Some(&empty));
    let mut messages: Vec<_> = both
        .signers
        .iter()
        .take(both.codec().view_quorum() - 1)
        .map(|signer| ViewMessage::Vote(signer.sign_vote(body.clone()).unwrap()))
        .collect();
    let other = leader(&rival, 5);
    let other = DigestedLeader::new::<Sha256>(&other);
    let suffix = child(&rival, loser.tips()[0], 10);
    let conflict = vote_body(&rival, other, Some(&report(None, &[suffix])));
    let signed = rival.signers[messages.len()].sign_vote(conflict).unwrap();
    messages.push(ViewMessage::Vote(signed.clone()));
    let assemble = |c: &Committee<Old>, messages: &[_]| {
        c.verifier.assemble_vqc::<_, Sha256, _>(
            &mut test_rng(),
            block.clone(),
            messages,
            &Sequential,
        )
    };
    let bytes = assemble(&both, &messages).unwrap().encode();
    for c in [&both, &single] {
        let qc = Vqc::decode_cfg(bytes.clone(), &c.codec()).unwrap();
        assert!(
            c.verifier
                .verify_vqc::<_, Sha256, _>(&mut rng, &qc, &Sequential)
                .is_some()
        );
        assert_eq!(
            c.verifier.verify_artifacts::<_, Sha256, _>(
                &mut rng,
                &[&Artifact::Vqc(qc)],
                &[],
                &Sequential,
            ),
            [true]
        );
        assert_eq!(assemble(c, &messages).unwrap().encode(), bytes);
    }

    // The conflicting report is still covered by the signature.
    let changed = vote_body(&rival, other, Some(&empty));
    *messages.last_mut().unwrap() =
        ViewMessage::Vote(Vote::new(changed, signed.attestation().clone()));
    assert!(assemble(&single, &messages).is_err());
}

#[test]
fn a_losing_opener_acquires_the_winner_and_reopens_its_checkpoint() {
    let config = deterministic::Config::new()
        .with_seed(809)
        .with_timeout(Some(Duration::from_secs(30)));
    deterministic::Runner::new(config).start(|context| async move {
        let old = committee::<Old>(8);
        let winner = close(&old, 2);
        let loser = close(&old, 3);
        let mut c = committee::<Old>(9);
        c.network_keys.clone_from(&old.network_keys);
        c.identities.clone_from(&old.identities);
        let unconfigured = c.config.clone();
        let opening = |choice| {
            unconfigured
                .clone()
                .open_successor(&[Some(ChainId::new(0))], &[choice], |_| true)
                .unwrap()
        };
        configure(&mut c, opening(loser.clone()));
        let first = usize::from(c.config.leader(View::new(1)));
        let mut cluster = Cluster::from_committee(
            &context,
            ClusterOptions {
                min_view_duration: Some(Duration::from_millis(80)),
                ..ClusterOptions::new(9, 6)
            },
            c.clone(),
        )
        .await;
        cluster.set_checkpoint_interval(NonZeroU64::new(2).unwrap());
        let local = RecordingReporter::default();
        cluster
            .launch(LaunchSpec::new(first).reporter(local.clone()))
            .await;
        let others = (0..6).filter(|&i| i != first).collect::<Vec<_>>();
        let peers = RecordingReporter::default();
        configure(&mut c, opening(winner.clone()));
        cluster.use_committee(c.clone());
        for &i in &others {
            cluster
                .launch(LaunchSpec::new(i).reporter(peers.clone()))
                .await;
        }
        cluster.await_ready(&cluster.all_nodes()).await;
        cluster
            .wait_view(&others, View::new(4), Duration::from_secs(10))
            .await;
        assert!(peers.activities().iter().any(|a| matches!(a,
            Activity::CandidateRequired {id, certified: false, ..} if *id == loser.id())));
        assert!(local.activities().iter().any(|a| matches!(a,
            Activity::CandidateRequired {id, certified: true, ..} if *id == winner.id())));
        assert!(
            !local
                .activities()
                .iter()
                .any(|a| matches!(a, Activity::Proven { .. }))
        );
        assert!(cluster.checkpoint_blobs(first).await > 0);
        let witness = peers
            .activities()
            .into_iter()
            .find_map(|event| match event {
                Activity::Proven { proof, .. } => Some(proof.lqc().clone()),
                _ => None,
            })
            .unwrap();
        let selected = Selected::verify::<Sha256, _>(
            &c.config,
            &c.verifier,
            &witness,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        assert_eq!(selected.candidate().id(), winner.id());
        cluster.crash(first).await;
        let seal = seal::<_, Sha256, _>(
            context.child("seal"),
            SealConfig {
                prefix: "offline",
                protocol: &old.config,
                scheme: &old.signers[first],
                tuning: Tuning::default(),
                page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(8)),
                max_choices: NZUsize!(4),
            },
            &winner,
        )
        .await
        .unwrap();
        let active = c.config.clone().adopt(&selected).unwrap();
        configure(&mut c, active);
        cluster.use_committee(c);
        cluster
            .launch(
                LaunchSpec::new(first)
                    .transfer(seal)
                    .reporter(local.clone()),
            )
            .await;
        cluster.await_ready(&[first]).await;
        cluster
            .wait_view(&[first], View::new(8), Duration::from_secs(10))
            .await;
        assert!(local.activities().iter().any(|activity| {
            matches!(activity,
                Activity::Proven { proof, .. }
                    if proof.lqc().leader().predecessor() == Some(winner.id())
            )
        }));
    });
}
