use super::*;
use crate::multimmit::types::Tally;

#[test]
fn closing_tally_expands_reports_in_signer_order() {
    let c = committee::<Old>(8);
    let block = leader(&c, 5);
    let leader = DigestedLeader::new::<Sha256>(&block);
    let initial = c.config.genesis().tips()[0];
    let votes = [1u32, 3, 5].map(|index| {
        let header = child(&c, initial, u64::from(index));
        let report = inherited_report::<Old>(initial, &[header]);
        (
            Participant::new(index),
            vote_body(&c, leader, Some(&report)),
        )
    });
    let tally = Tally::from_votes(leader, votes.iter().rev().cloned(), c.codec()).unwrap();
    assert_eq!(tally.votes(leader, c.codec()).unwrap(), votes);
}

/// A report counts for every ancestor of its top, and the resumable verifier rejects forged
/// ancestors without losing its place.
#[test]
fn implicit_ancestors_count_and_a_forged_link_is_rejected() {
    let c = committee::<Old>(8);
    let initial = c.config.genesis().tips()[0];
    let one = child(&c, initial, 1);
    let two = child(&c, one.block_ref::<Sha256>(), 2);
    let cert = c.da_certificate(two);

    // Two certified reports on h2 and one inherited report on h1 cover h1 three times, so the
    // cut ends at h1.
    let mut reports = vec![empty_report(&c); 5];
    reports[0] = certified_report(&cert, &[]);
    reports[1] = certified_report(&cert, &[]);
    reports[2] = inherited_report::<Old>(initial, std::slice::from_ref(&one));
    let q = quorum(&c, leader(&c, 5), &reports);
    let cut =
        Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &q, &mut test_rng(), &Sequential)
            .unwrap()
            .finish()
            .unwrap();
    assert_eq!(cut.tips(), &[one.block_ref::<Sha256>()]);
    assert_eq!(cut.tail_len(), 1);

    // Three certified reports on h2 qualify it. Reaching the frozen block needs the header of
    // h1, and no report embeds it.
    reports[2] = certified_report(&cert, &[]);
    let q = quorum(&c, leader(&c, 5), &reports);
    let id = one.block_ref::<Sha256>();
    let mut verifier =
        Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &q, &mut test_rng(), &Sequential)
            .unwrap();
    assert_eq!(verifier.wants(), Some(id));
    assert_eq!(
        Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &q, &mut test_rng(), &Sequential)
            .unwrap()
            .finish(),
        Err(Error::MissingAncestor(id.encode()))
    );

    // Rejecting a forged ancestor leaves the verifier resumable without restarting.
    let fork = child(&c, c.config.genesis().tips()[0], 4);
    assert_eq!(verifier.supply(&fork), Err(Error::Proof));
    assert_eq!(verifier.wants(), Some(id));

    // A header from the wrong epoch, a non-payment header, and a carried header are also
    // rejected without resetting state.
    let wrong_epoch = crate::multimmit::types::Context::new(
        Epoch::new(99),
        one.chain(),
        one.height(),
        one.parent(),
    )
    .unwrap()
    .payment(c.config.genesis().lqc())
    .header(one.body_digest());
    assert_eq!(verifier.supply(&wrong_epoch), Err(Error::Proof));
    assert_eq!(verifier.wants(), Some(id));
    let non_payment =
        crate::multimmit::types::Context::new(one.epoch(), one.chain(), one.height(), one.parent())
            .unwrap()
            .header(one.body_digest());
    assert_eq!(verifier.supply(&non_payment), Err(Error::Proof));
    assert_eq!(verifier.wants(), Some(id));
    let carried = crate::multimmit::types::Context::new(
        Epoch::new(7),
        one.chain(),
        one.height(),
        one.parent(),
    )
    .unwrap()
    .header(one.body_digest())
    .carry(one.epoch(), one.chain())
    .unwrap();
    assert_eq!(verifier.supply(&carried), Err(Error::Proof));
    assert_eq!(verifier.wants(), Some(id));

    // Supplying the authentic ancestor completes verification cleanly.
    verifier.supply(&one).unwrap();
    assert_eq!(verifier.wants(), None);
    assert_eq!(verifier.finish().unwrap().through(), 2);
}

/// A rescue vote on the closing leader carries the same reports as the scheduled vote, and a
/// vote before the closing view carries none.
#[test]
fn closing_rescue_vote_has_the_same_reports_as_the_scheduled_vote() {
    let c = committee::<Old>(8);
    let profile = Profile::new::<Old>(
        c.config.clone(),
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();
    let chain = ChainState::<Old, D>::new(&profile);
    let closing = leader(&c, 5);
    let rescue = chain.vote_body::<Sha256>(&closing).unwrap();
    assert_eq!(rescue.reports(), Some(&empty_report(&c)));
    assert!(rescue.valid_phase(c.codec()));
    let mut pass = chain.begin_vote_body_pass(closing);
    assert!(matches!(
        chain.resume_vote_body_pass::<Sha256>(&mut pass).unwrap(),
        VoteBodyProgress::Pending
    ));
    let VoteBodyProgress::Complete { body, .. } =
        chain.resume_vote_body_pass::<Sha256>(&mut pass).unwrap()
    else {
        panic!("the second pass must complete the single-chain vote")
    };
    assert_eq!(rescue, body);
    assert!(
        chain
            .vote_body::<Sha256>(&leader(&c, 4))
            .unwrap()
            .reports()
            .is_none()
    );
}

/// Closing votes freeze the same prefix and keep every report across a restart.
#[test]
fn closing_votes_freeze_and_keep_every_report_after_restart() {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(715)
            .with_timeout(Some(Duration::from_secs(30))),
    )
    .start(|context| async move {
        let c = committee::<Old>(8);
        let mut cluster = Cluster::from_committee(
            &context,
            ClusterOptions {
                min_view_duration: Some(Duration::from_millis(120)),
                ..ClusterOptions::new(8, 6)
            },
            c.clone(),
        )
        .await;

        // Produce one block, run past the closing view, and restart node 0.
        cluster.set_checkpoint_interval(NonZeroU64::new(3).unwrap());
        let reporter = RecordingReporter::default();
        cluster
            .launch(LaunchSpec::new(0).reporter(reporter.clone()))
            .await;
        for node in 1..6 {
            cluster.start_one(node).await;
        }
        cluster.await_ready(&cluster.all_nodes()).await;
        cluster.produce_once();
        cluster.wait_produced(&[0], 1, Duration::from_secs(5)).await;
        cluster
            .wait_view(&cluster.all_nodes(), View::new(6), Duration::from_secs(10))
            .await;
        cluster.crash(0).await;
        let before = reporter.len();
        cluster
            .launch(LaunchSpec::new(0).reporter(reporter.clone()))
            .await;
        cluster.await_ready(&[0]).await;
        cluster
            .wait_view(&[0], View::new(10), Duration::from_secs(10))
            .await;
        context.sleep(Duration::from_millis(100)).await;

        // Every closing L-QC before and after the restart freezes the same prefix and includes
        // the produced block.
        let mut closed = Vec::new();
        let mut restarted = false;
        let mut highest = View::zero();
        for (i, event) in reporter.activities().into_iter().enumerate() {
            if let Activity::Proven { proof, .. } = event
                && c.codec().closing(proof.lqc().view())
            {
                let candidate = Candidate::verify::<Sha256, _>(
                    &c.config,
                    &c.verifier,
                    proof.lqc(),
                    &mut test_rng(),
                    &Sequential,
                )
                .unwrap()
                .finish()
                .unwrap();
                if i < before {
                    highest = highest.max(proof.lqc().view());
                } else {
                    restarted |= proof.lqc().view() > highest;
                }
                closed.push(candidate);
            }
        }
        assert!(closed.iter().all(|q| q.through() == 1));
        assert!(
            !highest.is_zero(),
            "node 0 must see a closing proof before the crash"
        );
        assert!(
            restarted,
            "node 0 must see a newer closing proof after recovery"
        );
        assert!(closed.iter().all(|q| q.frozen() == closed[0].frozen()));
        assert!(closed.iter().all(|q| q.history() == closed[0].history()));
    });
}

/// A validly signed vote with malformed reports fails verification and cannot count toward an
/// L-QC or V-QC.
#[test]
fn well_signed_malformed_reports_cannot_contribute_to_a_quorum() {
    let c = committee::<Old>(8);
    let other_epoch = committee::<Old>(9);
    let initial = c.config.genesis().tips()[0];
    let block = leader(&c, 5);
    let one = child(&c, initial, 1);
    let other = child(&c, initial, 2);
    let unlinked = child(&c, other.block_ref::<Sha256>(), 3);
    let non_payment = c.transaction_header(ChainId::new(0), digest(b"native", 1));
    let foreign_header = child(
        &other_epoch,
        BlockRef::new(ChainId::new(0), Height::zero(), initial.digest()),
        4,
    );
    let foreign_cert = other_epoch.da_certificate(foreign_header.clone());
    let wrong_chain_tip = BlockRef::new(ChainId::new(1), Height::zero(), initial.digest());
    let cert_one = c.da_certificate(one.clone());
    let forged_cert = DaCertificate::<Old, D>::new(other.clone(), cert_one.certificate().clone());
    let mut trailing = empty_report(&c).to_vec();
    trailing.push(0);

    // Signer 0 signs each malformed report: an unlinked or forked suffix, a truncated report, a
    // wrong-chain base, a native or foreign header, a foreign or forged certificate, trailing
    // bytes, and invalid encodings.
    for invalid in [
        inherited_report::<Old>(initial, &[one.clone(), unlinked]),
        inherited_report::<Old>(initial, &[one.clone(), other]),
        inherited_report::<Old>(initial, std::slice::from_ref(&one)).slice(0..2),
        inherited_report::<Old>(wrong_chain_tip, &[]),
        inherited_report::<Old>(initial, std::slice::from_ref(&non_payment)),
        inherited_report::<Old>(initial, std::slice::from_ref(&foreign_header)),
        certified_report(&foreign_cert, &[]),
        certified_report(&forged_cert, &[]),
        Bytes::from(trailing),
        Bytes::from_static(&[0]),
        Bytes::from_static(&[2]),
        Bytes::from_static(&[2, 2]),
    ] {
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&block),
            vec![Position::new(0)],
            vec![Extension::empty()],
            c.codec(),
        )
        .unwrap();
        let votes = c
            .signers
            .iter()
            .take(5)
            .enumerate()
            .map(|(i, s)| {
                let reports = if i == 0 {
                    invalid.clone()
                } else {
                    empty_report(&c)
                };
                s.sign_vote(body.clone().with_reports(reports)).unwrap()
            })
            .collect::<Vec<_>>();
        assert!(
            !c.verifier
                .verify_vote::<_, Sha256, _>(&mut test_rng(), &votes[0], &Sequential)
        );
        let bad = crate::multimmit::Artifact::Vote(votes[0].clone());
        assert_eq!(
            c.verifier
                .verify_artifacts::<_, Sha256, _>(&mut test_rng(), &[&bad], &[], &Sequential),
            [false]
        );
        assert!(
            c.verifier
                .assemble_lqc::<_, Sha256, _>(&mut test_rng(), block.clone(), &votes, &Sequential)
                .is_err()
        );
        let view_messages: Vec<_> = votes
            .iter()
            .cloned()
            .map(crate::multimmit::types::ViewMessage::Vote)
            .collect();
        assert!(
            c.verifier
                .assemble_vqc::<_, Sha256, _>(
                    &mut test_rng(),
                    block.clone(),
                    &view_messages,
                    &Sequential,
                )
                .is_err()
        );
    }
}

/// Closing reports respect each payment chain's pipeline window, and each DA certificate
/// signature is verified on its own.
#[test]
fn closing_reports_enforce_per_chain_windows_and_verify_distinct_cert_signatures() {
    let mut c = Committee::<Old>::builder(8, 6)
        .payments(true)
        .producers(vec![Participant::new(0), Participant::new(1)])
        .chain_limits(vec![
            PathLimits::new(0, 0).with_pipeline_window(1).unwrap(),
            PathLimits::new(0, 0).with_pipeline_window(3).unwrap(),
        ])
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
    let block = LeaderBlock::closing::<Sha256>(
        Round::new(c.config.epoch(), View::new(5)),
        c.config.genesis().vqc(),
        None,
        TipRecord::at_tips(
            genesis_history::<Sha256>(c.config.genesis()),
            c.config.genesis().tips().to_vec(),
        )
        .unwrap(),
        c.codec(),
    )
    .unwrap();
    let tip0 = c.config.genesis().tips()[0];
    let tip1 = c.config.genesis().tips()[1];
    let c0_1 = child(&c, tip0, 1);
    let c0_2 = child(&c, c0_1.block_ref::<Sha256>(), 2);
    let c1_1 = child(&c, tip1, 3);
    let c1_2 = child(&c, c1_1.block_ref::<Sha256>(), 4);
    let c1_3 = child(&c, c1_2.block_ref::<Sha256>(), 5);

    // Respecting each chain's window (1 on chain 0, 3 on chain 1) passes.
    let valid_bytes = ClosingReport::<Old, D>::new(vec![
        PaymentReport::new(ReportBase::Inherited(tip0), vec![c0_1.clone()], 1).unwrap(),
        PaymentReport::new(
            ReportBase::Inherited(tip1),
            vec![c1_1.clone(), c1_2, c1_3],
            3,
        )
        .unwrap(),
    ])
    .encode();
    let subject = DigestedLeader::new::<Sha256>(&block);
    let ok_vote = c.signers[0]
        .sign_vote(vote_body(&c, subject, Some(&valid_bytes)))
        .unwrap();
    assert!(
        c.verifier
            .verify_vote::<_, Sha256, _>(&mut test_rng(), &ok_vote, &Sequential)
    );

    // Exceeding chain 0's window (2 > 1) fails even though total bytes fit report_limit.
    let over_window = ClosingReport::<Old, D>::new(vec![
        PaymentReport::new(ReportBase::Inherited(tip0), vec![c0_1.clone(), c0_2], 2).unwrap(),
        PaymentReport::new(ReportBase::Inherited(tip1), Vec::new(), 3).unwrap(),
    ])
    .encode();
    let bad_vote = c.signers[0]
        .sign_vote(vote_body(&c, subject, Some(&over_window)))
        .unwrap();
    assert!(
        !c.verifier
            .verify_vote::<_, Sha256, _>(&mut test_rng(), &bad_vote, &Sequential)
    );

    // Placing chain 1's valid DA certificate into chain 0's slot fails.
    let cert1 = c.da_certificate(c1_1);
    let swapped = ClosingReport::<Old, D>::new(vec![
        PaymentReport::new(ReportBase::Certified(cert1.clone()), Vec::new(), 1).unwrap(),
        PaymentReport::new(ReportBase::Inherited(tip1), Vec::new(), 3).unwrap(),
    ])
    .encode();
    let swapped_vote = c.signers[0]
        .sign_vote(vote_body(&c, subject, Some(&swapped)))
        .unwrap();
    assert!(
        !c.verifier
            .verify_vote::<_, Sha256, _>(&mut test_rng(), &swapped_vote, &Sequential)
    );

    // A forged certificate over a header that other votes certify validly is still verified on
    // its own, so the L-QC fails.
    let cert0 = c.da_certificate(c0_1.clone());
    let forged_cert0 = DaCertificate::<Old, D>::new(c0_1, cert1.certificate().clone());
    let good_cert_bytes = ClosingReport::<Old, D>::new(vec![
        PaymentReport::new(ReportBase::Certified(cert0), Vec::new(), 1).unwrap(),
        PaymentReport::new(ReportBase::Inherited(tip1), Vec::new(), 3).unwrap(),
    ])
    .encode();
    let forged_cert_bytes = ClosingReport::<Old, D>::new(vec![
        PaymentReport::new(ReportBase::Certified(forged_cert0), Vec::new(), 1).unwrap(),
        PaymentReport::new(ReportBase::Inherited(tip1), Vec::new(), 3).unwrap(),
    ])
    .encode();
    let votes: Vec<_> = c
        .signers
        .iter()
        .take(5)
        .enumerate()
        .map(|(i, signer)| {
            let bytes = if i == 1 {
                &forged_cert_bytes
            } else {
                &good_cert_bytes
            };
            signer
                .sign_vote(vote_body(&c, subject, Some(bytes)))
                .unwrap()
        })
        .collect();
    assert!(
        c.verifier
            .assemble_lqc::<_, Sha256, _>(&mut test_rng(), block, &votes, &Sequential)
            .is_err()
    );
}

/// Coverage on a rival branch neither extends nor poisons the frozen prefix, while a suffix
/// through the frozen block extends it.
#[test]
fn coverage_on_a_rival_branch_cannot_extend_or_poison_the_frozen_prefix() {
    let c = committee::<Old>(8);
    let initial = c.config.genesis().tips()[0];
    let emitted_header = child(&c, initial, 1);
    let emitted = emitted_header.block_ref::<Sha256>();
    let rival = child(&c, initial, 2);
    let next = child(&c, rival.block_ref::<Sha256>(), 3);
    let template = leader(&c, 5);
    let block = LeaderBlock::closing::<Sha256>(
        template.round(),
        template.parent(),
        None,
        TipRecord::at_tips(template.history(), vec![emitted]).unwrap(),
        c.codec(),
    )
    .unwrap();

    // Three reports on a rival branch leave the cut at the frozen block.
    let mut reports = vec![inherited_report::<Old>(initial, &[rival, next]); 3];
    reports.resize(5, empty_report(&c));
    let proof = quorum(&c, block.clone(), &reports);
    let candidate = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(candidate.tips(), &[emitted]);
    assert_eq!(candidate.tail_len(), 0);

    // An inherited base below floor whose suffix passes through the exact floor extends it.
    let real_next = child(&c, emitted, 4);
    let mut passing =
        vec![inherited_report::<Old>(initial, &[emitted_header, real_next.clone()]); 3];
    passing.resize(5, empty_report(&c));
    let proof = quorum(&c, block, &passing);
    let candidate = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(candidate.tips(), &[real_next.block_ref::<Sha256>()]);
    assert_eq!(candidate.tail_len(), 1);
}

/// An inherited base above the frozen height or at a rival floor needs no fetch and cannot
/// poison the cut.
#[test]
fn inherited_base_above_floor_or_at_rival_floor_causes_no_fetch_and_no_poisoning() {
    let c = committee::<Old>(8);
    let initial = c.config.genesis().tips()[0];
    let emitted = child(&c, initial, 1).block_ref::<Sha256>();
    let real_next = child(&c, emitted, 2);
    let rival = child(&c, initial, 3);
    let rival_ref = rival.block_ref::<Sha256>();
    let rival_next = child(&c, rival_ref, 4);
    let template = leader(&c, 5);
    let block = LeaderBlock::closing::<Sha256>(
        template.round(),
        template.parent(),
        None,
        TipRecord::at_tips(template.history(), vec![emitted]).unwrap(),
        c.codec(),
    )
    .unwrap();

    // Three reports from an invented inherited base above the frozen height, each with a
    // valid-looking suffix, do not qualify.
    let garbage_base = BlockRef::new(ChainId::new(0), Height::new(5), digest(b"garbage", 5));
    let garbage_child = child(&c, garbage_base, 6);
    let mut reports =
        vec![inherited_report::<Old>(garbage_base, std::slice::from_ref(&garbage_child)); 3];
    reports.resize(5, inherited_report::<Old>(emitted, &[]));
    let proof = quorum(&c, block.clone(), &reports);
    let candidate = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(candidate.tips(), &[emitted]);
    assert_eq!(candidate.tail_len(), 0);

    // A Byzantine garbage inherited base above floor cannot block or poison honest support.
    let mut mixed = vec![inherited_report::<Old>(emitted, std::slice::from_ref(&real_next)); 3];
    mixed.push(inherited_report::<Old>(
        garbage_base,
        std::slice::from_ref(&garbage_child),
    ));
    mixed.push(inherited_report::<Old>(
        BlockRef::new(ChainId::new(0), Height::new(u64::MAX), digest(b"max", 1)),
        &[],
    ));
    let proof = quorum(&c, block.clone(), &mixed);
    let candidate = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(candidate.tips(), &[real_next.block_ref::<Sha256>()]);
    assert_eq!(candidate.tail_len(), 1);

    // Sibling inherited base at rival floor is ignored with no fetch and no poisoning.
    let mut rival_inherited =
        vec![inherited_report::<Old>(rival_ref, std::slice::from_ref(&rival_next)); 3];
    rival_inherited.resize(5, inherited_report::<Old>(emitted, &[]));
    let proof = quorum(&c, block.clone(), &rival_inherited);
    let candidate = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(candidate.tips(), &[emitted]);
    assert_eq!(candidate.tail_len(), 0);

    // A certified rival base still fetches its ancestor and is discarded once the ancestor
    // reveals the rival floor.
    let missing = rival_next.block_ref::<Sha256>();
    let rival_cert = c.da_certificate(child(&c, missing, 7));
    let mut rival_certified = vec![certified_report(&rival_cert, &[]); 3];
    rival_certified.resize(5, inherited_report::<Old>(emitted, &[]));
    let proof = quorum(&c, block, &rival_certified);
    assert_eq!(
        Candidate::verify::<Sha256, _>(
            &c.config,
            &c.verifier,
            &proof,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap()
        .finish(),
        Err(Error::MissingAncestor(missing.encode()))
    );
    let candidate = Candidate::verify::<Sha256, _>(
        &c.config,
        &c.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .resolve(|block| {
        assert_eq!(block, missing);
        Ok(rival_next.clone())
    })
    .unwrap();
    assert_eq!(candidate.tips(), &[emitted]);
    assert_eq!(candidate.tail_len(), 0);
}

/// The minimum overlap between a receipt and the closing quorum preserves the receipted
/// payment, even when one overlapping signer omits it from its report.
#[test]
fn the_minimum_honest_overlap_preserves_a_withheld_receipt() {
    let c = committee::<Old>(8);
    let initial = c.config.genesis().tips()[0];
    let payment = child(&c, initial, 9);

    // Receipt signers are 0..=3 and 5. The closing quorum is 0..=4.
    // Signer 3 equivocates by omitting its payment acknowledgement.
    let votes = [0, 1, 2, 3, 5].map(|i| c.da_vote(Participant::new(i), payment.clone()));
    let mut rng = test_rng();
    let receipt = c
        .verifier
        .assemble_receipt(&mut rng, &votes, &Sequential)
        .unwrap();
    assert!(c.verifier.verify_receipt(&mut rng, &receipt, &Sequential));
    let mut reports = vec![inherited_report::<Old>(initial, std::slice::from_ref(&payment)); 3];
    reports.resize(5, empty_report(&c));
    let proof = quorum(&c, leader(&c, 5), &reports);

    // Neither the receipt nor a DA certificate is available to the successor.
    let ending =
        Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut rng, &Sequential)
            .unwrap()
            .finish()
            .unwrap();
    assert_eq!(ending.tips(), &[receipt.block_ref::<Sha256>()]);
    assert_eq!(ending.tail_len(), 1);
}
