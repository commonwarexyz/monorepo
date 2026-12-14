use super::*;

#[test]
fn implicit_ancestors_count_and_a_forged_link_is_rejected() {
    let c = committee::<Old>(8);
    let one = child(&c, c.config.genesis().tips()[0], 1);
    let two = child(&c, one.block_ref::<Sha256>(), 2);
    let cert = c.da_certificate(two);
    let mut reports = vec![report(None, &[]); 5];
    reports[0] = report(Some(&cert), &[]);
    reports[1] = report(Some(&cert), &[]);
    reports[2] = report(None, std::slice::from_ref(&one));
    let q = quorum(&c, leader(&c, 5), &reports);
    let verify = |headers: &BTreeMap<_, _>| {
        Candidate::verify::<Sha256, _>(
            &c.config,
            &c.verifier,
            &q,
            headers,
            &mut test_rng(),
            &Sequential,
        )
    };
    let cut = verify(&BTreeMap::new()).unwrap();
    assert_eq!(cut.tail(), &[one.block_ref::<Sha256>()]);
    reports[2] = report(Some(&cert), &[]);
    let q = quorum(&c, leader(&c, 5), &reports);
    let verify = |headers: &BTreeMap<_, _>| {
        Candidate::verify::<Sha256, _>(
            &c.config,
            &c.verifier,
            &q,
            headers,
            &mut test_rng(),
            &Sequential,
        )
    };
    let id = one.block_ref::<Sha256>();
    assert_eq!(verify(&BTreeMap::new()), Err(Error::Missing));
    let fork = child(&c, c.config.genesis().tips()[0], 4);
    assert_eq!(verify(&BTreeMap::from([(id, fork)])), Err(Error::Proof));
    assert_eq!(verify(&BTreeMap::from([(id, one)])).unwrap().through(), 2);
}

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
    assert_eq!(rescue.reports(), Some(&report(None, &[])));
    assert!(rescue.valid_phase(c.codec()));
    let mut pass = chain.begin_vote_body_pass(closing);
    assert!(matches!(
        chain.resume_vote_body_pass::<Sha256>(&mut pass).unwrap(),
        VoteBodyProgress::Pending
    ));
    let VoteBodyProgress::Complete { body, .. } =
        chain.resume_vote_body_pass::<Sha256>(&mut pass).unwrap()
    else {
        panic!("expected a complete single-chain vote")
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

#[test]
fn closing_votes_freeze_and_keep_every_report_after_restart() {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(715)
            .with_timeout(Some(Duration::from_secs(30))),
    )
    .start(|context| async move {
        let c = committee::<Old>(8);
        let mut cluster =
            Cluster::from_committee(&context, ClusterOptions::new(8, 6), c.clone()).await;
        let reporter = RecordingReporter::default();
        cluster
            .launch(LaunchSpec::new(0).reporter(reporter.clone()))
            .await;
        for node in 1..6 {
            cluster.start_one(node).await;
        }
        cluster.await_ready(&cluster.all_nodes()).await;
        cluster.produce_once();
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
                    &BTreeMap::new(),
                    &mut test_rng(),
                    &Sequential,
                )
                .unwrap();
                if i < before {
                    highest = highest.max(proof.lqc().view());
                } else {
                    restarted |= proof.lqc().view() > highest;
                }
                closed.push(candidate);
            }
        }
        assert!(!highest.is_zero(), "no closing proof before crash");
        assert!(restarted, "no fresh closing proof after recovery");
        assert!(closed.iter().all(|q| q.frozen() == closed[0].frozen()));
    });
}

#[test]
fn well_signed_malformed_reports_cannot_contribute_to_a_quorum() {
    let c = committee::<Old>(8);
    let block = leader(&c, 5);
    let one = child(&c, c.config.genesis().tips()[0], 1);
    let other = child(&c, c.config.genesis().tips()[0], 2);
    let unlinked = child(&c, other.block_ref::<Sha256>(), 3);
    let mut trailing = report(None, &[]).to_vec();
    trailing.push(0);
    for invalid in [
        report(None, &[one.clone(), unlinked]),
        report(None, &[one.clone(), other]),
        report(None, std::slice::from_ref(&one)).slice(0..2),
        Bytes::from(trailing),
        Bytes::from_static(&[0]),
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
                    report(None, &[])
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
    }
}
