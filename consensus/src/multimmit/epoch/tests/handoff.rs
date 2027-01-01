use super::*;
use crate::{
    multimmit::{
        actors::verifier::verify as verify_job,
        config::LeaderSchedule,
        machine::{Capability, Input, Machine, Refusal, ResolutionCompletion, ResolverCommand},
        marshal::boundary::Request,
        types::{Artifact, Tally, ViewMessage, ViewProof, Vote, Vqc},
    },
    types::Attributable as _,
};
use commonware_cryptography::certificate::Bundler as _;
use commonware_utils::iter::NonEmpty;
use core::num::NonZeroUsize;

/// A successor opens only with every candidate held, selects the candidate its L-QC names once
/// acquired, and adopts it with the imported transfer.
#[test]
fn successor_selects_the_exact_quorum_after_transfer() {
    // Two candidates close epoch 8 with one and two payment blocks.
    let c = committee::<Old>(8);
    let shorter = close(&c, 2);
    let longer = close(&c, 3);
    assert_eq!(shorter.through(), 1);
    assert_eq!(longer.through(), 2);
    assert_ne!(shorter.id(), longer.id());

    // Open with only `longer`. Opening with both fails while `shorter` is not held.
    let mut next = committee::<Next>(9);
    next.network_keys.clone_from(&c.network_keys);
    let sources = [Some(ChainId::new(0))];
    let alternatives = [longer.clone(), shorter.clone()];
    let single = next
        .config
        .clone()
        .open_successor(
            &sources,
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&longer),
            |_| true,
        )
        .unwrap();
    let mut archive = Epochs::<Sha256>::default();
    let mut first = next.clone();
    configure(&mut first, single.clone());
    archive.register(single.clone(), first.verifier).unwrap();
    assert_eq!(
        next.config.clone().open_successor(
            &sources,
            PriorParticipation::ImmediatePredecessor,
            &alternatives,
            |q| q.id() != shorter.id(),
        ),
        Err(Error::Missing)
    );
    let preferred = next
        .config
        .clone()
        .open_successor(
            &sources,
            PriorParticipation::ImmediatePredecessor,
            &alternatives,
            |_| true,
        )
        .unwrap();
    assert!(preferred.opening());

    // Acquiring or varying held candidates never changes epoch parameters.
    assert_eq!(single.parameters(), preferred.parameters());
    let other = next
        .config
        .clone()
        .open_successor(
            &sources,
            PriorParticipation::ImmediatePredecessor,
            &[shorter.clone(), longer],
            |_| true,
        )
        .unwrap();
    assert_eq!(preferred.parameters(), other.parameters());

    // The successor L-QC names `shorter`. The single-candidate archive must acquire it before
    // it can select.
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

    // Acquiring after an import keeps the import, repeating an acquisition changes nothing, and
    // an inconsistent candidate conflicts.
    let name = c.identities[0].as_ref();
    let seal = Sealed {
        producers: vec![Bytes::copy_from_slice(name)],
        transfer: seal::Transfer {
            signer: Bytes::copy_from_slice(name),
            epoch: c.config.epoch(),
            choices: BTreeMap::new(),
            produced: BTreeMap::new(),
        },
    };
    let imported = single.import(&seal).unwrap();
    let expanded = imported.acquire(fetch, |_| true).unwrap();
    assert_eq!(expanded, preferred.clone().import(&seal).unwrap());
    assert_eq!(
        expanded.clone().acquire(fetch, |_| unreachable!()).unwrap(),
        expanded
    );
    let mut inconsistent = shorter.clone();
    Arc::make_mut(&mut inconsistent).participants.clear();
    assert_eq!(
        expanded.clone().acquire(&[inconsistent], |_| true),
        Err(Error::Conflict)
    );
    let from_archive = archive
        .select(proof.encode(), &mut test_rng(), &Sequential)
        .unwrap();

    // Switching from `other` to `preferred` needs no new scheme.
    next.config = preferred;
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
        Some(&seal.transfer)
    );
    assert_eq!(selected.candidate().id(), shorter.id());
    let active = next.config.adopt(&selected).unwrap();
    assert_eq!(active.parameters(), next.verifier.parameters());
    assert!(!active.opening());
    assert_eq!(active.start_index(), 1);
    assert_eq!(active.genesis().tips(), shorter.tips());
    assert_eq!(active.clone().adopt(&selected).unwrap(), active);
}

/// A payment handoff reopens at the same prefix under the successor's new keys, and the
/// successor activates once every delivery is acknowledged.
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
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::ImmediatePredecessor,
                std::slice::from_ref(&c),
                |_| true,
            )
            .unwrap();
        configure(&mut next, opening.clone());

        // Select the candidate through an archive of both epochs.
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

        // Deliver the first payment, then drop the handoff.
        let one = child(&old, old.config.genesis().tips()[0], 1).block_ref::<Sha256>();
        let two = child(&old, one, 2).block_ref::<Sha256>();
        let open = |selected| async {
            Handoff::open::<Sha256, _, _>(
                context.child("boundary"),
                "handoff",
                selected,
                OutputIndex::zero(),
                |_| async { panic!("every selected header must be embedded") },
            )
            .await
        };
        let mut transfer = open(first).await.unwrap();
        assert_eq!(transfer.activate(opening.clone()), Err(Error::Missing));
        let payment = Delivery::Payment {
            index: OutputIndex::new(1),
            block: one,
        };
        assert_eq!(transfer.pending(), Some(payment));
        transfer = transfer.acknowledge(payment).await.unwrap();
        drop(transfer);

        // The stored proofs reproduce the candidate and its selection, so a reopened handoff
        // resumes at the second payment and then the end.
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
                .close(stored.clone(), &mut rng, &Sequential)
                .unwrap()
                .finish()
                .unwrap(),
            c
        );
        let selected = archive.select(witness, &mut rng, &Sequential).unwrap();
        let mut transfer = open(selected.clone()).await.unwrap();
        let payment = Delivery::Payment {
            index: OutputIndex::new(2),
            block: two,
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

        // Activate the successor and check later proofs against the archive.
        let active = archive.activate(opening.epoch(), &transfer).unwrap();
        assert_eq!(active.start_index(), 2);
        assert_eq!(active.parameters(), next.verifier.parameters());
        next.config = active;
        check_payment_reference(&next, &archive, stored.clone());
        let third = finish_empty_epoch(&context, &mut archive, &next).await;
        check_historical_proof(&archive, &c, third, stored);
    });
}

type Archive = Epochs<Sha256>;

/// A successor payment header must reference the cut tip through a successor L-QC. A stored
/// closing proof is not a valid reference.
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

/// Closes `next` with no payments, hands off to a fresh roster in epoch 10, and returns that
/// epoch.
async fn finish_empty_epoch(
    context: &deterministic::Context,
    archive: &mut Archive,
    next: &Committee<Next>,
) -> Epoch {
    let mut rng = test_rng();

    let empty = quorum(next, leader(next, 5), &vec![empty_report(next); 5]);
    let closed = archive
        .close(empty.encode(), &mut rng, &Sequential)
        .unwrap()
        .finish()
        .unwrap();
    assert_eq!(closed.through(), 2);
    assert_eq!(closed.tail_len(), 0);

    // Adjacent fixture seeds share keys. Use a disjoint roster for the last epoch.
    let mut last = committee::<Old>(10);
    let fresh = committee::<Old>(1024);
    last.network_keys = fresh.network_keys;
    last.identities = fresh.identities;
    assert!(
        last.identities
            .iter()
            .all(|id| !next.identities.contains(id))
    );
    let third = last
        .config
        .clone()
        .open_successor(
            &[None],
            PriorParticipation::fresh(last.codec().participants()),
            std::slice::from_ref(&closed),
            |_| true,
        )
        .unwrap();
    configure(&mut last, third);
    let third_proof = quorum(&last, leader(&last, 1), &[]);
    archive
        .register(last.config.clone(), last.verifier.clone())
        .unwrap();
    let selected = archive
        .select(third_proof.encode(), &mut rng, &Sequential)
        .unwrap();
    let empty = Handoff::open::<Sha256, _, _>(
        context.child("empty"),
        "handoff",
        selected,
        OutputIndex::new(2),
        |_| async { panic!("every selected header must be embedded") },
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

/// The archive verifies the stored closing proof only in full, unmodified, and under its own
/// epoch.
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

/// The successor's first L-QC can also close it. Selection must adopt the predecessor before
/// that L-QC verifies as a closing candidate.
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
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&predecessor),
            |_| true,
        )
        .unwrap();
    configure(&mut next, opening.clone());
    let proof = quorum(&next, leader(&next, 5), &vec![empty_report(&next); 5]);

    // Possession permits voting, but does not authorize payment delivery.
    let mut rng = test_rng();
    assert!(
        Candidate::verify::<Sha256, _>(&opening, &next.verifier, &proof, &mut rng, &Sequential)
            .is_err()
    );
    let selected =
        Selected::verify::<Sha256, _>(&opening, &next.verifier, &proof, &mut rng, &Sequential)
            .unwrap();
    let active = opening.adopt(&selected).unwrap();

    // Adopting does not require rebinding the verifier's parameters.
    let closing =
        Candidate::verify::<Sha256, _>(&active, &next.verifier, &proof, &mut rng, &Sequential)
            .unwrap()
            .finish()
            .unwrap();
    assert_eq!(closing.frozen(), predecessor.tips());
    assert_eq!(closing.through(), predecessor.through());
    assert_eq!(closing.tail_len(), 0);
}

/// A closing report extends the candidate its base names, whatever the local preference or
/// held set.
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
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::ImmediatePredecessor,
                choices,
                |_| true,
            )
            .unwrap()
    };
    let missing = open(std::slice::from_ref(&short));
    let a = open(&[short.clone(), long.clone()]);
    let b = open(&[long.clone(), short.clone()]);
    assert_eq!(missing.parameters(), a.parameters());
    assert_eq!(a.parameters(), b.parameters());
    configure(&mut next, b.clone());
    let block = leader(&next, 5);
    let rival_header = child(&next, short.tips()[0], 9);
    let good = child(&next, long.tips()[0], 10);

    // Self-contained closing proofs verify identically across differing held candidate sets.
    let mut reports = vec![inherited_report::<Old>(long.tips()[0], std::slice::from_ref(&good)); 3];
    reports.resize(5, inherited_report::<Old>(long.tips()[0], &[]));
    let lqc = quorum(&next, block.clone(), &reports);
    let proof = Artifact::Lqc(lqc.clone());
    for protocol in [&missing, &a, &b] {
        assert_eq!(protocol.parameters(), next.verifier.parameters());
        assert!(matches!(
            next.verifier
                .verify_artifacts_expanded::<_, Sha256, _>(
                    &mut test_rng(),
                    &[&proof],
                    &[],
                    &Sequential
                )
                .as_slice(),
            [Ok(Some(_))]
        ));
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

        // Self-contained reports on either candidate pass vote verification on their own.
        for (base, header) in [(short.tips()[0], &rival_header), (long.tips()[0], &good)] {
            let vote = next.signers[0]
                .sign_vote(
                    body.clone()
                        .with_reports(inherited_report::<Old>(base, std::slice::from_ref(header))),
                )
                .unwrap();
            assert!(
                next.verifier
                    .verify_vote::<_, Sha256, _>(&mut test_rng(), &vote, &Sequential)
            );
        }
    }

    // Once `long` is adopted, reports anchored on `long` extend it. Reports anchored on
    // `short`, a rival inherited floor, are ignored without a fetch or poisoning.
    let selected =
        Selected::verify::<Sha256, _>(&a, &next.verifier, &lqc, &mut test_rng(), &Sequential)
            .unwrap();
    let active = a.adopt(&selected).unwrap();
    let extended =
        Candidate::verify::<Sha256, _>(&active, &next.verifier, &lqc, &mut test_rng(), &Sequential)
            .unwrap()
            .finish()
            .unwrap();
    assert_eq!(extended.tail_len(), 1);
    assert_eq!(extended.tips(), &[good.block_ref::<Sha256>()]);

    let rival_reports =
        vec![inherited_report::<Old>(short.tips()[0], std::slice::from_ref(&rival_header)); 5];
    let rival_lqc = quorum(&next, block, &rival_reports);
    let unextended = Candidate::verify::<Sha256, _>(
        &active,
        &next.verifier,
        &rival_lqc,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(unextended.tips(), long.tips());
    assert_eq!(unextended.tail_len(), 0);
}

/// An opening voter follows the candidate the leader names, even when that candidate is held but
/// not preferred.
#[test]
fn opening_voter_uses_leaders_named_candidate_even_when_not_preferred() {
    let old = committee::<Old>(8);
    let short = close(&old, 2);
    let long = close(&old, 3);
    let unrelated = close(&old, 0);
    let mut next = committee::<Old>(9);
    next.network_keys = old.network_keys;
    let opening_long = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&long),
            |_| true,
        )
        .unwrap();
    let opening_unrelated = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&unrelated),
            |_| true,
        )
        .unwrap();

    // Local preference is `short`, while `long` is the non-preferred held candidate.
    let opening_short_preferred = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            &[short, long.clone()],
            |_| true,
        )
        .unwrap();

    // Build closing leaders that name `long` and an unrelated candidate. The voter prefers
    // `short` and refuses to vote for the unknown one.
    configure(&mut next, opening_long);
    let closing_long = leader(&next, 5);
    next.config = opening_unrelated;
    let closing_unknown = leader(&next, 5);
    next.config = opening_short_preferred.clone();

    let profile = Profile::new::<Old>(
        opening_short_preferred.clone(),
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();
    let chain = ChainState::<Old, D>::new(&profile);
    assert!(chain.vote_body::<Sha256>(&closing_unknown).is_err());

    // The rescue vote on `long`'s closing leader matches the scheduled vote.
    let rescue = chain.vote_body::<Sha256>(&closing_long).unwrap();
    let mut pass = chain.begin_vote_body_pass(closing_long.clone());
    assert!(matches!(
        chain.resume_vote_body_pass::<Sha256>(&mut pass).unwrap(),
        VoteBodyProgress::Pending
    ));
    let VoteBodyProgress::Complete { body, .. } =
        chain.resume_vote_body_pass::<Sha256>(&mut pass).unwrap()
    else {
        panic!("the second pass must complete the vote body");
    };
    assert_eq!(rescue, body);

    // The report anchors on `long`'s inherited tip, not the preferred `short`, and has an empty
    // suffix because no payment can precede adoption.
    let decoded = ClosingReport::<Old, D>::decode_cfg(
        rescue.reports().unwrap().clone(),
        &ClosingReportConfig {
            codec: next.codec(),
            windows: vec![4],
        },
    )
    .unwrap();
    assert_eq!(
        decoded.chains(),
        &[PaymentReport::new(ReportBase::Inherited(long.tips()[0]), Vec::new(), 4).unwrap()]
    );

    // The rescue votes form an L-QC that selects `long` and closes at its tips.
    let votes: Vec<_> = next
        .signers
        .iter()
        .take(next.codec().view_quorum())
        .map(|signer| signer.sign_vote(rescue.clone()).unwrap())
        .collect();
    let proof = next
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), closing_long, &votes, &Sequential)
        .unwrap();
    let selected = Selected::verify::<Sha256, _>(
        &opening_short_preferred,
        &next.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    let active = opening_short_preferred.adopt(&selected).unwrap();
    let closed = Candidate::verify::<Sha256, _>(
        &active,
        &next.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap()
    .finish()
    .unwrap();
    assert_eq!(closed.frozen(), long.tips());
    assert_eq!(closed.tail_len(), 0);
    assert_eq!(closed.through(), long.through());
}

/// A valid closing L-QC or V-QC that names an unheld candidate signals `CandidateRequired`. A
/// malformed L-QC or a single vote does not.
#[test]
fn unknown_predecessor_closing_quorum_signals_candidate_required_only_when_valid() {
    let old = committee::<Old>(8);
    let short = close(&old, 2);
    let long = close(&old, 3);
    let mut next = committee::<Old>(9);
    next.network_keys = old.network_keys;
    let missing = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&short),
            |_| true,
        )
        .unwrap();
    let full = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            PriorParticipation::ImmediatePredecessor,
            std::slice::from_ref(&long),
            |_| true,
        )
        .unwrap();

    // Build a valid closing L-QC and V-QC that name `long`.
    configure(&mut next, full);
    let closing_block = leader(&next, 5);
    let good_reports = vec![inherited_report::<Old>(long.tips()[0], &[]); 5];
    let valid_lqc = quorum(&next, closing_block.clone(), &good_reports);
    let subject = DigestedLeader::new::<Sha256>(&closing_block);
    let valid_votes: Vec<_> = next
        .signers
        .iter()
        .take(next.codec().view_quorum())
        .map(|signer| {
            signer
                .sign_vote(vote_body(&next, subject, Some(&good_reports[0])))
                .unwrap()
        })
        .collect();
    let vqc_messages: Vec<_> = valid_votes.iter().cloned().map(ViewMessage::Vote).collect();
    let valid_vqc = next
        .verifier
        .assemble_vqc::<_, Sha256, _>(
            &mut test_rng(),
            closing_block.clone(),
            &vqc_messages,
            &Sequential,
        )
        .unwrap();

    // Well-signed closing L-QC whose report bytes carry an invalid version.
    let bad_body = vote_body(&next, subject, Some(&Bytes::from_static(&[0])));
    let bad_votes: Vec<_> = next
        .signers
        .iter()
        .take(next.codec().view_quorum())
        .map(|signer| signer.sign_vote(bad_body.clone()).unwrap())
        .collect();
    let bad_tally = Tally::from_votes(
        subject,
        bad_votes.iter().map(|v| (v.signer(), v.body().clone())),
        next.codec(),
    )
    .unwrap();
    let bad_bundle = next
        .verifier
        .ordinary()
        .bundle(NonEmpty::try_new(bad_votes.iter().map(Vote::attestation)).unwrap())
        .unwrap();
    let malformed_lqc = Lqc::new(closing_block, bad_tally, bad_bundle, next.codec()).unwrap();

    // Run a validator machine that holds only `short`.
    let profile = Profile::new::<Old>(
        missing,
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();
    let mut machine = Machine::<Sha256, Old>::new(profile);
    let start = machine.step(Input::Start).unwrap();
    let ack = start
        .capabilities
        .into_iter()
        .find_map(|cap| match cap {
            Capability::Journal(persist) => Some(persist.job.ack()),
            _ => None,
        })
        .unwrap();
    machine.step(Input::Persisted(ack)).unwrap();

    let observe = |artifact: Artifact<Old, D>| {
        Input::Observe(vec![artifact.identify::<Sha256>(&mut Vec::new())])
    };
    let mut feed = |input| {
        let step = machine.step(input).unwrap();
        let job = step
            .capabilities
            .into_iter()
            .find_map(|cap| match cap {
                Capability::Verify(job) => Some(job),
                _ => None,
            })
            .expect("observing an artifact must issue a verify job");
        let completion =
            verify_job::<Sha256, _>(&job, &mut test_rng(), &next.verifier, &Sequential);
        let (mut capabilities, activities) = machine
            .step(Input::Verified(completion))
            .unwrap()
            .into_parts();
        while machine.work_remaining() {
            capabilities.extend(machine.poll(NonZeroUsize::MIN).unwrap().into_parts().0);
        }
        (activities, capabilities)
    };

    // An exit of a later view makes the machine ask for its own. A covering L-QC that it cannot use
    // yet leaves the request open without blame for the peer.
    let (_, capabilities) = feed(observe(Artifact::Nullification(
        next.nullification(View::new(2)),
    )));
    let request = capabilities
        .iter()
        .find_map(|capability| match capability {
            Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
            _ => None,
        })
        .expect("a stranded machine must ask for its exit");
    for _ in 0..2 {
        let proof = ViewProof::Lqc(Box::new(valid_lqc.clone()));
        let (_, capabilities) = feed(Input::ResolutionCompleted(ResolutionCompletion::new(
            request, proof,
        )));
        assert!(capabilities.iter().any(|capability| matches!(
            capability,
            Capability::Resolver(ResolverCommand::Reject(job, Refusal::Unusable)) if *job == request
        )));
    }

    // Valid closing L-QC and V-QC naming an unknown predecessor request acquisition.
    for artifact in [Artifact::Lqc(valid_lqc), Artifact::Vqc(valid_vqc)] {
        let (activities, _) = feed(observe(artifact));
        assert!(activities.iter().any(|activity| matches!(
            activity,
            Activity::CandidateRequired { id, view, certified: true }
                if *id == long.id() && *view == View::new(5)
        )));
        assert!(
            !activities
                .iter()
                .any(|a| matches!(a, Activity::Proven { .. }))
        );
    }

    // A well-signed closing L-QC with malformed reports fails verification and never
    // emits `CandidateRequired`.
    let (malformed_activities, _) = feed(observe(Artifact::Lqc(malformed_lqc)));
    assert!(
        !malformed_activities
            .iter()
            .any(|a| matches!(a, Activity::CandidateRequired { .. }))
    );

    // Individual votes do not signal `CandidateRequired`.
    let (vote_activities, _) = feed(observe(Artifact::Vote(valid_votes[0].clone())));
    assert!(
        !vote_activities
            .iter()
            .any(|a| matches!(a, Activity::CandidateRequired { .. }))
    );
}

/// A conflicting vote for a leader that names the losing candidate does not require acquiring
/// that candidate.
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
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::ImmediatePredecessor,
                choices,
                |_| true,
            )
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
        c.config = active;
        assert_eq!(c.config.predecessor(), Some(winner.id()));
    }

    // One signer votes for a different leader with a nonempty payment report or unparseable
    // phase-valid bytes. A conflicting ballot is checked only for its phase and signature.
    let block = leader(&both, 5);
    let empty = empty_report(&both);
    let body = vote_body(&both, DigestedLeader::new::<Sha256>(&block), Some(&empty));
    let base_messages: Vec<_> = both
        .signers
        .iter()
        .take(both.codec().view_quorum() - 1)
        .map(|signer| ViewMessage::Vote(signer.sign_vote(body.clone()).unwrap()))
        .collect();
    let other = leader(&rival, 5);
    let other = DigestedLeader::new::<Sha256>(&other);
    let suffix = child(&rival, loser.tips()[0], 10);
    let assemble = |c: &Committee<Old>, messages: &[_]| {
        c.verifier.assemble_vqc::<_, Sha256, _>(
            &mut test_rng(),
            block.clone(),
            messages,
            &Sequential,
        )
    };
    for conflict_bytes in [
        inherited_report::<Old>(loser.tips()[0], &[suffix]),
        Bytes::from_static(&[0xff, 0xaa]),
    ] {
        let mut messages = base_messages.clone();
        let conflict = vote_body(&rival, other, Some(&conflict_bytes));
        let signed = rival.signers[messages.len()].sign_vote(conflict).unwrap();
        messages.push(ViewMessage::Vote(signed.clone()));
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
}

/// An opener that holds only the losing candidate requests the winner, then seals and reopens
/// on the winner's checkpoint.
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
                .open_successor(
                    &[Some(ChainId::new(0))],
                    PriorParticipation::ImmediatePredecessor,
                    &[choice],
                    |_| true,
                )
                .unwrap()
        };

        // The first leader opens with `loser`, and the rest open with `winner`.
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

        // Each side requests the other candidate, and the first leader proves nothing.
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

        // Restart the first leader on the selected winner with its epoch 8 seal. It then proves
        // L-QCs that name the winner.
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
                max_bytes: NZUsize!(65536),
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

/// A legal rotation can alternate an honest and a faulty leader forever. The claim book keeps
/// the honest claim across a restart, and fresh proposals from the faulty leader cannot
/// displace it.
#[test]
fn opening_claims_survive_equivocation_and_restart_without_blocking_quorums() {
    deterministic::Runner::default().start(|context| async move {
        let old = committee::<Old>(8);
        let mut next = committee::<Old>(9);
        next.network_keys.clone_from(&old.network_keys);
        next.identities.clone_from(&old.identities);
        let schedule =
            LeaderSchedule::from_order([0, 1, 0, 1, 0, 1].map(Participant::new).to_vec(), 6)
                .unwrap();
        let template = next.config.clone().with_leaders(schedule).unwrap();
        configure(&mut next, template);
        let request =
            Request::<Sha256, _, _>::new(&old.config, &old.verifier, &next.verifier).unwrap();
        let open = || request.bootstrap(context.child("claims"), "validator");
        let mut book = open().await.unwrap();
        let candidate = |view| {
            let proof = quorum(&old, leader(&old, view), &vec![empty_report(&old); 5]);
            Candidate::verify::<Sha256, _>(
                &old.config,
                &old.verifier,
                &proof,
                &mut test_rng(),
                &Sequential,
            )
            .unwrap()
            .finish()
            .unwrap()
        };

        // Claim our own candidate and one withheld candidate.
        let own = candidate(5);
        book.remember(&own).await.unwrap();
        let hint = |c: &Candidate<D>, view, certified| Activity::<Old, D>::CandidateRequired {
            id: c.id(),
            view: View::new(view),
            certified,
        };
        let withheld = candidate(6);
        assert_eq!(
            book.needed(&hint(&withheld, 1, false)).await.unwrap(),
            Some(withheld.id())
        );

        // Crash before even receiving the requested data. The slot is already bound.
        drop(book);
        let mut book = open().await.unwrap();
        let honest = candidate(7);
        assert_eq!(
            book.needed(&hint(&honest, 2, false)).await.unwrap(),
            Some(honest.id())
        );
        book.remember(&honest).await.unwrap();

        // Once the honest candidate is claimed, the faulty leader's proposals claim nothing
        // more. A certified hint still claims the winner.
        for turn in 1..=12 {
            let other = candidate(7 + turn);
            assert_eq!(
                book.needed(&hint(&other, 2 * turn + 1, false))
                    .await
                    .unwrap(),
                None
            );
        }
        let winner = candidate(20);
        assert_eq!(
            book.needed(&hint(&winner, 25, true)).await.unwrap(),
            Some(winner.id())
        );
        book.remember(&winner).await.unwrap();

        // A restart keeps every claim, and a successor holding them selects the winner from a
        // remote L-QC.
        drop(book);
        let book = open().await.unwrap();
        assert_eq!(book.held().unwrap(), &[own.id(), honest.id(), winner.id()]);
        let held = [own, honest, winner.clone()];
        let successor = next
            .config
            .clone()
            .open_successor(
                request.sources(),
                PriorParticipation::ImmediatePredecessor,
                &held,
                |_| true,
            )
            .unwrap();
        let mut remote = next.clone();
        let elected = next
            .config
            .clone()
            .open_successor(
                request.sources(),
                PriorParticipation::ImmediatePredecessor,
                std::slice::from_ref(&winner),
                |_| true,
            )
            .unwrap();
        configure(&mut remote, elected);
        let proof = quorum(&remote, leader(&remote, 1), &[]);
        configure(&mut next, successor);
        let selected = Selected::verify::<Sha256, _>(
            &next.config,
            &next.verifier,
            &proof,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        assert_eq!(selected.candidate().id(), winner.id());
    });
}
