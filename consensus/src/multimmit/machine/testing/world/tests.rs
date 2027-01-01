//! Deterministic world scenarios: crash-prefix recovery, the publication successor matrix, and
//! replayable fault schedules.

use super::{
    fuzz::{crash_cut, exercise, exercise_prefix_crash, malformed_completion},
    *,
};
use crate::multimmit::{
    algebra::FinalTips,
    machine::testing::{VerifyJobExt as _, fixtures::unsigned_da_certificate},
    types::{Activity, DigestedLeader, FinalityId, LqcProof},
};
use commonware_invariants::minifuzz;

#[test]
fn signing_oracle_detects_missing_or_swapped_directed_votes() {
    let producers = vec![Participant::new(2), Participant::new(5)];
    let protocol = TestConfig::new(PARTICIPANTS)
        .producers(producers.clone())
        .build();
    let requests = producers
        .iter()
        .enumerate()
        .map(|(index, producer)| {
            let header = TransactionBlockHeader::new(
                protocol.epoch(),
                ChainId::new(index as u32),
                Height::new(1),
                protocol.genesis().tips()[index].digest(),
                digest(b"vote"),
            )
            .unwrap();
            SignRequest::DaVote(Arc::new(SignedTransactionBlock::new(
                header,
                attestation(producer.get()),
            )))
        })
        .collect::<Vec<_>>();
    let artifacts = requests
        .iter()
        .map(|request| Arc::new(sign(request, 0)))
        .collect::<Vec<_>>();

    // The independently derived publication matches the reducer's and differs from a reordered
    // or truncated send.
    let expected = expected_publication(&requests, &artifacts, &producers);
    let actual = Publication::signed(&requests, &artifacts.into(), &protocol).unwrap();
    assert_eq!(actual, expected);
    let Publication::Send(sends) = actual else {
        panic!("DA votes must publish as directed sends")
    };
    assert_ne!(
        expected,
        Publication::Send(Arc::from([sends[1].clone(), sends[0].clone()]))
    );
    assert_ne!(expected, Publication::Send(Arc::from([sends[0].clone()])));
}

#[test]
#[should_panic(expected = "signature must not escape before its covering barrier")]
fn proven_cannot_expose_a_vote_before_its_barrier() {
    let fixture = Fixture::new(2);
    let mut world = World::new(&fixture);

    // Build a proven L-QC report that carries replica zero's view-one vote.
    let codec = fixture.profiles[0].codec();
    let Artifact::LeaderBlock(block) = &fixture.artifacts[VIEW_ONE_LEADER] else {
        unreachable!()
    };
    let votes = fixture.artifacts[VIEW_ONE_HONEST_VOTES..VIEW_ONE_BYZANTINE_FULL]
        .iter()
        .map(|artifact| match artifact {
            Artifact::Vote(vote) => vote,
            _ => unreachable!(),
        });
    let lqc = symbolic_lqc(block.block().clone(), votes, codec);
    let id = lqc.id::<Sha256>();
    let fact = FinalTips::from_lqc::<Sha256, _>(&lqc, codec)
        .unwrap()
        .fact(
            FinalityId::Lqc(id),
            DigestedLeader::new::<Sha256>(lqc.leader()),
            codec.view_quorum(),
            codec,
        )
        .unwrap();
    let report = Activity::Proven {
        proof: LqcProof::new(id, Arc::new(Artifact::Lqc(lqc))).unwrap(),
        fact,
        records: Arc::from([]),
    };

    // The vote's covering barrier ends past the acknowledged cursor, so the report must panic.
    let state = &mut world.replicas[0];
    let first = &fixture.artifacts[VIEW_ONE_HONEST_VOTES];
    let Artifact::Vote(vote) = first else {
        unreachable!()
    };
    state.signature_oracle.signing_events.insert(
        first.id::<Sha256>(),
        SigningOrigin {
            sign: EffectId::from_cursor(Cursor::new(1)),
            subject: SignRequest::Vote(vote.body().clone()),
            event_cursor: Cursor::new(2),
            covering_cursor: Cursor::new(3),
        },
    );
    state.driver.acknowledged_cursor = Cursor::new(2);
    state.check_reports(&[report]);
}

#[test]
#[should_panic(expected = "producer certificate must not escape before its record is durable")]
fn receipts_need_a_durable_producer_advance() {
    let fixture = Fixture::new(2);
    let mut world = World::new(&fixture);
    let Artifact::TransactionBlock(block) = &fixture.artifacts[FIRST_TRANSACTION_BLOCK] else {
        unreachable!()
    };
    world.replicas[0].check_reports(&[Activity::Receipt {
        receipt: unsigned_da_certificate(block.header().clone()),
    }]);
}

#[test]
#[should_panic(expected = "producer must publish its own certificate durably")]
fn producer_cannot_forward_its_own_certificate() {
    let fixture = Fixture::new(2);
    let mut world = World::new(&fixture);
    let Artifact::TransactionBlock(block) = &fixture.artifacts[FIRST_TRANSACTION_BLOCK] else {
        unreachable!()
    };
    let artifact = Artifact::DaCertificate(unsigned_da_certificate(block.header().clone()));
    let request = SendRequest::new(Participant::new(1), Arc::new(artifact));
    world.queue_effects(0, [Capability::Forward(vec![request])]);
}

fn prefix_crash_plan() -> ReplayPlan {
    let (plan, _) = Scenario::new(
        6,
        from_fn(|replica| ReplicaKnobs {
            proposal_first: [true, false, true][replica],
            newest_verification: [false, true, false][replica],
            reverse_votes: [true, false, true][replica],
            byzantine_full: [true, true, true][replica],
            reverse_blocks: [true, false, true][replica],
            malformed: malformed_completion(3, replica),
            crash: [
                Some(BarrierCut::BeforeAppend),
                Some(BarrierCut::AfterAppend),
                Some(BarrierCut::AfterAck),
            ][replica],
        }),
    )
    .run();
    plan
}

#[rstest::rstest]
#[case::certificate(true)]
#[case::vote(false)]
fn crash_after_append_reseeds_the_validator(#[case] certificate: bool) {
    // The first and third transaction blocks belong to chain zero.
    let mut fixture = Fixture::new(3);
    let first = FIRST_TRANSACTION_BLOCK;
    if certificate {
        let Artifact::TransactionBlock(block) = &fixture.artifacts[first] else {
            unreachable!()
        };
        fixture.artifacts[first] =
            Artifact::DaCertificate(unsigned_da_certificate(block.header().clone()));
    }

    // Append the certificate or vote reservation, then crash before the plane gets the update.
    let mut world = World::new(&fixture);
    let replica = 1;
    let order = CompletionOrder::Oldest;
    let deliver = |world: &mut World<'_>, artifact| {
        let message = Action::new(replica, ActionKind::Deliver { artifact });
        world.apply(message);
        world.apply(Action::new(
            replica,
            ActionKind::Verify { order, valid: true },
        ));

        // A duplicate flushes the observation to the plane before the machine polls its offer.
        world.apply(message);
    };
    world.apply(Action::new(replica, ActionKind::Start));
    world.drive(replica, Until::Quiesce, order, order, false);
    deliver(&mut world, first);
    world.drive(replica, Until::Persist, order, order, false);
    world.apply(Action::new(replica, ActionKind::CrashAfterAppend));
    world.drive(replica, Until::Quiesce, order, order, false);

    // Inspect the plane before the machine can filter out a repeated vote.
    let seen = world.replicas[replica].counters.validations;
    deliver(&mut world, if certificate { first + 2 } else { first });
    assert_eq!(world.replicas[replica].counters.validations, seen + 1);
    let driver = &mut world.replicas[replica].driver;
    let progress = driver.runner.inspect().chain_progress()[0];
    let offer = driver.validators[0].offer();
    if certificate {
        assert_eq!(progress.certified(), Height::new(1));
        assert_eq!(offer.ready_through, Height::new(2));
    } else {
        assert_eq!(progress.da_voted(), Height::new(1));
        assert!(offer.candidates.is_empty());
    }
}

#[test]
fn crash_prefix_boundaries_recover_and_replay() {
    let plan = prefix_crash_plan();
    let fixture = Fixture::new(plan.blocks);
    for family in 0..5 {
        for flags in [0, 1, 4, 7] {
            exercise_prefix_crash(&fixture, &plan, [family, 17, flags]);
        }
    }
}

#[test]
fn crash_prefix_can_interrupt_recovery() {
    let plan = prefix_crash_plan();
    let fixture = Fixture::new(plan.blocks);
    let crash = plan
        .actions
        .iter()
        .position(|action| matches!(action.kind, ActionKind::CrashAndRestore))
        .expect("the scenario must contain a recovery prefix");
    let mut world = World::replay(&fixture, &plan.actions[..=crash]);
    let replica = plan.actions[crash].replica;
    assert!(
        world.replicas[replica]
            .publication_oracle
            .recovery_expected
            .is_some()
    );

    // Crash again while recovery's publications are still expected, then drain.
    world.apply(Action::new(replica, ActionKind::CrashAndRestore));
    world.drive(
        replica,
        Until::Quiesce,
        CompletionOrder::Oldest,
        CompletionOrder::Oldest,
        true,
    );
    world.assert_locally_drained(replica);
}

#[test]
#[should_panic(expected = "signature must not escape before its covering barrier")]
fn crash_prefix_oracle_rejects_unacknowledged_signature() {
    let plan = prefix_crash_plan();
    let fixture = Fixture::new(plan.blocks);
    let mut world = World::replay(&fixture, &plan.actions);
    let replica = 0;
    let state = &mut world.replicas[replica];
    let artifact = *state
        .signature_oracle
        .exposed_signatures
        .values()
        .find(|artifact| {
            !state
                .signature_oracle
                .externally_injected
                .contains(*artifact)
        })
        .expect("the scenario must expose a locally signed artifact");

    // Move its covering barrier past the acknowledged cursor.
    let origin = state
        .signature_oracle
        .signing_events
        .get_mut(&artifact)
        .unwrap();
    origin.covering_cursor = Cursor::new(state.driver.acknowledged_cursor.get() + 1);
    world.assert_invariants(replica);
}

mod successor_matrix {
    use super::*;
    use crate::{
        multimmit::machine::{durability::ChangeKind, testing::fixtures::DischargeFamily},
        types::ViewDelta,
    };

    /// The suite these tests run on.
    type Suite = FnDsa;

    /// A durable fact family that discharges a predecessor publication.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum SuccessorFamily {
        Da,
        ForwardedExit,
        ViewRetention,
        FinalityFloor,
    }

    /// A released publication with its identity and issuing generation.
    #[derive(Clone, Debug)]
    struct PublicationWitness {
        id: EffectId,
        generation: Generation,
        effect: DurableEffect<FnDsa, Digest>,
    }

    /// Returns the persistence job of the only barrier `step` stages.
    fn only_persist(step: &Step<FnDsa, Digest>) -> PersistJob<FnDsa, Digest> {
        let jobs = step
            .capabilities()
            .iter()
            .filter_map(|effect| match effect {
                Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            jobs.len(),
            1,
            "the isolated transition must stage one barrier"
        );
        jobs.into_iter().next().unwrap()
    }

    /// Returns the publication reserved by the barrier's forwarding event.
    fn forwarded_publication(job: &PersistJob<FnDsa, Digest>) -> EffectId {
        job.events()
            .iter()
            .find_map(|event| match event.change() {
                Change::ArtifactForwarded { publication, .. } => Some(*publication),
                _ => None,
            })
            .expect("the barrier must stage one forwarding")
    }

    /// Acknowledges each staged barrier in order until the machine stages no more.
    fn drain_barriers(
        runner: &mut Driver<Sha256, FnDsa>,
        step: Step<FnDsa, Digest>,
    ) -> Step<FnDsa, Digest> {
        let mut step = step;
        let mut pending = VecDeque::new();
        for _ in 0..8 {
            pending.extend(
                step.capabilities()
                    .iter()
                    .filter_map(|effect| match effect {
                        Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
                        _ => None,
                    }),
            );
            let Some(job) = pending.pop_front() else {
                return step;
            };
            let acknowledged = runner.persist(&job, Until::Step);
            step = runner.settle(acknowledged, Until::Quiesce);
        }
        panic!("the staged barriers must drain within eight acknowledgements")
    }

    /// Returns the publication `id` among `effects`, panicking when it is absent.
    fn publication_witness(
        effects: &[Capability<FnDsa, Digest>],
        id: EffectId,
    ) -> PublicationWitness {
        find_publication(effects, id)
            .unwrap_or_else(|| panic!("publication {id:?} must be present in {effects:?}"))
    }

    /// Finds the publication `id` among `effects`, released directly or after its barrier's
    /// enqueue.
    fn find_publication(
        effects: &[Capability<FnDsa, Digest>],
        id: EffectId,
    ) -> Option<PublicationWitness> {
        effects.iter().find_map(|effect| {
            let job = match effect {
                Capability::Released(job) if job.issued().id() == id => Some(job.clone()),
                Capability::Journal(directive) => directive
                    .clone()
                    .release_after_enqueue
                    .into_iter()
                    .find(|job| job.issued().id() == id),
                _ => None,
            }?;
            Some(PublicationWitness {
                id,
                generation: job.issued().generation(),
                effect: job.request().clone(),
            })
        })
    }

    /// Observes `artifact`, verifies it as valid, and settles the follow-up work.
    fn authenticate_one(
        runner: &mut Driver<Sha256, FnDsa>,
        artifact: Artifact<FnDsa, Digest>,
    ) -> Step<FnDsa, Digest> {
        let observed = runner.submit(cohort::<Sha256, _>(vec![artifact])).unwrap();
        let verification = observed
            .capabilities()
            .iter()
            .find_map(|effect| match effect {
                Capability::Verify(job) => Some(job.clone()),
                _ => None,
            })
            .expect("the independently supplied artifact must require verification");
        let completed = runner
            .submit(Input::Verified(verification.all_valid()))
            .unwrap();
        runner.settle(completed, Until::Quiesce)
    }

    /// Answers recovery's request for the current view's exit with a V-QC from view one's honest
    /// votes. A V-QC exit leaves the view's own messages to the retention floor. A nullification
    /// exit would retire them.
    fn acknowledge_recovery_exit(
        fixture: &Fixture,
        runner: &mut Driver<Sha256, FnDsa>,
        recovery: &Step<FnDsa, Digest>,
    ) {
        let resolution = recovery
            .capabilities()
            .iter()
            .find_map(|effect| match effect {
                Capability::Resolver(ResolverCommand::Resolve(job)) => Some(*job),
                _ => None,
            })
            .expect("recovery must request the exact current-view exit");
        assert_eq!(resolution.view(), View::new(1));
        let Artifact::LeaderBlock(leader) = &fixture.artifacts[VIEW_ONE_LEADER] else {
            unreachable!("the fixture must hold the view-one leader block here")
        };
        let votes = (0..HONEST)
            .map(
                |signer| match &fixture.artifacts[VIEW_ONE_HONEST_VOTES + signer] {
                    Artifact::Vote(vote) => {
                        crate::multimmit::types::ViewMessage::Vote(vote.clone())
                    }
                    _ => unreachable!("the fixture must hold the view-one honest votes here"),
                },
            )
            .collect::<Vec<_>>();
        let certificate = symbolic_vqc(leader.block().clone(), &votes, runner.profile().codec());
        let resolving = runner
            .submit(Input::ResolutionCompleted(ResolutionCompletion::new(
                resolution.issued(),
                resolution.view(),
                ViewProof::Vqc(Box::new(certificate)),
            )))
            .unwrap();
        let verification = resolving
            .capabilities()
            .iter()
            .find_map(|effect| match effect {
                Capability::Verify(job) => Some(job.clone()),
                _ => None,
            })
            .expect("the resolved exit must still be authenticated");
        let completed = runner
            .submit(Input::Verified(verification.all_valid()))
            .unwrap();
        let forwarding = runner.settle(completed, Until::Quiesce);
        let drained = drain_barriers(runner, forwarding);
        assert!(drained.capabilities().iter().all(|effect| {
            !matches!(
                effect,
                Capability::Verify(_) | Capability::Resolver(ResolverCommand::Resolve(_))
            )
        }));
    }

    /// Starts a machine whose durable outbox holds a predecessor publication for `family`, and
    /// returns the machine with the publication as recovery reissued it.
    fn prepare_publication_case(
        fixture: &Fixture,
        family: SuccessorFamily,
    ) -> (Driver<Sha256, FnDsa>, PublicationWitness) {
        // Build a profile and the predecessor publication the family's successor discharges.
        let tuning = Tuning {
            view_timeout: Duration::from_secs(1),
            production_interval: Duration::from_millis(100),
            view_retention: if family == SuccessorFamily::ViewRetention {
                ViewDelta::new(1)
            } else {
                Tuning::default().view_retention
            },
            ..Tuning::default()
        };
        let protocol = fixture.profiles[0].protocol().clone();
        let role = if family == SuccessorFamily::Da {
            Role::Validator(protocol.producer(ChainId::new(0)).unwrap())
        } else {
            Role::Observer
        };
        let profile = Profile::new::<FnDsa>(protocol, role, tuning).unwrap();
        let epoch = profile.protocol().epoch();
        let predecessor = match family {
            SuccessorFamily::Da => {
                let genesis = profile.protocol().genesis().tips()[0];
                let header = TransactionBlockHeader::new(
                    epoch,
                    genesis.chain(),
                    Height::new(1),
                    genesis.digest(),
                    digest(b"matrix DA predecessor"),
                )
                .unwrap();
                Artifact::TransactionBlock(SignedTransactionBlock::new(header, attestation(0)))
            }
            SuccessorFamily::ForwardedExit => {
                Artifact::Nullification(unsigned_nullification(Round::new(epoch, View::new(1))))
            }
            SuccessorFamily::ViewRetention | SuccessorFamily::FinalityFloor => {
                fixture.artifacts[VIEW_ONE_HONEST_VOTES].clone()
            }
        };
        let effect = DurableEffect::broadcast(Arc::new(predecessor));

        // Start the machine and make the predecessor publication durable.
        let mut runner = Driver::new(profile);
        let started = runner.submit(Input::Start).unwrap();
        runner.persist(&only_persist(&started), Until::Step);

        let initial = if family == SuccessorFamily::ForwardedExit {
            let forwarding = authenticate_one(
                &mut runner,
                Artifact::Nullification(unsigned_nullification(Round::new(epoch, View::new(1)))),
            );

            // The exit derives beside the forwarding it reads, so the publication belongs to
            // the forwarding event, not to the barrier's last cursor.
            let publication = publication_witness(
                forwarding.capabilities(),
                forwarded_publication(&only_persist(&forwarding)),
            );
            assert_eq!(publication.effect, effect);
            drain_barriers(&mut runner, forwarding);
            publication
        } else {
            let reserved = runner.reserve(effect.clone()).unwrap();
            let reservation = only_persist(&reserved);
            let publication = publication_witness(
                reserved.capabilities(),
                EffectId::from_cursor(reservation.last_cursor()),
            );
            assert_eq!(publication.effect, effect);
            runner.persist(&reservation, Until::Step);
            publication
        };

        // Recovery reissues the predecessor in a new generation.
        let recovery = runner.crash_and_restore().unwrap();
        let recovered = runner.persist(&only_persist(&recovery), Until::Step);
        let reissued = publication_witness(recovered.capabilities(), initial.id);
        assert_eq!(reissued.effect, initial.effect);
        assert_ne!(reissued.generation, initial.generation);

        if family == SuccessorFamily::ViewRetention {
            acknowledge_recovery_exit(fixture, &mut runner, &recovery);
        }
        (runner, reissued)
    }

    /// Stages the barrier whose durable fact discharges the predecessor of `family`, with the
    /// replacement publication it reserves, if any.
    fn successor_barrier(
        fixture: &Fixture,
        runner: &mut Driver<Sha256, Suite>,
        family: SuccessorFamily,
    ) -> (
        PersistJob<Suite, Digest>,
        Option<DurableEffect<Suite, Digest>>,
    ) {
        let epoch = runner.profile().protocol().epoch();
        match family {
            SuccessorFamily::Da => {
                let genesis = runner.profile().protocol().genesis().tips()[0];
                let header = TransactionBlockHeader::new(
                    epoch,
                    genesis.chain(),
                    Height::new(1),
                    genesis.digest(),
                    digest(b"matrix DA predecessor"),
                )
                .unwrap();
                let certificate = Artifact::DaCertificate(unsigned_da_certificate(header));
                let expected = DurableEffect::broadcast(Arc::new(certificate.clone()));
                let step = authenticate_one(runner, certificate);
                let barrier = only_persist(&step);

                // The certificate is published only once its record is durable.
                assert!(
                    find_publication(
                        step.capabilities(),
                        EffectId::from_cursor(barrier.last_cursor())
                    )
                    .is_none()
                );
                (barrier, Some(expected))
            }
            SuccessorFamily::ForwardedExit => {
                let certificate = Artifact::Nullification(unsigned_nullification(Round::new(
                    epoch,
                    View::new(3),
                )));
                let expected = DurableEffect::broadcast(Arc::new(certificate.clone()));
                let step = authenticate_one(runner, certificate);
                let barrier = only_persist(&step);
                let released = publication_witness(
                    step.capabilities(),
                    EffectId::from_cursor(barrier.last_cursor()),
                );
                assert_eq!(released.generation, barrier.generation());
                assert_eq!(released.effect, expected);
                (barrier, Some(expected))
            }
            SuccessorFamily::ViewRetention => {
                let first = Artifact::Nullification(unsigned_nullification(Round::new(
                    epoch,
                    View::new(2),
                )));
                let forwarded = authenticate_one(runner, first);
                let drained = drain_barriers(runner, forwarded);

                // Only acknowledgement bookkeeping remains. The first exit stages nothing
                // further and owes no publication.
                assert!(!drained.capabilities().iter().any(|effect| matches!(
                    effect,
                    Capability::Journal(_) | Capability::Released(_)
                )));

                let second = Artifact::Nullification(unsigned_nullification(Round::new(
                    epoch,
                    View::new(3),
                )));
                let target = authenticate_one(runner, second);
                let barrier = only_persist(&target);

                // The exit that retires the aged publication stages beside the forwarding fact
                // it reads.
                assert_eq!(
                    barrier
                        .events()
                        .iter()
                        .map(|event| event.change().kind())
                        .collect::<Vec<_>>(),
                    [ChangeKind::ArtifactForwarded, ChangeKind::ViewAdvanced]
                );
                assert!(target.capabilities().iter().all(|effect| {
                    !matches!(effect, Capability::Released(job)
                    if job.issued().id() == EffectId::from_cursor(barrier.last_cursor()))
                }));
                (barrier, None)
            }
            SuccessorFamily::FinalityFloor => {
                // Verify view two's leader and votes to schedule its V-QC and L-QC.
                let artifacts = core::iter::once(fixture.artifacts[VIEW_TWO_LEADER].clone())
                    .chain(
                        (0..HONEST)
                            .map(|signer| fixture.artifacts[VIEW_TWO_VOTES + signer].clone()),
                    )
                    .collect::<Vec<_>>();
                let observed = runner.submit(cohort::<Sha256, _>(artifacts)).unwrap();
                let verification = observed
                    .capabilities()
                    .iter()
                    .find_map(|effect| match effect {
                        Capability::Verify(job) => Some(job.clone()),
                        _ => None,
                    })
                    .unwrap();
                let verified = runner
                    .submit(Input::Verified(verification.all_valid()))
                    .unwrap();
                let ready = runner.settle(verified, Until::Quiesce);
                let vqc = ready
                    .capabilities()
                    .iter()
                    .find_map(|effect| match effect {
                        Capability::Crypto(CryptoJob::AggregateVqc(job)) => Some(job.clone()),
                        _ => None,
                    })
                    .expect("the full-vote cohort must schedule its earlier V-QC");

                // The finalized pool may release its aggregation with the same settle that
                // scheduled the V-QC, or only after the covering barrier is acknowledged.
                let aggregation = ready.capabilities().iter().find_map(|effect| match effect {
                    Capability::Crypto(CryptoJob::AggregateLqc(job)) => Some(job.clone()),
                    _ => None,
                });
                let ready = if ready
                    .capabilities()
                    .iter()
                    .any(|effect| matches!(effect, Capability::Journal(_)))
                {
                    let acknowledged = runner.persist(&only_persist(&ready), Until::Step);
                    runner.settle(acknowledged, Until::Quiesce)
                } else {
                    ready
                };
                let aggregation = aggregation
                    .or_else(|| {
                        ready.capabilities().iter().find_map(|effect| match effect {
                            Capability::Crypto(CryptoJob::AggregateLqc(job)) => Some(job.clone()),
                            _ => None,
                        })
                    })
                    .expect("the view-two full votes must schedule one L-QC");

                // Complete and forward the V-QC.
                let certificate = symbolic_vqc(
                    vqc.leader().clone(),
                    &vqc.messages().collect::<Vec<_>>(),
                    runner.profile().codec(),
                );
                let completed = runner
                    .submit(Input::Crypto(CryptoCompletion::Vqc(Box::new(
                        VqcAggregateCompletion::prepare::<Sha256>(
                            &vqc,
                            certificate,
                            runner.profile().codec(),
                        )
                        .expect("symbolic V-QCs must match their transcripts"),
                    ))))
                    .unwrap();
                let completed = runner.settle(completed, Until::Quiesce);
                let forwarded = drain_barriers(runner, completed);
                assert!(runner.machine().durable.state.vqc_forwarded(View::new(2)));
                assert!(
                    forwarded
                        .capabilities()
                        .iter()
                        .all(|effect| { !matches!(effect, Capability::Journal(_)) })
                );

                // Complete the L-QC and acknowledge barriers until one advances the finality
                // floor. That barrier releases no replacement publication.
                let certificate = symbolic_lqc(
                    aggregation.leader().clone(),
                    aggregation.votes(),
                    runner.profile().codec(),
                );
                let created = runner
                    .submit(Input::Crypto(CryptoCompletion::Lqc(Box::new(
                        LqcAggregateCompletion::prepare::<Sha256>(
                            &aggregation,
                            certificate,
                            runner.profile().codec(),
                        )
                        .expect("symbolic L-QCs must match their votes"),
                    ))))
                    .unwrap();
                let mut step = runner.settle(created, Until::Quiesce);
                for iteration in 0..4 {
                    let barrier = step
                        .capabilities()
                        .iter()
                        .find_map(|effect| match effect {
                            Capability::Journal(PersistDirective { job, .. }) => Some(job.clone()),
                            _ => None,
                        })
                        .unwrap_or_else(|| {
                            panic!(
                                "the finality path must progress past {iteration} barriers: {:?}",
                                step.capabilities()
                            )
                        });
                    if barrier
                        .events()
                        .iter()
                        .any(|event| matches!(event.change(), Change::FinalityFloorAdvanced { .. }))
                    {
                        assert!(step.capabilities().iter().all(|effect| {
                            !matches!(effect, Capability::Released(job)
                            if job.issued().id() == EffectId::from_cursor(barrier.last_cursor()))
                        }));
                        return (barrier, None);
                    }
                    let acknowledged = runner.persist(&barrier, Until::Step);
                    step = runner.settle(acknowledged, Until::Quiesce);
                }
                panic!(
                    "the admitted L-QC must stage a finality-floor successor within four barriers"
                )
            }
        }
    }

    /// Crashes and restores the machine, and returns the recovery generation with the reissued
    /// publications among `ids`.
    fn recover_publications(
        runner: &mut Driver<Sha256, FnDsa>,
        ids: &BTreeSet<EffectId>,
    ) -> (u64, BTreeMap<EffectId, PublicationWitness>) {
        let recovery = runner.crash_and_restore().unwrap();
        let recovery_barrier = only_persist(&recovery);
        let released = runner.persist(&recovery_barrier, Until::Step);
        let generation = runner.inspect().generation();
        let publications = released
            .capabilities()
            .iter()
            .filter_map(|effect| match effect {
                Capability::Released(job) if ids.contains(&job.issued().id()) => Some((
                    job.issued().id(),
                    PublicationWitness {
                        id: job.issued().id(),
                        generation: job.issued().generation(),
                        effect: job.request().clone(),
                    },
                )),
                _ => None,
            })
            .collect();
        (generation.get(), publications)
    }

    /// Checks that recovery after `cut` of the successor barrier reissues exactly the
    /// publications the durable prefix still owes.
    fn run_successor_case(fixture: &Fixture, family: SuccessorFamily, cut: BarrierCut) {
        // The predecessor carries the family's discharge rule.
        let (mut runner, predecessor) = prepare_publication_case(fixture, family);
        let predicate = match family {
            SuccessorFamily::Da => DischargeFamily::BlockCertifiedAtLeast,
            SuccessorFamily::ForwardedExit => DischargeFamily::ExitReplacedAfter,
            SuccessorFamily::ViewRetention | SuccessorFamily::FinalityFloor => {
                DischargeFamily::ViewRetired
            }
        };
        let snapshot = runner.machine().live_snapshot_for_test();
        let discharges = snapshot.outbox()[&predecessor.id].discharges();
        assert!(
            discharges
                .iter()
                .any(|rule| DischargeFamily::of(&rule.until()) == predicate)
        );

        // Stage the successor barrier and stop it at `cut`.
        let (target, replacement) = successor_barrier(fixture, &mut runner, family);
        if replacement.is_some() {
            // A replacement publication is identified by the barrier's only event.
            assert_eq!(target.last_cursor(), target.previous().next().unwrap());
        }

        let replacement_id = EffectId::from_cursor(target.last_cursor());
        match cut {
            BarrierCut::BeforeAppend => {}
            BarrierCut::AfterAppend => runner.append(&target).unwrap(),
            BarrierCut::AfterAck => {
                let acknowledged = runner.persist(&target, Until::Step);
                if family == SuccessorFamily::Da {
                    let released = publication_witness(acknowledged.capabilities(), replacement_id);
                    assert_eq!(released.generation, target.generation());
                    assert_eq!(replacement.as_ref(), Some(&released.effect));
                }
            }
        }

        // Recovery reissues the predecessor when the cut lost the successor, and otherwise only
        // the replacement, if any.
        let mut ids = BTreeSet::from([predecessor.id]);
        if replacement.is_some() {
            ids.insert(replacement_id);
        }
        let (recovery_generation, actual) = recover_publications(&mut runner, &ids);
        assert!(
            actual.iter().all(|(id, publication)| {
                *id == publication.id
                    && publication.generation == Generation::new(recovery_generation)
            }),
            "reissued publications must carry the recovery generation for {family:?} at {cut:?}: recovery generation {recovery_generation}, publications {actual:?}"
        );
        let actual = actual
            .into_iter()
            .map(|(id, publication)| (id, publication.effect))
            .collect::<BTreeMap<_, _>>();
        let expected = cut.recovered(
            BTreeMap::from([(predecessor.id, predecessor.effect)]),
            replacement
                .map(|effect| BTreeMap::from([(replacement_id, effect)]))
                .unwrap_or_default(),
        );
        assert_eq!(
            actual, expected,
            "recovery must reissue the owed publications for {family:?} at {cut:?}"
        );
    }

    #[test]
    fn publication_successor_family_by_cut_matrix_is_complete() {
        let fixture = Fixture::new(2);
        let families = [
            SuccessorFamily::Da,
            SuccessorFamily::ForwardedExit,
            SuccessorFamily::ViewRetention,
            SuccessorFamily::FinalityFloor,
        ];
        let cuts = BarrierCut::ALL;
        let mut covered = BTreeSet::new();
        for family in families {
            for cut in cuts {
                run_successor_case(&fixture, family, cut);
                assert!(covered.insert((family, cut)));
            }
        }
        let expected = families
            .into_iter()
            .flat_map(|family| cuts.into_iter().map(move |cut| (family, cut)))
            .collect::<BTreeSet<_>>();
        assert_eq!(covered, expected);
    }
}

#[test]
fn poll_budget_changes_latency_not_durable_semantics() {
    let mut expected: Option<DurableOutcome> = None;
    for budget in [1, 2, 17, usize::MAX] {
        let (_, durable) = Scenario {
            poll_budget: NonZeroUsize::new(budget).unwrap(),
            ..Scenario::new(
                4,
                from_fn(|replica| ReplicaKnobs {
                    proposal_first: [true, false, true][replica],
                    newest_verification: [false, true, false][replica],
                    reverse_votes: [false, true, true][replica],
                    byzantine_full: [true, false, true][replica],
                    reverse_blocks: [true, false, true][replica],
                    malformed: malformed_completion(0, replica),
                    crash: [
                        Some(BarrierCut::BeforeAppend),
                        Some(BarrierCut::AfterAppend),
                        Some(BarrierCut::AfterAck),
                    ][replica],
                }),
            )
        }
        .run();
        if let Some(expected) = &expected {
            assert_eq!(
                &durable, expected,
                "poll budget {budget} must not change normalized durable or pending state"
            );
        } else {
            expected = Some(durable);
        }
    }
}

#[test]
fn restart_at_aggregation_drains_replayed_work() {
    // The retired view loses its nullification record while a durable
    // reference keeps the verified artifact cached. A retry must drain.
    exercise(&[0xa4]);

    // The same schedule with explicit prefix-crash selector bytes.
    exercise(&[0xa4, 0, 0, 0, 0, 0, 0, 0, 0xa4, 0xa4, 0xa4]);
}

#[test]
fn canonical_fault_schedule_drains_all_locally_answerable_work() {
    exercise(&[]);
}

#[test]
fn honest_replicas_keep_compatible_finality_under_replayable_faults() {
    minifuzz::Builder::default()
        .with_search_limit(16)
        .test(|u| {
            let blocks = u.int_in_range(2usize..=6)?;
            let proposal_first: [bool; REPLICAS] = u.arbitrary()?;
            let newest_verification: [bool; REPLICAS] = u.arbitrary()?;
            let reverse_votes: [bool; REPLICAS] = u.arbitrary()?;
            let byzantine_full: [bool; REPLICAS] = u.arbitrary()?;
            let reverse_blocks: [bool; REPLICAS] = u.arbitrary()?;
            let malformed_bits: u8 = u.arbitrary()?;
            let crash_bits: u8 = u.arbitrary()?;
            let (plan, durable) = Scenario::new(
                blocks,
                from_fn(|replica| ReplicaKnobs {
                    proposal_first: proposal_first[replica],
                    newest_verification: newest_verification[replica],
                    reverse_votes: reverse_votes[replica],
                    byzantine_full: byzantine_full[replica],
                    reverse_blocks: reverse_blocks[replica],
                    malformed: malformed_completion(malformed_bits, replica),
                    crash: crash_cut(crash_bits, replica),
                }),
            )
            .run();

            // The same knobs without crashes or newest-first verification reach the same
            // finality.
            let (_, canonical) = Scenario::new(
                blocks,
                from_fn(|replica| ReplicaKnobs {
                    proposal_first: proposal_first[replica],
                    newest_verification: [false; REPLICAS][replica],
                    reverse_votes: reverse_votes[replica],
                    byzantine_full: byzantine_full[replica],
                    reverse_blocks: reverse_blocks[replica],
                    malformed: malformed_completion(malformed_bits, replica),
                    crash: [None; REPLICAS][replica],
                }),
            )
            .run();
            assert_eq!(&durable.finality, &canonical.finality);
            assert_eq!(
                durable.inspections[0].finality_floor(),
                canonical.inspections[0].finality_floor(),
            );

            // The schedule replays to a drained world with the same durable outcome.
            let replay_fixture = Fixture::new(plan.blocks);
            let replayed = World::replay(&replay_fixture, &plan.actions);
            for replica in 0..REPLICAS {
                replayed.assert_locally_drained(replica);
            }
            assert_eq!(replayed.durable_outcome(), durable);
            Ok(())
        });
}
