//! Voter actor tests over its inputs, scheduling, and crypto dispatch, without a network.

use super::{
    ChainUpdate, Fatal, Planes, TestEvent, TestHooks,
    app::AppExecutor,
    chains::ChainTasks,
    crypto::{CryptoExecutor, CryptoOutcome},
    live::Live,
    persist::{Ledger, Persistence},
    sources::{Arm, ObservedBatch, Probe, ReadinessCursor, RuntimeEvent, Source},
    timers::Timers,
    verification::VerificationQueue,
};
use crate::{
    Epochable as _,
    multimmit::{
        actors::{
            ingress, resolver,
            util::{Tether, offload},
            verifier::{self, verify},
            voter::{
                VoterLimits, blocked_counter,
                da_recovery::DaUpdate,
                egress::Egress,
                mailbox::{Completed, Endpoints, Mailbox, Observed},
                persistence::{self, CheckpointOrigin, Output, checkpoint_span},
                tasks::{TaskClass, TaskLimits, TaskReservations},
                telemetry::{Correlation, PeerActivity, Telemetry, metrics::Metrics},
            },
        },
        config::{Parameters, Profile, Role, Tuning},
        machine::{
            Capability, CertificateCompletion, CertificateJob, ChainCommand, CoreState, CoreTurn,
            Cursor, DaVotesOffer, DurableEffect, DurableJob, EffectId, Generation, Input, Issued,
            JobId, Lane, Observation, PersistJob, Publication, Refusal, ResolutionCompletion,
            ResolutionJob, ResolverCommand, SendRequest, SignRequest, SigningCompletion,
            TimerCommand, VerificationItem, VerificationTicket, VerifyJob,
        },
        mocks::{Committee, Fixture, FnDsa, MockApplication, RecordingRelay, RecordingReporter},
        scheme::Error as SchemeError,
        storage::{Recovered, RecoveryConfig, recover},
        types::{Artifact, ChainId, PathLimits, TransactionBlockHeader, ViewProof},
        wire::Plane,
    },
    types::{Epoch, Height, Participant, Round, View},
    wots_c::{self, Authority, Catalog, Initial},
};
use commonware_actor::{Feedback, Unreliable, mailbox};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{
    Hasher as _, Sha256, Signer as _, ed25519, sha256::Digest as Sha256Digest,
};
use commonware_cryptography_wots_c::TreeLayout;
use commonware_macros::{select, test_traced};
use commonware_p2p::{
    CheckedSender, LimitedSender, Recipients, Sender,
    utils::mocks::{InertSender, NoopBlocker, inert_channel},
};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock as _, Handle, IoBufs, Metrics as _, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic,
    telemetry::traces::collector::{CollectingLayer, TraceStorage},
    tokio,
    utils::reschedule,
};
use commonware_utils::{
    NZU32, NZU64, NZUsize,
    channel::oneshot,
    sync::{Condvar, Mutex},
    test_rng,
};
use futures::{FutureExt as _, future::poll_fn};
use std::{
    collections::{BTreeMap, VecDeque},
    future::pending,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tracing::{Id, Instrument as _, Span, Subscriber, debug_span, info, info_span};
use tracing_subscriber::{Layer, layer::Context as LayerContext, prelude::*, registry::LookupSpan};

#[test]
fn observed_batches_merge_ready_cohorts_within_pool_bounds() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(81, 6).build();
        let critical = Artifact::LeaderBlock(committee.leader_block(View::new(1)));
        let bulk = Artifact::TransactionBlock(
            committee.signed_block(ChainId::new(0), Sha256::hash(&[b"coalesced body"])),
        );
        let (sender, mut receiver) = mailbox::new_unreliable(
            context.child("observations"),
            NonZeroUsize::new(16).unwrap(),
        );
        let shapes = [
            (true, 1),
            (true, 1),
            (false, 8),
            (false, 8),
            (true, 3),
            (true, 2),
            (true, 2),
            (true, 5),
            (true, 1),
            (false, 6),
            (false, 6),
            (false, 6),
        ];
        let mut expected = Vec::new();
        for (index, (view_critical, count)) in shapes.into_iter().enumerate() {
            let artifact = if view_critical { &critical } else { &bulk };
            let artifacts = vec![
                (
                    committee.identities[index % committee.identities.len()].clone(),
                    artifact.clone().identify::<Sha256>(&mut Vec::new()),
                );
                count
            ];
            expected.extend(artifacts.clone());
            assert!(
                sender
                    .enqueue(Observed {
                        artifacts,
                        span: Span::none(),
                        forwarded_at: context.current() + Duration::from_millis(16 - index as u64),
                        bytes: artifact.encode_size() * count,
                        plane: if view_critical {
                            Plane::Consensus
                        } else {
                            Plane::Data
                        },
                    })
                    .accepted()
            );
        }

        let mut carried = None;
        let mut received = Vec::new();
        for (items, cohorts, last, has_remainder) in [
            (2, 2, 1, true),
            (16, 2, 3, false),
            (3, 1, 4, true),
            (4, 2, 6, false),
            (5, 1, 7, false),
            (1, 1, 8, true),
            (12, 2, 10, true),
            (6, 1, 11, false),
        ] {
            let next = carried
                .take()
                .unwrap_or_else(|| receiver.try_recv().unwrap());
            let (batch, remainder) =
                ObservedBatch::drain(next, &mut receiver, 16, VIEW_COHORT_ITEMS.get());
            assert_eq!(batch.artifacts.len(), items);
            assert_eq!(batch.spans.len(), cohorts);
            assert_eq!(remainder.is_some(), has_remainder);
            assert_eq!(
                batch.forwarded_at,
                context.current() + Duration::from_millis(16 - last)
            );
            assert_eq!(
                batch.bytes,
                batch
                    .artifacts
                    .iter()
                    .map(|(_, identified)| identified.artifact.encode_size())
                    .sum::<usize>()
            );
            received.extend(batch.artifacts);
            carried = remainder;
        }
        assert_eq!(received, expected);
        assert!(carried.is_none());
        assert!(receiver.try_recv().is_err());
    });
}

#[test]
fn observed_batches_keep_parent_proposal_groups_atomic() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(82, 6).build();
        let parent = committee.vqc(View::new(1));
        let proposal = committee.leader_block_with_parent(View::new(2), &parent);
        let pair = vec![Artifact::Vqc(parent), Artifact::LeaderBlock(proposal)];
        let singleton = Artifact::Nullification(committee.nullification(View::new(1)));
        for (label, prefix, max_items, expected_batches) in [
            ("merged", 1, 16, vec![(3, 2)]),
            ("carried", 3, 16, vec![(3, 1), (2, 1)]),
            ("configured_bound", 1, 2, vec![(1, 1), (2, 1)]),
        ] {
            let (sender, mut receiver) =
                mailbox::new_unreliable(context.child(label), NonZeroUsize::new(2).unwrap());
            let mut expected = Vec::new();
            for (plane, artifacts) in [
                (Plane::Certificate, vec![singleton.clone(); prefix]),
                (Plane::Consensus, pair.clone()),
            ] {
                let bytes = artifacts.iter().map(Artifact::encoded_len).sum();
                let artifacts = artifacts
                    .into_iter()
                    .map(|artifact| {
                        (
                            committee.identities[0].clone(),
                            artifact.identify::<Sha256>(&mut Vec::new()),
                        )
                    })
                    .collect::<Vec<_>>();
                expected.extend(artifacts.clone());
                assert!(
                    sender
                        .enqueue(Observed {
                            artifacts,
                            bytes,
                            plane,
                            span: Span::none(),
                            forwarded_at: context.current(),
                        })
                        .accepted()
                );
            }
            let mut carried = None;
            let mut received = Vec::new();
            for (items, cohorts) in expected_batches {
                let first = carried
                    .take()
                    .unwrap_or_else(|| receiver.try_recv().unwrap());
                let (batch, remainder) =
                    ObservedBatch::drain(first, &mut receiver, max_items, VIEW_COHORT_ITEMS.get());
                assert_eq!(batch.artifacts.len(), items);
                assert_eq!(batch.spans.len(), cohorts);
                assert_eq!(
                    batch.bytes,
                    batch
                        .artifacts
                        .iter()
                        .map(|(_, identified)| identified.artifact.encoded_len())
                        .sum::<usize>()
                );
                received.extend(batch.artifacts);
                carried = remainder;
            }
            assert_eq!(received, expected);
            assert!(carried.is_none());
            assert!(receiver.try_recv().is_err());
        }
    });
}

#[test]
fn ready_persistence_successor_enters_the_ongoing_core_cycle() {
    with_ready_journal(false, async |fixture| {
        let first_ack = fixture.first.ack;
        let appended = fixture.driver.persistence.ledger().outstanding();
        let pending = appended - 1;
        let ReadyFixture { mut driver, .. } = fixture.admit_first();
        driver.drive_core_cycle().await.unwrap();
        let services = driver.hooks.services();
        assert_eq!(
            services.first().map(|(_, lane)| *lane),
            Some(Lane::PersistenceCompletion)
        );
        assert!(
            driver.persistence.ledger().outstanding() < pending,
            "a ready FIFO successor must enter the core during the cycle that frees its admission slot"
        );
        while driver.machine.has_runnable_work() {
            driver.drive_core_cycle().await.unwrap();
        }
        let services = driver.hooks.services();
        assert!(services.windows(2).all(|pair| pair[0].0 == pair[1].0));
        assert!(
            services
                .iter()
                .filter(|(_, lane)| *lane == Lane::PersistenceCompletion)
                .count()
                >= 2
        );
        let acknowledgements = driver
            .hooks
            .events()
            .into_iter()
            .filter_map(|event| match event {
                TestEvent::Acknowledged { ack } => Some(ack),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(acknowledgements[0], first_ack);
        assert!(
            acknowledgements
                .windows(2)
                .all(|pair| pair[0].cursor() <= pair[1].cursor())
        );
        assert_eq!(acknowledgements.len(), appended);
        assert_eq!(driver.persistence.ledger().outstanding(), 0);
    });
}

#[test]
fn ready_heartbeat_is_serviced_between_component_quanta() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            context,
            ..
        } = fixture.admit_first();
        driver.timers.set_heartbeat(context.current());
        let mut cursor = ReadinessCursor::at(Source::Heartbeat);
        driver.drive_core_cycle().await.unwrap();
        let first_quanta = *driver.hooks.work_quanta.lock();
        let work_remained = driver.machine.has_runnable_work();
        let Some(event @ RuntimeEvent::Heartbeat) = driver.next_event(&mut cursor).await else {
            panic!("the expired heartbeat must be ready at the runtime boundary");
        };
        driver.handle_runtime_event(event).unwrap();
        assert!(driver.timers.heartbeat_at() > context.current());
        while driver.machine.has_runnable_work() {
            driver.drive_core_cycle().await.unwrap();
        }
        assert!(
            *driver.hooks.work_quanta.lock() >= 2,
            "the fixture must exercise multiple semantic quanta"
        );
        assert!(
            work_remained,
            "the ready heartbeat must be handled before draining the runnable semantic work (ran {first_quanta} quanta)"
        );
        assert_eq!(
            first_quanta, 1,
            "a ready runtime source must be reconsidered after one component quantum"
        );
    });
}

#[test]
fn retired_timeout_cannot_consume_a_refilled_signing_key() {
    type Forest = TreeLayout<2, 3>;
    type Suite = crate::multimmit::scheme::wots_c::Scheme<ed25519::PublicKey, Forest>;
    deterministic::Runner::timed(Duration::from_secs(10)).start(|mut ctx| async move {
        let namespace = b"_COMMONWARE_CONSENSUS_RETIRED_SIGNING_TEST";
        let epoch = Epoch::new(7);
        let authority = Authority::from_seed(1);
        let initial = Initial::<Forest>::generate(&mut ctx, &Sequential);
        let catalog = Catalog::with_generations(
            wots_c::Protocol::Multimmit,
            namespace,
            epoch,
            NZU32!(1),
            vec![(
                ed25519::PrivateKey::from_seed(1).public_key(),
                initial.registration(&authority),
            )],
        )
        .unwrap();
        let config = wots_c::Config {
            partition: "retirement".into(),
            capacity: NZUsize!(2),
            burst: NZUsize!(1),
            interval: Duration::from_secs(1),
            retry: Duration::from_millis(50),
            lease: NZUsize!(1),
            control_reserve: 2,
        };
        let (actor, _) = wots_c::Actor::open(ctx.child("signer"), config, catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
        let parameters = Arc::new(
            Parameters::new(
                epoch,
                namespace,
                1,
                vec![Participant::new(0)],
                PathLimits::new(2, 0),
            )
            .unwrap(),
        );
        let scheme = Suite::signer(&parameters, session).unwrap();
        let metrics_context = ctx.child("metrics");
        let metrics = Metrics::new(&metrics_context, 1);
        let mut crypto = CryptoExecutor::<TestTypes<Suite>>::new(
            Arc::new(scheme),
            Sequential,
            Tether::default(),
            ctx.child("crypto"),
            &metrics,
        );
        let generation = Generation::new(1);
        let mut tasks = TaskReservations::new(generation, TaskLimits::new(3, 5, 7)).unwrap();
        let old = EffectId::from_cursor(Cursor::new(1));
        let live = EffectId::from_cursor(Cursor::new(2));
        let round = Round::new(epoch, View::new(1));
        // Only the first key of the two-key timeout is available before the writer runs.
        crypto
            .sign(
                &mut tasks,
                Issued::new(old, generation),
                Arc::from([
                    SignRequest::NoVote { round },
                    SignRequest::Nullify { round },
                ]),
                Span::none(),
                &Span::none(),
            )
            .unwrap();
        poll_fn(|cx| {
            crypto.dispatch_ready(cx, &mut tasks, |_| true).unwrap();
            assert!(crypto.poll_completed(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        crypto
            .sign(
                &mut tasks,
                Issued::new(live, generation),
                Arc::from([SignRequest::NoVote {
                    round: Round::new(epoch, View::new(2)),
                }]),
                Span::none(),
                &Span::none(),
            )
            .unwrap();
        let _writer = actor.start_local();
        let completed = poll_fn(|cx| {
            crypto
                .dispatch_ready(cx, &mut tasks, |id| id == live)
                .unwrap();
            crypto.poll_completed(cx)
        })
        .await;
        let CryptoOutcome::Signed { id, artifact, .. } = completed.outcome.unwrap() else {
            panic!("only the live vote should be signed");
        };
        assert_eq!(id, live);
        let Artifact::NoVote(vote) = artifact.as_ref() else {
            panic!("expected novote")
        };
        let signature = vote.attestation().signature.get().unwrap();
        // Slot zero stays burned. The retired pair must never receive slot one.
        let catalog = crypto.scheme().ordinary().catalog();
        assert!(catalog.manifest(signature.forest).is_none());
        assert_eq!(signature.vote.slot, 1);

        // Once the epoch's keys are spent, a job waits instead of stopping the voter.
        let scheme = Arc::clone(crypto.scheme());
        let spent = loop {
            let reserved = crate::multimmit::scheme::Scheme::reserve(&scheme, 1, true);
            if let Err(error) = reserved.unwrap().await {
                break error;
            }
        };
        assert!(matches!(spent, SchemeError::Exhausted));
        crypto
            .sign(
                &mut tasks,
                Issued::new(old, generation),
                Arc::from([SignRequest::NoVote { round }]),
                Span::none(),
                &Span::none(),
            )
            .unwrap();
        for _ in 0..2 {
            poll_fn(|cx| {
                crypto.dispatch_ready(cx, &mut tasks, |_| true).unwrap();
                assert!(crypto.poll_completed(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
    });
}

#[test]
fn released_signing_is_submitted_before_completion_poll() {
    with_ready_journal(true, async |fixture| {
        let ReadyFixture {
            mut driver,
            held_signing,
            context,
            ..
        } = fixture.admit_first();
        let job = held_signing.expect("startup must release a real signing request");
        driver
            .execute_capabilities(vec![Capability::Released(job)], &Span::none())
            .unwrap();
        assert_eq!(driver.crypto.len(), 1);
        let released = driver.hooks.durable_effects();
        let signing = released
            .iter()
            .find_map(|(id, attempts)| {
                attempts.iter().find_map(|attempt| {
                    matches!(attempt.effect, DurableEffect::Sign(_))
                        .then_some((*id, attempt.generation))
                })
            })
            .expect("a real durable signing request must reach the executor");
        assert_eq!(driver.egress.len(), 0);

        // The critical pool starts a job as soon as it is submitted. The job's start is therefore
        // recorded before the completion collection is polled only if release submitted it.
        let encoded = context.encode();
        assert!(
            encoded
                .lines()
                .any(|line| line == "metrics_crypto_submit_wait_signing_count 1"),
            "released crypto must be submitted before polling its completion collection: {encoded}"
        );
        let finished = poll_fn(|cx| driver.crypto.poll_completed(cx)).await;
        let encoded = context.encode();
        assert!(
            encoded
                .lines()
                .any(|line| line == "metrics_crypto_submit_wait_aggregation_count 0"),
            "no aggregation must be submitted: {encoded}"
        );
        let (id, generation) = match finished.outcome.unwrap() {
            CryptoOutcome::Signed { id, generation, .. }
            | CryptoOutcome::SignedBatch { id, generation, .. } => (id, generation),
            _ => panic!("the released job must return its signed artifacts"),
        };
        assert_eq!((id, generation), signing);
        assert_eq!(driver.egress.len(), 0);
    });
}

#[test]
fn closed_persistence_output_with_outstanding_appends_stops_the_voter() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            persistence_task,
            ..
        } = fixture;

        // The actor stops without reporting a failure while appends are outstanding.
        persistence_task.abort();
        for _ in 0..8 {
            reschedule().await;
        }
        while driver.persistence.output().try_recv().is_ok() {}
        assert!(driver.persistence.ledger().outstanding() > 0);
        let event = poll_fn(|cx| driver.poll_arm(Arm::Persistence, &mut Probe::Register(cx))).await;
        let Err((root, fatal)) = driver.handle_runtime_event(event) else {
            panic!("a closed persistence output must stop the voter");
        };
        assert!(matches!(fatal, Fatal::Closed));
        assert_eq!(root.id(), driver.round_span().id());
    });
}

#[test]
fn chain_updates_from_another_generation_are_stale() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            first,
            committee,
            ..
        } = fixture;
        driver.persisted(Output::Durable(first)).unwrap();
        settle(&mut driver).await;
        let current = driver.tasks.generation();
        let other = Generation::new(current.get() + 1);
        let header = TransactionBlockHeader::new(
            committee.config.epoch(),
            ChainId::new(1),
            Height::new(1),
            Sha256::hash(&[b"parent"]),
            Sha256::hash(&[b"body"]),
        )
        .unwrap();
        let votes = (0..committee.codec().da_quorum())
            .map(|signer| committee.da_vote(Participant::from_usize(signer), header.clone()))
            .collect::<Vec<_>>();
        let certificate = committee
            .verifier
            .assemble_da_certificate(&mut test_rng(), &votes, &Sequential)
            .unwrap();
        let offer = |generation| {
            ChainUpdate::DaVoteReady(DaVotesOffer {
                generation,
                chain: ChainId::new(1),
                candidates: Vec::new(),
                ready_through: Height::zero(),
            })
        };
        let recovered = |generation| {
            ChainUpdate::Recovered(DaUpdate {
                generation,
                block: header.block_ref::<Sha256>(),
                certificate: certificate.clone(),
            })
        };

        // Results from another generation count as stale and never reach the machine.
        let stale = driver.telemetry.metrics.stale.get();
        driver.chain_update(recovered(other)).unwrap();
        assert_eq!(driver.telemetry.metrics.stale.get(), stale + 1);
        assert!(
            !driver.machine.has_runnable_work(),
            "a certificate from another generation must not reach the machine"
        );
        driver.chain_update(offer(other)).unwrap();
        assert_eq!(driver.telemetry.metrics.stale.get(), stale + 2);
        assert!(
            !driver.machine.has_runnable_work(),
            "the machine must reject an offer from another generation"
        );

        // Current results reach the machine.
        driver.chain_update(offer(current)).unwrap();
        assert!(
            driver.machine.has_runnable_work(),
            "a current offer must wake the machine"
        );
        settle(&mut driver).await;
        driver.chain_update(recovered(current)).unwrap();
        assert!(
            driver.machine.has_runnable_work(),
            "a current certificate must be staged in the machine"
        );
        assert_eq!(driver.telemetry.metrics.stale.get(), stale + 2);
        driver.shutdown_tasks();
    });
}

#[test]
fn accepted_inspection_loses_to_at_most_one_ready_event() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            endpoints,
            committee,
            ..
        } = fixture.admit_first();
        settle(&mut driver).await;
        driver.timers.clear();

        // Each stale resolution counts one serviced control input without changing the view.
        let stale = driver.telemetry.metrics.stale.clone();
        let baseline = stale.get();
        let view = View::new(1);
        for id in 0..3 {
            let job = ResolutionJob::issue(id, Generation::new(0), view);
            let completion = ResolutionCompletion::new(
                job,
                ViewProof::Nullification(Box::new(committee.nullification(view))),
            );
            assert!(
                endpoints
                    .resolutions
                    .resolved(
                        Span::none(),
                        Span::none(),
                        Round::new(committee.config.epoch(), view),
                        completion,
                    )
                    .accepted()
            );
        }

        // Poll the reply first in the same task. Once the voter answers and yields, another cycle
        // cannot advance the counter before the test reads it.
        select! {
            reply = endpoints.inspector.inspect() => assert!(reply.is_some()),
            _ = driver.run() => panic!("the voter must answer the inspection before stopping"),
        }

        // One resolution can win the initial scan, and one can follow acceptance.
        let serviced = stale.get() - baseline;
        assert!(
            (1..=2).contains(&serviced),
            "one or two ready control events must precede the inspection, saw {serviced}",
        );
    });
}

#[test]
fn blocking_wait_admits_ready_inputs_in_priority_order() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            first,
            context,
            committee,
            endpoints,
            ..
        } = fixture;
        let Endpoints {
            observations,
            completions,
            ..
        } = endpoints;

        // Settle the persistence pipeline and the machine's timers so only the inputs armed
        // below are ready.
        driver.persisted(Output::Durable(first)).unwrap();
        settle(&mut driver).await;
        driver.timers.clear();
        let now = context.current();

        // Arm a crypto completion, a due publication, the heartbeat, a verification completion,
        // and an observation.
        let permit = driver
            .tasks
            .reserve_units(TaskClass::LocalSigning, 1)
            .unwrap();
        let wait = driver.telemetry.metrics.vqc_latency.clone();
        driver
            .crypto
            .submit(permit, 1, wait, Span::none(), &Span::none(), |_| {
                Err(SchemeError::VerifierOnly)
            });
        if driver.egress.next_attempt().is_none_or(|at| at > now) {
            driver.egress.install(
                EffectId::from_cursor(Cursor::new(u64::MAX)),
                driver.machine.machine().generation(),
                Vec::new(),
                now,
                driver.telemetry.round_view(),
            );
        }
        driver.timers.set_heartbeat(now);
        let job = verification_job(&committee, driver.tasks.generation(), 4321);
        let completion =
            verify::<Sha256, _>(&job, &mut test_rng(), &committee.verifier, &Sequential);
        assert!(
            completions
                .completed(Completed {
                    span: Span::none(),
                    completion,
                })
                .accepted()
        );
        let identified = Artifact::Nullification(committee.nullification(View::new(5)))
            .identify::<Sha256>(&mut Vec::new());
        let bytes = identified.artifact.encoded_len();
        assert!(
            observations
                .observed(Observed {
                    artifacts: vec![(committee.identities[1].clone(), identified)],
                    bytes,
                    plane: Plane::Certificate,
                    span: Span::none(),
                    forwarded_at: now,
                })
                .accepted()
        );

        // The wait admits them in its fixed priority order and records each in the cursor.
        let mut cursor = ReadinessCursor::default();
        let event = driver.wait(&mut cursor).await;
        assert!(matches!(event, RuntimeEvent::Crypto(_)));
        assert_eq!(cursor, ReadinessCursor::at_rotation(Source::Timer, 3, 0));
        let event = driver.wait(&mut cursor).await;
        assert!(matches!(event, RuntimeEvent::Publication));
        assert_eq!(
            cursor,
            ReadinessCursor::at_rotation(Source::Heartbeat, 3, 0)
        );
        driver.handle_runtime_event(event).unwrap();
        assert!(driver.egress.next_attempt().is_none_or(|at| at > now));
        let event = driver.wait(&mut cursor).await;
        assert!(matches!(event, RuntimeEvent::Heartbeat));
        assert_eq!(
            cursor,
            ReadinessCursor::at_rotation(Source::Inspection, 3, 0)
        );
        driver.handle_runtime_event(event).unwrap();
        let event = driver.wait(&mut cursor).await;
        assert!(matches!(event, RuntimeEvent::Verification(_)));
        assert_eq!(cursor, ReadinessCursor::at_rotation(Source::Timer, 1, 0));
        let event = driver.wait(&mut cursor).await;
        assert!(matches!(event, RuntimeEvent::Observation(_)));
        assert_eq!(
            cursor,
            ReadinessCursor::at_rotation(Source::Publication, 1, 0)
        );
        driver.shutdown_tasks();
    });
}

#[test]
fn certificate_control_preserves_job_identity_and_discards_late_replies() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            committee,
            endpoints,
            mut resolver_rx,
            mut verifier_rx,
            ..
        } = fixture.admit_first();
        settle(&mut driver).await;

        // Resolver commands reach the resolver in order with their exact job identities.
        let chain = ChainId::new(0);
        let generation = driver.tasks.generation();
        let job = CertificateJob::issue(1, generation, chain, Height::zero());
        let replacement = CertificateJob::issue(2, generation, chain, Height::zero());
        let commands = [
            ResolverCommand::ResolveCertificate(job),
            ResolverCommand::RejectCertificate(job, Refusal::Invalid),
            ResolverCommand::ResolveCertificate(replacement),
            ResolverCommand::CancelCertificate(replacement),
        ];
        driver
            .execute_capabilities(
                commands.into_iter().map(Capability::Resolver).collect(),
                &Span::none(),
            )
            .unwrap();
        assert!(
            matches!(resolver_rx.try_recv(), Ok(resolver::Message::ResolveCertificate(request)) if request.job == job)
        );
        assert!(
            matches!(resolver_rx.try_recv(), Ok(resolver::Message::RejectCertificate { job: rejected, refusal: Refusal::Invalid }) if rejected == job)
        );
        assert!(
            matches!(resolver_rx.try_recv(), Ok(resolver::Message::ResolveCertificate(request)) if request.job == replacement)
        );
        assert!(
            matches!(resolver_rx.try_recv(), Ok(resolver::Message::CancelCertificate { job: cancelled }) if cancelled == replacement)
        );
        assert!(resolver_rx.try_recv().is_err());

        // A response already in transit can arrive after the machine stopped requesting it.
        let stale = driver.telemetry.metrics.stale.get();
        let header = committee.transaction_header(chain, Sha256::hash(&[b"late certificate"]));
        let completion = CertificateCompletion::new(replacement, committee.da_certificate(header));
        assert!(
            endpoints
                .resolutions
                .certified(Span::none(), Span::none(), completion)
                .accepted()
        );
        let message = driver.inbox.resolutions.try_recv().unwrap();
        driver
            .handle_runtime_event(RuntimeEvent::Resolution(message))
            .unwrap();
        settle(&mut driver).await;
        assert_eq!(driver.telemetry.metrics.stale.get(), stale + 1);
        assert!(verifier_rx.try_recv().is_err());
        driver.shutdown_tasks();
    });
}

fn verification_job(
    committee: &Committee<FnDsa>,
    generation: Generation,
    sequence: u64,
) -> VerifyJob<FnDsa, Sha256Digest> {
    let artifact = Artifact::Nullification(committee.nullification(View::new(4)));
    let job_id = JobId::new(sequence);
    let ticket = VerificationTicket::new(
        job_id,
        artifact.id::<Sha256>(),
        Observation::new(sequence, 0),
    );
    VerifyJob::new(
        Issued::new(job_id, generation),
        vec![VerificationItem::new(
            ticket,
            Arc::new(artifact),
            Vec::new(),
        )],
    )
}

#[test]
fn critical_verification_resumes_in_order_and_stale_completions_keep_live_permits() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            committee,
            mut verifier_rx,
            ..
        } = fixture.admit_first();
        let generation = driver.tasks.generation();

        // While the critical class is full, both jobs queue.
        let capacity = driver
            .machine
            .machine()
            .profile()
            .resources()
            .max_verification_batch();
        let held = driver
            .tasks
            .reserve_units(TaskClass::CriticalVerification, capacity)
            .unwrap();
        let jobs =
            [1, 2].map(|id| Capability::Verify(verification_job(&committee, generation, id)));
        driver
            .execute_capabilities(jobs.into(), &Span::none())
            .unwrap();
        assert_eq!(driver.verification.depth().0, 2);
        assert!(verifier_rx.try_recv().is_err());

        // Freeing the class dispatches the queued jobs in order.
        assert!(driver.finish_task(held).unwrap());
        driver.schedule_pending_verifications().unwrap();
        for id in [1, 2] {
            let verifier::Message { job, .. } = verifier_rx.try_recv().unwrap();
            assert_eq!(job.issued().id(), JobId::new(id));
        }
        assert!(verifier_rx.try_recv().is_err());
        assert!(driver.verification.is_empty());

        // Neither a reused ID from a different generation nor an unknown ID owns a permit.
        let stale = driver.telemetry.metrics.stale.get();
        for (issuer, id) in [(Generation::new(generation.get() + 1), 1), (generation, 3)] {
            let job = verification_job(&committee, issuer, id);
            let completion =
                verify::<Sha256, _>(&job, &mut test_rng(), &committee.verifier, &Sequential);
            driver
                .handle_runtime_event(RuntimeEvent::Verification(Completed {
                    span: Span::none(),
                    completion,
                }))
                .unwrap();
        }
        assert_eq!(driver.telemetry.metrics.stale.get(), stale + 2);
        assert_eq!(driver.verification_tasks.len(), 2);
        driver.shutdown_tasks();
    });
}

#[test]
fn closed_verifier_returns_the_dispatch_permit() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            committee,
            verifier_rx,
            ..
        } = fixture.admit_first();
        drop(verifier_rx);
        let job = verification_job(&committee, driver.tasks.generation(), 1);
        assert!(matches!(
            driver.execute_capabilities(vec![Capability::Verify(job)], &Span::none()),
            Err((_, Fatal::Closed))
        ));
        assert!(driver.verification_tasks.is_empty());

        // The failed dispatch returned its permit, so the whole class is free again.
        let capacity = driver
            .machine
            .machine()
            .profile()
            .resources()
            .max_verification_batch();
        let permit = driver
            .tasks
            .reserve_units(TaskClass::CriticalVerification, capacity)
            .unwrap();
        assert!(driver.finish_task(permit).unwrap());
        driver.shutdown_tasks();
    });
}

#[test]
fn critical_verification_dispatches_under_bulk_permit_saturation() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            committee,
            mut verifier_rx,
            ..
        } = fixture.admit_first();
        let resources = driver.machine.machine().profile().resources();
        let bulk_units = resources.max_cached_artifacts() + resources.max_outbox_effects() - 2;
        let bulk = driver
            .tasks
            .reserve_units(TaskClass::BulkCrypto, bulk_units)
            .unwrap();
        let job = verification_job(&committee, driver.tasks.generation(), 1234);
        let root = info_span!(parent: None, "test.verification_round");
        debug_span!("test.observation")
            .in_scope(|| driver.execute_capabilities(vec![Capability::Verify(job)], &root))
            .unwrap();
        let message = verifier_rx.try_recv().expect(
            "critical verification must reach the verifier while producer permits remain held",
        );
        let verifier::Message { span, job, .. } = message;
        span.in_scope(|| info!("verification dispatched"));
        assert!(job.view_critical());
        assert_eq!(job.items().len(), 1);
        assert!(driver.verification.is_empty());
        assert_eq!(driver.verification_tasks.len(), 1);
        assert!(driver.finish_task(bulk).unwrap());
        driver.shutdown_tasks();
    });
}

#[test]
fn smaller_critical_jobs_cannot_starve_an_older_wide_critical_job() {
    with_ready_journal(false, async |fixture| {
        let ReadyFixture {
            mut driver,
            committee,
            mut verifier_rx,
            ..
        } = fixture.admit_first();
        let generation = driver.tasks.generation();
        let capacity = driver
            .machine
            .machine()
            .profile()
            .resources()
            .max_verification_batch();
        assert!(capacity >= 48);

        let sized_critical = |sequence: u64, count: usize| {
            let job_id = JobId::new(sequence);
            let items = (0..count)
                .map(|index| {
                    let artifact = Artifact::Nullification(
                        committee.nullification(View::new(4 + index as u64)),
                    );
                    let ticket = VerificationTicket::new(
                        job_id,
                        artifact.id::<Sha256>(),
                        Observation::new(sequence, index as u32),
                    );
                    VerificationItem::new(ticket, Arc::new(artifact), Vec::new())
                })
                .collect();
            VerifyJob::new(Issued::new(job_id, generation), items)
        };
        let bulk_job = |sequence: u64| {
            let job_id = JobId::new(sequence);
            let artifact = Artifact::TransactionBlock(
                committee.signed_block(ChainId::new(1), Sha256::hash(&[b"bulk alongside wide"])),
            );
            let ticket = VerificationTicket::new(
                job_id,
                artifact.id::<Sha256>(),
                Observation::new(sequence, 0),
            );
            VerifyJob::new(
                Issued::new(job_id, generation),
                vec![VerificationItem::new(
                    ticket,
                    Arc::new(artifact),
                    Vec::new(),
                )],
            )
        };

        // Hold 17 critical units (job A). Queue a 32-unit critical job B, a 17-unit critical job
        // C, and a bulk job. B does not fit (32 > 48 - 17), C must not bypass B, and the bulk job
        // still dispatches on its independent pool.
        let held = driver
            .tasks
            .reserve_units(TaskClass::CriticalVerification, 17)
            .unwrap();
        let wide = sized_critical(10, 32);
        let small = sized_critical(11, 17);
        let bulk = bulk_job(12);
        driver
            .execute_capabilities(
                vec![
                    Capability::Verify(wide),
                    Capability::Verify(small),
                    Capability::Verify(bulk),
                ],
                &Span::none(),
            )
            .unwrap();
        let dispatched = verifier_rx
            .try_recv()
            .expect("the bulk job must dispatch even while the fast queue waits on its wide head");
        assert_eq!(dispatched.job.issued().id(), JobId::new(12));
        assert!(
            verifier_rx.try_recv().is_err(),
            "a smaller younger critical job must not bypass the wider head"
        );
        assert_eq!(driver.verification.depth().0, 2);

        // Once job A finishes, the wide head B dispatches first and C waits until B frees room.
        assert!(driver.finish_task(held).unwrap());
        driver.schedule_pending_verifications().unwrap();
        let next = verifier_rx
            .try_recv()
            .expect("freeing job A must immediately dispatch the wide head B");
        assert_eq!(next.job.issued().id(), JobId::new(10));
        assert!(verifier_rx.try_recv().is_err());
        assert_eq!(driver.verification.depth().0, 1);

        // Completing B dispatches C.
        let completion =
            verify::<Sha256, _>(&next.job, &mut test_rng(), &committee.verifier, &Sequential);
        driver
            .handle_runtime_event(RuntimeEvent::Verification(Completed {
                span: Span::none(),
                completion,
            }))
            .unwrap();
        let trailing = verifier_rx
            .try_recv()
            .expect("completing B must dispatch C");
        assert_eq!(trailing.job.issued().id(), JobId::new(11));
        assert!(driver.verification.is_empty());
        driver.shutdown_tasks();
    });
}

#[test]
fn verification_trace_uses_owning_round_at_info_level() {
    for unrelated_ambient in [false, true] {
        let traces = TraceStorage::default();
        let subscriber = tracing_subscriber::registry()
            .with(CollectingLayer::new(traces.clone()))
            .with(tracing_subscriber::filter::LevelFilter::INFO);
        tracing::subscriber::with_default(subscriber, || {
            let ambient = if unrelated_ambient {
                info_span!(parent: None, "test.unrelated_round")
            } else {
                Span::none()
            };
            ambient.in_scope(|| {
                critical_verification_dispatches_under_bulk_permit_saturation();
            });
        });
        let events = traces.get_by_level(tracing::Level::INFO);
        let event = events
            .iter()
            .find(|event| event.metadata.content == "verification dispatched")
            .expect("verification must reach its verifier message");
        let parents: Vec<_> = event
            .spans
            .iter()
            .map(|span| span.content.as_str())
            .collect();
        assert_eq!(
            parents,
            ["multimmit.voter.verify", "test.verification_round"],
            "verification must use its supplied root (unrelated ambient: {unrelated_ambient})"
        );
    }
}

/// Waits until the persistence actor under `journal` has reported `expected` durable barriers.
async fn wait_for_durable_barriers(context: &deterministic::Context, expected: usize) {
    let sample = |encoded: String| {
        encoded
            .lines()
            .find_map(|line| line.strip_prefix("journal_durable_barriers_total "))
            .map(|value| value.parse::<usize>().unwrap())
    };
    for _ in 0..1024 {
        if sample(context.encode()) == Some(expected) {
            return;
        }
        reschedule().await;
    }
    assert_eq!(
        sample(context.encode()),
        Some(expected),
        "appends must become durable"
    );
}

type TestTypes<S = FnDsa> = (
    deterministic::Context,
    Sha256,
    ed25519::PublicKey,
    S,
    MockApplication<S>,
    RecordingRelay<Sha256Digest, ed25519::PublicKey>,
    RecordingReporter<S, Sha256Digest>,
    Sequential,
    Sequential,
    NoopBlocker<ed25519::PublicKey>,
    TestHooks<S, Sha256Digest>,
);

/// Drives the core and the persistence pipeline until neither has work left.
async fn settle<S: Sender<Name = ed25519::PublicKey>>(driver: &mut Live<TestTypes, S>) {
    loop {
        while driver.machine.has_runnable_work() {
            driver.drive_core_cycle().await.unwrap();
        }
        if driver.persistence.ledger().outstanding() == 0 {
            return;
        }
        driver.persistence.flush().unwrap();
        let output = driver.persistence.output().recv().await.unwrap();
        driver.persisted(output).unwrap();
    }
}

/// The most artifacts in one view-critical observation batch.
const VIEW_COHORT_ITEMS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

type ReadyDriver = Live<TestTypes, InertSender<ed25519::PublicKey>>;

struct ReadyFixture<F = persistence::Durable<FnDsa, Sha256Digest>> {
    driver: ReadyDriver,
    first: F,
    context: deterministic::Context,
    committee: Committee<FnDsa>,
    persistence_task: Handle<()>,
    endpoints: Endpoints<ed25519::PublicKey, FnDsa, Sha256Digest>,
    resolver_rx: mailbox::Receiver<resolver::Message<FnDsa, Sha256Digest>>,
    verifier_rx: mailbox::Receiver<verifier::Message<FnDsa, Sha256Digest>>,
    held_signing: Option<DurableJob<FnDsa, Sha256Digest>>,
}

impl ReadyFixture {
    /// Fills the single completion slot without draining its ready successor.
    fn admit_first(mut self) -> ReadyFixture<()> {
        self.driver.persisted(Output::Durable(self.first)).unwrap();
        assert!(!self.driver.machine.can_admit(Lane::PersistenceCompletion));
        ReadyFixture {
            first: (),
            driver: self.driver,
            context: self.context,
            committee: self.committee,
            persistence_task: self.persistence_task,
            endpoints: self.endpoints,
            resolver_rx: self.resolver_rx,
            verifier_rx: self.verifier_rx,
            held_signing: self.held_signing,
        }
    }
}

struct Startup<'a> {
    committee: &'a Committee<FnDsa>,
    hold_signing: bool,
    held_signing: Option<DurableJob<FnDsa, Sha256Digest>>,
}

impl Startup<'_> {
    /// Runs machine work without a voter and returns the real barriers for the journal actor.
    fn collect(
        &mut self,
        machine: &mut CoreState<Sha256, FnDsa>,
    ) -> Vec<PersistJob<FnDsa, Sha256Digest>> {
        let mut jobs = Vec::new();
        loop {
            let capabilities = match machine.next_action(|_| {}).unwrap() {
                CoreTurn::Input(input) => input.transition.into_parts().0,
                CoreTurn::Work(work) => work.capabilities,
                CoreTurn::YieldRequired => {
                    machine.resume_after_yield().unwrap();
                    continue;
                }
                CoreTurn::Idle => break,
            };
            let mut released = Vec::new();
            for capability in capabilities {
                match capability {
                    Capability::Journal(directive) => {
                        let (job, after_enqueue) = (directive.job, directive.release_after_enqueue);
                        jobs.push(job);
                        released.extend(after_enqueue);
                    }
                    Capability::Released(job) => {
                        released.push(job);
                    }
                    Capability::Timer(TimerCommand::View(timer)) => {
                        machine.enqueue(Input::TimerFired(timer)).unwrap();
                    }
                    Capability::Verify(job) => {
                        let completion = verify::<Sha256, _>(
                            &job,
                            &mut test_rng(),
                            &self.committee.verifier,
                            &Sequential,
                        );
                        machine.enqueue(Input::Verified(completion)).unwrap();
                    }
                    _ => {}
                }
            }
            for job in released {
                if self.hold_signing
                    && self.held_signing.is_none()
                    && matches!(job.request(), DurableEffect::Sign(_))
                {
                    self.held_signing = Some(job);
                    continue;
                }
                if let Some(requests) = job.request().sign_requests() {
                    let artifacts = requests
                        .iter()
                        .map(|request| Arc::new(request.sign(&self.committee.signers[0]).unwrap()))
                        .collect();
                    machine
                        .enqueue(Input::SigningCompleted(SigningCompletion::new(
                            job.issued(),
                            artifacts,
                        )))
                        .unwrap();
                }
            }
        }
        jobs
    }
}

async fn open_ready_journal(
    context: &deterministic::Context,
    committee: &Committee<FnDsa>,
) -> (
    CoreState<Sha256, FnDsa>,
    persistence::Mailbox<Sha256, FnDsa>,
    mailbox::Receiver<Output<FnDsa, Sha256Digest>>,
    Handle<()>,
) {
    let profile = Profile::new::<FnDsa>(
        committee.config.clone(),
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();
    let mut store_context = context.child("stores");
    let Recovered {
        core: machine,
        journal,
        checkpoints,
        replayed: None,
    } = Box::pin(recover(
        &mut store_context,
        RecoveryConfig {
            profile,
            partition_prefix: "ready_successor",
            scheme: &committee.verifier,
            strategy: &Sequential,
            page_cache: CacheRef::new(paged::page_size(4096), NonZeroUsize::new(8).unwrap()),
            checkpoint_interval: NZU64!(1_000_000),
            inflight_application: NonZeroUsize::new(4).unwrap(),
        },
        &MockApplication::new(),
    ))
    .await
    .unwrap()
    else {
        panic!("fresh stores must recover with nothing replayed");
    };
    let capacity = NonZeroUsize::new(64).unwrap();
    let (output, persisted) = mailbox::new(context.child("persisted"), capacity);
    let (actor, journal) = persistence::Actor::new(
        context.child("journal"),
        persistence::Config {
            journal,
            checkpoints,
            capacity,
            output,
            snapshot_tasks: context.child("snapshots"),
            flushes: persistence::Flushes::default(),
            hooks: persistence::NoHooks,
            tether: Tether::default(),
        },
    );
    let persistence_task = actor.start();

    (machine, journal, persisted, persistence_task)
}

/// Runs `check` with the first durable response held and all mailboxes alive.
fn with_ready_journal(hold_signing: bool, check: impl AsyncFnOnce(ReadyFixture)) {
    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let committee = Committee::<FnDsa>::builder(87, 6).build();
        let (mut machine, journal, mut persisted, persistence_task) =
            open_ready_journal(&context, &committee).await;
        let mut setup = Startup {
            committee: &committee,
            hold_signing,
            held_signing: None,
        };
        machine.enqueue(Input::Start).unwrap();
        let mut startup = VecDeque::from(setup.collect(&mut machine));
        let mut startup_barriers = 0;
        while let Some(job) = startup.pop_front() {
            journal.append(Span::none(), Span::none(), job).unwrap();
            journal.flush().unwrap();
            let Some(Output::Durable(durable)) = persisted.recv().await else {
                panic!("the startup barrier must become durable");
            };
            startup_barriers += 1;
            machine.enqueue(Input::Persisted(durable.ack)).unwrap();
            startup.extend(setup.collect(&mut machine));
        }
        let limits = VoterLimits {
            retry_initial: Duration::from_millis(100),
            retry_ceiling: Duration::from_millis(400),
            heartbeat: Duration::from_secs(3600),
            checkpoint_interval: NZU64!(1_000_000),
            skip_timeout: None,
            view_cohort_items: VIEW_COHORT_ITEMS,
        };
        let (ingress, _ingress_rx) =
            mailbox::new(context.child("ingress"), NonZeroUsize::new(64).unwrap());
        let (verifier, verifier_rx) =
            mailbox::new(context.child("verifier"), NonZeroUsize::new(64).unwrap());
        let (resolver, resolver_rx) =
            mailbox::new(context.child("resolver"), NonZeroUsize::new(64).unwrap());
        let (queries, _queries_rx) =
            mailbox::new_unreliable(context.child("queries"), NonZeroUsize::new(64).unwrap());
        let inbox_context = context.child("inbox");
        let (voter, inbox) = Mailbox::new(
            &inbox_context,
            &context,
            NonZeroUsize::new(4).unwrap(),
            NonZeroUsize::new(4).unwrap(),
        );
        let endpoints = voter.clone().into_endpoints();
        let (sender, _receiver) = inert_channel(&committee.identities);
        let hooks = TestHooks::default();
        let metrics_context = context.child("metrics");
        let metrics = Metrics::new(&metrics_context, committee.identities.len());
        let epoch = committee.config.epoch();
        let tasks = TaskReservations::new(
            machine.machine().generation(),
            TaskLimits::derive(machine.machine().profile()),
        )
        .unwrap();
        let mut driver: ReadyDriver = Live {
            context: context.child("driver"),
            tasks,
            epoch,
            leaders: machine.machine().profile().protocol().leaders().clone(),
            participant: Some(Participant::new(0)),
            limits,
            inbox,
            carried_observation: None,
            observation_batch: 8,
            pending_inspection: None,
            persistence: Persistence::new(
                journal,
                persisted,
                Ledger::new(0, limits.checkpoint_interval),
            ),
            crypto: CryptoExecutor::new(
                Arc::new(committee.signers[0].clone()),
                Sequential,
                Tether::default(),
                context.child("crypto"),
                &metrics,
            ),
            app: AppExecutor::new(MockApplication::default(), epoch, Tether::default()),
            verification: VerificationQueue::new(64),
            verification_tasks: BTreeMap::new(),
            timers: Timers::new(context.current() + Duration::from_secs(3600)),
            egress: Egress::new(epoch, limits.into()),
            relay: RecordingRelay::default(),
            planes: Planes {
                data: sender.clone(),
                consensus: sender.clone(),
                certificates: sender,
            },
            ingress: ingress::Mailbox::new(ingress),
            verifier: verifier::Mailbox::new(verifier),
            resolver: resolver::Mailbox::new(resolver, queries),
            blocker: NoopBlocker::default(),
            blocked: blocked_counter(&context),
            reporter: RecordingReporter::default(),
            chains: ChainTasks::default(),
            telemetry: Telemetry::new(metrics, epoch, machine.machine().view(), None),
            activity: PeerActivity::new(committee.identities.len(), None, None, 0),
            correlation: Correlation::default(),
            hooks,
            machine,
        };

        // Stop as soon as the witness is present. Another view can fill the staging window and
        // strand a synthetic input outside Live's correlation map.
        for view in 1..=3 {
            if driver.persistence.ledger().outstanding() >= 3 {
                break;
            }
            let artifact = Artifact::Nullification(committee.nullification(View::new(view)))
                .identify::<Sha256>(&mut Vec::new());
            let bytes = artifact.id.encode_size() + artifact.artifact.encode_size();
            driver.machine.observe(vec![artifact], bytes).unwrap();
            for job in setup.collect(&mut driver.machine) {
                driver
                    .persistence
                    .append(Span::none(), Span::none(), job)
                    .unwrap();
            }
        }
        assert!(!driver.machine.has_pending_inputs());
        let appended = driver.persistence.ledger().outstanding();
        assert!(
            appended >= 3,
            "two completions and a FIFO readiness witness must be appended, got {appended}"
        );

        // The actor reports in append order. Once every append is durable, every result is
        // already queued without polling or consuming any of them.
        driver.persistence.flush().unwrap();
        wait_for_durable_barriers(&context, startup_barriers + appended).await;
        let Ok(Output::Durable(first)) = driver.persistence.output().try_recv() else {
            panic!("the first append must be durable");
        };

        let held_signing = setup.held_signing;
        check(ReadyFixture {
            driver,
            context,
            committee,
            first,
            persistence_task,
            endpoints,
            resolver_rx,
            verifier_rx,
            held_signing,
        })
        .await;
    });
}

#[test]
fn a_validator_recovers_only_its_own_chain_with_payment_chains() {
    deterministic::Runner::default().start(|context| async move {
        let mut limits = vec![PathLimits::new(2, 1); 6];
        limits[3] = PathLimits::new(0, 0);
        let committee = Committee::<FnDsa>::builder(88, 6)
            .chain_limits(limits)
            .payments(true)
            .build();
        assert!(committee.config.payment_chain(ChainId::new(3)));
        let metrics_context = context.child("metrics");
        let metrics = Metrics::new(&metrics_context, committee.identities.len());
        let scheme = Arc::new(committee.signers[0].clone());
        let profile = Profile::new::<FnDsa>(
            committee.config.clone(),
            Role::Validator(Participant::new(0)),
            Tuning::default(),
        )
        .unwrap();
        let validator_context = context.child("validator");
        let mut validator = ChainTasks::<TestTypes<FnDsa>>::new(
            &validator_context,
            &profile,
            &scheme,
            Sequential,
            &MockApplication::default(),
            &metrics,
            NonZeroUsize::new(4).unwrap(),
            &Tether::default(),
        );
        let own_chain = committee
            .config
            .producer_chain(Participant::new(0))
            .unwrap();
        for index in 0..6 {
            let chain = ChainId::new(index);
            assert_eq!(
                validator.da(chain).is_some(),
                chain == own_chain,
                "a validator must recover only its own chain, payment chains included"
            );
        }
    });
}

/// A network sender that records each message's recipient, or `None` for a broadcast, and admits
/// none, so a publication stays unacknowledged and never reports back to the core.
#[derive(Clone, Default)]
struct RecordingSender {
    sent: Arc<Mutex<Vec<Option<ed25519::PublicKey>>>>,
}

/// The checked half of [`RecordingSender`].
struct RecordingCheck {
    recipients: Recipients<ed25519::PublicKey>,
    sent: Arc<Mutex<Vec<Option<ed25519::PublicKey>>>>,
}

impl LimitedSender for RecordingSender {
    type Name = ed25519::PublicKey;
    type Checked<'a> = RecordingCheck;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, std::time::SystemTime> {
        Ok(RecordingCheck {
            recipients,
            sent: Arc::clone(&self.sent),
        })
    }
}

impl CheckedSender for RecordingCheck {
    type Name = ed25519::PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
        Vec::new()
    }

    fn send(self, _: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
        let recipient = match self.recipients {
            Recipients::One(recipient) => Some(recipient),
            Recipients::All => None,
            Recipients::Some(_) | Recipients::AllBut(_) => {
                panic!("the voter must never address a recipient subset")
            }
        };
        self.sent.lock().push(recipient);
        Unreliable::Rejected
    }
}

/// Builds a voter driver over fresh stores at validator 0 of `committee` that transmits through
/// `sender`. The core is never started, and the driver only executes the capabilities it is handed.
async fn transmitting_driver<S: Fixture>(
    context: &deterministic::Context,
    committee: &Committee<S>,
    partition_prefix: &str,
    sender: RecordingSender,
) -> Live<TestTypes<S>, RecordingSender> {
    let profile = Profile::new::<S>(
        committee.config.clone(),
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();
    let mut store_context = context.child("stores");
    let Recovered {
        core: machine,
        journal,
        checkpoints,
        replayed: None,
    } = Box::pin(recover(
        &mut store_context,
        RecoveryConfig {
            profile,
            partition_prefix,
            scheme: &committee.verifier,
            strategy: &Sequential,
            page_cache: CacheRef::new(paged::page_size(4096), NonZeroUsize::new(8).unwrap()),
            checkpoint_interval: NZU64!(1_000_000),
            inflight_application: NonZeroUsize::new(4).unwrap(),
        },
        &MockApplication::new(),
    ))
    .await
    .unwrap()
    else {
        panic!("fresh stores must recover with nothing replayed");
    };
    let capacity = NonZeroUsize::new(64).unwrap();
    let (output, persisted) = mailbox::new(context.child("persisted"), capacity);
    let (actor, journal) = persistence::Actor::new(
        context.child("journal"),
        persistence::Config {
            journal,
            checkpoints,
            capacity,
            output,
            snapshot_tasks: context.child("snapshots"),
            flushes: persistence::Flushes::default(),
            hooks: persistence::NoHooks,
            tether: Tether::default(),
        },
    );
    actor.start();
    let limits = VoterLimits {
        retry_initial: Duration::from_millis(100),
        retry_ceiling: Duration::from_millis(400),
        heartbeat: Duration::from_secs(3600),
        checkpoint_interval: NZU64!(1_000_000),
        skip_timeout: None,
        view_cohort_items: VIEW_COHORT_ITEMS,
    };
    let (ingress, _) = mailbox::new(context.child("ingress"), capacity);
    let (verifier, _) = mailbox::new(context.child("verifier"), capacity);
    let (resolver, _) = mailbox::new(context.child("resolver"), capacity);
    let (queries, _) = mailbox::new_unreliable(context.child("queries"), capacity);
    let inbox_context = context.child("inbox");
    let (_, inbox) = Mailbox::new(
        &inbox_context,
        context,
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(4).unwrap(),
    );
    let metrics_context = context.child("metrics");
    let metrics = Metrics::new(&metrics_context, committee.identities.len());
    let epoch = committee.config.epoch();
    let tasks = TaskReservations::new(
        machine.machine().generation(),
        TaskLimits::derive(machine.machine().profile()),
    )
    .unwrap();
    Live {
        context: context.child("driver"),
        tasks,
        epoch,
        leaders: machine.machine().profile().protocol().leaders().clone(),
        participant: Some(Participant::new(0)),
        limits,
        inbox,
        carried_observation: None,
        observation_batch: 8,
        pending_inspection: None,
        persistence: Persistence::new(
            journal,
            persisted,
            Ledger::new(0, limits.checkpoint_interval),
        ),
        crypto: CryptoExecutor::new(
            Arc::new(committee.signers[0].clone()),
            Sequential,
            Tether::default(),
            context.child("crypto"),
            &metrics,
        ),
        app: AppExecutor::new(MockApplication::default(), epoch, Tether::default()),
        verification: VerificationQueue::new(64),
        verification_tasks: BTreeMap::new(),
        timers: Timers::new(context.current() + Duration::from_secs(3600)),
        egress: Egress::new(epoch, limits.into()),
        relay: RecordingRelay::default(),
        planes: Planes {
            data: sender.clone(),
            consensus: sender.clone(),
            certificates: sender,
        },
        ingress: ingress::Mailbox::new(ingress),
        verifier: verifier::Mailbox::new(verifier),
        resolver: resolver::Mailbox::new(resolver, queries),
        blocker: NoopBlocker::default(),
        blocked: blocked_counter(context),
        reporter: RecordingReporter::default(),
        chains: ChainTasks::default(),
        telemetry: Telemetry::new(metrics, epoch, machine.machine().view(), None),
        activity: PeerActivity::new(committee.identities.len(), None, None, 0),
        correlation: Correlation::default(),
        hooks: TestHooks::default(),
        machine,
    }
}

#[test]
fn every_da_vote_goes_to_its_producer_alone() {
    deterministic::Runner::default().start(|context| async move {
        // Chain 3 is a payment chain and chain 2 pipelines. Both route DA votes to the producer.
        let (pipelined, payment) = (ChainId::new(2), ChainId::new(3));
        let mut limits = vec![PathLimits::new(2, 1); 6];
        limits[payment.get() as usize] = PathLimits::new(0, 0);
        let committee = Committee::<FnDsa>::builder(89, 6)
            .chain_limits(limits)
            .payments(true)
            .build();
        assert!(!committee.config.payment_chain(pipelined));
        assert!(committee.config.payment_chain(payment));
        let requests: Arc<[_]> = [pipelined, payment]
            .into_iter()
            .map(|chain| {
                let header = TransactionBlockHeader::new(
                    committee.config.epoch(),
                    chain,
                    Height::new(1),
                    committee.config.genesis().tips()[chain.get() as usize].digest(),
                    Sha256::hash(&[b"mixed"]),
                )
                .unwrap();
                let producer = committee.config.producer(chain).unwrap();
                let vote = committee.da_vote(Participant::new(0), header);
                SendRequest::new(producer, Arc::new(Artifact::DaVote(vote)))
            })
            .collect();
        let producer = |chain: ChainId| {
            committee.identities[committee.config.producer(chain).unwrap().get() as usize].clone()
        };
        let id = EffectId::from_cursor(Cursor::new(7));

        // Each vote goes to its chain's producer alone. A restarted process re-releases the same
        // publication in a new generation and frames it the same way.
        for (generation, partition) in [(1, "mixed_first"), (2, "mixed_restarted")] {
            let sender = RecordingSender::default();
            let mut driver =
                transmitting_driver(&context, &committee, partition, sender.clone()).await;
            let job = DurableJob::new(
                Issued::new(id, Generation::new(generation)),
                DurableEffect::Publish(Publication::Send(Arc::clone(&requests))),
            );
            driver
                .execute_capabilities(vec![Capability::Released(job)], &Span::none())
                .unwrap();
            assert_eq!(
                *sender.sent.lock(),
                vec![Some(producer(pipelined)), Some(producer(payment))],
                "generation {generation}: each DA vote must go to its producer alone"
            );
            assert_eq!(driver.egress.len(), 1);
        }
    });
}

#[test]
fn chain_tasks_follow_the_role() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(87, 6).build();
        let metrics_context = context.child("metrics");
        let metrics = Metrics::new(&metrics_context, committee.identities.len());
        let scheme = Arc::new(committee.signers[0].clone());
        let mailbox_size = NonZeroUsize::new(4).unwrap();
        let profile = |role: Role| {
            Profile::new::<FnDsa>(committee.config.clone(), role, Tuning::default()).unwrap()
        };
        let tasks = |label: &'static str, profile: &Profile<Sha256Digest>| {
            let child_context = context.child(label);
            ChainTasks::<TestTypes>::new(
                &child_context,
                profile,
                &scheme,
                Sequential,
                &MockApplication::default(),
                &metrics,
                mailbox_size,
                &Tether::default(),
            )
        };

        // An observer runs no chain tasks.
        let mut observer = tasks("observer", &profile(Role::Observer));
        assert!(observer.da(ChainId::new(0)).is_none());
        assert!(observer.plane(ChainId::new(0)).is_none());
        assert!(observer.updates().is_none());

        // A validator runs a plane per chain and DA recovery for its own chain only.
        let participant = Participant::new(0);
        let profile = profile(Role::Validator(participant));
        let mut validator = tasks("validator", &profile);
        let chains = committee.config.codec_config().chains();
        assert!(chains > 1);
        for index in 0..chains {
            let chain = ChainId::new(index as u32);
            assert_eq!(validator.plane(chain).unwrap().chain(), chain);
        }
        assert!(validator.plane(ChainId::new(chains as u32)).is_none());
        let own_chain = committee.config.producer_chain(participant).unwrap();
        for index in 0..chains {
            let chain = ChainId::new(index as u32);
            assert_eq!(
                validator.da(chain).is_some(),
                chain == own_chain,
                "a producer must recover only its own chain's certificates"
            );
        }
        assert!(validator.updates().is_some());

        let machine = CoreState::fresh(profile).unwrap();
        validator.enter(Generation::new(1), &machine);
        validator.enter(Generation::new(2), &machine);

        // A quorum recovered after the reconfiguration carries the new generation.
        let header = TransactionBlockHeader::new(
            committee.config.epoch(),
            own_chain,
            Height::new(1),
            Sha256::hash(&[b"parent"]),
            Sha256::hash(&[b"body"]),
        )
        .unwrap();
        let da = validator.da(own_chain).unwrap();
        for signer in committee.signers.iter().take(committee.codec().da_quorum()) {
            let vote = signer.sign_da_vote(header.clone()).unwrap();
            assert!(da.command(ChainCommand::Observe(Arc::new(vote))).accepted());
        }
        loop {
            match validator.updates().unwrap().recv().await.unwrap() {
                ChainUpdate::Recovered(DaUpdate {
                    generation, block, ..
                }) => {
                    assert_eq!(generation, Generation::new(2));
                    assert_eq!(block, header.block_ref::<Sha256>());
                    break;
                }
                ChainUpdate::DaVoteReady(update) => {
                    assert_eq!(update.generation, Generation::new(2))
                }
                ChainUpdate::Receipt(_) => panic!("chains without payments must form no receipts"),
            }
        }

        // Tasks that all exit leave the result queue open, so it never reports a closed input.
        validator.close_commands();
        for _ in 0..16 {
            reschedule().await;
        }
        while let Some(update) = validator.updates().unwrap().recv().now_or_never() {
            assert!(update.is_some(), "the voter's result queue must stay open");
        }
    });
}

#[derive(Clone)]
struct CloseLayer {
    round_closed: Arc<AtomicBool>,
}

impl<S> Layer<S> for CloseLayer
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_close(&self, id: Id, context: LayerContext<'_, S>) {
        let Some(metadata) = context.metadata(&id) else {
            return;
        };
        if matches!(metadata.name(), "test.checkpoint_round" | "test.task_round") {
            self.round_closed.store(true, Ordering::Relaxed);
        }
    }
}

#[test]
fn pending_checkpoint_does_not_retain_originating_round_span() {
    let round_closed = Arc::new(AtomicBool::new(false));
    let subscriber = tracing_subscriber::registry().with(CloseLayer {
        round_closed: Arc::clone(&round_closed),
    });

    tracing::subscriber::with_default(subscriber, || {
        deterministic::Runner::default().start(|context| async move {
            let round = tracing::info_span!(parent: None, "test.checkpoint_round");
            let origin = CheckpointOrigin {
                epoch: Epoch::new(7),
                view: View::new(11),
                cursor: Cursor::zero(),
                retired_views: View::new(9),
            };
            let checkpoint = checkpoint_span!(&round, "multimmit.voter.checkpoint", origin);
            let roll = checkpoint_span!(None, "multimmit.voter.checkpoint.roll", origin);
            roll.follows_from(checkpoint.id());
            drop(checkpoint);

            // The roll span travels with the checkpoint command and parents its storage work.
            let store = context
                .child("pending_store")
                .spawn(|_| pending::<()>().instrument(roll));

            drop(round);
            assert!(
                round_closed.load(Ordering::Relaxed),
                "pending checkpoint I/O must not own its originating round span"
            );

            store.abort();
            let _ = store.await;
        });
    });
}

#[derive(Default)]
struct CryptoServiceProbe {
    state: Mutex<CryptoServiceState>,
    changed: Condvar,
}

#[derive(Default)]
struct CryptoServiceState {
    crypto_started: bool,
    services_armed: bool,
    serviced: usize,
    crypto_released: bool,
}

impl CryptoServiceProbe {
    fn block_crypto(&self) {
        let mut state = self.state.lock();
        state.crypto_started = true;
        self.changed.notify_all();
        while !state.crypto_released {
            self.changed.wait(&mut state);
        }
    }

    fn arm_services(&self) {
        let mut state = self.state.lock();
        state.services_armed = true;
        self.changed.notify_all();
    }

    fn record_service(&self) {
        let mut state = self.state.lock();
        state.serviced += 1;
        self.changed.notify_all();
    }

    fn observe_then_release(&self, expected: usize) -> bool {
        let mut state = self.state.lock();
        while !state.crypto_started || !state.services_armed {
            self.changed.wait(&mut state);
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while state.serviced < expected {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if self.changed.wait_for(&mut state, remaining).timed_out() {
                break;
            }
        }

        let serviced = state.serviced == expected;
        state.crypto_released = true;
        self.changed.notify_all();
        serviced
    }
}

// This test runs on a one-worker tokio runner because blocked crypto must leave that one executor
// thread free. The deterministic runtime would report a stall while its only task waits on rayon.
#[test_traced]
fn crypto_strategy_keeps_async_executor_serviceable() {
    // Keep crypto blocked until the executor has serviced the other inputs.
    const EXPECTED_SERVICES: usize = 4;

    let runner =
        tokio::Runner::new(tokio::Config::default().with_worker_threads(NonZeroUsize::MIN));
    let serviced = runner.start(|context| async move {
        let probe = Arc::new(CryptoServiceProbe::default());
        let observer = {
            let probe = Arc::clone(&probe);
            thread::spawn(move || probe.observe_then_release(EXPECTED_SERVICES))
        };

        // Crypto blocks on the rayon pool until the observer releases it.
        let crypto_probe = Arc::clone(&probe);
        let strategy = Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap()))
            .expect("the compute pool must start");
        let operation = offload(Tether::default(), strategy, 1, Span::none(), move |_| {
            crypto_probe.block_crypto()
        });
        let crypto = context.child("crypto").spawn(move |_| operation);

        // Each service records itself once the executor runs it.
        let control = {
            let probe = Arc::clone(&probe);
            context.child("control").spawn(move |_| async move {
                probe.record_service();
            })
        };

        let (resolve, resolved) = oneshot::channel::<()>();
        let resolver = {
            let probe = Arc::clone(&probe);
            context.child("resolver").spawn(move |_| async move {
                resolved.await.expect("resolver control must stay open");
                probe.record_service();
            })
        };
        resolve.send(()).expect("the resolver must remain active");

        let journal = {
            let probe = Arc::clone(&probe);
            context.child("journal").spawn(move |context| async move {
                context.sleep(Duration::from_millis(10)).await;
                probe.record_service();
            })
        };

        let timer = {
            let probe = Arc::clone(&probe);
            context.child("timer").spawn(move |context| async move {
                context.sleep(Duration::from_millis(20)).await;
                probe.record_service();
            })
        };

        let shutdown = {
            let probe = Arc::clone(&probe);
            context.child("shutdown").spawn(move |context| async move {
                context.stopped().await.expect("shutdown must stay active");
                probe.record_service();
            })
        };

        probe.arm_services();
        context
            .stop(0, Some(Duration::from_secs(4)))
            .await
            .expect("the runtime must shut down after crypto returns");

        crypto.await.expect("the crypto task must complete");
        control.await.expect("the control task must complete");
        resolver.await.expect("the resolver task must complete");
        journal.await.expect("the journal task must complete");
        timer.await.expect("the timer task must complete");
        shutdown.await.expect("the shutdown task must complete");
        observer.join().expect("the service observer must complete")
    });

    assert!(
        serviced,
        "crypto must leave the async executor free for journal, resolver, control, and timer service"
    );
}
