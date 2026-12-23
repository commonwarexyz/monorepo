//! White-box tests of the ingress actor internals.

use crate::{
    Epochable as _,
    multimmit::{
        actors::{
            ingress::{
                Config, IngressLimits,
                actor::{Actor, Arrival, Ingress},
                lanes::{Group, LaneId},
                receiver::{IngressOutcome, InvalidIngress},
            },
            util::Tether,
            voter::{self, Inbox},
        },
        mocks::{Committee, FnDsa},
        types::{Artifact, ChainId},
        wire::{ConsensusMessage, DataMessage, Envelope, EnvelopeConfig, Plane},
    },
    types::{Participant, View},
    wots_c::RepairStatus,
};
use bytes::Bytes;
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Hasher, Sha256, ed25519};
use commonware_p2p::Receiver;
use commonware_parallel::{Rayon, Sequential, Strategy, mocks, rayon::ThreadPoolBuilder};
use commonware_runtime::{Clock as _, IoBuf, Runner as _, Supervisor as _, deterministic};
use commonware_utils::sync::Mutex;
use futures::FutureExt as _;
use std::{
    collections::VecDeque,
    future::pending,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

type IngressActor<H = Sha256, T = Sequential> =
    Actor<deterministic::Context, H, ed25519::PublicKey, FnDsa, T, Sequential>;

type TestIngress = Ingress<
    deterministic::Context,
    Sha256,
    ed25519::PublicKey,
    FnDsa,
    Sequential,
    Sequential,
    RawReceiver,
    RawReceiver,
    RawReceiver,
>;

fn ingress_actor<H: Hasher<Digest = <Sha256 as Hasher>::Digest>, T: Strategy>(
    context: deterministic::Context,
    committee: &Committee<FnDsa>,
    strategy: T,
) -> IngressActor<H, T> {
    Actor::new(
        context,
        Config {
            epoch: committee.config.epoch(),
            participants: Arc::new(committee.verifier.participants().clone()),
            strategy,
            critical_strategy: Sequential,
            codec: committee.codec(),
            bounds: committee
                .codec()
                .encoded_bounds::<FnDsa, <Sha256 as Hasher>::Digest>()
                .unwrap(),
            limits: IngressLimits {
                cohort_items: NonZeroUsize::new(2).unwrap(),
                ..IngressLimits::TEST
            },
            mailbox_size: NonZeroUsize::new(4).unwrap(),
            tether: Tether::default(),
        },
    )
    .0
}

/// Builds the running state over closed network receivers, so only pushed jobs complete.
fn idle_ingress(actor: &IngressActor) -> TestIngress {
    actor.ingress(
        RawReceiver::default(),
        RawReceiver::default(),
        RawReceiver::default(),
        NonZeroUsize::new(2).unwrap(),
    )
}

fn ready(
    peer: &ed25519::PublicKey,
    lane: LaneId,
    artifact: Artifact<FnDsa, <Sha256 as Hasher>::Digest>,
    received_at: std::time::SystemTime,
) -> IngressOutcome<ed25519::PublicKey, FnDsa, <Sha256 as Hasher>::Digest> {
    IngressOutcome::Ready {
        peer: peer.clone(),
        lane,
        group: Group::one(artifact.identify::<Sha256>(&mut Vec::new()), received_at),
    }
}

#[test]
fn ready_ingress_batches_before_flush_without_waiting() {
    for (capacity, ready_count, pending_tail) in
        [(1, 1, false), (4, 4, false), (4, 2, true), (4, 5, false)]
    {
        deterministic::Runner::default().start(move |context| async move {
            let committee = Committee::<FnDsa>::builder(40, 6).build();
            let actor =
                ingress_actor::<Sha256, _>(context.child("batcher"), &committee, Sequential);
            let mut ingress = idle_ingress(&actor);

            // Queue ready no-votes, optionally ahead of a pending job, and drain at most
            // `capacity` of them without advancing time.
            let mut expected_bytes = 0;
            let admitted = ready_count.min(capacity);
            let now = context.current();
            for view in 0..ready_count {
                let artifact = Artifact::NoVote(
                    committee.novote(Participant::new(1), View::new(view as u64 + 1)),
                );
                if view < admitted {
                    expected_bytes += artifact.encoded_len();
                }
                ingress.consensus.jobs.push(std::future::ready(ready(
                    &committee.identities[1],
                    LaneId::Consensus,
                    artifact,
                    now,
                )));
            }
            if pending_tail {
                ingress.consensus.jobs.push(pending());
            }
            let first = ingress
                .consensus
                .jobs
                .next_completed()
                .now_or_never()
                .expect("the first completion must be ready");
            ingress
                .drain_ready(
                    Arrival {
                        plane: Plane::Consensus,
                        outcome: first,
                    },
                    capacity,
                    &actor.metrics,
                )
                .unwrap();
            assert_eq!(ingress.lanes.items(), admitted);
            assert_eq!(
                ingress.consensus.jobs.len(),
                ready_count - admitted + usize::from(pending_tail)
            );
            assert_eq!(context.current(), now);

            // Each flush forwards at most two artifacts and then waits for their credit.
            let voter_context = context.child("voter");
            let (
                voter,
                Inbox {
                    mut observations, ..
                },
            ) = voter::Mailbox::new(
                &voter_context,
                &context,
                NonZeroUsize::MIN,
                NonZeroUsize::new(2).unwrap(),
            );
            let voter = voter.into_endpoints().observations;
            let mut forwarded = 0;
            let mut bytes = 0;
            while ingress.lanes.items() > 0 {
                ingress.flush(&context, &voter, &actor.metrics).unwrap();
                let cohort = observations
                    .try_recv()
                    .expect("ready ingress must flush while credit remains");
                assert_eq!(ingress.inflight, cohort.artifacts.len());
                assert_eq!(cohort.artifacts.len(), (admitted - forwarded).min(2));
                assert_eq!(cohort.plane, Plane::Consensus);
                forwarded += cohort.artifacts.len();
                bytes += cohort.bytes;
                ingress.flush(&context, &voter, &actor.metrics).unwrap();
                assert!(
                    observations.try_recv().is_err(),
                    "no further cohort must be forwarded while the credit is held"
                );
                assert_eq!(ingress.lanes.items(), admitted - forwarded);
                ingress.consume(cohort.artifacts.len()).unwrap();
            }
            assert_eq!(forwarded, admitted);
            assert_eq!(bytes, expected_bytes);
            assert_eq!(context.current(), now);
            assert!(
                ingress.consume(1).is_err(),
                "a credit beyond the artifacts in flight must be fatal"
            );
        });
    }
}

#[test]
fn ready_ingress_rotates_after_invalid_results_and_stops_at_budget() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let actor = ingress_actor::<Sha256, _>(context.child("batcher"), &committee, Sequential);
        let mut ingress = idle_ingress(&actor);
        let now = context.current();

        // Queue two consensus no-votes, an undecodable and a valid certificate, and a data block
        // ahead of a pending job.
        let peer = committee.identities[1].clone();
        for view in 2..=3 {
            ingress.consensus.jobs.push(std::future::ready(ready(
                &peer,
                LaneId::Consensus,
                Artifact::NoVote(committee.novote(Participant::new(1), View::new(view))),
                now,
            )));
        }
        ingress
            .certificates
            .jobs
            .push(std::future::ready(IngressOutcome::Invalid {
                reason: InvalidIngress::Decode,
            }));
        ingress.certificates.jobs.push(std::future::ready(ready(
            &peer,
            LaneId::Certificate,
            Artifact::Vqc(committee.vqc(View::new(1))),
            now,
        )));
        ingress.data.jobs.push(std::future::ready(ready(
            &peer,
            LaneId::Data(0),
            Artifact::TransactionBlock(
                committee.signed_block(ChainId::new(1), Sha256::hash(&[b"data"])),
            ),
            now,
        )));
        ingress.data.jobs.push(pending());

        // A budget of three takes the first no-vote, the undecodable certificate, and the data
        // block. An invalid result still uses budget and rotates the plane.
        let first = ready(
            &peer,
            LaneId::Consensus,
            Artifact::NoVote(committee.novote(Participant::new(1), View::new(1))),
            now,
        );
        ingress
            .drain_ready(
                Arrival {
                    plane: Plane::Consensus,
                    outcome: first,
                },
                3,
                &actor.metrics,
            )
            .unwrap();
        assert_eq!(ingress.next, Plane::Consensus);
        assert_eq!(ingress.lanes.items(), 2);
        assert_eq!(
            (
                ingress.consensus.jobs.len(),
                ingress.certificates.jobs.len(),
                ingress.data.jobs.len()
            ),
            (2, 1, 1)
        );

        // A budget of four drains the remaining ready jobs and stops at the pending one.
        let first = ingress
            .consensus
            .jobs
            .next_completed()
            .now_or_never()
            .unwrap();
        ingress
            .drain_ready(
                Arrival {
                    plane: Plane::Consensus,
                    outcome: first,
                },
                4,
                &actor.metrics,
            )
            .unwrap();
        assert_eq!(ingress.next, Plane::Certificate);
        assert_eq!(ingress.lanes.items(), 5);
        assert_eq!(
            (
                ingress.consensus.jobs.len(),
                ingress.certificates.jobs.len(),
                ingress.data.jobs.len()
            ),
            (0, 0, 1)
        );
        assert_eq!(context.current(), now);
    });
}

#[test]
fn ready_ingress_propagates_worker_panics() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let actor = ingress_actor::<Sha256, _>(context.child("batcher"), &committee, Sequential);
        let mut ingress = idle_ingress(&actor);

        // A panicked first arrival is fatal.
        assert!(
            ingress
                .drain_ready(
                    Arrival {
                        plane: Plane::Consensus,
                        outcome: IngressOutcome::Panicked,
                    },
                    4,
                    &actor.metrics,
                )
                .is_err()
        );
        assert_eq!(ingress.lanes.items(), 0);

        // A panic behind a ready arrival is fatal once the arrival is buffered.
        ingress
            .consensus
            .jobs
            .push(std::future::ready(IngressOutcome::Panicked));
        let first = ready(
            &committee.identities[1],
            LaneId::Consensus,
            Artifact::NoVote(committee.novote(Participant::new(1), View::new(1))),
            context.current(),
        );
        assert!(
            ingress
                .drain_ready(
                    Arrival {
                        plane: Plane::Consensus,
                        outcome: first,
                    },
                    4,
                    &actor.metrics,
                )
                .is_err()
        );
        assert_eq!(ingress.lanes.items(), 1);
        assert!(ingress.consensus.jobs.is_empty());
    });
}

/// A receiver that yields queued frames and then reports a closed channel.
#[derive(Debug, Default)]
struct RawReceiver(VecDeque<(ed25519::PublicKey, IoBuf)>);

impl Receiver for RawReceiver {
    type Error = std::io::Error;
    type Name = ed25519::PublicKey;

    fn capacity(&self) -> NonZeroUsize {
        NonZeroUsize::new(1_024).expect("capacity must be non-zero")
    }

    async fn recv(&mut self) -> Result<(Self::Name, IoBuf), Self::Error> {
        self.0
            .pop_front()
            .ok_or_else(|| std::io::ErrorKind::UnexpectedEof.into())
    }
}

#[test]
fn ingress_envelope_shares_payload_buffer() {
    let payload = Bytes::from(vec![42; 96]);
    let epoch = crate::types::Epoch::new(1);
    let encoded = Envelope::new(epoch, payload.clone()).encode();
    let expected = encoded[encoded.len() - payload.len()..].as_ptr();
    let decoded = Envelope::<Bytes>::decode_cfg(
        IoBuf::from(encoded.clone()),
        &EnvelopeConfig {
            max_frame_bytes: encoded.len(),
            epoch,
            payload: (..=payload.len()).into(),
        },
    )
    .unwrap()
    .into_payload();
    assert_eq!(decoded, payload);
    assert_eq!(decoded.as_ptr(), expected);
}

#[test]
fn ingress_reports_one_outcome_per_frame() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let actor = ingress_actor::<Sha256, _>(context.child("batcher"), &committee, Sequential);
        let parent = committee.vqc(View::new(1));
        let block = committee.leader_block_with_parent(View::new(2), &parent);
        let frame = Envelope::new(
            committee.config.epoch(),
            ConsensusMessage::Proposal {
                parent: Some(Box::new(parent)),
                block: Box::new(block),
            },
        )
        .encode();
        let peer = committee.identities[1].clone();
        let raw = RawReceiver(VecDeque::from([
            (peer.clone(), IoBuf::from(frame)),
            (peer.clone(), IoBuf::from(Bytes::from_static(b"invalid"))),
        ]));
        let mut receiver = actor.receiver(raw, Plane::Consensus, actor.strategy.clone());
        let Some(IngressOutcome::Ready {
            peer: from,
            lane,
            group,
        }) = receiver.recv().await
        else {
            panic!("the proposal frame must decode");
        };
        assert_eq!(from, peer);
        assert_eq!(lane, LaneId::Consensus);
        assert_eq!(group.len(), 2);
        assert!(matches!(
            receiver.recv().await,
            Some(IngressOutcome::Invalid {
                reason: InvalidIngress::Decode
            })
        ));
        assert!(receiver.recv().await.is_none());
    });
}

/// A receiver that yields queued frames and then stays open.
#[derive(Debug)]
struct OpenReceiver(RawReceiver);

impl Receiver for OpenReceiver {
    type Error = std::io::Error;
    type Name = ed25519::PublicKey;

    fn capacity(&self) -> NonZeroUsize {
        self.0.capacity()
    }

    async fn recv(&mut self) -> Result<(Self::Name, IoBuf), Self::Error> {
        match self.0.recv().await {
            Ok(message) => Ok(message),
            Err(_) => pending().await,
        }
    }
}

#[test]
fn cold_groups_wait_outside_the_decode_slots() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let mut actor =
            ingress_actor::<Sha256, _>(context.child("batcher"), &committee, Sequential);
        let epoch = committee.config.epoch();
        let peer = committee.identities[1].clone();
        let parent = committee.vqc(View::new(1));
        let block = committee.leader_block_with_parent(View::new(2), &parent);
        let open = |frames: Vec<Bytes>| {
            let frames = frames.into_iter().map(IoBuf::from);
            OpenReceiver(RawReceiver(
                frames.map(|frame| (peer.clone(), frame)).collect(),
            ))
        };
        let consensus = open(vec![
            Envelope::new(
                epoch,
                ConsensusMessage::Proposal {
                    parent: Some(Box::new(parent)),
                    block: Box::new(block),
                },
            )
            .encode(),
            Envelope::new(
                epoch,
                ConsensusMessage::<FnDsa, <Sha256 as Hasher>::Digest>::NoVote(
                    committee.novote(Participant::new(1), View::new(1)),
                ),
            )
            .encode(),
        ]);

        // Another member relays this vote, so it must be dropped without a fetch.
        let header = committee.transaction_header(ChainId::new(1), Sha256::hash(&[b"data"]));
        let vote = committee.da_vote(Participant::new(2), header);
        let data = open(vec![
            Envelope::new(epoch, DataMessage::<FnDsa, _>::DaVote(vote)).encode(),
        ]);

        // Only the parent of the proposal lacks evidence.
        let (supply, supplied) = futures::channel::oneshot::channel();
        let supplied = Mutex::new(Some(supplied));
        let checks = Arc::new(AtomicUsize::new(0));
        let checked = Arc::clone(&checks);
        actor.evidence = Some(Arc::new(move |from, artifact| {
            assert_eq!(from, &committee.identities[1]);
            checked.fetch_add(1, Ordering::Relaxed);
            let supplied = match artifact {
                Artifact::Vqc(_) => supplied.lock().take().expect("the parent decodes once"),
                Artifact::DaVote(_) => {
                    return Some(async { panic!("fetched for a relayed vote") }.boxed());
                }
                _ => return None,
            };
            Some(async move { supplied.await.unwrap() }.boxed())
        }));
        let mut ingress = actor.ingress(data, consensus, open(Vec::new()), NonZeroUsize::MIN);
        let settle = |ingress: &mut Ingress<_, _, _, _, _, _, _, _, _>| {
            while let Some(arrival) = ingress.recv().now_or_never() {
                ingress
                    .drain_ready(arrival.unwrap(), 1, &actor.metrics)
                    .unwrap();
            }
            assert!(ingress.data.jobs.is_empty() && ingress.consensus.jobs.is_empty());
            ingress.lanes.items()
        };

        // The later vote overtakes the proposal, which arrives whole once repaired.
        assert_eq!(settle(&mut ingress), 1);
        assert!(supply.send(RepairStatus::Ready).is_ok());
        assert_eq!(settle(&mut ingress), 3);
        assert_eq!(checks.load(Ordering::Relaxed), 4);
    });
}

#[test]
fn leader_ingress_progresses_while_data_workers_are_occupied() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();

        // Occupy both pool workers until the barrier releases them.
        let pool = mocks::Explorer::parallel(&rayon());
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let blockers = (0..2)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                pool.spawn(1, move |_| {
                    barrier.wait();
                    barrier.wait();
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();

        // The data plane waits on the occupied pool while the critical planes decode on their
        // sequential strategy.
        let actor = ingress_actor::<Sha256, _>(context.child("batcher"), &committee, pool);
        let raw = || {
            RawReceiver(VecDeque::from([(
                committee.identities[1].clone(),
                IoBuf::from(Bytes::from_static(b"invalid")),
            )]))
        };
        let mut data = actor.receiver(raw(), Plane::Data, actor.strategy.clone());
        let mut consensus =
            actor.receiver(raw(), Plane::Consensus, actor.critical_strategy.clone());
        let mut certificates =
            actor.receiver(raw(), Plane::Certificate, actor.critical_strategy.clone());
        let data_waiting = data.recv().now_or_never().is_none();
        let consensus_result = consensus.recv().now_or_never();
        let certificate_result = certificates.recv().now_or_never();
        barrier.wait();
        futures::executor::block_on(futures::future::join_all(blockers));
        assert!(data_waiting);
        for result in [consensus_result, certificate_result] {
            assert!(matches!(
                result,
                Some(Some(IngressOutcome::Invalid {
                    reason: InvalidIngress::Decode
                }))
            ));
        }

        // The data decode runs on the pool, outside the deterministic runtime, so wait for it
        // without yielding to a runtime that would otherwise see no runnable task and stall.
        assert!(matches!(
            futures::executor::block_on(data.recv()),
            Some(IngressOutcome::Invalid {
                reason: InvalidIngress::Decode
            })
        ));
    });
}

#[test]
fn frame_credit_limits_data_and_reserves_a_critical_worker() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let pool = mocks::pending(NonZeroUsize::new(2).unwrap());
        let mut config = super::config(
            &committee,
            IngressLimits::TEST,
            pool.clone(),
            pool,
            NonZeroUsize::MIN,
        );
        config.limits.cohort_items = NonZeroUsize::new(8).unwrap();
        config.limits.lane_bytes =
            NonZeroUsize::new(config.bounds.max_data_frame_bytes() * 3 - 1).unwrap();
        let (actor, _mailbox) = super::TestActor::new(context, config);
        let raw = || {
            RawReceiver(
                (0..8)
                    .map(|_| {
                        (
                            committee.identities[1].clone(),
                            IoBuf::from(Bytes::from_static(b"x")),
                        )
                    })
                    .collect(),
            )
        };
        let mut ingress = actor.ingress(raw(), raw(), raw(), NonZeroUsize::MIN);

        // Whichever plane is scanned first, the data plane holds two frames and the critical
        // planes share one job, leaving a critical worker free.
        for plane in [Plane::Consensus, Plane::Certificate, Plane::Data] {
            ingress.next = plane;
            assert!(ingress.recv().now_or_never().is_none());

            // The data lane fits two maximum-sized frames, so it takes two frames although each is
            // one byte.
            assert_eq!(ingress.data.receiver.0.len(), 6);
            assert_eq!(ingress.data.jobs.len(), 2);
            assert_eq!(
                ingress.consensus.jobs.len() + ingress.certificates.jobs.len(),
                1
            );
            assert_eq!(
                ingress.consensus.receiver.0.len() + ingress.certificates.receiver.0.len(),
                15
            );
        }
    });
}

/// Cancellation preserves the jobs and the reserved capacity while workers are occupied.
#[test]
fn pending_decodes_do_not_stall_ingress_receives() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();

        // Occupy both pool workers until the barrier releases them.
        let pool = mocks::Explorer::parallel(&rayon());
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let blockers = (0..2)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                pool.spawn(1, move |_| {
                    barrier.wait();
                    barrier.wait();
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        let actor = ingress_actor::<Sha256, _>(context.child("batcher"), &committee, pool);

        // Repeated cancelled receives fill each plane to capacity and take no further frames.
        let peer = committee.identities[1].clone();
        let mut receivers = Plane::ALL.map(|plane| {
            let raw = RawReceiver(
                (0..16)
                    .map(|_| (peer.clone(), IoBuf::from(Bytes::from_static(b"invalid"))))
                    .collect(),
            );
            actor.receiver(raw, plane, actor.strategy.clone())
        });
        for _ in 0..4 {
            for receiver in &mut receivers {
                assert!(receiver.recv().now_or_never().is_none());
                assert_eq!(receiver.jobs.len(), receiver.capacity);
                assert_eq!(receiver.receiver.0.len(), 16 - receiver.capacity);
            }
        }

        // Once the workers are released, every frame decodes and each receiver ends.
        barrier.wait();
        futures::executor::block_on(futures::future::join_all(blockers));
        for receiver in &mut receivers {
            for _ in 0..16 {
                assert!(matches!(
                    futures::executor::block_on(receiver.recv()),
                    Some(IngressOutcome::Invalid {
                        reason: InvalidIngress::Decode
                    })
                ));
            }
            assert!(futures::executor::block_on(receiver.recv()).is_none());
        }
    });
}

#[test]
fn closed_ingress_drains_owned_completion_after_cancellation() {
    deterministic::Runner::default().start(|context| async move {
        let committee = Committee::<FnDsa>::builder(40, 6).build();
        let actor = ingress_actor::<Sha256, _>(
            context.child("batcher"),
            &committee,
            mocks::inline(NonZeroUsize::new(2).unwrap()),
        );
        let mut receiver =
            actor.receiver(RawReceiver::default(), Plane::Data, actor.strategy.clone());

        // Leave credit to observe the closed channel while one job is outstanding. Cancelled
        // receives record the closure and keep the job.
        assert!(receiver.capacity > 1);
        let (send, receive) = futures::channel::oneshot::channel();
        receiver.jobs.push(async { receive.await.unwrap() });
        for _ in 0..4 {
            assert!(receiver.recv().now_or_never().is_none());
            assert!(receiver.closed);
            assert_eq!(receiver.jobs.len(), 1);
        }

        // The owned completion still drains, and then the receiver ends.
        assert!(
            send.send(IngressOutcome::Invalid {
                reason: InvalidIngress::Decode
            })
            .is_ok()
        );
        assert!(matches!(
            receiver.recv().await,
            Some(IngressOutcome::Invalid {
                reason: InvalidIngress::Decode
            })
        ));
        assert!(receiver.jobs.is_empty());
        assert!(receiver.recv().await.is_none());
    });
}

#[derive(Default)]
struct PanickingHasher;

impl Hasher for PanickingHasher {
    type Digest = <Sha256 as Hasher>::Digest;
    fn hash(_: &[&[u8]]) -> Self::Digest {
        panic!("identification panic")
    }
    fn hash_pair(_: &[&[u8]], _: &[&[u8]], _: &impl Strategy) -> (Self::Digest, Self::Digest) {
        panic!("identification panic")
    }
    fn update(&mut self, _: &[u8]) -> &mut Self {
        panic!("identification panic")
    }
    fn finalize(self) -> (Self, Self::Digest) {
        panic!("identification panic")
    }
}

#[test]
fn ingress_catches_inline_and_offloaded_identification_panics() {
    for (strategy, pooled) in [(mocks::inline(NonZeroUsize::MIN), false), (rayon(), true)] {
        deterministic::Runner::default().start(move |context| async move {
            let committee = Committee::<FnDsa>::builder(40, 6).build();
            let actor = ingress_actor::<PanickingHasher, _>(
                context.child("batcher"),
                &committee,
                strategy.clone(),
            );
            let frame = Envelope::new(
                committee.config.epoch(),
                ConsensusMessage::<FnDsa, <Sha256 as Hasher>::Digest>::NoVote(
                    committee.novote(Participant::new(1), View::new(1)),
                ),
            )
            .encode();
            let raw = RawReceiver(VecDeque::from([(
                committee.identities[1].clone(),
                IoBuf::from(frame),
            )]));
            let mut receiver = actor.receiver(raw, Plane::Consensus, actor.strategy.clone());
            let result = if pooled {
                // Driving from a pool member lets Rayon execute the job without an external wake.
                // Only a multi-worker pool can hand off, so the inline strategy is driven directly.
                futures::executor::block_on(
                    mocks::Explorer::parallel(&strategy)
                        .spawn(1, move |_| futures::executor::block_on(receiver.recv())),
                )
            } else {
                futures::executor::block_on(receiver.recv())
            };
            assert!(matches!(result, Some(IngressOutcome::Panicked)));
        });
    }
}

fn rayon() -> Rayon {
    Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap()))
        .expect("compute pool must start")
}
