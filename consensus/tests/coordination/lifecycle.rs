use super::{EPOCH, EXACT, Proof, PublicKey, archive, digest, proof, proof_at, runner};
use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    aggregation::{
        History,
        budget::Budget,
        driver::{CoverageError, Exchange, Outbound, Packet},
        lifecycle::{
            Assignment, Horizon, Recovery, RecoveryError, RetirementError, Retirements, can_erase,
        },
        scheme::bls12381_threshold,
    },
    types::{Epoch, EpochDelta, Height},
};
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, Runner as _, Storage as _, Supervisor as _,
    deterministic::{Context, Runner},
};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{
    NZDuration, NZUsize,
    channel::{mpsc, ring},
    non_empty,
    sequence::U64,
};
use futures::{
    StreamExt as _,
    future::{join, pending, ready},
    stream,
};
use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

const NEXT: Epoch = EPOCH.next();

fn old() -> Assignment {
    Assignment {
        namespace: digest(0),
        epoch: EPOCH,
        heights: Height::new(1)..=Height::new(3),
    }
}

fn later() -> Assignment {
    Assignment {
        namespace: digest(0),
        epoch: NEXT,
        heights: Height::new(4)..=Height::new(4),
    }
}

async fn records(context: &Context) -> Retirements<Context> {
    Retirements::open(context.child("markers"), "retired", digest(0), EPOCH)
        .await
        .unwrap()
}

fn budget(context: &Context) -> Budget {
    Budget::new(
        context.child("budget"),
        NZUsize!(1),
        NZDuration!(Duration::from_millis(50)),
    )
}

// The old committee has left. The successor loses its first request.
struct Link {
    budget: Budget,
    response: Option<Proof>,
    replies: mpsc::Sender<Packet<PublicKey>>,
    requests: Vec<PublicKey>,
    periodic: Option<(Vec<PublicKey>, Arc<AtomicUsize>)>,
}

impl Outbound for &mut Link {
    type Name = PublicKey;

    fn budget(&self) -> Option<&Budget> {
        Some(&self.budget)
    }

    async fn request(&mut self, peer: PublicKey, message: Bytes) -> bool {
        let (epoch, height) = <(Epoch, Height)>::decode(message).unwrap();
        self.requests.push(peer.clone());
        if let Some((peers, tick)) = &self.periodic {
            // Only A has height 1. D always
            // accepts traffic but never responds.
            let round = tick.load(Ordering::Relaxed) - 1;
            if peer == peers[0] && !round.is_multiple_of(4) {
                if height == Height::new(1) {
                    self.replies
                        .try_send(Packet::Proof(
                            peer,
                            self.response.as_ref().unwrap().encode(),
                        ))
                        .unwrap();
                }
                return true;
            }
            if peer != peers[3] {
                commonware_runtime::utils::reschedule().await;
                return false;
            }
            return true;
        }
        if let Some(proof) = &self.response {
            assert_eq!((epoch, height), (NEXT, Height::new(4)));
            if self.requests.len() == 2 {
                self.replies
                    .try_send(Packet::Proof(peer, proof.encode()))
                    .unwrap();
            }
        } else {
            assert_eq!((epoch, height), (EPOCH, Height::new(2)));
        }
        true
    }

    async fn broadcast(&mut self, _: Bytes) {}
    async fn reply(&mut self, _: PublicKey, _: impl FnOnce() -> Bytes + Send) -> bool {
        unreachable!()
    }
    async fn block(&mut self, _: PublicKey) {
        unreachable!()
    }
}

fn link(
    context: &Context,
    budget: Budget,
    response: Option<Proof>,
    interval: u64,
) -> (Link, impl futures::Stream<Item = Packet<PublicKey>> + use<>) {
    let (replies, rx) = mpsc::channel(1);
    let packets = stream::unfold(rx, |mut rx| async move { Some((rx.recv().await?, rx)) });
    let ticks = stream::unfold(
        context.child("tick").with_attribute("ms", interval),
        move |clock| async move {
            clock.sleep(Duration::from_millis(interval)).await;
            Some((Packet::Retry, clock))
        },
    );
    (
        Link {
            budget,
            response,
            replies,
            requests: Vec::new(),
            periodic: None,
        },
        stream::select(packets, ticks),
    )
}

#[test]
fn a_stalled_committee_yields_the_last_request_and_parks() {
    let ((verifier, missing), state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let successor = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let journal = archive(&context, 0)
            .await
            .commit(vec![proof(&committee, 1), proof(&committee, 3)])
            .await;
        let next = archive(&context, 1).await;
        let horizon = Horizon::new(EPOCH, EpochDelta::new(1));
        let mut activation = std::pin::pin!(horizon.run(NEXT, ready(())));
        assert!(futures::poll!(&mut activation).is_pending());
        horizon.advance(NEXT);
        assert_eq!(activation.await, Some(()));
        let cap = budget(&context);
        let (mut draining, packets) = link(&context, cap.clone(), None, 10);
        let (mut active, incoming) = link(&context, cap, Some(proof_at(&successor, NEXT, 4)), 15);
        let mut first = History::new(EPOCH, old().heights, NZUsize!(3), &committee.verifier);
        let mut second = History::new(NEXT, later().heights, NZUsize!(1), &successor.verifier);
        let mut old_rng = context.child("old");
        let mut new_rng = context.child("new");
        let start = context.current();
        let drain = horizon.run(
            EPOCH,
            Exchange {
                packets,
                outbound: &mut draining,
                strategy: Sequential,
            }
            .drive(
                &mut old_rng,
                &mut first,
                journal,
                |_| ready(None),
                stream::pending(),
                |_| false,
            ),
        );
        let advance = async {
            let exchange = Exchange {
                packets: incoming,
                outbound: &mut active,
                strategy: Sequential,
            };
            let collected = horizon
                .run(
                    NEXT,
                    exchange.drive(
                        &mut new_rng,
                        &mut second,
                        next,
                        |_| ready(None),
                        stream::pending(),
                        History::complete,
                    ),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(collected.get(&U64::new(4)).is_some());
            horizon.advance(NEXT.next());
        };
        assert!(join(Box::pin(drain), advance).await.0.is_none());
        assert!(!draining.requests.is_empty());
        assert_eq!(active.requests.len(), 2);
        assert_ne!(active.requests[0], active.requests[1]);
        // At 10 ms the old epoch owns the only slot. The new epoch must
        // wait at 15 ms and gets the slot after the old retry at 20 ms.
        assert!(context.current().duration_since(start).unwrap() >= Duration::from_millis(45));
        horizon.advance(EPOCH);
        assert!(horizon.run(EPOCH, pending::<()>()).await.is_none());
        let missing = proof(&committee, 2);
        (committee.verifier, missing)
    });
    Runner::from(state).start(|mut context| async move {
        let journal = archive(&context, 0).await;
        let durable = archive(&context, 2).await;
        let recovery = Recovery {
            verifier: &verifier,
            strategy: &Sequential,
            batch_size: NZUsize!(2),
            budget: &budget(&context),
        };
        // The proof becomes available after 70 ms. The first attempt times out after 50 ms.
        let arrival = context.current() + Duration::from_millis(70);
        let clock = context.child("replica");
        let fetch = |namespace, epoch, height| {
            assert_eq!(
                (namespace, epoch, height),
                (digest(0), EPOCH, Height::new(2))
            );
            let delay = clock.sleep_until(arrival);
            let proof = missing.clone();
            async move {
                delay.await;
                Some(proof)
            }
        };
        let (durable, gap) = recovery
            .recover(&mut context, &old(), Some(&journal), durable, fetch)
            .await
            .unwrap();
        assert_eq!(gap, Some(Height::new(2)));
        let (durable, gap) = recovery
            .recover(&mut context, &old(), Some(&journal), durable, fetch)
            .await
            .unwrap();
        assert!(gap.is_none());
        let mut marked = records(&context)
            .await
            .mark(&mut context, &old(), &durable, &verifier, &Sequential)
            .await
            .unwrap();
        assert!(marked.marked(&old()).await.unwrap());
    });
}

#[test]
fn cleanup_and_key_release_require_exact_durable_coverage() {
    let ((verifier, two), state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let journal = archive(&context, 0)
            .await
            .commit(vec![proof(&committee, 3)])
            .await;
        let durable = archive(&context, 1)
            .await
            .commit(vec![proof(&committee, 1)])
            .await;
        let next_archive = archive(&context, 2)
            .await
            .commit(vec![proof_at(&committee, NEXT, 4)])
            .await;
        let mut marks = records(&context)
            .await
            .mark(
                &mut context,
                &later(),
                &next_archive,
                &committee.verifier,
                &Sequential,
            )
            .await
            .unwrap()
            .cleanup(&later(), |_, _| ready(Ok::<_, Infallible>(())))
            .await
            .unwrap();
        assert_eq!(marks.oldest_unretired(), Some(EPOCH));
        assert!(!marks.marked(&old()).await.unwrap());
        let recovery = Recovery {
            verifier: &committee.verifier,
            strategy: &Sequential,
            batch_size: NZUsize!(2),
            budget: &budget(&context),
        };
        let (durable, gap) = recovery
            .recover(&mut context, &old(), Some(&journal), durable, |_, _, _| {
                pending()
            })
            .await
            .unwrap();
        assert_eq!(gap, Some(Height::new(2)));
        assert!(durable.get(&U64::new(3)).is_some());
        let result = marks
            .mark(
                &mut context,
                &old(),
                &durable,
                &committee.verifier,
                &Sequential,
            )
            .await;
        assert!(matches!(result,
            Err(RetirementError::Coverage(CoverageError::Missing(h))) if h == Height::new(2)
        ));
        let two = proof(&committee, 2);
        (committee.verifier, two)
    });

    // The archive contains a suffix beyond the gap. No marker covers it yet.
    let (verifier, state) = Runner::from(state).start_and_recover(|mut context| async move {
        let mut marks = records(&context).await;
        assert!(!marks.marked(&old()).await.unwrap());
        assert!(marks.marked(&later()).await.unwrap());
        let journal = archive(&context, 0).await;
        let durable = archive(&context, 1).await;
        let recovery = Recovery {
            verifier: &verifier,
            strategy: &Sequential,
            batch_size: NZUsize!(2),
            budget: &budget(&context),
        };
        let mut forged = two.clone();
        forged.item.digest = digest(5);
        let (durable, gap) = recovery
            .recover(&mut context, &old(), Some(&journal), durable, |_, _, _| {
                ready(Some(forged.clone()))
            })
            .await
            .unwrap();
        assert_eq!(gap, Some(Height::new(2)));
        let (durable, gap) = recovery
            .recover(&mut context, &old(), Some(&journal), durable, |_, _, _| {
                ready(Some(two.clone()))
            })
            .await
            .unwrap();
        assert!(gap.is_none());
        assert!(durable.get(&U64::new(2)).is_some());
        verifier
    });

    // Crash after copying every proof, then after syncing the marker.
    let (verifier, state) = Runner::from(state).start_and_recover(|mut context| async move {
        let mut marks = records(&context).await;
        assert!(!marks.marked(&old()).await.unwrap());
        let durable = archive(&context, 1).await;
        let mut marks = marks
            .mark(&mut context, &old(), &durable, &verifier, &Sequential)
            .await
            .unwrap();
        assert!(marks.marked(&old()).await.unwrap() && marks.marked(&later()).await.unwrap());
        assert_eq!(marks.oldest_unretired(), Some(EPOCH));
        verifier
    });

    // Delete the journal, then fail cleanup before it records the deletion.
    let ((), state) = Runner::from(state).start_and_recover(|context| async move {
        let mut marks = records(&context).await;
        let different = Assignment {
            namespace: digest(0),
            epoch: EPOCH,
            heights: Height::new(1)..=Height::new(2),
        };
        assert!(!marks.marked(&different).await.unwrap());
        let foreign = Assignment {
            namespace: digest(1),
            ..old()
        };
        assert!(!marks.marked(&foreign).await.unwrap());
        let journal = archive(&context, 0).await;
        assert!(journal.get(&U64::new(3)).is_some());
        assert!(matches!(
            marks
                .cleanup(&old(), |_, epoch| async move {
                    assert_eq!(epoch, EPOCH);
                    journal.destroy().await;
                    Err(())
                })
                .await,
            Err(RetirementError::Cleanup(()))
        ));
    });

    let ((), state) = Runner::from(state).start_and_recover(|context| async move {
        let mut marks = records(&context).await;
        assert_eq!(marks.oldest_unretired(), Some(EPOCH));
        assert!(marks.marked(&old()).await.unwrap() && marks.marked(&later()).await.unwrap());
        let journal = archive(&context, 0).await;
        assert!(journal.get(&U64::new(3)).is_none());
        let marks = marks
            .cleanup(&old(), |_, _| async move {
                journal.destroy().await;
                Ok::<_, Infallible>(())
            })
            .await
            .unwrap();
        assert_eq!(marks.oldest_unretired(), Some(NEXT.next()));
    });

    Runner::from(state).start(|mut context| async move {
        let mut marks = records(&context).await;
        assert_eq!(marks.oldest_unretired(), Some(NEXT.next()));
        assert!(marks.marked(&old()).await.unwrap());
        let mut marks = marks
            .cleanup(
                &old(),
                |_, _| -> std::future::Ready<Result<(), Infallible>> { panic!("deleted twice") },
            )
            .await
            .unwrap();
        let mut other = Retirements::open(context.child("other"), "retired", digest(1), EPOCH)
            .await
            .unwrap();
        assert!(!other.marked(&old()).await.unwrap());
        let first = old();
        let second = later();
        let inventory = || non_empty![&first, &second];
        let durable = archive(&context, 1).await;
        let missing = archive(&context, 3).await;
        let next = archive(&context, 2).await;
        let one = marks
            .confirm(&mut context, &first, &durable, &verifier, &Sequential)
            .await
            .unwrap();
        assert!(!can_erase(inventory(), std::slice::from_ref(&one)));
        assert!(matches!(
            marks
                .confirm(&mut context, &second, &missing, &verifier, &Sequential)
                .await,
            Err(RetirementError::Coverage(CoverageError::Missing(_)))
        ));
        let two = marks
            .confirm(&mut context, &second, &next, &verifier, &Sequential)
            .await
            .unwrap();
        let checks = [one, two];
        assert!(!can_erase(non_empty![&first, &first], &checks));
        assert!(!can_erase(non_empty![&second, &first], &checks));
        assert!(can_erase(inventory(), &checks));
    });
}

#[test]
fn a_silent_peer_cannot_hide_the_only_holder_on_every_admitted_turn() {
    recover_from_only_holder(1);
    recover_from_only_holder(2);
}

fn recover_from_only_holder(last: u64) {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let cap = Budget::new(
            context.child("budget"),
            NZUsize!(2),
            NZDuration!(Duration::from_millis(50)),
        );
        let (mut outbound, packets) = link(&context, cap, Some(proof(&committee, 1)), 10);
        let tick = Arc::new(AtomicUsize::new(0));
        outbound.periodic = Some((committee.participants.to_vec(), tick.clone()));
        let packets = packets.inspect(move |packet| {
            if matches!(packet, Packet::Retry) {
                assert!(
                    tick.fetch_add(1, Ordering::Relaxed) < 2,
                    "missed the only holder"
                );
            }
        });
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(last),
            NZUsize!(2),
            &committee.verifier,
        );
        let store = archive(&context, 0).await;
        Exchange {
            packets,
            outbound: &mut outbound,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            store,
            |_| ready(None),
            stream::pending(),
            |window| window.first() != Some(Height::new(1)),
        )
        .await
        .unwrap();
        // D takes the first turn. A must get the next one. With two
        // gaps, the driver must also try D again even if the cursors coincide.
        let peers = &committee.participants[..];
        assert_eq!(&outbound.requests[..4], peers);
        let expected = if last == 1 { &peers[..1] } else { peers };
        assert_eq!(&outbound.requests[4..], expected);
    });
}

#[test]
fn a_marker_cannot_be_reused_for_another_assignment() {
    let (verifier, state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let archive = archive(&context, 1)
            .await
            .commit(vec![proof_at(&committee, NEXT, 4)])
            .await;
        let mut marks = records(&context).await;
        assert!(matches!(
            marks
                .confirm(
                    &mut context,
                    &later(),
                    &archive,
                    &committee.verifier,
                    &Sequential
                )
                .await,
            Err(RetirementError::Mismatch(NEXT))
        ));
        let marks = marks
            .mark(
                &mut context,
                &later(),
                &archive,
                &committee.verifier,
                &Sequential,
            )
            .await
            .unwrap();
        let marks = marks
            .mark(
                &mut context,
                &later(),
                &archive,
                &committee.verifier,
                &Sequential,
            )
            .await
            .unwrap();
        let changed = Assignment {
            heights: Height::new(4)..=Height::new(5),
            ..later()
        };
        assert!(matches!(
            marks
                .mark(
                    &mut context,
                    &changed,
                    &archive,
                    &committee.verifier,
                    &Sequential
                )
                .await,
            Err(RetirementError::Mismatch(NEXT))
        ));
        committee.verifier
    });
    let ((), state) = Runner::from(state).start_and_recover(|context| async move {
        assert!(
            Retirements::open(context.child("markers"), "retired", digest(0), NEXT)
                .await
                .is_err()
        );
    });
    let ((), state) = Runner::from(state).start_and_recover(|context| async move {
        // Only the exact assignment for NEXT has a marker.
        let foreign = Assignment {
            namespace: digest(1),
            ..later()
        };
        let changed = Assignment {
            heights: Height::new(4)..=Height::new(5),
            ..later()
        };
        for target in [old(), foreign, changed] {
            let marks = records(&context).await;
            assert!(matches!(
                marks
                    .cleanup(
                        &target,
                        |_, _| -> std::future::Ready<Result<(), Infallible>> {
                            panic!("deleted a journal without its exact marker")
                        }
                    )
                    .await,
                Err(RetirementError::Mismatch(epoch)) if epoch == target.epoch
            ));
        }
    });
    Runner::from(state).start(|mut context| async move {
        let marks = records(&context).await;
        let archive = archive(&context, 1).await;
        let foreign = Assignment {
            namespace: digest(1),
            ..old()
        };
        assert!(matches!(
            marks
                .mark(&mut context, &foreign, &archive, &verifier, &Sequential)
                .await,
            Err(RetirementError::Mismatch(EPOCH))
        ));
    });
}

#[test]
fn parked_recovery_validates_each_store_and_can_run_without_a_journal() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let recovery = Recovery {
            verifier: &committee.verifier,
            strategy: &Sequential,
            batch_size: NZUsize!(1),
            budget: &budget(&context),
        };
        let one = proof(&committee, 1);
        let mut bad = one.clone();
        bad.item.digest = digest(9);
        let corrupt = archive(&context, 0).await.commit(vec![bad]).await;
        let destination = archive(&context, 1).await;
        let empty = Assignment {
            heights: Height::new(2)..=Height::new(1),
            ..old()
        };
        assert!(matches!(
            recovery
                .recover(
                    &mut context,
                    &empty,
                    Some(&corrupt),
                    destination,
                    |_, _, _| pending()
                )
                .await,
            Err(RecoveryError::Archive(CoverageError::Empty))
        ));
        let destination = archive(&context, 2).await;
        assert!(matches!(
            recovery
                .recover(
                    &mut context,
                    &old(),
                    Some(&corrupt),
                    destination,
                    |_, _, _| pending()
                )
                .await,
            Err(RecoveryError::Journal(CoverageError::Invalid(_)))
        ));
        let assignment = Assignment {
            heights: Height::new(1)..=Height::new(1),
            ..old()
        };
        assert!(matches!(
            recovery
                .recover(
                    &mut context,
                    &assignment,
                    None::<&super::Archive>,
                    corrupt,
                    |_, _, _| -> std::future::Ready<Option<Proof>> {
                        panic!("fetched a replacement for a corrupt archive proof")
                    },
                )
                .await,
            Err(RecoveryError::Archive(CoverageError::Invalid(h))) if h == Height::new(1)
        ));
        // The same committee can sign other epochs and heights.
        let mut destination = archive(&context, 3).await;
        for misplaced in [proof_at(&committee, NEXT, 1), proof(&committee, 2)] {
            let (disk, gap) = recovery
                .recover(
                    &mut context,
                    &assignment,
                    None::<&super::Archive>,
                    destination,
                    |_, _, _| ready(Some(misplaced.clone())),
                )
                .await
                .unwrap();
            assert_eq!(gap, Some(Height::new(1)));
            assert!(disk.get(&U64::new(1)).is_none());
            assert!(disk.get(&U64::new(2)).is_none());
            destination = disk;
        }
        let (durable, gap) = recovery
            .recover(
                &mut context,
                &assignment,
                None::<&super::Archive>,
                destination,
                |_, _, _| ready(Some(one.clone())),
            )
            .await
            .unwrap();
        assert_eq!(gap, None);
        let mut item = one.item.clone();
        item.digest = digest(9);
        let votes = committee.schemes[..3]
            .iter()
            .map(|scheme| super::Vote::sign(scheme, item.clone()).unwrap())
            .collect::<Vec<_>>();
        let conflict =
            Proof::from_acks(&committee.verifier, non_empty![@&votes], &Sequential).unwrap();
        let journal = archive(&context, 4).await.commit(vec![conflict]).await;
        assert!(matches!(
            recovery
                .recover(
                    &mut context,
                    &assignment,
                    Some(&journal),
                    durable,
                    |_, _, _| pending()
                )
                .await,
            Err(RecoveryError::Diverged(_))
        ));
    });
}

#[test]
fn accepting_a_proof_releases_the_queued_turn_before_a_slow_execution_read() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let cap = budget(&context);
        let history =
            |height| History::new(EPOCH, height..=height, NZUsize!(1), &committee.verifier);
        let mut first = history(Height::new(2));
        let (mut sender, _) = link(&context, cap.clone(), None, 10);
        let mut rng = context.child("holder");
        let mut holder = Box::pin(
            Exchange {
                packets: stream::iter([Packet::Retry]).chain(stream::pending()),
                outbound: &mut sender,
                strategy: Sequential,
            }
            .drive(
                &mut rng,
                &mut first,
                archive(&context, 0).await,
                |_| ready(None),
                stream::pending(),
                |_| false,
            ),
        );
        assert!(futures::poll!(&mut holder).is_pending());

        // The retry queues behind the first exchange. A delayed proof then
        // closes the only gap before the execution store answers.
        let mut second = history(Height::new(1));
        let (mut client, _) = link(&context, cap.clone(), None, 15);
        let peer = committee.participants[0].clone();
        let packets = stream::iter([
            Packet::Retry,
            Packet::Proof(peer, proof(&committee, 1).encode()),
        ]);
        let mut rng = context.child("client");
        let reads = AtomicUsize::new(0);
        let mut serving = std::pin::pin!(
            Exchange {
                packets: packets.chain(stream::pending()),
                outbound: &mut client,
                strategy: Sequential,
            }
            .drive(
                &mut rng,
                &mut second,
                archive(&context, 1).await,
                |_| async {
                    if reads.fetch_add(1, Ordering::Relaxed) >= 2 {
                        pending::<()>().await;
                    }
                    None
                },
                stream::pending(),
                |_| false
            )
        );
        assert!(futures::poll!(&mut serving).is_pending());
        assert_eq!(reads.load(Ordering::Relaxed), 3);
        drop(holder);
        assert_eq!(sender.requests.len(), 1);
        let recovery = Recovery {
            verifier: &committee.verifier,
            strategy: &Sequential,
            batch_size: NZUsize!(1),
            budget: &cap,
        };
        let destination = archive(&context, 2).await;
        let start = context.current();
        let (_, gap) = recovery
            .recover(
                &mut context,
                &later(),
                None::<&super::Archive>,
                destination,
                |_, _, _| ready(None),
            )
            .await
            .unwrap();
        assert_eq!(gap, Some(Height::new(4)));
        assert!(context.current().duration_since(start).unwrap() < Duration::from_millis(25));
    });
}

#[test]
fn a_refused_request_keeps_its_turn_for_the_next_peer() {
    retry_after_refusal(false);
    retry_after_refusal(true);
}

fn retry_after_refusal(expires: bool) {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let cap = budget(&context);
        let (mut client, _) = link(&context, cap.clone(), None, 10);
        // The first peer yields before refusing. The second accepts.
        let mut peers = committee.participants.to_vec();
        peers.swap(1, 3);
        client.periodic = Some((peers, Arc::new(AtomicUsize::new(1))));
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(1),
            NZUsize!(1),
            &committee.verifier,
        );
        let mut rng = context.child("client");
        let retry = stream::once(async {
            commonware_runtime::utils::reschedule().await;
            Packet::Retry
        });
        let packets = stream::iter([Packet::Retry])
            .chain(retry.take(usize::from(expires)))
            .chain(stream::iter([Packet::Closed]));
        let mut drive = Box::pin(
            Exchange {
                packets,
                outbound: &mut client,
                strategy: Sequential,
            }
            .drive(
                &mut rng,
                &mut history,
                archive(&context, 0).await,
                |_| ready(None),
                stream::pending(),
                |_| false,
            ),
        );
        assert!(futures::poll!(&mut drive).is_pending());

        // Queue another exchange while the first send is in flight.
        if expires {
            context.sleep(Duration::from_millis(30)).await;
        }
        let (mut waiter, _) = link(&context, cap, None, 15);
        let mut waiting = History::new(
            EPOCH,
            Height::new(2)..=Height::new(2),
            NZUsize!(1),
            &committee.verifier,
        );
        let store = archive(&context, 1).await;
        let mut waiter_rng = context.child("waiter");
        let mut other = Box::pin(
            Exchange {
                packets: stream::iter([Packet::Retry]).chain(stream::pending()),
                outbound: &mut waiter,
                strategy: Sequential,
            }
            .drive(
                &mut waiter_rng,
                &mut waiting,
                store,
                |_| ready(None),
                stream::pending(),
                |_| false,
            ),
        );
        assert!(futures::poll!(&mut other).is_pending());
        if expires {
            // The client's lease expired, but the waiter still has its turn.
            // The next retry must start with the untried second peer.
            context.sleep(Duration::from_millis(30)).await;
            assert!(futures::poll!(&mut drive).is_pending());
            drop(other);
        }
        assert!(matches!(
            drive.await,
            Err(commonware_consensus::aggregation::driver::Error::Closed)
        ));
        assert_eq!(client.requests, committee.participants[..2]);
    });
}

#[test]
fn a_vote_or_execution_can_wake_parked_recovery_before_the_next_tick() {
    // With two gaps, the live exchange must not reserve the next turn
    // after it spends the only permit on height 2.
    for (execution_last, width) in [(false, 1), (true, 1), (false, 2)] {
        runner().start(|mut context| async move {
            let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
            let budget = budget(&context);
            let (mut outbound, _) = link(&context, budget.clone(), None, 10);
            let height = Height::new(2);
            let last = if width == 1 { height } else { height.next() };
            let mut live =
                History::new(EPOCH, height..=last, NZUsize!(width), &committee.schemes[0]);
            let vote = |index: usize| {
                Packet::Vote(
                    committee.participants[index].clone(),
                    super::Vote::sign(&committee.schemes[index], proof(&committee, 2).item)
                        .unwrap()
                        .encode(),
                )
            };
            let (packets, incoming) = ring::channel(NZUsize!(3));
            let (notices, executed) = ring::channel(NZUsize!(1));
            assert!(packets.send_lossy(Packet::Retry));
            assert!(packets.send_lossy(vote(1)));
            if execution_last {
                assert!(packets.send_lossy(vote(2)));
            }
            let ready_to_sign = AtomicBool::new(!execution_last);
            let mut rng = context.child("active");
            let mut exchange = std::pin::pin!(
                Exchange {
                    packets: incoming,
                    outbound: &mut outbound,
                    strategy: Sequential
                }
                .drive(
                    &mut rng,
                    &mut live,
                    archive(&context, 0).await,
                    |h| ready(
                        (h == height && ready_to_sign.load(Ordering::Relaxed)).then(|| digest(2))
                    ),
                    executed,
                    |_| false
                )
            );
            assert!(futures::poll!(&mut exchange).is_pending());

            // The only credit is held by the live request. The other epoch
            // must wake without another retry, then continue past both gaps.
            let target = Assignment {
                heights: Height::new(4)..=Height::new(6),
                ..later()
            };
            let recovery = Recovery {
                verifier: &committee.verifier,
                strategy: &Sequential,
                batch_size: NZUsize!(1),
                budget: &budget,
            };
            let destination = archive(&context, 1).await;
            let start = context.current();
            let clock = context.child("elapsed");
            let fetches = AtomicUsize::new(0);
            let mut repair = std::pin::pin!(recovery.recover(
                &mut context,
                &target,
                None::<&super::Archive>,
                destination,
                |namespace, epoch, h| {
                    assert_eq!((namespace, epoch), (target.namespace, NEXT));
                    let index = fetches.fetch_add(1, Ordering::Relaxed);
                    if index == 0 {
                        assert!(
                            clock.current().duration_since(start).unwrap()
                                < Duration::from_millis(25)
                        );
                    }
                    ready((h == Height::new(6)).then(|| proof_at(&committee, epoch, 6)))
                }
            ));
            // Yield once before reading the archive, then queue for credit.
            assert!(futures::poll!(&mut repair).is_pending());
            assert!(futures::poll!(&mut repair).is_pending());
            assert_eq!(fetches.load(Ordering::Relaxed), 0);
            if execution_last {
                ready_to_sign.store(true, Ordering::Relaxed);
                assert!(notices.send_lossy(height));
            } else {
                assert!(packets.send_lossy(vote(2)));
            }
            assert!(futures::poll!(&mut exchange).is_pending());
            let (disk, first_gap) = repair.await.unwrap();
            assert_eq!(first_gap, Some(Height::new(4)));
            assert!(disk.get(&U64::new(6)).is_some());
            assert_eq!(fetches.load(Ordering::Relaxed), 3);
        });
    }
}

#[test]
fn cleanup_crosses_a_page_boundary_and_stops_at_the_next_hole() {
    let first = Epoch::new(127);
    let assignment = |index| Assignment {
        epoch: Epoch::new(index),
        heights: Height::new(index)..=Height::new(index),
        namespace: digest(0),
    };
    let ((), state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let order = [130, 128, 127];
        let proofs = order
            .into_iter()
            .map(|index| proof_at(&committee, Epoch::new(index), index))
            .collect();
        let disk = archive(&context, 0).await.commit(proofs).await;
        let mut marks = Retirements::open(context.child("markers"), "retired", digest(0), first)
            .await
            .unwrap();
        assert!(!marks.marked(&assignment(256)).await.unwrap());
        for page in [0, 2] {
            let partition = format!("retired-{}-{page}", digest(0));
            assert!(matches!(
                context.scan(&partition).await,
                Err(commonware_runtime::Error::PartitionMissing(_))
            ));
        }
        for index in order {
            assert_eq!(marks.oldest_unretired(), Some(first));
            let target = assignment(index);
            marks = marks
                .mark(
                    &mut context,
                    &target,
                    &disk,
                    &committee.verifier,
                    &Sequential,
                )
                .await
                .unwrap()
                .cleanup(&target, |_, _| ready(Ok::<_, Infallible>(())))
                .await
                .unwrap();
        }
        assert_eq!(marks.oldest_unretired(), Some(Epoch::new(129)));
    });
    let ((), state) = Runner::from(state).start_and_recover(|context| async move {
        let marks = Retirements::open(context.child("markers"), "retired", digest(0), first)
            .await
            .unwrap();
        assert_eq!(marks.oldest_unretired(), Some(Epoch::new(129)));
        drop(marks);

        // Model a crash after the cleanup bits reached disk but before the
        // checkpoint for epoch 128 did. Only the earlier cursor survives.
        let floor = Metadata::<_, U64, (u64, Option<u64>)>::init(
            context.child("checkpoint"),
            metadata::Config {
                partition: format!("retired-{}-floor", digest(0)),
                codec_config: ((), ()),
            },
        )
        .await
        .unwrap();
        floor.put_sync(U64::new(0), (127, Some(127))).await.unwrap();
    });
    Runner::from(state).start(|context| async move {
        let mut marks = Retirements::open(context.child("markers"), "retired", digest(0), first)
            .await
            .unwrap();
        assert_eq!(marks.oldest_unretired(), Some(Epoch::new(129)));
        assert!(!marks.marked(&assignment(129)).await.unwrap());
        for index in [127, 128, 130] {
            let target = assignment(index);
            assert!(marks.marked(&target).await.unwrap());
            marks = marks
                .cleanup(
                    &target,
                    |_, _| -> std::future::Ready<Result<(), Infallible>> {
                        panic!("deleted twice")
                    },
                )
                .await
                .unwrap();
        }
        let changed = Assignment {
            heights: Height::new(127)..=Height::new(128),
            ..assignment(127)
        };
        assert!(!marks.marked(&changed).await.unwrap());
    });
}

#[test]
fn cleaning_the_last_epoch_exhausts_the_cursor() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let epoch = Epoch::new(u64::MAX);
        let assignment = Assignment {
            epoch,
            heights: Height::new(1)..=Height::new(2),
            ..old()
        };
        let journal = archive(&context, 0)
            .await
            .commit(vec![
                proof_at(&committee, epoch, 1),
                proof_at(&committee, epoch, 2),
            ])
            .await;
        let destination = archive(&context, 1).await;
        let recovery = Recovery {
            verifier: &committee.verifier,
            strategy: &Sequential,
            batch_size: NZUsize!(2),
            budget: &budget(&context),
        };
        let (disk, gap) = recovery
            .recover(
                &mut context,
                &assignment,
                Some(&journal),
                destination,
                |_, _, _| pending(),
            )
            .await
            .unwrap();
        assert!(gap.is_none());
        let mut marks = Retirements::open(
            context.child("markers"),
            "retired",
            assignment.namespace,
            epoch,
        )
        .await
        .unwrap()
        .mark(
            &mut context,
            &assignment,
            &disk,
            &committee.verifier,
            &Sequential,
        )
        .await
        .unwrap()
        .cleanup(&assignment, |_, _| async move {
            journal.destroy().await;
            Ok::<_, Infallible>(())
        })
        .await
        .unwrap();
        assert!(marks.marked(&assignment).await.unwrap());
        assert_eq!(marks.oldest_unretired(), None);
    });
}
