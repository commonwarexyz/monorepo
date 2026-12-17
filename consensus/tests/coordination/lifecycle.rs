use super::{EPOCH, EXACT, Proof, PublicKey, archive, digest, proof, proof_at, runner};
use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    aggregation::{
        History,
        budget::Budget,
        driver::{CoverageError, Exchange, Outbound, Packet},
        lifecycle::{Assignment, Horizon, Recovery, RetirementError, Retirements, can_erase},
        scheme::bls12381_threshold,
    },
    types::{Epoch, EpochDelta, Height},
};
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, Runner as _, Supervisor as _,
    deterministic::{Context, Runner},
};
use commonware_utils::{NZDuration, NZUsize, channel::mpsc, non_empty, sequence::U64};
use futures::{
    future::{join, pending, ready},
    stream,
};
use std::{convert::Infallible, time::Duration};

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
}

impl Outbound for &mut Link {
    type Name = PublicKey;

    fn budget(&self) -> Option<&Budget> {
        Some(&self.budget)
    }

    async fn request(&mut self, peer: PublicKey, message: Bytes) -> bool {
        let (epoch, height) = <(Epoch, Height)>::decode(message).unwrap();
        self.requests.push(peer.clone());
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

    async fn broadcast(&mut self, _: Bytes) {
        unreachable!()
    }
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
        let horizon = Horizon::new(NEXT, EpochDelta::new(1));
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
        assert!(join(drain, advance).await.0.is_none());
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
        // The historical transport retains its reply across a timed-out
        // attempt. The first request takes longer than the 50 ms lease.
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
        let marked = records(&context)
            .await
            .mark(&mut context, &old(), &durable, &verifier, &Sequential)
            .await
            .unwrap();
        assert!(marked.marked(&old()));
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
        let marks = records(&context)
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
        assert!(!marks.marked(&old()));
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
        let marks = records(&context).await;
        assert!(!marks.marked(&old()));
        assert!(marks.marked(&later()));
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
        let marks = records(&context).await;
        assert!(!marks.marked(&old()));
        let durable = archive(&context, 1).await;
        let marks = marks
            .mark(&mut context, &old(), &durable, &verifier, &Sequential)
            .await
            .unwrap();
        assert!(marks.marked(&old()) && marks.marked(&later()));
        assert_eq!(marks.oldest_unretired(), Some(EPOCH));
        verifier
    });

    // Delete the journal, but interrupt cleanup before the cursor sync.
    let ((), state) = Runner::from(state).start_and_recover(|context| async move {
        let marks = records(&context).await;
        let different = Assignment {
            namespace: digest(0),
            epoch: EPOCH,
            heights: Height::new(1)..=Height::new(2),
        };
        assert!(!marks.marked(&different));
        let foreign = Assignment {
            namespace: digest(1),
            ..old()
        };
        assert!(!marks.marked(&foreign));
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
        let marks = records(&context).await;
        assert_eq!(marks.oldest_unretired(), Some(EPOCH));
        assert!(marks.marked(&old()) && marks.marked(&later()));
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
        let marks = records(&context).await;
        assert_eq!(marks.oldest_unretired(), Some(NEXT.next()));
        assert!(marks.marked(&old()));
        let other = Retirements::open(context.child("other"), "retired", digest(1), EPOCH)
            .await
            .unwrap();
        assert!(!other.marked(&old()));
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
        assert!(can_erase(inventory(), &[one, two]));
    });
}
