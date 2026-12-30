//! Marshal's public queue and its owner under load.

use super::harness::*;
use crate::{
    Reporter as _,
    multimmit::{
        actors::util::Completion,
        marshal::{
            Bridge, Error, Key, Limits, Mailbox, OutputIndex,
            input::{Delivered, Feed, Message},
            store::Error as StoreError,
            wire,
        },
        types::{Activity, FinalityId, Placement, genesis_history},
    },
    types::{Height, View},
};
use commonware_actor::Feedback;
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Digest as _, Sha256};
use commonware_resolver::{Consumer as _, Delivery, Outcome, p2p::Producer as _};
use commonware_runtime::{
    Clock as _, Error as RuntimeError, Metrics as _, Runner as _, Spawner as _, Supervisor as _,
    telemetry::metrics::metric_sum,
};
use commonware_storage::journal;
use commonware_utils::{
    NZUsize,
    channel::{mpsc, oneshot},
    probability,
    vec::NonEmptyVec,
};
use std::{
    error::Error as _,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[test]
fn staging_checks_the_encoded_block_limit_even_when_idle() {
    runner(44).start(|context| async move {
        let mut harness = Harness::new(context, 44, 2).await;
        let block = Arc::clone(&harness.script.certify([1, 0]).blocks[0][0]);
        let size = block.encode_size();

        // A block one byte over the limit is rejected.
        harness.limits.max_block_bytes = NZUsize!(size - 1);
        harness.start(0).await;
        assert!(matches!(
            harness.mailbox(0).stage_block(Arc::clone(&block)).await,
            Err(Error::Rejected(_))
        ));

        // At the limit, a block and its duplicate both reach custody.
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_staged_bytes = NZUsize!(size);
        harness.start(1).await;
        let mailbox = harness.mailbox(1);
        let first = mailbox.stage_block(Arc::clone(&block)).await.unwrap();
        let duplicate = mailbox.stage_block(block).await.unwrap();
        first.wait().await.unwrap();
        duplicate.wait().await.unwrap();
    });
}

#[test]
fn a_stalled_append_keeps_its_fetch_credit_until_storage_finishes() {
    runner(45).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 45, 2).await;
        let blocks = harness.script.certify([3, 0]).blocks[0].clone();
        let size = blocks
            .iter()
            .map(|block| block.encode_size())
            .max()
            .unwrap();
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_response_bytes = NZUsize!(size + 9);
        harness.limits.max_fetch_bytes = harness.limits.max_response_bytes;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.stage(&harness.mailbox(0), 0).await;

        // The first bulk append has to open its segment. Hold it while both a deferred
        // request and a fresh request compete for the same credit.
        let gate = harness.nodes[1].as_ref().unwrap().opens.arm();
        let mailbox = harness.mailbox(1);
        let mut first = Box::pin(mailbox.fetch_block(blocks[0].reference()));
        let mut second = Box::pin(mailbox.fetch_block(blocks[1].reference()));
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        first.await.unwrap();
        gate.blocked.await.unwrap();

        // A replay of the satisfied range owns no credit, even before append finishes.
        let mut bridge = harness.nodes[1].as_ref().unwrap().bridge.clone();
        let duplicate = bridge.deliver(
            Delivery {
                key: Key::Blocks {
                    head: blocks[0].reference(),
                    len: NonZeroU16::MIN,
                },
                subscribers: NonEmptyVec::new(((), tracing::Span::none())),
            },
            wire::encode_blocks::<Sha256, TestBody>(&blocks[..1]),
        );
        assert_eq!(duplicate.await.unwrap(), Outcome::Ignored);
        assert_eq!(
            counter(&context, "ledger_fetch_bytes"),
            blocks[0].encode_size() as u64
        );

        // While the append stalls, neither the deferred second fetch nor a third one issues a
        // request.
        mailbox.fetch_block(blocks[0].reference()).await.unwrap();
        let mut third = Box::pin(mailbox.fetch_block(blocks[2].reference()));
        assert!(futures::poll!(&mut third).is_pending());
        harness.settle(Duration::from_millis(200)).await;
        assert_eq!(counter(&context, "ledger_fetches_total"), 1);
        assert_eq!(
            counter(&context, "ledger_fetch_bytes"),
            blocks[0].encode_size() as u64
        );
        assert_eq!(counter(&context, "ledger_fetch_bytes_peak"), size as u64);
        assert!(futures::poll!(&mut second).is_pending());

        // Releasing the append lets both remaining fetches complete.
        gate.release.send(()).unwrap();
        second.await.unwrap();
        third.await.unwrap();
        assert_eq!(counter(&context, "ledger_fetches_total"), 3);
    });
}

#[test]
fn parked_callers_have_separate_key_fanout_and_custody_budgets() {
    runner(46).start(|context| async move {
        let mut harness = Harness::new(context, 46, 1).await;
        harness.limits.mailbox_size = NZUsize!(1);
        harness.start(0).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        let mailbox = harness.mailbox(0);
        let first = blocks[0].reference();
        let second = blocks[1].reference();
        let mut primary = Box::pin(mailbox.subscribe_block(first));
        assert!(futures::poll!(&mut primary).is_pending());

        // The mailbox size admits one distinct target and one extra caller on it.
        assert!(matches!(
            mailbox.subscribe_block(second).await,
            Err(Error::Busy)
        ));
        let mut extra = Box::pin(mailbox.subscribe_block(first));
        assert!(futures::poll!(&mut extra).is_pending());
        assert!(matches!(
            mailbox.subscribe_block(first).await,
            Err(Error::Busy)
        ));

        // A dropped extra caller frees its slot for a replacement, and custody of the block
        // answers both callers.
        drop(extra);
        let mut replacement = Box::pin(mailbox.subscribe_block(first));
        assert!(futures::poll!(&mut replacement).is_pending());
        mailbox.put_block(Arc::clone(&blocks[0])).await.unwrap();
        assert_eq!(primary.await.unwrap().reference(), first);
        assert_eq!(replacement.await.unwrap().reference(), first);

        // A crash fails a subscription that is still waiting.
        let mut pending = Box::pin(mailbox.subscribe_block(second));
        assert!(futures::poll!(&mut pending).is_pending());
        harness.settle(Duration::from_millis(10)).await;
        harness.crash(0).await;
        assert!(matches!(pending.await, Err(Error::Closed)));
    });
}

#[test]
fn canceling_a_missing_fetch_returns_its_last_credit() {
    runner(47).start(|context| async move {
        let mut harness = Harness::new(context, 47, 2).await;
        let one = NZUsize!(harness.limits.max_block_bytes.get() + 9);
        harness.limits.max_response_bytes = one;
        harness.limits.max_fetch_bytes = one;
        harness.start(0).await;
        harness.start(1).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        harness
            .mailbox(0)
            .put_block(Arc::clone(&blocks[1]))
            .await
            .unwrap();

        // A fetch for a block no peer holds keeps the only fetch credit.
        let mailbox = harness.mailbox(1);
        let mut missing = Box::pin(mailbox.fetch_block(blocks[0].reference()));
        assert!(futures::poll!(&mut missing).is_pending());
        harness.settle(Duration::from_millis(10)).await;
        let mut next = Box::pin(mailbox.fetch_block(blocks[1].reference()));
        assert!(futures::poll!(&mut next).is_pending());
        harness.settle(Duration::from_millis(100)).await;
        assert!(futures::poll!(&mut next).is_pending());

        // Cancelling it returns the credit to the waiting fetch.
        drop(missing);
        assert_eq!(next.await.unwrap().reference(), blocks[1].reference());
    });
}

#[test]
fn serving_fits_the_longest_encoded_block_and_record_prefix() {
    for records in [false, true] {
        runner(62).start(|context| async move {
            let mut harness = Harness::new(context, 62, 2).await;
            let mut blocks = harness.script.certify([2, 0]).blocks[0].clone();
            blocks.reverse();
            harness.script.certify([1, 0]);
            let history = harness
                .script
                .views
                .iter()
                .rev()
                .map(|view| Arc::clone(&view.history))
                .collect::<Vec<_>>();
            let key = if records {
                Key::Records {
                    before: history[0].commitment::<Sha256>(),
                }
            } else {
                Key::Blocks {
                    head: blocks[0].reference(),
                    len: NonZeroU16::new(2).unwrap(),
                }
            };
            let prefix = |count| {
                if records {
                    wire::encode(&wire::Records::Records(history[..count].to_vec()))
                } else {
                    wire::encode_blocks::<Sha256, TestBody>(&blocks[..count])
                }
            };

            // A budget that fits both items serves both, and one a byte smaller serves the
            // first alone.
            let full = prefix(2);
            for (index, count) in [(0, 2), (1, 1)] {
                let budget = full.len() - index;
                harness.limits.max_block_bytes = NZUsize!(budget - 9);
                harness.limits.max_response_bytes = NZUsize!(budget);
                harness.start(index).await;
                let mailbox = harness.mailbox(index);
                if records {
                    harness.script.prove(&mailbox, 0);
                    harness.script.prove(&mailbox, 1);
                    harness.settle(Duration::from_millis(100)).await;
                } else {
                    harness.script.stage(&mailbox, 0).await;
                }
                let mut bridge = harness.nodes[index].as_ref().unwrap().bridge.clone();
                let encoded = bridge
                    .produce(key)
                    .await
                    .expect("at least one item must fit");
                assert!(encoded.len() <= budget);
                assert_eq!(
                    encoded,
                    prefix(count),
                    "a {budget}-byte budget must serve the longest fitting prefix for {key:?}"
                );
            }
        });
    }
}

#[rstest::rstest]
#[case::blocks(|first: &Certified| Key::Blocks {
    head: first.blocks[0][0].reference(),
    len: NonZeroU16::MIN,
})]
#[case::records(|first: &Certified| Key::Records { before: first.history.commitment::<Sha256>() })]
#[case::proofs(|first: &Certified| Key::Proofs { after: Some(first.history.commitment::<Sha256>()) })]
#[case::lqc(|first: &Certified| Key::Lqc { id: first.lqc.id::<Sha256>() })]
fn failed_peer_read_stops_marshal(
    #[case] key: fn(&Certified) -> Key<D>,
    #[values(false, true)] fail: bool,
) {
    runner(63).start(|context| async move {
        // Advance delivery past the first records so only the stores can answer.
        let mut harness = Harness::new(context.child("harness"), 63, 1).await;
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..5 {
            harness.script.certify([1, 0]);
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
            harness
                .wait_progress(0, |p| p.acknowledged.get() == view as u64 + 1)
                .await;
        }

        // Establish that the same request succeeds before faulting the value read.
        let key = key(&harness.script.views[0]);
        let node = harness.nodes[0].as_mut().unwrap();
        node.bridge.produce(key).await.unwrap();
        let gate = node.reads.arm();
        let reply = node.bridge.produce(key);
        gate.blocked.await.unwrap();
        if fail {
            context.storage().set_read_rate(Some(probability!(1.0)));
            gate.release.send(()).unwrap();
        } else {
            drop(gate.release);
        }
        assert!(reply.await.is_err());

        // A dropped reply alone would leave the owner running.
        commonware_macros::select! {
            result = node.marshal.wait() => {
                if !fail {
                    result.expect("an interrupted serve must stop quietly");
                    return;
                }
                let Err(Error::Failed(cause)) = result else {
                    panic!("expected a storage failure, got {result:?}");
                };
                assert!(matches!(
                    cause.source().and_then(|err| err.downcast_ref::<StoreError>()),
                    Some(StoreError::Journal(journal::Error::Runtime(RuntimeError::Io(_))))
                ), "{cause}");
            },
            _ = context.sleep(Duration::from_secs(1)) => panic!("owner ignored the failed read"),
        }
    });
}

#[test]
fn bridge_checks_the_whole_response_and_each_block() {
    runner(48).start(|_| async move {
        let mut script = Script::new(48);
        let mut blocks = script.certify([2, 0]).blocks[0].clone();
        blocks.reverse();
        let size = blocks
            .iter()
            .map(|block| block.encode_size())
            .max()
            .unwrap();
        let bytes = wire::encode_blocks::<Sha256, TestBody>(&blocks);

        // A response passes only when it fits the response limit and every block fits the
        // block limit.
        for (block_limit, response_limit, valid) in [
            (size, bytes.len(), true),
            (size - 1, bytes.len(), false),
            (size, bytes.len() - 1, false),
        ] {
            let mut limits = Limits::for_block_bytes(NZUsize!(block_limit));
            limits.max_response_bytes = NZUsize!(response_limit);
            let (sender, mut deliveries) = mpsc::channel(1);
            let mut bridge = Bridge::<Sha256, S, TestBody>::new(
                sender,
                mpsc::channel(1).0,
                script.codec(),
                (),
                &limits,
            );
            let response = bridge.deliver(
                Delivery {
                    key: Key::Blocks {
                        head: blocks[0].reference(),
                        len: NonZeroU16::new(2).unwrap(),
                    },
                    subscribers: NonEmptyVec::new(((), tracing::Span::none())),
                },
                bytes.clone(),
            );
            if valid {
                let Delivered::Blocks {
                    blocks: received, ..
                } = deliveries.try_recv().unwrap()
                else {
                    panic!("a valid response must deliver a range");
                };
                assert_eq!(received, blocks);
            } else {
                assert_eq!(response.await.unwrap(), Outcome::Invalid);
                assert!(deliveries.try_recv().is_err());
            }
        }
    });
}

#[test]
fn proven_delivery_reclaims_credit_from_a_stalled_caller() {
    runner(49).start(|context| async move {
        let mut harness = Harness::new(context, 49, 2).await;
        let one = NZUsize!(harness.limits.max_block_bytes.get() + 9);
        harness.limits.max_response_bytes = one;
        harness.limits.max_fetch_bytes = one;
        harness.limits.mailbox_size = NZUsize!(1);
        harness.start(0).await;
        harness.start(1).await;
        let block = Arc::clone(&harness.script.certify([1, 0]).blocks[0][0]);
        let later = Arc::clone(&harness.script.certify([1, 0]).blocks[0][0]);
        let holder = harness.mailbox(0);
        holder.put_block(Arc::clone(&block)).await.unwrap();

        // A lookup for a block nobody holds and a certificate fetch fill the follower's budgets,
        // so another certificate fetch is busy.
        let follower = harness.mailbox(1);
        let mut lookup = Box::pin(follower.fetch_block(later.reference()));
        assert!(futures::poll!(&mut lookup).is_pending());
        harness.settle(Duration::from_millis(50)).await;
        let mut certificate =
            Box::pin(follower.fetch_certificate(harness.script.views[1].lqc.id::<Sha256>()));
        assert!(futures::poll!(&mut certificate).is_pending());
        harness.settle(Duration::from_millis(50)).await;
        assert!(matches!(
            follower
                .fetch_certificate(harness.script.views[0].lqc.id::<Sha256>())
                .await,
            Err(Error::Busy)
        ));

        // A proof still delivers its block, and each stalled caller completes once served.
        harness.script.prove(&follower, 0);
        let delivered = harness.wait_delivered(1, 1).await;
        assert_eq!(delivered[0].block.reference(), block.reference());
        assert!(futures::poll!(&mut lookup).is_pending());
        holder.put_block(Arc::clone(&later)).await.unwrap();
        assert_eq!(lookup.await.unwrap().reference(), later.reference());
        drop(certificate);
        assert!(
            follower
                .get_certificate(harness.script.views[0].lqc.id::<Sha256>())
                .await
                .unwrap()
                .is_some()
        );
    });
}

/// Delivers a delayed response for a single block through the peer interface.
async fn respond(bridge: &mut Bridge<Sha256, S, TestBody>, block: &Arc<TestBlock>) -> Outcome {
    bridge
        .deliver(
            Delivery {
                key: Key::Blocks {
                    head: block.reference(),
                    len: NonZeroU16::MIN,
                },
                subscribers: NonEmptyVec::new(((), tracing::Span::none())),
            },
            wire::encode_blocks::<Sha256, TestBody>(std::slice::from_ref(block)),
        )
        .await
        .unwrap()
}

#[test]
fn a_floor_reclaims_credit_from_pruned_order_and_hint_requests() {
    for credits in [1, 2] {
        runner(902).start(move |context| async move {
            let mut h = Harness::new(context.child("harness"), 902, 1).await;
            let bytes = h.limits.max_block_bytes.get();
            h.limits.max_response_bytes = NZUsize!(bytes + 9);
            h.limits.max_fetch_bytes = NZUsize!(credits * bytes + 9);
            h.start(0).await;
            let mut node = h.mailbox(0);
            let mut bridge = h.nodes[0].as_ref().unwrap().bridge.clone();
            let old = h.script.certify([1, 0]).blocks[0][0].clone();
            let hinted = h.script.certify([1, 0]);
            let hint = hinted.blocks[0][0].clone();

            // A hint can borrow all but the last credit. The proven order takes the rest.
            if credits == 2 {
                let tip = hint.reference();
                assert_eq!(
                    node.report(Activity::Placed {
                        view: View::new(2),
                        evidence: FinalityId::Lqc(hinted.lqc.id::<Sha256>()),
                        history: hinted.history.commitment::<Sha256>(),
                        placed: vec![Placement::new(tip, Height::new(1), tip.height())],
                    }),
                    Feedback::Ok
                );
                h.settle(Duration::from_millis(300)).await;
                assert_eq!(counter(&context, "ledger_fetches_total"), 1);
            }
            h.script.prove(&node, 0);
            h.settle(Duration::from_millis(300)).await;
            assert_eq!(counter(&context, "ledger_fetches_total"), credits as u64);
            assert_eq!(
                counter(&context, "ledger_fetch_bytes"),
                (credits * bytes) as u64
            );

            // Leave earlier requests unanswered and delay both boundary replies across ticks.
            h.script.certify([1, 1]);
            let boundary = &h.script.views[2];
            let floor = boundary.floor(h.script.tips[3].clone());
            let index = OutputIndex::new(4);
            let (commit, committed) = oneshot::channel();
            let mut install = Box::pin(node.install_floor_within(floor, index, commit));
            assert!(futures::poll!(&mut install).is_pending());
            h.settle(Duration::from_secs(1)).await;
            assert_eq!(
                counter(&context, "ledger_fetches_total"),
                2 * credits as u64
            );
            assert_eq!(respond(&mut bridge, &old).await, Outcome::Ignored);
            if credits == 2 {
                assert_eq!(respond(&mut bridge, &hint).await, Outcome::Ignored);
            }
            assert!(matches!(
                respond(&mut bridge, &boundary.blocks[0][0]).await,
                Outcome::Resolved(_)
            ));
            h.settle(Duration::from_secs(1)).await;
            assert!(futures::poll!(&mut install).is_pending());
            // The order can reclaim the single credit once between boundary requests.
            if credits == 1 {
                assert!((3..=4).contains(&counter(&context, "ledger_fetches_total")));
            }
            assert!(matches!(
                respond(&mut bridge, &boundary.blocks[1][0]).await,
                Outcome::Resolved(_)
            ));
            install.await.unwrap();
            committed.await.unwrap();
            assert_eq!(node.progress().await.unwrap().acknowledged, index);
            assert!(h.applications[0].delivered().is_empty());
        });
    }
}

#[test]
fn cancelling_a_floor_returns_the_last_credit_to_the_order() {
    runner(903).start(|context| async move {
        let mut h = Harness::new(context.child("harness"), 903, 1).await;
        let one = NZUsize!(h.limits.max_block_bytes.get() + 9);
        h.limits.max_response_bytes = one;
        h.limits.max_fetch_bytes = one;
        h.start(0).await;
        let node = h.mailbox(0);
        let mut bridge = h.nodes[0].as_ref().unwrap().bridge.clone();
        let old = h.script.certify([1, 0]).blocks[0][0].clone();
        h.script.prove(&node, 0);
        h.settle(Duration::from_millis(300)).await;
        assert_eq!(counter(&context, "ledger_fetches_total"), 1);

        let boundary = h.script.certify([1, 0]).blocks[0][0].clone();
        let floor = h.script.views[1].floor(h.script.tips[2].clone());
        let (commit, committed) = oneshot::channel();
        let mut install = Box::pin(node.install_floor_within(floor, OutputIndex::new(2), commit));
        assert!(futures::poll!(&mut install).is_pending());
        h.settle(Duration::from_millis(300)).await;
        assert_eq!(counter(&context, "ledger_fetches_total"), 2);
        drop(committed);
        assert!(matches!(install.await, Err(Error::Rejected(_))));

        // The next tick reissues the order. A late boundary reply cannot spend its credit.
        h.settle(Duration::from_millis(300)).await;
        assert_eq!(counter(&context, "ledger_fetches_total"), 3);
        assert_eq!(respond(&mut bridge, &boundary).await, Outcome::Ignored);
        assert!(matches!(
            respond(&mut bridge, &old).await,
            Outcome::Resolved(_)
        ));
        assert_eq!(
            h.wait_delivered(0, 1).await[0].block.reference(),
            old.reference()
        );
        assert_eq!(node.progress().await.unwrap().floor, None);
    });
}

#[test]
fn restart_reclaims_saturated_custody_fetch_and_waiter_slots() {
    runner(53).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 53, 2).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        let size = blocks
            .iter()
            .map(|block| block.encode_size())
            .max()
            .unwrap();
        harness.limits.mailbox_size = NZUsize!(1);
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_staged_bytes = NZUsize!(size);
        harness.limits.max_response_bytes = NZUsize!(size + 9);
        harness.limits.max_fetch_bytes = NZUsize!(size + 9);
        harness.start(0).await;
        harness.start(1).await;

        // Stall a custody append, then fill the fetch, custody and waiter budgets.
        let mailbox = harness.mailbox(1);
        let gate = harness.nodes[1].as_ref().unwrap().opens.arm();
        let custody = mailbox.stage_block(Arc::clone(&blocks[0])).await.unwrap();
        gate.blocked.await.unwrap();
        let mut missing = Box::pin(mailbox.fetch_block(blocks[1].reference()));
        let mut listener = Box::pin(mailbox.subscribe_block(blocks[0].reference()));
        assert!(futures::poll!(&mut missing).is_pending());

        // Let the owner take the fetch from the single-slot mailbox before polling the
        // subscription. The subscription otherwise waits for room in the sender.
        harness.settle(Duration::from_millis(10)).await;
        assert!(futures::poll!(&mut listener).is_pending());
        harness.settle(Duration::from_millis(100)).await;
        assert_eq!(counter(&context, "ledger_fetch_bytes"), size as u64);
        assert_eq!(
            counter(&context, "ledger_staged_bytes"),
            blocks[0].encode_size() as u64
        );
        assert!(matches!(
            mailbox.stage_block(Arc::clone(&blocks[1])).await,
            Err(Error::Busy)
        ));
        assert!(matches!(
            mailbox.subscribe_block(blocks[1].reference()).await,
            Err(Error::Busy)
        ));

        // A crash fails every waiter.
        harness.crash(1).await;
        assert!(matches!(missing.await, Err(Error::Closed)));
        assert!(matches!(listener.await, Err(Error::Closed)));
        assert!(matches!(custody.wait().await, Err(Error::Closed)));
        drop(gate.release);

        // After a restart, the same blocks are held and delivered.
        harness.start(1).await;
        let recovered = harness.mailbox(1);
        recovered.put_block(Arc::clone(&blocks[0])).await.unwrap();
        harness
            .mailbox(0)
            .put_block(Arc::clone(&blocks[1]))
            .await
            .unwrap();
        harness.script.prove(&recovered, 0);
        let delivered = harness.wait_delivered(1, 2).await;
        assert_eq!(stream(&delivered), numbered(1, &blocks));
    });
}

#[test]
fn invalid_certificate_retries_follow_the_last_live_caller() {
    for replace in [false, true] {
        runner(61).start(|context| async move {
            let mut harness = Harness::new(context.child("harness"), 61, 3).await;
            harness.limits.max_serving = NZUsize!(1);
            let expected = harness.script.certify([1, 0]).lqc.clone();
            let id = expected.id::<Sha256>();
            harness.start(0).await;
            harness.start(1).await;
            let holder = harness.mailbox(0);
            harness.script.stage(&holder, 0).await;
            harness.script.prove(&holder, 0);
            harness.wait_delivered(0, 1).await;

            // Pause verification of the first response to node 1's fetch.
            let client = harness.mailbox(1);
            let gate = harness.nodes[1].as_ref().unwrap().verifier.clone();
            let release = gate.pause();
            let mut first = Box::pin(client.fetch_certificate(id));
            assert!(futures::poll!(&mut first).is_pending());
            while gate.started() == 0 {
                harness.settle(Duration::from_millis(5)).await;
            }

            // Only the first peer can have served the response under verification.
            if replace {
                harness.start(2).await;
                let peer = harness.mailbox(2);
                harness.script.stage(&peer, 0).await;
                harness.script.prove(&peer, 0);
                harness.wait_delivered(2, 1).await;
            }
            let cancellations = || {
                metric_sum(
                    &context.encode(),
                    "resolver_cancel_total",
                    &[("status", "Success")],
                ) as u64
            };
            let canceled = cancellations();
            assert_eq!(counter(&context, "ledger_certificate_verifications"), 1);

            // Drop the caller, optionally replace it, and reject the response. A live caller
            // retries from the other peer. Without one, the fetch is cancelled.
            drop(first);
            let mut second = Box::pin(client.fetch_certificate(id));
            if replace {
                assert!(futures::poll!(&mut second).is_pending());
                client.progress().await.unwrap();
            }
            assert_eq!(gate.started(), 1);
            release.send(Err(Rejected)).unwrap();
            if replace {
                assert_eq!(second.await.unwrap(), expected);
            }
            harness.settle(Duration::from_millis(150)).await;
            assert_eq!(gate.started(), 1 + usize::from(replace));
            assert_eq!(counter(&context, "ledger_invalid_responses_total"), 1);
            assert_eq!(counter(&context, "ledger_certificate_verifications"), 0);
            if !replace {
                assert_eq!(cancellations(), canceled + 1);
                assert_eq!(counter(&context, "resolver_fetch_active"), 0);
                assert_eq!(counter(&context, "resolver_fetch_pending"), 0);
            }
        });
    }
}

#[test]
fn a_replacement_caller_joins_the_running_certificate_verification() {
    runner(51).start(|context| async move {
        let mut harness = Harness::new(context, 51, 2).await;
        let id = harness.script.certify([1, 0]).lqc.id::<Sha256>();
        harness.start(0).await;
        harness.start(1).await;
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;
        harness.script.prove(&holder, 0);
        harness.wait_delivered(0, 1).await;
        let client = harness.mailbox(1);
        let node = harness.nodes[1].as_ref().unwrap();
        let release = node.verifier.pause();
        let mut first = Box::pin(client.fetch_certificate(id));
        assert!(futures::poll!(&mut first).is_pending());
        harness.settle(Duration::from_millis(200)).await;
        assert_eq!(node.verifier.started(), 1);

        // A dropped caller leaves its verification running, and a replacement joins it.
        drop(first);
        harness.settle(Duration::from_millis(300)).await;
        let mut second = Box::pin(client.fetch_certificate(id));
        assert!(futures::poll!(&mut second).is_pending());
        harness.settle(Duration::from_millis(200)).await;
        assert_eq!(node.verifier.started(), 1);
        release.send(Ok(())).unwrap();
        assert_eq!(second.await.unwrap().id::<Sha256>(), id);
    });
}

#[test]
fn closing_the_broadcast_buffer_keeps_local_custody_subscriptions_alive() {
    runner(52).start(|context| async move {
        let mut harness = Harness::new(context, 52, 1).await;
        harness.start(0).await;
        let block = Arc::clone(&harness.script.certify([1, 0]).blocks[0][0]);
        let mailbox = harness.mailbox(0);
        let mut waiting = Box::pin(mailbox.subscribe_block(block.reference()));
        assert!(futures::poll!(&mut waiting).is_pending());
        harness.settle(Duration::from_millis(10)).await;
        harness.nodes[0].as_ref().unwrap().broadcast.abort();
        harness.settle(Duration::from_millis(10)).await;
        mailbox.put_block(Arc::clone(&block)).await.unwrap();
        assert_eq!(waiting.await.unwrap(), block);
    });
}

#[test]
fn a_broadcast_waits_for_staging_credit_and_recovers_after_append() {
    runner(50).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 50, 2).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        let size = blocks
            .iter()
            .map(|block| block.encode_size())
            .max()
            .unwrap();
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_staged_bytes = NZUsize!(size);
        harness.start(0).await;
        harness.start(1).await;
        let mailbox = harness.mailbox(1);
        let mut subscription = Box::pin(mailbox.subscribe_block(blocks[1].reference()));
        assert!(futures::poll!(&mut subscription).is_pending());
        harness.settle(Duration::from_millis(10)).await;

        // Stall custody of the first block so staging has no credit left.
        let gate = harness.nodes[1].as_ref().unwrap().opens.arm();
        let custody = mailbox.stage_block(Arc::clone(&blocks[0])).await.unwrap();
        gate.blocked.await.unwrap();
        assert!(matches!(
            mailbox.stage_block(Arc::clone(&blocks[1])).await,
            Err(Error::Busy)
        ));

        // A broadcast of the second block waits for staging credit.
        harness.broadcast(0, &blocks[1]);
        harness.settle(Duration::from_millis(100)).await;
        assert!(
            mailbox
                .get_block(blocks[1].reference())
                .await
                .unwrap()
                .is_none()
        );

        // Once the append finishes, the broadcast block reaches custody and the subscriber.
        gate.release.send(()).unwrap();
        custody.wait().await.unwrap();
        assert_eq!(subscription.await.unwrap(), blocks[1]);
        assert_eq!(counter(&context, "ledger_stage_busy_total"), 1);
        assert_eq!(counter(&context, "ledger_staged_bytes_peak"), size as u64);
        assert_eq!(counter(&context, "ledger_staged_bytes"), 0);
    });
}

/// Sums every series of the counter `name` that `context`'s metrics report.
fn counter(context: &impl commonware_runtime::Metrics, name: &str) -> u64 {
    context
        .encode()
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (series, value) = line.rsplit_once(' ')?;
            let family = series.split('{').next()?;
            family.ends_with(name).then(|| value.parse::<f64>().ok())?
        })
        .sum::<f64>() as u64
}

#[test]
fn staging_waits_behind_subscriptions_for_room_in_a_full_queue() {
    runner(40).start(|context| async move {
        let mut script = Script::new(40);
        script.certify([2, 0]);
        let blocks = &script.views[0].blocks[0];
        let (sender, mut queue) = mpsc::channel(1);
        let feed = Feed::new(&context, CHAINS, 1024);
        let lane = Arc::clone(&feed.lane);
        let mailbox: TestMailbox = Mailbox::new(D::EMPTY, sender, lane, None, NZUsize!(1));

        // One subscription fills the queue and another waits for room.
        for block in blocks {
            let mailbox = mailbox.clone();
            let reference = block.reference();
            context
                .child("subscriber")
                .spawn(move |_| async move { mailbox.subscribe_block(reference).await });
        }
        context.sleep(Duration::from_millis(1)).await;

        // Staging waits behind them while the queue is full.
        let staged = Arc::new(AtomicBool::new(false));
        let stage = {
            let mailbox = mailbox.clone();
            let block = Arc::clone(&blocks[0]);
            let staged = Arc::clone(&staged);
            context.child("stage").spawn(move |_| async move {
                let result = mailbox.stage_block(block).await;
                staged.store(true, Ordering::SeqCst);
                result
            })
        };
        context.sleep(Duration::from_millis(1)).await;
        assert!(!staged.load(Ordering::SeqCst), "staging must wait for room");

        // Room goes to the waiting requests in order: both subscriptions, then the stage.
        let mut subscribed = Vec::new();
        for _ in blocks {
            let Some(Message::Subscribe { block, .. }) = queue.recv().await else {
                panic!("the subscriptions must come first");
            };
            subscribed.push(block);
        }
        subscribed.sort();
        let mut wanted = blocks
            .iter()
            .map(|block| block.reference())
            .collect::<Vec<_>>();
        wanted.sort();
        assert_eq!(subscribed, wanted);
        let Some(Message::Stage { block, reply }) = queue.recv().await else {
            panic!("the stage must follow the subscriptions");
        };
        assert_eq!(block.reference(), blocks[0].reference());
        let (token, custody) = Completion::channel(|| Error::Closed);
        let _ = reply.send(Ok(custody));
        let _ = token.send(Ok(()));
        stage.await.unwrap().unwrap().wait().await.unwrap();
    });
}

#[test]
fn the_owner_takes_every_ready_request_in_one_turn() {
    runner(41).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 41, 1).await;
        harness.start(0).await;
        harness.settle(Duration::from_millis(50)).await;
        let turns = counter(&context, "ledger_turns_total");
        let inputs = counter(&context, "ledger_inputs_total");

        // Requests that arrive together are taken together, and the owner drives its machines
        // once per batch.
        const REQUESTS: u64 = 200;
        let mailbox = harness.mailbox(0);
        let requests = (0..REQUESTS)
            .map(|_| {
                let mailbox = mailbox.clone();
                context
                    .child("request")
                    .spawn(move |_| async move { mailbox.progress().await })
            })
            .collect::<Vec<_>>();
        for request in requests {
            request.await.unwrap().unwrap();
        }
        let turns = counter(&context, "ledger_turns_total") - turns;
        let inputs = counter(&context, "ledger_inputs_total") - inputs;
        assert!(
            inputs >= REQUESTS,
            "every request must count as an input: {inputs}"
        );
        assert!(
            turns * 20 < inputs,
            "{inputs} inputs must take fewer than a twentieth as many turns, took {turns}"
        );
    });
}

#[test]
fn record_feed_accepts_exact_fit_and_discards_everything_on_overflow() {
    runner(42).start(|context| async move {
        let mut script = Script::new(42);
        let codec = script.codec();
        let view = script.certify([1, 0]);
        let record = &view.history;
        let single = view.proven(codec, vec![Arc::clone(record)]);
        let pair = view.proven(codec, vec![Arc::clone(record), Arc::clone(record)]);
        let bytes = record.encode_size();

        // A backlog of exactly the bound is accepted.
        let feed = Feed::new(&context, CHAINS, 2 * bytes);
        assert_eq!(feed.lane.report(pair.clone()), Feedback::Ok);
        assert_eq!(feed.lane.take().unwrap().records.len(), 2);

        // Overflow closes the lane, drops everything queued, and refuses later reports.
        let overflow = context.child("overflow");
        let feed = Feed::new(&overflow, CHAINS, 3 * bytes - 1);
        let reporters = Arc::clone(&feed.lane);
        let before = Arc::strong_count(record);
        assert_eq!(feed.lane.report(single.clone()), Feedback::Ok);
        assert_eq!(reporters.report(pair.clone()), Feedback::Closed);
        assert_eq!(Arc::strong_count(record), before);
        assert!(feed.lane.take().is_none());
        assert_eq!(reporters.report(single), Feedback::Closed);
        assert_eq!(reporters.report(pair), Feedback::Closed);
        assert!(feed.lane.take().is_none());
    });
}

#[test]
fn closing_the_feed_releases_queued_records_while_reporters_survive() {
    runner(42).start(|context| async move {
        let mut script = Script::new(42);
        let codec = script.codec();
        let view = script.certify([1, 0]);
        let report = view.proven(codec, vec![Arc::clone(&view.history)]);
        let feed = Feed::new(&context, CHAINS, view.history.encode_size());
        let lane = Arc::clone(&feed.lane);
        let before = Arc::strong_count(&view.history);
        assert_eq!(lane.report(report.clone()), Feedback::Ok);
        drop(lane.take().unwrap());
        assert_eq!(lane.report(report.clone()), Feedback::Ok);
        assert!(Arc::strong_count(&view.history) > before);

        // Dropping the owner's feed releases queued records while a reporter still holds the
        // lane.
        drop(feed);
        assert_eq!(Arc::strong_count(&view.history), before);
        assert_eq!(lane.report(report), Feedback::Closed);
        assert!(lane.take().is_none());
    });
}

#[test]
fn oversized_record_stops_the_owner_and_closes_the_reporter() {
    runner(46).start(|context| async move {
        let mut harness = Harness::new(context, 46, 1).await;
        harness.limits.max_record_backlog_bytes = NZUsize!(1);
        harness.start(0).await;
        let mut mailbox = harness.mailbox(0);
        let codec = harness.script.codec();
        let view = harness.script.certify([1, 0]);
        let report = view.proven(codec, vec![Arc::clone(&view.history)]);
        assert_eq!(mailbox.report(report.clone()), Feedback::Closed);
        let node = harness.nodes[0].as_mut().unwrap();
        let error = node.marshal.wait().await.unwrap_err();
        assert!(matches!(error, Error::Failed(_)));
        assert!(error.to_string().contains("backlog"));
        assert_eq!(mailbox.report(report), Feedback::Closed);
    });
}

#[test]
fn local_custody_returns_the_last_order_fetch_credit() {
    runner(901).start(|context| async move {
        let mut h = Harness::new(context.child("harness"), 901, 2).await;
        let one = NZUsize!(h.limits.max_block_bytes.get() + 9);
        h.limits.max_response_bytes = one;
        h.limits.max_fetch_bytes = one;

        h.start(1).await;
        let a = h.script.certify([1, 0]).blocks[0][0].clone();
        let b = h.script.certify([1, 0]).blocks[0][0].clone();
        let node = h.mailbox(1);

        // Node 1 finds A at no peer, and local custody returns the fetch credit.
        h.script.prove(&node, 0);
        h.settle(Duration::from_millis(300)).await;
        assert_eq!(counter(&context, "ledger_fetches_total"), 1);
        node.put_block(a.clone()).await.unwrap();
        h.wait_progress(1, |p| p.acknowledged.get() == 1).await;
        assert_eq!(counter(&context, "ledger_fetch_bytes"), 0);

        // The second view fetches B once node 0 holds it.
        h.script.prove(&node, 1);
        h.settle(Duration::from_secs(12)).await;
        h.start(0).await;
        h.mailbox(0).put_block(b.clone()).await.unwrap();
        h.settle(Duration::from_millis(1300)).await;

        // The only peer has B but never received A.
        assert_eq!(counter(&context, "ledger_fetches_total"), 2);
        let delivered = h.wait_delivered(1, 2).await;
        assert_eq!(stream(&delivered), numbered(1, &h.script.ordered()));

        // A late response for A is ignored and claims no credit.
        let mut bridge = h.nodes[1].as_ref().unwrap().bridge.clone();
        let late = bridge.deliver(
            Delivery {
                key: Key::Blocks {
                    head: a.reference(),
                    len: NonZeroU16::MIN,
                },
                subscribers: NonEmptyVec::new(((), tracing::Span::none())),
            },
            wire::encode_blocks::<Sha256, TestBody>(&[a]),
        );
        assert_eq!(late.await.unwrap(), Outcome::Ignored);
        assert_eq!(counter(&context, "ledger_fetch_bytes"), 0);
    });
}

#[test]
fn quiet_proof_requests_follow_one_history() {
    runner(902).start(|context| async move {
        let mut h = Harness::new(context.child("harness"), 902, 1).await;
        h.start(0).await;
        let node = h.mailbox(0);
        let mut counts = Vec::new();
        for view in 0..6 {
            h.script.certify([1, 0]);
            h.script.stage(&node, view).await;
            h.script.prove(&node, view);
            h.wait_progress(0, |p| p.acknowledged.get() == view as u64 + 1)
                .await;
            h.settle(Duration::from_secs(3)).await;
            counts.push(counter(&context, "ledger_inflight_requests"));
        }
        assert!(
            counts.iter().all(|n| *n <= 1),
            "each quiet period must leave at most one key in flight: {counts:?}"
        );
    });
}

#[test]
fn an_invalid_quiet_proof_preserves_the_immediate_retry() {
    runner(904).start(|context| async move {
        let mut harness = Harness::new(context, 904, 1).await;
        harness.start(0).await;
        harness.script.certify([1, 0]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.settle(Duration::from_millis(2250)).await;

        // After a quiet period, a forged proof is rejected and the genuine one still resolves.
        let after = genesis_history::<Sha256>(harness.script.committee.config.genesis());
        let mut bridge = harness.nodes[0].as_ref().unwrap().bridge.clone();
        let mut submit = |proof: &Certified| {
            bridge.deliver(
                Delivery {
                    key: Key::Proofs { after: Some(after) },
                    subscribers: NonEmptyVec::new(((), tracing::Span::none())),
                },
                wire::encode(&wire::Proof {
                    lqc: Arc::clone(&proof.lqc),
                    record: Arc::clone(&proof.history),
                }),
            )
        };
        assert_eq!(
            submit(&harness.script.forged(0)).await.unwrap(),
            Outcome::Invalid
        );
        assert!(matches!(
            submit(&harness.script.views[0]).await.unwrap(),
            Outcome::Resolved(_)
        ));
        assert_eq!(
            stream(&harness.wait_delivered(0, 1).await),
            numbered(1, &harness.script.ordered())
        );
    });
}

#[test]
fn newer_proofs_keep_the_fetch_and_timer_for_the_same_missing_record() {
    runner(908).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 908, 1).await;
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        let missing = Arc::clone(&harness.script.certify([1, 0]).history);
        harness.script.stage(&mailbox, 0).await;

        // Every newer proof links back to the same withheld record. Give the
        // first fetch a longer round trip than the interval between proofs.
        for view in 1..=16 {
            harness.script.certify([1, 0]);
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
            harness.settle(Duration::from_millis(500)).await;
        }
        assert!(counter(&context, "ledger_history_wait_seconds") >= 7);
        assert_eq!(counter(&context, "ledger_walks_total"), 1);
        assert_eq!(counter(&context, "resolver_cancel_total"), 0);
        assert!(harness.applications[0].delivered().is_empty());

        // The withheld record resolves the walk and clears the wait.
        let mut bridge = harness.nodes[0].as_ref().unwrap().bridge.clone();
        let verdict = bridge.deliver(
            Delivery {
                key: Key::Records {
                    before: missing.commitment::<Sha256>(),
                },
                subscribers: NonEmptyVec::new(((), tracing::Span::none())),
            },
            wire::encode(&wire::Records::Records(vec![missing])),
        );
        assert!(matches!(verdict.await.unwrap(), Outcome::Resolved(_)));
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 17)
            .await;
        assert_eq!(counter(&context, "ledger_history_wait_seconds"), 0);
        assert_eq!(counter(&context, "ledger_inflight_requests"), 0);
        assert_eq!(
            stream(&harness.applications[0].delivered()),
            numbered(1, &harness.script.ordered())
        );
    });
}

#[test]
fn pruning_replies_cannot_advance_or_reset_the_current_walk() {
    runner(905).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 905, 1).await;
        harness.start(0).await;
        for _ in 0..3 {
            harness.script.certify([1, 0]);
        }
        let mailbox = harness.mailbox(0);
        harness.script.prove_bare(&mailbox, 2);
        harness.settle(Duration::from_millis(100)).await;

        // Pruned replies for the missing record neither resolve nor reset the walk.
        let before = harness.script.views[2].history.commitment::<Sha256>();
        let mut bridge = harness.nodes[0].as_ref().unwrap().bridge.clone();
        let mut pruned = || {
            bridge.deliver(
                Delivery {
                    key: Key::Records { before },
                    subscribers: NonEmptyVec::new(((), tracing::Span::none())),
                },
                wire::encode(&wire::Records::<D>::Pruned),
            )
        };
        for _ in 0..8 {
            assert_eq!(pruned().await.unwrap(), Outcome::Unresolved);
        }
        assert_eq!(counter(&context, "ledger_history_wait_seconds"), 0);

        // Wait through reassertion. Neither a retry nor another anonymous reply
        // is evidence that the missing record is gone or progress was made.
        harness.settle(Duration::from_millis(6250)).await;
        assert_eq!(pruned().await.unwrap(), Outcome::Unresolved);
        assert_eq!(counter(&context, "ledger_history_wait_seconds"), 6);

        // Installing a floor ends the walk.
        let floor = harness.script.views[2].floor(harness.script.tips[3].clone());
        harness.script.stage(&mailbox, 2).await;
        mailbox.install_floor(floor).await.unwrap();
        assert_eq!(pruned().await.unwrap(), Outcome::Ignored);
        assert_eq!(counter(&context, "ledger_history_wait_seconds"), 0);

        // The feed has been quiet longer than QUIET. Installation immediately
        // asks for a newer proof starting at the new floor, not the old genesis.
        assert_eq!(counter(&context, "ledger_inflight_requests"), 1);
        harness.script.certify([1, 0]);
        harness.script.stage(&mailbox, 3).await;
        let next = &harness.script.views[3];
        let verdict = bridge.deliver(
            Delivery {
                key: Key::Proofs {
                    after: Some(before),
                },
                subscribers: NonEmptyVec::new(((), tracing::Span::none())),
            },
            wire::encode(&wire::Proof {
                lqc: Arc::clone(&next.lqc),
                record: Arc::clone(&next.history),
            }),
        );
        assert!(matches!(verdict.await.unwrap(), Outcome::Resolved(_)));
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 4)
            .await;
        assert_eq!(counter(&context, "ledger_inflight_requests"), 0);
        assert_eq!(
            stream(&harness.applications[0].delivered()),
            numbered(4, &harness.script.ordered()[3..])
        );
    });
}

#[test]
fn quiet_follower_can_recover_when_servers_pruned_its_starting_history() {
    runner(907).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 907, 3).await;
        for _ in 0..4 {
            harness.script.certify([1, 0]);
        }

        // Both servers deliver four views and prune to the third output.
        for server in 0..2 {
            harness.start(server).await;
            let mailbox = harness.mailbox(server);
            for view in 0..4 {
                harness.script.stage(&mailbox, view).await;
                harness.script.prove(&mailbox, view);
            }
            harness
                .wait_progress(server, |p| p.acknowledged.get() == 4)
                .await;
            let at = OutputIndex::new(3);
            while mailbox
                .floor_at(at)
                .await
                .unwrap()
                .is_none_or(|(index, _)| index != at)
            {
                harness.settle(Duration::from_millis(10)).await;
            }
            mailbox.prune(at).await.unwrap();
        }

        // Both servers have forgotten genesis. Only peer queries can supply the
        // newer proof and start a walk from its authenticated record.
        harness.start(2).await;
        for _ in 0..100 {
            harness.settle(Duration::from_millis(100)).await;
            if counter(&context, "ledger_history_wait_seconds") >= 1 {
                break;
            }
        }
        assert!(counter(&context, "ledger_history_wait_seconds") >= 1);
        assert!(harness.applications[2].delivered().is_empty());

        // A floor from the application lets the follower finish.
        let (_, floor) = harness
            .mailbox(0)
            .floor_at(OutputIndex::new(3))
            .await
            .unwrap()
            .unwrap();
        harness.mailbox(2).install_floor(floor).await.unwrap();
        harness
            .wait_progress(2, |p| p.acknowledged.get() == 4)
            .await;
        assert_eq!(counter(&context, "ledger_history_wait_seconds"), 0);
        assert_eq!(
            stream(&harness.applications[2].delivered()),
            numbered(4, &harness.script.ordered()[3..])
        );
    });
}
