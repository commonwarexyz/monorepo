//! End-to-end marshal scenarios over a scripted consensus.

use super::harness::*;
use crate::{
    Epochable as _, Reporter as _,
    multimmit::{
        marshal::{Error, Key, OutputIndex, epochs::Epochs, wire},
        testing::metric_total,
        types::{
            Activity, BlockRef, ChainId, DigestedLeader, Extension, Position, TipRecord,
            TransactionBlock, TransactionBlockHeader, VoteBody,
        },
    },
    types::{Height, View},
};
use commonware_codec::{Encode, EncodeSize as _};
use commonware_cryptography::{Digestible as _, Sha256};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Metrics as _, Runner as _, Spawner as _, Supervisor as _,
    mocks::{PendingSyncs, drive_pending_syncs, next_pending_sync, release_pending_syncs},
};
use commonware_utils::{NZU64, NZUsize, test_rng};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[test]
fn a_node_delivers_its_staged_blocks_in_proven_order() {
    runner(1).start(|context| async move {
        let mut harness = Harness::new(context, 1, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 3]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.stage(&mailbox, 1).await;

        // Nothing is delivered without a proof.
        harness.settle(Duration::from_millis(200)).await;
        assert!(harness.applications[0].delivered().is_empty());

        // Proofs deliver every block in order, and each output is acknowledged.
        harness.script.prove(&mailbox, 0);
        harness.script.prove(&mailbox, 1);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        let progress = harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        assert_eq!(progress.delivered.get(), expected.len() as u64);
    });
}

#[test]
fn a_progress_subscription_waits_for_progress() {
    runner(42).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 42, 1).await;
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        harness.script.certify([2, 1]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.settle(Duration::from_millis(50)).await;
        let initial = mailbox.progress().await.unwrap();

        // Nothing changes, so the subscription stays pending.
        let answered = Arc::new(AtomicBool::new(false));
        let subscription = context.child("subscriber").spawn({
            let mailbox = mailbox.clone();
            let answered = Arc::clone(&answered);
            move |_| async move {
                let progress = mailbox.subscribe_progress(initial).await;
                answered.store(true, Ordering::SeqCst);
                progress
            }
        });
        harness.settle(Duration::from_millis(300)).await;
        assert!(!answered.load(Ordering::SeqCst));

        // A proof advances progress and answers it.
        harness.script.prove(&mailbox, 0);
        let progress = subscription.await.unwrap().unwrap();
        assert_ne!(progress, initial);
        assert!(progress.proven > initial.proven || progress.delivered > initial.delivered);

        // The empty opening can close between two reads without a block acknowledgement.
        // Wait for that last change before comparing the stale subscription.
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        let history = harness.script.views[0].history.commitment::<Sha256>();
        let current = harness
            .wait_progress(0, |p| p.closed_history == Some(history))
            .await;
        assert_ne!(current.closed_history, initial.closed_history);
        assert_eq!(mailbox.subscribe_progress(initial).await.unwrap(), current);

        // Only an acknowledgement advances the acknowledged output.
        let mut progress = current;
        assert_eq!(progress.acknowledged.get(), 0);
        harness.applications[0].acknowledge_next();
        while progress.acknowledged.get() == 0 {
            progress = mailbox.subscribe_progress(progress).await.unwrap();
        }
        assert_eq!(progress.acknowledged.get(), 1);
    });
}

#[test]
fn a_node_fetches_every_body_from_a_peer() {
    runner(2).start(|context| async move {
        let mut harness = Harness::new(context, 2, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([3, 2]);
        harness.script.certify([2, 2]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;
        harness.script.stage(&holder, 1).await;
        let follower = harness.mailbox(1);
        harness.script.prove(&follower, 0);
        harness.script.prove(&follower, 1);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn indexed_certificates_survive_peer_fetch_and_cold_reopen() {
    runner(781).start(|context| async move {
        let mut harness = Harness::new(context, 781, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;
        harness.script.prove(&holder, 0);
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 2)
            .await;

        // An archive connected to the follower fetches the certificate from the holder and
        // verifies it.
        let committee = &harness.script.committee;
        let epoch = committee.config.epoch();
        let proof = harness.script.views[0].lqc.clone();
        let id = proof.id::<Sha256>();
        let mut archive = Epochs::<Sha256>::default();
        archive
            .register(committee.config.clone(), committee.verifier.clone())
            .unwrap();
        archive.connect(epoch, harness.mailbox(1)).unwrap();
        assert!(archive.get_certificate(epoch, id).await.unwrap().is_none());
        let wire = archive.fetch_certificate(epoch, id).await.unwrap();
        assert_eq!(wire, proof.encode());
        archive
            .verify(epoch, id, wire.clone(), &mut test_rng(), &Sequential)
            .unwrap();

        // Persist the proof under the native codec before dropping the service.
        let follower = harness.mailbox(1);
        harness.script.prove(&follower, 0);
        harness
            .wait_progress(1, |p| p.acknowledged.get() == 2)
            .await;
        harness.crash(1).await;
        harness.start(1).await;
        archive.connect(epoch, harness.mailbox(1)).unwrap();
        assert_eq!(
            archive.get_certificate(epoch, id).await.unwrap(),
            Some(wire)
        );

        // A segment refuses an epoch whose ordering it does not share.
        let other = Script::new(782).committee;
        let other_epoch = other.config.epoch();
        archive.register(other.config, other.verifier).unwrap();
        assert!(archive.connect(other_epoch, harness.mailbox(1)).is_err());
    });
}

#[test]
fn a_restart_redelivers_only_after_the_durable_acknowledgement() {
    runner(3).start(|context| async move {
        let mut harness = Harness::new(context, 3, 1).await;
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        harness.script.certify([2, 2]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;

        // Acknowledge the first two outputs and wait until that is durable.
        harness.applications[0].acknowledge_next();
        harness.applications[0].acknowledge_next();
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(2))
            .await;
        harness.crash(0).await;
        harness.applications[0].clear();
        harness.applications[0].set_auto(true);

        // A restart redelivers only the unacknowledged outputs.
        harness.start(0).await;
        let delivered = harness.wait_delivered(0, expected.len() - 2).await;
        assert_eq!(stream(&delivered), numbered(3, &expected[2..]));
    });
}

#[test]
fn a_direct_finality_fact_alone_delivers_nothing() {
    runner(4).start(|context| async move {
        let mut harness = Harness::new(context, 4, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 2]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;

        // A placement with direct finality evidence authenticates nothing to deliver.
        let mut reporter = mailbox.clone();
        let _ = crate::Reporter::report(
            &mut reporter,
            crate::multimmit::types::Activity::Placed {
                view: crate::types::View::new(1),
                evidence: crate::multimmit::types::FinalityId::Direct(
                    <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                        b"pool",
                    ]),
                ),
                history: harness.script.views[0]
                    .history
                    .commitment::<commonware_cryptography::Sha256>(),
                placed: Vec::new(),
            },
        );
        harness.settle(Duration::from_millis(300)).await;
        assert!(harness.applications[0].delivered().is_empty());
        let _ = Error::Closed;
    });
}

#[test]
fn a_proof_without_records_walks_the_history_from_peers() {
    runner(5).start(|context| async move {
        let mut harness = Harness::new(context, 5, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        for counts in [[1, 1], [2, 0], [0, 2], [1, 1]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;

        // The follower hears only the newest proof, with no record. It walks the records back
        // from the proof's history to genesis, then fetches every body.
        let follower = harness.mailbox(1);
        harness.script.prove_bare(&follower, 3);
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

/// Consensus reports records before any proof of them, including one that never becomes final.
/// The holder serves them, and both nodes deliver the proven history past the fork.
#[test]
fn an_unproven_record_fills_a_peers_gap() {
    runner(5).start(|context| async move {
        let mut harness = Harness::new(context, 5, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        for counts in [[1, 1], [2, 0], [0, 2]] {
            harness.script.certify(counts);
        }
        let genesis = &harness.script.views[0].history;
        let tips = harness.script.tips[1].clone();
        let fork = Arc::new(TipRecord::at_tips(genesis.parent(), tips).unwrap());
        let mut holder = harness.mailbox(0);
        for activity in [
            accepted(View::new(2), &fork),
            harness.script.views[0].accepted(),
            harness.script.views[1].accepted(),
        ] {
            assert_eq!(
                crate::Reporter::report(&mut holder, activity),
                commonware_actor::Feedback::Ok
            );
        }

        // Only the follower hears the proof, without the records below it.
        let follower = harness.mailbox(1);
        for view in 0..3 {
            harness.script.stage(&follower, view).await;
        }
        let expected = harness.script.ordered();
        for (node, mailbox) in [(1, follower), (0, holder)] {
            harness.script.prove(&mailbox, 2);
            let delivered = harness.wait_delivered(node, expected.len()).await;
            assert_eq!(stream(&delivered), numbered(1, &expected));
        }
    });
}

#[test]
fn views_that_emit_nothing_still_advance_the_history() {
    runner(6).start(|context| async move {
        let mut harness = Harness::new(context, 6, 1).await;
        harness.start(0).await;
        for counts in [[1, 0], [0, 0], [0, 0], [0, 1]] {
            harness.script.certify(counts);
        }
        let mailbox = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        assert_eq!(expected.len(), 2);
        let delivered = harness.wait_delivered(0, 2).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn a_fresh_node_resumes_from_a_served_floor() {
    runner(7).start(|context| async move {
        let mut harness = Harness::new(context, 7, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [1, 2], [2, 2]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let first = harness.script.views[0].ordered().len() as u64;
        let both = first + harness.script.views[1].ordered().len() as u64;
        harness.wait_delivered(0, both as usize).await;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == both)
            .await;

        // The holder serves the floor its first proof anchors.
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), first);
        assert_eq!(
            floor.emitted(),
            harness.script.tips[1].as_slice(),
            "the floor's boundary must be the first view's tips"
        );

        // A fresh node installs it and delivers only what follows, at the same indices.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor.clone()).await.unwrap();
        let progress = follower.progress().await.unwrap();
        assert_eq!(progress.acknowledged.get(), first);

        // Installing the same floor again is rejected as stale.
        assert!(matches!(
            follower.install_floor(floor).await,
            Err(Error::Rejected(_))
        ));
        harness.script.stage(&holder, 2).await;
        harness.script.prove(&holder, 2);
        harness.script.prove(&follower, 1);
        harness.script.prove(&follower, 2);
        let expected = harness.script.ordered();
        let delivered = harness
            .wait_delivered(1, expected.len() - first as usize)
            .await;
        assert_eq!(
            stream(&delivered),
            numbered(first + 1, &expected[first as usize..])
        );
    });
}

#[test]
fn a_floor_with_a_forged_boundary_is_rejected() {
    runner(8).start(|context| async move {
        let mut harness = Harness::new(context, 8, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        harness
            .wait_delivered(0, harness.script.ordered().len())
            .await;

        let follower = harness.mailbox(1);
        let certified = harness.script.views[0].clone();

        // Locally constructed floors bypass the wire decoder. Reject malformed
        // frontiers before asking the verifier to authenticate the anchor.
        let tips = &harness.script.tips[1];
        let mut extra = tips.clone();
        extra.push(tips[0]);
        let mut reversed = tips.clone();
        reversed.reverse();
        let mut overflow = tips.clone();
        overflow[0] = BlockRef::new(tips[0].chain(), Height::new(u64::MAX), tips[0].digest());
        let verifier = &harness.nodes[1].as_ref().unwrap().verifier;
        let started = verifier.total();
        let mut mixed = certified.clone();
        mixed.history = Arc::clone(&harness.script.views[1].history);
        for floor in [
            certified.floor(tips[..1].to_vec()),
            certified.floor(extra),
            certified.floor(reversed),
            certified.floor(overflow),
            mixed.floor(tips.clone()),
        ] {
            assert!(matches!(
                follower.install_floor(floor).await,
                Err(Error::Rejected(_))
            ));
        }
        assert_eq!(verifier.total(), started);

        // A node that delivered both views takes no floor behind its own blocks on one chain,
        // however far the other chain is ahead.
        let mut behind = harness.script.tips[2].clone();
        behind[0] = BlockRef::new(behind[0].chain(), Height::new(9), behind[0].digest());
        behind[1] = tips[1];
        let delivered = holder.progress().await.unwrap();
        assert!(matches!(
            holder
                .install_floor(harness.script.views[1].floor(behind))
                .await,
            Err(Error::Rejected(_))
        ));
        assert_eq!(holder.progress().await.unwrap(), delivered);

        // A boundary above the certificate's sweep.
        let mut high = harness.script.tips[1].clone();
        high[0] = harness.script.tips[2][0];
        assert!(matches!(
            follower.install_floor(certified.floor(high)).await,
            Err(Error::Rejected(_))
        ));

        // A boundary at the right heights but on another branch.
        let mut forged = harness.script.tips[1].clone();
        forged[1] = BlockRef::new(
            forged[1].chain(),
            forged[1].height(),
            <commonware_cryptography::Sha256 as commonware_cryptography::Hasher>::hash(&[
                b"forged",
            ]),
        );
        assert!(matches!(
            follower.install_floor(certified.floor(forged)).await,
            Err(Error::Rejected(_))
        ));

        // No rejected floor changed progress, and the genuine floor installs.
        let progress = follower.progress().await.unwrap();
        assert_eq!(progress.acknowledged.get(), 0);
        assert_eq!(progress.floor, None);
        let floor = || certified.floor(harness.script.tips[1].clone());
        let verdict = verifier.pause(certified.lqc.id::<Sha256>());
        let mut install = Box::pin(follower.install_floor(floor()));
        assert!(futures::poll!(&mut install).is_pending());

        // One floor installs at a time. The refused one does not disturb the first.
        assert!(matches!(
            follower.install_floor(floor()).await,
            Err(Error::Busy)
        ));
        verdict.send(Ok(())).unwrap();
        install.await.unwrap();
        assert_eq!(
            follower.progress().await.unwrap().acknowledged.get(),
            harness.script.views[0].blocks.iter().flatten().count() as u64
        );
    });
}

/// Blocks the order wants from peers that pruned them never arrive, whatever the fetch budget.
/// Installing the floor is the way past them.
#[rstest::rstest]
fn a_floor_install_takes_back_budget_from_unanswerable_requests(
    #[values(1, 8)] budget: usize,
    #[values(false, true)] supplied: bool,
) {
    runner(21).start(|context| async move {
        let mut harness = Harness::with_payments(context.child("harness"), 21, 2).await;
        for _ in 0..4 {
            harness.script.certify([1, 8]);
        }

        // The only peer delivers four views and prunes to the end of the third.
        harness.start(0).await;
        let mut holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        assert_eq!(wait_floor(&mut harness, &holder, 27).await, 27);
        for tip in &harness.script.tips[4] {
            let _ = holder.report(Activity::CertificateRecorded {
                certified: *tip,
                released: tip.height(),
            });
        }
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 36)
            .await;
        holder.prune(OutputIndex::new(27)).await.unwrap();
        let floor = holder.floor_at(OutputIndex::new(27)).await.unwrap();

        // The follower's order fills the budget with requests the peer cannot answer.
        let size = harness.script.views[3].blocks[1][7].encode_size();
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_fetch_bytes = NZUsize!(budget * size);
        harness.start(1).await;
        let follower = harness.mailbox(1);
        for view in 0..3 {
            harness.script.prove(&follower, view);
        }
        harness.settle(Duration::from_secs(1)).await;
        assert!(harness.applications[1].delivered().is_empty());

        // A floor off the authenticated path takes the budget, then gives it back.
        let mut forged = harness.script.tips[3].clone();
        forged[1] = BlockRef::new(forged[1].chain(), forged[1].height(), forged[0].digest());
        let forged = harness.script.views[2].floor(forged);
        assert!(matches!(
            follower.install_floor(forged).await,
            Err(Error::Rejected(_))
        ));

        // The genuine floor installs, with its boundary from the peer or the application, and
        // delivery resumes above it.
        if supplied {
            let boundary = harness.script.views[2].blocks[1][7].clone();
            follower.put_block(boundary).await.unwrap();
        }
        let fetches = metric_total(&context.encode(), "ledger_fetches_total");
        follower.install_floor(floor.unwrap().1).await.unwrap();

        // One boundary block follows the other. The order does not come between them.
        if budget == 1 && !supplied {
            let after = metric_total(&context.encode(), "ledger_fetches_total");
            assert_eq!(after - fetches, 2);
        }
        harness.script.prove(&follower, 3);
        let expected = harness.script.ordered();
        assert_eq!(
            stream(&harness.wait_delivered(1, 9).await),
            numbered(28, &expected[27..])
        );
    });
}

#[test]
fn a_floor_whose_chain_emitted_nothing_installs() {
    runner(19).start(|context| async move {
        let mut harness = Harness::new(context, 19, 2).await;
        harness.start(0).await;

        // The second chain emits nothing by the first floor, so its boundary is its genesis tip.
        harness.script.certify([2, 0]);
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let total = harness.script.ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == total)
            .await;
        let first = harness.script.views[0].ordered().len() as u64;
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), first);
        assert!(floor.emitted()[1].height().is_zero());

        // A fresh node installs the floor and delivers the rest.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor).await.unwrap();
        harness.script.prove(&follower, 1);
        let expected = harness.script.ordered();
        let delivered = harness
            .wait_delivered(1, expected.len() - first as usize)
            .await;
        assert_eq!(
            stream(&delivered),
            numbered(first + 1, &expected[first as usize..])
        );
    });
}

#[test]
fn a_floor_overtaken_during_verification_cannot_rewind_delivery() {
    runner(20).start(|context| async move {
        let mut harness = Harness::new(context, 20, 1).await;
        harness.start(0).await;
        let first = harness.script.certify([2, 1]).clone();
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&node, view).await;
        }

        // The floor through index three is fresh when verification starts.
        let gate = harness.nodes[0].as_ref().unwrap().verifier.clone();
        let id = first.lqc.id::<Sha256>();
        let release = gate.pause(id);
        let floor = first.floor(harness.script.tips[1].clone());
        let mut install = Box::pin(node.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        while gate.started(id) == 0 {
            harness.settle(Duration::from_millis(5)).await;
        }

        // Normal delivery can advance until the install fences progress.
        for view in 0..2 {
            harness.script.prove(&node, view);
        }
        let through = OutputIndex::new(5);
        harness
            .wait_progress(0, |progress| progress.acknowledged == through)
            .await;
        release.send(Ok(())).unwrap();
        assert!(matches!(
            install.await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        assert_eq!(node.progress().await.unwrap().acknowledged, through);

        // A restart keeps the acknowledged output and no floor.
        harness.crash(0).await;
        harness.start(0).await;
        let progress = harness.mailbox(0).progress().await.unwrap();
        assert_eq!(progress.acknowledged, through);
        assert_eq!(progress.floor, None);
    });
}

#[test]
fn a_queued_prune_does_not_block_acks_during_unfenced_floor_install() {
    runner(21).start(|context| async move {
        let mut harness = Harness::new(context, 21, 1).await;
        harness.start(0).await;
        let first = harness.script.certify([2, 1]).clone();
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&node, view).await;
        }

        // Pause verification of a floor at index 3, then queue a concurrent prune.
        let gate = harness.nodes[0].as_ref().unwrap().verifier.clone();
        let id = first.lqc.id::<Sha256>();
        let release = gate.pause(id);
        let floor = first.floor(harness.script.tips[1].clone());
        let mut install = Box::pin(node.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        while gate.started(id) == 0 {
            harness.settle(Duration::from_millis(5)).await;
        }
        let mut prune = Box::pin(node.prune(OutputIndex::new(5)));
        assert!(futures::poll!(&mut prune).is_pending());

        // Normal delivery and durable acks must still advance to index 5 despite the queued prune.
        for view in 0..2 {
            harness.script.prove(&node, view);
        }
        let through = OutputIndex::new(5);
        harness
            .wait_progress(0, |progress| progress.acknowledged == through)
            .await;

        // Releasing verification rejects the now-stale floor at 3 and lets the queued prune run.
        release.send(Ok(())).unwrap();
        assert!(matches!(
            install.await,
            Err(Error::Rejected(
                "the floor is behind the acknowledged output"
            ))
        ));
        prune.await.unwrap();
        assert_eq!(node.progress().await.unwrap().acknowledged, through);
        assert_eq!(node.progress().await.unwrap().floor, None);
    });
}

#[test]
fn an_acknowledgement_behind_the_fence_of_a_floor_install_is_superseded() {
    runner(22).start(|context| async move {
        let mut harness = Harness::new(context, 22, 1).await;
        let syncs = PendingSyncs::default();
        harness.syncs = syncs.clone();
        drive_pending_syncs(&syncs, harness.start(0)).await;
        let app = harness.applications[0].clone();
        app.set_auto(false);
        harness.script.certify([2, 1]);
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            drive_pending_syncs(&syncs, harness.script.stage(&node, view)).await;
            harness.script.prove(&node, view);
        }

        // Every output is dispatched and none is acknowledged.
        let delivered = drive_pending_syncs(&syncs, harness.wait_delivered(0, 5)).await;
        assert_eq!(delivered.len(), 5);
        for _ in 0..8 {
            harness.settle(Duration::from_millis(1)).await;
            release_pending_syncs(&syncs);
        }

        // The floor through index three is fresh, and its L-QC is one the node does not hold.
        // Its install fences the order and then waits for that L-QC to become durable.
        syncs.arm();
        let mut stalled = next_pending_sync(&syncs);
        let first = harness.script.recertify(0, [2, 1], 0);
        let floor = first.floor(harness.script.tips[1].clone());
        let mut install = Box::pin(node.install_floor(floor));
        assert!(futures::poll!(&mut install).is_pending());
        let settle = async |harness: &Harness| {
            for _ in 0..16 {
                harness.settle(Duration::from_millis(1)).await;
                release_pending_syncs(&syncs);
            }
        };
        let mut blocked = false;
        for _ in 0..64 {
            settle(&harness).await;
            blocked = stalled.blocked.try_recv().is_ok();
            if blocked {
                break;
            }
        }
        assert!(blocked);

        // The application acknowledges every output, also those past the floor.
        app.set_auto(true);
        settle(&harness).await;
        assert!(futures::poll!(&mut install).is_pending());
        assert_eq!(app.delivered().len(), 5);

        // The floor is published, and delivery resumes after it.
        stalled.release.send(Ok(())).unwrap();
        drive_pending_syncs(&syncs, &mut install).await.unwrap();
        let through = OutputIndex::new(5);
        let progress = drive_pending_syncs(
            &syncs,
            harness.wait_progress(0, |progress| progress.acknowledged == through),
        )
        .await;
        assert!(progress.floor.is_some());
        let delivered = stream(&app.delivered());
        assert_eq!(delivered.len(), 7);
        assert_eq!(delivered[5..], delivered[3..5]);
    });
}

#[test]
fn an_unverifiable_floor_is_rejected_and_durable_progress_continues() {
    runner(20).start(|context| async move {
        let mut harness = Harness::new(context, 20, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 1]);
        let node = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&node, view).await;
        }
        harness.script.prove(&node, 0);
        let first = harness.script.views[0].ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == first)
            .await;

        // A floor whose certificate fails to verify.
        let forged = harness.script.forged(1);
        assert!(matches!(
            node.install_floor(forged.floor(harness.script.tips[2].clone()))
                .await,
            Err(Error::Rejected(_))
        ));

        // Acknowledgements keep becoming durable.
        harness.script.prove(&node, 1);
        let total = harness.script.ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == total)
            .await;
    });
}

#[test]
fn a_node_without_a_consensus_feed_catches_up_through_peer_proofs() {
    runner(21).start(|context| async move {
        let mut harness = Harness::new(context, 21, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [1, 2], [2, 2], [1, 1]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let total = harness.script.ordered().len() as u64;
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == total)
            .await;
        let first = harness.script.views[0].ordered().len() as u64;
        let (_, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };

        // The follower hears nothing from consensus, so it asks peers for each later proof.
        harness.start(1).await;
        harness.mailbox(1).install_floor(floor).await.unwrap();
        harness
            .wait_progress(1, |progress| progress.delivered.get() == total)
            .await;
        let expected = harness.script.ordered();
        assert_eq!(
            stream(&harness.applications[1].delivered()),
            numbered(first + 1, &expected[first as usize..])
        );
    });
}

#[test]
fn pruning_overtakes_cold_local_reads_without_starting_peer_fetches() {
    runner(63).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 63, 1).await;
        harness.limits.blocks_per_segment = NZU64!(1);
        harness.limits.proofs_per_segment = NZU64!(1);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..3 {
            harness.script.certify([1, 1]);
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 6)
            .await;
        assert_eq!(wait_floor(&mut harness, &mailbox, 4).await, 4);

        // After a restart, every tip is released, so a prune can drop the first view.
        harness.crash(0).await;
        drop(mailbox);
        harness.start(0).await;
        let mut mailbox = harness.mailbox(0);
        for tip in &harness.script.tips[3] {
            let _ = mailbox.report(Activity::CertificateRecorded {
                certified: *tip,
                released: tip.height(),
            });
        }
        harness.settle(Duration::from_millis(20)).await;
        let opens = harness.nodes[0].as_ref().unwrap().opens.clone();
        let cut = OutputIndex::new(4);

        // Cancel while reading the cut, before a progress write can own the prune.
        let gate = opens.arm();
        let mut canceled = Box::pin(mailbox.prune(cut));
        assert!(futures::poll!(&mut canceled).is_pending());
        gate.blocked.await.unwrap();
        drop(canceled);
        gate.release.send(()).unwrap();
        harness.settle(Duration::from_millis(20)).await;
        assert!(mailbox.progress().await.unwrap().floor.is_none());

        // Stall a cold block read, a block fetch and a certificate read of the first view.
        let first = &harness.script.views[0];
        let block = first.blocks[0][0].reference();
        let id = first.lqc.id::<Sha256>();
        let before = metric_total(&context.encode(), "ledger_fetches_total");
        let body = opens.arm();
        let mut get = Box::pin(mailbox.get_block(block));
        assert!(futures::poll!(&mut get).is_pending());
        body.blocked.await.unwrap();
        let mut fetch = Box::pin(mailbox.fetch_block(block));
        assert!(futures::poll!(&mut fetch).is_pending());
        let proof = opens.arm();
        let mut certificate = Box::pin(mailbox.get_certificate(id));
        assert!(futures::poll!(&mut certificate).is_pending());
        proof.blocked.await.unwrap();

        // Keep a new proof queued for append across the older prune. Its local
        // lookup must still succeed before the proof has an index entry.
        let fresh = Arc::clone(&harness.script.certify([1, 1]).lqc);
        let append = opens.arm();
        harness.script.prove(&mailbox, 3);
        append.blocked.await.unwrap();
        mailbox.prune(cut).await.unwrap();
        assert_eq!(get.await.unwrap(), None);
        assert!(matches!(fetch.await, Err(Error::Rejected(_))));
        assert_eq!(certificate.await.unwrap(), None);
        assert_eq!(
            mailbox.get_certificate(fresh.id::<Sha256>()).await.unwrap(),
            Some(fresh)
        );
        assert_eq!(
            metric_total(&context.encode(), "ledger_fetches_total"),
            before
        );
        assert_eq!(metric_total(&context.encode(), "resolver_fetch_pending"), 0);
        assert_eq!(metric_total(&context.encode(), "resolver_fetch_active"), 0);

        // Once storage resumes, the pruned block and certificate stay gone.
        body.release.send(()).unwrap();
        proof.release.send(()).unwrap();
        append.release.send(()).unwrap();
        harness.settle(Duration::from_millis(20)).await;
        assert!(mailbox.get_block(block).await.unwrap().is_none());
        assert!(mailbox.get_certificate(id).await.unwrap().is_none());
    });
}

#[test]
fn pruning_drops_old_blocks_but_keeps_the_floor_servable() {
    runner(9).start(|context| async move {
        let mut harness = Harness::new(context, 9, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [1, 2], [1, 1]] {
            harness.script.certify(counts);
        }
        let mailbox = harness.mailbox(0);
        for view in 0..3 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        let second = (harness.script.views[0].ordered().len()
            + harness.script.views[1].ordered().len()) as u64;

        // Wait until the second view's cut entry is durable, then prune to it.
        loop {
            if let Some((index, _)) = mailbox.floor_at(OutputIndex::new(second)).await.unwrap()
                && index.get() == second
            {
                break;
            }
            harness.settle(Duration::from_millis(10)).await;
        }

        // Publish the floor before custody releases authorize deletion.
        mailbox.prune(OutputIndex::new(second)).await.unwrap();
        let old = harness.script.views[0].blocks[0][0].reference();
        assert!(mailbox.get_block(old).await.unwrap().is_some());

        // Release every tip, since the engine verifies nothing below the newest tips.
        let mut reporter = mailbox.clone();
        for tip in harness.script.tips.last().unwrap() {
            let _ = crate::Reporter::report(
                &mut reporter,
                crate::multimmit::types::Activity::CertificateRecorded {
                    certified: *tip,
                    released: tip.height(),
                },
            );
        }

        // Wait for a missing block at a height that the prune will make unreachable.
        let mut other = Script::new(123);
        let missing = other.certify([1, 0]).blocks[0][0].reference();
        let mut subscription = Box::pin(mailbox.subscribe_block(missing));
        let mut fetch = Box::pin(mailbox.fetch_block(missing));
        assert!(futures::poll!(&mut subscription).is_pending());
        assert!(futures::poll!(&mut fetch).is_pending());
        mailbox.progress().await.unwrap();

        mailbox.prune(OutputIndex::new(second)).await.unwrap();
        assert!(matches!(subscription.await, Err(Error::Rejected(_))));
        assert!(matches!(fetch.await, Err(Error::Rejected(_))));
        let progress = mailbox.progress().await.unwrap();
        assert!(progress.floor.is_some());

        // Blocks below the floor's boundary are gone, and the boundary blocks stay.
        let first = harness.script.views[0].blocks[0][0].reference();
        assert!(mailbox.get_block(first).await.unwrap().is_none());
        assert!(matches!(
            mailbox.fetch_block(first).await,
            Err(Error::Rejected(_))
        ));
        assert!(matches!(
            mailbox.subscribe_block(first).await,
            Err(Error::Rejected(_))
        ));
        for tip in &harness.script.tips[2] {
            assert!(mailbox.get_block(*tip).await.unwrap().is_some());
        }

        // The floor stays servable, and nothing below it is.
        let (index, _) = mailbox
            .floor_at(OutputIndex::new(second))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(index.get(), second);
        assert!(
            mailbox
                .floor_at(OutputIndex::new(second - 1))
                .await
                .unwrap()
                .is_none()
        );

        // A restart keeps the prune and continues.
        harness.crash(0).await;
        harness.applications[0].clear();
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        assert!(mailbox.get_block(first).await.unwrap().is_none());

        // The retained floor stays servable after the restart, and a fresh node installs it.
        let (index, floor) = mailbox
            .floor_at(OutputIndex::new(second))
            .await
            .unwrap()
            .expect("the retained floor must stay servable after a restart");
        assert_eq!(index.get(), second);
        harness.start(1).await;
        harness.mailbox(1).install_floor(floor).await.unwrap();
        harness.script.certify([1, 0]);
        harness.script.stage(&mailbox, 3).await;
        harness.script.prove(&mailbox, 3);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, 1).await;
        assert_eq!(
            stream(&delivered),
            numbered(expected.len() as u64, &expected[expected.len() - 1..])
        );
    });
}

#[test]
fn a_stronger_same_view_certificate_extends_the_installed_prefix() {
    for install in [false, true] {
        runner(903).start(move |context| async move {
            let mut harness = Harness::new(context, 903, 1).await;
            harness.start(0).await;
            harness.script.certify([2, 0]);
            let node = harness.mailbox(0);
            harness.script.stage(&node, 0).await;
            let certified = &harness.script.views[0];
            let leader = certified.lqc.leader().clone();

            // Both L-QCs draw from the same six signatures. Only the stronger
            // quorum includes four endorsements of the second position.
            let votes = (0..6)
                .map(|i| {
                    let body = VoteBody::for_leader(
                        DigestedLeader::new::<Sha256>(&leader),
                        vec![Position::new(if i < 4 { 2 } else { 1 }), Position::new(0)],
                        vec![Extension::empty(); CHAINS],
                        harness.script.codec(),
                    )
                    .unwrap();
                    harness.script.committee.signers[i].sign_vote(body).unwrap()
                })
                .collect::<Vec<_>>();
            let make = |ids: [usize; 5]| {
                let selected = ids.map(|i| votes[i].clone());
                let proof = harness
                    .script
                    .committee
                    .verifier
                    .assemble_lqc::<_, Sha256, _>(
                        &mut test_rng(),
                        leader.clone(),
                        &selected,
                        &Sequential,
                    )
                    .unwrap();
                assert!(
                    harness
                        .script
                        .committee
                        .verifier
                        .verify_lqc::<_, Sha256, _>(&mut test_rng(), &proof, &Sequential)
                        .is_some()
                );
                Certified {
                    lqc: Arc::new(proof),
                    history: certified.history.clone(),
                    blocks: certified.blocks.clone(),
                    payment: certified.payment.clone(),
                }
            };
            let weak = make([0, 1, 2, 4, 5]);
            let strong = make([0, 1, 2, 3, 4]);
            if install {
                let mut boundary = harness.script.tips[0].clone();
                boundary[0] = certified.blocks[0][0].reference();
                node.install_floor(weak.floor(boundary)).await.unwrap();
            } else {
                harness.script.prove_certified(&node, &weak);
            }
            harness
                .wait_progress(0, |p| p.acknowledged.get() == 1)
                .await;
            harness.script.prove_certified(&node, &strong);
            harness
                .wait_progress(0, |p| p.acknowledged.get() == 2)
                .await;
            harness.script.prove_certified(&node, &weak);
            harness.script.prove_certified(&node, &strong);
            harness.settle(Duration::from_millis(100)).await;
            let expected = harness.script.ordered();
            let first = usize::from(install);
            assert_eq!(
                stream(&harness.applications[0].delivered()),
                numbered(1 + first as u64, &expected[first..])
            );
        });
    }
}

#[test]
fn a_stronger_proof_of_the_same_leader_continues_a_shorter_sweep() {
    for strong_first in [false, true] {
        runner(10).start(|context| async move {
            let mut harness = Harness::new(context, 10, 1).await;
            harness.start(0).await;
            harness.script.certify([3, 3]);
            let mailbox = harness.mailbox(0);
            harness.script.stage(&mailbox, 0).await;
            let weak = harness.script.weaker(0, [1, 2]);
            let expected = harness.script.ordered();
            if strong_first {
                harness.script.prove(&mailbox, 0);
                harness.wait_delivered(0, expected.len()).await;

                // A dominated proof arriving later changes nothing.
                harness.script.prove_certified(&mailbox, &weak);
                harness.settle(Duration::from_millis(200)).await;
                assert_eq!(
                    stream(&harness.applications[0].delivered()),
                    numbered(1, &expected)
                );
                return;
            }
            harness.script.prove_certified(&mailbox, &weak);

            // The weak proof finalizes a prefix of each chain's proposal, so delivery stops
            // where its sweep ends.
            harness.settle(Duration::from_millis(300)).await;
            let partial = harness.applications[0].delivered();
            assert!(!partial.is_empty() && partial.len() < expected.len());
            assert_eq!(stream(&partial), numbered(1, &expected[..partial.len()]));

            // The stronger proof continues the sweep to its end.
            harness.script.prove(&mailbox, 0);
            let delivered = harness.wait_delivered(0, expected.len()).await;
            assert_eq!(stream(&delivered), numbered(1, &expected));

            // The stronger proof arrived after its history was opened, so its end is a floor too.
            let end = expected.len() as u64;
            assert_eq!(wait_floor(&mut harness, &mailbox, end).await, end);
        });
    }
}

#[test]
fn quiet_repair_fetches_a_stronger_l_qc_of_the_same_leader() {
    runner(14).start(|context| async move {
        let mut harness = Harness::new(context, 14, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([3, 3]);
        let expected = harness.script.ordered();

        // Node 1 holds and delivers the full strong proof.
        let server = harness.mailbox(1);
        harness.script.stage(&server, 0).await;
        harness.script.prove(&server, 0);
        harness.wait_delivered(1, expected.len()).await;

        // Node 0 receives LEADER_LQCS distinct weak bare L-QCs before the history record arrives,
        // so a fifth stronger bare L-QC is dropped before its sweep can be scored.
        let mut follower = harness.mailbox(0);
        let codec = harness.script.codec();
        for absent in 0..crate::multimmit::marshal::store::proofs::LEADER_LQCS {
            let weak = harness.script.recertify(0, [1, 1], absent);
            let _ = follower.report(weak.proven(codec));
        }
        harness.script.prove_bare(&follower, 0);
        harness.settle(Duration::from_millis(50)).await;

        // Once the history record arrives, node 0 delivers only the weak prefix (2 blocks), then
        // repairs the stronger L-QC of the same leader across a quiet interval.
        let _ = follower.report(harness.script.views[0].accepted());
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 2)
            .await;
        harness.settle(Duration::from_secs(5)).await;
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

/// Waits until the newest floor at or below `index` ends at it, returning where the newest one
/// ends if that never happens.
async fn wait_floor(harness: &mut Harness, mailbox: &TestMailbox, index: u64) -> u64 {
    let mut newest = 0;
    for _ in 0..300 {
        if let Some((at, _)) = mailbox.floor_at(OutputIndex::new(index)).await.unwrap() {
            newest = at.get();
            if newest == index {
                break;
            }
        }
        harness.settle(Duration::from_millis(10)).await;
    }
    newest
}

#[test]
fn a_late_weaker_proof_never_becomes_a_floor_at_a_later_restart_position() {
    runner(13).start(|context| async move {
        let mut harness = Harness::new(context, 13, 1).await;
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        harness.script.certify([3, 3]);
        let weak = harness.script.weaker(0, [1, 2]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        for _ in 0..4 {
            harness.applications[0].acknowledge_next();
        }
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(4))
            .await;

        // A weaker proof of the same leader arrives after delivery passed where it ends (2).
        harness.script.prove_certified(&mailbox, &weak);
        harness.settle(Duration::from_millis(200)).await;
        harness.crash(0).await;

        // The restarted order stands at output 4, past the weaker proof's end. That end does not
        // close at the current position, so no floor exists at or below it.
        harness.applications[0].clear();
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        harness.settle(Duration::from_millis(200)).await;
        assert!(
            mailbox
                .floor_at(OutputIndex::new(4))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn every_end_proven_before_a_restart_becomes_a_floor_after_it() {
    // Build a sequence of proof endpoints that recovery must reconstruct.
    const VIEWS: usize = 12;

    runner(12).start(|context| async move {
        let mut harness = Harness::new(context, 12, 1).await;
        harness.start(0).await;
        for _ in 0..VIEWS {
            harness.script.certify([3, 3]);
        }

        // Two weaker proofs of the first history, asked for between later views so they share a
        // segment that holds neither that history's record nor the target, and that no read
        // has opened when the history is.
        let weak = [[1, 2], [2, 3]].map(|positions| harness.script.weaker(0, positions));

        // Prove everything before any body is held, so no end is reached before the restart.
        let mailbox = harness.mailbox(0);
        for view in 0..8 {
            harness.script.prove(&mailbox, view);
        }
        for certified in &weak {
            let id = certified.lqc.id::<Sha256>();
            let mut fetch = Box::pin(mailbox.fetch_certificate(id));
            assert!(futures::poll!(&mut fetch).is_pending());
            harness.settle(Duration::from_millis(10)).await;
            let value = wire::encode(certified.lqc.as_ref());
            let _ = harness.supply(0, Key::Lqc { id }, value).await;
            fetch.await.unwrap();
        }
        for view in 8..VIEWS {
            harness.script.prove(&mailbox, view);
        }
        harness.settle(Duration::from_millis(300)).await;
        assert!(harness.applications[0].delivered().is_empty());
        harness.crash(0).await;

        // After the restart every proof is read back from storage while delivery runs.
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..VIEWS {
            harness.script.stage(&mailbox, view).await;
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        let mut end = 0;
        for view in 0..VIEWS {
            let start = end;
            end += harness.script.views[view].ordered().len() as u64;
            assert_eq!(
                wait_floor(&mut harness, &mailbox, end).await,
                end,
                "view {view}'s end must become a floor"
            );
            if view == 0 {
                // The weaker proofs end two and four outputs into the view's sweep.
                for weak in [start + 2, start + 4] {
                    assert_eq!(wait_floor(&mut harness, &mailbox, weak).await, weak);
                }
            }
        }
    });
}

#[test]
fn crashes_during_catch_up_never_change_the_stream() {
    for seed in 0..4u64 {
        runner(100 + seed).start(|context| async move {
            let mut harness = Harness::new(context, 11, 2).await;
            harness.start(0).await;
            harness.start(1).await;
            for counts in [[2, 1], [1, 2], [0, 3], [2, 2], [1, 0]] {
                harness.script.certify(counts);
            }
            let holder = harness.mailbox(0);
            for view in 0..5 {
                harness.script.stage(&holder, view).await;
                harness.script.prove(&holder, view);
            }
            let expected = harness.script.ordered();
            harness.wait_delivered(0, expected.len()).await;

            // The follower hears only the newest proof and crashes three times while catching up.
            let follower = harness.mailbox(1);
            harness.script.prove_bare(&follower, 4);
            let mut seen = Vec::new();
            for crash in 0..3u64 {
                harness
                    .settle(Duration::from_millis(5 + 7 * ((seed + crash) % 5)))
                    .await;
                seen.extend(harness.applications[1].delivered());
                harness.applications[1].clear();
                harness.crash(1).await;
                harness.start(1).await;

                // A restarted engine reports the newest proof again.
                harness.script.prove_bare(&harness.mailbox(1), 4);
            }
            let rest = harness
                .wait_progress(1, |progress| {
                    progress.acknowledged.get() == expected.len() as u64
                })
                .await;
            assert_eq!(rest.delivered.get(), expected.len() as u64);
            seen.extend(harness.applications[1].delivered());

            // Every update ever delivered names the canonical block at its index, and every
            // index is delivered.
            for update in &seen {
                let index = update.index.get() as usize;
                assert_eq!(update.block.reference(), expected[index - 1].reference());
            }
            let mut indices = seen
                .iter()
                .map(|update| update.index.get())
                .collect::<Vec<_>>();
            indices.sort_unstable();
            indices.dedup();
            assert_eq!(indices, (1..=expected.len() as u64).collect::<Vec<_>>());
        });
    }
}

/// One step of a randomized follower schedule.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Report a view's L-QC with the records consensus placed for it.
    Prove(usize),
    /// Report a view's L-QC alone, so its records are walked from the peer.
    ProveBare(usize),
    /// Report a weaker L-QC of a view's leader.
    ProveWeaker(usize),
    /// Let time pass.
    Settle(u64),
    /// Crash and restart the follower. A restarted engine reports the newest proof again.
    Restart,
    /// Prune below the newest floor at or below an index.
    Prune(u64),
}

#[test]
fn randomized_schedules_deliver_the_reference_stream() {
    use rand::RngExt as _;

    // Keep the reference stream fixed while varying the delivery schedule.
    const VIEWS: usize = 8;

    for seed in 0..8u64 {
        runner(300 + seed).start(|context| async move {
            let mut rng = commonware_utils::TestRng::new(seed);
            let mut harness = Harness::new(context, 300 + seed, 2).await;
            harness.start(0).await;
            harness.start(1).await;
            let mut counts = Vec::new();
            for _ in 0..VIEWS {
                let view = [rng.random_range(0..4), rng.random_range(0..4)];
                harness.script.certify(view);
                counts.push(view);
            }
            let holder = harness.mailbox(0);
            for view in 0..VIEWS {
                harness.script.stage(&holder, view).await;
                harness.script.prove(&holder, view);
            }
            let expected = harness.script.ordered();
            let total = expected.len() as u64;
            harness.wait_delivered(0, expected.len()).await;

            // A weaker proof of each leader finalizes at most one block of every chain.
            let weaker = counts
                .iter()
                .enumerate()
                .map(|(view, counts)| {
                    harness
                        .script
                        .weaker(view, counts.map(|count| count.min(1) as u32))
                })
                .collect::<Vec<_>>();

            // Draw a schedule of follower steps.
            let steps = (0..24)
                .map(|_| match rng.random_range(0..10) {
                    0..=2 => Step::Prove(rng.random_range(0..VIEWS)),
                    3..=4 => Step::ProveBare(rng.random_range(0..VIEWS)),
                    5 => Step::ProveWeaker(rng.random_range(0..VIEWS)),
                    6..=7 => Step::Settle(rng.random_range(1..40)),
                    8 => Step::Restart,
                    _ => Step::Prune(rng.random_range(0..=total)),
                })
                .collect::<Vec<_>>();

            // Run the schedule on the follower, recording each incarnation's deliveries.
            let mut seen = Vec::new();
            let mut runs = Vec::new();
            let mut newest = None;
            for step in steps {
                let follower = harness.mailbox(1);
                match step {
                    Step::Prove(view) => {
                        harness.script.prove(&follower, view);
                        newest = newest.max(Some(view));
                    }
                    Step::ProveBare(view) => {
                        harness.script.prove_bare(&follower, view);
                        newest = newest.max(Some(view));
                    }
                    Step::ProveWeaker(view) => {
                        harness.script.prove_certified(&follower, &weaker[view]);
                    }
                    Step::Settle(ms) => harness.settle(Duration::from_millis(ms)).await,
                    Step::Restart => {
                        let delivered = harness.applications[1].delivered();
                        seen.extend(delivered.clone());
                        runs.push((delivered, harness.applications[1].boundaries()));
                        harness.applications[1].clear();
                        harness.crash(1).await;
                        harness.start(1).await;
                        if let Some(view) = newest {
                            harness.script.prove_bare(&harness.mailbox(1), view);
                        }
                    }
                    Step::Prune(index) => {
                        if let Some((at, _)) =
                            follower.floor_at(OutputIndex::new(index)).await.unwrap()
                        {
                            follower.prune(at).await.unwrap();
                        }
                    }
                }
            }

            // The newest proof alone lets the follower finish.
            harness.script.prove_bare(&harness.mailbox(1), VIEWS - 1);
            harness
                .wait_progress(1, |progress| progress.acknowledged.get() == total)
                .await;
            harness.settle(Duration::from_millis(50)).await;
            let delivered = harness.applications[1].delivered();
            seen.extend(delivered.clone());
            runs.push((delivered, harness.applications[1].boundaries()));

            // Every boundary ever delivered is one of the holder's, right after the block at its
            // index, and every one of the holder's is delivered at least once.
            let reference = closes(&harness, 0..VIEWS);
            assert_eq!(
                harness.applications[0].boundaries(),
                reference,
                "seed {seed}: the holder must close every record at its tips"
            );
            let mut closed = Vec::new();
            for (delivered, boundaries) in &runs {
                for boundary in boundaries {
                    assert!(
                        reference.iter().any(|expected| {
                            (expected.through, expected.record)
                                == (boundary.through, boundary.record)
                        }),
                        "seed {seed}: boundary must be one of the holder's: {boundary:?}"
                    );
                    if boundary.after > 0 {
                        assert_eq!(
                            delivered[boundary.after - 1].index,
                            boundary.through,
                            "seed {seed}: boundary must follow the block at its index: {boundary:?}"
                        );
                    }
                    if let Some(next) = delivered.get(boundary.after) {
                        assert!(
                            next.index > boundary.through,
                            "seed {seed}: boundary must precede later blocks: {boundary:?}"
                        );
                    }
                    closed.push(boundary.record);
                }
            }
            for expected in &reference {
                assert!(
                    closed.contains(&expected.record),
                    "seed {seed}: every holder boundary must be delivered: {expected:?}"
                );
            }

            // Every update ever delivered names the canonical block at its index, and every index
            // is delivered at least once.
            for update in &seen {
                let index = update.index.get() as usize;
                assert_eq!(
                    update.block.reference(),
                    expected[index - 1].reference(),
                    "seed {seed}: index {index} must name its canonical block"
                );
            }
            let mut indices = seen
                .iter()
                .map(|update| update.index.get())
                .collect::<Vec<_>>();
            indices.sort_unstable();
            indices.dedup();
            assert_eq!(
                indices,
                (1..=total).collect::<Vec<_>>(),
                "seed {seed}: every index must be delivered"
            );

            // Every floor the follower serves ends where a view's or a weaker proof's order ends.
            // When the stream emitted anything, the newest floor is its end.
            let mut ends = Vec::new();
            let mut end = 0u64;
            for (view, counts) in counts.iter().enumerate() {
                let weaker = counts.iter().map(|count| count.min(&1)).sum::<usize>() as u64;
                ends.push(end + weaker);
                end += harness.script.views[view].ordered().len() as u64;
                ends.push(end);
            }
            let follower = harness.mailbox(1);
            for index in 0..=total {
                if let Some((at, _)) = follower.floor_at(OutputIndex::new(index)).await.unwrap() {
                    assert!(
                        at.get() <= index && ends.contains(&at.get()),
                        "seed {seed}: every served floor must end a proof's order"
                    );
                }
            }
            if total > 0 {
                assert_eq!(
                    wait_floor(&mut harness, &follower, total).await,
                    total,
                    "seed {seed}: the newest floor must end the stream"
                );
            }
        });
    }
}

#[test]
fn a_subscription_is_satisfied_by_the_broadcast_buffer() {
    runner(12).start(|context| async move {
        let mut harness = Harness::new(context, 12, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([1, 0]);
        let block = harness.script.views[0].blocks[0][0].clone();
        let subscriber = harness.mailbox(1);
        let subscription = {
            let subscriber = subscriber.clone();
            let reference = block.reference();
            harness
                .context
                .child("subscriber")
                .spawn(move |_| async move { subscriber.subscribe_block(reference).await })
        };

        // A peer broadcasts the block, and the subscriber never asks peers for it.
        harness.settle(Duration::from_millis(50)).await;
        harness.broadcast(0, &block);
        let received = subscription.await.unwrap().unwrap();
        assert_eq!(received, block);

        // The block is held durably.
        assert_eq!(
            subscriber.get_block(block.reference()).await.unwrap(),
            Some(block)
        );
    });
}

#[test]
fn a_relabelled_copy_in_the_buffer_answers_the_order_and_subscriptions() {
    runner(1).start(|context| async move {
        let mut harness = Harness::new(context, 6, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        let native = harness.script.certify([2, 0]).blocks[0].clone();
        let epoch = native[0].header().epoch();
        let label = |block: &TestBlock, epoch, chain| {
            let header = block.header().carry(epoch, ChainId::new(chain)).unwrap();
            Arc::new(TransactionBlock::new(header, block.body().clone()).unwrap())
        };

        // An earlier epoch's producer broadcast its own copy of a block this epoch carries.
        let parent = native[0].header().parent();
        let body = TestBody(77);
        let header = TransactionBlockHeader::new(
            epoch.previous().unwrap(),
            ChainId::new(1),
            Height::new(1),
            parent,
            body.digest(),
        );
        let original = Arc::new(TransactionBlock::new(header.unwrap(), body).unwrap());
        let carried = label(&original, epoch, 0);
        let misplaced = label(&original, epoch, 1);

        // The buffer keeps the first copy of a digest, so the honest copies arrive too late.
        for (copy, honest) in [
            (label(&native[0], epoch.next(), 0), &native[0]),
            (label(&native[1], epoch.next(), 1), &native[1]),
            (original, &carried),
        ] {
            assert_eq!(copy.reference().digest(), honest.reference().digest());
            harness.broadcast(0, &copy);
            harness.broadcast(0, honest);
        }
        harness.settle(Duration::from_millis(50)).await;

        // No peer holds these blocks, so only the buffered copies can answer.
        // A producer can also name a carried block on a chain that is not its own.
        let follower = harness.mailbox(1);
        for copy in [misplaced, Arc::clone(&carried)] {
            let found = follower.subscribe_block(copy.reference()).await.unwrap();
            assert_eq!(found, copy);
            follower.put_block(copy).await.unwrap();
        }
        let found = follower.subscribe_block(native[0].reference()).await;
        assert_eq!(found.unwrap(), native[0]);
        harness.script.prove(&follower, 0);
        let delivered = harness.wait_delivered(1, 2).await;
        for (delivered, block) in delivered.iter().zip(&native) {
            assert_eq!(delivered.block, *block);
        }
    });
}

#[test]
fn a_corrupting_peer_is_blocked_and_never_changes_the_stream() {
    runner(13).start(|context| async move {
        let mut harness = Harness::new(context, 13, 3).await;
        harness.corrupt(1);
        for index in 0..3 {
            harness.start(index).await;
        }
        for counts in [[2, 1], [1, 3], [2, 2]] {
            harness.script.certify(counts);
        }
        let expected = harness.script.ordered();
        for holder in 0..2 {
            let mailbox = harness.mailbox(holder);
            for view in 0..3 {
                harness.script.stage(&mailbox, view).await;
                harness.script.prove(&mailbox, view);
            }
            harness.wait_delivered(holder, expected.len()).await;
        }

        // The follower holds only the last proof. While the honest server is down, only the
        // corrupting server answers its history and body requests.
        harness.crash(0).await;
        harness.script.prove_bare(&harness.mailbox(2), 2);
        let corrupting = (harness.identity(2), harness.identity(1));
        let mut blocked = Vec::new();
        for _ in 0..400 {
            blocked = harness.blocked().await;
            if blocked.contains(&corrupting) {
                break;
            }
            harness.settle(Duration::from_millis(5)).await;
        }
        assert!(
            blocked.contains(&corrupting),
            "the corrupting server must be blocked: {blocked:?}"
        );
        assert!(
            harness.applications[2].delivered().is_empty(),
            "the follower must deliver nothing from a corrupting server"
        );

        // Once the honest server is back, the follower delivers exactly the proven stream.
        harness.start(0).await;
        let delivered = harness.wait_delivered(2, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        harness.settle(Duration::from_millis(100)).await;
        assert_eq!(harness.applications[2].delivered().len(), expected.len());
        let blocked = harness.blocked().await;
        assert!(
            !blocked.iter().any(|(_, peer)| *peer == harness.identity(0)),
            "the honest server must never be blocked: {blocked:?}"
        );
    });
}

#[test]
fn a_full_fetch_budget_defers_requests_instead_of_losing_them() {
    runner(17).start(|context| async move {
        let mut harness = Harness::new(context, 17, 2).await;

        // Responses of one block, and one response in flight at a time, so every other request
        // waits for the budget.
        let one = std::num::NonZeroUsize::new(harness.limits.max_block_bytes.get() + 9).unwrap();
        harness.limits.max_response_bytes = one;
        harness.limits.max_fetch_bytes = one;
        harness.start(0).await;
        harness.start(1).await;
        for counts in [[3, 2], [2, 3], [1, 2], [2, 1]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&holder, view).await;
        }
        let follower = harness.mailbox(1);
        for view in 0..4 {
            harness.script.prove(&follower, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
    });
}

#[test]
fn a_pending_subscription_never_blocks_fetching_a_proven_block() {
    runner(18).start(|context| async move {
        let mut harness = Harness::new(context, 18, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        harness.script.certify([2, 1]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;

        // The follower subscribes to the chain's tip, and no broadcast will bring it. The tip's
        // position resolves by reference alone, so only its own fetch brings it.
        let follower = harness.mailbox(1);
        let wanted = harness.script.views[0].blocks[0][1].reference();
        let subscription = {
            let follower = follower.clone();
            harness
                .context
                .child("subscription")
                .spawn(move |_| async move { follower.subscribe_block(wanted).await })
        };
        harness.settle(Duration::from_millis(20)).await;

        // Once a proof needs the block, the follower fetches it from the holder.
        harness.script.prove(&follower, 0);
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        let block = subscription.await.unwrap().unwrap();
        assert_eq!(block.reference(), wanted);
    });
}

/// Returns the chain and height of every delivered block.
fn coordinates(delivered: &[Delivered]) -> Vec<(u32, u64)> {
    delivered
        .iter()
        .map(|update| {
            let block = update.block.reference();
            (block.chain().get(), block.height().get())
        })
        .collect()
}

#[test]
fn payment_chains_are_delivered_first_in_every_sweep() {
    runner(21).start(|context| async move {
        let mut harness = Harness::with_payments(context, 21, 1).await;
        harness.start(0).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 3]);
        let mailbox = harness.mailbox(0);
        for view in 0..2 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));

        // Chain 1 is the payment chain, so each sweep places all of its blocks before chain 0's.
        assert_eq!(
            coordinates(&delivered),
            vec![(1, 1), (0, 1), (0, 2), (1, 2), (1, 3), (1, 4), (0, 3)]
        );
    });
}

#[test]
fn a_floor_after_a_payment_pass_installs_only_where_payments_are_ordered_first() {
    runner(22).start(|context| async move {
        let mut harness = Harness::with_payments(context, 22, 3).await;
        harness.start(0).await;
        harness.script.certify([3, 3]);
        harness.script.certify([1, 1]);
        let holder = harness.mailbox(0);
        harness.script.stage(&holder, 0).await;

        // Chain 0 finalizes one block of the three it proposed, and the payment chain's anchor
        // jumped three heights. The sweep places all three payment blocks, then halts at chain
        // 0's second offset.
        let weak = harness.script.weaker(0, [1, 0]);
        harness.script.prove_certified(&holder, &weak);
        let delivered = harness.wait_delivered(0, 4).await;
        assert_eq!(
            coordinates(&delivered),
            vec![(1, 1), (1, 2), (1, 3), (0, 1)]
        );
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 4)
            .await;
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(4)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), 4);
        assert_eq!(
            floor
                .emitted()
                .iter()
                .map(|block| block.height().get())
                .collect::<Vec<_>>(),
            vec![1, 3]
        );

        // A node ordering without the payment chains ends the certificate's sweep elsewhere.
        harness.order_without_payments(2);
        harness.start(2).await;
        assert!(matches!(
            harness.mailbox(2).install_floor(floor.clone()).await,
            Err(Error::Rejected(reason))
                if reason == "the boundary is not where the certificate's sweep ends"
        ));

        // A node ordering them first installs it and delivers only what follows.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor).await.unwrap();
        harness.script.stage(&holder, 1).await;
        for view in 0..2 {
            harness.script.prove(&holder, view);
            harness.script.prove(&follower, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(1, expected.len() - 4).await;
        assert_eq!(stream(&delivered), numbered(5, &expected[4..]));
        assert_eq!(
            coordinates(&delivered),
            vec![(0, 2), (0, 3), (1, 4), (0, 4)]
        );
    });
}

/// Returns where the record of each view in `views` closes, as the holder delivers it.
fn closes(harness: &Harness, views: std::ops::Range<usize>) -> Vec<Closed> {
    views
        .map(|view| {
            let through = harness.script.tips[view]
                .iter()
                .map(|tip| tip.height().get())
                .sum::<u64>();
            Closed {
                through: OutputIndex::new(through),
                record: harness.script.views[view]
                    .history
                    .commitment::<commonware_cryptography::Sha256>(),
                after: through as usize,
            }
        })
        .collect()
}

#[test]
fn every_record_closes_at_its_tips_even_when_it_places_nothing() {
    runner(31).start(|context| async move {
        let mut harness = Harness::new(context, 31, 1).await;
        harness.start(0).await;
        for counts in [[2, 1], [0, 0], [1, 2], [0, 0]] {
            harness.script.certify(counts);
        }
        let mailbox = harness.mailbox(0);
        for view in 0..4 {
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        let expected = harness.script.ordered();
        let delivered = harness.wait_delivered(0, expected.len()).await;
        assert_eq!(stream(&delivered), numbered(1, &expected));
        harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;
        harness.settle(Duration::from_millis(50)).await;

        // Every view's record closes once, in order, where its tips end. The empty views'
        // records share the index of the record before them.
        let boundaries = harness.applications[0].boundaries();
        assert_eq!(boundaries, closes(&harness, 0..4));
        assert_eq!(boundaries[1].through, boundaries[2].through);
        assert_eq!(boundaries[3].through, OutputIndex::new(6));
    });
}

#[test]
fn a_boundary_owed_at_a_crash_is_delivered_again() {
    runner(32).start(|context| async move {
        let mut harness = Harness::new(context, 32, 1).await;
        harness.applications[0].hold_boundaries(true);
        harness.start(0).await;
        harness.script.certify([1, 0]);
        harness.script.certify([1, 0]);
        let mailbox = harness.mailbox(0);
        harness.script.stage(&mailbox, 0).await;
        harness.script.stage(&mailbox, 1).await;

        // Only the second view is proven, so its record's opening places the first view's
        // block before the record closes.
        let mut reporter = mailbox.clone();
        assert_eq!(
            crate::Reporter::report(&mut reporter, harness.script.views[0].accepted()),
            commonware_actor::Feedback::Ok
        );
        harness.script.prove(&mailbox, 1);
        harness.wait_delivered(0, 2).await;
        for _ in 0..400 {
            if harness.applications[0].boundaries().len() == 2 {
                break;
            }
            harness.settle(Duration::from_millis(5)).await;
        }
        assert_eq!(harness.applications[0].boundaries(), closes(&harness, 0..2));

        // Acknowledge the first boundary and the block after it, but not the second boundary.
        assert!(harness.applications[0].release_boundary());
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(1))
            .await;
        harness.settle(Duration::from_millis(50)).await;
        harness.crash(0).await;
        harness.applications[0].clear();
        harness.applications[0].hold_boundaries(false);

        // The owed boundary comes first, then the rest of the stream.
        harness.start(0).await;
        let delivered = harness.wait_delivered(0, 1).await;
        assert_eq!(
            stream(&delivered),
            numbered(2, &harness.script.ordered()[1..])
        );
        let mut owed = closes(&harness, 1..2);
        owed[0].after = 0;
        assert_eq!(harness.applications[0].boundaries(), owed);
    });
}

#[test]
fn a_floor_resumes_boundaries_after_the_records_it_covers() {
    runner(33).start(|context| async move {
        let mut harness = Harness::new(context, 33, 2).await;
        harness.start(0).await;
        for counts in [[2, 1], [0, 0], [1, 2]] {
            harness.script.certify(counts);
        }
        let holder = harness.mailbox(0);
        let first = harness.script.views[0].ordered().len() as u64;
        harness.script.stage(&holder, 0).await;
        harness.script.prove(&holder, 0);
        let (index, floor) = loop {
            if let Some(found) = holder.floor_at(OutputIndex::new(first)).await.unwrap() {
                break found;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        assert_eq!(index.get(), first);

        for view in 1..3 {
            harness.script.stage(&holder, view).await;
            harness.script.prove(&holder, view);
        }
        let expected = harness.script.ordered();
        harness.wait_delivered(0, expected.len()).await;
        harness
            .wait_progress(0, |progress| {
                progress.acknowledged.get() == expected.len() as u64
            })
            .await;

        // The floor covers the first view's record. The follower reports every later record's
        // boundary at the same index as the holder.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        follower.install_floor(floor).await.unwrap();
        for view in 1..3 {
            harness.script.prove(&follower, view);
        }
        harness
            .wait_delivered(1, expected.len() - first as usize)
            .await;
        harness.settle(Duration::from_millis(50)).await;
        let held = harness.applications[0].boundaries();
        assert_eq!(held, closes(&harness, 0..3));
        let resumed = harness.applications[1].boundaries();
        let mut later = held[1..].to_vec();
        for closed in &mut later {
            closed.after -= first as usize;
        }
        assert_eq!(resumed, later);
    });
}

#[test]
fn payment_stream_matches_across_nodes_and_rejects_changed_order_on_restart() {
    runner(394).start(|context| async move {
        let mut harness = Harness::with_payments(context, 394, 2).await;
        harness.script.certify([2, 1]);
        harness.script.certify([1, 2]);
        let expected = numbered(1, &harness.script.ordered());
        for index in 0..2 {
            harness.start(index).await;
            let mailbox = harness.mailbox(index);
            for view in 0..2 {
                harness.script.stage(&mailbox, view).await;
                harness.script.prove(&mailbox, view);
            }
            let delivered = harness.wait_delivered(index, expected.len()).await;
            assert_eq!(stream(&delivered), expected);
            harness
                .wait_progress(index, |p| p.acknowledged.get() == expected.len() as u64)
                .await;
        }

        // A node restarted with a different chain order refuses to open its stores.
        harness.crash(1).await;
        harness.order_without_payments(1);
        assert!(matches!(
            harness.try_start(1).await,
            Err(crate::multimmit::marshal::OpenError::Ordering)
        ));
    });
}
