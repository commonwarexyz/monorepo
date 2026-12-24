//! Marshal's public queue and its owner under load.

use super::harness::*;
use crate::{
    Epochable as _, Relay as _, Reporter as _, Viewable as _,
    multimmit::{
        actors::util::Completion,
        marshal::{
            self, Bridge, Config, ConfigError, Error, Key, Limits, Mailbox, OpenError, OutputIndex,
            config::MIN_BACKLOG_RECORDS,
            input::{Feed, LANE_PROOFS, Message},
            ledger::order,
            store::proofs::LEADER_LQCS,
            wire,
        },
        types::{
            Activity, Artifact, BlockRef, ChainId, Context as BlockContext, Lqc, LqcProof,
            TipRecord, TransactionBlock, genesis_history,
        },
    },
    types::{Height, View},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{Encode as _, EncodeSize as _};
use commonware_cryptography::{Digest as _, Sha256};
use commonware_resolver::{Consumer as _, Delivery, Outcome, p2p::Producer as _};
use commonware_runtime::{
    Clock as _, Metrics as _, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{PendingSyncs, drive_pending_syncs, next_pending_sync, release_pending_syncs},
    telemetry::metrics::metric_sum,
};
use commonware_utils::{NZU16, NZU64, NZUsize, channel::mpsc, probability, vec::NonEmptyVec};
use futures::FutureExt as _;
use std::{
    num::NonZeroU16,
    sync::{
        Arc, Weak,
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
            harness
                .mailbox(0)
                .stage_block(Arc::clone(&block), None)
                .await,
            Err(Error::Rejected(_))
        ));

        // At the limit, a block and its duplicate both reach custody.
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_staged_bytes = NZUsize!(size);
        harness.start(1).await;
        let mailbox = harness.mailbox(1);
        let first = mailbox.stage_block(Arc::clone(&block), None).await.unwrap();
        let duplicate = mailbox.stage_block(block, None).await.unwrap();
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
        harness.limits.max_fetch_bytes = NZUsize!(size);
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

#[rstest::rstest]
fn acknowledged_custody_survives_any_held_sync(#[values(0, 1, 2)] held: usize) {
    let (acknowledged, checkpoint) = runner(6).start_and_recover(|context| async move {
        let mut harness = Harness::new(context, 6, 1).await;
        let syncs = PendingSyncs::default();
        harness.syncs = syncs.clone();
        drive_pending_syncs(&syncs, harness.start(0)).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        let mailbox = harness.mailbox(0);
        let mut custody = Vec::new();

        // The first cut opens the stream's segment, so it syncs the index, the values and the
        // manifest that names them. One of those syncs never completes.
        let first = mailbox
            .stage_block(Arc::clone(&blocks[0]), None)
            .await
            .unwrap();
        custody.push(Box::pin(first.wait()));
        harness.settle(Duration::from_millis(20)).await;
        assert_eq!(syncs.lock().len(), 3);
        let _stalled = syncs.lock().remove(held);
        release_pending_syncs(&syncs);

        // Every sync of the next cut completes.
        let second = mailbox
            .stage_block(Arc::clone(&blocks[1]), None)
            .await
            .unwrap();
        custody.push(Box::pin(second.wait()));
        for _ in 0..20 {
            harness.settle(Duration::from_millis(5)).await;
            release_pending_syncs(&syncs);
        }
        custody
            .into_iter()
            .map(|custody| matches!(custody.now_or_never(), Some(Ok(()))))
            .collect::<Vec<_>>()
    });

    // After a crash, every block whose custody was acknowledged is held.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let mut harness = Harness::new(context, 6, 1).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        harness.start(0).await;
        for (block, acknowledged) in blocks.iter().zip(acknowledged) {
            let found = harness.mailbox(0).get_block(block.reference()).await;
            assert!(found.unwrap().is_some() || !acknowledged);
        }
    });
}

/// A record that connects acknowledged history to its proof must outlive a crash before anything it
/// connects is acknowledged.
#[test]
fn a_crash_never_disconnects_acknowledged_history() {
    let script = |harness: &mut Harness| {
        for _ in 0..3 {
            harness.script.certify([0, 0]);
        }
        harness.limits.proofs_per_segment = NZU64!(3);
    };
    let ((), checkpoint) = runner(7).start_and_recover(|context| async move {
        let mut harness = Harness::new(context, 7, 1).await;
        let syncs = PendingSyncs::default();
        harness.syncs = syncs.clone();
        script(&mut harness);
        drive_pending_syncs(&syncs, harness.start(0)).await;
        let settle = async || {
            for _ in 0..20 {
                harness.settle(Duration::from_millis(5)).await;
                release_pending_syncs(&syncs);
            }
        };

        // The first and the third record are durable with the proof of the third.
        let mut mailbox = harness.mailbox(0);
        let _ = mailbox.report(harness.script.views[0].accepted());
        harness.script.prove(&mailbox, 2);
        settle().await;

        // A peer fills the gap, but the cut that names the new segment never completes.
        let gap = &harness.script.views[1].history;
        let key = harness.walk(gap.commitment::<Sha256>());
        let records = wire::encode(&wire::Records::Records(vec![Arc::clone(gap)]));
        let verdict = harness.supply(0, key, records).await.unwrap();
        assert!(matches!(verdict, Outcome::Resolved(_)));
        harness.settle(Duration::from_millis(20)).await;
        let _stalled = std::mem::take(&mut *syncs.lock());
        settle().await;
    });

    // Marshal opens again and delivers every record.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let mut harness = Harness::new(context, 7, 1).await;
        script(&mut harness);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..3 {
            harness.script.prove(&mailbox, view);
        }
        harness.settle(Duration::from_millis(100)).await;
        assert_eq!(harness.applications[0].boundaries().len(), 3);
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
fn a_full_hot_cache_answers_a_subscription_with_one_read() {
    runner(64).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 64, 1).await;
        let first = harness.script.certify([2, 0]).blocks[0].clone();
        let later = Arc::clone(&harness.script.certify([1, 0]).blocks[0][0]);

        // One acknowledgement is held, so the next block stays pinned in a cache of one.
        let size = first[1].encode_size();
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_hot_bytes = NZUsize!(size);
        harness.limits.max_pending_acks = NZUsize!(1);
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        mailbox.put_block(Arc::clone(&later)).await.unwrap();
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        harness.wait_delivered(0, 1).await;
        harness.settle(Duration::from_millis(100)).await;

        let turns = counter(&context, "ledger_turns_total");
        let mut subscription = Box::pin(mailbox.subscribe_block(later.reference()));
        assert!(futures::poll!(&mut subscription).is_pending());
        harness.settle(Duration::from_millis(100)).await;
        assert_eq!(subscription.now_or_never().unwrap().unwrap(), later);
        assert!(counter(&context, "ledger_turns_total") - turns < 5);
    });
}

#[test]
fn a_backlog_read_from_disk_does_not_hold_up_a_subscription() {
    const BACKLOG: usize = 40;

    runner(65).start(|context| async move {
        let mut harness = Harness::with_payments(context, 65, 1).await;
        let backlog = harness.script.certify([0, BACKLOG]).blocks[1].clone();
        let later = Arc::clone(&harness.script.certify([1, 0]).blocks[0][0]);
        let size = backlog[BACKLOG - 1].encode_size();
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_hot_bytes = NZUsize!(size);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        mailbox.put_block(Arc::clone(&later)).await.unwrap();
        harness.script.stage(&mailbox, 0).await;

        // The cache holds one body, so delivery reads every block of the backlog.
        harness.script.prove(&mailbox, 0);
        harness.wait_delivered(0, 1).await;
        let found = mailbox.subscribe_block(later.reference()).await.unwrap();
        assert_eq!(found, later);
        assert!(harness.applications[0].delivered().len() < BACKLOG);
        harness.wait_delivered(0, BACKLOG).await;
    });
}

#[test]
fn the_relay_publishes_what_custody_holds() {
    const BLOCKS: usize = 48;

    runner(68).start(|context| async move {
        let mut harness = Harness::with_payments(context, 68, 2).await;
        harness.limits.max_block_bytes = NZUsize!(128);
        harness.limits.max_hot_bytes = NZUsize!(1024);
        let blocks = harness.script.certify([0, BLOCKS]).blocks[1].clone();
        harness.start(0).await;
        harness.start(1).await;
        harness.script.stage(&harness.mailbox(0), 0).await;

        // Memory holds no more than the hot cache, however many blocks await publication. The
        // script and this test hold one reference each.
        let held = blocks.iter().filter(|block| Arc::strong_count(block) > 2);
        assert!(held.map(|block| block.encode_size()).sum::<usize>() <= 1024);

        // Before and after a restart, consensus can publish any of them.
        for restart in [false, true] {
            if restart {
                harness.crash(0).await;
                harness.crash(1).await;
                harness.start(0).await;
                harness.start(1).await;
            }
            let publisher = harness.nodes[0].as_ref().unwrap();
            let peer = harness.nodes[1].as_ref().unwrap();
            let mut relay = publisher.relay.clone();
            assert_eq!(relay.broadcast(D::EMPTY, ()), Feedback::Ok);
            for block in [&blocks[0], &blocks[BLOCKS - 1], &blocks[7]] {
                let digest = block.reference().digest();
                assert!(peer.buffer.get(digest).await.is_none());
                assert_eq!(relay.broadcast(digest, ()), Feedback::Ok);
                harness.settle(Duration::from_millis(50)).await;
                let received = peer.buffer.get(digest).await.unwrap();
                assert_eq!(received.inner(), block.as_ref());
            }
        }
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
            let mut harness = Harness::with_payments(context, 62, 2).await;
            let mut blocks = harness.script.certify([0, 256]).blocks[1].clone();
            blocks.reverse();
            let mut history = vec![Arc::clone(&harness.script.views[0].history)];
            history.extend((1..256).map(|_| harness.script.extend()));
            let last = harness.script.certify([0, 0]).clone();
            history.push(Arc::clone(&last.history));
            history.reverse();
            let len = NonZeroU16::new(256).unwrap();
            let key = if records {
                Key::Records {
                    before: history[0].commitment::<Sha256>(),
                    len,
                }
            } else {
                Key::Blocks {
                    head: blocks[0].reference(),
                    len,
                }
            };
            let prefix = |count| {
                if records {
                    wire::encode(&wire::Records::Records(history[..count].to_vec()))
                } else {
                    wire::encode_blocks::<Sha256, TestBody>(&blocks[..count])
                }
            };

            // A budget that fits 200 items serves them, and one a byte smaller serves one less.
            let full = prefix(200);
            for (index, count) in [(0, 200), (1, 199)] {
                let budget = full.len() - index;
                harness.limits.max_block_bytes = NZUsize!(1024);
                harness.limits.max_response_bytes = NZUsize!(budget);
                harness.limits.blocks_per_segment = NZU64!(1024);
                harness.limits.proofs_per_segment = NZU64!(1024);
                harness.start(index).await;
                let mut mailbox = harness.mailbox(index);
                for record in &history {
                    let _ = mailbox.report(accepted(View::new(1), record));
                }
                let _ = mailbox.report(last.proven(harness.script.codec()));
                harness.script.stage(&mailbox, 0).await;
                harness.settle(Duration::from_millis(100)).await;
                let mut bridge = harness.nodes[index].as_ref().unwrap().bridge.clone();
                let encoded = bridge.produce(key).await.unwrap();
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

#[test]
fn a_response_limit_must_fit_one_proof() {
    runner(66).start(|context| async move {
        let mut harness = Harness::new(context, 66, 1).await;
        let proof = harness.script.codec().max_proof_bytes::<S, D>().unwrap();
        harness.limits.max_block_bytes = NZUsize!(1024);
        harness.limits.max_response_bytes = NZUsize!(proof.get() - 1);
        assert!(matches!(
            harness.try_start(0).await,
            Err(OpenError::Config(ConfigError::ResponseTooSmall))
        ));
        harness.limits.max_response_bytes = proof;
        harness.start(0).await;
    });
}

#[test]
fn a_node_refuses_a_bad_config_and_stores_of_another_epoch_or_layout() {
    runner(67).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 67, 1).await;
        harness.start(0).await;
        let buffer = harness.nodes[0].as_ref().unwrap().buffer.clone();
        let other = Script::new(68);
        let open = |label, script: &Script, prefix: &str, limits| {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(1));
            let config = Config::<D, ()>::new(&script.committee.config, prefix.into(), cache, ());
            let config = config.with_limits(limits);
            let context = context.child(label);
            let opened = marshal::open::<_, Sha256, S, _, _>(context, config, buffer.clone());
            async move { opened.await.err() }
        };
        let limits = harness.limits;
        let small = NZUsize!(limits.max_block_bytes.get() - 1);
        let [mut staging, mut fetch, mut segments] = [limits; 3];
        staging.max_staged_bytes = small;
        fetch.max_fetch_bytes = small;
        segments.blocks_per_segment = NZU64!(16);
        for (prefix, limits, expected) in [
            ("", limits, ConfigError::InvalidPartitionPrefix),
            ("a/b", limits, ConfigError::InvalidPartitionPrefix),
            ("shared", staging, ConfigError::StagingTooSmall),
            ("shared", fetch, ConfigError::FetchTooSmall),
        ] {
            let error = open("config", &harness.script, prefix, limits).await;
            assert!(matches!(error, Some(OpenError::Config(error)) if error == expected));
        }

        // The first open binds the partitions to its epoch and segment size.
        let script = &harness.script;
        assert!(open("first", script, "shared", limits).await.is_none());
        assert!(matches!(
            open("epoch", &other, "shared", limits).await,
            Some(OpenError::Epoch)
        ));
        assert!(matches!(
            open("layout", script, "shared", segments).await,
            Some(OpenError::Storage(_))
        ));
        assert!(open("again", script, "shared", limits).await.is_none());
    });
}

/// Nodes choose their own limits, so neither side may judge the other by its own.
#[rstest::rstest]
fn nodes_with_different_limits_fetch_from_each_other(
    #[values(0, 1, 2)] slack: usize,
    #[values(false, true)] small_server: bool,
) {
    runner(65).start(|context| async move {
        let mut harness = Harness::with_payments(context.child("harness"), 65, 2).await;
        harness.limits.blocks_per_segment = NZU64!(1024);
        harness.limits.proofs_per_segment = NZU64!(1024);
        let large = harness.limits;

        // The follower knows only the newest proof. It walks a long empty history, then fetches a
        // long range.
        let blocks = harness.script.certify([0, 400]).blocks[1].clone();
        let mut history = vec![Arc::clone(&harness.script.views[0].history)];
        history.extend((0..200).map(|_| harness.script.extend()));
        let last = harness.script.certify([0, 0]).clone();
        history.push(Arc::clone(&last.history));

        // The small limits leave a full range too little, or just enough, room for its count.
        let size = blocks.last().unwrap().encode_size();
        let mut small = large;
        small.max_block_bytes = NZUsize!(size);
        small.max_response_bytes = NZUsize!(200 * size + slack);
        let limits = if small_server {
            [small, large]
        } else {
            [large, small]
        };
        for (node, limits) in limits.into_iter().enumerate() {
            harness.limits = limits;
            harness.limits.max_block_bytes = NZUsize!(size);
            harness.start(node).await;
        }
        let codec = harness.script.codec();
        harness.script.stage(&harness.mailbox(0), 0).await;
        for record in &history {
            let _ = harness.mailbox(0).report(accepted(View::new(1), record));
        }
        let _ = harness.mailbox(0).report(last.proven(codec));
        harness.wait_delivered(0, 400).await;
        let _ = harness.mailbox(1).report(last.proven(codec));
        let delivered = harness.wait_delivered(1, 400).await;
        assert_eq!(stream(&delivered), numbered(1, &blocks));
        assert!(harness.blocked().await.is_empty());
        assert_eq!(counter(&context, "ledger_invalid_responses_total"), 0);
    });
}

/// Returns node 0 of `harness` reopened over `blocks`, each in a closed segment of its own, with
/// one serving slot.
#[cfg(test)]
async fn reopened_over(harness: &mut Harness, blocks: &[Arc<TestBlock>]) {
    harness.limits.blocks_per_segment = NZU64!(1);
    harness.limits.max_serving = NZUsize!(1);
    harness.start(0).await;
    for block in blocks {
        let mailbox = harness.mailbox(0);
        mailbox.put_block(Arc::clone(block)).await.unwrap();
    }
    harness.crash(0).await;
    harness.start(0).await;
}

#[test]
fn every_open_wakes_its_requests_and_counts_until_it_ends() {
    runner(68).start(|context| async move {
        let mut harness = Harness::new(context, 68, 1).await;
        let blocks = harness.script.certify([4, 0]).blocks[0].clone();
        reopened_over(&mut harness, &blocks).await;
        let node = harness.nodes[0].as_ref().unwrap();
        let mut bridge = node.bridge.clone();
        let mut request = |block: &TestBlock| {
            bridge.produce(Key::Blocks {
                head: block.reference(),
                len: NonZeroU16::MIN,
            })
        };
        let served = |block| wire::encode_blocks::<Sha256, TestBody>(std::slice::from_ref(block));

        // A peer asks for a block whose segment a local read is opening. Nothing else happens.
        let gate = node.opens.arm();
        let reader = node.mailbox.clone();
        let mut local = Box::pin(reader.get_block(blocks[0].reference()));
        assert!(futures::poll!(&mut local).is_pending());
        gate.blocked.await.unwrap();
        let joined = request(&blocks[0]);
        harness.settle(Duration::from_millis(10)).await;
        gate.release.send(()).unwrap();
        assert_eq!(joined.await.unwrap(), served(&blocks[0]));
        assert!(local.await.unwrap().is_some());

        // A request that left keeps its open charged, so the next one waits its turn.
        let first = node.opens.arm();
        let mut second = node.opens.arm();
        let left = request(&blocks[1]);
        first.blocked.await.unwrap();
        drop(left);
        let waiting = request(&blocks[2]);
        harness.settle(Duration::from_millis(10)).await;
        assert!(second.blocked.try_recv().is_err());
        first.release.send(()).unwrap();
        second.blocked.await.unwrap();
        second.release.send(()).unwrap();
        assert_eq!(waiting.await.unwrap(), served(&blocks[2]));
    });
}

#[test]
fn only_a_parked_request_opens_a_segment() {
    runner(67).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 67, 1).await;
        let blocks = harness.script.certify([4, 0]).blocks[0].clone();
        reopened_over(&mut harness, &blocks[..3]).await;
        harness
            .mailbox(0)
            .put_block(Arc::clone(&blocks[3]))
            .await
            .unwrap();

        // Three requests each need another closed segment, and only one may wait.
        let node = harness.nodes[0].as_ref().unwrap();
        let mut gates = [node.opens.arm(), node.opens.arm(), node.opens.arm()];
        let mut bridge = node.bridge.clone();
        let mut request = |block: &TestBlock| {
            bridge.produce(Key::Blocks {
                head: block.reference(),
                len: NonZeroU16::new(4).unwrap(),
            })
        };
        let mut replies = blocks[..3]
            .iter()
            .map(|block| request(block))
            .collect::<Vec<_>>();
        harness.settle(Duration::from_millis(10)).await;
        let mut started = gates.iter_mut().map(|gate| gate.blocked.try_recv().is_ok());
        assert_eq!(
            [(); 3].map(|()| started.next().unwrap()),
            [true, false, false]
        );
        assert_eq!(counter(&context, "ledger_serve_dropped_total"), 2);

        // A block in memory is still served, and its range ends before the closed segment.
        let served = request(&blocks[3]).await.unwrap();
        assert_eq!(
            served,
            wire::encode_blocks::<Sha256, TestBody>(&blocks[3..])
        );

        // The parked request is served once its segment opens.
        for gate in gates {
            let _ = gate.release.send(());
        }
        let served = replies.remove(0).await.unwrap();
        assert_eq!(
            served,
            wire::encode_blocks::<Sha256, TestBody>(&blocks[..1])
        );
        for dropped in replies {
            assert!(dropped.await.is_err());
        }
    });
}

#[test]
fn requests_wait_in_the_peer_queue_while_serving_is_full() {
    runner(70).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 70, 1).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        harness.limits.max_serving = NZUsize!(1);
        harness.start(0).await;
        for block in &blocks {
            harness
                .mailbox(0)
                .put_block(Arc::clone(block))
                .await
                .unwrap();
        }

        let node = harness.nodes[0].as_ref().unwrap();
        let mut bridge = node.bridge.clone();
        let mut request = |block: &TestBlock| {
            bridge.produce(Key::Blocks {
                head: block.reference(),
                len: NonZeroU16::MIN,
            })
        };
        let encoded = |block| wire::encode_blocks::<Sha256, TestBody>(std::slice::from_ref(block));

        // Enqueue a burst of competing hot-block requests immediately ahead of another peer's
        // request in the same owner turn, repeatedly. Excess requests wait in the peer queue
        // until serving slots free instead of being dropped immediately.
        for _ in 0..3 {
            let competing = (0..4).map(|_| request(&blocks[0])).collect::<Vec<_>>();
            let trailing = request(&blocks[1]);
            for reply in competing {
                assert_eq!(reply.await.unwrap(), encoded(&blocks[0]));
            }
            assert_eq!(trailing.await.unwrap(), encoded(&blocks[1]));
        }
        assert_eq!(counter(&context, "ledger_serve_dropped_total"), 0);
    });
}

#[test]
fn records_request_for_a_durable_lqc_id_is_not_parked() {
    runner(69).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 69, 1).await;
        let blocks = harness.script.certify([2, 0]).blocks[0].clone();
        reopened_over(&mut harness, &blocks).await;
        let mailbox = harness.mailbox(0);
        harness.script.prove(&mailbox, 0);
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 2)
            .await;

        // With max_serving = 1, asking for Key::Records using a durable L-QC's digest must drop
        // instead of parking forever and blocking cold block opens.
        let lqc_id = harness.script.views[0].lqc.id::<Sha256>();
        let mut bridge = harness.nodes[0].as_ref().unwrap().bridge.clone();
        let bogus = bridge.produce(Key::Records {
            before: lqc_id.get(),
            len: NonZeroU16::MIN,
        });
        assert!(bogus.await.is_err());

        let cold = bridge
            .produce(Key::Blocks {
                head: blocks[0].reference(),
                len: NonZeroU16::MIN,
            })
            .await
            .unwrap();
        assert_eq!(cold, wire::encode_blocks::<Sha256, TestBody>(&blocks[..1]));
    });
}

#[rstest::rstest]
#[case::blocks(|first: &Certified| Key::Blocks {
    head: first.blocks[0][0].reference(),
    len: NonZeroU16::MIN,
})]
#[case::records(|first: &Certified| Key::Records {
    before: first.history.commitment::<Sha256>(),
    len: NonZeroU16::MIN,
})]
#[case::proofs(|first: &Certified| Key::Proofs { after: Some((first.history.commitment::<Sha256>(), 1)) })]
#[case::lqc(|first: &Certified| Key::Lqc { id: first.lqc.id::<Sha256>() })]
fn a_failed_peer_read_panics_and_an_interrupted_one_stops_quietly(
    #[case] key: fn(&Certified) -> Key<D>,
) {
    serve_through_a_fault(key, false);
    let cause = panic_cause(|| serve_through_a_fault(key, true));
    assert!(
        cause.starts_with("marshal failed: storage failed:"),
        "{cause}"
    );
    assert!(cause.contains("injected"), "{cause}");
}

/// Fails or interrupts the read that answers the request `key` names, and waits until marshal
/// stops.
fn serve_through_a_fault(key: fn(&Certified) -> Key<D>, fail: bool) {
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
            result = &mut node.marshal => result.expect("an interrupted serve must stop quietly"),
            _ = context.sleep(Duration::from_secs(1)) => panic!("owner ignored the failed read"),
        }
    });
}

#[test]
fn bridge_holds_every_response_to_one_limit() {
    runner(48).start(|_| async move {
        let mut script = Script::new(48);
        let mut blocks = script.certify([2, 0]).blocks[0].clone();
        blocks.reverse();
        let mut history = vec![Arc::clone(&script.views[0].history)];
        history.insert(0, Arc::clone(&script.certify([0, 0]).history));
        let proof = &script.views[1];
        let len = |len| NonZeroU16::new(len).unwrap();
        let size = blocks[0].encode_size();
        let head = blocks[0].reference();
        let before = history[0].commitment::<Sha256>();
        let ranges = wire::encode_blocks::<Sha256, TestBody>(&blocks);
        let records = wire::encode(&wire::Records::Records(history.clone()));

        // A response passes when it fits the response limit, whatever its key.
        let responses = [
            (Key::Blocks { head, len: len(2) }, ranges.clone()),
            (
                Key::Records {
                    before,
                    len: len(2),
                },
                records.clone(),
            ),
            (
                Key::Proofs { after: None },
                wire::encode(&wire::Proof {
                    lqc: Arc::clone(&proof.lqc),
                    record: Arc::clone(&proof.history),
                }),
            ),
            (
                Key::Lqc {
                    id: proof.lqc.id::<Sha256>(),
                },
                wire::encode(proof.lqc.as_ref()),
            ),
        ];
        let mut cases = Vec::new();
        for (key, bytes) in responses {
            cases.push((key, bytes.clone(), size, bytes.len(), true));
            cases.push((key, bytes.clone(), size, bytes.len() - 1, false));
        }

        // A block over its own limit, and more items than requested, never pass.
        let limit = ranges.len().max(records.len());
        cases.push((
            Key::Blocks { head, len: len(2) },
            ranges.clone(),
            size - 1,
            limit,
            false,
        ));
        cases.push((
            Key::Blocks { head, len: len(1) },
            ranges,
            size,
            limit,
            false,
        ));
        cases.push((
            Key::Records {
                before,
                len: len(1),
            },
            records,
            size,
            limit,
            false,
        ));
        for (key, bytes, block_limit, response_limit, valid) in cases {
            let mut limits = Limits::for_block_bytes(NZUsize!(block_limit));
            limits.max_response_bytes = NZUsize!(response_limit);
            let (sender, mut deliveries) = mpsc::channel(1);
            let mut bridge = Bridge::<Sha256, S, TestBody>::new(
                sender,
                mpsc::channel(1).0,
                script.committee.config.epoch(),
                script.codec(),
                (),
                &limits,
            );
            let response = bridge.deliver(
                Delivery {
                    key,
                    subscribers: NonEmptyVec::new(((), tracing::Span::none())),
                },
                bytes,
            );
            assert_eq!(
                deliveries.try_recv().is_ok(),
                valid,
                "{key} {response_limit}"
            );
            if !valid {
                assert_eq!(response.await.unwrap(), Outcome::Invalid);
            }
        }
    });
}

/// The bridge blames a peer only for bytes that no honest answer to the key can hold. An answer
/// nobody waits for is ignored. Neither changes what the node knows.
#[test]
fn an_answer_that_does_not_fit_its_question_changes_nothing() {
    runner(51).start(|context| async move {
        let mut harness = Harness::new(context, 51, 1).await;
        harness.start(0).await;
        harness.script.certify([1, 0]);
        harness.script.certify([1, 1]);
        let node = harness.nodes[0].as_ref().unwrap();
        let [first, second] = [&harness.script.views[0], &harness.script.views[1]];
        let proof = |lqc: &Certified, record: &Certified| {
            wire::encode(&wire::Proof {
                lqc: Arc::clone(&lqc.lqc),
                record: Arc::clone(&record.history),
            })
        };
        let unknown = second.history.commitment::<Sha256>();
        let id = second.lqc.id::<Sha256>();
        let garbage = Bytes::from_static(&[7; 40]);
        let other = wire::lqc_id::<Sha256>(&garbage);
        let records = wire::encode(&wire::Records::Records(vec![Arc::clone(&second.history)]));
        let after = Some((unknown, 0));
        let proofs = |after| Key::Proofs { after };
        let cases = [
            (proofs(None), garbage.clone(), Outcome::Invalid),
            (proofs(None), Bytes::new(), Outcome::Invalid),
            (proofs(after), proof(first, second), Outcome::Invalid),
            (Key::Lqc { id }, first.lqc.encode(), Outcome::Invalid),
            (Key::Lqc { id: other }, garbage, Outcome::Invalid),
            (harness.walk(unknown), records, Outcome::Ignored),
            (proofs(None), proof(first, first), Outcome::Ignored),
            (proofs(after), proof(first, first), Outcome::Ignored),
            (proofs(after), Bytes::new(), Outcome::Ignored),
            (Key::Lqc { id }, second.lqc.encode(), Outcome::Ignored),
        ];
        for (index, (key, value, expected)) in cases.into_iter().enumerate() {
            let subscribers = NonEmptyVec::new(((), tracing::Span::none()));
            let mut bridge = node.bridge.clone();
            let answer = bridge.deliver(Delivery { key, subscribers }, value);
            assert_eq!(answer.await.unwrap(), expected, "case {index}");
        }
        assert_eq!(node.verifier.total(), 0);
        let mailbox = harness.mailbox(0);
        assert_eq!(mailbox.get_certificate(id).await.unwrap(), None);
        assert_eq!(mailbox.progress().await.unwrap().acknowledged.get(), 0);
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
        harness.limits.max_fetch_bytes = NZUsize!(size);
        harness.start(0).await;
        harness.start(1).await;

        // Stall a custody append, then fill the fetch, custody and waiter budgets.
        let mailbox = harness.mailbox(1);
        let gate = harness.nodes[1].as_ref().unwrap().opens.arm();
        let custody = mailbox
            .stage_block(Arc::clone(&blocks[0]), None)
            .await
            .unwrap();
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
            mailbox.stage_block(Arc::clone(&blocks[1]), None).await,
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
            let release = gate.pause(id);
            let mut first = Box::pin(client.fetch_certificate(id));
            assert!(futures::poll!(&mut first).is_pending());
            while gate.started(id) == 0 {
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
            assert_eq!(gate.started(id), 1);
            release.send(Err(Rejected)).unwrap();
            if replace {
                assert_eq!(second.await.unwrap(), expected);
            }
            harness.settle(Duration::from_millis(150)).await;
            assert_eq!(gate.started(id), 1 + usize::from(replace));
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
        let release = node.verifier.pause(id);
        let mut first = Box::pin(client.fetch_certificate(id));
        assert!(futures::poll!(&mut first).is_pending());
        harness.settle(Duration::from_millis(200)).await;
        assert_eq!(node.verifier.started(id), 1);

        // A dropped caller leaves its verification running, and a replacement joins it.
        drop(first);
        harness.settle(Duration::from_millis(300)).await;
        let mut second = Box::pin(client.fetch_certificate(id));
        assert!(futures::poll!(&mut second).is_pending());
        harness.settle(Duration::from_millis(200)).await;
        assert_eq!(node.verifier.started(id), 1);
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
        let custody = mailbox
            .stage_block(Arc::clone(&blocks[0]), None)
            .await
            .unwrap();
        gate.blocked.await.unwrap();
        assert!(matches!(
            mailbox.stage_block(Arc::clone(&blocks[1]), None).await,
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
pub(super) fn counter(context: &impl commonware_runtime::Metrics, name: &str) -> u64 {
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
        let mailbox: TestMailbox = Mailbox::new(D::EMPTY, sender, lane, NZUsize!(1));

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
                let result = mailbox.stage_block(block, None).await;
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
        let Some(Message::Stage { block, reply, .. }) = queue.recv().await else {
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
        let view = script.certify([1, 0]);
        let record = &view.history;
        let bytes = record.encode_size();

        // A backlog of exactly the bound is accepted.
        let feed = Feed::new(&context, CHAINS, 2 * bytes);
        for _ in 0..2 {
            assert_eq!(feed.lane.report(view.accepted()), Feedback::Ok);
        }
        assert_eq!(feed.lane.take(0).unwrap().records.len(), 2);

        // Overflow closes the lane, drops everything queued, and refuses later reports.
        let overflow = context.child("overflow");
        let feed = Feed::new(&overflow, CHAINS, 2 * bytes - 1);
        let reporters = Arc::clone(&feed.lane);
        let before = Arc::strong_count(record);
        assert_eq!(feed.lane.report(view.accepted()), Feedback::Ok);
        assert_eq!(reporters.report(view.accepted()), Feedback::Closed);
        assert_eq!(Arc::strong_count(record), before);
        assert!(feed.lane.take(0).is_none());
        assert_eq!(reporters.report(view.accepted()), Feedback::Closed);
        assert!(feed.lane.take(0).is_none());
    });
}

#[test]
fn a_valid_backlog_carries_the_records_it_must() {
    runner(43).start(|context| async move {
        let script = Script::new(43);
        let config = |limits| {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(1));
            let protocol = &script.committee.config;
            Config::<D, ()>::new(protocol, "marshal".into(), cache, ()).with_limits(limits)
        };

        // Small blocks leave the smallest budgets.
        let limits = Limits::for_block_bytes(NZUsize!(512)).within_memory(NZUsize!(1));
        assert_eq!(
            config(limits).validate::<S>(),
            Err(ConfigError::ResponseTooSmall)
        );
        let sized = config(limits).within_memory::<S>(NZUsize!(1));
        assert_eq!(sized.validate::<S>(), Ok(()));
        let mut limits = sized.limits;
        let budget = limits.max_record_backlog_bytes.get();
        limits.max_record_backlog_bytes = NZUsize!(budget - 1);
        assert_eq!(
            config(limits).validate::<S>(),
            Err(ConfigError::RecordBacklogTooSmall)
        );

        // Given enough memory, the certificates and records of the epoch fit in it too.
        let sized = config(Limits::default()).within_memory::<S>(NZUsize!(1 << 30));
        assert_eq!(sized.validate::<S>(), Ok(()));
        assert!(sized.limits.memory_bound() < sized.memory_bound::<S>());
        assert!(sized.memory_bound::<S>() <= 1 << 30);

        // The feed takes that many of the largest records.
        let tips = (0..CHAINS as u32)
            .map(|chain| BlockRef::new(ChainId::new(chain), Height::new(u64::MAX), D::EMPTY))
            .collect();
        let record = Arc::new(TipRecord::at_tips(D::EMPTY, tips).unwrap());
        let feed = Feed::<S, D>::new(&context, CHAINS, budget);
        for view in 1..=MIN_BACKLOG_RECORDS as u64 {
            let report = accepted(View::new(view), &record);
            assert_eq!(feed.lane.report(report), Feedback::Ok);
        }
    });
}

#[test]
fn closing_the_feed_releases_queued_records_while_reporters_survive() {
    runner(42).start(|context| async move {
        let mut script = Script::new(42);
        let view = script.certify([1, 0]);
        let feed = Feed::new(&context, CHAINS, view.history.encode_size());
        let lane = Arc::clone(&feed.lane);
        let before = Arc::strong_count(&view.history);
        assert_eq!(lane.report(view.accepted()), Feedback::Ok);

        // Records the owner took stay charged until they are durable.
        let taken = lane.take(0).unwrap().record_bytes;
        lane.settle(taken);
        assert_eq!(lane.report(view.accepted()), Feedback::Ok);
        assert!(Arc::strong_count(&view.history) > before);

        // Dropping the owner's feed releases queued records while a reporter still holds the
        // lane.
        drop(feed);
        assert_eq!(Arc::strong_count(&view.history), before);
        assert_eq!(lane.report(view.accepted()), Feedback::Closed);
        assert!(lane.take(0).is_none());
    });
}

#[test]
fn a_stalled_proof_store_holds_the_feed_to_its_budget() {
    // Enough views to fill the L-QC allowances of the feed and of the store.
    const VIEWS: usize = 3 * LANE_PROOFS;

    let run = |overflow: bool| {
        runner(46).start(|context| async move {
            let mut harness = Harness::new(context.child("harness"), 46, 1).await;
            let largest = TipRecord::<D>::max_encode_size(harness.script.codec()).unwrap();
            let budget = MIN_BACKLOG_RECORDS * largest;
            harness.limits.max_record_backlog_bytes = NZUsize!(budget);
            harness.start(0).await;

            // The first append has to open its segment. Consensus keeps reporting meanwhile.
            let gate = harness.nodes[0].as_ref().unwrap().opens.arm();
            let mut mailbox = harness.mailbox(0);
            for view in 0..VIEWS {
                harness.script.certify([0, 0]);
                harness.script.prove(&mailbox, view);
                harness.settle(Duration::from_millis(1)).await;
            }
            assert_eq!(counter(&context, "ledger_lqcs_total"), LANE_PROOFS as u64);

            // A store that recovers takes everything the feed kept, the newest proof included.
            if !overflow {
                gate.release.send(()).unwrap();
                harness.settle(Duration::from_millis(100)).await;
                assert_eq!(harness.applications[0].boundaries().len(), VIEWS);
                assert_eq!(counter(&context, "record_backlog_bytes"), 0);
                return;
            }

            // One that does not stops marshal once the records it owes fill the budget.
            let view = &harness.script.views[VIEWS - 1];
            let size = view.history.encode_size();
            let mut held = VIEWS * size;
            while mailbox.report(view.accepted()) == Feedback::Ok {
                held += size;
                assert!(held <= budget, "the feed must close");
                harness.settle(Duration::from_millis(1)).await;
            }
            assert!(held + size > budget);
            let _ = (&mut harness.nodes[0].as_mut().unwrap().marshal).await;
        });
    };
    run(false);
    assert_eq!(
        panic_cause(|| run(true)),
        "marshal failed: the backlog of history records exceeded its bound"
    );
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
        let after = (
            genesis_history::<Sha256>(harness.script.committee.config.genesis()),
            0,
        );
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
fn a_proof_that_moves_nothing_leaves_the_query_open() {
    runner(906).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 906, 1).await;
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..4 {
            harness.script.certify([2, 0]);
            harness.script.stage(&mailbox, view).await;
        }

        // The order stands inside the third view, above a floor at the second.
        let floor = harness.script.views[1].floor(harness.script.tips[2].clone());
        mailbox.install_floor(floor).await.unwrap();

        // The engine may prove the floor's leader with another quorum, and payments name that one.
        let own = harness.script.recertify(1, [2, 0], 0);
        harness.script.prove_certified(&mailbox, &own);
        harness.settle(Duration::from_millis(50)).await;
        let id = own.lqc.id::<Sha256>();
        assert_eq!(mailbox.get_certificate(id).await.unwrap(), Some(own.lqc));
        let weaker = harness.script.weaker(2, [1, 0]);
        harness.script.prove_certified(&mailbox, &weaker);
        harness.wait_delivered(0, 1).await;
        harness.settle(Duration::from_millis(2250)).await;

        let after = harness.script.views[2].history.commitment::<Sha256>();
        let node = harness.nodes[0].as_ref().unwrap();
        let mut bridge = node.bridge.clone();
        let mut submit = |end: u64, proof: &Certified| {
            bridge.deliver(
                Delivery {
                    key: Key::Proofs {
                        after: Some((after, end)),
                    },
                    subscribers: NonEmptyVec::new(((), tracing::Span::none())),
                },
                wire::encode(&wire::Proof {
                    lqc: Arc::clone(&proof.lqc),
                    record: Arc::clone(&proof.history),
                }),
            )
        };

        // Proofs below the floor, at it, and already held are not even verified.
        let started = node.verifier.total();
        for stale in [&harness.script.views[0], &harness.script.views[1], &weaker] {
            assert_eq!(submit(5, stale).await.unwrap(), Outcome::Unresolved);
        }
        assert_eq!(node.verifier.total(), started);

        // Another quorum for the current leader helps only when its sweep reaches further.
        let stored = counter(&context, "ledger_lqcs_total");
        for rival in [
            harness.script.weaker(2, [0, 0]),
            harness.script.recertify(2, [1, 0], 0),
        ] {
            assert_eq!(submit(5, &rival).await.unwrap(), Outcome::Unresolved);
        }
        assert_eq!(counter(&context, "ledger_lqcs_total"), stored);
        for (view, end, delivered) in [(2, 5, 2), (3, 6, 4)] {
            harness.settle(Duration::from_millis(2250)).await;
            let verdict = submit(end, &harness.script.views[view]).await.unwrap();
            assert!(matches!(verdict, Outcome::Resolved(_)));
            harness.wait_delivered(0, delivered).await;
        }
        let expected = harness.script.ordered();
        assert_eq!(
            stream(&harness.applications[0].delivered()),
            numbered(5, &expected[4..])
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
                key: harness.walk(missing.commitment::<Sha256>()),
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

/// What one marshal keeps alive of what consensus and the application handed it, by owner: L-QCs,
/// history records, bodies, finality facts, boundaries and undurable record bytes.
fn census(harness: &Harness, lqcs: &[Weak<Artifact<S, D>>]) -> [u64; 6] {
    let views = &harness.script.views;
    let blocks = views.iter().flat_map(|view| view.blocks.iter().flatten());
    let live = |alive: usize| alive as u64;
    let context = &harness.context;
    [
        live(lqcs.iter().filter(|lqc| lqc.strong_count() > 0).count()),
        live(
            views
                .iter()
                .filter(|view| Arc::strong_count(&view.history) > 1)
                .count(),
        ),
        live(blocks.filter(|block| Arc::strong_count(block) > 1).count()),
        counter(context, "ledger_held_facts"),
        counter(context, "ledger_queued_boundaries"),
        counter(context, "record_backlog_bytes"),
    ]
}

/// Delivery stands still behind a missing history record or a slow application while consensus
/// goes on. What marshal holds must not depend on for how long.
#[rstest::rstest]
fn stalled_delivery_holds_a_constant_amount(#[values(false, true)] withheld: bool) {
    // Enough to fill the window and everything read ahead of it.
    const VIEWS: usize = 72;

    runner(910).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 910, 1).await;
        harness.limits.max_block_bytes = NZUsize!(128);
        harness.limits.max_hot_bytes = NZUsize!(1024);
        harness.limits.max_pending_acks = NZUsize!(4);
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        let mut mailbox = harness.mailbox(0);
        let mut lqcs = Vec::new();
        let mut samples = Vec::new();
        for view in 0..2 * VIEWS {
            harness.script.certify([1, 0]);
            harness.script.stage(&mailbox, view).await;
            let certified = &harness.script.views[view];
            let proven = certified.proven(harness.script.codec());
            let Activity::Proven { proof, .. } = &proven else {
                unreachable!()
            };
            lqcs.push(Arc::downgrade(proof.artifact()));
            if view > 0 || !withheld {
                let _ = mailbox.report(certified.accepted());
                let _ = mailbox.report(proven);
            }
            harness.settle(Duration::from_millis(5)).await;
            if view % VIEWS == VIEWS - 1 {
                harness.settle(Duration::from_millis(500)).await;
                samples.push(census(&harness, &lqcs));
            }
        }
        assert_eq!(samples[0], samples[1]);

        // Delivery resumes from storage alone and lets go of what it passed.
        harness.applications[0].set_auto(true);
        if withheld {
            let _ = mailbox.report(harness.script.views[0].accepted());
        }
        let delivered = harness.wait_delivered(0, 2 * VIEWS).await;
        assert_eq!(stream(&delivered), numbered(1, &harness.script.ordered()));
        harness.settle(Duration::from_millis(500)).await;
        harness.applications[0].clear();
        drop(delivered);
        let left = census(&harness, &lqcs);
        assert!(left.iter().all(|held| *held <= 1), "{left:?}");
    });
}

/// The application acknowledges a long run of records while the progress record, or every store,
/// stops syncing. What marshal holds does not grow with the run.
#[rstest::rstest]
fn stalled_syncs_hold_a_constant_number_of_cuts(#[values(false, true)] every: bool) {
    runner(917).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 917, 1).await;
        harness.limits.max_pending_acks = NZUsize!(4);
        let window = order::window(harness.script.codec());
        let views = 5 * window;
        let syncs = PendingSyncs::default();
        harness.syncs = syncs.clone();
        drive_pending_syncs(&syncs, harness.start(0)).await;
        let settle = async |harness: &Harness| {
            for _ in 0..8 {
                harness.settle(Duration::from_millis(1)).await;
                release_pending_syncs(&syncs);
            }
        };

        // Everything is durable before the first acknowledgement.
        let app = harness.applications[0].clone();
        app.hold_boundaries(true);
        let mailbox = harness.mailbox(0);
        let ready = if every { views } else { 1 };
        for view in 0..views {
            harness.script.certify([0, 0]);
            if view < ready {
                harness.script.prove(&mailbox, view);
                settle(&harness).await;
            }
        }
        settle(&harness).await;

        // The first acknowledgement starts a progress write, which never completes.
        app.hold_boundaries(false);
        syncs.arm();
        let mut stalled = next_pending_sync(&syncs);
        assert!(app.release_boundary());
        harness.settle(Duration::from_millis(10)).await;
        assert!(stalled.blocked.try_recv().is_ok());
        while app.release_boundary() {}
        for view in ready..views {
            harness.script.prove(&mailbox, view);
            settle(&harness).await;
        }
        if every {
            harness.settle(Duration::from_millis(500)).await;
        } else {
            drive_pending_syncs(&syncs, harness.wait_boundaries(0, views)).await;
        }
        let held = counter(&context, "ledger_held_cuts_peak");
        assert!(held <= 3 * window as u64, "{held} cuts");

        // Delivery goes on once the stores do.
        let _ = stalled.release.send(Ok(()));
        drive_pending_syncs(&syncs, harness.wait_boundaries(0, views)).await;
    });
}

/// Any quorum forms an L-QC, and one signer can make any number for one leader.
#[test]
fn only_l_qcs_that_prove_more_of_the_order_are_stored() {
    runner(911).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 911, 1).await;
        harness.start(0).await;
        for _ in 0..3 {
            harness.script.certify([4, 0]);
        }
        let stored = || counter(&context, "ledger_lqcs_total");
        let ends = |harness: &Harness, view, positions: &[u32]| {
            for position in positions {
                let certified = harness.script.weaker(view, [*position, 0]);
                harness
                    .script
                    .prove_certified(&harness.mailbox(0), &certified);
            }
        };

        // Each one that ends the newest leader's order further is stored, and none that does not.
        ends(&harness, 0, &[1, 0, 1, 3, 2, 3, 4, 0, 4]);
        for absent in 0..harness.script.codec().participants() {
            let rival = harness.script.recertify(0, [4, 0], absent);
            harness.script.prove_certified(&harness.mailbox(0), &rival);
        }
        harness.settle(Duration::from_millis(50)).await;
        assert_eq!(stored(), 3);

        // While the leader's record is missing nobody can tell their ends, so a few are stored.
        let mailbox = harness.mailbox(0);
        let mut reporter = mailbox.clone();
        for absent in 0..5 {
            let bare = harness.script.recertify(1, [1, 0], absent);
            let _ = reporter.report(bare.proven(harness.script.codec()));
        }
        harness.settle(Duration::from_millis(50)).await;
        assert_eq!(stored(), 3 + LEADER_LQCS as u64);

        // That decides nothing about the one that proves more, before and after a restart.
        for view in 0..2 {
            harness.script.stage(&mailbox, view).await;
        }
        ends(&harness, 1, &[2, 1, 2, 0]);
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 6)
            .await;
        assert_eq!(stored(), 4 + LEADER_LQCS as u64);
        harness.crash(0).await;
        drop((mailbox, reporter));
        harness.start(0).await;
        let before = stored();
        harness.settle(Duration::from_millis(50)).await;
        ends(&harness, 1, &[1, 2, 4, 3]);
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 8)
            .await;
        assert_eq!(stored(), before + 1);

        // A newer leader's history covers all that older ones prove.
        harness.script.stage(&harness.mailbox(0), 2).await;
        ends(&harness, 2, &[0]);
        ends(&harness, 1, &[4]);
        ends(&harness, 0, &[4]);
        harness.settle(Duration::from_millis(50)).await;
        assert_eq!(stored(), before + 2);

        // A caller that names one still gets it.
        let rival = harness.script.recertify(0, [4, 0], 1);
        let id = rival.lqc.id::<Sha256>();
        let mailbox = harness.mailbox(0);
        let mut fetch = Box::pin(mailbox.fetch_certificate(id));
        assert!(futures::poll!(&mut fetch).is_pending());
        harness.settle(Duration::from_millis(10)).await;
        let verdict = harness.supply(0, Key::Lqc { id }, wire::encode(rival.lqc.as_ref()));
        assert!(matches!(verdict.await.unwrap(), Outcome::Resolved(_)));
        assert_eq!(fetch.await.unwrap(), rival.lqc);
        assert!(mailbox.get_certificate(id).await.unwrap().is_some());
    });
}

/// A record comes ahead of its L-QC, and the L-QC's cut entry once delivery reached its end. All
/// that a view adds to the proof store shares the cut of one L-QC.
#[test]
fn a_view_costs_one_proof_cut() {
    const VIEWS: usize = 20;
    const WARM: usize = 4;

    runner(917).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 917, 1).await;
        harness.limits.proofs_per_segment = NZU64!(1024);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        let syncs = || counter(&context, "storage_syncs_total");
        let mut before = 0;
        for view in 0..WARM + VIEWS {
            if view == WARM {
                before = syncs();
            }
            harness.script.certify([0, 0]);
            let record = harness.script.views[view].accepted();
            assert_eq!(mailbox.clone().report(record), Feedback::Ok);
            harness.settle(Duration::from_millis(20)).await;
            harness.script.prove_bare(&mailbox, view);
            harness.settle(Duration::from_millis(20)).await;
        }

        // A cut syncs the rows and the parts, and the acknowledgement syncs the progress record.
        assert_eq!((syncs() - before) as usize, 3 * VIEWS);
        assert_eq!(harness.applications[0].boundaries().len(), WARM + VIEWS);
    });
}

/// Records of leaders that nobody proves do not pile up until an L-QC comes.
#[test]
fn unproven_records_get_a_cut_of_their_own() {
    runner(919).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 919, 1).await;
        harness.start(0).await;
        harness.settle(Duration::from_millis(20)).await;
        let mut reporter = harness.mailbox(0);
        let before = counter(&context, "storage_syncs_total");
        for durable in [false, true] {
            for _ in 0..3 {
                let record = harness.script.extend();
                let _ = reporter.report(accepted(View::new(1), &record));
            }
            harness.settle(Duration::from_millis(20)).await;
            assert_eq!(counter(&context, "storage_syncs_total") > before, durable);
        }
    });
}

/// Without the resolver nothing can bring a missing proof or block, so Marshal stops.
#[test]
fn marshal_stops_quietly_once_the_resolver_is_gone() {
    runner(918).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 918, 1).await;
        harness.start(0).await;
        let node = harness.nodes[0].take().unwrap();
        node.resolver.abort();
        drop(node.bridge);
        node.marshal.await.unwrap();
        assert!(matches!(node.mailbox.progress().await, Err(Error::Closed)));
    });
}

/// Other nodes may hold only other L-QCs of the leader a payment names, so the node that vouches
/// for the payment holds and serves the one its engine handed over.
#[rstest::rstest]
#[case::released(false, false)]
#[case::crashed(true, false)]
#[case::staged_after_the_leader_was_pruned(false, true)]
fn custody_of_a_payment_includes_the_l_qc_it_names(#[case] crash: bool, #[case] late: bool) {
    runner(913).start(|context| async move {
        let mut harness = Harness::with_payments(context, 913, 2).await;
        for _ in 0..3 {
            harness.script.certify([1, 1]);
        }
        let named = harness.script.recertify(0, [1, 0], 0).lqc;
        let id = named.id::<Sha256>();

        // The next height of the payment chain, which no leader has proposed yet.
        let tip = harness.script.tips[3][1];
        let context = BlockContext::new(
            harness.script.views[0].blocks[1][0].header().epoch(),
            tip.chain(),
            tip.height().next(),
            tip.digest(),
        );
        let payment = TransactionBlock::from_context(context.unwrap().payment(id), TestBody(99));
        let payment = Arc::new(payment);

        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        let other = Arc::clone(&harness.script.views[1].lqc);
        for wrong in [None, Some(proof_of(&other))] {
            let staged = mailbox.stage_block(Arc::clone(&payment), wrong).await;
            assert!(matches!(staged, Err(Error::Rejected(_))));
        }
        if late {
            deliver_and_prune(&harness).await;
        }

        // The proof store cannot append while the block reaches custody.
        let ordinary = &harness.script.views[0].blocks[0][0];
        mailbox.put_block(Arc::clone(ordinary)).await.unwrap();
        let gate = harness.nodes[0].as_ref().unwrap().opens.arm();
        let staged = mailbox.stage_block(Arc::clone(&payment), Some(proof_of(&named)));
        let mut custody = Box::pin(staged.await.unwrap().wait());
        let held = mailbox.subscribe_block(payment.reference()).await.unwrap();
        assert_eq!(held, payment);
        harness.settle(Duration::from_millis(50)).await;
        if !late {
            assert!(futures::poll!(&mut custody).is_pending());
        }

        // A producer that stops here has not signed the block. Nothing names the L-QC.
        if crash {
            harness.crash(0).await;
            assert!(matches!(custody.await, Err(Error::Closed)));
            return;
        }

        // One that signs it can serve the L-QC, though its Marshal holds another of the same
        // leader, prunes past the leader, and restarts.
        let _ = gate.release.send(());
        custody.await.unwrap();
        if !late {
            deliver_and_prune(&harness).await;
        }
        for restart in [false, true] {
            if restart {
                harness.crash(0).await;
                harness.start(0).await;
                harness.start(1).await;
            }
            let found = harness.mailbox(0).get_certificate(id).await.unwrap();
            assert_eq!(found.as_ref(), Some(&named));
        }
        let fetched = harness.mailbox(1).fetch_certificate(id).await.unwrap();
        assert_eq!(fetched, named);
    });
}

/// Delivers the first three views on node 0 and prunes all of them.
async fn deliver_and_prune(harness: &Harness) {
    let mailbox = harness.mailbox(0);
    for view in 0..3 {
        harness.script.stage(&mailbox, view).await;
        harness.script.prove(&mailbox, view);
    }
    harness
        .wait_progress(0, |progress| progress.acknowledged.get() == 6)
        .await;
    let at = OutputIndex::new(6);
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

/// Returns `lqc` as consensus hands it over with a build request.
fn proof_of(lqc: &Arc<Lqc<S, D>>) -> LqcProof<S, D> {
    let artifact = Arc::new(Artifact::Lqc(lqc.as_ref().clone()));
    LqcProof::new(lqc.id::<Sha256>(), artifact).unwrap()
}

/// While the proof store is stuck, a peer cannot make a node take one proof after another.
#[test]
fn a_peer_is_asked_again_only_once_its_answer_is_durable() {
    runner(916).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 916, 1).await;
        harness.script.certify([1, 0]);
        harness.start(0).await;
        let gate = harness.nodes[0].as_ref().unwrap().opens.arm();
        harness.settle(Duration::from_millis(2500)).await;
        let asked = || counter(&context, "ledger_inflight_requests");
        assert_eq!(asked(), 1);
        let first = &harness.script.views[0];
        let key = Key::Proofs {
            after: Some((
                genesis_history::<Sha256>(harness.script.committee.config.genesis()),
                0,
            )),
        };
        let proof = wire::encode(&wire::Proof {
            lqc: Arc::clone(&first.lqc),
            record: Arc::clone(&first.history),
        });
        let verdict = harness.supply(0, key, proof).await.unwrap();
        assert!(matches!(verdict, Outcome::Resolved(_)));
        harness.settle(Duration::from_secs(10)).await;
        assert_eq!(asked(), 0);

        // The view's block and the next proof are asked for once the store goes on.
        gate.release.send(()).unwrap();
        harness.settle(Duration::from_millis(50)).await;
        assert!(asked() > 0);
    });
}

#[test]
fn redundant_l_qcs_leave_their_room_in_the_store_to_others() {
    runner(914).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 914, 1).await;
        harness.start(0).await;
        let _gate = harness.nodes[0].as_ref().unwrap().opens.arm();
        let mailbox = harness.mailbox(0);
        for _ in 0..4 {
            harness.script.certify([1, 0]);
        }
        harness.script.prove(&mailbox, 0);
        for _ in 0..3 {
            for repeat in 0..LANE_PROOFS {
                let rival = harness.script.recertify(0, [1, 0], repeat % 5);
                harness.script.prove_certified(&mailbox, &rival);
            }
            harness.settle(Duration::from_millis(1)).await;
        }
        for view in 1..4 {
            harness.script.prove(&mailbox, view);
        }
        harness.settle(Duration::from_millis(10)).await;
        assert_eq!(counter(&context, "ledger_lqcs_total"), 4);
    });
}

/// A server that answers with what the node already has is asked once per quiet interval. One that
/// is ahead brings the node level without a pause.
#[test]
fn a_quiet_node_paces_unhelpful_answers_and_follows_a_server_that_is_ahead() {
    const AHEAD: usize = 60;

    runner(915).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 915, 2).await;
        harness.start(0).await;
        harness.start(1).await;
        let (node, server) = (harness.mailbox(0), harness.mailbox(1));
        for view in 0..2 {
            harness.script.certify([1, 0]);
            harness.script.stage(&node, view).await;
            harness.script.prove(&node, view);
        }

        // The server takes the second proof from the node. After that neither can help the other.
        harness.script.stage(&server, 0).await;
        harness.script.prove(&server, 0);
        let served = counter(&context, "ledger_served_total");
        harness.settle(Duration::from_secs(20)).await;
        let served = counter(&context, "ledger_served_total") - served;
        assert!((5..=20).contains(&served), "{served} answers");
        assert_level(&harness, 1, 1).await;

        for view in 1..AHEAD {
            if view > 1 {
                harness.script.certify([1, 0]);
            }
            harness.script.stage(&server, view).await;
            harness.script.prove(&server, view);
        }
        harness.settle(Duration::from_secs(5)).await;
        let progress = node.progress().await.unwrap();
        assert_eq!(progress.acknowledged.get(), AHEAD as u64);
        assert_level(&harness, 1, AHEAD - 1).await;
    });
}

/// Checks that node `index` sends no proof to a peer that is level with it at `view`.
async fn assert_level(harness: &Harness, index: usize, view: usize) {
    let history = harness.script.views[view].lqc.leader().history();
    let end = harness.script.views[..=view]
        .iter()
        .map(|certified| certified.ordered().len() as u64)
        .sum();
    let after = Some((history, end));
    let mut bridge = harness.nodes[index].as_ref().unwrap().bridge.clone();
    assert!(
        bridge
            .produce(Key::Proofs { after })
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn fetched_certificates_stay_within_memory_bounds_while_stalled_and_at_tip() {
    runner(917).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 917, 1).await;
        harness.limits.max_serving = NZUsize!(1);
        harness.limits.proofs_per_segment = NZU64!(3);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        harness.script.certify([2, 2]);
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 4)
            .await;
        let at = OutputIndex::new(4);
        while mailbox
            .floor_at(at)
            .await
            .unwrap()
            .is_none_or(|(index, _)| index != at)
        {
            harness.settle(Duration::from_millis(10)).await;
        }

        // Build distinct valid L-QCs for the same newest connected leader.
        let variants = (0..6)
            .map(|absent| harness.script.recertify(0, [1, 1], absent))
            .collect::<Vec<_>>();

        // Segment 0 holds the record, L-QC, and cut entry (3 parts), so the next fetched L-QC
        // must open segment 1. While that open is stalled, max_serving = 1 bounds fetched L-QCs
        // awaiting durability so dropped callers cannot pile them up in memory.
        let gate = harness.nodes[0].as_ref().unwrap().opens.arm();
        let first_id = variants[0].lqc.id::<Sha256>();
        let mut first_fetch = Box::pin(mailbox.fetch_certificate(first_id));
        assert!(futures::poll!(&mut first_fetch).is_pending());
        harness.settle(Duration::from_millis(10)).await;
        let first_verdict = harness
            .supply(
                0,
                Key::Lqc { id: first_id },
                wire::encode(variants[0].lqc.as_ref()),
            )
            .await
            .unwrap();
        assert!(matches!(first_verdict, Outcome::Resolved(_)));
        assert_eq!(first_fetch.await.unwrap(), variants[0].lqc);

        // A second exact fetch cannot enter verification until the first is durable.
        let second_id = variants[1].lqc.id::<Sha256>();
        let mut second_fetch = Box::pin(mailbox.fetch_certificate(second_id));
        assert!(futures::poll!(&mut second_fetch).is_pending());
        harness.settle(Duration::from_millis(10)).await;
        let second_verdict = harness
            .supply(
                0,
                Key::Lqc { id: second_id },
                wire::encode(variants[1].lqc.as_ref()),
            )
            .await
            .unwrap();
        assert_eq!(second_verdict, Outcome::Unresolved);
        drop(second_fetch);
        let _ = gate.release.send(());
        harness.settle(Duration::from_millis(50)).await;

        // After durability resumes, fetching many variants for the same tip scores and evicts
        // losing facts instead of pinning them all in memory.
        for variant in &variants[1..] {
            let id = variant.lqc.id::<Sha256>();
            let mut fetch = Box::pin(mailbox.fetch_certificate(id));
            assert!(futures::poll!(&mut fetch).is_pending());
            harness.settle(Duration::from_millis(10)).await;
            let verdict = harness
                .supply(0, Key::Lqc { id }, wire::encode(variant.lqc.as_ref()))
                .await
                .unwrap();
            assert!(matches!(verdict, Outcome::Resolved(_)));
            assert_eq!(fetch.await.unwrap(), variant.lqc);
            harness.settle(Duration::from_millis(20)).await;
        }
        assert_eq!(counter(&context, "ledger_held_facts"), 0);
        assert_eq!(counter(&context, "ledger_held_lqcs"), 0);
    });
}

#[test]
fn stalled_first_cold_read_at_tip_still_bounds_held_facts() {
    runner(920).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 920, 1).await;
        harness.limits.proofs_per_segment = NZU64!(1);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        harness.script.certify([2, 2]);
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 4)
            .await;

        // Store distinct weaker L-QC variants at the same tip across separate segments, then
        // crash and reopen so every L-QC is cold on disk.
        let variants = (0..6)
            .map(|absent| harness.script.recertify(0, [1, 1], absent))
            .collect::<Vec<_>>();
        for variant in &variants {
            let id = variant.lqc.id::<Sha256>();
            let mut fetch = Box::pin(mailbox.fetch_certificate(id));
            assert!(futures::poll!(&mut fetch).is_pending());
            harness.settle(Duration::from_millis(10)).await;
            let verdict = harness
                .supply(0, Key::Lqc { id }, wire::encode(variant.lqc.as_ref()))
                .await
                .unwrap();
            assert!(matches!(verdict, Outcome::Resolved(_)));
            assert_eq!(fetch.await.unwrap(), variant.lqc);
        }
        harness.settle(Duration::from_millis(100)).await;
        harness.crash(0).await;
        drop(mailbox);

        // Reopen with the first cold open stalled; later fetches and reads stay bounded and
        // evict once released.
        harness.start(0).await;
        let gate = harness.nodes[0].as_ref().unwrap().opens.arm();
        harness.settle(Duration::from_millis(50)).await;
        assert!(counter(&context, "ledger_held_facts") <= 16);
        let _ = gate.release.send(());
        harness.settle(Duration::from_millis(200)).await;
        assert_eq!(counter(&context, "ledger_held_facts"), 0);
        assert_eq!(counter(&context, "ledger_held_lqcs"), 0);
    });
}

#[test]
fn stage_block_rejects_proof_with_wrong_predecessor() {
    runner(918).start(|context| async move {
        let mut harness = Harness::with_payments(context, 918, 1).await;
        harness.script.certify([1, 1]);
        let base_lqc = &harness.script.views[0].lqc;
        let base_leader = base_lqc.leader();
        let mut wrong_codec = harness.script.codec();
        wrong_codec.successor = true;
        let wrong_leader = crate::multimmit::types::LeaderBlock::with_predecessor(
            base_leader.round(),
            base_leader.parent(),
            Some(crate::multimmit::types::CertificateId::new(
                <Sha256 as commonware_cryptography::Hasher>::hash(&[b"wrong-predecessor"]),
            )),
            base_leader.history(),
            base_leader.proposals().to_vec(),
            wrong_codec,
        )
        .unwrap();
        let wrong_lqc = Arc::new(
            crate::multimmit::types::Lqc::new(
                wrong_leader,
                base_lqc.tally().clone(),
                base_lqc.bundle().clone(),
                wrong_codec,
            )
            .unwrap(),
        );
        let wrong_id = wrong_lqc.id::<Sha256>();

        let tip = harness.script.tips[1][1];
        let block_context = BlockContext::new(
            harness.script.views[0].blocks[1][0].header().epoch(),
            tip.chain(),
            tip.height().next(),
            tip.digest(),
        )
        .unwrap()
        .payment(wrong_id);
        let payment = Arc::new(TransactionBlock::from_context(block_context, TestBody(77)));

        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        let staged = mailbox
            .stage_block(Arc::clone(&payment), Some(proof_of(&wrong_lqc)))
            .await;
        assert!(matches!(staged, Err(Error::Rejected(_))));
        assert!(
            mailbox
                .get_block(payment.reference())
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn unacknowledged_outputs_do_not_stop_the_fetches_behind_them() {
    const VIEWS: usize = 10;

    runner(912).start(|context| async move {
        let mut harness = Harness::new(context, 912, 2).await;
        harness.start(1).await;
        harness.limits.max_pending_acks = NZUsize!(1);
        harness.applications[0].hold_boundaries(true);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        for view in 0..VIEWS {
            harness.script.certify([1, 0]);
            harness.script.stage(&harness.mailbox(1), view).await;
            harness.script.prove(&mailbox, view);
        }

        // Every record brings one block. All arrive while the first boundary is held.
        harness.settle(Duration::from_millis(500)).await;
        for block in harness.script.ordered() {
            let held = mailbox.get_block(block.reference()).await.unwrap();
            assert!(held.is_some());
        }
        assert_eq!(harness.applications[0].boundaries().len(), 1);

        // After a restart nothing is left to fetch, and the open boundary does not hold the
        // order until the next tick.
        harness.crash(0).await;
        drop(mailbox);
        harness.applications[0].hold_boundaries(false);
        harness.start(0).await;
        harness.settle(Duration::from_millis(100)).await;
        let progress = harness.mailbox(0).progress().await.unwrap();
        assert_eq!(progress.acknowledged.get(), VIEWS as u64);
    });
}

#[test]
fn records_that_emit_nothing_wait_for_acknowledgements() {
    runner(909).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 909, 1).await;
        harness.limits.max_pending_acks = NZUsize!(4);
        harness.applications[0].hold_boundaries(true);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);

        // More records than the window and the outstanding acknowledgements take.
        let window = order::window(harness.script.codec());
        let records = window + 8;
        for view in 0..records {
            harness.script.certify([0, 0]);
            harness.script.prove(&mailbox, view);
            harness.settle(Duration::from_millis(5)).await;
        }
        assert_eq!(harness.applications[0].boundaries().len(), 4);
        assert_eq!(
            counter(&context, "ledger_queued_boundaries_peak"),
            window as u64
        );

        // Every record still reports its boundary, in order.
        for _ in 0..records {
            assert!(harness.applications[0].release_boundary());
            harness.settle(Duration::from_millis(5)).await;
        }
        let closed = harness.applications[0].boundaries();
        let views = &harness.script.views;
        assert_eq!(closed.len(), records);
        for (closed, view) in closed.iter().zip(views) {
            assert_eq!(closed.record, view.history.commitment::<Sha256>());
        }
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
        let key = harness.walk(before);
        let mut bridge = harness.nodes[0].as_ref().unwrap().bridge.clone();
        let mut pruned = || {
            bridge.deliver(
                Delivery {
                    key,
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
                    after: Some((before, 3)),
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

        // An answer that helps is followed by the next question at once.
        assert_eq!(counter(&context, "ledger_inflight_requests"), 1);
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

        // The servers go on, and the follower keeps the one proof it cannot connect.
        for view in 4..12 {
            harness.script.certify([1, 0]);
            for server in 0..2 {
                let mailbox = harness.mailbox(server);
                harness.script.stage(&mailbox, view).await;
                harness.script.prove(&mailbox, view);
            }
            harness.settle(Duration::from_millis(2500)).await;
        }
        assert_eq!(counter(&context, "ledger_lqcs_total"), 2 * 12 + 1);

        // A floor from the application lets the follower finish.
        let (_, floor) = harness
            .mailbox(0)
            .floor_at(OutputIndex::new(3))
            .await
            .unwrap()
            .unwrap();
        harness.mailbox(2).install_floor(floor).await.unwrap();
        harness
            .wait_progress(2, |p| p.acknowledged.get() == 12)
            .await;
        assert_eq!(counter(&context, "ledger_history_wait_seconds"), 0);
        assert_eq!(
            stream(&harness.applications[2].delivered()),
            numbered(4, &harness.script.ordered()[3..])
        );
    });
}

#[test]
fn floor_at_and_prune_select_newest_cut_across_empty_records() {
    runner(303).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 303, 1).await;
        // View 1 emits 1 block (output index 1); views 2 and 3 emit 0 blocks (still index 1).
        let v1_id = harness.script.certify([1, 0]).lqc.id::<Sha256>();
        let v2_id = harness.script.certify([0, 0]).lqc.id::<Sha256>();
        let v3_id = harness.script.certify([0, 0]).lqc.id::<Sha256>();

        harness.applications[0].hold_boundaries(true);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);

        // Deliver and acknowledge view 1 (block and boundary), then deliver view 2 with its
        // boundary held unacknowledged.
        harness.script.stage(&mailbox, 0).await;
        harness.script.prove(&mailbox, 0);
        harness.wait_boundaries(0, 1).await;
        assert!(harness.applications[0].release_boundary());
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 1)
            .await;

        harness.script.prove(&mailbox, 1);
        harness.wait_boundaries(0, 2).await;
        // Wait until view 2's cut is durable and visible to floor_at.
        let at = OutputIndex::new(1);
        loop {
            if let Some((index, floor)) = mailbox.floor_at(at).await.unwrap()
                && index == at
                && floor.anchor().view() == View::new(2)
            {
                break;
            }
            harness.settle(Duration::from_millis(10)).await;
        }

        // floor_at(1) returns the newest durable cut (view 2), while prune(1) must skip the
        // unacknowledged empty record and still prune up to acknowledged view 1.
        let (index, floor) = mailbox.floor_at(at).await.unwrap().expect("floor at 1");
        assert_eq!(index, at);
        assert_eq!(floor.anchor().view(), View::new(2));
        assert_eq!(floor.anchor().id::<Sha256>(), v2_id);

        mailbox.prune(at).await.unwrap();
        assert_eq!(mailbox.progress().await.unwrap().floor, Some(v1_id));

        // Release view 2's boundary and deliver+acknowledge view 3.
        assert!(harness.applications[0].release_boundary());
        harness.script.prove(&mailbox, 2);
        harness.wait_boundaries(0, 3).await;
        assert!(harness.applications[0].release_boundary());
        loop {
            if let Some((index, floor)) = mailbox.floor_at(at).await.unwrap()
                && index == at
                && floor.anchor().view() == View::new(3)
            {
                break;
            }
            harness.settle(Duration::from_millis(10)).await;
        }

        let (index, floor) = mailbox.floor_at(at).await.unwrap().expect("floor at 1");
        assert_eq!(index, at);
        assert_eq!(floor.anchor().view(), View::new(3));
        assert_eq!(floor.anchor().id::<Sha256>(), v3_id);

        mailbox.prune(at).await.unwrap();
        assert_eq!(mailbox.progress().await.unwrap().floor, Some(v3_id));
    });
}

#[test]
fn install_floor_accepts_unknown_newer_empty_floor_at_same_index_and_rejects_stale() {
    runner(304).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 304, 2).await;
        // View 1 emits 1 block (index 1); views 2 and 3 are empty (still index 1); view 4 emits 1.
        harness.script.certify([1, 0]);
        harness.script.certify([0, 0]);
        harness.script.certify([0, 0]);
        let v3_id = harness.script.views[2].lqc.id::<Sha256>();
        harness.script.certify([1, 0]);

        harness.start(0).await;
        let server = harness.mailbox(0);
        for view in 0..3 {
            harness.script.stage(&server, view).await;
            harness.script.prove(&server, view);
        }
        harness.wait_boundaries(0, 3).await;
        let at = OutputIndex::new(1);
        let floor_v3 = loop {
            if let Some((index, floor)) = server.floor_at(at).await.unwrap()
                && index == at
                && floor.anchor().id::<Sha256>() == v3_id
            {
                break floor;
            }
            harness.settle(Duration::from_millis(10)).await;
        };
        server.prune(at).await.unwrap();

        // Node 1 has acknowledged only view 1 (index 1) and never received views 2 or 3.
        harness.start(1).await;
        let follower = harness.mailbox(1);
        harness.script.stage(&follower, 0).await;
        harness.script.prove(&follower, 0);
        harness.wait_boundaries(1, 1).await;
        harness
            .wait_progress(1, |progress| progress.acknowledged == at)
            .await;

        // Installing the peer's newer empty floor at the same output index succeeds even though
        // view 3's history is not yet in node 1's index.
        follower.install_floor(floor_v3.clone()).await.unwrap();
        assert_eq!(follower.progress().await.unwrap().floor, Some(v3_id));

        // Re-installing the same floor or any older empty/non-empty floor at index 1 is rejected.
        let boundary = harness.script.tips[1].clone();
        let floor_v1 = harness.script.views[0].floor(boundary.clone());
        let floor_v2 = harness.script.views[1].floor(boundary);
        for stale in [floor_v1, floor_v2, floor_v3] {
            assert!(matches!(
                follower.install_floor(stale).await,
                Err(Error::Rejected(_))
            ));
        }

        // Delivery resumes cleanly on view 4 after the installed empty floor.
        harness.script.stage(&follower, 3).await;
        harness.script.prove(&follower, 3);
        harness
            .wait_progress(1, |progress| progress.acknowledged == OutputIndex::new(2))
            .await;
    });
}

#[test]
fn cold_cut_prune_is_not_starved_by_concurrent_acknowledgements() {
    runner(305).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 305, 1).await;
        harness.limits.proofs_per_segment = NZU64!(3);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);

        // Deliver and acknowledge 4 views so view 1's cut entry lives in a closed segment.
        for view in 0..4 {
            harness.script.certify([1, 0]);
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        harness
            .wait_progress(0, |progress| progress.acknowledged == OutputIndex::new(4))
            .await;
        let target = OutputIndex::new(1);
        let expected_floor = harness.script.views[0].lqc.id::<Sha256>();
        while mailbox
            .floor_at(target)
            .await
            .unwrap()
            .is_none_or(|(index, _)| index != target)
        {
            harness.settle(Duration::from_millis(10)).await;
        }

        // Restart so segment 0 (holding view 1's cut entry) is cold on disk, with manual acks.
        harness.crash(0).await;
        drop(mailbox);
        harness.applications[0].set_auto(false);
        harness.start(0).await;
        let mailbox = harness.mailbox(0);

        // Queue several more views whose acknowledgements we feed continuously while prune runs.
        for view in 4..10 {
            harness.script.certify([1, 0]);
            harness.script.stage(&mailbox, view).await;
            harness.script.prove(&mailbox, view);
        }
        harness.wait_delivered(0, 6).await;

        let mut prune = Box::pin(mailbox.prune(target));
        assert!(futures::poll!(&mut prune).is_pending());
        for _ in 0..6 {
            harness.applications[0].acknowledge_next();
            harness.settle(Duration::from_millis(5)).await;
        }
        prune.await.unwrap();
        assert_eq!(
            mailbox.progress().await.unwrap().floor,
            Some(expected_floor)
        );
    });
}
