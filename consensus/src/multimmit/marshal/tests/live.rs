//! Bounded peer, storage and application schedules over a real Marshal.

use super::harness::*;
use crate::{
    Reporter as _,
    multimmit::{
        fuzz::ByteSchedule,
        marshal::{Error, Key, OutputIndex, wire},
        mocks::Fixture,
        types::Activity,
    },
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::Sha256;
use commonware_resolver::{Consumer as _, Delivery, Outcome};
use commonware_runtime::{Metrics as _, Runner as _, telemetry::metrics::metric_samples};
use commonware_utils::{NZUsize, vec::NonEmptyVec};
use std::{num::NonZeroU16, sync::Arc, time::Duration};

/// Checks that every budget's sampled peaks, including those of stopped incarnations, stay
/// within its limit.
pub(super) fn check_limits<C: Fixture>(harness: &Harness<C>) {
    let metrics = harness.context.encode();
    let limits = harness.limits;
    for (name, limit) in [
        ("ledger_fetch_bytes_peak", limits.max_fetch_bytes),
        ("ledger_staged_bytes_peak", limits.max_staged_bytes),
        ("ledger_pending_acks_peak", limits.max_pending_acks),
        ("ledger_serving_peak", limits.max_serving),
        ("ledger_certificate_verifications_peak", limits.max_serving),
    ] {
        let mut samples = metric_samples(&metrics, name).peekable();
        assert!(samples.peek().is_some(), "metric {name} must be sampled");
        for (labels, value) in samples {
            assert!(
                value.parse::<usize>().unwrap() <= limit.get(),
                "{name}{labels} = {value} must not exceed {limit}"
            );
        }
    }
}

/// Keeps one storage write outstanding while peer demand and a second admission compete.
async fn stall(harness: &mut Harness, blocks: &[Arc<TestBlock>], crash: bool, delay: u8) {
    let mailbox = harness.mailbox(1);
    let gate = harness.nodes[1].as_ref().unwrap().opens.arm();
    let stage = mailbox.stage_block(blocks[0].clone(), None).await.unwrap();
    gate.blocked.await.unwrap();
    let mut missing = Box::pin(mailbox.fetch_block(blocks[1].reference()));
    assert!(futures::poll!(&mut missing).is_pending());
    harness
        .settle(Duration::from_millis(u64::from(delay) + 1))
        .await;
    assert!(matches!(
        mailbox.stage_block(blocks[1].clone(), None).await,
        Err(Error::Busy)
    ));

    // A well-formed response for a different head cannot discharge this fetch.
    let mut bridge = harness.nodes[1].as_ref().unwrap().bridge.clone();
    let wrong = bridge.deliver(
        Delivery {
            key: Key::Blocks {
                head: blocks[1].reference(),
                len: NonZeroU16::MIN,
            },
            subscribers: NonEmptyVec::new(((), tracing::Span::none())),
        },
        wire::encode_blocks::<Sha256, TestBody>(&blocks[..1]),
    );
    assert_eq!(wrong.await.unwrap(), Outcome::Invalid);
    assert!(futures::poll!(&mut missing).is_pending());

    // A crash fails both waiters. Otherwise the stalled write completes.
    if crash {
        harness.crash(1).await;
        assert!(matches!(stage.wait().await, Err(Error::Closed)));
        assert!(matches!(missing.await, Err(Error::Closed)));
        harness.start(1).await;
    } else {
        drop(missing);
        gate.release.send(()).unwrap();
        stage.wait().await.unwrap();
    }
}

/// A replacement joins the verification that lost its first caller. Only the second peer can
/// serve a retry after a negative verdict blocks the first peer.
///
/// Node 1 must turn away peer proofs of the certificate, so that only its fetches verify it.
async fn resolve(harness: &mut Harness, view: usize, invalid: bool, delay: u8) {
    let mailbox = harness.mailbox(1);
    let expected = &harness.script.views[view].lqc;
    let id = expected.id::<Sha256>();
    let gate = harness.nodes[1].as_ref().unwrap().verifier.clone();
    let release = gate.pause(id);
    let mut first = Box::pin(mailbox.fetch_certificate(id));
    assert!(futures::poll!(&mut first).is_pending());
    while gate.started(id) == 0 {
        harness.settle(Duration::from_millis(5)).await;
    }
    drop(first);
    harness
        .settle(Duration::from_millis(u64::from(delay)))
        .await;
    let mut replacement = Box::pin(mailbox.fetch_certificate(id));
    assert!(futures::poll!(&mut replacement).is_pending());
    mailbox.progress().await.unwrap();
    assert_eq!(gate.started(id), 1);
    if invalid {
        harness.start(2).await;
        seed_holder(harness, 2).await;
    }
    release
        .send(if invalid { Err(Rejected) } else { Ok(()) })
        .unwrap();
    assert_eq!(replacement.await.unwrap(), harness.script.views[view].lqc);
    assert_eq!(gate.started(id), 1 + usize::from(invalid));
}

/// Stages and proves every view on `node`, then waits until it delivers the whole script.
async fn seed_holder(harness: &Harness, node: usize) {
    let holder = harness.mailbox(node);
    for view in 0..harness.script.views.len() {
        harness.script.stage(&holder, view).await;
        harness.script.prove(&holder, view);
    }
    let expected = harness.script.ordered();
    assert_eq!(
        stream(&harness.wait_delivered(node, expected.len()).await),
        numbered(1, &expected)
    );
}

/// Releases every tip, prunes node 1 to a durable floor chosen by `view`, and checks after a
/// restart that the floor's tips remain and the first block is gone.
async fn prune(harness: &mut Harness, view: usize) {
    let mut client = harness.mailbox(1);
    for tip in harness.script.tips.last().unwrap() {
        client.report(Activity::CertificateRecorded {
            certified: *tip,
            released: tip.height(),
        });
    }

    // A bare proof lets the follower walk the history without acquiring every
    // intermediate L-QC. Only a stored proof can supply a prune boundary.
    let ends = harness
        .script
        .views
        .iter()
        .scan(0u64, |end, certified| {
            *end += certified.ordered().len() as u64;
            Some(OutputIndex::new(*end))
        })
        .collect::<Vec<_>>();
    let latest = *ends.last().unwrap();
    let mut available = None;
    for _ in 0..200 {
        if let Some((at, floor)) = client.floor_at(latest).await.unwrap()
            && at == latest
        {
            available = Some((at, floor));
            break;
        }
        harness.settle(Duration::from_millis(10)).await;
    }
    let latest = available.expect("the latest proof must become durable");
    let requested = client.floor_at(ends[view]).await.unwrap();
    if let Some((at, _)) = &requested {
        assert!(*at <= ends[view]);
    }
    let (index, floor) = requested.filter(|(at, _)| *at > ends[0]).unwrap_or(latest);
    let view = ends
        .iter()
        .position(|end| *end == index)
        .expect("floor must end a certified sweep");
    assert_eq!(floor.anchor(), harness.script.views[view].lqc.as_ref());
    assert_eq!(floor.emitted(), harness.script.tips[view + 1]);
    client.prune(index).await.unwrap();
    harness.crash(1).await;
    harness.start(1).await;
    let client = harness.mailbox(1);
    assert!(
        client
            .get_block(harness.script.views[0].blocks[0][0].reference())
            .await
            .unwrap()
            .is_none()
    );
    for tip in &harness.script.tips[view + 1] {
        assert_eq!(
            client.get_block(*tip).await.unwrap().unwrap().reference(),
            *tip
        );
    }
}

/// Runs the live schedule that `input` drives over three nodes.
pub(crate) fn exercise(input: &[u8]) {
    let mut schedule = ByteSchedule::cycling(input);
    let seed = u64::from_le_bytes(ByteSchedule::padded(input).take());
    runner(seed).start(move |context| async move {
        let flags = schedule.byte();
        let mut harness = if flags & 1 == 0 {
            Harness::new(context, seed, 3).await
        } else {
            Harness::with_payments(context, seed, 3).await
        };

        // Certify a drawn number of views and size the limits to the largest block.
        let views = 3 + schedule.index() % 4;
        for _ in 0..views {
            harness
                .script
                .certify([1 + schedule.index() % 3, 1 + schedule.index() % 2]);
        }
        let blocks = harness.script.ordered();
        let expected = numbered(1, &blocks);
        let size = blocks.iter().map(|b| b.encode_size()).max().unwrap();
        harness.limits.max_block_bytes = NZUsize!(size);
        harness.limits.max_staged_bytes = NZUsize!(size);
        harness.limits.max_fetch_bytes = NZUsize!(size * (1 + schedule.index() % 3));
        harness.limits.max_pending_acks = NZUsize!(1 + schedule.index() % 5);
        harness.limits.max_serving = NZUsize!(1 + schedule.index() % 3);

        // Draw the stall and the certificate node 1 may resolve here, in input order, so that
        // node 1 turns away peer proofs of that certificate from its first start until the
        // resolution ends.
        let stalled = schedule.byte();
        let resolved = (flags & 4 == 0).then(|| schedule.index() % views);
        let target = resolved.map(|view| harness.script.views[view].lqc.id::<Sha256>());
        harness.refuse_proofs(1, target);

        // Stall node 1's first write, then seed node 0 with the whole history.
        harness.start(0).await;
        harness.start(1).await;
        stall(&mut harness, &blocks, flags & 2 != 0, stalled).await;
        seed_holder(&harness, 0).await;

        // Node 1 either installs the first floor or resolves a certificate through a paused
        // verification.
        let client = harness.mailbox(1);
        let app = harness.applications[1].clone();
        app.set_auto(false);
        let base = match resolved {
            None => {
                let floor = harness.script.views[0].floor(harness.script.tips[1].clone());
                client.install_floor(floor).await.unwrap();
                harness.script.views[0].ordered().len()
            }
            Some(view) => {
                // Consensus reports nothing yet, so a long enough wait makes marshal ask peers for a
                // newer proof while the certificate fetch runs.
                if flags & 16 != 0 {
                    harness
                        .settle(Duration::from_millis(8 * u64::from(schedule.byte())))
                        .await;
                }
                resolve(&mut harness, view, flags & 8 != 0, schedule.byte()).await;
                harness.refuse_proofs(1, None);
                0
            }
        };

        // Prove the views in a drawn order, each bare or with its record, and some twice.
        let mut order: Vec<_> = (0..views).collect();
        schedule.shuffle(&mut order);
        for view in order {
            let command = schedule.byte();
            if command & 1 == 0 {
                harness.script.prove_bare(&client, view);
            } else {
                harness.script.prove(&client, view);
            }
            if command & 2 != 0 {
                harness.script.prove(&client, view);
            }
            harness
                .settle(Duration::from_millis(u64::from(command >> 2)))
                .await;
        }

        // Stop with at least one delivered but unacknowledged block. Compare each
        // incarnation separately so a duplicate cannot disappear in a set union.
        let cut = base + schedule.index() % (blocks.len() - base);
        for i in base..cut {
            harness.wait_delivered(1, i - base + 1).await;
            assert_eq!(app.acknowledge_next().unwrap().get(), i as u64 + 1);
        }
        harness.wait_delivered(1, cut - base + 1).await;
        harness
            .wait_progress(1, |p| p.acknowledged.get() == cut as u64)
            .await;
        check_limits(&harness);
        harness.crash(1).await;
        let before = stream(&app.delivered());
        assert_eq!(before, expected[base..base + before.len()]);

        // After a restart, the newest bare proof completes delivery, and a prune leaves the
        // delivered stream unchanged.
        app.clear();
        app.set_auto(true);
        harness.start(1).await;
        harness.script.prove_bare(&harness.mailbox(1), views - 1);
        harness
            .wait_progress(1, |p| p.acknowledged.get() == blocks.len() as u64)
            .await;
        assert_eq!(stream(&app.delivered()), expected[cut..]);
        prune(&mut harness, 1 + schedule.index() % (views - 1)).await;
        check_limits(&harness);
        assert_eq!(stream(&app.delivered()), expected[cut..]);
    });
}

/// A peer that supplies a proof this node cannot judge yet stays available for the retry.
#[test]
fn an_unresolved_proof_never_blocks_its_only_supplier() {
    runner(831).start(|context| async move {
        let mut harness = Harness::new(context, 831, 2).await;
        harness.script.certify([1, 1]);
        for node in 0..2 {
            harness.start(node).await;
        }
        seed_holder(&harness, 0).await;
        let gate = harness.nodes[1].as_ref().unwrap().verifier.clone();
        let expected = Arc::clone(&harness.script.views[0].lqc);
        let id = expected.id::<Sha256>();
        gate.pause(id).send(Err(Unresolved)).unwrap();
        let fetched = harness.mailbox(1).fetch_certificate(id).await.unwrap();
        assert_eq!(fetched, expected);
        assert!(gate.started(id) > 1);
        assert!(harness.blocked().await.is_empty());
    });
}

#[test]
fn live_schedules_cover_retry_install_and_interrupted_append() {
    for seed in [
        &[0, 4, 2, 1, 3][..],
        &[11, 1, 2, 3],
        &[7, 3, 0, 2, 1],
        &[0xc0, 1, 0],
        // A quiet-period proof is verified while the requested certificate is.
        &[24, 230, 0],
        &[17, 230, 0],
        &[83, 230, 119],
        &[251, 119, 236],
        &[0xff; 8],
    ] {
        exercise(seed);
    }
}

#[test]
fn a_refused_proof_of_the_target_leaves_its_fetch_counts_exact() {
    runner(17).start(|context| async move {
        let mut harness = Harness::new(context, 17, 3).await;
        for _ in 0..3 {
            harness.script.certify([1, 1]);
        }
        // A second verification slot lets a duplicate fetch start a verification.
        harness.limits.max_serving = NZUsize!(2);
        let expected = Arc::clone(&harness.script.views.last().unwrap().lqc);
        let id = expected.id::<Sha256>();
        harness.refuse_proofs(1, Some(id));
        harness.start(0).await;
        harness.start(1).await;
        seed_holder(&harness, 0).await;

        // Once consensus is quiet, node 1 asks its peer for the proof after genesis, which
        // carries the newest view's L-QC. The refused proof neither starts a verification nor
        // takes the pause armed for the fetch.
        let gate = harness.nodes[1].as_ref().unwrap().verifier.clone();
        let release = gate.pause(id);
        harness.settle(Duration::from_secs(3)).await;
        assert!(harness.refused_proofs(1) > 0);
        assert_eq!(gate.started(id), 0);

        // The fetch takes the pause. While it is held, peers keep offering the refused proof,
        // and a replacement caller joins the running verification instead of fetching again.
        let mailbox = harness.mailbox(1);
        let mut first = Box::pin(mailbox.fetch_certificate(id));
        assert!(futures::poll!(&mut first).is_pending());
        while gate.started(id) == 0 {
            harness.settle(Duration::from_millis(5)).await;
        }
        drop(first);
        let refused = harness.refused_proofs(1);
        harness.settle(Duration::from_millis(300)).await;
        let mut replacement = Box::pin(mailbox.fetch_certificate(id));
        assert!(futures::poll!(&mut replacement).is_pending());
        harness.settle(Duration::from_millis(500)).await;
        while harness.refused_proofs(1) == refused {
            harness.settle(Duration::from_millis(50)).await;
        }
        assert_eq!(gate.started(id), 1);

        release.send(Ok(())).unwrap();
        assert_eq!(replacement.await.unwrap(), expected);
        harness.settle(Duration::from_millis(500)).await;
        assert_eq!(gate.started(id), 1);
    });
}

#[test]
fn quiet_period_proof_is_not_a_fetch_retry() {
    // Node 1 verifies a quiet-period peer proof of another view while it resolves the fetch.
    exercise(&[0x5b, 0x29, 0xbd, 0xfe]);
    exercise(&[
        0x98, 0x07, 0x7a, 0x81, 0xa7, 0x1b, 0x3e, 0xe9, 0x32, 0x3b, 0x35, 0x95, 0x2f, 0x21, 0x35,
        0x0f, 0xa2, 0xff, 0x91, 0xff, 0xb8, 0x3a, 0xeb, 0x13,
    ]);
}

#[test]
fn the_largest_seed_builds_a_committee() {
    // The input maps to seed u64::MAX, from which the mock derives one genesis tip per chain.
    exercise(&[0xff; 8]);
}
