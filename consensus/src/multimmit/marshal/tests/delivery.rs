//! Audits delivery from live engines with a split validator.

use super::harness::*;
use crate::{
    Heightable as _,
    multimmit::{
        fuzz::ByteSchedule,
        mocks::cluster::{Cluster, ClusterOptions, LaunchSpec},
        twins::launch_delivery_twins,
        types::{Context, PathLimits},
    },
    types::Participant,
};
use commonware_cryptography::Digestible as _;
use commonware_runtime::{Runner as _, Supervisor as _};
use std::{sync::Arc, time::Duration};

pub(super) fn body(context: Context<D>) -> TestBody {
    TestBody((context.height().get() << 1) | u64::from(context.chain().get()))
}

pub(super) fn built(cluster: &Cluster<S>, index: usize, position: usize) -> Arc<TestBlock> {
    let (context, commitment) = cluster.app(index).log().lock().builds[position];
    let block = TestBlock::from_context(context, body(context));
    assert_eq!(block.header().body_digest(), commitment);
    Arc::new(block)
}

const HONEST: [usize; 5] = [0, 1, 2, 3, 4];
const TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) fn exercise(input: &[u8]) {
    let seed = u64::from_le_bytes(ByteSchedule::padded(input).take());
    let mut schedule = ByteSchedule::cycling(input);
    runner(seed).start(move |context| async move {
        let restarting = 2 + schedule.index() % 3;
        let cut = schedule.index() % 2;
        let depth = 1 + u32::from(schedule.byte() % 4);
        let consensus_context = context.child("consensus");
        let mut cluster = Cluster::<S>::new_with_producers(
            &consensus_context,
            ClusterOptions {
                chain_limits: Some(vec![PathLimits::new(depth, 1), PathLimits::new(0, 0)]),
                payments: true,
                jitter: Duration::from_millis(u64::from(schedule.byte() % 4)),
                min_view_duration: Some(Duration::from_millis(250)),
                ..ClusterOptions::new(seed, PARTICIPANTS)
            },
            vec![Participant::new(0), Participant::new(1)],
        )
        .await;
        cluster.set_journal_capacity(commonware_utils::NZUsize!(1 + schedule.index() % 8));
        let mut harness = Harness::with_script(
            context.child("delivery"),
            Script::from_committee(cluster.fixture()),
            HONEST.len(),
        )
        .await;
        harness.limits.max_pending_acks = commonware_utils::NZUsize!(1 + schedule.index() % 4);
        harness.limits.max_fetch_bytes = harness.limits.max_response_bytes;
        harness.limits.max_serving = commonware_utils::NZUsize!(1 + schedule.index() % 3);
        for _ in 0..PARTICIPANTS {
            cluster.reserve_slot("");
        }
        for i in HONEST {
            harness.start(i).await;
            cluster
                .launch(LaunchSpec::new(i).reporter(harness.mailbox(i)))
                .await;
        }
        let masks = (0..1 + schedule.index() % 6)
            .map(|_| (schedule.byte(), schedule.byte()))
            .collect::<Vec<_>>();
        launch_delivery_twins(&context, &mut cluster, HONEST.len(), &masks).await;
        cluster.await_ready(&HONEST).await;
        for producer in 0..CHAINS {
            cluster.app(producer).log().lock().body = Some(|ctx| body(ctx).digest());
        }
        // Both chains certify before the first paced proposal. The next build is
        // withheld until this sweep finalizes, so the expected order is external.
        let app = harness.applications[restarting].clone();
        app.set_auto(false);
        cluster.produce_once();
        cluster.wait_finalized(&HONEST, &[0, 1], 1, TIMEOUT).await;
        let mut blocks = vec![built(&cluster, 1, 0), built(&cluster, 0, 0)];
        let first = schedule.index() % 2;
        for i in [first, 1 - first] {
            let source = schedule.index() % HONEST.len();
            harness
                .mailbox(source)
                .put_block(blocks[i].clone())
                .await
                .unwrap();
            harness
                .settle(Duration::from_millis(u64::from(schedule.byte())))
                .await;
        }
        harness.wait_delivered(restarting, 1).await;
        if cut == 1 {
            assert_eq!(app.acknowledge_next().unwrap().get(), 1);
            harness.wait_delivered(restarting, 2).await;
            harness
                .wait_progress(restarting, |p| p.acknowledged.get() == 1)
                .await;
        }
        cluster.crash_observing(restarting, Some(&HONEST)).await;
        harness.crash(restarting).await;
        let before = stream(&app.delivered());
        assert_eq!(before, numbered(1, &blocks[..before.len()]));
        app.clear();
        app.set_auto(true);
        harness.start(restarting).await;
        cluster
            .launch(LaunchSpec::new(restarting).reporter(harness.mailbox(restarting)))
            .await;
        cluster.await_ready(&[restarting]).await;

        // Require new finality after recovery. Single-chain sweeps make each
        // subsequent index independent of proposal timing.
        let mut heights = [1, 1];
        for _ in 0..1 + schedule.index() % 3 {
            let chain = schedule.index() % 2;
            cluster.app(chain).permit_builds(1);
            heights[chain] += 1;
            cluster
                .wait_finalized(&HONEST, &[chain as u32], heights[chain], TIMEOUT)
                .await;
            let block = built(&cluster, chain, heights[chain] as usize - 1);
            harness
                .mailbox(schedule.index() % HONEST.len())
                .put_block(block.clone())
                .await
                .unwrap();
            blocks.push(block);
        }
        let expected = numbered(1, &blocks);
        for i in HONEST {
            harness
                .wait_progress(i, |p| p.acknowledged.get() == blocks.len() as u64)
                .await;
            let base = if i == restarting { cut } else { 0 };
            assert_eq!(
                stream(&harness.applications[i].delivered()),
                expected[base..],
                "honest replica {i}"
            );
        }
        // Splitting the initial sweep at the ordinary block would make the
        // payment comparison ambiguous even if its indices happened to agree.
        let boundaries = harness.applications[0].boundaries();
        assert!(boundaries.iter().any(|b| b.through.get() == 2));
        assert!(boundaries.iter().all(|b| b.through.get() != 1));
        super::live::check_limits(&harness);
    });
}

#[test]
fn split_validator_delivery_replays_only_unacknowledged_indices() {
    exercise(&[2, 1, 3, 1, 2, 1, 5, 19, 12]);
    exercise(&[]);
}
