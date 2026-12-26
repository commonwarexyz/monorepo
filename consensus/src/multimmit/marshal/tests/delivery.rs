//! Audits delivery from live engines with a split validator.

use super::harness::*;
use crate::{
    Heightable as _, Reporter,
    multimmit::{
        fuzz::ByteSchedule,
        mocks::{
            Fixture,
            cluster::{Cluster, ClusterOptions, LaunchSpec},
        },
        twins::launch_delivery_twins,
        types::{Activity, Context, PathLimits},
    },
    types::Participant,
};
use commonware_actor::Feedback;
use commonware_cryptography::Digestible as _;
use commonware_runtime::{Runner as _, Supervisor as _};
use commonware_utils::sync::Mutex;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// Returns the deterministic body of the block built in `context`.
pub(super) fn body(context: Context<D>) -> TestBody {
    TestBody((context.height().get() << 1) | u64::from(context.chain().get()))
}

/// Returns the block that producer `index` built at `position`, checking its body commitment.
pub(super) fn built(
    cluster: &Cluster<impl Fixture>,
    index: usize,
    position: usize,
) -> Arc<TestBlock> {
    let (context, commitment) = cluster.app(index).log().lock().builds[position];
    let block = TestBlock::from_context(context, body(context));
    assert_eq!(block.header().body_digest(), commitment);
    Arc::new(block)
}

/// Honest participants. The remaining participant runs as split twins.
const HONEST: [usize; 5] = [0, 1, 2, 3, 4];

/// Longest wait for finality.
const TIMEOUT: Duration = Duration::from_secs(20);

/// The chain heights of each history record the honest engines reported, by commitment.
type Records = Arc<Mutex<BTreeMap<D, [u64; CHAINS]>>>;

/// Records every history record a running engine reports, before marshal expands it.
///
/// One engine reports only the records it can reconstruct. Marshals exchange no others, so
/// together the engines report every record that opens the order.
#[derive(Clone)]
struct ObserveRecords {
    mailbox: TestMailbox,
    records: Records,
}

impl Reporter for ObserveRecords {
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Activity::HistoryAccepted {
            commitment, record, ..
        } = &activity
        {
            self.records.lock().insert(
                *commitment,
                std::array::from_fn(|i| record.tips()[i].height().get()),
            );
        }
        self.mailbox.report(activity)
    }
}

/// Runs the delivery scenario that `input` drives and returns the first record's chain heights.
pub(crate) fn exercise(input: &[u8]) -> [u64; CHAINS] {
    run(input, None)
}

fn run(input: &[u8], first_producer: Option<usize>) -> [u64; CHAINS] {
    let seed = u64::from_le_bytes(ByteSchedule::padded(input).take());
    let mut schedule = ByteSchedule::cycling(input);
    runner(seed).start(move |context| async move {
        // Draw the restarting node, its acknowledgement cut and the pipeline depth from the input.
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

        // Launch the honest engines over their marshals, then the twins.
        let records = Records::default();
        for i in HONEST {
            harness.start(i).await;
            let spec = LaunchSpec::new(i);
            let reporter = ObserveRecords {
                mailbox: harness.mailbox(i),
                records: Arc::clone(&records),
            };
            cluster.launch(spec.reporter(reporter)).await;
        }
        let masks = (0..1 + schedule.index() % 6)
            .map(|_| (schedule.byte(), schedule.byte()))
            .collect::<Vec<_>>();
        launch_delivery_twins(&context, &mut cluster, HONEST.len(), &masks).await;
        cluster.await_ready(&HONEST).await;
        for producer in 0..CHAINS {
            cluster.app(producer).log().lock().body = Some(|ctx| body(ctx).digest());
        }
        let app = harness.applications[restarting].clone();
        app.set_auto(false);

        // Stagger production to force a single-chain opening, or let both producers race.
        if let Some(first) = first_producer {
            cluster.app(first).permit_builds(1);
            cluster
                .wait_finalized(&HONEST, &[first as u32], 1, TIMEOUT)
                .await;
            cluster.app(1 - first).permit_builds(1);
        } else {
            cluster.produce_once();
        }
        cluster.wait_finalized(&HONEST, &[0, 1], 1, TIMEOUT).await;

        // Stage both first blocks, each on a drawn honest node.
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

        // The restarting node acknowledges the first block only on a cut, then crashes and
        // restarts with automatic acknowledgement.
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
        assert!((1..=2).contains(&before.len()));
        app.clear();
        app.set_auto(true);
        harness.start(restarting).await;
        let reporter = ObserveRecords {
            mailbox: harness.mailbox(restarting),
            records: Arc::clone(&records),
        };
        cluster
            .launch(LaunchSpec::new(restarting).reporter(reporter))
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

        // Marshal closes the first nonempty record after the blocks it placed. Each producer had
        // one build credit, so that record places the first block of one chain or of both.
        let first_closed = |node: usize| {
            harness.applications[node]
                .boundaries()
                .into_iter()
                .find(|closed| closed.through.get() > 0)
                .expect("a delivered stream must close its first record")
        };
        harness
            .wait_progress(0, |p| p.acknowledged.get() == blocks.len() as u64)
            .await;
        let closed = first_closed(0);
        let opening = *records
            .lock()
            .get(&closed.record)
            .expect("some engine must report the record that opens the order");
        assert!(opening.iter().all(|height| *height <= 1));
        let placed = opening.iter().sum::<u64>();
        assert_eq!(
            (closed.through.get(), closed.after as u64),
            (placed, placed)
        );

        // Only a first record advancing the ordinary chain alone puts its block first.
        // When both advance together, payment wins despite its higher chain index.
        if opening == [1, 0] {
            blocks.swap(0, 1);
        }
        assert_eq!(before, numbered(1, &blocks[..before.len()]));
        let expected = numbered(1, &blocks);
        for i in HONEST {
            harness
                .wait_progress(i, |p| p.acknowledged.get() == blocks.len() as u64)
                .await;
            let base = if i == restarting { cut } else { 0 };
            assert_eq!(
                stream(&harness.applications[i].delivered()),
                expected[base..],
                "honest replica {i} must deliver the expected stream"
            );
            if i != restarting {
                assert_eq!(first_closed(i), closed);
            }
        }

        // The second block closes its own record, even after a single-block opening.
        let boundaries = harness.applications[0].boundaries();
        assert!(boundaries.iter().any(|b| b.through.get() == 2));
        super::live::check_limits(&harness);
        opening
    })
}

#[test]
fn split_validator_delivery_replays_only_unacknowledged_indices() {
    assert_eq!(run(&[0xe9], Some(0)), [1, 0]);
    assert_eq!(run(&[0xe9], Some(1)), [0, 1]);
    assert_eq!(exercise(&[2, 1, 3, 1, 2, 1, 5, 19, 12]), [1, 1]);
    assert_eq!(exercise(&[]), [1, 1]);
}
