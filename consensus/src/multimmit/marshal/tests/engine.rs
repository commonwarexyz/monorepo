//! Real engine proofs, application bodies, and durable ordered delivery.

use super::{
    delivery::{body, built},
    harness::*,
};
use crate::{
    Reporter as _, Viewable as _,
    marshal::Floors,
    multimmit::{
        config::Protocol,
        epoch::{
            Selected,
            tests::{configure, departed_payments},
        },
        marshal::{
            OutputIndex,
            handoff::{Delivery, Handoff},
        },
        mocks::{
            Committee, RecordingReporter,
            cluster::{Cluster, ClusterOptions, LaunchSpec},
        },
        types::{Activity, PathLimits},
    },
    types::{Participant, View},
};
use commonware_actor::Feedback;
use commonware_cryptography::{Digestible as _, Sha256};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _};
use commonware_utils::{channel::oneshot, test_rng};
use std::{num::NonZeroU64, sync::Arc, time::Duration};

#[test]
fn payment_pass_survives_delayed_body_and_restart_at_an_open_boundary() {
    runner(395).start(|context| async move {
        let timeout = Duration::from_secs(15);
        let consensus_context = context.child("consensus");
        let mut cluster = Cluster::<S>::new_with_producers(
            &consensus_context,
            ClusterOptions {
                chain_limits: Some(vec![PathLimits::new(2, 1), PathLimits::new(0, 0)]),
                payments: true,
                min_view_duration: Some(Duration::from_millis(250)),
                ..ClusterOptions::new(395, PARTICIPANTS)
            },
            vec![Participant::new(0), Participant::new(1)],
        )
        .await;

        // Engine 0 reports to a marshal whose application holds every boundary.
        let mut harness = Harness::with_script(
            context.child("delivery"),
            Script::from_committee(cluster.fixture()),
            1,
        )
        .await;
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        let app = harness.applications[0].clone();
        app.hold_boundaries(true);
        cluster
            .launch(LaunchSpec::new(0).reporter(mailbox.clone()))
            .await;
        for node in 1..PARTICIPANTS as usize {
            cluster.start_one(node).await;
        }
        cluster.await_ready(&cluster.all_nodes()).await;
        for index in 0..CHAINS {
            cluster.app(index).log().lock().body = Some(|ctx| body(ctx).digest());
        }

        // Give both producers time to certify before the first paced proposal.
        // In a single sweep the higher-index payment must precede chain zero.
        cluster.produce_once();
        cluster.wait_finalized(&[0], &[0, 1], 1, timeout).await;
        let payment = built(&cluster, 1, 0);
        let ordinary = built(&cluster, 0, 0);
        mailbox.put_block(Arc::clone(&ordinary)).await.unwrap();

        // Consensus makes progress while the withheld payment body blocks index one.
        cluster.app(0).permit_builds(1);
        cluster.wait_finalized(&[0], &[0], 2, timeout).await;
        let next = built(&cluster, 0, 1);
        mailbox.put_block(Arc::clone(&next)).await.unwrap();
        assert!(app.delivered().is_empty());
        mailbox.put_block(Arc::clone(&payment)).await.unwrap();
        let expected = numbered(1, &[payment, ordinary, next]);
        assert_eq!(stream(&harness.wait_delivered(0, 3).await), expected);

        // Leave the boundary of the first two-block sweep unacknowledged.
        for _ in 0..400 {
            if app
                .boundaries()
                .iter()
                .any(|boundary| boundary.through.get() == 2)
            {
                break;
            }
            harness.settle(Duration::from_millis(5)).await;
        }
        let boundaries = app.boundaries();
        assert!(
            boundaries
                .iter()
                .all(|boundary| boundary.through.get() != 1)
        );
        let mut owed = boundaries
            .iter()
            .find(|boundary| boundary.through.get() == 2)
            .unwrap()
            .clone();
        for _ in boundaries
            .iter()
            .take_while(|boundary| boundary.through.get() == 0)
        {
            assert!(app.release_boundary());
        }
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 2)
            .await;

        // After a restart, marshal replays the unacknowledged block and then the owed boundary.
        cluster.crash(0).await;
        harness.crash(0).await;
        app.clear();
        app.hold_boundaries(false);
        harness.start(0).await;
        cluster
            .launch(LaunchSpec::new(0).reporter(harness.mailbox(0)))
            .await;
        cluster.await_ready(&[0]).await;
        let replayed = harness.wait_delivered(0, 1).await;
        assert_eq!(stream(&replayed), expected[2..]);
        owed.after = 0;
        assert_eq!(app.boundaries().first(), Some(&owed));
        harness
            .wait_progress(0, |progress| progress.acknowledged.get() == 3)
            .await;
    });
}

/// Selects an ending whose two payments sit on chains that depart, delivers both through a
/// reopened handoff, and returns the activated successor committee.
async fn selected_after_departure(
    context: &commonware_runtime::deterministic::Context,
) -> Committee<S> {
    let candidate = departed_payments();
    let producers = vec![Participant::new(0), Participant::new(1)];
    let mut committee = Committee::<S>::builder(32, PARTICIPANTS)
        .producers(producers.clone())
        .build();
    let template = Committee::<S>::builder(9, PARTICIPANTS)
        .producers(producers)
        .build();
    let opening: Protocol<D> = template
        .config
        .open_successor(
            &[None, None],
            crate::multimmit::epoch::PriorParticipation::fresh(PARTICIPANTS as usize),
            std::slice::from_ref(&candidate),
            |q| q.tail_len() == 2,
        )
        .unwrap();
    configure(&mut committee, opening.clone());

    // Run the successor until a descendant L-QC selects the candidate.
    let opening_context = context.child("opening");
    let mut cluster = Cluster::from_committee(
        &opening_context,
        ClusterOptions::new(9, PARTICIPANTS),
        committee.clone(),
    )
    .await;
    let reports = RecordingReporter::default();
    cluster
        .launch(LaunchSpec::new(0).reporter(reports.clone()))
        .await;
    for i in 1..PARTICIPANTS as usize {
        cluster.start_one(i).await;
    }
    cluster.await_ready(&cluster.all_nodes()).await;
    cluster
        .wait_view(&cluster.all_nodes(), View::new(4), Duration::from_secs(10))
        .await;
    let witness = reports
        .activities()
        .into_iter()
        .find_map(|event| match event {
            Activity::Proven { proof, .. } if proof.lqc().view() > View::new(1) => {
                Some(proof.lqc().clone())
            }
            _ => None,
        })
        .expect("a descendant must select the predecessor");
    let selected = Selected::verify::<Sha256, _>(
        &opening,
        &committee.verifier,
        &witness,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    for i in 0..PARTICIPANTS as usize {
        cluster.crash(i).await;
    }
    let mut boundary = Handoff::open::<Sha256, _, _>(
        context.child("link"),
        "disjoint",
        selected.clone(),
        OutputIndex::zero(),
        |_| async { panic!("every selected header must be embedded") },
    )
    .await
    .unwrap();

    // Acknowledge the first payment, reopen before the second, then finish.
    let first = boundary.pending().unwrap();
    assert!(
        matches!(first, Delivery::Payment { index, block } if index.get() == 1 && block.height().get() == 1)
    );
    boundary = boundary.acknowledge(first).await.unwrap();
    drop(boundary);
    let mut boundary = Handoff::open::<Sha256, _, _>(
        context.child("link_reopen"),
        "disjoint",
        selected,
        OutputIndex::zero(),
        |_| async { panic!("committed handoff must not rewalk headers") },
    )
    .await
    .unwrap();
    let second = boundary.pending().unwrap();
    assert_eq!(
        second,
        Delivery::Payment {
            index: OutputIndex::new(2),
            block: candidate.tips()[0],
        }
    );
    boundary = boundary.acknowledge(second).await.unwrap();
    let end = boundary.pending().unwrap();
    assert!(matches!(end, Delivery::End { through, .. } if through.get() == 2));
    let active = boundary
        .acknowledge(end)
        .await
        .unwrap()
        .activate(opening)
        .unwrap();
    configure(&mut committee, active);
    committee
}

#[test]
fn successor_delivery_keeps_the_departed_chains_indices_after_restart() {
    runner(797).start(|context| async move {
        let committee = Box::pin(selected_after_departure(&context)).await;
        let active_context = context.child("active");
        let mut cluster = Cluster::from_committee(
            &active_context,
            ClusterOptions {
                min_view_duration: Some(Duration::from_millis(150)),
                ..ClusterOptions::new(9, PARTICIPANTS)
            },
            committee.clone(),
        )
        .await;
        let mut harness = Harness::with_script(
            context.child("delivery"),
            Script::from_committee(committee),
            2,
        )
        .await;
        harness.start(0).await;
        let mailbox = harness.mailbox(0);
        assert_eq!(
            Floors::resume_index(&mailbox).await.unwrap(),
            Some(OutputIndex::new(2))
        );
        cluster
            .launch(LaunchSpec::new(0).reporter(mailbox.clone()))
            .await;
        for i in 1..PARTICIPANTS as usize {
            cluster.start_one(i).await;
        }
        cluster.await_ready(&cluster.all_nodes()).await;

        // The successor's first block takes index 3, after the departed chains' two outputs.
        cluster.app(0).log().lock().body = Some(|ctx| body(ctx).digest());
        cluster.app(0).permit_builds(1);
        cluster
            .wait_finalized(&[0], &[0], 1, Duration::from_secs(10))
            .await;
        let first = built(&cluster, 0, 0);
        mailbox.put_block(first.clone()).await.unwrap();
        assert_eq!(
            stream(&harness.wait_delivered(0, 1).await),
            numbered(3, &[first])
        );
        harness
            .wait_progress(0, |p| p.acknowledged.get() == 3)
            .await;
        let target = OutputIndex::new(3);
        let floor = loop {
            if let Some((index, floor)) = Floors::floor_at(&mailbox, target).await.unwrap()
                && index == target
            {
                break floor;
            }
            harness.settle(Duration::from_millis(10)).await;
        };

        harness.start(1).await;
        let follower = harness.mailbox(1);
        let (commit, committed) = oneshot::channel();
        assert_eq!(
            Floors::install(&follower, floor.clone(), OutputIndex::new(2), commit)
                .await
                .unwrap(),
            None
        );
        assert!(committed.await.is_err());
        let (commit, committed) = oneshot::channel();
        assert_eq!(
            Floors::install(&follower, floor, target, commit)
                .await
                .unwrap(),
            Some(target)
        );
        assert!(committed.await.is_ok());
        assert_eq!(Floors::resume_index(&follower).await.unwrap(), Some(target));

        // A restart keeps the acknowledged index, and no floor exists at index 1.
        cluster.crash(0).await;
        harness.crash(0).await;
        harness.start(0).await;
        let reopened = harness.mailbox(0);
        assert_eq!(reopened.progress().await.unwrap().acknowledged.get(), 3);
        assert!(
            reopened
                .floor_at(OutputIndex::new(1))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn a_late_closing_proof_opens_the_same_boundary_without_its_parent() {
    runner(798).start(|context| async move {
        let mut committee = Committee::<S>::builder(8, PARTICIPANTS)
            .producers(vec![Participant::new(0), Participant::new(1)])
            .build();

        // Every view from the first is a closing view.
        let genesis = committee.config.genesis().clone();
        let parameters = committee
            .config
            .parameters()
            .as_ref()
            .clone()
            .with_closing_view::<S, D>(NonZeroU64::MIN)
            .unwrap();
        configure(
            &mut committee,
            Protocol::from_parameters(Arc::new(parameters), genesis).unwrap(),
        );
        let closing_context = context.child("closing");
        let mut cluster = Cluster::from_committee(
            &closing_context,
            ClusterOptions::new(8, PARTICIPANTS),
            committee.clone(),
        )
        .await;
        let reporter = RecordingReporter::default();
        cluster
            .launch(LaunchSpec::new(0).reporter(reporter.clone()))
            .await;
        for node in 1..PARTICIPANTS as usize {
            cluster.start_one(node).await;
        }
        cluster.await_ready(&cluster.all_nodes()).await;
        cluster
            .wait_view(&[0], View::new(6), Duration::from_secs(10))
            .await;

        // Take the first closing proof and the latest, a descendant of it.
        let mut proofs = reporter.activities().into_iter().filter_map(|activity| {
            let Activity::Proven { proof, fact, .. } = activity else {
                return None;
            };
            Some((proof, fact))
        });
        let first = proofs
            .next()
            .expect("engine must report a first closing proof");
        let last = proofs
            .next_back()
            .expect("engine must report a closing descendant");
        assert!(first.0.lqc().view() < last.0.lqc().view());
        let history = first.0.lqc().leader().history();
        let mut harness = Harness::with_script(
            context.child("delivery"),
            Script::from_committee(committee),
            2,
        )
        .await;

        // Use distinct partitions and run only one node at a time. Neither
        // store can obtain a missing record from its peer.
        for (node, (proof, fact)) in [first, last].into_iter().enumerate() {
            harness.start(node).await;
            let id = proof.id();
            assert_eq!(
                harness.mailbox(node).report(Activity::Proven {
                    proof,
                    fact,
                    records: Arc::from([]),
                }),
                Feedback::Ok
            );
            harness.settle(Duration::from_millis(500)).await;
            assert_eq!(
                harness.applications[node].boundaries(),
                [Closed {
                    through: OutputIndex::zero(),
                    record: history,
                    after: 0,
                }],
                "node {node} must report exactly the opening boundary"
            );
            harness.crash(node).await;
            harness.start(node).await;
            assert!(
                harness
                    .mailbox(node)
                    .get_certificate(id)
                    .await
                    .unwrap()
                    .is_some()
            );
            harness.settle(Duration::from_millis(500)).await;
            assert_eq!(harness.applications[node].boundaries().len(), 1);
            harness.crash(node).await;
        }
    });
}
