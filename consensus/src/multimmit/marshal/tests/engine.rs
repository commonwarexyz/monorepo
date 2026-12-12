//! Real engine proofs, application bodies, and durable ordered delivery.

use super::harness::*;
use crate::{
    Heightable as _,
    multimmit::{
        mocks::cluster::{Cluster, ClusterOptions, LaunchSpec},
        testing::TestBody,
        types::{Context, PathLimits},
    },
    types::Participant,
};
use commonware_cryptography::Digestible as _;
use commonware_runtime::{Runner as _, Supervisor as _};
use std::{sync::Arc, time::Duration};

fn body(context: Context<D>) -> TestBody {
    TestBody::new(
        context.parent(),
        context.height(),
        u64::from(context.chain().get()),
    )
}

fn built(cluster: &Cluster<S>, index: usize, position: usize) -> Arc<TestBlock> {
    let (context, commitment) = cluster.app(index).log().lock().builds[position];
    let block = TestBlock::from_context(context, body(context));
    assert_eq!(block.header().body_digest(), commitment);
    Arc::new(block)
}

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
