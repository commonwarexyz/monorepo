//! External orchestration of two overlapping Multimmit committees.
//!
//! Run with `cargo run -p commonware-log-multimmit --example epochs`.
//! The empty first epoch makes the entire candidate log available as soon
//! as its closing quorum arrives. For a nonempty log, transfer and durably
//! execute its exact prefix before attesting possession.

use commonware_consensus::{
    Epochable, Viewable,
    multimmit::{
        config::Protocol,
        epoch::{Candidate, Selected},
        marshal::{
            OutputIndex,
            handoff::{Delivery, Handoff},
        },
        mocks::{
            Bls, Committee, Ed25519, Fixture, RecordingReporter,
            cluster::{Cluster, ClusterOptions, LaunchSpec},
        },
        types::{Activity, Lqc},
    },
    types::{Participant, View},
};
use commonware_cryptography::{Sha256, bls12381::primitives::variant::MinPk, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, Supervisor, deterministic};
use commonware_utils::{TestRng, test_rng};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc, time::Duration};

/// Deal the native roles from the epoch descriptor, then launch each validator
/// on its own network and journal partition.
async fn launch<S: Fixture>(
    context: &deterministic::Context,
    mut committee: Committee<S>,
    protocol: Protocol<Digest>,
) -> (Cluster<S>, RecordingReporter<S, Digest>) {
    let epoch = protocol.epoch().get();
    (committee.signers, committee.verifier) = S::committee(
        &mut TestRng::new(epoch),
        protocol.parameters(),
        &committee.network_keys,
    );
    committee.config = protocol;
    let mut network =
        Cluster::from_committee(context, ClusterOptions::new(epoch, 6), committee).await;
    let reports = RecordingReporter::default();
    network
        .launch(LaunchSpec::new(0).reporter(reports.clone()))
        .await;
    for i in 1..6 {
        network.start_one(i).await;
    }
    network.await_ready(&network.all_nodes()).await;
    (network, reports)
}

async fn finalized<S: Fixture>(
    network: &mut Cluster<S>,
    reports: &RecordingReporter<S, Digest>,
    first: View,
) -> Lqc<S, Digest> {
    network
        .wait_view(
            &network.all_nodes(),
            View::new(first.get() + 3),
            Duration::from_secs(10),
        )
        .await;
    reports
        .activities()
        .into_iter()
        .find_map(|event| match event {
            Activity::Proven { proof, .. } if proof.lqc().view() >= first => {
                Some(proof.lqc().clone())
            }
            _ => None,
        })
        .expect("the demo committee must finalize")
}

fn main() {
    deterministic::Runner::default().start(|context| async move {
        type Source = Bls<MinPk>;
        let prior = Committee::<Source>::builder(8, 6)
            .producers(vec![Participant::new(0)])
            .build();
        let genesis = prior.config.genesis().clone();
        let first = NonZeroU64::new(4).unwrap();
        let params = prior
            .config
            .parameters()
            .as_ref()
            .clone()
            .with_closing_view::<Source, Digest>(first, &genesis)
            .unwrap();
        let old = Protocol::from_parameters(Arc::new(params), genesis).unwrap();
        let (mut outgoing, reports) = launch(&context.child("outgoing"), prior, old.clone()).await;
        let closing = finalized(&mut outgoing, &reports, View::new(first.get())).await;
        let candidate = Candidate::verify::<Sha256, _>(
            &old,
            &outgoing.fixture().verifier,
            &closing,
            &BTreeMap::new(),
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();

        // The membership decision comes from the application. Here the old
        // producer leaves and a new one starts at its prescribed genesis.
        let incoming = Committee::<Ed25519>::builder(32, 6)
            .producers(vec![Participant::new(0)])
            .build();
        let template = Committee::<Ed25519>::builder(9, 6)
            .producers(vec![Participant::new(0)])
            .build();
        let opening = template
            .config
            .open_successor(&[None], &[candidate], |end| end.through() == 0)
            .unwrap();
        let (mut successor, reports) =
            launch(&context.child("incoming"), incoming, opening.clone()).await;
        let proof = finalized(&mut successor, &reports, View::new(1)).await;
        let selected = Selected::verify::<Sha256, _>(
            &opening,
            &successor.fixture().verifier,
            &proof,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        let transfer = Handoff::open(
            context.child("delivery"),
            "demo",
            selected,
            OutputIndex::zero(),
        )
        .await
        .unwrap();
        let end = transfer
            .pending()
            .expect("even an empty epoch has a boundary");
        assert!(matches!(end,Delivery::End { through, .. } if through.is_zero()));
        let next = transfer
            .acknowledge(end)
            .await
            .unwrap()
            .activate(opening)
            .unwrap();
        for i in 0..6 {
            outgoing.crash(i).await;
            successor.crash(i).await;
        }
        // Resume the existing successor journal. Only now enable production.
        let (mut active, _) = launch(&context.child("active"), successor.fixture(), next).await;
        active.produce_once();
        active
            .wait_finalized(&active.all_nodes(), &[0], 1, Duration::from_secs(10))
            .await;
        println!("The successor placed its first block after the durable epoch boundary.");
    });
}
