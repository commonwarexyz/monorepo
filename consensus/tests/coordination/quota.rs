use super::{EPOCH, EXACT, QUOTA, archive, connect, digest, network, runner};
use commonware_codec::DecodeExt as _;
use commonware_consensus::{
    aggregation::{History, driver::Driver, scheme::bls12381_threshold},
    types::{Epoch, Height},
};
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_macros::select;
use commonware_p2p::Receiver as _;
use commonware_parallel::{
    Sequential,
    mocks::{Explorer, pooled},
};
use commonware_runtime::{Clock as _, Quota, Runner as _, Supervisor as _};
use commonware_utils::{NZDuration, NZUsize, channel::oneshot, sequence::U64};
use futures::{future::join_all, stream};
use std::{
    cell::Cell,
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

#[test]
fn staggered_signers_certify_every_height_with_one_vote_per_three_retries() {
    const RETRY: Duration = Duration::from_millis(20);

    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..3];
        let oracle = network(&context, peers).await;
        // A refill falls strictly between the second and third retry.
        let quota = Quota::with_period(Duration::from_millis(50)).unwrap();
        let strategy = Explorer::parallel(&pooled(NZUsize!(2), NZUsize!(2)));
        let finished = AtomicUsize::new(0);
        let mut admitted = Vec::new();
        let mut drives = Vec::new();
        for (index, peer) in peers.iter().enumerate() {
            let control = oracle.control(peer.clone());
            let mut driver = Driver {
                context: context.child("node").with_attribute("index", index),
                votes: control.register(0, quota).await.unwrap(),
                requests: control.register(1, QUOTA).await.unwrap(),
                proofs: control.register(2, QUOTA).await.unwrap(),
                budget: None,
                replicas: Default::default(),
                blocker: control,
                retry: NZDuration!(RETRY),
                strategy: strategy.clone(),
            };
            let store = archive(&context, index).await;
            let mut history = History::new(
                EPOCH,
                Height::new(1)..=Height::new(3),
                NZUsize!(3),
                &committee.schemes[index],
            );
            let (send, receive) = oneshot::channel();
            admitted.push(receive);
            let finished = &finished;
            drives.push(async move {
                // Start all clocks together. Release the roots on turns 0, 1 and 2.
                // Rotating by turn would give each signer a different height forever.
                let clock = driver.context.child("clock");
                let available = clock.current() + RETRY * index as u32;
                let started = Cell::new(Some(send));
                let done = Cell::new(false);
                driver
                    .drive(
                        &mut history,
                        store,
                        |height| (clock.current() >= available).then(|| digest(height.get())),
                        stream::pending(),
                        move |window| {
                            if window.own().count() == 3
                                && let Some(send) = started.take()
                            {
                                send.send(()).unwrap();
                            }
                            // Keep serving proofs until the last signer finishes.
                            if window.complete() && !done.replace(true) {
                                finished.fetch_add(1, Ordering::Relaxed);
                            }
                            finished.load(Ordering::Relaxed) == peers.len()
                        },
                    )
                    .await
                    .unwrap()
            });
        }

        // Drop every initial broadcast. Keep the retry clocks running as links open.
        let mut drives = pin!(join_all(drives));
        select! {
            _ = drives.as_mut() => panic!("disconnected signers completed"),
            _ = async {
                for result in join_all(admitted).await {
                    result.unwrap();
                }
                connect(&oracle, peers, peers).await;
            } => {},
        }
        for store in drives.await {
            for height in 1..=3 {
                let proof = store.get(&U64::new(height)).unwrap();
                assert_eq!(proof.item.epoch, EPOCH);
                assert_eq!(proof.item.height, Height::new(height));
                assert_eq!(proof.item.digest, digest(height));
                assert!(proof.verify(&mut context, &committee.verifier, &Sequential));
            }
        }
    });
}

#[test]
fn verifier_repairs_the_oldest_gap_under_a_tight_request_quota() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..3];
        let oracle = network(&context, peers).await;
        // Authority 0 is silent. Only authority 1 can serve the verifier at index 2.
        connect(&oracle, &peers[1..], &peers[1..]).await;
        let mut server = super::Driver::open(&context, &oracle, peers, 1).await;
        let proof = super::proof(&committee, 1);
        let item = proof.item.clone();

        server.archive = server.archive.commit(vec![proof]).await;
        let mut served = History::new(
            EPOCH,
            item.height..=item.height,
            NZUsize!(1),
            &committee.verifier,
        );

        // If each turn assigns a different gap to each authority, only turns
        // 0, 4, 8, ... reach authority 1. They all ask it for height 2.
        let quota = Quota::with_period(Duration::from_millis(70)).unwrap();
        let control = oracle.control(peers[2].clone());
        let mut client = Driver {
            context: context.child("verifier"),
            votes: control.register(0, QUOTA).await.unwrap(),
            requests: control.register(1, quota).await.unwrap(),
            proofs: control.register(2, QUOTA).await.unwrap(),
            budget: None,
            replicas: Default::default(),
            blocker: control,
            retry: NZDuration!(Duration::from_millis(20)),
            strategy: Sequential,
        };
        let store = archive(&context, 2).await;
        let mut history = History::new(
            EPOCH,
            item.height..=Height::new(4),
            NZUsize!(4),
            &committee.verifier,
        );
        let repair = client.drive(
            &mut history,
            store,
            |_| None,
            stream::pending(),
            |window| window.first() == Some(Height::new(2)),
        );
        let store = select! {
            _ = server.drive(&mut served, |_| None, |_| false) => panic!("server stopped"),
            result = repair => result.unwrap(),
        };
        let stored = store.get(&U64::new(1)).unwrap();
        assert_eq!(stored.item, item);
        assert!(stored.verify(&mut context, &committee.verifier, &Sequential));
        assert!(history.missing().eq((2..=4).map(Height::new)));
    });
}

#[test]
fn signer_requests_its_only_gap_from_a_peer_on_the_first_retry() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..2];
        let oracle = network(&context, peers).await;
        connect(&oracle, &peers[..1], &peers[1..]).await;
        let mut signer = super::Driver::open(&context, &oracle, peers, 0).await;
        let mut peer = super::Driver::open(&context, &oracle, peers, 1).await;
        let height = Height::new(1);
        let mut history = History::new(EPOCH, height..=height, NZUsize!(1), &committee.schemes[0]);

        // The first roster entry is the signer. A skipped turn delays repair by a full retry.
        signer.driver.retry = NZDuration!(Duration::from_secs(1));
        select! {
            _ = signer.drive(&mut history, |_| None, |_| false) => panic!("signer stopped"),
            request = peer.driver.requests.1.recv() => {
                let (sender, bytes) = request.unwrap();
                assert_eq!(sender, peers[0]);
                assert_eq!(<(Epoch, Height)>::decode(bytes).unwrap(), (EPOCH, height));
            },
            _ = context.sleep(Duration::from_millis(1500)) => panic!("missed the first retry"),
        }
    });
}

#[test]
fn the_first_retry_assigns_distinct_gaps_to_remote_signers() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..];
        let oracle = network(&context, peers).await;
        connect(&oracle, &peers[2..3], peers).await;
        let mut signer = super::Driver::open(&context, &oracle, peers, 2).await;
        signer.driver.retry = NZDuration!(Duration::from_secs(1));
        let mut requests = Vec::new();
        for index in [0, 1, 3] {
            let mut peer = super::Driver::open(&context, &oracle, peers, index).await;
            requests.push(async move {
                let (_, bytes) = peer.driver.requests.1.recv().await.unwrap();
                <(Epoch, Height)>::decode(bytes).unwrap()
            });
        }
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(3),
            NZUsize!(3),
            &committee.schemes[2],
        );
        select! {
            _ = signer.drive(&mut history, |_| None, |_| false) => panic!("signer stopped"),
            received = join_all(requests) => {
                // Using roster indices assigns both peers 0 and 3 the first gap.
                assert_eq!(received, [1, 2, 3].map(|h| (EPOCH, Height::new(h))));
            },
            _ = context.sleep(Duration::from_millis(1500)) => panic!("missed the first retry"),
        }
    });
}
