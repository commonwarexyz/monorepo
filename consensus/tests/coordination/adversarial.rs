use super::{
    Driver, EPOCH, EXACT, Peers, Proof, PublicKey, Scheme, Vote, bls12381_threshold, connect,
    digest, network, runner,
};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    aggregation::{History, driver},
    types::Height,
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256::Digest};
use commonware_macros::select;
use commonware_p2p::{Receiver as _, Recipients, Sender as _, simulated::Link};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, Runner as _};
use commonware_utils::{NZUsize, probability, sequence::U64};
use futures::{FutureExt as _, future::join_all, stream};
use std::{
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

fn checkpoint(scheme: &Scheme) -> History<Scheme, Digest> {
    History::new(EPOCH, Height::new(1)..=Height::new(1), NZUsize!(1), scheme)
}

async fn slow_links(oracle: &Peers, from: &[PublicKey], to: &[PublicKey]) {
    for source in from {
        for target in to {
            if source != target {
                oracle
                    .add_link(
                        source.clone(),
                        target.clone(),
                        Link {
                            latency: Duration::from_millis(110),
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }
        }
    }
}

#[test]
fn delayed_local_root_completes_with_one_silent_signer() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..3];
        let oracle = network(&context, peers).await;
        connect(&oracle, peers, peers).await;
        let mut nodes = Vec::new();
        for (index, scheme) in committee.schemes[..3].iter().enumerate() {
            let driver = Driver::open(&context, &oracle, peers, index).await;
            nodes.push((driver, checkpoint(scheme)));
        }
        let (delayed, mut history) = nodes.pop().unwrap();
        let available = context.current() + Duration::from_millis(100);
        let missed = AtomicBool::new(false);
        let local = |height: Height| {
            if context.current() < available {
                missed.store(true, Ordering::Relaxed);
                return None;
            }
            Some(digest(height.get()))
        };

        // Neither of the other signers can assemble a proof without the third vote.
        let signers = join_all(nodes.into_iter().map(|(driver, mut history)| async move {
            driver
                .drive(&mut history, |h| Some(digest(h.get())), |_| false)
                .await
        }));
        select! {
            _ = signers => panic!("signers stopped"),
            driver = delayed.drive(&mut history, local, History::complete) => {
                assert!(missed.load(Ordering::Relaxed));
                assert_eq!(driver.archive.get(&U64::new(1)).unwrap().item.digest, digest(1));
            },
        }
    });
}

#[test]
fn signers_repair_after_asymmetric_vote_loss() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..3];
        let oracle = network(&context, peers).await;
        slow_links(&oracle, &peers[1..], &peers[..1]).await;
        let holder = Driver::open(&context, &oracle, peers, 0).await;
        let mut served = checkpoint(&committee.schemes[0]);
        let mut clients = Vec::new();
        for (index, scheme) in committee.schemes.iter().enumerate().take(3).skip(1) {
            let driver = Driver::open(&context, &oracle, peers, index).await;
            clients.push((driver, checkpoint(scheme)));
        }
        let repairs = join_all(clients.into_iter().map(|(driver, mut history)| async move {
            let driver = driver
                .drive(&mut history, |h| Some(digest(h.get())), History::complete)
                .await;
            let proof = driver.archive.get(&U64::new(1)).unwrap();
            assert_eq!(proof.item.digest, digest(1));
        }));
        let mut repairs = pin!(repairs);

        // Only the holder receives votes. Keep both clients running across the partition.
        let holder = select! {
            _ = repairs.as_mut() => panic!("clients completed without incoming links"),
            driver = holder.drive(&mut served, |h| Some(digest(h.get())), History::complete) => driver,
        };
        assert!(holder.archive.get(&U64::new(1)).is_some());
        assert!(served.own().next().is_none());

        // After healing, the clients can exchange only two votes. A proof must
        // cross the 220 ms round trip from the completed holder.
        slow_links(&oracle, peers, &peers[1..]).await;
        select! {
            _ = holder.drive(&mut served, |_| None, |_| false) => panic!("holder stopped"),
            _ = repairs.as_mut() => {},
        }
    });
}

#[test]
fn verifier_blocks_a_forged_proof_then_repairs_over_a_long_round_trip() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..3];
        let oracle = network(&context, peers).await;
        connect(&oracle, &peers[2..], &peers[1..2]).await;
        let mut server = Driver::open(&context, &oracle, peers, 0).await;
        let client = Driver::open(&context, &oracle, peers, 1).await;
        let mut attacker = Driver::open(&context, &oracle, peers, 2).await;
        let proof = super::proof(&committee, 1);
        let item = proof.item.clone();

        let mut forged = proof.clone();
        forged.item.digest = digest(2);
        server.archive = server.archive.commit(vec![proof]).await;

        // Keep the honest server isolated until the verifier blocks the forger.
        attacker
            .driver
            .proofs
            .0
            .send(Recipients::One(peers[1].clone()), forged.encode(), false);
        let mut history = checkpoint(&committee.verifier);
        let mut repair = pin!(client.drive(&mut history, |_| None, History::complete));
        let blocked = async {
            let pair = (peers[1].clone(), peers[2].clone());
            while !oracle.blocked().await.unwrap().contains(&pair) {
                context.sleep(Duration::from_millis(1)).await;
            }
        };
        select! {
            _ = repair.as_mut() => panic!("verifier accepted a forged proof"),
            _ = blocked => {},
        }

        // Neither driver can vote. The verifier must pull the archived proof.
        slow_links(&oracle, &peers[..2], &peers[..2]).await;
        let mut served = checkpoint(&committee.verifier);
        select! {
            _ = server.drive(&mut served, |_| None, |_| false) => panic!("server stopped"),
            driver = repair.as_mut() => {
                let stored = driver.archive.get(&U64::new(1)).unwrap();
                assert_eq!(stored.item, item);
                assert!(stored.verify(&mut context, &committee.verifier, &Sequential));
            },
        }
    });
}

#[test]
fn a_server_prioritizes_only_requests_it_can_answer() {
    // A request for the gap at 1 leaves the vote for 2 eligible. A request for 3 wins.
    for (requested, expected) in [(1, 2), (3, 3)] {
        runner().start(|mut context| async move {
            let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
            let peers = &committee.participants[..2];
            let oracle = network(&context, peers).await;
            connect(&oracle, peers, peers).await;
            let mut server = Driver::open(&context, &oracle, peers, 0).await;
            let mut client = Driver::open(&context, &oracle, peers, 1).await;
            let second = super::proof(&committee, 2);
            let vote = Vote::sign(&committee.schemes[1], second.item.clone()).unwrap();
            server.archive = server
                .archive
                .commit(vec![second, super::proof(&committee, 3)])
                .await;
            let to = Recipients::One(peers[0].clone());
            client.driver.votes.0.send(to.clone(), vote.encode(), false);
            client
                .driver
                .requests
                .0
                .send(to, (EPOCH, Height::new(requested)).encode(), false);
            let mut history = History::new(
                EPOCH,
                Height::new(1)..=Height::new(3),
                NZUsize!(3),
                &committee.verifier,
            );
            select! {
                _ = server.drive(&mut history, |_| None, |_| false) => panic!("server stopped"),
                reply = client.driver.proofs.1.recv() => {
                    let (peer, bytes) = reply.unwrap();
                    assert_eq!(peer, peers[0]);
                    assert_eq!(Proof::decode(bytes).unwrap().item.height, Height::new(expected));
                },
            }
        });
    }
}

#[test]
fn replay_polls_requests_before_reaching_a_corrupt_suffix() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..2];
        let oracle = network(&context, peers).await;
        connect(&oracle, peers, peers).await;
        let mut server = Driver::open(&context, &oracle, peers, 0).await;
        let mut client = Driver::open(&context, &oracle, peers, 1).await;
        let last = Height::new(4);
        let mut proofs: Vec<_> = (1..=last.get())
            .map(|h| super::proof(&committee, h))
            .collect();
        proofs.last_mut().unwrap().item.digest = digest(0);
        let archive = server.archive.commit(proofs).await;
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=last,
            NZUsize!(1),
            &committee.schemes[0],
        );

        // Queue a request for the unchecked suffix before the first window opens.
        let sent = client.driver.requests.0.send(
            Recipients::One(peers[0].clone()),
            (EPOCH, last).encode(),
            false,
        );
        assert_eq!(sent, vec![peers[0].clone()]);
        context.sleep(Duration::from_millis(10)).await;
        let result = server
            .driver
            .drive(
                &mut history,
                archive,
                |height| Some(digest(height.get())),
                stream::pending(),
                History::complete,
            )
            .await;
        assert!(matches!(result, Err(driver::Error::Archive(h)) if h == last));
        assert_eq!(history.first(), Some(last));
        assert!(history.own().next().is_none());

        // The request left the queue before replay failed. Neither a vote nor
        // the corrupt archive entry may cross the fixed two-millisecond link.
        context.sleep(Duration::from_millis(10)).await;
        assert!(server.driver.requests.1.recv().now_or_never().is_none());
        assert!(client.driver.votes.1.recv().now_or_never().is_none());
        assert!(client.driver.proofs.1.recv().now_or_never().is_none());
    });
}
