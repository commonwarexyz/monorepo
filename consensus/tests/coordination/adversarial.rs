use super::{
    Driver, EPOCH, EXACT, Peers, Proof, PublicKey, Scheme, Vote, bls12381_threshold, connect,
    digest, network, runner,
};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    aggregation::{
        History,
        driver::{self, Exchange, Outbound, Packet},
    },
    types::Height,
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256::Digest};
use commonware_macros::select;
use commonware_p2p::{Receiver as _, Recipients, Sender as _, simulated::Link};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock as _, Runner as _};
use commonware_utils::{NZUsize, ordered::Set, probability, sequence::U64};
use futures::{FutureExt as _, StreamExt as _, future::join_all, stream};
use std::{
    future::ready,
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

#[derive(Default)]
struct Traffic {
    replicas: Set<PublicKey>,
    blocked: Vec<PublicKey>,
    requests: Vec<PublicKey>,
    votes: Vec<Bytes>,
    replies: Vec<(PublicKey, Option<Bytes>)>,
}

impl Outbound for &mut Traffic {
    type Name = PublicKey;

    fn replicas(&self) -> Option<&Set<PublicKey>> {
        Some(&self.replicas)
    }

    async fn broadcast(&mut self, bytes: Bytes) {
        self.votes.push(bytes);
    }

    async fn request(&mut self, peer: PublicKey, _: Bytes) -> bool {
        self.requests.push(peer);
        self.requests.len() > 1
    }

    async fn reply(&mut self, peer: PublicKey, encode: impl FnOnce() -> Bytes + Send) -> bool {
        // Reject the first send, as a depleted reply quota would.
        let accepted = !self.replies.is_empty();
        self.replies.push((peer, accepted.then(encode)));
        accepted
    }

    async fn block(&mut self, peer: PublicKey) {
        self.blocked.push(peer);
    }
}

#[test]
fn native_packets_block_invalid_evidence_and_ignore_other_epochs() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants;
        let bad = &peers[1];
        let expected = super::proof(&committee, 1);
        let vote =
            |index: usize| Vote::sign(&committee.schemes[index], expected.item.clone()).unwrap();
        let mut wrong = expected.item.clone();
        wrong.digest = digest(2);
        let mut forged = Vote::sign(&committee.schemes[1], wrong).unwrap();
        forged.item = expected.item.clone();
        let header = (EPOCH, expected.item.height).encode();
        let foreign = (EPOCH.next(), expected.item.height).encode();
        let packets = [
            Packet::Vote(bad.clone(), Bytes::new()),
            Packet::Request(bad.clone(), Bytes::new()),
            Packet::Proof(bad.clone(), Bytes::new()),
            Packet::Proof(bad.clone(), header),
            Packet::Vote(peers[2].clone(), foreign.clone()),
            Packet::Proof(peers[2].clone(), foreign),
            Packet::Vote(bad.clone(), vote(2).encode()),
            // The honest vote triggers verification of the earlier forged share.
            Packet::Vote(bad.clone(), forged.encode()),
            Packet::Vote(peers[2].clone(), vote(2).encode()),
            Packet::Vote(peers[3].clone(), vote(3).encode()),
        ];
        let archive = super::archive(&context, 0).await;
        let mut traffic = Traffic::default();
        let archive = Exchange {
            packets: stream::iter(packets).chain(stream::pending()),
            outbound: &mut traffic,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut checkpoint(&committee.schemes[0]),
            archive,
            |h| ready(Some(digest(h.get()))),
            stream::pending(),
            History::complete,
        )
        .await
        .unwrap();
        assert_eq!(traffic.blocked, vec![bad.clone(); 6]);
        assert_eq!(
            archive.get(&U64::new(1)).unwrap().encode(),
            expected.encode()
        );
    });
}

#[test]
fn a_vote_for_a_durable_height_is_answered_after_reply_quota_refills() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let proof = super::proof(&committee, 1);
        let vote = Vote::sign(&committee.schemes[1], proof.item.clone()).unwrap();
        let archive = super::archive(&context, 0)
            .await
            .commit(vec![proof.clone()])
            .await;
        let peer = &committee.participants[1];
        let packets = [
            Packet::Request(peer.clone(), (EPOCH.next(), proof.item.height).encode()),
            Packet::Retry,
            Packet::Retry,
            Packet::Vote(peer.clone(), vote.encode()),
            Packet::Retry,
            Packet::Retry,
            Packet::Retry,
            Packet::Closed,
        ];
        let mut history = checkpoint(&committee.schemes[0]);
        let mut traffic = Traffic::default();
        let result = Exchange {
            packets: stream::iter(packets),
            outbound: &mut traffic,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            archive,
            |h| ready(Some(digest(h.get()))),
            stream::pending(),
            |_| false,
        )
        .await;
        assert!(matches!(result, Err(driver::Error::Closed)));
        assert!(history.complete());
        assert!(traffic.votes.is_empty());
        assert_eq!(
            traffic.replies,
            [(peer.clone(), None), (peer.clone(), Some(proof.encode()))]
        );
        assert!(traffic.blocked.is_empty());
    });
}

#[test]
fn verified_proof_conflicts_with_local_execution() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let proof = super::proof(&committee, 1);
        for (node, replay) in [false, true].into_iter().enumerate() {
            let mut archive = super::archive(&context, node).await;
            let packet = if replay {
                archive = archive.commit(vec![proof.clone()]).await;
                None
            } else {
                Some(Packet::Proof(
                    committee.participants[1].clone(),
                    proof.encode(),
                ))
            };
            let mut history = checkpoint(&committee.verifier);
            let mut traffic = Traffic::default();
            let result = Exchange {
                packets: stream::iter(packet).chain(stream::pending()),
                outbound: &mut traffic,
                strategy: Sequential,
            }
            .drive(
                &mut context,
                &mut history,
                archive,
                |_| ready(Some(digest(2))),
                stream::pending(),
                History::complete,
            )
            .await;
            assert!(matches!(result, Err(driver::Error::Diverged(h)) if h == proof.item.height));
            assert!(!history.complete());
            assert!(traffic.blocked.is_empty());
        }
    });
}

#[test]
fn a_retry_skips_the_signer_and_contacts_each_remote_peer_once() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants;
        let other = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let replica = other.participants[0].clone();
        let mut traffic = Traffic {
            replicas: [peers[0].clone(), peers[1].clone(), replica.clone()]
                .try_into()
                .unwrap(),
            ..Default::default()
        };
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(6),
            NZUsize!(6),
            &committee.schemes[0],
        );
        let archive = super::archive(&context, 0).await;
        let result = Exchange {
            packets: stream::iter([Packet::Retry, Packet::Closed]),
            outbound: &mut traffic,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            archive,
            |_| ready(None),
            stream::pending(),
            |_| false,
        )
        .await;
        assert!(matches!(result, Err(driver::Error::Closed)));
        let mut expected = peers[1..].to_vec();
        expected.push(replica);
        expected.sort();
        traffic.requests.sort();
        assert_eq!(traffic.requests, expected);
    });
}

#[test]
fn a_refused_holder_keeps_priority_for_the_only_gap() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants;
        let mut traffic = Traffic::default();
        let archive = super::archive(&context, 0).await;
        let result = Exchange {
            packets: stream::iter([Packet::Retry, Packet::Retry, Packet::Closed]),
            outbound: &mut traffic,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut checkpoint(&committee.verifier),
            archive,
            |_| ready(None),
            stream::pending(),
            |_| false,
        )
        .await;
        assert!(matches!(result, Err(driver::Error::Closed)));
        // A refuses the first send. B accepts but stays silent. Retry A first.
        assert_eq!(
            traffic.requests,
            [peers[0].clone(), peers[1].clone(), peers[0].clone()]
        );
    });
}

#[test]
fn dissent_stops_the_driver_before_or_after_local_execution() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let item = super::proof(&committee, 1).item;
        for (node, early) in [false, true].into_iter().enumerate() {
            let mut history = checkpoint(&committee.schemes[0]);
            let mut packets = Vec::new();
            for index in 1..=2 {
                let sender = &committee.participants[index];
                let vote = Vote::sign(&committee.schemes[index], item.clone()).unwrap();
                if early {
                    history
                        .ack(&mut context, sender, vote, &Sequential)
                        .unwrap();
                } else {
                    packets.push(Packet::Vote(sender.clone(), vote.encode()));
                }
            }
            let mut traffic = Traffic::default();
            let archive = super::archive(&context, node).await;
            let result = Exchange {
                packets: stream::iter(packets).chain(stream::pending()),
                outbound: &mut traffic,
                strategy: Sequential,
            }
            .drive(
                &mut context,
                &mut history,
                archive,
                |_| ready(Some(digest(2))),
                stream::pending(),
                |_| false,
            )
            .await;
            assert!(matches!(result, Err(driver::Error::Diverged(h)) if h == item.height));
            assert!(traffic.blocked.is_empty());
        }
    });
}
