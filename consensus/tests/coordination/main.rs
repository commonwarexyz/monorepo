//! Exercise two progress policies with the same vote exchange and durable archive.
//! Each committee has separate storage and channels for votes, requests and proofs.

mod adversarial;
mod archive;
mod batches;
mod driver;
mod lifecycle;
mod notices;
mod quota;
mod readers;
mod retirement;
mod rotation;
mod streaming;

use archive::Archive;
use commonware_consensus::{
    aggregation::{
        History,
        scheme::{self, bls12381_threshold},
        types::{Ack, Certificate, Item},
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Hasher as _, Sha256, bls12381::primitives::variant::MinSig, certificate::mocks::Fixture,
    ed25519::PublicKey, sha256::Digest,
};
use commonware_macros::select;
use commonware_p2p::simulated::{Config, Link, Network, Oracle};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Quota, Runner as _, Supervisor as _,
    deterministic::{self, Context, Runner},
};
use commonware_utils::{NZU32, NZUsize, non_empty, probability, sequence::U64};
use driver::Driver;
use futures::future::join_all;
use std::{pin::pin, time::Duration};

type Scheme = bls12381_threshold::Scheme<PublicKey, MinSig>;
type Vote = Ack<Scheme, Digest>;
type Proof = Certificate<Scheme, Digest>;

type Peers = Oracle<PublicKey, Context>;

const EPOCH: Epoch = Epoch::new(7);
const QUOTA: Quota = Quota::per_second(NZU32!(128));
const EXACT: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_EXACT_TEST";
const LATEST: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_LATEST_TEST";

fn runner() -> Runner {
    Runner::new(deterministic::Config::default().with_timeout(Some(Duration::from_secs(5))))
}

fn digest(height: u64) -> Digest {
    Sha256::hash(&[&height.to_be_bytes()])
}

fn proof(committee: &Fixture<Scheme>, height: u64) -> Proof {
    proof_at(committee, EPOCH, height)
}

fn proof_at<S: scheme::Scheme<Digest>>(
    committee: &Fixture<S>,
    epoch: Epoch,
    height: u64,
) -> Certificate<S, Digest> {
    let item = Item {
        epoch,
        height: Height::new(height),
        digest: digest(height),
    };
    let votes = committee.schemes[..3]
        .iter()
        .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
        .collect::<Vec<_>>();
    Certificate::from_acks(&committee.verifier, non_empty![@&votes], &Sequential).unwrap()
}

async fn network(context: &Context, peers: &[PublicKey]) -> Peers {
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        Config {
            max_size: 32 * 1024,
            max_peers_per_set: NZUsize!(4),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        peers.iter().cloned(),
    )
    .await;
    network.start();
    oracle
}

async fn connect(oracle: &Peers, from: &[PublicKey], to: &[PublicKey]) {
    let link = Link {
        latency: Duration::from_millis(2),
        jitter: Duration::ZERO,
        success_rate: probability!(1.0),
    };
    for source in from {
        for target in to {
            if source != target {
                oracle
                    .add_link(source.clone(), target.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }
}

async fn archive(context: &Context, node: usize) -> Archive {
    Archive::open(context.child("archive").with_attribute("node", node), node).await
}

// Best effort replaces the entire one-position window on local progress.
// A complete batch keeps the same History until every height is durable.
struct Latest {
    scheme: Scheme,
    height: Height,
}

impl Latest {
    fn advance(&mut self, height: Height) -> History<Scheme, Digest> {
        assert!(height > self.height);
        self.height = height;
        History::new(EPOCH, height..=height, NZUsize!(1), &self.scheme)
    }
}

#[test]
fn best_effort_moves_on_without_a_quorum() {
    let (verifier, state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, LATEST, 4);
        let peers = &committee.participants[..3];
        let oracle = network(&context, peers).await;
        let mut nodes = Vec::new();
        for (index, peer) in committee.schemes.into_iter().take(3).enumerate() {
            let driver = Driver::open(&context, &oracle, peers, index).await;
            let mut latest = Latest {
                scheme: peer,
                height: Height::zero(),
            };
            let mut first = latest.advance(Height::new(1));
            let driver = driver
                .drive(&mut first, |h| Some(digest(h.get())), |_| true)
                .await;
            assert!(!first.complete());
            assert_eq!(first.own().count(), 1);
            nodes.push((driver, latest));
        }
        // Poll every driver once with the links down. No driver can retry
        // until all links are up, even if setup takes longer than one period.
        let mut collection = pin!(join_all(nodes.into_iter().map(
            |(driver, mut latest)| async move {
                let mut second = latest.advance(Height::new(2));
                let driver = driver
                    .drive(&mut second, |h| Some(digest(h.get())), History::complete)
                    .await;
                assert!(driver.archive.get(&U64::new(1)).is_none());
                assert!(driver.archive.get(&U64::new(2)).is_some());
            }
        )));
        assert!(futures::poll!(collection.as_mut()).is_pending());
        connect(&oracle, peers, peers).await;
        collection.await;
        committee.verifier
    });
    Runner::from(state).start(|mut context| async move {
        let store = archive(&context, 0).await;
        assert!(store.get(&U64::new(1)).is_none());
        let proof = store.get(&U64::new(2)).unwrap();
        assert_eq!(proof.item.epoch, EPOCH);
        assert_eq!(proof.item.height, Height::new(2));
        assert_eq!(proof.item.digest, digest(2));
        assert!(proof.verify(&mut context, &verifier, &Sequential));
    });
}

#[test]
fn exact_history_repairs_the_gap_after_restart() {
    let ((peers, verifier), state) = runner().start_and_recover(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = committee.participants;
        let oracle = network(&context, &peers).await;
        connect(&oracle, &peers[1..], &peers[1..]).await;
        let mut nodes = Vec::new();
        for (index, scheme) in committee.schemes.iter().enumerate() {
            let history = History::new(EPOCH, Height::new(1)..=Height::new(3), NZUsize!(3), scheme);
            let driver = Driver::open(&context, &oracle, &peers, index).await;
            nodes.push((driver, history));
        }
        // Node 0 misses every vote for 1. Peers retire it before the link opens.
        let isolated = nodes.remove(0);
        let mut holders = join_all(nodes.into_iter().map(|(driver, mut history)| async move {
            let driver = driver
                .drive(
                    &mut history,
                    |h| (h.get() == 1).then(|| digest(1)),
                    |h| h.first() == Some(Height::new(2)),
                )
                .await;
            (driver, history)
        }))
        .await;
        // Node 0 can hear new votes but still cannot send a repair request.
        connect(&oracle, &peers[1..], &peers[..1]).await;
        holders.insert(0, isolated);
        join_all(holders.into_iter().enumerate().map(
            |(index, (driver, mut history))| async move {
                let driver = driver
                    .drive(
                        &mut history,
                        |h| Some(digest(h.get())),
                        |h| h.complete() || (index == 0 && h.missing().eq([Height::new(1)])),
                    )
                    .await;
                if index == 0 {
                    assert_eq!(history.first(), Some(Height::new(1)));
                    assert!(driver.archive.get(&U64::new(1)).is_none());
                    assert!(driver.archive.get(&U64::new(2)).is_some());
                    assert!(driver.archive.get(&U64::new(3)).is_some());
                } else {
                    assert!(history.complete());
                }
            },
        ))
        .await;
        (peers, committee.verifier)
    });

    let (verifier, state) = Runner::from(state).start_and_recover(|context| async move {
        // Restart with only verification keys. The server keeps answering
        // archive requests after its own batch has completed.
        let peers = &peers[..2];
        let oracle = network(&context, peers).await;
        connect(&oracle, peers, peers).await;
        let mut client = Driver::open(&context, &oracle, peers, 0).await;
        let server = Driver::open(&context, &oracle, peers, 1).await;
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(3),
            NZUsize!(1),
            &verifier,
        );
        // The valid proof for 2 is outside the active window.
        let later = client.archive.get(&U64::new(2)).unwrap();
        history
            .certificate(&mut client.driver.context, later, &Sequential)
            .unwrap();
        assert!(history.missing().eq([Height::new(1)]));
        let mut served = History::new(
            EPOCH,
            Height::new(1)..=Height::new(3),
            NZUsize!(1),
            &verifier,
        );
        select! {
            _ = server.drive(&mut served, |_| None, |_| false) => panic!("server stopped"),
            driver = client.drive(&mut history, |_| None, History::complete) => {
                assert!(driver.archive.get(&U64::new(1)).is_some());
            },
        }
        assert!(served.complete());
        assert!(history.complete());
        verifier
    });

    Runner::from(state).start(|mut context| async move {
        let local = archive(&context, 0).await;
        for height in 1..=3 {
            let proof = local.get(&U64::new(height)).unwrap();
            assert_eq!(proof.item.epoch, EPOCH);
            assert_eq!(proof.item.height, Height::new(height));
            assert_eq!(proof.item.digest, digest(height));
            assert!(proof.verify(&mut context, &verifier, &Sequential));
        }
    });
}
