use super::{
    Archive, Driver, EPOCH, EXACT, Proof, PublicKey, Scheme, Vote, archive::ArchiveReader, connect,
    digest, network, runner,
};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_consensus::{
    aggregation::{History, driver, scheme::bls12381_threshold},
    types::Height,
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256::Digest};
use commonware_p2p::{Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_runtime::Runner as _;
use commonware_utils::{
    NZUsize,
    channel::{oneshot, ring},
    sequence::U64,
};
use futures::{StreamExt as _, stream};
use std::{
    convert::Infallible,
    future::{pending, ready},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

struct NotifyingArchive<'a> {
    archive: Archive,
    available: &'a AtomicBool,
    notices: ring::Sender<Height>,
}

impl driver::Archive<Scheme, Digest> for NotifyingArchive<'_> {
    type Error = Infallible;
    type Reader = ArchiveReader;

    fn reader(&self) -> Self::Reader {
        driver::Archive::reader(&self.archive)
    }

    async fn commit(mut self, proofs: Vec<Proof>) -> Result<Self, Self::Error> {
        let height = proofs[0].item.height;
        self.archive = self.archive.commit(proofs).await;
        // Execution finishes after the proof is durable but before the driver
        // can retire the height and stop.
        self.available.store(true, Ordering::Release);
        assert!(self.notices.send_lossy(height));
        Ok(self)
    }
}

#[test]
fn conflicting_execution_during_the_final_commit_prevents_completion() {
    check_final_commit(false);
    check_final_commit(true);
}

fn check_final_commit(delay_notice: bool) {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..2];
        let oracle = network(&context, peers).await;
        connect(&oracle, &peers[..1], &peers[1..]).await;
        let mut peer = Driver::open(&context, &oracle, peers, 0).await;
        let mut client = Driver::open(&context, &oracle, peers, 1).await;
        let height = Height::new(1);
        let proof = super::proof(&committee, 1);

        peer.driver
            .proofs
            .0
            .send(Recipients::One(peers[1].clone()), proof.encode(), false);

        let available = AtomicBool::new(false);
        let (sender, notices) = ring::channel(NZUsize!(1));
        // A delayed notice leaves only the post-commit digest check to catch the conflict.
        let notices = notices.then(move |height| async move {
            if delay_notice {
                pending::<()>().await;
            }
            height
        });
        let archive = NotifyingArchive {
            archive: client.archive,
            available: &available,
            notices: sender,
        };
        let mut history = History::new(EPOCH, height..=height, NZUsize!(1), &committee.verifier);
        let result = client
            .driver
            .drive(
                &mut history,
                archive,
                |_| available.load(Ordering::Acquire).then(|| digest(2)),
                notices,
                History::complete,
            )
            .await;
        assert!(available.load(Ordering::Acquire));
        assert!(matches!(result, Err(driver::Error::Diverged(h)) if h == height));
    });
}

struct Silent;

impl driver::Outbound for Silent {
    type Name = PublicKey;

    async fn broadcast(&mut self, _: Bytes) {
        unreachable!()
    }

    async fn request(&mut self, _: PublicKey, _: Bytes) -> bool {
        unreachable!()
    }

    async fn reply(&mut self, _: PublicKey, _: impl FnOnce() -> Bytes + Send) -> bool {
        unreachable!()
    }

    async fn block(&mut self, _: PublicKey) {
        unreachable!()
    }
}

#[test]
fn execution_notice_completes_the_active_height_without_a_retry() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let item = super::proof(&committee, 1).item;
        let height = item.height;
        let mut history = History::new(
            EPOCH,
            height..=height.next(),
            NZUsize!(1),
            &committee.schemes[0],
        );
        for index in 1..=2 {
            let vote = Vote::sign(&committee.schemes[index], item.clone()).unwrap();
            history
                .ack(
                    &mut context,
                    &committee.participants[index],
                    vote,
                    &Sequential,
                )
                .unwrap();
        }

        let available = AtomicBool::new(false);
        let executed = stream::iter([height.next(), height]).inspect(|h| {
            if *h == height {
                available.store(true, Ordering::Relaxed);
            }
        });
        let archive = super::archive(&context, 0).await;
        let archive = driver::Exchange {
            packets: stream::pending(),
            outbound: Silent,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            archive,
            |h| ready((h == height && available.load(Ordering::Relaxed)).then_some(item.digest)),
            executed,
            |h| h.first() == Some(height.next()),
        )
        .await
        .unwrap();
        assert_eq!(archive.get(&U64::new(height.get())).unwrap().item, item);
        assert!(history.missing().eq([height.next()]));
    });
}

struct GatedArchive<'a> {
    archive: Archive,
    packets: ring::Sender<driver::Packet<PublicKey>>,
    next: std::vec::IntoIter<driver::Packet<PublicKey>>,
    accepted: ring::Receiver<(Height, oneshot::Sender<()>)>,
    notices: ring::Sender<Height>,
    writing: &'a AtomicU64,
    published: &'a AtomicBool,
}

impl driver::Archive<Scheme, Digest> for GatedArchive<'_> {
    type Error = Infallible;
    type Reader = ArchiveReader;

    fn reader(&self) -> Self::Reader {
        driver::Archive::reader(&self.archive)
    }

    async fn commit(mut self, proofs: Vec<Proof>) -> Result<Self, Self::Error> {
        let [proof] = proofs.as_slice() else {
            panic!("expected one proof")
        };
        let height = proof.item.height;
        match height.get() {
            1 => {}
            2 => assert!(self.published.load(Ordering::Acquire)),
            _ => panic!("started a third write before checking the retired height"),
        }
        self.writing.store(height.get(), Ordering::Release);
        // Hold the sync until the driver accepts the next proof.
        assert!(self.packets.send_lossy(self.next.next().unwrap()));
        let (accepted, release) = self.accepted.recv().await.unwrap();
        assert_eq!(accepted, height.next());
        if height.get() == 2 {
            assert!(self.notices.send_lossy(Height::new(1)));
        }
        self.archive = self.archive.commit(proofs).await;
        release.send(()).unwrap();
        Ok(self)
    }
}

#[test]
fn consecutive_writes_publish_progress_and_check_retired_execution() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let packet = |h| {
            driver::Packet::Proof(
                committee.participants[0].clone(),
                super::proof(&committee, h).encode(),
            )
        };
        let (packets, incoming) = ring::channel(NZUsize!(1));
        assert!(packets.send_lossy(packet(1)));
        let (notices, executed) = ring::channel(NZUsize!(1));
        let (accepted, received) = ring::channel(NZUsize!(1));
        let writing = AtomicU64::new(0);
        let published = AtomicBool::new(false);
        let archive = GatedArchive {
            archive: super::archive(&context, 0).await,
            packets,
            next: vec![packet(2), packet(3)].into_iter(),
            accepted: received,
            notices,
            writing: &writing,
            published: &published,
        };
        let mut history = History::new(
            EPOCH,
            Height::new(1)..=Height::new(3),
            NZUsize!(3),
            &committee.verifier,
        );
        let result = driver::Exchange {
            packets: incoming,
            outbound: Silent,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            archive,
            |height| {
                let batch = writing.load(Ordering::Acquire);
                let accepted = &accepted;
                async move {
                    if batch != 0 && height.get() == batch + 1 {
                        // The execution read needs the I/O slot held by the commit.
                        let (release, wait) = oneshot::channel();
                        assert!(accepted.send_lossy((height, release)));
                        wait.await.unwrap();
                    }
                    (batch == 2 && height == Height::new(1)).then(|| digest(99))
                }
            },
            executed,
            |window| {
                if window.first() == Some(Height::new(2)) && window.pending().next().is_some() {
                    published.store(true, Ordering::Release);
                }
                false
            },
        )
        .await;
        assert!(matches!(result, Err(driver::Error::Diverged(h)) if h == Height::new(1)));
    });
}
