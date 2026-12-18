use super::{EPOCH, EXACT, Proof, PublicKey, Scheme, proof, runner};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    aggregation::{
        History,
        driver::{self, Exchange, Packet},
        scheme::bls12381_threshold,
    },
    types::Height,
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_runtime::Runner as _;
use commonware_utils::{
    NZUsize,
    channel::{oneshot, ring},
    sync::Mutex,
};
use futures::{future::join, stream};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::ready,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};

struct Gate {
    started: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl Gate {
    async fn wait(self) {
        self.started.send(()).unwrap();
        self.resume.await.unwrap();
    }
}

struct Storage {
    visible: Mutex<BTreeMap<Height, Proof>>,
    opened: AtomicBool,
    cold_read: Mutex<Option<Gate>>,
    old_reads: AtomicUsize,
}

struct Store<'a> {
    storage: &'a Storage,
    first_commit: Option<Gate>,
}

struct Reader<'a>(&'a Storage);

impl driver::Reader<Scheme, Digest> for Reader<'_> {
    type Error = Infallible;

    async fn get(&self, height: Height) -> Result<Option<Proof>, Self::Error> {
        if height == Height::new(1) {
            // Recovery and the first reply finish immediately.
            match self.0.old_reads.fetch_add(1, Relaxed) {
                0 | 1 => {}
                2 => {
                    let gate = self.0.cold_read.lock().take().unwrap();
                    gate.wait().await;
                }
                _ => panic!("started a duplicate read for a stalled reply"),
            }
        }
        Ok(self.0.visible.lock().get(&height).cloned())
    }
}

impl<'a> driver::Archive<Scheme, Digest> for Store<'a> {
    type Error = Infallible;
    type Reader = Reader<'a>;

    fn reader(&self) -> Self::Reader {
        assert!(!self.storage.opened.swap(true, Relaxed));
        Reader(self.storage)
    }

    async fn commit(mut self, proofs: Vec<Proof>) -> Result<Self, Self::Error> {
        self.storage
            .visible
            .lock()
            .extend(proofs.into_iter().map(|proof| (proof.item.height, proof)));
        if let Some(gate) = self.first_commit.take() {
            gate.wait().await;
        }
        Ok(self)
    }
}

struct Outbound(ring::Sender<(PublicKey, Proof)>);

impl driver::Outbound for Outbound {
    type Name = PublicKey;

    async fn broadcast(&mut self, _: Bytes) {
        unreachable!()
    }

    async fn request(&mut self, _: PublicKey, _: Bytes) -> bool {
        true
    }

    async fn reply(&mut self, peer: PublicKey, message: impl FnOnce() -> Bytes + Send) -> bool {
        let proof = Proof::decode(message()).unwrap();
        // The only request for height 2 arrives while its commit is blocked.
        assert_eq!(proof.item.height, Height::new(1));
        assert!(self.0.send_lossy((peer, proof)));
        true
    }

    async fn block(&mut self, _: PublicKey) {
        panic!("blocked a peer that sent valid packets");
    }
}

#[test]
fn archive_reads_and_commits_make_independent_progress() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let [old, writing, next] = [1, 2, 3].map(Height::new);
        let [old_proof, new_proof, next_proof] = [1, 2, 3].map(|h| proof(&committee, h));
        let (commit_started, wait_commit) = oneshot::channel();
        let (commit, resume_commit) = oneshot::channel();
        let (read_started, wait_read) = oneshot::channel();
        let (read, resume_read) = oneshot::channel();
        let storage = Storage {
            visible: Mutex::new(BTreeMap::from([(old, old_proof.clone())])),
            opened: AtomicBool::new(false),
            cold_read: Mutex::new(Some(Gate {
                started: read_started,
                resume: resume_read,
            })),
            old_reads: AtomicUsize::new(0),
        };
        let archive = Store {
            storage: &storage,
            first_commit: Some(Gate {
                started: commit_started,
                resume: resume_commit,
            }),
        };

        let (send, packets) = ring::channel(NZUsize!(16));
        let (replies, mut receive) = ring::channel(NZUsize!(2));
        let mut history = History::new(EPOCH, old..=next, NZUsize!(3), &committee.verifier);
        let drive = Exchange {
            packets,
            outbound: Outbound(replies),
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            archive,
            |_| ready(None),
            stream::pending(),
            History::complete,
        );
        let exercise = async {
            let push = |packet| assert!(send.send_lossy(packet));
            let requester = &committee.participants[0];
            let other = &committee.participants[1];
            let request =
                |peer: &PublicKey, height| Packet::Request(peer.clone(), (EPOCH, height).encode());

            push(Packet::Proof(other.clone(), new_proof.encode()));
            wait_commit.await.unwrap();
            assert!(storage.visible.lock().contains_key(&writing));

            push(request(other, writing));
            push(request(requester, old));
            push(Packet::Retry);
            let (peer, reply) = receive.recv().await.unwrap();
            assert_eq!(peer, *requester);
            assert_eq!(reply.item, old_proof.item);
            assert_eq!(reply.certificate, old_proof.certificate);
            commit.send(()).unwrap();

            push(request(requester, old));
            push(Packet::Retry);
            wait_read.await.unwrap();
            for _ in 0..4 {
                push(request(requester, old));
                push(Packet::Retry);
            }
            // Keep the reply read blocked while a new proof arrives and commits.
            push(Packet::Proof(other.clone(), next_proof.encode()));
        };
        let (result, ()) = join(drive, exercise).await;
        result.unwrap();
        assert!(history.complete());
        assert!(storage.visible.lock().contains_key(&next));
        assert!(read.is_closed());
    });
}
