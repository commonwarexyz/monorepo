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
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    future::ready,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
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

enum Read {
    Ready,
    Wait(Gate),
    Reply {
        wait_for_notice: Gate,
        release: oneshot::Sender<()>,
    },
}

struct Storage {
    visible: Mutex<BTreeMap<Height, Proof>>,
    opened: AtomicBool,
    reads: Mutex<VecDeque<(Height, Read)>>,
}

struct Store<'a> {
    storage: &'a Storage,
    first_commit: Option<Gate>,
    commits_remaining: usize,
}

struct Reader<'a>(&'a Storage);

impl driver::Reader<Scheme, Digest> for Reader<'_> {
    type Error = Infallible;

    async fn get(&self, height: Height) -> Result<Option<Proof>, Self::Error> {
        let (expected, read) = self.0.reads.lock().pop_front().expect("unexpected read");
        assert_eq!(height, expected);
        match read {
            Read::Ready => {}
            Read::Wait(gate) => gate.wait().await,
            Read::Reply {
                wait_for_notice,
                release,
            } => {
                wait_for_notice.wait().await;
                release.send(()).unwrap();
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
        assert!(self.commits_remaining > 0, "unexpected commit");
        self.commits_remaining -= 1;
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
            reads: Mutex::new(VecDeque::from([
                (old, Read::Ready),
                (writing, Read::Ready),
                (next, Read::Ready),
                (old, Read::Ready),
                (
                    old,
                    Read::Wait(Gate {
                        started: read_started,
                        resume: resume_read,
                    }),
                ),
            ])),
        };
        let archive = Store {
            storage: &storage,
            first_commit: Some(Gate {
                started: commit_started,
                resume: resume_commit,
            }),
            commits_remaining: 2,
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

#[test]
fn archived_execution_and_peer_reply_can_share_a_serial_reader() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let proof = proof(&committee, 1);
        let height = proof.item.height;
        let digest = proof.item.digest;
        let peer = committee.participants[0].clone();

        let (reply_started, wait_reply_read) = oneshot::channel();
        let (notice_started, wait_notice_read) = oneshot::channel();
        let (released, wait_release) = oneshot::channel();
        let storage = Storage {
            visible: Mutex::new(BTreeMap::from([(height, proof.clone())])),
            opened: AtomicBool::new(false),
            reads: Mutex::new(VecDeque::from([
                (height, Read::Ready),
                (
                    height,
                    Read::Reply {
                        wait_for_notice: Gate {
                            started: reply_started,
                            resume: wait_notice_read,
                        },
                        release: released,
                    },
                ),
                // The peer read holds the slot until the notice asks for it.
                (
                    height,
                    Read::Wait(Gate {
                        started: notice_started,
                        resume: wait_release,
                    }),
                ),
            ])),
        };
        let archive = Store {
            storage: &storage,
            first_commit: None,
            commits_remaining: 0,
        };

        let (send, packets) = ring::channel(NZUsize!(2));
        let (notify, notices) = ring::channel(NZUsize!(1));
        let (replies, mut receive) = ring::channel(NZUsize!(1));
        let (checked, wait_checked) = oneshot::channel();
        let mut checks = [None, Some(checked)].into_iter();
        let done = AtomicBool::new(false);
        let mut history = History::new(EPOCH, height..=height, NZUsize!(1), &committee.verifier);
        let drive = Exchange {
            packets,
            outbound: Outbound(replies),
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history,
            archive,
            move |executed| {
                assert_eq!(executed, height);
                if let Some(checked) = checks.next().unwrap() {
                    checked.send(()).unwrap();
                }
                ready(Some(digest))
            },
            notices,
            |window| window.complete() && done.load(Relaxed),
        );
        let exercise = async {
            assert!(send.send_lossy(Packet::Request(peer.clone(), (EPOCH, height).encode())));
            assert!(send.send_lossy(Packet::Retry));
            wait_reply_read.await.unwrap();
            assert!(notify.send_lossy(height));

            wait_checked.await.unwrap();
            let (recipient, served) = receive.recv().await.unwrap();
            assert_eq!(recipient, peer);
            assert_eq!(served.item, proof.item);
            assert_eq!(served.certificate, proof.certificate);
            done.store(true, Relaxed);
            assert!(send.send_lossy(Packet::Retry));
        };

        let (result, ()) = join(drive, exercise).await;
        result.unwrap();
        assert!(history.complete());
    });
}
