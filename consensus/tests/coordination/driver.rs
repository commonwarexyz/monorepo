//! Drive one active range. Only the caller decides whether it may abandon the range.

use super::{
    Archive, EPOCH, Peers, Proof, PublicKey, QUOTA, Scheme, Vote, archive,
    repair::{self, Request},
};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{aggregation::History, types::Height};
use commonware_cryptography::sha256::Digest;
use commonware_macros::select;
use commonware_p2p::{Blocker as _, Receiver as _, Recipients, Sender as _, simulated};
use commonware_parallel::Sequential;
use commonware_resolver::{Outcome, Resolver as _, p2p::Mailbox};
use commonware_runtime::{Clock as _, Supervisor as _, deterministic::Context};
use commonware_utils::{channel::mpsc, sequence::U64};
use std::time::Duration;

type Window = History<Scheme, Digest>;

pub(super) struct Driver {
    context: Context,
    sender: simulated::Sender<PublicKey, Context>,
    receiver: simulated::Receiver<PublicKey>,
    control: simulated::Control<PublicKey, Context>,
    resolver: Mailbox<U64, PublicKey>,
    requests: mpsc::Receiver<Request>,
    pub(super) archive: Archive,
}

impl Driver {
    pub(super) async fn open(
        context: &Context,
        oracle: &Peers,
        peers: &[PublicKey],
        index: usize,
    ) -> Self {
        let context = context.child("node").with_attribute("index", index);
        let name = peers[index].clone();
        let control = oracle.control(name.clone());
        let (sender, receiver) = control.register(0, QUOTA).await.unwrap();
        let channel = control.register(1, QUOTA).await.unwrap();
        let (resolver, requests) = repair::start(context.child("repair"), oracle, name, channel);
        let archive = archive(&context, index).await;
        Self {
            context,
            sender,
            receiver,
            control,
            resolver,
            requests,
            archive,
        }
    }

    // Consult storage before signing, including for heights that entered a
    // narrower window after an earlier gap closed.
    fn admit(&mut self, window: &mut Window, local: &impl Fn(Height) -> Option<Digest>) {
        loop {
            let first = window.first();
            for height in window.missing().collect::<Vec<_>>() {
                if let Some(proof) = self.archive.get(&U64::new(height.get())) {
                    assert_eq!(proof.item.epoch, EPOCH);
                    assert_eq!(proof.item.height, height);
                    window
                        .certificate(&mut self.context, proof.clone(), &Sequential)
                        .unwrap();
                    if let Some(digest) = local(height) {
                        assert_eq!(proof.item.digest, digest);
                    }
                    assert!(window.durable(&proof.item));
                } else if let Some(digest) = local(height) {
                    assert!(window.local(height, digest, &Sequential));
                }
            }
            assert!(window.diverged().is_none());
            if window.first() == first {
                break;
            }
        }
    }

    fn broadcast(&mut self, window: &Window) {
        for vote in window.own() {
            self.sender.send(Recipients::All, vote.encode(), false);
        }
    }

    fn repair(&mut self, window: &Window) {
        let keys = window
            .missing()
            .map(|h| U64::new(h.get()))
            .collect::<Vec<_>>();
        let active = keys.clone();
        assert!(
            self.resolver
                .retain(move |key, _| active.contains(key))
                .accepted()
        );
        if !keys.is_empty() {
            assert!(self.resolver.fetch_all(keys).accepted());
        }
    }

    // History ignores inactive heights. Check the requested key independently
    // so a valid proof for another height cannot complete this fetch.
    pub(super) fn receive(
        &mut self,
        window: &mut Window,
        key: U64,
        bytes: bytes::Bytes,
    ) -> Outcome {
        let height = Height::new(key.into());
        if !window.missing().any(|h| h == height) {
            return Outcome::Ignored;
        }
        let Ok(proof) = Proof::decode(bytes) else {
            return Outcome::Invalid;
        };
        if proof.item.epoch != EPOCH || proof.item.height != height {
            return Outcome::Invalid;
        }
        window
            .certificate(&mut self.context, proof, &Sequential)
            .is_ok()
            .into()
    }

    // The owner keeps driving a completed range while peers need its proofs.
    // Consume the driver across writes. A failed or cancelled sync ends this run.
    pub(super) async fn drive(
        mut self,
        window: &mut Window,
        local: impl Fn(Height) -> Option<Digest>,
        stop: impl Fn(&Window) -> bool,
    ) -> Self {
        self.admit(window, &local);
        self.broadcast(window);
        self.repair(window);
        let retry = Duration::from_millis(20);
        let mut deadline = self.context.current() + retry;
        loop {
            assert!(window.diverged().is_none());
            let pending = window.pending().next().cloned();
            if let Some(proof) = pending {
                let item = proof.item.clone();
                let key = U64::new(item.height.get());
                assert!(self.archive.get(&key).is_none());
                self.archive = self.archive.put_sync(key, proof).await.unwrap();
                assert!(window.durable(&item));
                self.admit(window, &local);
                self.repair(window);
                continue;
            }
            if stop(window) {
                return self;
            }
            select! {
                _ = self.context.sleep_until(deadline) => {
                    self.broadcast(window);
                    deadline = self.context.current() + retry;
                },
                request = self.requests.recv() => match request.unwrap() {
                    Request::Produce(key, reply) => {
                        if let Some(proof) = self.archive.get(&key) {
                            let _ = reply.send(proof.encode());
                        }
                    }
                    Request::Deliver(key, bytes, reply) => {
                        let outcome = self.receive(window, key, bytes);
                        let _ = reply.send(outcome);
                    }
                },
                message = self.receiver.recv() => {
                    let (peer, bytes) = message.unwrap();
                    let Ok(vote) = Vote::decode(bytes) else {
                        commonware_p2p::block!(self.control, peer, "malformed vote");
                        continue;
                    };
                    if window.ack(&mut self.context, &peer, vote, &Sequential).is_err() {
                        commonware_p2p::block!(self.control, peer, "invalid vote");
                    }
                },
            }
        }
    }
}
