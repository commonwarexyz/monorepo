//! Keep early votes and certificates until the local roster is ready.
//!
//! ```text
//! leader    finalize E --> first vote in E+1
//!                                 |
//! mux                           backup ----+    live route
//!                                         v        v
//! follower  finalize E --> read roster --> E+1 inbox
//! ```

use commonware_consensus::types::Epoch;
use commonware_p2p::{
    Channel, Message, Receiver, Sender,
    utils::mux::{self, Builder as _, MuxHandle, Muxer, SubReceiver, SubSender},
};
use commonware_runtime::Spawner;
use commonware_utils::{Array, channel::mpsc};
use std::{collections::VecDeque, num::NonZeroUsize};

pub(super) struct EpochChannel<S: Sender> {
    handle: MuxHandle<S>,
    backup: mpsc::Receiver<(Channel, Message<S::Name>)>,
    early: VecDeque<(Channel, Message<S::Name>)>,
}

// A channel can have a large burst limit. Allocate only for arrivals and
// retire the oldest frame on overflow so a full queue cannot stay pinned.
fn push<T>(queue: &mut VecDeque<T>, limit: usize, frame: T) {
    if queue.len() == limit {
        queue.pop_front();
    }
    queue.push_back(frame);
}

impl<S: Sender> EpochChannel<S> {
    pub(super) fn start(
        context: impl Spawner,
        (sender, receiver): (S, impl Receiver<Name = S::Name>),
    ) -> Self {
        let (mux, handle, backup) = Muxer::builder(context, sender, receiver)
            .with_backup()
            .build();
        mux.start();
        Self {
            handle,
            backup,
            early: VecDeque::new(),
        }
    }

    // A distant epoch can suggest a boundary fetch but cannot occupy the
    // next engine's queue. Simplex checks every frame against its own roster.
    fn observe(
        &mut self,
        epoch: Epoch,
        target: Channel,
        message: Message<S::Name>,
        hint: impl Fn(S::Name),
    ) {
        if target <= epoch.get() {
            return;
        }
        hint(message.0.clone());
        if target - epoch.get() == 1 {
            push(
                &mut self.early,
                self.backup.max_capacity(),
                (target, message),
            );
        }
    }

    pub(super) async fn listen(&mut self, epoch: Epoch, hint: impl Fn(S::Name)) -> Option<()> {
        let (target, message) = self.backup.recv().await?;
        self.observe(epoch, target, message, hint);
        Some(())
    }

    pub(super) async fn enter(
        &mut self,
        epoch: Epoch,
        hint: impl Fn(S::Name),
    ) -> Result<(SubSender<S>, Inbox<S::Name>), mux::Error> {
        // Transfer only the messages addressed to this engine.
        let (sender, live) = self.handle.register(epoch.get()).await?;
        let mut ready = VecDeque::new();
        for (target, message) in self.early.drain(..) {
            if target == epoch.get() {
                ready.push_back(message);
            }
        }

        // Registration switches the route before replying. Only the prefix
        // already queued on backup can still contain frames for this engine.
        for _ in 0..self.backup.len() {
            let Ok((target, message)) = self.backup.try_recv() else {
                break;
            };
            if target == epoch.get() {
                push(&mut ready, live.capacity().get(), message);
            } else {
                self.observe(epoch, target, message, &hint);
            }
        }
        Ok((sender, Inbox { ready, live }))
    }
}

#[derive(Debug)]
pub(super) struct Inbox<N: Array> {
    ready: VecDeque<Message<N>>,
    live: SubReceiver<N>,
}

impl<N: Array> Receiver for Inbox<N> {
    type Error = mux::Error;
    type Name = N;

    async fn recv(&mut self) -> Result<Message<N>, Self::Error> {
        if let Some(message) = self.ready.pop_front() {
            return Ok(message);
        }
        self.live.recv().await
    }

    fn capacity(&self) -> NonZeroUsize {
        self.live.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
    use commonware_p2p::{
        Manager as _, Recipients,
        simulated::{Config, Link, Network},
    };
    use commonware_runtime::{Clock as _, Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU32, NZUsize, ordered::Set, probability::Probability};
    use std::{cell::Cell, time::Duration};

    #[test]
    fn early_messages_keep_their_epoch_and_precede_live_traffic() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|ctx| async move {
            // Use one authenticated source and a small receive window.
            let (network, oracle) = Network::new(
                ctx.child("network"),
                Config {
                    max_size: 64,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                    max_peers_per_set: NZUsize!(2),
                },
            );
            network.start();
            let [a, b] = [1, 2].map(|i| PrivateKey::from_seed(i).public_key());
            oracle
                .manager()
                .track(0, Set::try_from(vec![a.clone(), b.clone()]).unwrap());
            let latency = Duration::from_millis(1);
            oracle
                .add_link(
                    a.clone(),
                    b.clone(),
                    Link {
                        latency,
                        jitter: Duration::ZERO,
                        success_rate: Probability::try_from(1.0).unwrap(),
                    },
                )
                .await
                .unwrap();
            let quota = Quota::per_second(NZU32!(10_000)).allow_burst(NZU32!(1));
            let (sender, _rx) = oracle.control(a.clone()).register(0, quota).await.unwrap();
            let mut sender = mux::GlobalSender::new(sender);
            let net = oracle.control(b.clone()).register(0, quota).await.unwrap();
            let mut channel = EpochChannel::start(ctx.child("epochs"), net);
            let hints = Cell::new(0);
            let hint = |name| {
                assert_eq!(name, a);
                hints.set(hints.get() + 1);
            };
            let (_, _active) = channel.enter(Epoch::new(1), hint).await.unwrap();

            // Stale and distant frames cannot evict either vote. Only the
            // distant frame supplies another boundary hint.
            let mut send = |epoch, byte| {
                assert!(
                    sender
                        .send(epoch, Recipients::One(b.clone()), vec![byte], false)
                        .accepted()
                );
            };
            for (epoch, byte) in [(2, 5), (2, 6), (4, 4), (0, 0)] {
                send(epoch, byte);
                channel.listen(Epoch::new(1), hint).await.unwrap();
            }
            assert_eq!(hints.get(), 3);

            // A frame waiting on backup at registration displaces the oldest one.
            send(2, 7);
            while channel.backup.is_empty() {
                ctx.sleep(latency).await;
            }
            let (_, mut active) = channel.enter(Epoch::new(2), hint).await.unwrap();
            assert_eq!(active.capacity().get(), 2);

            // Buffered messages precede live traffic, with the same authenticated source.
            send(2, 8);
            for byte in [6, 7, 8] {
                let (peer, bytes) = active.recv().await.unwrap();
                assert_eq!(peer, a);
                assert_eq!(bytes.as_ref(), &[byte]);
            }
            assert_eq!(hints.get(), 3);
        });
    }
}
