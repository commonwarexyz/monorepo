use super::{
    Config,
    ingress::{Mailbox, Message},
};
use crate::{
    Recipients,
    authenticated::{channels::Channels, data::EncodedData, relay::Relay},
};
use commonware_actor::mailbox;
use commonware_macros::select_loop;
use commonware_runtime::{ContextCell, Handle, Metrics, Spawner, spawn_cell};
use commonware_utils::{
    Array,
    channel::{oneshot, ring},
};
use std::collections::BTreeMap;
use tracing::debug;

/// Router actor that manages peer connections and routing messages.
///
/// A peer holds two connections while one replaces the other. The router sends on the one with
/// the greater ID, the replacement, and falls back to the other if that one is released first:
///
/// ```text
///   Ready(N, 1)      N: [1]       send on 1
///   Ready(N, 2)      N: [1, 2]    send on 2
///   Release(N, 1)    N: [2]       send on 2
/// ```
pub struct Actor<E: Spawner + Metrics, N: Array> {
    context: ContextCell<E>,

    control: mailbox::UnreliableReceiver<Message<N>>,

    /// Connections ready for each peer with their identifiers, lowest first. Never empty.
    connections: BTreeMap<N, Vec<(u64, Relay<EncodedData>)>>,
    open_subscriptions: Vec<ring::Sender<Vec<N>>>,
}

impl<E: Spawner + Metrics, N: Array> Actor<E, N> {
    /// Returns a new [Actor] and [Mailbox] for sending router messages.
    pub fn new(context: E, cfg: Config) -> (Self, Mailbox<N>) {
        // Create mailbox
        let (control_sender, control_receiver) =
            mailbox::new_unreliable::<Message<N>>(context.child("mailbox"), cfg.mailbox_size);

        // Create actor
        (
            Self {
                context: ContextCell::new(context),
                control: control_receiver,
                connections: BTreeMap::new(),
                open_subscriptions: Vec::new(),
            },
            Mailbox::new(control_sender),
        )
    }

    /// Sends pre-encoded data to the given `recipient`.
    fn send(&mut self, recipient: &N, encoded: EncodedData, priority: bool) {
        if let Some((_, relay)) = self
            .connections
            .get_mut(recipient)
            .and_then(|relays| relays.last_mut())
        {
            let _ = relay.send(encoded, priority);
        }
    }

    /// Routes content to the configured recipients.
    fn route(&mut self, recipients: Recipients<N>, encoded: EncodedData, priority: bool) {
        match recipients {
            Recipients::One(recipient) => {
                self.send(&recipient, encoded, priority);
            }
            Recipients::Some(recipients) => {
                for recipient in &recipients {
                    self.send(recipient, encoded.clone(), priority);
                }
            }
            Recipients::All | Recipients::AllBut(_) => {
                for (peer, relays) in &mut self.connections {
                    if recipients.contains(peer)
                        && let Some((_, relay)) = relays.last_mut()
                    {
                        let _ = relay.send(encoded.clone(), priority);
                    }
                }
            }
        }
    }

    /// Starts a new task that runs the router [Actor].
    /// Returns a [Handle] that can be used to await the completion of the task,
    /// which will run until its `control` receiver is closed or shutdown is signaled.
    pub fn start(mut self, routing: Channels<N>) -> Handle<()> {
        spawn_cell!(self.context, self.run(routing))
    }

    /// Runs the [Actor] event loop, processing incoming control and content messages.
    /// Returns when the `control` channel is closed or shutdown is signaled.
    async fn run(mut self, routing: Channels<N>) {
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping router");
            },
            Some(msg) = self.control.recv() else {
                debug!("mailbox closed, stopping router");
                break;
            } => match msg {
                Message::Ready {
                    peer,
                    id,
                    relay,
                    mut kill,
                    channels,
                } => {
                    // The tracker can withdraw a replacement while Ready waits in the queue.
                    // Leave the old relay in use until a live replacement takes over.
                    if !matches!(kill.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
                        continue;
                    }

                    // Install the relay before the tracker can retire the old connection.
                    debug!(?peer, id, "peer ready");
                    let relays = self.connections.entry(peer).or_default();
                    let first = relays.is_empty();
                    let position = relays.partition_point(|(ready, _)| *ready < id);
                    relays.insert(position, (id, relay));
                    let _ = channels.send((routing.clone(), kill));
                    if first {
                        self.notify_subscribers();
                    }
                }
                Message::Release { peer, id } => {
                    debug!(?peer, id, "peer released");
                    let last = self.connections.get_mut(&peer).is_some_and(|relays| {
                        relays.retain(|(ready, _)| *ready != id);
                        relays.is_empty()
                    });
                    if last {
                        self.connections.remove(&peer);
                        self.notify_subscribers();
                    }
                }
                Message::Content {
                    recipients,
                    encoded,
                    priority,
                } => {
                    self.route(recipients, encoded, priority);
                }
                Message::SubscribePeers { sender } => {
                    self.subscribe_peers(sender);
                }
            },
        }
    }

    fn subscribe_peers(&mut self, sender: ring::Sender<Vec<N>>) {
        let peers = self.connections.keys().cloned().collect();
        if sender.send_lossy(peers) {
            self.open_subscriptions.push(sender);
        }
    }

    /// Notifies all open peer subscriptions with the current list of connected peers.
    fn notify_subscribers(&mut self) {
        let peers: Vec<N> = self.connections.keys().cloned().collect();
        self.open_subscriptions
            .retain(|subscriber| subscriber.send_lossy(peers.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{authenticated::router::ingress::Messenger, utils::limited::Connected as _};
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_runtime::{IoBuf, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::NZUsize;
    use rstest::rstest;

    /// An unmetered broadcast skips the named peer even when its connection is ready.
    #[test]
    fn route_all_but() {
        deterministic::Runner::default().start(|context| async move {
            // Give both peers a ready connection.
            let (mut router, _) = Actor::new(
                context.child("router"),
                Config {
                    mailbox_size: NZUsize!(1),
                },
            );
            let [a, b] = [1, 2].map(|seed| PrivateKey::from_seed(seed).public_key());
            let (first, mut excluded) = Relay::new(context.child("first"), NZUsize!(1));
            let (second, mut included) = Relay::new(context.child("second"), NZUsize!(1));
            router.connections.insert(a.clone(), vec![(0, first)]);
            router.connections.insert(b, vec![(0, second)]);

            // Route directly so the limiter cannot expand the broadcast first.
            let message = EncodedData::new(0, IoBuf::from(b"message").into());
            router.route(Recipients::AllBut(a), message, false);
            assert!(included.low.try_recv().is_ok());
            assert!(excluded.low.try_recv().is_err());
        });
    }

    #[test]
    fn subscribe_retains_only_open_initial_sender() {
        deterministic::Runner::default().start(|context| async move {
            let (mut actor, _) = Actor::<deterministic::Context, PublicKey>::new(
                context,
                Config {
                    mailbox_size: NZUsize!(1),
                },
            );
            let (sender, receiver) = ring::channel(NZUsize!(1));
            drop(receiver);

            actor.subscribe_peers(sender);
            assert!(actor.open_subscriptions.is_empty());

            let (sender, _receiver) = ring::channel(NZUsize!(1));
            actor.subscribe_peers(sender);
            assert_eq!(actor.open_subscriptions.len(), 1);
        });
    }

    /// Checks that a peer with two ready connections, in either order, is sent to over the higher
    /// ID, over the other once either is released, and not at all once both are.
    #[rstest]
    fn sends_on_newest_ready_connection(
        #[values([0, 1], [1, 0])] ready: [u64; 2],
        #[values(0, 1)] released: u64,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // Start a router with two connections ready for one peer.
            let (router, mailbox) = Actor::<_, PublicKey>::new(
                context.child("router"),
                Config {
                    mailbox_size: NZUsize!(8),
                },
            );
            let messenger = Messenger::unbound();
            messenger.bind(mailbox.clone());
            let _handle = router.start(Channels::new(messenger.clone(), 1_024, NZUsize!(2)));
            let peer = PrivateKey::from_seed(1).public_key();
            let mut peers = messenger.subscribe();
            assert_eq!(peers.recv().await.unwrap(), Vec::<PublicKey>::new());
            let mut receivers = Vec::new();
            for id in ready {
                let (relay, receiver) =
                    Relay::new(context.child("relay").with_attribute("id", id), NZUsize!(8));
                let (_active, kill) = oneshot::channel();
                assert!(mailbox.ready(peer.clone(), id, relay, kill).await.is_some());
                if receivers.is_empty() {
                    assert_eq!(peers.recv().await.unwrap(), std::slice::from_ref(&peer));
                }
                receivers.push((id, receiver));
            }
            receivers.sort_by_key(|(id, _)| *id);
            let mut receivers: Vec<_> = receivers.into_iter().map(|(_, r)| r).collect();
            let send = || {
                let message = IoBuf::from(b"message").into();
                messenger.content(Recipients::One(peer.clone()), 0, message, false)
            };

            // The newest connection carries the message.
            let _ = send();
            assert!(receivers[1].low.recv().await.is_some());
            assert!(receivers[0].low.try_recv().is_err());

            // The connection that remains carries the next one.
            let _ = mailbox.release(peer.clone(), released);
            let remaining = usize::try_from(1 - released).unwrap();
            let _ = send();
            assert!(receivers[remaining].low.recv().await.is_some());
            assert!(receivers[1 - remaining].low.try_recv().is_err());

            // Neither installing a replacement nor releasing one of two links changes membership.
            assert!(peers.try_recv().is_err());

            // With no connection left, the message is dropped.
            let _ = mailbox.release(peer.clone(), 1 - released);
            let _ = send();
            assert!(peers.recv().await.unwrap().is_empty());
            assert!(receivers.iter_mut().all(|r| r.low.try_recv().is_err()));
        });
    }
}
