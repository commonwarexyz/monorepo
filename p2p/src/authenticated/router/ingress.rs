use crate::{
    Channel, Recipients,
    authenticated::{channels::Channels, data::EncodedData, relay::Relay},
    utils::limited::PeerList,
};
use commonware_actor::{
    Feedback, Unreliable,
    mailbox::{self, UnreliablePolicy},
};
use commonware_runtime::IoBufs;
use commonware_utils::{Array, channel::oneshot};
use std::{
    collections::VecDeque,
    fmt,
    ops::Deref,
    sync::{Arc, OnceLock},
};

/// Messages that can be processed by the router.
pub enum Message<N: Array> {
    /// Notify the router that connection `id` with a peer is ready to communicate.
    Ready {
        peer: N,
        id: u64,
        relay: Relay<EncodedData>,
        channels: oneshot::Sender<Channels<N>>,
    },
    /// Notify the router that connection `id` with a peer is no longer available.
    Release { peer: N, id: u64 },
    /// Send pre-encoded data to one or more recipients.
    Content {
        recipients: Recipients<N>,
        encoded: EncodedData,
        priority: bool,
    },
}

impl<N: Array> UnreliablePolicy for Message<N> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) -> bool {
        match message {
            Self::Content { .. } => false,
            message => {
                overflow.push_back(message);
                true
            }
        }
    }
}

/// Mailbox for the router actor.
pub struct Mailbox<N: Array>(mailbox::UnreliableSender<Message<N>>);

impl<N: Array> Clone for Mailbox<N> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<N: Array> fmt::Debug for Mailbox<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Mailbox").field(&self.0).finish()
    }
}

impl<N: Array> Mailbox<N> {
    /// Returns a router mailbox around the provided sender.
    pub const fn new(sender: mailbox::UnreliableSender<Message<N>>) -> Self {
        Self(sender)
    }

    /// Notify the router that connection `id` with a peer is ready to communicate.
    ///
    /// `id` must be unique among the peer's connections.
    ///
    /// Returns once the router has installed connection `id`, or `None` if the router has shut
    /// down. The router sends over the peer's connection with the greatest `id`, which need not
    /// be this one.
    pub async fn ready(&self, peer: N, id: u64, relay: Relay<EncodedData>) -> Option<Channels<N>> {
        let (channels, receiver) = oneshot::channel();
        let _ = self.0.enqueue(Message::Ready {
            peer,
            id,
            relay,
            channels,
        });
        receiver.await.ok()
    }

    /// Notify the router that connection `id` with a peer is no longer available.
    ///
    /// This may fail during shutdown if the router has already exited,
    /// which is harmless since the router no longer tracks any peers.
    pub fn release(&self, peer: N, id: u64) -> Feedback {
        match self.0.enqueue(Message::Release { peer, id }) {
            Unreliable::Outcome(feedback) => feedback,
            Unreliable::Rejected => unreachable!("router release cannot be rejected"),
        }
    }

    /// Returns the [Registration] of connection `id` with a peer, which holds `reservation`.
    pub fn register<R>(&self, peer: N, id: u64, reservation: R) -> Registration<N, R> {
        Registration {
            router: self.clone(),
            peer,
            id,
            _reservation: reservation,
        }
    }
}

/// The router entry of a connection, held by the task that runs the connection.
///
/// The task creates it before it asks the router to install the connection. Dropping it, however
/// the task ends, tells the router to remove the entry and then releases the reservation it holds.
pub struct Registration<N: Array, R> {
    router: Mailbox<N>,
    peer: N,
    id: u64,
    _reservation: R,
}

impl<N: Array, R> Drop for Registration<N, R> {
    fn drop(&mut self) {
        // The fields, and so the reservation, are dropped after this.
        let _ = self.router.release(self.peer.clone(), self.id);
    }
}

// Channels register before the router mailbox exists. They share the peers that the router
// publishes. The list is empty until the first connection is ready.
struct Shared<N: Array> {
    mailbox: OnceLock<Option<Mailbox<N>>>,
    peers: PeerList<N>,
}

/// Sends messages containing content to the router to send to peers.
#[derive(Clone)]
pub struct Messenger<N: Array> {
    shared: Arc<Shared<N>>,
}

#[derive(Debug)]
pub(in crate::authenticated) struct OwnedMessenger<N: Array> {
    messenger: Messenger<N>,
}

impl<N: Array> Drop for OwnedMessenger<N> {
    fn drop(&mut self) {
        let _ = self.messenger.shared.mailbox.set(None);
    }
}

impl<N: Array> OwnedMessenger<N> {
    pub(in crate::authenticated) fn handle(&self) -> Messenger<N> {
        self.messenger.clone()
    }

    pub(in crate::authenticated) fn bind(&self, mailbox: Mailbox<N>) {
        assert!(
            self.messenger.shared.mailbox.set(Some(mailbox)).is_ok(),
            "router messenger already bound or closed"
        );
    }
}

impl<N: Array> Deref for OwnedMessenger<N> {
    type Target = Messenger<N>;

    fn deref(&self) -> &Self::Target {
        &self.messenger
    }
}

impl<N: Array> fmt::Debug for Messenger<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mailbox = self.shared.mailbox.get();
        f.debug_struct("Messenger")
            .field("bound", &mailbox.is_some_and(Option::is_some))
            .field("closed", &mailbox.is_some_and(Option::is_none))
            .finish_non_exhaustive()
    }
}

impl<N: Array> Messenger<N> {
    pub(in crate::authenticated) fn unbound() -> Arc<OwnedMessenger<N>> {
        let messenger = Self {
            shared: Arc::new(Shared {
                mailbox: OnceLock::new(),
                peers: PeerList::default(),
            }),
        };
        Arc::new(OwnedMessenger { messenger })
    }

    /// Returns the peers that the router has a connection with.
    pub(in crate::authenticated) fn peers(&self) -> PeerList<N> {
        self.shared.peers.clone()
    }

    /// Sends a message to the given `recipients`.
    ///
    /// Encodes the message once and shares the encoded bytes across all recipients.
    /// Returns feedback from enqueueing the router message.
    pub fn content(
        &self,
        recipients: Recipients<N>,
        channel: Channel,
        message: IoBufs,
        priority: bool,
    ) -> Unreliable<Feedback> {
        // Treat sends before the router is bound as sends with no connected peers. Nothing can
        // receive the content, so accept the submission without encoding or enqueueing it.
        let Some(mailbox) = self.shared.mailbox.get() else {
            return Unreliable::new(Feedback::Ok);
        };
        let Some(mailbox) = mailbox else {
            return Unreliable::new(Feedback::Closed);
        };

        // Encode the data frame once for all recipients
        let encoded = EncodedData::new(channel, message);

        mailbox.0.enqueue(Message::Content {
            recipients,
            encoded,
            priority,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_runtime::{IoBuf, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::NZUsize;

    #[test]
    fn test_unbound_messenger_accepts_and_drops_content() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let messenger = Messenger::<PublicKey>::unbound();
            assert_eq!(
                messenger.content(Recipients::All, 7, IoBuf::from(b"message").into(), false),
                Unreliable::new(Feedback::Ok)
            );

            let (sender, mut receiver) = mailbox::new_unreliable::<Message<PublicKey>>(
                context.child("router_mailbox"),
                NZUsize!(1),
            );
            messenger.bind(Mailbox::new(sender));
            assert!(receiver.try_recv().is_err());
        });
    }

    #[test]
    fn test_overflow_rejects_content_but_retains_control() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (control_sender, mut receiver) = mailbox::new_unreliable::<Message<PublicKey>>(
                context.child("control_mailbox"),
                NZUsize!(1),
            );
            let mailbox = Mailbox::new(control_sender.clone());
            let messenger = Messenger::unbound();
            messenger.bind(Mailbox::new(control_sender));
            let peer = PrivateKey::from_seed(1).public_key();

            assert_eq!(
                messenger.content(
                    Recipients::One(peer.clone()),
                    7,
                    IoBuf::from(b"one").into(),
                    false
                ),
                Unreliable::new(Feedback::Ok)
            );
            assert_eq!(
                messenger.content(Recipients::One(peer), 7, IoBuf::from(b"two").into(), false),
                Unreliable::Rejected
            );
            assert_eq!(
                mailbox.release(PrivateKey::from_seed(2).public_key(), 0),
                Feedback::Backoff
            );

            match receiver.try_recv().unwrap() {
                Message::Content { encoded, .. } => assert_eq!(encoded.channel, 7),
                _ => panic!("expected content"),
            }
            match receiver.try_recv().unwrap() {
                Message::Release { .. } => {}
                _ => panic!("expected release"),
            }
            assert!(receiver.try_recv().is_err());
        });
    }
}
