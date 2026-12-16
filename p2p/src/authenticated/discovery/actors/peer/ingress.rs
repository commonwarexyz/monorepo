use crate::authenticated::discovery::types;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_runtime::Metrics;
use commonware_utils::{Array, channel::oneshot};
use std::{collections::VecDeque, fmt, num::NonZeroUsize};

/// Gossip replies queued for the peer.
#[derive(Clone, Debug)]
pub enum Message<N: Array> {
    /// Send a bit vector to the peer.
    BitVec(types::BitVec),

    /// Send a list of legacy [types::Info] to the peer, each signed by the key its name is.
    Peers(Vec<types::Info<N>>),

    /// Send the named peer records of one peer set to the peer.
    NamedPeers(types::NamedPeers<N>),
}

impl<N: Array> UnreliablePolicy for Message<N> {
    type Overflow = VecDeque<Self>;

    fn handle(_overflow: &mut Self::Overflow, _message: Self) -> bool {
        false
    }
}

/// The tracker borrows the mailbox to send gossip and consumes it to kill the peer.
pub struct Mailbox<N: Array> {
    gossip: mailbox::UnreliableSender<Message<N>>,
    kill: oneshot::Sender<()>,
}

/// A blocked writer can observe termination without draining the gossip queue.
pub struct Receiver<N: Array> {
    pub gossip: mailbox::UnreliableReceiver<Message<N>>,
    pub kill: oneshot::Receiver<()>,
}

impl<N: Array> Mailbox<N> {
    pub fn new(metrics: impl Metrics, size: NonZeroUsize) -> (Self, Receiver<N>) {
        let (gossip, messages) = mailbox::new_unreliable(metrics, size);
        let (kill, killed) = oneshot::channel();
        (
            Self { gossip, kill },
            Receiver {
                gossip: messages,
                kill: killed,
            },
        )
    }

    pub fn bit_vec(&self, bit_vec: types::BitVec) {
        let _ = self.gossip.enqueue(Message::BitVec(bit_vec));
    }

    pub fn peers(&self, peers: Vec<types::Info<N>>) {
        let _ = self.gossip.enqueue(Message::Peers(peers));
    }

    pub fn named_peers(&self, peers: types::NamedPeers<N>) {
        let _ = self.gossip.enqueue(Message::NamedPeers(peers));
    }

    pub fn kill(self) {
        let _ = self.kill.send(());
    }
}

impl<N: Array> fmt::Debug for Mailbox<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Mailbox").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::ed25519;
    use commonware_utils::NZUsize;

    #[test]
    fn kill_retained_on_overflow() {
        let (mailbox, mut receiver) =
            Mailbox::<ed25519::PublicKey>::new(crate::utils::mocks::Metrics, NZUsize!(1));
        mailbox.peers(Vec::new());
        mailbox.peers(Vec::new());
        mailbox.kill();

        assert_eq!(receiver.kill.try_recv(), Ok(()));
        assert!(matches!(receiver.gossip.try_recv(), Ok(Message::Peers(_))));
        assert!(receiver.gossip.try_recv().is_err());
    }
}
