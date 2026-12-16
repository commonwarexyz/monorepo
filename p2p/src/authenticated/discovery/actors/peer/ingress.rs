use crate::authenticated::discovery::types;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_macros::select;
use commonware_runtime::Metrics;
use commonware_utils::{Array, NZUsize, channel::ring};
use std::{collections::VecDeque, fmt, num::NonZeroUsize};

/// Messages that can be sent to the peer [super::Actor].
#[derive(Clone, Debug)]
pub enum Message<N: Array> {
    /// Send a bit vector to the peer.
    BitVec(types::BitVec),

    /// Send a list of legacy [types::Info] to the peer, each signed by the key its name is.
    Peers(Vec<types::Info<N>>),

    /// Send the named peer records of one peer set to the peer.
    NamedPeers(types::NamedPeers<N>),

    /// Kill the peer actor.
    Kill,
}

impl<N: Array> UnreliablePolicy for Message<N> {
    type Overflow = VecDeque<Self>;

    fn handle(_overflow: &mut Self::Overflow, _message: Self) -> bool {
        false
    }
}

/// A pending write must be interruptible without taking gossip out of the mailbox.
///
/// ```text
/// tracker -- gossip --> [mailbox_size] --> next batch
///         -- kill ----> [one slot] ------> idle or writing
/// ```
#[derive(Clone)]
pub struct Mailbox<N: Array> {
    gossip: mailbox::UnreliableSender<Message<N>>,
    kill: ring::Sender<()>,
}

/// Receives queued gossip in order or waits for termination alone during a write.
pub struct Receiver<N: Array> {
    gossip: mailbox::UnreliableReceiver<Message<N>>,
    pub(super) kill: ring::Receiver<()>,
}

impl<N: Array> Mailbox<N> {
    pub fn new(metrics: impl Metrics, size: NonZeroUsize) -> (Self, Receiver<N>) {
        let (gossip, messages) = mailbox::new_unreliable(metrics, size);
        let (kill, killed) = ring::channel(NZUsize!(1));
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

    pub fn kill(&self) {
        let _ = self.kill.send_lossy(());
    }
}

impl<N: Array> fmt::Debug for Mailbox<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Mailbox").finish()
    }
}

impl<N: Array> Receiver<N> {
    pub async fn recv(&mut self) -> Option<Message<N>> {
        // The tracker sends Kill before dropping its mailbox. A closed gossip
        // queue can therefore coincide with an unread Kill.
        select! {
            msg = self.gossip.recv() => {
                msg.or_else(|| self.kill.try_recv().ok().map(|()| Message::Kill))
            },
            kill = self.kill.recv() => kill.map(|()| Message::Kill),
        }
    }

    pub fn try_recv(&mut self) -> Result<Message<N>, ring::TryRecvError> {
        self.gossip
            .try_recv()
            .or_else(|_| self.kill.try_recv().map(|()| Message::Kill))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::ed25519;

    #[test]
    fn kill_retained_on_overflow() {
        let (mailbox, mut receiver) =
            Mailbox::<ed25519::PublicKey>::new(crate::utils::mocks::Metrics, NZUsize!(1));
        mailbox.peers(Vec::new());
        mailbox.peers(Vec::new());
        mailbox.kill();

        assert!(matches!(receiver.try_recv(), Ok(Message::Peers(_))));
        assert!(matches!(receiver.try_recv(), Ok(Message::Kill)));
        assert!(receiver.try_recv().is_err());
    }
}
