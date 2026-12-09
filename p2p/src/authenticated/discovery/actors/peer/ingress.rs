use crate::authenticated::{connection::KillSwitch, discovery::types};
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_runtime::Metrics;
use commonware_utils::{Array, channel::oneshot};
use std::{collections::VecDeque, fmt, num::NonZeroUsize};

/// Messages that can be sent to the peer [super::Actor].
///
/// `G` is the signature of a legacy [types::Info].
#[derive(Clone, Debug)]
pub enum Message<N: Array, G> {
    /// Send a bit vector to the peer.
    BitVec(types::BitVec),

    /// Send a list of legacy [types::Info] to the peer, each signed by the key its name is.
    Peers(Vec<types::Info<N, G>>),

    /// Send a batch of legacy keyed and self-delimited named peer records to the peer.
    NamedPeers(types::NamedPeers<N, G>),

    /// Kill the peer actor.
    Kill,
}

impl<N: Array, G> UnreliablePolicy for Message<N, G> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) -> bool {
        if matches!(message, Self::Kill) {
            overflow.clear();
            overflow.push_back(message);
            true
        } else {
            false
        }
    }
}

pub struct Mailbox<N: Array, G> {
    sender: mailbox::UnreliableSender<Message<N, G>>,
    kill: KillSwitch,
}

impl<N: Array, G: Send + 'static> Mailbox<N, G> {
    #[cfg(test)]
    pub fn new(
        metrics: impl Metrics,
        size: NonZeroUsize,
    ) -> (Self, mailbox::UnreliableReceiver<Message<N, G>>) {
        let (mailbox, receiver, _) = Self::with_kill(metrics, size);
        (mailbox, receiver)
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn with_kill(
        metrics: impl Metrics,
        size: NonZeroUsize,
    ) -> (
        Self,
        mailbox::UnreliableReceiver<Message<N, G>>,
        oneshot::Receiver<()>,
    ) {
        let (sender, receiver) = mailbox::new_unreliable(metrics, size);
        let (kill, killed) = KillSwitch::new();
        (Self { sender, kill }, receiver, killed)
    }

    pub fn bit_vec(&self, bit_vec: types::BitVec) {
        let _ = self.sender.enqueue(Message::BitVec(bit_vec));
    }

    pub fn peers(&self, peers: Vec<types::Info<N, G>>) {
        let _ = self.sender.enqueue(Message::Peers(peers));
    }

    pub fn named_peers(&self, peers: types::NamedPeers<N, G>) {
        let _ = self.sender.enqueue(Message::NamedPeers(peers));
    }

    pub fn kill(&self) {
        self.kill.trigger();
        let _ = self.sender.enqueue(Message::Kill);
    }
}

impl<N: Array, G> Clone for Mailbox<N, G> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            kill: self.kill.clone(),
        }
    }
}

impl<N: Array, G> fmt::Debug for Mailbox<N, G> {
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
        let (mailbox, mut receiver) = Mailbox::<ed25519::PublicKey, ed25519::Signature>::new(
            crate::utils::mocks::Metrics,
            NZUsize!(1),
        );
        mailbox.peers(Vec::new());
        mailbox.peers(Vec::new());
        mailbox.kill();

        assert!(matches!(receiver.try_recv(), Ok(Message::Peers(_))));
        assert!(matches!(receiver.try_recv(), Ok(Message::Kill)));
        assert!(receiver.try_recv().is_err());
    }
}
