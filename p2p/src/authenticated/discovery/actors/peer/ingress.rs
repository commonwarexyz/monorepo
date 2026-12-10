use crate::authenticated::discovery::types;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_runtime::Metrics;
use commonware_utils::Array;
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

pub struct Mailbox<N: Array, G>(mailbox::UnreliableSender<Message<N, G>>);

impl<N: Array, G: Send + 'static> Mailbox<N, G> {
    pub fn new(
        metrics: impl Metrics,
        size: NonZeroUsize,
    ) -> (Self, mailbox::UnreliableReceiver<Message<N, G>>) {
        let (sender, receiver) = mailbox::new_unreliable(metrics, size);
        (Self(sender), receiver)
    }

    pub fn bit_vec(&self, bit_vec: types::BitVec) {
        let _ = self.0.enqueue(Message::BitVec(bit_vec));
    }

    pub fn peers(&self, peers: Vec<types::Info<N, G>>) {
        let _ = self.0.enqueue(Message::Peers(peers));
    }

    pub fn named_peers(&self, peers: types::NamedPeers<N, G>) {
        let _ = self.0.enqueue(Message::NamedPeers(peers));
    }

    pub fn kill(&self) {
        let _ = self.0.enqueue(Message::Kill);
    }
}

impl<N: Array, G> Clone for Mailbox<N, G> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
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
