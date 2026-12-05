use crate::authenticated::discovery::types;
use commonware_actor::mailbox::{self, UnreliablePolicy};
use commonware_cryptography::{PublicKey, Verifier};
use commonware_runtime::Metrics;
use commonware_utils::ordered::Map;
use std::{collections::VecDeque, fmt, num::NonZeroUsize, sync::Arc};

/// Messages that can be sent to the peer [super::Actor].
///
/// `S` is the suite a peer set registers for a peer, and `G` the signature of an address record.
#[derive(Clone, Debug)]
pub enum Message<C: PublicKey, S, G = <C as Verifier>::Signature> {
    /// Send a bit vector to the peer, with the primary peers of its set and the suite the set
    /// registers for each. Peers the connection receives from then on are checked against them.
    BitVec(types::BitVec, Arc<Map<C, S>>),

    /// Send a list of [types::Info] to the peer.
    Peers(Vec<types::Info<C, G>>),

    /// Kill the peer actor.
    Kill,
}

impl<C: PublicKey, S, G> UnreliablePolicy for Message<C, S, G> {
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

pub struct Mailbox<C: PublicKey, S, G = <C as Verifier>::Signature>(
    mailbox::UnreliableSender<Message<C, S, G>>,
);

impl<C: PublicKey, S: Send + Sync + 'static, G: Send + 'static> Mailbox<C, S, G> {
    pub fn new(
        metrics: impl Metrics,
        size: NonZeroUsize,
    ) -> (Self, mailbox::UnreliableReceiver<Message<C, S, G>>) {
        let (sender, receiver) = mailbox::new_unreliable(metrics, size);
        (Self(sender), receiver)
    }

    pub fn bit_vec(&self, bit_vec: types::BitVec, suites: Arc<Map<C, S>>) {
        let _ = self.0.enqueue(Message::BitVec(bit_vec, suites));
    }

    pub fn peers(&self, peers: Vec<types::Info<C, G>>) {
        let _ = self.0.enqueue(Message::Peers(peers));
    }

    pub fn kill(&self) {
        let _ = self.0.enqueue(Message::Kill);
    }
}

impl<C: PublicKey, S, G> Clone for Mailbox<C, S, G> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<C: PublicKey, S, G> fmt::Debug for Mailbox<C, S, G> {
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
            Mailbox::<ed25519::PublicKey, ()>::new(crate::utils::mocks::Metrics, NZUsize!(1));
        mailbox.peers(Vec::new());
        mailbox.peers(Vec::new());
        mailbox.kill();

        assert!(matches!(receiver.try_recv(), Ok(Message::Peers(_))));
        assert!(matches!(receiver.try_recv(), Ok(Message::Kill)));
        assert!(receiver.try_recv().is_err());
    }
}
