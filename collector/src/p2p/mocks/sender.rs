//! Mock sender implementations for testing.

use commonware_codec::ReadExt as _;
use commonware_cryptography::PublicKey;
use commonware_p2p::{Recipients, SendError, Sender};
use commonware_runtime::IoBufs;
use commonware_utils::sync::Mutex;
use std::{collections::HashSet, sync::Arc};

/// A sender that always returns [SendError::Closed].
#[derive(Clone, Debug)]
pub struct Failing<P: PublicKey> {
    _phantom: std::marker::PhantomData<P>,
}

impl<P: PublicKey> Failing<P> {
    /// Creates a new failing sender.
    pub fn new() -> Self {
        Self {
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<P: PublicKey> Sender for Failing<P> {
    type PublicKey = P;

    fn try_send(
        &mut self,
        _recipients: Recipients<P>,
        _message: impl Into<IoBufs> + Send,
        _priority: bool,
    ) -> Result<Vec<P>, SendError> {
        Err(SendError::Closed)
    }
}

/// Recipients, first payload byte, and priority of each send made through a [Recording] sender.
pub type Sent<P> = Arc<Mutex<Vec<(Recipients<P>, u8, bool)>>>;

/// A sender that records the recipients, first payload byte, and priority of every send and
/// reports each explicitly named recipient once as sent to.
#[derive(Clone, Debug)]
pub struct Recording<P: PublicKey> {
    sent: Sent<P>,
}

impl<P: PublicKey> Recording<P> {
    /// Creates a recording sender and the log it appends to.
    pub fn new() -> (Self, Sent<P>) {
        let sent = Sent::<P>::default();
        (Self { sent: sent.clone() }, sent)
    }
}

impl<P: PublicKey> Sender for Recording<P> {
    type PublicKey = P;

    fn try_send(
        &mut self,
        recipients: Recipients<P>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<P>, SendError> {
        let mut sent = match &recipients {
            Recipients::All => Vec::new(),
            Recipients::Some(peers) => peers.clone(),
            Recipients::One(peer) => vec![peer.clone()],
        };
        let mut seen = HashSet::new();
        sent.retain(|peer| seen.insert(peer.clone()));
        let mut payload: IoBufs = message.into();
        let first = u8::read(&mut payload).expect("a payload must not be empty");
        self.sent.lock().push((recipients, first, priority));
        Ok(sent)
    }
}
