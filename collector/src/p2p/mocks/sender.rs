//! Mock sender implementations for testing.

use commonware_codec::ReadExt as _;
use commonware_p2p::{Recipients, SendError, Sender};
use commonware_runtime::IoBufs;
use commonware_utils::{Array, sync::Mutex};
use std::{collections::HashSet, sync::Arc};

/// A sender that always returns [SendError::Closed].
#[derive(Clone, Debug)]
pub struct Failing<N: Array> {
    _phantom: std::marker::PhantomData<N>,
}

impl<N: Array> Failing<N> {
    /// Creates a new failing sender.
    pub fn new() -> Self {
        Self {
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<N: Array> Sender for Failing<N> {
    type Name = N;

    fn try_send(
        &mut self,
        _recipients: Recipients<N>,
        _message: impl Into<IoBufs> + Send,
        _priority: bool,
    ) -> Result<Vec<N>, SendError> {
        Err(SendError::Closed)
    }
}

/// Recipients, first payload byte, and priority of each send made through a [Recording] sender.
pub type Sent<N> = Arc<Mutex<Vec<(Recipients<N>, u8, bool)>>>;

/// A sender that records the recipients, first payload byte, and priority of every send and returns
/// each explicitly named recipient once.
#[derive(Clone, Debug)]
pub struct Recording<N: Array> {
    sent: Sent<N>,
}

impl<N: Array> Recording<N> {
    /// Creates a recording sender and the log it appends to.
    pub fn new() -> (Self, Sent<N>) {
        let sent = Sent::<N>::default();
        (Self { sent: sent.clone() }, sent)
    }
}

impl<N: Array> Sender for Recording<N> {
    type Name = N;

    fn try_send(
        &mut self,
        recipients: Recipients<N>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<N>, SendError> {
        let mut sent = match &recipients {
            Recipients::All | Recipients::AllBut(_) => Vec::new(),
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
