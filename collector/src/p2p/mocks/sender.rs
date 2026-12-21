//! Mock sender implementations for testing.

use commonware_actor::{Feedback, Unreliable};
use commonware_codec::ReadExt as _;
use commonware_p2p::{CheckedSender, LimitedSender, Recipients};
use commonware_runtime::IoBufs;
use commonware_utils::{Array, sync::Mutex};
use std::{sync::Arc, time::SystemTime};

/// A sender that always returns [Feedback::Closed].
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

impl<N: Array> LimitedSender for Failing<N> {
    type Name = N;
    type Checked<'a> = CheckedFailing<N>;

    fn check(&mut self, _recipients: Recipients<N>) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(CheckedFailing {
            _phantom: std::marker::PhantomData,
        })
    }
}

/// The [CheckedSender] of a [Failing] sender.
pub struct CheckedFailing<N: Array> {
    _phantom: std::marker::PhantomData<N>,
}

impl<N: Array> CheckedSender for CheckedFailing<N> {
    type Name = N;

    fn recipients(&self) -> Vec<Self::Name> {
        Vec::new()
    }

    fn send(self, _message: impl Into<IoBufs> + Send, _priority: bool) -> Unreliable<Feedback> {
        Unreliable::new(Feedback::Closed)
    }
}

/// Recipients, first payload byte, and priority of each send made through a [Recording] sender.
pub type Sent<N> = Arc<Mutex<Vec<(Recipients<N>, u8, bool)>>>;

/// A sender that records the recipients, first payload byte, and priority of every send and
/// reports each explicitly named recipient as sent to.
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

impl<N: Array> LimitedSender for Recording<N> {
    type Name = N;
    type Checked<'a> = CheckedRecording<N>;

    fn check(&mut self, recipients: Recipients<N>) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(CheckedRecording {
            sent: self.sent.clone(),
            recipients,
        })
    }
}

/// The [CheckedSender] of a [Recording] sender.
pub struct CheckedRecording<N: Array> {
    sent: Sent<N>,
    recipients: Recipients<N>,
}

impl<N: Array> CheckedSender for CheckedRecording<N> {
    type Name = N;

    fn recipients(&self) -> Vec<Self::Name> {
        match &self.recipients {
            Recipients::All | Recipients::AllBut(_) => Vec::new(),
            Recipients::Some(peers) => peers.clone(),
            Recipients::One(peer) => vec![peer.clone()],
        }
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let mut payload: IoBufs = message.into();
        let first = u8::read(&mut payload).expect("a payload must not be empty");
        self.sent.lock().push((self.recipients, first, priority));
        Unreliable::new(Feedback::Ok)
    }
}
