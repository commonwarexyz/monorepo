use commonware_actor::mailbox::{Policy, Sender};
use commonware_consensus::simplex::{
    marshal::core::{Mailbox as MarshalMailbox, Variant},
    types::Finalization,
};
use commonware_cryptography::certificate::{Roster, Verifier};
use commonware_utils::{Array, channel::oneshot};
use std::collections::VecDeque;

/// A message that can be sent to the [`Probe`](super::Probe).
pub(crate) enum Message<S, V, N>
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    /// A subscription to the floor (see [`Mailbox::subscribe`]).
    Subscribe {
        /// The response channel for the selected finalization.
        response: oneshot::Sender<Finalization<S, V::Commitment>>,
    },
    /// A marshal from which to serve peers (see [`Mailbox::attach`]).
    Attach { marshal: MarshalMailbox<S, V, N> },
}

impl<S, V, N> Policy for Message<S, V, N>
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        overflow.push_back(message);
    }
}

/// Handle to the mailbox of the [`Probe`](super::Probe).
///
/// `N` is the peer type of the marshal mailbox the probe serves from. It defaults to the
/// participant name of a roster and is stated as on that [mailbox](MarshalMailbox).
#[derive(Clone)]
pub struct Mailbox<S, V, N = <S as Roster>::Name>
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    sender: Sender<Message<S, V, N>>,
}

impl<S, V, N> Mailbox<S, V, N>
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    pub(crate) const fn new(sender: Sender<Message<S, V, N>>) -> Self {
        Self { sender }
    }

    /// Subscribes to the floor.
    ///
    /// The receiver resolves immediately if a floor has been selected. Otherwise, with a
    /// transferable scheme, while the actor is discovering, the subscription starts a request round
    /// if no other subscriber is waiting, and the receiver resolves once a floor is selected. With a
    /// non-transferable scheme, every receiver closes without resolving, in discovery and in
    /// service.
    ///
    /// Dropping the receiver cancels the subscription. If every subscriber is dropped before a
    /// floor is selected, discovery pauses until the next subscription. Once the actor serves peers
    /// without a floor, later receivers close without resolving.
    ///
    /// Callers that need a floor must keep the receiver alive until it resolves and should attach a
    /// marshal only after consuming the floor. See the
    /// [module documentation](crate::stateful::probe#lifecycle).
    pub fn subscribe(&self) -> oneshot::Receiver<Finalization<S, V::Commitment>> {
        let (tx, rx) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Subscribe { response: tx });
        rx
    }

    /// Attaches a marshal for the service phase. With a transferable scheme, the actor answers
    /// peer requests with the attached marshal's latest finalization, if available.
    ///
    /// The actor stops discovery once no subscriber awaits a floor: after a selected floor has been
    /// delivered, or after every pending subscriber has been dropped. If no floor was selected, it
    /// serves peers without one. Attachments made after the actor starts serving are ignored.
    pub fn attach(&self, marshal: MarshalMailbox<S, V, N>) {
        let _ = self.sender.enqueue(Message::Attach { marshal });
    }
}
