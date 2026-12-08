//! Control messages and typed mailbox for the Vinaigrette epoch orchestrator.

use super::actor::EpochSpec;
use commonware_consensus::{
    simplex::scheme::vinaigrette::PresignerHandle,
    types::{Epoch, View},
};
use commonware_cryptography::{PublicKey, vinaigrette::Params};
use commonware_utils::channel::mpsc;

/// Control messages handled by [`super::Actor`].
pub enum Message<Pk: PublicKey, P: Params, Sch> {
    /// Transitions the orchestrator to a new epoch (strictly greater than any prior entered
    /// epoch), starting its multiplexed presigner actor and retiring the previous epoch's actor.
    EnterEpoch(Box<EpochSpec<Pk, P, Sch>>),
    /// Forwards consensus view progress `(tip, floor)` for `epoch` to the active epoch
    /// presigner (ignored if `epoch` does not match the active epoch).
    Advance {
        /// Consensus epoch to which `tip` and `floor` belong.
        epoch: Epoch,
        /// Highest observed view tip in `epoch`.
        tip: View,
        /// Finalized pruning floor view in `epoch`.
        floor: View,
    },
    /// Requests on-demand `Nullify` presigning for `(epoch, view)` when running with
    /// `PreCookPolicy::HappyPathOnly`.
    RequestNullify {
        /// Target epoch.
        epoch: Epoch,
        /// Target view.
        view: View,
    },
}

/// Typed mailbox for driving [`super::Actor`].
///
/// Implements [`PresignerHandle`] so it plugs directly into `PresigningReporter`.
pub struct Mailbox<Pk: PublicKey, P: Params, Sch> {
    sender: mpsc::UnboundedSender<Message<Pk, P, Sch>>,
}

impl<Pk: PublicKey, P: Params, Sch> Clone for Mailbox<Pk, P, Sch> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<Pk: PublicKey, P: Params, Sch> Mailbox<Pk, P, Sch> {
    pub(crate) fn new() -> (Self, mpsc::UnboundedReceiver<Message<Pk, P, Sch>>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (Self { sender }, receiver)
    }

    /// Transitions the orchestrator to `spec.epoch`.
    pub fn enter_epoch(&self, spec: EpochSpec<Pk, P, Sch>) {
        let _ = self.sender.send(Message::EnterEpoch(Box::new(spec)));
    }

    /// Forwards view progress `(tip, floor)` for `epoch` to the active epoch presigner.
    pub fn advance(&self, epoch: Epoch, tip: View, floor: View) {
        let _ = self.sender.send(Message::Advance { epoch, tip, floor });
    }

    /// Schedules an on-demand `Nullify` slot for `(epoch, view)`.
    pub fn request_nullify(&self, epoch: Epoch, view: View) {
        let _ = self.sender.send(Message::RequestNullify { epoch, view });
    }
}

impl<Pk, P, Sch> PresignerHandle for Mailbox<Pk, P, Sch>
where
    Pk: PublicKey,
    P: Params,
    Sch: Send + Sync + 'static,
{
    fn advance(&self, epoch: Epoch, tip: View, floor: View) {
        Self::advance(self, epoch, tip, floor);
    }
}
