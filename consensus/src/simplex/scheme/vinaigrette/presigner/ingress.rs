//! Control messages and typed mailbox for the Vinaigrette presigner actor.

use super::super::{SimplexSlot, VoteKind, reporter::PresignerHandle};
use crate::types::{Epoch, Round, View};
use commonware_utils::channel::mpsc;
use std::sync::{Arc, Weak};

/// Control messages delivered to [`super::Actor`].
#[derive(Clone, Debug)]
pub enum Message {
    /// Consensus observed progress up to `tip` and finalized pruning watermark `floor`
    /// within `epoch`.
    Advance {
        /// Consensus epoch to which `tip` and `floor` apply.
        epoch: Epoch,
        /// Highest observed view tip.
        tip: View,
        /// Finalized pruning floor view.
        floor: View,
    },
    /// Explicit single-use slots requested on demand (e.g., lazy `Nullify` under
    /// `PreCookPolicy::HappyPathOnly`).
    RequestSlots(Vec<SimplexSlot>),
}

/// Mailbox for driving a running [`super::Actor`].
///
/// Implements [`PresignerHandle`] so it plugs directly into [`super::super::PresigningReporter`].
#[derive(Clone)]
pub struct Mailbox {
    sender: Arc<mpsc::UnboundedSender<Message>>,
}

impl Mailbox {
    /// Creates a new mailbox and its paired receiver.
    pub(crate) fn new() -> (Self, mpsc::UnboundedReceiver<Message>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (
            Self {
                sender: Arc::new(sender),
            },
            receiver,
        )
    }

    /// Returns a weak sender handle so scheme callbacks do not keep the actor channel alive
    /// once all external mailboxes are dropped.
    pub(crate) fn downgrade(&self) -> Weak<mpsc::UnboundedSender<Message>> {
        Arc::downgrade(&self.sender)
    }

    /// Notifies the actor of the latest observed consensus `tip` view and finalized pruning
    /// `floor` view for `epoch`.
    pub fn advance(&self, epoch: Epoch, tip: View, floor: View) {
        let _ = self.sender.send(Message::Advance { epoch, tip, floor });
    }

    /// Queues explicit `slots` for asynchronous Direct King-DN generation and installation
    /// into the local validator's scheme.
    pub fn request_slots(&self, slots: Vec<SimplexSlot>) {
        let _ = self.sender.send(Message::RequestSlots(slots));
    }

    /// Lazily schedules the `Nullify` slot for `(epoch, view)` when running with
    /// [`super::PreCookPolicy::HappyPathOnly`].
    pub fn request_nullify(&self, epoch: Epoch, view: View) {
        let slot = SimplexSlot::new(Round::new(epoch, view), VoteKind::Nullify);
        self.request_slots(vec![slot]);
    }
}

impl PresignerHandle for Mailbox {
    fn advance(&self, epoch: Epoch, tip: View, floor: View) {
        Self::advance(self, epoch, tip, floor);
    }
}
