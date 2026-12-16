//! Requests to the [`Probe`](super::Probe).

use super::Sampled;
use commonware_actor::mailbox::{Policy, Sender};
use commonware_consensus::{Block, aggregation::scheme::Scheme, types::OutputIndex};
use commonware_utils::channel::oneshot;
use std::collections::VecDeque;

/// A request to the probe.
pub(super) enum Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    /// Requests only floors for an installed base.
    Floors {
        at_most: OutputIndex,
        response: oneshot::Sender<Vec<F>>,
    },
    /// Samples the validators' newest checkpoints.
    Sample {
        at_most: Option<OutputIndex>,
        response: oneshot::Sender<Sampled<S, B, F>>,
    },
}

/// Drops samples whose caller left.
impl<S, B, F> Policy for Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
    F: Send + 'static,
{
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        let closed = match &message {
            Self::Sample { response, .. } => response.is_closed(),
            Self::Floors { response, .. } => response.is_closed(),
        };
        if !closed {
            overflow.push_back(message);
        }
    }
}

/// Requests to the [`Probe`](super::Probe).
pub struct Mailbox<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
    F: Send + 'static,
{
    sender: Sender<Message<S, B, F>>,
}

impl<S, B, F> Clone for Mailbox<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
    F: Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<S, B, F> Mailbox<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
    F: Send + 'static,
{
    pub(super) const fn new(sender: Sender<Message<S, B, F>>) -> Self {
        Self { sender }
    }

    /// Returns the newest checkpoint in the sample and candidate floors, or `None`
    /// if the probe stopped first.
    ///
    /// A call joins the sample in progress, or starts one that asks every validator, and counts
    /// the replies that arrive while it waits. Replies carry no request identifier, so a late reply
    /// to an earlier request may count too.
    pub async fn sample(&self) -> Option<Sampled<S, B, F>> {
        self.sample_at(None).await
    }

    /// Returns available floors, waiting for one reply if none have arrived yet.
    pub(super) async fn floors(&self, at_most: OutputIndex) -> Option<Vec<F>> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Floors { at_most, response });
        receiver.await.ok()
    }

    /// Ask for the newest checkpoint with a floor through at most the given input index.
    /// Marshal checks the actual index before installing any returned floor.
    pub(super) async fn sample_at(&self, at_most: Option<OutputIndex>) -> Option<Sampled<S, B, F>> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Sample { at_most, response });
        receiver.await.ok()
    }
}
