//! Reshare [`Actor`](super::Actor) ingress and marshal reporter mailbox.

use crate::dkg::{
    network::Directory,
    vinaigrette::{ReshareBlock, types::Payload},
};
use commonware_actor::{
    Feedback,
    mailbox::{Policy, Sender as ActorSender},
};
use commonware_consensus::{
    Heightable as _, Reporter,
    marshal::{
        Update,
        ancestry::{Ancestry, BoxedAncestry},
    },
    types::Height,
};
use commonware_cryptography::{Digested, Digestible as _, Signer};
use commonware_runtime::telemetry::traces::TracedExt as _;
use commonware_utils::{Acknowledgement, acknowledgement::Exact, channel::oneshot, sequence::Unit};
use std::collections::VecDeque;
use tracing::{Span, error, info_span};

/// Response to [`Mailbox::epoch_info`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochInfoResponse<C, D = Unit>
where
    C: Signer,
    D: Directory<C::PublicKey>,
{
    /// The boundary payload the final block should carry.
    Available(Option<Payload<C::PublicKey, C::Signature, D>>),
    /// The actor cannot supply a payload for this request (for example, lagging behind the
    /// requested epoch or shutting down).
    Unavailable,
}

/// Response to [`Mailbox::verify_epoch_info`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyResponse {
    /// The proposed final-block boundary payload is valid for this epoch transition.
    Valid,
    /// The proposed final-block boundary payload violates the reshare contract.
    Invalid,
    /// The actor cannot judge this boundary yet (for example, lagging behind the epoch).
    Unavailable,
}

/// Messages accepted by [`super::Actor`].
pub enum Message<B, C, A = Exact>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
    A: Acknowledgement,
{
    /// Request the next epoch's boundary payload for proposing the final block of an epoch.
    EpochInfo {
        span: Span,
        height: Height,
        ancestry: BoxedAncestry<B>,
        response: oneshot::Sender<EpochInfoResponse<C, B::Directory>>,
    },
    /// Verify a candidate final block's boundary payload against the current epoch's state.
    VerifyEpochInfo {
        span: Span,
        height: Height,
        payload: Option<Payload<C::PublicKey, C::Signature, B::Directory>>,
        response: oneshot::Sender<VerifyResponse>,
    },
    /// Finalized block delivered by marshal, acknowledged after durable state updates.
    Finalized {
        span: Span,
        block: Digested<B>,
        response: A,
    },
}

impl<B, C, A> Message<B, C, A>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
    A: Acknowledgement,
{
    fn response_closed(&self) -> bool {
        match self {
            Self::EpochInfo { response, .. } => response.is_closed(),
            Self::VerifyEpochInfo { response, .. } => response.is_closed(),
            Self::Finalized { .. } => false,
        }
    }
}

impl<B, C, A> Policy for Message<B, C, A>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
    A: Acknowledgement,
{
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut VecDeque<Self>, message: Self) {
        if message.response_closed() {
            return;
        }
        overflow.push_back(message);
    }
}

/// Inbox for communicating with [`super::Actor`].
#[derive(Clone)]
pub struct Mailbox<B, C, A = Exact>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
    A: Acknowledgement,
{
    sender: ActorSender<Message<B, C, A>>,
}

impl<B, C, A> Mailbox<B, C, A>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
    A: Acknowledgement,
{
    /// Creates a mailbox backed by `sender`.
    pub const fn new(sender: ActorSender<Message<B, C, A>>) -> Self {
        Self { sender }
    }

    /// Requests the boundary payload for proposing the epoch's final block at `height`.
    pub async fn epoch_info(
        &mut self,
        height: Height,
        ancestry: impl Ancestry<B>,
    ) -> EpochInfoResponse<C, B::Directory> {
        let (tx, rx) = oneshot::channel();
        let span = info_span!(
            "dkg.vinaigrette.reshare.mailbox.epoch_info",
            height = height.traced()
        );
        if !self
            .sender
            .enqueue(Message::EpochInfo {
                span,
                height,
                ancestry: BoxedAncestry::new(ancestry),
                response: tx,
            })
            .accepted()
        {
            error!("failed to send vinaigrette epoch_info request");
            return EpochInfoResponse::Unavailable;
        }
        rx.await.unwrap_or(EpochInfoResponse::Unavailable)
    }

    /// Verifies a proposed final block's boundary `payload` at `height`.
    pub async fn verify_epoch_info(
        &mut self,
        height: Height,
        payload: Option<Payload<C::PublicKey, C::Signature, B::Directory>>,
    ) -> VerifyResponse {
        let (tx, rx) = oneshot::channel();
        let span = info_span!(
            "dkg.vinaigrette.reshare.mailbox.verify_epoch_info",
            height = height.traced()
        );
        if !self
            .sender
            .enqueue(Message::VerifyEpochInfo {
                span,
                height,
                payload,
                response: tx,
            })
            .accepted()
        {
            error!("failed to send vinaigrette verify_epoch_info request");
            return VerifyResponse::Unavailable;
        }
        rx.await.unwrap_or(VerifyResponse::Unavailable)
    }
}

impl<B, C, A> Reporter for Mailbox<B, C, A>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
    A: Acknowledgement,
{
    type Activity = Update<B, A>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, response) = activity else {
            return Feedback::Ok;
        };
        let span = info_span!(
            "dkg.vinaigrette.reshare.mailbox.finalized",
            height = block.height().traced(),
            digest = %block.digest()
        );
        self.sender.enqueue(Message::Finalized {
            span,
            block,
            response,
        })
    }
}
