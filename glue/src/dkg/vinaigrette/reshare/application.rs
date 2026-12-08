//! Consensus [`Application`](commonware_consensus::Application) wrapper enforcing the
//! Vinaigrette epoch-boundary contract.

use crate::dkg::{
    network::Directory,
    vinaigrette::{
        ReshareBlock,
        reshare::{EpochInfoResponse, Mailbox, VerifyResponse},
        types::Payload,
    },
};
use commonware_consensus::{
    Application as ConsensusApplication, CertifiableBlock, Handoff, Heightable as _,
    marshal::ancestry::Ancestry,
    types::{Epocher as _, FixedEpocher, Height},
};
use commonware_cryptography::{Digested, Signer};
use commonware_runtime::telemetry::traces::TracedExt as _;
use commonware_utils::sequence::Unit;
use std::{future, num::NonZeroU64};
use tracing::{debug, field};

/// Per-proposal input passed to the inner application wrapped by [`Application`].
pub struct Input<Upstream, C: Signer, D: Directory<C::PublicKey> = Unit> {
    /// Upstream input forwarded unchanged.
    pub upstream: Upstream,
    /// Boundary reshare payload selected for this proposal (`Some` only on an epoch's final block).
    pub payload: Option<Payload<C::PublicKey, C::Signature, D>>,
}

/// [`Application`](commonware_consensus::Application) wrapper implementing the Vinaigrette
/// epoch-boundary contract:
///
/// - Non-final blocks carry no reshare payload; verification rejects any non-final block
///   that carries one.
/// - At the final block of an epoch, [`Self::prepare`] returns [`Handoff::Wait`] so the
///   boundary payload is selected only once the parent is certified.
/// - At the final block, [`Self::propose`] fetches the next epoch's
///   [`EpochInfo`](crate::dkg::vinaigrette::types::EpochInfo) via [`Mailbox::epoch_info`]
///   and skips proposing on [`EpochInfoResponse::Unavailable`].
/// - At the final block, [`Self::verify`] checks the block's payload via
///   [`Mailbox::verify_epoch_info`], rejecting [`VerifyResponse::Invalid`] and leaving
///   verification unresolved on [`VerifyResponse::Unavailable`] until consensus cancels it.
pub struct Application<A, B, C>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
{
    inner: A,
    reshare: Mailbox<B, C>,
    epocher: FixedEpocher,
}

impl<A, B, C> Application<A, B, C>
where
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
{
    /// Wraps `inner`, using `reshare` to supply and verify final-block boundary payloads.
    pub const fn new(inner: A, reshare: Mailbox<B, C>, blocks_per_epoch: NonZeroU64) -> Self {
        Self {
            inner,
            reshare,
            epocher: FixedEpocher::new(blocks_per_epoch),
        }
    }

    fn final_block(&self, height: Height) -> bool {
        self.epocher
            .containing(height)
            .is_some_and(|info| info.last() == height)
    }
}

impl<A, B, C> Clone for Application<A, B, C>
where
    A: Clone,
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature>,
    C: Signer,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            reshare: self.reshare.clone(),
            epocher: self.epocher.clone(),
        }
    }
}

impl<A, E, B, C, I> ConsensusApplication<E> for Application<A, B, C>
where
    E: Send,
    A: ConsensusApplication<E, Block = B, Input = Input<I, C, B::Directory>>,
    A::Context: Send,
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature> + CertifiableBlock,
    C: Signer,
    I: Send,
{
    type SigningScheme = A::SigningScheme;
    type Context = A::Context;
    type Block = A::Block;
    type Input = I;

    #[tracing::instrument(
        name = "dkg.vinaigrette.reshare.application.prepare",
        level = "info",
        skip_all,
        fields(height = field::Empty)
    )]
    async fn prepare(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        let Some(parent) = ancestry.peek() else {
            return Handoff::Wait;
        };
        let height = parent.height().next();
        tracing::Span::current().record("height", height.traced());
        if self.final_block(height) {
            return Handoff::Wait;
        }
        self.inner
            .prepare(
                context,
                ancestry,
                Input {
                    upstream: input,
                    payload: None,
                },
            )
            .await
    }

    #[tracing::instrument(
        name = "dkg.vinaigrette.reshare.application.propose",
        level = "info",
        skip_all,
        fields(height = field::Empty, has_payload = field::Empty)
    )]
    async fn propose(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let Some(parent) = ancestry.peek() else {
            debug!("proposal rejected: missing parent ancestry");
            return None;
        };
        let height = parent.height().next();
        let span = tracing::Span::current();
        span.record("height", height.traced());

        let payload = if self.final_block(height) {
            match self.reshare.epoch_info(height, ancestry.clone()).await {
                EpochInfoResponse::Available(payload) => payload,
                EpochInfoResponse::Unavailable => {
                    debug!("proposal skipped: final block epoch info is unavailable");
                    return None;
                }
            }
        } else {
            None
        };
        span.record("has_payload", payload.is_some());
        self.inner
            .propose(
                context,
                ancestry,
                Input {
                    upstream: input,
                    payload,
                },
            )
            .await
    }

    #[tracing::instrument(
        name = "dkg.vinaigrette.reshare.application.verify",
        level = "info",
        skip_all,
        fields(height = field::Empty, has_payload = field::Empty)
    )]
    async fn verify(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        let Some(tip) = ancestry.peek() else {
            return self.inner.verify(context, ancestry).await;
        };
        let height = tip.height();
        let tip_payload = tip.inner().payload();
        let span = tracing::Span::current();
        span.record("height", height.traced());
        span.record("has_payload", tip_payload.is_some());

        if self.final_block(height) {
            match self.reshare.verify_epoch_info(height, tip_payload).await {
                VerifyResponse::Valid => {}
                VerifyResponse::Invalid => {
                    debug!("verification rejected: invalid final block epoch info");
                    return false;
                }
                VerifyResponse::Unavailable => {
                    debug!("verification pending: final block epoch info is unavailable");
                    return future::pending().await;
                }
            }
        } else if tip_payload.is_some() {
            debug!("verification rejected: non-final block carried reshare payload");
            return false;
        }
        self.inner.verify(context, ancestry).await
    }
}
