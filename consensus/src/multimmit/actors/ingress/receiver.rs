//! Bounded decode-and-identify jobs for one network plane.

use super::lanes::{Group, LaneId};
use crate::multimmit::{
    actors::util::offload,
    scheme::Scheme,
    types::{Artifact, CodecConfig},
    wire::{CertificateMessage, ConsensusMessage, DataMessage, Envelope, EnvelopeConfig, Plane},
};
use commonware_codec::{Decode as _, EncodeSize as _};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::select;
use commonware_p2p::Receiver;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, IoBuf};
use commonware_utils::futures::Pool;
use futures::FutureExt as _;
use std::{ops::ControlFlow, time::SystemTime};
use tracing::Span;

/// Why one received frame was dropped before reaching a lane.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum InvalidIngress {
    /// The frame failed bounded decoding for its plane.
    Decode,
    /// A proposal attached a parent certificate other than the one its block references.
    ProposalParent,
}

/// The outcome of decoding and identifying one received frame.
#[allow(
    clippy::large_enum_variant,
    reason = "most frames are ready; boxing the group would allocate once per frame"
)]
pub(super) enum IngressOutcome<P, S: Scheme, D: Digest> {
    /// A decoded and identified group, ready for its lane.
    Ready {
        peer: P,
        lane: LaneId,
        group: Group<S, D>,
    },
    /// A frame dropped before reaching a lane.
    Invalid { reason: InvalidIngress },
    /// The decode worker panicked.
    Panicked,
}

/// Decode-and-identify jobs of one plane, completed in any order.
pub(super) type IngressResults<P, S, D> = Pool<'static, IngressOutcome<P, S, D>>;

/// Owns decode-and-identify jobs across cancellation of the network select.
pub(super) struct IngressReceiver<E, R: Receiver, H: Hasher, S: Scheme, St> {
    context: E,
    pub(super) receiver: R,
    plane: Plane,
    config: EnvelopeConfig<CodecConfig>,
    strategy: St,
    pub(super) jobs: IngressResults<R::Name, S, H::Digest>,
    pub(super) closed: bool,
    pub(super) capacity: usize,
}

impl<E: Clock, R: Receiver, H: Hasher, S: Scheme, St: Strategy> IngressReceiver<E, R, H, S, St> {
    /// Creates a receiver that decodes `plane` frames on `strategy`.
    ///
    /// At most `capacity` jobs run at once, and each reserves a maximum-sized frame until its
    /// result is consumed.
    pub(super) fn new(
        context: E,
        receiver: R,
        plane: Plane,
        config: EnvelopeConfig<CodecConfig>,
        strategy: St,
        capacity: usize,
    ) -> Self {
        Self {
            context,
            receiver,
            plane,
            config,
            strategy,
            jobs: Pool::default(),
            closed: false,
            capacity,
        }
    }

    /// Submits at most one decode job, or returns the next completed one.
    ///
    /// Returning after each submission lets the caller recheck the shared critical-pool budget.
    /// Without `credit`, at capacity, or after the network closes, this only waits on jobs the
    /// plane already owns. Returns `Break(None)` once the network has closed and every job has
    /// finished.
    pub(super) async fn advance(
        &mut self,
        credit: bool,
    ) -> ControlFlow<Option<IngressOutcome<R::Name, S, H::Digest>>> {
        if self.closed && self.jobs.is_empty() {
            return ControlFlow::Break(None);
        }
        if self.closed || !credit || self.jobs.len() >= self.capacity {
            return ControlFlow::Break(Some(self.jobs.next_completed().await));
        }
        select! {
            prepared = self.jobs.next_completed() => ControlFlow::Break(Some(prepared)),
            received = self.receiver.recv() => {
                let Ok((peer, bytes)) = received else {
                    self.closed = true;
                    return ControlFlow::Continue(());
                };
                let weight = bytes.len();
                if weight > self.config.max_frame_bytes {
                    return ControlFlow::Break(Some(IngressOutcome::Invalid { reason: InvalidIngress::Decode }));
                }
                let received_at = self.context.current();
                let config = self.config.clone();
                let plane = self.plane;
                let strategy = self.strategy.clone();
                self.jobs.push(async move {
                    let (_, outcome) = offload(strategy, weight, Span::none(), move |_| {
                        prepare::<H, S, _>(plane, peer, bytes, &config, received_at)
                    })
                    .await;
                    outcome.unwrap_or(IngressOutcome::Panicked)
                });
                ControlFlow::Continue(())
            },
        }
    }

    #[cfg(test)]
    pub(super) async fn recv(&mut self) -> Option<IngressOutcome<R::Name, S, H::Digest>> {
        loop {
            if let ControlFlow::Break(result) = self.advance(true).await {
                return result;
            }
        }
    }

    /// Returns a decode that has already completed, without receiving more frames.
    pub(super) fn try_completed(&mut self) -> Option<IngressOutcome<R::Name, S, H::Digest>> {
        self.jobs.next_completed().now_or_never()
    }
}

/// Decodes one `plane` frame and identifies the whole group it carries.
fn prepare<H: Hasher, S: Scheme, P>(
    plane: Plane,
    peer: P,
    bytes: IoBuf,
    config: &EnvelopeConfig<CodecConfig>,
    received_at: SystemTime,
) -> IngressOutcome<P, S, H::Digest> {
    match plane {
        Plane::Consensus => prepare_consensus::<H, S, P>(peer, bytes, config, received_at),
        Plane::Certificate => prepare_certificate::<H, S, P>(peer, bytes, config, received_at),
        Plane::Data => prepare_data::<H, S, P>(peer, bytes, config, received_at),
    }
}

/// Decodes one consensus-plane frame, checking that an attached parent is the referenced one.
///
/// Reuses the validated canonical wire slices directly from `bytes` instead of re-encoding.
fn prepare_consensus<H: Hasher, S: Scheme, P>(
    peer: P,
    bytes: IoBuf,
    config: &EnvelopeConfig<CodecConfig>,
    received_at: SystemTime,
) -> IngressOutcome<P, S, H::Digest> {
    let raw = bytes.clone();
    let Ok(envelope) = Envelope::<ConsensusMessage<S, H::Digest>>::decode_cfg(bytes, config) else {
        return IngressOutcome::Invalid {
            reason: InvalidIngress::Decode,
        };
    };
    let slice = raw.as_ref();
    // Wire prefix before the inner artifact: [WIRE_VERSION: 1][epoch][message_tag: 1].
    let header_len = 1 + config.epoch.encode_size() + 1;
    let (artifact, payload_offset) = match envelope.into_payload() {
        ConsensusMessage::Proposal {
            parent: Some(parent),
            block,
        } => {
            // Proposal adds a 1-byte PARENT_ATTACHED tag before parent Vqc and SignedLeaderBlock.
            let parent_offset = header_len + 1;
            let parent_len = parent.encode_size();
            let parent = Artifact::Vqc(*parent).identify_from_canonical_encoding::<H>(
                &slice[parent_offset..parent_offset + parent_len],
            );
            if parent.id.certificate() != block.block().parent() {
                return IngressOutcome::Invalid {
                    reason: InvalidIngress::ProposalParent,
                };
            }
            let block = Artifact::LeaderBlock(*block)
                .identify_from_canonical_encoding::<H>(&slice[parent_offset + parent_len..]);
            return IngressOutcome::Ready {
                peer,
                lane: LaneId::Consensus,
                group: Group::pair([parent, block], received_at),
            };
        }
        ConsensusMessage::Proposal {
            parent: None,
            block,
        } => (Artifact::LeaderBlock(*block), header_len + 1),
        ConsensusMessage::Vote(vote) => (Artifact::Vote(vote), header_len),
        ConsensusMessage::NoVote(vote) => (Artifact::NoVote(vote), header_len),
        ConsensusMessage::Nullify(nullify) => (Artifact::Nullify(nullify), header_len),
    };
    IngressOutcome::Ready {
        peer,
        lane: LaneId::Consensus,
        group: Group::one(
            artifact.identify_from_canonical_encoding::<H>(&slice[payload_offset..]),
            received_at,
        ),
    }
}

/// Decodes one certificate-plane frame, identifying it directly from its validated wire slice.
fn prepare_certificate<H: Hasher, S: Scheme, P>(
    peer: P,
    bytes: IoBuf,
    config: &EnvelopeConfig<CodecConfig>,
    received_at: SystemTime,
) -> IngressOutcome<P, S, H::Digest> {
    let raw = bytes.clone();
    let Ok(envelope) = Envelope::<CertificateMessage<S, H::Digest>>::decode_cfg(bytes, config)
    else {
        return IngressOutcome::Invalid {
            reason: InvalidIngress::Decode,
        };
    };
    let payload_offset = 1 + config.epoch.encode_size() + 1;
    let artifact = envelope.into_payload().into_artifact();
    IngressOutcome::Ready {
        peer,
        lane: LaneId::Certificate,
        group: Group::one(
            artifact.identify_from_canonical_encoding::<H>(&raw.as_ref()[payload_offset..]),
            received_at,
        ),
    }
}

/// Decodes one data-plane frame into the lane of its producer chain, identifying it directly from
/// its validated wire slice.
fn prepare_data<H: Hasher, S: Scheme, P>(
    peer: P,
    bytes: IoBuf,
    config: &EnvelopeConfig<CodecConfig>,
    received_at: SystemTime,
) -> IngressOutcome<P, S, H::Digest> {
    let raw = bytes.clone();
    let Ok(envelope) = Envelope::<DataMessage<S, H::Digest>>::decode_cfg(bytes, config) else {
        return IngressOutcome::Invalid {
            reason: InvalidIngress::Decode,
        };
    };
    let payload_offset = 1 + config.epoch.encode_size() + 1;
    let message = envelope.into_payload();

    // Decoding already rejected chains outside the epoch's codec profile, so the chain names a
    // lane.
    let lane = LaneId::Data(message.chain().get() as usize);
    IngressOutcome::Ready {
        peer,
        lane,
        group: Group::one(
            message
                .into_artifact()
                .identify_from_canonical_encoding::<H>(&raw.as_ref()[payload_offset..]),
            received_at,
        ),
    }
}
