use super::{Floor, Processed, Variant, durability::Durable as _, reader};
use crate::{
    Reporter,
    simplex::{
        marshal::{
            Identifier,
            ancestry::{AncestorStream, Ancestry, BlockProvider},
        },
        types::{Activity, CertificateActivity, Finalization, Notarization},
    },
    types::{Height, Round},
};
use commonware_actor::{
    Feedback,
    mailbox::{Overflow, Policy, Sender},
};
use commonware_cryptography::{
    Digestible,
    certificate::{Attester, Roster, Verifier},
};
use commonware_p2p::Recipients;
use commonware_runtime::{
    Clock, Handle,
    telemetry::{metrics::histogram::Timed, traces::TracedExt as _},
};
use commonware_utils::{Array, channel::oneshot, vec::NonEmptyVec};
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    num::NonZeroUsize,
    sync::Arc,
};
use tracing::{Span, info_span};

/// The processed position, the stored block that backs it, and the finalized block stored just
/// above a processed block if the request asked for it.
type AnchorReply<V> = Option<(
    Processed,
    <V as Variant>::Block,
    Option<<V as Variant>::Block>,
)>;

/// Messages sent to the marshal [Actor](super::Actor).
///
/// These messages are sent from the consensus engine and other parts of the
/// system to drive the state of the marshal.
pub(crate) enum Message<S: Verifier, V: Variant, N: Array> {
    /// A request to retrieve the `(height, digest)` of a block by its identifier.
    /// The block must be finalized; returns `None` if the block is not finalized.
    GetInfo {
        /// The span carried with this request.
        span: Span,
        /// The identifier of the block to get the information of.
        identifier: Identifier<<V::Block as Digestible>::Digest>,
        /// A channel to send the retrieved `(height, digest)`.
        response: oneshot::Sender<Option<(Height, <V::Block as Digestible>::Digest)>>,
    },
    /// A request to retrieve a block by its identifier.
    ///
    /// Requesting by [Identifier::Height] or [Identifier::Latest] will only return finalized
    /// blocks, whereas requesting by [Identifier::Digest] may return non-finalized
    /// or even unverified blocks.
    GetBlock {
        /// The span carried with this request.
        span: Span,
        /// The identifier of the block to retrieve.
        identifier: Identifier<<V::Block as Digestible>::Digest>,
        /// A channel to send the retrieved block.
        response: oneshot::Sender<Option<V::Block>>,
    },
    /// A request to retrieve a finalization by height.
    GetFinalization {
        /// The span carried with this request.
        span: Span,
        /// The height of the finalization to retrieve.
        height: Height,
        /// A channel to send the retrieved finalization.
        response: oneshot::Sender<Option<Finalization<S, V::Commitment>>>,
    },
    /// A request for the durable floor.
    GetFloor {
        /// The span carried with this request.
        span: Span,
        /// Wait for a pending floor request and any replacements to settle.
        wait: bool,
        /// Receives the processed position and the round cutoff together.
        response: oneshot::Sender<Floor>,
    },
    /// A request to retrieve the latest processed position and the stored block that backs it.
    GetAnchor {
        /// The span carried with this request.
        span: Span,
        /// Also read the finalized block stored just above a processed block.
        successor: bool,
        /// A channel to send the processed position, its backing block, and any successor read.
        response: oneshot::Sender<AnchorReply<V>>,
    },
    /// A hint that a finalized block may be available at a given height.
    ///
    /// This triggers a network fetch if
    /// [`store::Certificates`](crate::simplex::marshal::store::Certificates) holds no
    /// finalization at that height.
    /// This is fire-and-forget. A valid response enters the normal finalization
    /// flow, and a hint at or below the processed height is ignored.
    ///
    /// The height must be covered by both the epocher and the provider. If the
    /// epocher cannot map the height to an epoch, or the provider cannot verify
    /// certificates for that epoch, any response to the hinted fetch is ignored.
    ///
    /// Targets are required because this is typically called when a peer claims to
    /// be ahead. If a target returns invalid data, the resolver will block them.
    /// Sending this message multiple times with different targets adds to the
    /// target set.
    HintFinalized {
        /// The span carried with this request.
        span: Span,
        /// The height of the finalization to fetch.
        height: Height,
        /// Target peers to fetch from. Added to any existing targets for this height.
        targets: NonEmptyVec<N>,
    },
    /// A request to subscribe to a block by its digest.
    SubscribeByDigest {
        /// The span carried with this request.
        span: Span,
        /// The digest of the block to retrieve.
        digest: <V::Block as Digestible>::Digest,
        /// How marshal should behave if the block is missing locally.
        fallback: DigestFallback,
        /// A channel to send the retrieved block.
        response: oneshot::Sender<V::Block>,
    },
    /// A request to subscribe to a block by its commitment.
    SubscribeByCommitment {
        /// The span carried with this request.
        span: Span,
        /// The commitment of the block to retrieve.
        commitment: V::Commitment,
        /// How marshal should behave if the block is missing locally.
        fallback: CommitmentFallback,
        /// A channel to send the retrieved block.
        response: oneshot::Sender<V::Block>,
    },
    /// A hint to fetch a notarized block by round without adding another local subscriber.
    ///
    /// `commitment` is used as a locality check: if the block is already
    /// available locally, the fetch is skipped.
    HintNotarized {
        /// The span carried with this request.
        span: Span,
        /// The notarized round to request.
        round: Round,
        /// The commitment used to short-circuit if the block is already local.
        commitment: V::Commitment,
    },
    /// A request to retrieve the verified block previously persisted for `round`.
    GetVerified {
        /// The span carried with this request.
        span: Span,
        /// The round to query.
        round: Round,
        /// A channel to send the retrieved block, if any.
        response: oneshot::Sender<Option<V::Block>>,
    },
    /// A request to forward a block to a set of recipients.
    Forward {
        /// The span carried with this request.
        span: Span,
        /// The round in which the block was proposed.
        round: Round,
        /// The commitment of the block to forward.
        commitment: V::Commitment,
        /// The recipients to forward the block to.
        recipients: Recipients<N>,
    },
    /// A request to broadcast a locally proposed block and persist it.
    Proposed {
        /// The span carried with this request.
        span: Span,
        /// The round in which the block was proposed.
        round: Round,
        /// The proposed block.
        block: V::Block,
        /// The recipients to broadcast the block to.
        recipients: Recipients<N>,
        /// A channel sent once the block sync has started.
        ack: oneshot::Sender<Handle<()>>,
    },
    /// A request to broadcast a held term-start candidate without persisting it.
    Prepared {
        /// The span carried with this request.
        span: Span,
        /// The round in which the candidate was built.
        round: Round,
        /// The candidate block.
        block: V::Block,
        /// The recipients to broadcast the block to.
        recipients: Recipients<N>,
    },
    /// A notification that a block reached the verify stage. Persisting it
    /// does not imply application validity.
    Verified {
        /// The span carried with this request.
        span: Span,
        /// The round of the verify request.
        round: Round,
        /// The block.
        block: V::Block,
        /// A channel sent once the block sync has started.
        ack: oneshot::Sender<Handle<()>>,
    },
    /// A notification that a block reached the certify stage. Persisting it
    /// does not imply application validity.
    Certified {
        /// The span carried with this request.
        span: Span,
        /// The round of the certify request.
        round: Round,
        /// The block.
        block: V::Block,
        /// A channel sent once the syncs have started. The handle covers the block
        /// sync and, when notarizations transfer, the notarization sync.
        ack: oneshot::Sender<Handle<()>>,
    },
    /// Attempts to set the sync starting point from a finalized commitment.
    ///
    /// If the floor is above the processed height, marshal records the preceding height as
    /// processed, prunes blocks and certificates below it, and delivers blocks starting at
    /// the floor. Stale or superseded floors may be ignored. Any other floor must verify, and
    /// an invalid certificate or an epoch the provider cannot scope panics the actor.
    ///
    /// To prune data without changing the sync starting point, use
    /// [Message::Prune] instead.
    SetFloor {
        /// The span carried with this request.
        span: Span,
        /// The candidate floor finalization, verified by the actor before use.
        finalization: Finalization<S, V::Commitment>,
        /// Number of floor requests this message represents, including the original.
        /// Until all are accounted for, local height lookups go through the actor.
        request_count: u64,
    },
    /// Requests pruning finalized blocks and certificates below the given height.
    ///
    /// The block at the given height is kept. Older blocks may also be kept so
    /// marshal can recognize a stale floor after a restart.
    /// Requests above the processed height are ignored, so the processed block is never
    /// pruned. The newest finalization at or below the processed height is also kept, so its
    /// height stays queryable after its block is gone. Unlike [Message::SetFloor], this does
    /// not affect the sync starting point.
    Prune {
        /// The span carried with this request.
        span: Span,
        /// The requested lower bound for retained blocks.
        height: Height,
    },
    /// A notarization from the consensus engine.
    Notarization {
        /// The span carried with this request.
        span: Span,
        /// The notarization.
        notarization: Notarization<S, V::Commitment>,
        /// The local verifier can store this exact candidate on delivery.
        verifying: bool,
    },
    /// A finalization from the consensus engine.
    Finalization {
        /// The span carried with this request.
        span: Span,
        /// The finalization.
        finalization: Finalization<S, V::Commitment>,
    },
    /// Reports certification so Marshal can track the block and parent commitments if it has the
    /// block.
    Certification {
        /// The span carried with this request.
        span: Span,
        /// The certified notarization.
        notarization: Notarization<S, V::Commitment>,
    },
}

/// How a digest-keyed block subscription should behave when the block is missing locally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestFallback {
    /// Wait for local availability only.
    Wait,
    /// Request the notarized proposal for `round` from peers.
    ///
    /// Use this only when the caller has a trusted round for the digest. Digest-keyed
    /// subscriptions intentionally cannot request exact commitment fetches.
    ///
    /// Without transferable notarizations, this variant issues no network fetch and waits for local
    /// availability only.
    FetchByRound { round: Round },
}

impl From<DigestFallback> for CommitmentFallback {
    fn from(fallback: DigestFallback) -> Self {
        match fallback {
            DigestFallback::Wait => Self::Wait,
            DigestFallback::FetchByRound { round } => Self::FetchByRound { round },
        }
    }
}

/// How a commitment-keyed block subscription should behave when the block is missing locally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitmentFallback {
    /// Wait for local availability only.
    ///
    /// Use this for pending candidate proposal data before notarization.
    Wait,
    /// Request the notarized proposal for `round` from peers.
    ///
    /// Use this when the caller knows a round and commitment from consensus but not the
    /// proposal height, such as proposal construction, verification of a known child, or
    /// certification of a notarized candidate. The round might not be notarized yet, as with
    /// an uncertified parent. With transferable notarizations, peers serve the request only once they
    /// hold its notarization, so until then only local availability completes it. Otherwise,
    /// marshal requests `Key::Block(commitment)` bounded by `round`,
    /// which any peer holding the block serves whether or not it holds a notarization. An
    /// unresolved request remains eligible until the processed round floor covers its round. Do
    /// not infer height from the finalized tip or another block. Proposals may build on a parent
    /// that is not finalized locally yet, and an unverified child may lie about its height.
    ///
    /// The returned block is heightable once decoded, but that is too late for
    /// the in-flight resolver key or retention bound.
    FetchByRound { round: Round },
    /// Request the exact commitment from peers.
    ///
    /// Use this when the caller reads the block's height from the block above it, as when
    /// repairing a finalized gap or walking a block's ancestry. Peers serve the block from
    /// wherever they store it, so the request still resolves after they prune its round's
    /// notarization. Do not use it for a candidate's immediate parent when the consensus context
    /// supplies the parent round.
    ///
    /// The request is pruned once the processed height reaches `height` or, for an uncertified
    /// block, the processed round floor covers `round`.
    ///
    /// At least one of `height` and `round` must be locally validated, and a height read from the
    /// block above is validated only once that block has been checked against its own parent.
    /// Otherwise supply a `round` that ends the need for the block, either the round that
    /// consensus bound to the commitment (such as the parent round in a block's consensus context)
    /// or the round of the consensus request the block is fetched for.
    ///
    /// Neither `height` nor `round` is sent to peers or decides whether a response is valid, so any
    /// block that matches the commitment is delivered. A delivered block is not cached when its own
    /// height is above `height` or lies in an epoch later than any the cache has recorded.
    FetchByCommitment {
        height: Height,
        round: Option<Round>,
    },
}

impl<S: Verifier, V: Variant, N: Array> Message<S, V, N> {
    /// Returns the span carried with this message.
    pub(crate) const fn span(&self) -> &Span {
        match self {
            Self::GetInfo { span, .. }
            | Self::GetBlock { span, .. }
            | Self::GetFinalization { span, .. }
            | Self::GetVerified { span, .. }
            | Self::SubscribeByDigest { span, .. }
            | Self::SubscribeByCommitment { span, .. }
            | Self::Forward { span, .. }
            | Self::Proposed { span, .. }
            | Self::Prepared { span, .. }
            | Self::Verified { span, .. }
            | Self::Certified { span, .. }
            | Self::Notarization { span, .. }
            | Self::Finalization { span, .. }
            | Self::Certification { span, .. }
            | Self::GetFloor { span, .. }
            | Self::GetAnchor { span, .. }
            | Self::HintFinalized { span, .. }
            | Self::HintNotarized { span, .. }
            | Self::SetFloor { span, .. }
            | Self::Prune { span, .. } => span,
        }
    }

    /// Returns the operation name of this message.
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::GetInfo { .. } => "get_info",
            Self::GetBlock { .. } => "get_block",
            Self::GetFinalization { .. } => "get_finalization",
            Self::GetFloor { wait: false, .. } => "get_processed",
            Self::GetFloor { wait: true, .. } => "wait_for_floor",
            Self::GetAnchor {
                successor: false, ..
            } => "get_anchor",
            Self::GetAnchor {
                successor: true, ..
            } => "get_anchor_and_successor",
            Self::HintFinalized { .. } => "hint_finalized",
            Self::SubscribeByDigest { .. } => "subscribe_by_digest",
            Self::SubscribeByCommitment { .. } => "subscribe_by_commitment",
            Self::HintNotarized { .. } => "hint_notarized",
            Self::GetVerified { .. } => "get_verified",
            Self::Forward { .. } => "forward",
            Self::Proposed { .. } => "proposed",
            Self::Prepared { .. } => "prepared",
            Self::Verified { .. } => "verified",
            Self::Certified { .. } => "certified",
            Self::SetFloor { .. } => "set_floor",
            Self::Prune { .. } => "prune",
            Self::Notarization { .. } => "notarization",
            Self::Finalization { .. } => "finalization",
            Self::Certification { .. } => "certification",
        }
    }

    fn stale(&self, current: Option<Height>) -> bool {
        match self {
            // A prune lets overflow drop queued lookups below the requested height.
            Self::GetInfo {
                identifier: Identifier::Height(height),
                ..
            }
            | Self::GetBlock {
                identifier: Identifier::Height(height),
                ..
            }
            | Self::GetFinalization { height, .. } => Some(*height) < current,
            // Hints only inform the actor about heights strictly above the floor
            Self::HintFinalized { height, .. } => Some(*height) <= current,
            // Durability acks cannot be dropped: callers depend on them
            Self::Proposed { .. } | Self::Verified { .. } | Self::Certified { .. } => false,
            // Digest and latest lookups are not bound to a specific height
            Self::GetBlock {
                identifier: Identifier::Digest(_) | Identifier::Latest,
                ..
            }
            | Self::GetInfo {
                identifier: Identifier::Digest(_) | Identifier::Latest,
                ..
            } => false,
            // Callers take a missing floor or anchor reply to mean that marshal stopped
            Self::GetFloor { .. } | Self::GetAnchor { .. } => false,
            Self::HintNotarized { .. } => false,
            Self::SubscribeByDigest { .. }
            | Self::SubscribeByCommitment { .. }
            | Self::GetVerified { .. }
            | Self::Forward { .. }
            | Self::Prepared { .. }
            | Self::SetFloor { .. }
            | Self::Prune { .. }
            | Self::Notarization { .. }
            | Self::Finalization { .. }
            | Self::Certification { .. } => false,
        }
    }

    pub(crate) fn response_closed(&self) -> bool {
        match self {
            Self::GetInfo { response, .. } => response.is_closed(),
            Self::GetBlock { response, .. } | Self::GetVerified { response, .. } => {
                response.is_closed()
            }
            Self::GetFinalization { response, .. } => response.is_closed(),
            Self::GetFloor { response, .. } => response.is_closed(),
            Self::GetAnchor { response, .. } => response.is_closed(),
            Self::SubscribeByDigest { response, .. }
            | Self::SubscribeByCommitment { response, .. } => response.is_closed(),
            Self::HintNotarized { .. } => false,
            Self::HintFinalized { .. }
            | Self::Forward { .. }
            | Self::Proposed { .. }
            | Self::Prepared { .. }
            | Self::Verified { .. }
            | Self::Certified { .. }
            | Self::SetFloor { .. }
            | Self::Prune { .. }
            | Self::Notarization { .. }
            | Self::Finalization { .. }
            | Self::Certification { .. } => false,
        }
    }
}

pub(crate) struct Pending<S: Verifier, V: Variant, N: Array> {
    floor: Option<(Span, Finalization<S, V::Commitment>, u64)>,
    prune: Option<(Span, Height)>,
    hints: BTreeMap<Height, (Span, NonEmptyVec<N>)>,
    messages: VecDeque<PendingMessage<S, V, N>>,
}

enum PendingMessage<S: Verifier, V: Variant, N: Array> {
    Message(Message<S, V, N>),
    HintFinalized(Height),
}

impl<S: Verifier, V: Variant, N: Array> Default for Pending<S, V, N> {
    fn default() -> Self {
        Self {
            floor: None,
            prune: None,
            hints: BTreeMap::new(),
            messages: VecDeque::new(),
        }
    }
}

impl<S: Verifier, V: Variant, N: Array> Pending<S, V, N> {
    // Only prune advances are usable for height staleness checks. A pending
    // floor finalization does not carry the block height until the block is decoded.
    fn height(&self) -> Option<Height> {
        self.prune.as_ref().map(|(_, height)| *height)
    }

    fn retain(&mut self) {
        let current = self.height();
        self.hints.retain(|height, _| Some(*height) > current);

        let hints = &self.hints;
        self.messages.retain(|message| match message {
            PendingMessage::Message(message) => {
                !message.response_closed() && !message.stale(current)
            }
            PendingMessage::HintFinalized(height) => hints.contains_key(height),
        });
    }

    // The newest floor carries the count of all requests it supersedes. The actor
    // finishes them together so the reader can resume height lookups.
    fn set_floor(
        &mut self,
        span: Span,
        finalization: Finalization<S, V::Commitment>,
        mut request_count: u64,
    ) {
        if let Some((_, floor, retained)) = &mut self.floor
            && floor.round() >= finalization.round()
        {
            *retained = retained
                .checked_add(request_count)
                .expect("floor requests must fit a u64");
            return;
        }

        if let Some((_, _, replaced)) = self.floor.take() {
            request_count = request_count
                .checked_add(replaced)
                .expect("floor requests must fit a u64");
        }
        self.floor = Some((span, finalization, request_count));
    }

    fn prune(&mut self, span: Span, height: Height) {
        let current = self.height();
        if current >= Some(height) {
            return;
        }

        self.prune = Some((span, height));
        self.retain();
    }

    fn extend_hint_targets(pending: &mut NonEmptyVec<N>, targets: NonEmptyVec<N>) {
        for target in targets {
            if !pending.contains(&target) {
                pending.push(target);
            }
        }
    }

    fn hint_finalized(&mut self, span: Span, height: Height, targets: NonEmptyVec<N>) {
        // The finalized height is already covered by the floor or prune point.
        let current = self.height();
        if current.is_some_and(|current| height <= current) {
            return;
        }

        match self.hints.entry(height) {
            Entry::Vacant(entry) => {
                entry.insert((span, targets));
                self.messages
                    .push_back(PendingMessage::HintFinalized(height));
            }
            Entry::Occupied(mut entry) => {
                Self::extend_hint_targets(&mut entry.get_mut().1, targets);
            }
        }
    }

    fn restore_hint(&mut self, span: Span, height: Height, targets: NonEmptyVec<N>) {
        match self.hints.entry(height) {
            Entry::Vacant(entry) => {
                entry.insert((span, targets));
            }
            Entry::Occupied(mut entry) => {
                Self::extend_hint_targets(&mut entry.get_mut().1, targets);
            }
        }
        self.messages
            .push_front(PendingMessage::HintFinalized(height));
    }

    fn drain_one<F>(&mut self, message: Message<S, V, N>, push: &mut F) -> bool
    where
        F: FnMut(Message<S, V, N>) -> Option<Message<S, V, N>>,
    {
        // Receiver accepted; the message is consumed
        let Some(message) = push(message) else {
            return true;
        };

        // Receiver rejected; restore so the next drain retries from the same point
        match message {
            Message::SetFloor {
                span,
                finalization,
                request_count,
            } => self.set_floor(span, finalization, request_count),
            Message::Prune { span, height } => self.prune(span, height),
            Message::HintFinalized {
                span,
                height,
                targets,
            } => self.restore_hint(span, height, targets),
            message => self.messages.push_front(PendingMessage::Message(message)),
        }
        false
    }
}

impl<S: Verifier, V: Variant, N: Array> Overflow<Message<S, V, N>> for Pending<S, V, N> {
    fn is_empty(&self) -> bool {
        self.floor.is_none()
            && self.prune.is_none()
            && self.hints.is_empty()
            && self.messages.is_empty()
    }

    fn drain<F>(&mut self, mut push: F)
    where
        F: FnMut(Message<S, V, N>) -> Option<Message<S, V, N>>,
    {
        // Drain floor and prune first so the actor advances its floor before
        // it sees the height-bounded reads that follow
        if let Some((span, finalization, request_count)) = self.floor.take()
            && !self.drain_one(
                Message::SetFloor {
                    span,
                    finalization,
                    request_count,
                },
                &mut push,
            )
        {
            return;
        }
        if let Some((span, height)) = self.prune.take()
            && !self.drain_one(Message::Prune { span, height }, &mut push)
        {
            return;
        }

        // Drain the remaining queued messages in FIFO order
        while let Some(pending) = self.messages.pop_front() {
            match pending {
                PendingMessage::Message(message) => {
                    if message.response_closed() {
                        continue;
                    }
                    if !self.drain_one(message, &mut push) {
                        break;
                    }
                }
                PendingMessage::HintFinalized(hint_height) => {
                    let Some((span, targets)) = self.hints.remove(&hint_height) else {
                        continue;
                    };
                    let message = Message::HintFinalized {
                        span,
                        height: hint_height,
                        targets,
                    };
                    if !self.drain_one(message, &mut push) {
                        break;
                    }
                }
            }
        }
    }
}

/// Coalesces `HintFinalized`, `SetFloor`, and `Prune`. Other overflowed messages
/// retain FIFO order.
impl<S: Verifier, V: Variant, N: Array> Policy for Message<S, V, N> {
    type Overflow = Pending<S, V, N>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        // A closed responder cannot be served
        if message.response_closed() {
            return;
        }
        match message {
            // Coalesce hints: a single entry per height with a unioned target set
            Self::HintFinalized {
                span,
                height,
                targets,
            } => {
                overflow.hint_finalized(span, height, targets);
            }

            // Keep the newest floor and the highest prune.
            Self::SetFloor {
                span,
                finalization,
                request_count,
            } => {
                overflow.set_floor(span, finalization, request_count);
            }
            Self::Prune { span, height } => overflow.prune(span, height),
            message => {
                if message.stale(overflow.height()) {
                    return;
                }
                overflow
                    .messages
                    .push_back(PendingMessage::Message(message));
            }
        }
    }
}

/// A mailbox for sending messages to the marshal [Actor](super::Actor).
///
/// # Peers
///
/// `N` names the peers of marshal's network, as its [`Buffer`](super::Buffer) and resolver do. It
/// defaults to the participant name of a [`Roster`], and a caller states another peer type by
/// naming the last type argument. A verifier that only verifies names no one, so a mailbox on
/// it always states `N`:
///
/// ```text
///   Mailbox<Scheme, V>                            N = <Scheme as Roster>::Name
///   Mailbox<Scheme, V, PeerKey>                   N = PeerKey
///   Mailbox<CertificateVerifier, V, PublicKey>    N = PublicKey
/// ```
///
/// ```
/// # use commonware_consensus::{
/// #     Block,
/// #     simplex::{
/// #         marshal::{core::Mailbox, standard::Standard},
/// #         scheme::bls12381_threshold::vrf::{CertificateVerifier, Scheme},
/// #     },
/// # };
/// # use commonware_codec::Codec;
/// # use commonware_cryptography::{
/// #     bls12381::{self, primitives::variant::MinSig},
/// #     ed25519::PublicKey,
/// # };
/// # type PeerKey = bls12381::PublicKey;
/// fn on_scheme<B: Block + Codec>(_: Mailbox<Scheme<PublicKey, MinSig>, Standard<B>>) {}
/// fn on_scheme_with_other_peers<B: Block + Codec>(
///     _: Mailbox<Scheme<PublicKey, MinSig>, Standard<B>, PeerKey>,
/// ) {
/// }
/// fn on_group_key<B: Block + Codec>(
///     _: Mailbox<CertificateVerifier<MinSig>, Standard<B>, PublicKey>,
/// ) {
/// }
/// ```
///
/// A mailbox on a verifier that only verifies does not compile without `N`:
///
/// ```compile_fail,E0277
/// # use commonware_consensus::{
/// #     Block,
/// #     simplex::{
/// #         marshal::{core::Mailbox, standard::Standard},
/// #         scheme::bls12381_threshold::vrf::CertificateVerifier,
/// #     },
/// # };
/// # use commonware_codec::Codec;
/// # use commonware_cryptography::bls12381::primitives::variant::MinSig;
/// fn on_group_key<B: Block + Codec>(_: Mailbox<CertificateVerifier<MinSig>, Standard<B>>) {}
/// ```
///
/// # Lookups by height
///
/// [get_block](Self::get_block), [get_info](Self::get_info) and
/// [get_finalization](Self::get_finalization) by height first try the published stores. A hit can
/// return before the actor handles earlier messages or the write becomes durable.
/// [`Update::Block`](crate::simplex::marshal::Update::Block) signals durable delivery.
///
/// - A miss joins the actor's queue behind earlier messages. An interrupted read ends the lookup.
/// - [Pruning](Self::prune) takes effect as each store publishes its new view. An earlier read can
///   still return a removed height.
/// - After [set_floor](Self::set_floor) returns, the actor handles height lookups until it applies
///   or discards the floor, even while waiting for the anchor.
///
/// # Order
///
/// The actor handles queued requests in order while the mailbox has room. Overflow coalesces
/// pending requests.
///
/// - Only the floor with the newest round and the highest prune are kept, and the actor
///   handles them ahead of the other waiting requests.
/// - Hints for the same finalized height are merged into one.
/// - A lookup by height below the kept prune, a hint at or below it, and a lookup or
///   subscription whose caller left are dropped. [proposed](Self::proposed),
///   [verified](Self::verified) and [certified](Self::certified) run even if their caller
///   left.
/// - A request for the processed position, floor or anchor is kept while its caller waits. Its
///   reply is missing only if marshal stops.
///
/// The remaining requests keep the order they were sent in.
///
/// Finalizations that wait together are stored together before the first of them is handled. A
/// [lookup](Self::get_finalization) sent between two of them can therefore return the later one.
/// A reply means that marshal handled the request and those before it. It does not mean that the
/// sync of an earlier report has started. [`Update::Block`](crate::simplex::marshal::Update::Block)
/// signals durable delivery.
#[derive(Clone)]
pub struct Mailbox<S: Verifier, V: Variant, N: Array = <S as Roster>::Name> {
    sender: Sender<Message<S, V, N>>,
    reader: Sender<reader::Message<S, V>>,
    max_pending_acks: usize,
}

impl<S: Verifier, V: Variant, N: Array> Mailbox<S, V, N> {
    /// Creates a new mailbox.
    pub(crate) const fn new(
        sender: Sender<Message<S, V, N>>,
        reader: Sender<reader::Message<S, V>>,
        max_pending_acks: NonZeroUsize,
    ) -> Self {
        Self {
            sender,
            reader,
            max_pending_acks: max_pending_acks.get(),
        }
    }

    /// Once the reader accepts a lookup, only a `None` reply defers it to the actor.
    async fn read<T>(
        &self,
        request: impl FnOnce(oneshot::Sender<Option<T>>) -> reader::Message<S, V>,
    ) -> Result<Option<T>, oneshot::error::RecvError> {
        let (response, receiver) = oneshot::channel();
        if !self.reader.enqueue(request(response)).accepted() {
            return Ok(None);
        }
        receiver.await
    }

    /// Returns the maximum number of application blocks marshal can dispatch before
    /// acknowledgements advance its processed floor.
    pub const fn max_pending_acks(&self) -> usize {
        self.max_pending_acks
    }

    /// Retrieve `(height, digest)` for a finalized block by height, digest, or latest.
    pub async fn get_info(
        &self,
        identifier: impl Into<Identifier<<V::Block as Digestible>::Digest>>,
    ) -> Option<(Height, <V::Block as Digestible>::Digest)> {
        let identifier = identifier.into();
        let span = info_span!("marshal.mailbox.get_info");
        if let Identifier::Height(height) = identifier
            && let Some(info) = self
                .read(|response| reader::Message::GetInfo {
                    span: span.clone(),
                    height,
                    response,
                })
                .await
                .ok()?
        {
            return Some(info);
        }
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::GetInfo {
            span,
            identifier,
            response,
        });
        receiver.await.ok().flatten()
    }

    /// A best-effort attempt to retrieve a given block from local
    /// storage. It is not an indication to go fetch the block from the network.
    pub async fn get_block(
        &self,
        identifier: impl Into<Identifier<<V::Block as Digestible>::Digest>>,
    ) -> Option<V::Block> {
        self.lookup_block(identifier.into()).await.ok().flatten()
    }

    /// Like [Self::get_block], distinguishing a confirmed miss from a dropped reply.
    ///
    /// The reply can be dropped on shutdown or when a queued prune supersedes the lookup.
    pub async fn try_get_block(
        &self,
        identifier: impl Into<Identifier<<V::Block as Digestible>::Digest>>,
    ) -> Result<Option<V::Block>, oneshot::error::RecvError> {
        self.lookup_block(identifier.into()).await
    }

    async fn lookup_block(
        &self,
        identifier: Identifier<<V::Block as Digestible>::Digest>,
    ) -> Result<Option<V::Block>, oneshot::error::RecvError> {
        let span = info_span!("marshal.mailbox.get_block");
        if let Identifier::Height(height) = identifier
            && let Some(block) = self
                .read(|response| reader::Message::GetBlock {
                    span: span.clone(),
                    height,
                    response,
                })
                .await?
        {
            return Ok(Some(block));
        }
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::GetBlock {
            span,
            identifier,
            response,
        });
        receiver.await
    }

    /// A best-effort attempt to retrieve a given [Finalization] from local
    /// storage. It is not an indication to go fetch the [Finalization] from the network.
    pub async fn get_finalization(&self, height: Height) -> Option<Finalization<S, V::Commitment>> {
        let span = info_span!("marshal.mailbox.get_finalization", height = height.traced());
        if let Some(finalization) = self
            .read(|response| reader::Message::GetFinalization {
                span: span.clone(),
                height,
                response,
            })
            .await
            .ok()?
        {
            return Some(finalization);
        }
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::GetFinalization {
            span,
            height,
            response,
        });
        receiver.await.ok().flatten()
    }

    /// Retrieve the latest processed position, if any.
    ///
    /// Use [Self::get_anchor] to also read the stored block that backs it.
    ///
    /// A finalization reported just before this call is usually not processed yet. Poll until the
    /// position reaches its height.
    pub async fn get_processed(&self) -> Option<Processed> {
        self.get_floor(info_span!("marshal.mailbox.get_processed"), false)
            .await?
            .processed()
    }

    /// Returns the durable floor once marshal has applied or discarded the startup
    /// floor and any earlier [`Self::set_floor`] requests, including their replacements.
    ///
    /// A missing anchor can keep this call pending until its block arrives or
    /// marshal can prove it was already processed. Use [`Self::get_processed`] to
    /// read the current position without waiting for the anchor. Returns `None`
    /// if marshal stops before replying.
    pub async fn wait_for_floor(&self) -> Option<Floor> {
        self.get_floor(info_span!("marshal.mailbox.wait_for_floor"), true)
            .await
    }

    /// If `wait` is set, marshal takes the snapshot once no floor request is pending.
    async fn get_floor(&self, span: Span, wait: bool) -> Option<Floor> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::GetFloor {
            span,
            wait,
            response,
        });
        receiver.await.ok()
    }

    /// Retrieve the latest processed position and the stored block that backs it, if any.
    ///
    /// The block is at [Processed::anchor]: the processed block, or the floor block at the next
    /// height when the processed block is [Processed::Absent]. Both come from one request, so
    /// they always describe the same position.
    pub async fn get_anchor(&self) -> Option<(Processed, V::Block)> {
        self.request_anchor(info_span!("marshal.mailbox.get_anchor"), false)
            .await
            .map(|(processed, anchor, _)| (processed, anchor))
    }

    /// Like [Self::get_anchor], with the finalized block stored just above the processed block.
    ///
    /// The successor is absent if marshal has not stored that height or if the position is
    /// [Processed::Absent], where the anchor is already the block above it. It is read by height
    /// from finalized storage, never from a buffer or cache, and its write may not be durable yet.
    ///
    /// ```text
    ///   processed     stored blocks     anchor     successor
    ///   Block(5)      5  6  7           5          6
    ///   Block(5)      5  .  7           5          none
    ///   Absent(5)     .  6  7           6          none
    /// ```
    ///
    /// All three come from one request, so they describe the same position. Returns `None` only if
    /// nothing is processed or marshal stops (see [Order](Mailbox#order)).
    pub async fn get_anchor_and_successor(
        &self,
    ) -> Option<(Processed, V::Block, Option<V::Block>)> {
        self.request_anchor(info_span!("marshal.mailbox.get_anchor_and_successor"), true)
            .await
    }

    /// If `successor` is set, marshal also reads the block above a processed block.
    async fn request_anchor(&self, span: Span, successor: bool) -> AnchorReply<V> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::GetAnchor {
            span,
            successor,
            response,
        });
        receiver.await.ok().flatten()
    }

    /// Hints that a finalized block may be available at the given height.
    ///
    /// This method will request the finalization from the network via the resolver
    /// if [`store::Certificates`](crate::simplex::marshal::store::Certificates) holds no
    /// finalization at that height.
    ///
    /// Targets are required because this is typically called when a peer claims to be
    /// ahead. By targeting only those peers, we limit who we ask. If a target returns
    /// invalid data, they will be blocked by the resolver. If targets don't respond
    /// or return "no data", they effectively rate-limit themselves.
    ///
    /// Calling this multiple times for the same height with different targets will
    /// add to the target set if there is an ongoing fetch, allowing more peers to be tried.
    ///
    /// This is fire-and-forget. A valid response enters the normal finalization flow, and a
    /// hint at or below the processed height is ignored.
    /// Hints are not persisted. If the height is still needed after a restart, hint it again.
    ///
    /// The height must be covered by both the epocher and the provider. If the
    /// epocher cannot map the height to an epoch, or the provider cannot verify
    /// certificates for that epoch, any response to the hinted fetch is ignored.
    ///
    /// With signed `Finalize` votes, choose a height for which a target holds a certificate.
    /// A certificate for a later block can establish finality for this height through parent
    /// links, but it cannot answer a request for this height's own certificate.
    ///
    /// Without transferable finalizations, this method does nothing, because no peer can prove the
    /// finality of a height. The consensus engine of an epoch is then the only source of its
    /// finality. Keep a finished epoch's engine and Marshal wrapper running (without pruning the
    /// boundary block) while peers may still need to cross the boundary. For nodes further behind
    /// than the oldest running epoch, install a trusted floor with
    /// [`crate::simplex::marshal::Start::Floor`] or [`Self::set_floor`], or start from a locally
    /// trusted block with [`crate::simplex::marshal::Start::Anchor`].
    pub fn hint_finalized(&self, height: Height, targets: NonEmptyVec<N>) {
        let _ = self.sender.enqueue(Message::HintFinalized {
            span: info_span!("marshal.mailbox.hint_finalized", height = height.traced()),
            height,
            targets,
        });
    }

    /// Subscribe to a block by its digest.
    ///
    /// If the block is found available locally, the block will be returned immediately.
    ///
    /// If the block is not available locally, the subscription will be registered and the caller
    /// will be notified when the block is available. If the block is not finalized, it's possible
    /// that it may never become available.
    ///
    /// Resolver fetches and subscriptions have independent lifetimes. The processed floor may deny
    /// or retire a fetch. The subscription remains open while the block may still arrive through
    /// local ingress. It closes without delivery only when marshal can no longer obtain the block.
    ///
    /// The `fallback` parameter controls whether marshal also asks peers for the missing block.
    /// Digest-keyed subscriptions only support waiting locally or fetching by round. Without
    /// transferable notarizations, [`DigestFallback::FetchByRound`] issues no network fetch and
    /// waits locally only.
    ///
    /// Delivery makes no durability promise. A delivered block may not have been persisted by
    /// marshal, so it may not be retrievable after an unclean shutdown. Consumers that need
    /// durable height-ordered delivery should rely on application dispatch instead.
    ///
    /// The oneshot receiver should be dropped to cancel the subscription.
    pub fn subscribe_by_digest(
        &self,
        digest: <V::Block as Digestible>::Digest,
        fallback: DigestFallback,
    ) -> oneshot::Receiver<V::Block> {
        let (tx, rx) = oneshot::channel();
        let _ = self.sender.enqueue(Message::SubscribeByDigest {
            span: info_span!("marshal.mailbox.subscribe_by_digest", digest = %digest),
            digest,
            fallback,
            response: tx,
        });
        rx
    }

    /// Subscribe to a block by its commitment.
    ///
    /// If the block is found available locally, the block will be returned immediately.
    ///
    /// If the block is not available locally, the subscription will be registered and the caller
    /// will be notified when the block is available. If the block is not finalized, it's possible
    /// that it may never become available.
    ///
    /// Resolver fetches and subscriptions have independent lifetimes. The processed floor may deny
    /// or retire a fetch. The subscription remains open while the block may still arrive through
    /// local ingress. It closes without delivery only when marshal can no longer obtain the block.
    ///
    /// The `fallback` parameter controls whether marshal also asks peers for the missing block.
    ///
    /// Delivery makes no durability promise. A delivered block may not have been persisted by
    /// marshal, so it may not be retrievable after an unclean shutdown. Consumers that need
    /// durable height-ordered delivery should rely on application dispatch instead.
    ///
    /// The oneshot receiver should be dropped to cancel the subscription.
    pub fn subscribe_by_commitment(
        &self,
        commitment: V::Commitment,
        fallback: CommitmentFallback,
    ) -> oneshot::Receiver<V::Block> {
        let (tx, rx) = oneshot::channel();
        let _ = self.sender.enqueue(Message::SubscribeByCommitment {
            span: info_span!("marshal.mailbox.subscribe_by_commitment", commitment = %commitment),
            fallback,
            commitment,
            response: tx,
        });
        rx
    }

    /// Hint that peers may have the block notarized at `round`.
    ///
    /// This issues a round-bound resolver request without registering a new
    /// block subscriber. With transferable notarizations, it requests the notarized
    /// proposal for `round` and uses `commitment` only to skip the fetch when
    /// the block is already local. Otherwise, it requests
    /// `Key::Block(commitment)` bounded by `round` so no peer certificate is
    /// required.
    ///
    /// This is useful when a local-only waiter already exists and later
    /// certification makes a network fetch valid.
    pub fn hint_notarized(&self, round: Round, commitment: V::Commitment) {
        let _ = self.sender.enqueue(Message::HintNotarized {
            span: info_span!(
                "marshal.mailbox.hint_notarized",
                round = %round,
                commitment = %commitment
            ),
            round,
            commitment,
        });
    }

    /// Returns a stream over the ancestry of a given block, leading up to genesis.
    ///
    /// This stream may fetch missing parents because callers should only request
    /// ancestry for data they already have locally and are willing to build on,
    /// verify, certify, or repair from. It is not a candidate fetch path.
    ///
    /// With [`DigestFallback::FetchByRound`], that round is the stream's bound (see
    /// [`BlockProvider::subscribe_parent`]), though without transferable notarizations the starting
    /// digest lookup issues no network fetch and waits locally only. With
    /// [`DigestFallback::Wait`] the stream passes no bound, so start only from a block whose
    /// ancestry has been checked, such as a certified or finalized block.
    ///
    /// If the starting block is not found, `None` is returned.
    pub async fn ancestry<C>(
        &self,
        clock: Arc<C>,
        (fallback, start_digest): (DigestFallback, <V::Block as Digestible>::Digest),
        fetch_duration: Timed,
    ) -> Option<impl Ancestry<V::ApplicationBlock> + use<S, V, N, C>>
    where
        Self: BlockProvider<Block = V::ApplicationBlock>,
        C: Clock,
    {
        let bound = match fallback {
            DigestFallback::Wait => None,
            DigestFallback::FetchByRound { round } => Some(round),
        };
        let receiver = self.subscribe_by_digest(start_digest, fallback);
        receiver.await.ok().map(|block| {
            let block = V::into_shared(block);
            AncestorStream::new(clock, self.clone(), [block], bound, fetch_duration)
        })
    }

    /// Returns the verified block previously persisted for `round`, if any.
    ///
    /// Multiple candidates can exist for one round (a leader that restarts in
    /// its propose window rebuilds, and an equivocating leader proposes
    /// several), and this returns the first stored. Callers must not assume it
    /// is the most recently verified candidate: look up by digest for a
    /// particular one.
    pub async fn get_verified(&self, round: Round) -> Option<V::Block> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::GetVerified {
            span: info_span!("marshal.mailbox.get_verified", round = %round),
            round,
            response,
        });
        receiver.await.ok().flatten()
    }

    /// Requests the broadcast of a locally proposed block, persisting it after
    /// the send.
    ///
    /// The actor hands the block to the network before ingesting and persisting
    /// it, so the storage write never delays propagation. `ack` receives the
    /// durable-sync handle once the write's sync has started. The propose path
    /// stages the block (and `ack`) when a prepare or propose build completes and
    /// calls this when consensus requests the broadcast via
    /// [`crate::Relay::broadcast`], awaiting durability only at certification so
    /// the sync overlaps consensus voting.
    /// A block already sent through [`Self::prepared`] is persisted through
    /// [`Self::verified_deferred`] instead.
    ///
    /// A dropped `ack` (the mailbox is closed) abandons the handshake.
    pub fn proposed(
        &self,
        round: Round,
        block: impl Into<V::Block>,
        recipients: Recipients<N>,
        ack: oneshot::Sender<Handle<()>>,
    ) -> Feedback {
        self.sender.enqueue(Message::Proposed {
            span: info_span!("marshal.mailbox.proposed", round = %round),
            round,
            block: block.into(),
            recipients,
            ack,
        })
    }

    /// Requests the broadcast of a held term-start candidate without persisting it.
    ///
    /// The caller keeps the candidate staged and persists it later through
    /// [`Self::verified_deferred`], once consensus requests its propose broadcast or certification
    /// needs it. A candidate abandoned before then is never stored.
    pub fn prepared(
        &self,
        round: Round,
        block: impl Into<V::Block>,
        recipients: Recipients<N>,
    ) -> Feedback {
        self.sender.enqueue(Message::Prepared {
            span: info_span!("marshal.mailbox.prepared", round = %round),
            round,
            block: block.into(),
            recipients,
        })
    }

    /// Notifies the actor that a block should be durably persisted at `round`,
    /// delivering its durable-sync handle through `ack` without awaiting it.
    ///
    /// Takes a sender rather than returning a receiver so certification or the
    /// lock-in broadcast can deliver the handle into a handshake staged by a
    /// prepare or propose build. A dropped `ack` (the mailbox is closed) abandons
    /// the handshake.
    pub fn verified_deferred(
        &self,
        round: Round,
        block: impl Into<V::Block>,
        ack: oneshot::Sender<Handle<()>>,
    ) {
        let _ = self.sender.enqueue(Message::Verified {
            span: info_span!("marshal.mailbox.verified", round = %round),
            round,
            block: block.into(),
            ack,
        });
    }

    /// Notifies the actor that a block reached the verify stage.
    ///
    /// Returns after the block is durably persisted. Mirrors [Self::certified]: the
    /// durable sync is awaited on the caller's task (off the actor), so the actor
    /// never blocks on fsync.
    #[must_use = "callers must consider block durability before proceeding"]
    pub async fn verified(&self, round: Round, block: impl Into<V::Block>) -> bool {
        let (ack, receiver) = oneshot::channel();
        self.verified_deferred(round, block, ack);
        let Ok(handle) = receiver.await else {
            return false;
        };
        handle.durable(round, "verified").await
    }

    /// Notifies the actor that a block reached the certify stage.
    ///
    /// Returns after the block is durably persisted.
    #[must_use = "callers must consider block durability before proceeding"]
    pub async fn certified(&self, round: Round, block: impl Into<V::Block>) -> bool {
        let (ack, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Certified {
            span: info_span!("marshal.mailbox.certified", round = %round),
            round,
            block: block.into(),
            ack,
        });
        let Ok(handle) = receiver.await else {
            return false;
        };
        handle.durable(round, "certified").await
    }

    /// Attempts to set the sync starting point from a finalized commitment.
    ///
    /// If the floor is above the processed height, marshal records the preceding height as
    /// processed, prunes blocks and certificates below it, and delivers blocks starting at the
    /// floor. Stale or superseded floors may be ignored. With transferable finalizations, any other
    /// floor must verify, and an invalid certificate or an epoch the provider cannot scope panics
    /// the actor. Otherwise, marshal trusts the floor and logs a warning.
    /// It skips certificate verification and the provider lookup. Callers must pass only a
    /// floor from a trusted source such as operator configuration, because an untrusted floor can
    /// redirect sync onto an arbitrary chain. Use the block's true round. A round that is too
    /// high permanently denies round-bound fetches at or below it.
    ///
    /// If the floor block is missing, marshal waits until it arrives, a newer floor supersedes
    /// it, or a gap-free chain from the processed height through a later finalization proves
    /// that marshal already processed it. Marshal checks again as blocks and finalizations arrive.
    ///
    /// Callers must have recoverable application state through the height preceding the floor.
    /// Installing a floor may retire outstanding acknowledgements and redeliver already reported
    /// blocks with fresh ones, even when the starting height does not change.
    ///
    /// To prune data without changing the sync starting point, use
    /// [Self::prune] instead.
    /// Use [`crate::simplex::marshal::Config::start`] to provide the startup anchor.
    pub fn set_floor(&self, finalization: Finalization<S, V::Commitment>) {
        // Announce the floor before the actor can finish it or a later lookup can bypass it.
        let _ = self.reader.enqueue(reader::Message::FloorStarted);
        let _ = self.sender.enqueue(Message::SetFloor {
            span: info_span!("marshal.mailbox.set_floor", round = %finalization.round()),
            finalization,
            request_count: 1,
        });
    }

    /// Requests pruning finalized blocks and certificates below the given height.
    ///
    /// The block at the given height is kept. Older blocks may also be kept so
    /// marshal can recognize a stale floor after a restart.
    /// Requests above the processed height are ignored, so the processed block is never
    /// pruned. The newest finalization at or below the processed height is also kept, so its
    /// height stays queryable after its block is gone. Unlike [Self::set_floor], this does not
    /// affect the sync starting point.
    ///
    /// This queues the request. Height lookups can still read the previous view until
    /// each store publishes the result.
    pub fn prune(&self, height: Height) {
        let _ = self.sender.enqueue(Message::Prune {
            span: info_span!("marshal.mailbox.prune", height = height.traced()),
            height,
        });
    }

    /// Forward a locally stored block to a set of recipients.
    pub fn forward(
        &self,
        round: Round,
        commitment: V::Commitment,
        recipients: Recipients<N>,
    ) -> Feedback {
        self.sender.enqueue(Message::Forward {
            span: info_span!("marshal.mailbox.forward", round = %round, commitment = %commitment),
            round,
            commitment,
            recipients,
        })
    }

    pub(crate) fn report_notarization(
        &self,
        notarization: Notarization<S, V::Commitment>,
        verifying: bool,
    ) -> Feedback {
        self.sender.enqueue(Message::Notarization {
            span: info_span!("marshal.mailbox.notarization", round = %notarization.round()),
            notarization,
            verifying,
        })
    }

    /// Reports a certificate of consensus.
    ///
    /// A mailbox on a signing scheme implements [Reporter] for signed [Activity]. A certificate-only
    /// reporter forwards [`CertificateActivity`] here. If you use a Marshal application wrapper,
    /// call the wrapper's `report_certificate` so that it releases its gates.
    pub fn report_certificate(
        &mut self,
        activity: CertificateActivity<S, V::Commitment>,
    ) -> Feedback {
        let message = match activity {
            CertificateActivity::Notarization(notarization) => {
                return self.report_notarization(notarization, false);
            }
            CertificateActivity::Finalization(finalization) => Message::Finalization {
                span: info_span!("marshal.mailbox.finalization", round = %finalization.round()),
                finalization,
            },
            CertificateActivity::Certification(notarization) => Message::Certification {
                span: info_span!("marshal.mailbox.certification", round = %notarization.round()),
                notarization,
            },
            CertificateActivity::Nullification(_) => return Feedback::Ok,
        };
        self.sender.enqueue(message)
    }
}

#[cfg(test)]
impl<S: Verifier, V: Variant, N: Array> Mailbox<S, V, N> {
    /// Returns the sender of the reader task's mailbox, so a test can enqueue a message behind
    /// the lookups it issued.
    pub(super) const fn reader(&self) -> &Sender<reader::Message<S, V>> {
        &self.reader
    }
}

impl<S: Attester, V: Variant, N: Array> Reporter for Mailbox<S, V, N> {
    type Activity = Activity<S, V::Commitment>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        activity.certificate().map_or(Feedback::Ok, |certificate| {
            self.report_certificate(certificate)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Heightable,
        simplex::{
            marshal::{mocks::harness, standard::Standard},
            scheme::bls12381_threshold::vrf as bls12381_threshold_vrf,
            types::Proposal,
        },
        types::{Epoch, View},
    };
    use commonware_cryptography::{
        Digest as _, Digested, Signer as _, certificate::mocks::Fixture, ed25519::PrivateKey,
    };
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::{TestRng, channel::oneshot::error::TryRecvError};

    type TestMessage = Message<harness::S, Standard<harness::B>, harness::K>;
    type TestPending = Pending<harness::S, Standard<harness::B>, harness::K>;

    fn public_key(seed: u64) -> harness::K {
        PrivateKey::from_seed(seed).public_key()
    }

    fn round(height: u64) -> Round {
        Round::new(Epoch::zero(), View::new(height))
    }

    fn block(height: u64) -> Digested<harness::B> {
        let block = harness::make_raw_block(harness::D::EMPTY, Height::new(height), height);
        let digest = block.digest();
        Digested::precomputed(block, digest)
    }

    fn commitment(height: u64) -> harness::D {
        block(height).digest()
    }

    fn finalization(height: u64) -> Finalization<harness::S, harness::D> {
        let mut rng = TestRng::new(height);
        let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<harness::V, _>(
            &mut rng,
            harness::NAMESPACE,
            harness::NUM_VALIDATORS,
        );
        let proposal = Proposal::new(round(height), View::zero(), commitment(height));
        <harness::StandardHarness as harness::TestHarness>::make_finalization(
            proposal,
            &schemes,
            harness::QUORUM,
        )
    }

    fn get_info(height: u64) -> (TestMessage, oneshot::Receiver<Option<(Height, harness::D)>>) {
        let (response, receiver) = oneshot::channel();
        (
            TestMessage::GetInfo {
                span: Span::none(),
                identifier: Identifier::Height(Height::new(height)),
                response,
            },
            receiver,
        )
    }

    fn proposed(height: u64) -> (TestMessage, oneshot::Receiver<Handle<()>>) {
        let (ack, receiver) = oneshot::channel();
        (
            TestMessage::Proposed {
                span: Span::none(),
                round: round(height),
                block: block(height),
                recipients: Recipients::All,
                ack,
            },
            receiver,
        )
    }

    fn verified(height: u64) -> (TestMessage, oneshot::Receiver<Handle<()>>) {
        let (ack, receiver) = oneshot::channel();
        (
            TestMessage::Verified {
                span: Span::none(),
                round: round(height),
                block: block(height),
                ack,
            },
            receiver,
        )
    }

    fn certified(height: u64) -> (TestMessage, oneshot::Receiver<Handle<()>>) {
        let (ack, receiver) = oneshot::channel();
        (
            TestMessage::Certified {
                span: Span::none(),
                round: round(height),
                block: block(height),
                ack,
            },
            receiver,
        )
    }

    fn get_block(height: u64) -> (TestMessage, oneshot::Receiver<Option<Digested<harness::B>>>) {
        let (response, receiver) = oneshot::channel();
        (
            TestMessage::GetBlock {
                span: Span::none(),
                identifier: Identifier::Height(Height::new(height)),
                response,
            },
            receiver,
        )
    }

    fn get_finalization(
        height: u64,
    ) -> (
        TestMessage,
        oneshot::Receiver<Option<Finalization<harness::S, harness::D>>>,
    ) {
        let (response, receiver) = oneshot::channel();
        (
            TestMessage::GetFinalization {
                span: Span::none(),
                height: Height::new(height),
                response,
            },
            receiver,
        )
    }

    fn subscribe_by_digest(height: u64) -> (TestMessage, oneshot::Receiver<Digested<harness::B>>) {
        let (response, receiver) = oneshot::channel();
        (
            TestMessage::SubscribeByDigest {
                span: Span::none(),
                digest: block(height).digest(),
                fallback: DigestFallback::FetchByRound {
                    round: round(height),
                },
                response,
            },
            receiver,
        )
    }

    fn subscribe_by_commitment_message(
        height: u64,
        fallback: CommitmentFallback,
    ) -> (TestMessage, oneshot::Receiver<Digested<harness::B>>) {
        let (response, receiver) = oneshot::channel();
        (
            TestMessage::SubscribeByCommitment {
                span: Span::none(),
                commitment: commitment(height),
                fallback,
                response,
            },
            receiver,
        )
    }

    fn hint_finalized(height: u64, target: harness::K) -> TestMessage {
        TestMessage::HintFinalized {
            span: Span::none(),
            height: Height::new(height),
            targets: NonEmptyVec::new(target),
        }
    }

    fn hint_notarized(height: u64) -> TestMessage {
        TestMessage::HintNotarized {
            span: Span::none(),
            round: round(height),
            commitment: commitment(height),
        }
    }

    fn set_floor(height: u64) -> TestMessage {
        TestMessage::SetFloor {
            span: Span::none(),
            finalization: finalization(height),
            request_count: 1,
        }
    }

    fn prune(height: u64) -> TestMessage {
        TestMessage::Prune {
            span: Span::none(),
            height: Height::new(height),
        }
    }

    fn pending() -> TestPending {
        TestPending::default()
    }

    fn drain(overflow: &mut TestPending) -> VecDeque<TestMessage> {
        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            None
        });
        drained
    }

    fn has_get_info(overflow: &TestPending, height: u64) -> bool {
        overflow.messages.iter().any(|message| {
            matches!(
                message,
                PendingMessage::Message(TestMessage::GetInfo {
                    identifier: Identifier::Height(found),
                    response,
                    ..
                }) if *found == Height::new(height) && !response.is_closed()
            )
        })
    }

    fn has_get_block(overflow: &TestPending, height: u64) -> bool {
        overflow.messages.iter().any(|message| {
            matches!(
                message,
                PendingMessage::Message(TestMessage::GetBlock {
                    identifier: Identifier::Height(found),
                    response,
                    ..
                }) if *found == Height::new(height) && !response.is_closed()
            )
        })
    }

    fn has_get_finalization(overflow: &TestPending, height: u64) -> bool {
        overflow.messages.iter().any(|message| {
            matches!(
                message,
                PendingMessage::Message(TestMessage::GetFinalization {
                    height: found,
                    response,
                    ..
                }) if *found == Height::new(height) && !response.is_closed()
            )
        })
    }

    fn hint_targets(overflow: &TestPending, height: u64) -> Option<&NonEmptyVec<harness::K>> {
        overflow
            .hints
            .get(&Height::new(height))
            .map(|(_, targets)| targets)
    }

    fn has_block_message(overflow: &TestPending, height: u64) -> bool {
        overflow.messages.iter().any(|message| {
            matches!(
                message,
                PendingMessage::Message(
                    TestMessage::Proposed { block, .. }
                        | TestMessage::Verified { block, .. }
                        | TestMessage::Certified { block, .. }
                )
                    if block.height() == Height::new(height)
            )
        })
    }

    fn has_prune(overflow: &TestPending, height: u64) -> bool {
        overflow.height() == Some(Height::new(height))
    }

    fn has_subscription(overflow: &TestPending, height: u64) -> bool {
        let expected_digest = block(height).digest();
        let expected_commitment = commitment(height);
        overflow.messages.iter().any(|message| {
            matches!(
                message,
                PendingMessage::Message(TestMessage::SubscribeByDigest { digest, response, .. })
                    if *digest == expected_digest && !response.is_closed()
            ) || matches!(
                message,
                PendingMessage::Message(TestMessage::SubscribeByCommitment {
                    commitment,
                    response,
                    ..
                }) if *commitment == expected_commitment && !response.is_closed()
            )
        })
    }

    #[test]
    fn lookup_by_height_reaches_the_actor_when_the_reader_task_is_gone() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (mailbox, mut receiver) = harness::held_marshal::<Standard<harness::B>>(context);

            // The reader task cannot take the lookup, so its first poll sends it to the actor.
            let mut lookup = std::pin::pin!(mailbox.get_block(Height::new(1)));
            assert!(futures::poll!(&mut lookup).is_pending());
            assert!(matches!(
                receiver.recv().await,
                Some(TestMessage::GetBlock {
                    identifier: Identifier::Height(height),
                    ..
                }) if height == Height::new(1)
            ));
        });
    }

    #[test]
    fn durable_methods_report_failure_when_mailbox_closed() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (mailbox, receiver) = harness::held_marshal::<Standard<harness::B>>(context);
            drop(receiver);

            let (ack, receiver) = oneshot::channel();
            let _ = mailbox.proposed(round(1), block(1), Recipients::All, ack);
            assert!(receiver.await.is_err());
            assert!(!mailbox.verified(round(2), block(2)).await);
            assert!(!mailbox.certified(round(3), block(3)).await);
        });
    }

    #[test]
    fn policy_coalesces_hint_targets() {
        let mut overflow = pending();
        let first = public_key(1);
        let second = public_key(2);

        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(10, first.clone()));
        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(10, first.clone()));
        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(10, second.clone()));

        assert_eq!(overflow.messages.len(), 1);
        let targets = hint_targets(&overflow, 10).expect("expected hint");
        assert_eq!(targets.len().get(), 2);
        assert!(targets.contains(&first));
        assert!(targets.contains(&second));
    }

    #[test]
    fn policy_preserves_commitment_subscription_fallbacks() {
        let mut overflow = pending();

        let (wait, _wait_rx) = subscribe_by_commitment_message(1, CommitmentFallback::Wait);
        let (by_round, _by_round_rx) = subscribe_by_commitment_message(
            2,
            CommitmentFallback::FetchByRound { round: round(2) },
        );
        let (by_commitment, _by_commitment_rx) = subscribe_by_commitment_message(
            3,
            CommitmentFallback::FetchByCommitment {
                height: Height::new(3),
                round: Some(round(3)),
            },
        );

        <TestMessage as Policy>::handle(&mut overflow, wait);
        <TestMessage as Policy>::handle(&mut overflow, by_round);
        <TestMessage as Policy>::handle(&mut overflow, by_commitment);

        let drained = drain(&mut overflow);
        assert_eq!(drained.len(), 3);
        assert!(matches!(
            &drained[0],
            TestMessage::SubscribeByCommitment {
                fallback: CommitmentFallback::Wait,
                ..
            }
        ));
        assert!(matches!(
            &drained[1],
            TestMessage::SubscribeByCommitment {
                fallback: CommitmentFallback::FetchByRound { round: found },
                ..
            } if *found == round(2)
        ));
        assert!(matches!(
            &drained[2],
            TestMessage::SubscribeByCommitment {
                fallback: CommitmentFallback::FetchByCommitment {
                    height,
                    round: found
                },
                ..
            } if *height == Height::new(3) && *found == Some(round(3))
        ));
    }

    #[test]
    fn policy_handles_closed_subscriptions() {
        let mut overflow = pending();

        let (pending_closed, pending_closed_rx) = subscribe_by_digest(1);
        drop(pending_closed_rx);
        overflow
            .messages
            .push_back(PendingMessage::Message(pending_closed));

        let (pending_open, mut pending_open_rx) = subscribe_by_commitment_message(
            2,
            CommitmentFallback::FetchByRound { round: round(2) },
        );
        overflow
            .messages
            .push_back(PendingMessage::Message(pending_open));

        let (current_closed, current_closed_rx) = subscribe_by_digest(3);
        drop(current_closed_rx);
        <TestMessage as Policy>::handle(&mut overflow, current_closed);

        assert!(!has_subscription(&overflow, 1));
        assert!(has_subscription(&overflow, 2));
        assert!(!has_subscription(&overflow, 3));
        assert!(matches!(
            pending_open_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));
    }

    #[test]
    fn policy_handles_closed_responses() {
        let mut overflow = pending();

        let (pending_closed, pending_closed_rx) = get_block(1);
        drop(pending_closed_rx);
        overflow
            .messages
            .push_back(PendingMessage::Message(pending_closed));

        let (pending_open, mut pending_open_rx) = get_info(2);
        overflow
            .messages
            .push_back(PendingMessage::Message(pending_open));

        let (current_closed, current_closed_rx) = get_finalization(3);
        drop(current_closed_rx);
        <TestMessage as Policy>::handle(&mut overflow, current_closed);

        assert!(!has_get_block(&overflow, 1));
        assert!(has_get_info(&overflow, 2));
        assert!(!has_get_finalization(&overflow, 3));
        assert!(matches!(
            pending_open_rx.try_recv(),
            Err(TryRecvError::Empty)
        ));
    }

    #[test]
    fn policy_drain_stops_after_returned_response_closes() {
        let mut overflow = pending();
        let (first, first_rx) = get_block(1);
        let (second, mut second_rx) = get_info(2);
        overflow.messages.push_back(PendingMessage::Message(first));
        overflow.messages.push_back(PendingMessage::Message(second));

        let mut first_rx = Some(first_rx);
        let mut attempts = 0;
        overflow.drain(|message| {
            attempts += 1;
            drop(first_rx.take());
            Some(message)
        });
        assert_eq!(attempts, 1);

        let drained = drain(&mut overflow);
        assert_eq!(drained.len(), 1);
        assert!(matches!(
            &drained[0],
            TestMessage::GetInfo {
                identifier: Identifier::Height(height),
                response,
                ..
            } if *height == Height::new(2) && !response.is_closed()
        ));
        assert!(matches!(second_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn policy_drains_fifo() {
        let mut overflow = pending();
        let first = public_key(1);
        let second = public_key(2);
        let (response, _subscribe_rx) = oneshot::channel();
        let subscribe = TestMessage::SubscribeByDigest {
            span: Span::none(),
            digest: block(1).digest(),
            fallback: DigestFallback::Wait,
            response,
        };
        let (response, _processed_rx) = oneshot::channel();
        let processed = TestMessage::GetFloor {
            span: Span::none(),
            wait: false,
            response,
        };

        <TestMessage as Policy>::handle(&mut overflow, subscribe);
        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(10, first.clone()));
        <TestMessage as Policy>::handle(&mut overflow, hint_notarized(1));
        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(10, second.clone()));
        <TestMessage as Policy>::handle(&mut overflow, processed);

        let drained = drain(&mut overflow);
        assert_eq!(drained.len(), 4);
        assert!(matches!(
            &drained[0],
            TestMessage::SubscribeByDigest {
                digest,
                fallback: DigestFallback::Wait,
                ..
            } if *digest == block(1).digest()
        ));
        let TestMessage::HintFinalized {
            height, targets, ..
        } = &drained[1]
        else {
            panic!("expected hint");
        };
        assert_eq!(*height, Height::new(10));
        assert_eq!(targets.len().get(), 2);
        assert!(targets.contains(&first));
        assert!(targets.contains(&second));
        assert!(matches!(
            &drained[2],
            TestMessage::HintNotarized { round: hinted, .. } if *hinted == round(1)
        ));
        assert!(matches!(&drained[3], TestMessage::GetFloor { .. }));
    }

    #[test]
    fn policy_keeps_highest_floor_and_prune() {
        // Queue a lower request and then a higher one for both floors and prunes.
        let mut overflow = pending();
        for height in [5, 3, 8] {
            <TestMessage as Policy>::handle(&mut overflow, set_floor(height));
        }
        for height in [4, 2, 7] {
            <TestMessage as Policy>::handle(&mut overflow, prune(height));
        }

        // A rejected drain preserves the newest floor and its full count.
        overflow.drain(Some);
        let mut accepted = Vec::new();
        overflow.drain(|message| match message {
            TestMessage::SetFloor { .. } => {
                accepted.push(message);
                None
            }
            message => Some(message),
        });
        assert!(matches!(
            accepted.as_slice(),
            [TestMessage::SetFloor { finalization, request_count: 3, .. }]
                if finalization.round() == round(8)
        ));

        // The rejected prune still takes precedence over a later, lower request.
        <TestMessage as Policy>::handle(&mut overflow, prune(6));
        let mut drained = drain(&mut overflow);
        assert!(matches!(
            drained.make_contiguous(),
            [TestMessage::Prune { height, .. }] if *height == Height::new(7)
        ));
    }

    #[test]
    fn policy_replaces_floor_and_prune_and_drops_stale_pending_on_drain() {
        let mut overflow = pending();

        overflow.floor = Some((Span::none(), finalization(5), 1));
        let (get_info_4, _get_info_4_rx) = get_info(4);
        let (get_block_7, _get_block_7_rx) = get_block(7);
        let (get_block_8, _get_block_8_rx) = get_block(8);
        overflow
            .messages
            .push_back(PendingMessage::Message(get_info_4));
        overflow
            .messages
            .push_back(PendingMessage::Message(get_block_7));
        overflow.hint_finalized(
            Span::none(),
            Height::new(8),
            NonEmptyVec::new(public_key(1)),
        );
        overflow
            .messages
            .push_back(PendingMessage::Message(get_block_8));
        <TestMessage as Policy>::handle(&mut overflow, set_floor(8));
        <TestMessage as Policy>::handle(&mut overflow, prune(8));
        assert_eq!(
            overflow.floor.as_ref().map(|(_, floor, _)| floor.round()),
            Some(round(8))
        );
        assert_eq!(overflow.messages.len(), 1);
        assert!(!has_get_info(&overflow, 4));
        assert!(!has_get_block(&overflow, 7));
        assert!(has_get_block(&overflow, 8));
        assert!(hint_targets(&overflow, 8).is_none());
        let drained = drain(&mut overflow);
        assert_eq!(drained.len(), 3);
        assert!(matches!(
            &drained[0],
            TestMessage::SetFloor { finalization, .. } if finalization.round() == round(8)
        ));
        assert!(matches!(
            &drained[1],
            TestMessage::Prune { height, .. } if *height == Height::new(8)
        ));
        assert!(matches!(
            &drained[2],
            TestMessage::GetBlock {
                identifier: Identifier::Height(height),
                ..
            } if *height == Height::new(8)
        ));

        let mut overflow = pending();
        overflow.prune = Some((Span::none(), Height::new(5)));
        let (get_finalization_4, _get_finalization_4_rx) = get_finalization(4);
        let (get_block_6, _get_block_6_rx) = get_block(6);
        let (get_block_7, _get_block_7_rx) = get_block(7);
        overflow
            .messages
            .push_back(PendingMessage::Message(get_finalization_4));
        overflow
            .messages
            .push_back(PendingMessage::Message(get_block_6));
        overflow.hint_finalized(
            Span::none(),
            Height::new(6),
            NonEmptyVec::new(public_key(2)),
        );
        overflow
            .messages
            .push_back(PendingMessage::Message(get_block_7));
        <TestMessage as Policy>::handle(&mut overflow, prune(7));
        assert_eq!(overflow.height(), Some(Height::new(7)));
        assert_eq!(overflow.messages.len(), 1);
        assert!(!has_get_finalization(&overflow, 4));
        assert!(!has_get_block(&overflow, 6));
        assert!(has_get_block(&overflow, 7));
        assert!(hint_targets(&overflow, 6).is_none());
        let drained = drain(&mut overflow);
        assert_eq!(drained.len(), 2);
        assert!(matches!(
            &drained[0],
            TestMessage::Prune { height, .. } if *height == Height::new(7)
        ));
        assert!(matches!(
            &drained[1],
            TestMessage::GetBlock {
                identifier: Identifier::Height(height),
                ..
            } if *height == Height::new(7)
        ));
    }

    #[test]
    fn policy_prune_drops_closed_pending() {
        let mut overflow = pending();
        let (closed_message, closed_rx) = get_block(8);
        drop(closed_rx);
        let (open_message, mut open_rx) = get_block(8);

        overflow
            .messages
            .push_back(PendingMessage::Message(closed_message));
        overflow
            .messages
            .push_back(PendingMessage::Message(open_message));

        <TestMessage as Policy>::handle(&mut overflow, prune(7));
        assert_eq!(overflow.messages.len(), 1);
        assert!(has_get_block(&overflow, 8));
        assert!(matches!(open_rx.try_recv(), Err(TryRecvError::Empty)));

        let mut overflow = pending();
        let (closed_message, closed_rx) = get_finalization(8);
        drop(closed_rx);
        let (open_message, mut open_rx) = get_finalization(8);

        overflow
            .messages
            .push_back(PendingMessage::Message(closed_message));
        overflow
            .messages
            .push_back(PendingMessage::Message(open_message));

        <TestMessage as Policy>::handle(&mut overflow, prune(7));
        assert_eq!(overflow.messages.len(), 1);
        assert!(has_get_finalization(&overflow, 8));
        assert!(matches!(open_rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn policy_skips_retain_when_prune_height_does_not_increase() {
        let mut overflow = pending();
        <TestMessage as Policy>::handle(&mut overflow, prune(10));

        let (closed_message, closed_rx) = get_block(11);
        drop(closed_rx);
        overflow
            .messages
            .push_back(PendingMessage::Message(closed_message));

        <TestMessage as Policy>::handle(&mut overflow, set_floor(9));
        assert_eq!(overflow.messages.len(), 1);

        <TestMessage as Policy>::handle(&mut overflow, prune(9));
        assert_eq!(overflow.messages.len(), 1);

        <TestMessage as Policy>::handle(&mut overflow, prune(12));
        assert!(overflow.messages.is_empty());
    }

    #[test]
    fn policy_drops_stale_requests_against_pending_floor_and_prune() {
        let mut overflow = pending();
        let (get_info_4, _get_info_4_rx) = get_info(4);
        let (get_info_5, _get_info_5_rx) = get_info(5);
        let (get_info_6, _get_info_6_rx) = get_info(6);
        let (get_info_7, _get_info_7_rx) = get_info(7);
        let (get_block_4, _get_block_4_rx) = get_block(4);
        let (get_block_5, _get_block_5_rx) = get_block(5);
        let (get_block_6, _get_block_6_rx) = get_block(6);
        let (get_block_7, _get_block_7_rx) = get_block(7);
        let (get_finalization_4, _get_finalization_4_rx) = get_finalization(4);
        let (get_finalization_6, _get_finalization_6_rx) = get_finalization(6);

        <TestMessage as Policy>::handle(&mut overflow, set_floor(5));
        <TestMessage as Policy>::handle(&mut overflow, get_info_4);
        <TestMessage as Policy>::handle(&mut overflow, get_info_5);
        <TestMessage as Policy>::handle(&mut overflow, get_block_4);
        <TestMessage as Policy>::handle(&mut overflow, get_block_5);
        <TestMessage as Policy>::handle(&mut overflow, get_finalization_4);
        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(5, public_key(1)));
        <TestMessage as Policy>::handle(&mut overflow, hint_finalized(6, public_key(2)));

        <TestMessage as Policy>::handle(&mut overflow, prune(7));
        assert!(has_prune(&overflow, 7));
        <TestMessage as Policy>::handle(&mut overflow, get_info_6);
        <TestMessage as Policy>::handle(&mut overflow, get_finalization_6);
        assert!(!has_get_finalization(&overflow, 6));
        <TestMessage as Policy>::handle(&mut overflow, get_block_6);
        <TestMessage as Policy>::handle(&mut overflow, get_info_7);
        assert!(has_get_info(&overflow, 7));
        <TestMessage as Policy>::handle(&mut overflow, get_block_7);
        assert!(has_get_block(&overflow, 7));

        let drained = drain(&mut overflow);
        assert_eq!(drained.len(), 4);
        assert!(matches!(
            &drained[0],
            TestMessage::SetFloor { finalization, .. } if finalization.round() == round(5)
        ));
        assert!(matches!(
            &drained[1],
            TestMessage::Prune { height, .. } if *height == Height::new(7)
        ));
        assert!(matches!(
            &drained[2],
            TestMessage::GetInfo {
                identifier: Identifier::Height(height),
                ..
            } if *height == Height::new(7)
        ));
        assert!(matches!(
            &drained[3],
            TestMessage::GetBlock {
                identifier: Identifier::Height(height),
                ..
            } if *height == Height::new(7)
        ));
    }

    /// Neither a queued prune nor a queued floor drops a request for the floor or the anchor,
    /// whichever is queued first.
    #[rstest::rstest]
    fn policy_keeps_floor_and_anchor_requests(#[values(false, true)] requests_first: bool) {
        // Hold every receiver, since a request whose caller left is dropped.
        let (processed, _processed_rx) = oneshot::channel();
        let (floor, _floor_rx) = oneshot::channel();
        let (anchor, _anchor_rx) = oneshot::channel();
        let (both, _both_rx) = oneshot::channel();
        let mut messages = [
            set_floor(5),
            prune(9),
            TestMessage::GetFloor {
                span: Span::none(),
                wait: false,
                response: processed,
            },
            TestMessage::GetFloor {
                span: Span::none(),
                wait: true,
                response: floor,
            },
            TestMessage::GetAnchor {
                span: Span::none(),
                successor: false,
                response: anchor,
            },
            TestMessage::GetAnchor {
                span: Span::none(),
                successor: true,
                response: both,
            },
        ];
        if requests_first {
            messages.rotate_left(2);
        }

        // The floor and the prune drain first, then every request in the order it was sent.
        let mut overflow = pending();
        for message in messages {
            <TestMessage as Policy>::handle(&mut overflow, message);
        }
        let mut drained = drain(&mut overflow);
        assert!(matches!(
            drained.make_contiguous(),
            [
                TestMessage::SetFloor { .. },
                TestMessage::Prune { .. },
                TestMessage::GetFloor { wait: false, .. },
                TestMessage::GetFloor { wait: true, .. },
                TestMessage::GetAnchor {
                    successor: false,
                    ..
                },
                TestMessage::GetAnchor {
                    successor: true,
                    ..
                },
            ]
        ));
    }

    #[test]
    fn policy_keeps_block_messages_and_waiters() {
        let mut overflow = pending();

        let (proposed_message, mut proposed_ack) = proposed(4);
        let (verified_message, mut verified_ack) = verified(6);
        let (certified_message, mut certified_ack) = certified(8);
        overflow
            .messages
            .push_back(PendingMessage::Message(proposed_message));
        overflow
            .messages
            .push_back(PendingMessage::Message(verified_message));
        overflow
            .messages
            .push_back(PendingMessage::Message(certified_message));

        <TestMessage as Policy>::handle(&mut overflow, set_floor(7));
        assert!(has_block_message(&overflow, 4));
        assert!(has_block_message(&overflow, 6));
        assert!(has_block_message(&overflow, 8));
        assert!(matches!(proposed_ack.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(verified_ack.try_recv(), Err(TryRecvError::Empty)));
        assert!(matches!(certified_ack.try_recv(), Err(TryRecvError::Empty)));

        <TestMessage as Policy>::handle(&mut overflow, prune(9));
        assert!(has_block_message(&overflow, 8));
        assert!(matches!(certified_ack.try_recv(), Err(TryRecvError::Empty)));

        let (stale, mut stale_ack) = proposed(8);
        <TestMessage as Policy>::handle(&mut overflow, stale);
        assert!(has_block_message(&overflow, 8));
        assert!(matches!(stale_ack.try_recv(), Err(TryRecvError::Empty)));

        let (current, mut current_ack) = verified(9);
        <TestMessage as Policy>::handle(&mut overflow, current);
        assert!(has_block_message(&overflow, 9));
        assert!(matches!(current_ack.try_recv(), Err(TryRecvError::Empty)));

        let drained = drain(&mut overflow);
        assert!(matches!(drained[0], TestMessage::SetFloor { .. }));
        assert!(matches!(drained[1], TestMessage::Prune { .. }));
    }
}
