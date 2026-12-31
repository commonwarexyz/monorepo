use crate::{
    simplex::marshal::core::Cutoff,
    types::{Height, Round},
};
use bytes::{BufMut, Bytes};
use commonware_actor::{
    Feedback,
    mailbox::{self, Overflow, Policy, Sender},
};
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt, Write,
};
use commonware_cryptography::Digest;
use commonware_resolver::{Consumer, Delivery, Fetch as ResolverFetch, Outcome, p2p::Producer};
use commonware_runtime::Metrics;
use commonware_utils::{Span, channel::oneshot, max};
use std::{
    collections::VecDeque,
    fmt::{Debug, Display},
    hash::{Hash, Hasher},
    num::NonZeroUsize,
};
use tracing::info_span;

/// The subject of a backfill request.
const BLOCK_REQUEST: u8 = 0;
const FINALIZED_REQUEST: u8 = 1;
const NOTARIZED_REQUEST: u8 = 2;

/// Messages sent from the resolver's [Consumer]/[Producer] implementation
/// to the marshal actor.
pub(crate) enum Message<D: Digest> {
    /// A request to deliver a value for a given key.
    Deliver {
        /// The delivery metadata attached to the resolved value.
        delivery: Delivery<Key<D>, Annotation>,
        /// The value being delivered.
        value: Bytes,
        /// A channel to send the disposition of the delivery.
        response: oneshot::Sender<Outcome>,
    },
    /// A request to produce a value for a given key.
    Produce {
        /// The key of the value to produce.
        key: Key<D>,
        /// A channel to send the produced value.
        response: oneshot::Sender<Bytes>,
    },
}

impl<D: Digest> Message<D> {
    /// Returns true if the requester has stopped waiting for this response.
    pub(crate) fn response_closed(&self) -> bool {
        match self {
            Self::Deliver { response, .. } => response.is_closed(),
            Self::Produce { response, .. } => response.is_closed(),
        }
    }
}

/// Deliveries retained while the ready queue is full.
pub(crate) struct Pending<D: Digest>(VecDeque<Message<D>>);

impl<D: Digest> Default for Pending<D> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<D: Digest> Overflow<Message<D>> for Pending<D> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn drain<F>(&mut self, mut push: F)
    where
        F: FnMut(Message<D>) -> Option<Message<D>>,
    {
        while let Some(message) = self.0.pop_front() {
            if message.response_closed() {
                continue;
            }

            if let Some(message) = push(message) {
                self.0.push_front(message);
                break;
            }
        }
    }
}

impl<D: Digest> Policy for Message<D> {
    type Overflow = Pending<D>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        // Keep peer requests out of overflow. Peers can retry elsewhere while the actor processes
        // responses to its own requests.
        if matches!(message, Self::Produce { .. }) {
            return;
        }

        // Retain deliveries that still have a waiting requester.
        if message.response_closed() {
            return;
        }
        overflow.0.push_back(message);
    }
}

/// A handler that forwards requests from the resolver to the marshal actor.
///
/// This struct implements the [Consumer] and [Producer] traits from the
/// resolver, and acts as a bridge to the main actor loop.
#[derive(Clone)]
pub struct Handler<D: Digest> {
    deliveries: Sender<Message<D>>,
    requests: Sender<Message<D>>,
}

impl<D: Digest> Handler<D> {
    /// Sends a message on the channel for its kind.
    pub(crate) fn enqueue(&self, message: Message<D>) -> Feedback {
        match message {
            Message::Deliver { .. } => self.deliveries.enqueue(message),
            Message::Produce { .. } => self.requests.enqueue(message),
        }
    }
}

/// Creates a resolver receiver and handler pair.
///
/// Deliveries and peer requests each get a channel that holds `capacity` ready messages.
pub fn init<D: Digest>(metrics: impl Metrics, capacity: NonZeroUsize) -> (Receiver<D>, Handler<D>) {
    let (deliveries, deliveries_rx) = mailbox::new(metrics.child("deliveries"), capacity);
    let (requests, requests_rx) = mailbox::new(metrics.child("requests"), capacity);
    (
        Receiver {
            deliveries: deliveries_rx,
            requests: requests_rx,
        },
        Handler {
            deliveries,
            requests,
        },
    )
}

/// Receiver for resolver handler messages.
///
/// The kinds arrive on separate channels because different parties control their volume. A
/// delivery answers a fetch this node has outstanding, while any peer can send requests.
pub struct Receiver<D: Digest> {
    /// Carries only [Message::Deliver].
    pub(crate) deliveries: mailbox::Receiver<Message<D>>,
    /// Carries only [Message::Produce].
    pub(crate) requests: mailbox::Receiver<Message<D>>,
}

impl<D: Digest> Consumer for Handler<D> {
    type Key = Key<D>;
    type Value = Bytes;
    type Subscriber = Annotation;
    type Outcome = Outcome;

    fn deliver(
        &mut self,
        delivery: Delivery<Self::Key, Self::Subscriber>,
        value: Self::Value,
    ) -> oneshot::Receiver<Outcome> {
        let (response, receiver) = oneshot::channel();
        let _ = self.enqueue(Message::Deliver {
            delivery,
            value,
            response,
        });
        receiver
    }
}

impl<D: Digest> Producer for Handler<D> {
    type Key = Key<D>;

    fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
        let (response, receiver) = oneshot::channel();
        let _ = self.enqueue(Message::Produce { key, response });
        receiver
    }
}

/// Local processing annotation for a resolved key.
///
/// The resolver key is the peer-visible lookup. An annotation is local
/// metadata attached to that lookup so marshal can decide how to validate,
/// process, and store the response. Peers never see it. Multiple local
/// annotations may share one peer key when they depend on the same block.
///
/// [`Notarization`](Annotation::Notarization) carries round-bound local
/// context. [`Untrusted`](Annotation::Untrusted), [`Certified`](Annotation::Certified)
/// and [`Finalized`](Annotation::Finalized) describe how block-bearing
/// responses should be validated and stored locally.
///
/// This role is part of the annotation because a [`Key::Block`] only names
/// the peer-visible commitment. The same block-shaped response may need to
/// update different local stores, and may or may not need its variant-specific
/// commitment material recomputed, depending on the evidence the requester
/// held for the commitment.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Annotation {
    /// A notarized proposal requested by round, or a round-bound block
    /// fetched by commitment with a non-transferable scheme.
    Notarization { round: Round },
    /// A block requested by commitment without certification evidence.
    ///
    /// The expected height and the round are local pruning metadata. Neither
    /// makes a commitment-matching response invalid. A matching block above
    /// the height is delivered but not cached.
    ///
    /// The height is read from the block above the requested one. Until that
    /// block has been checked against its own parent, the height is only its
    /// claim. The round, when the requester knows one, is a consensus round
    /// that ends the requester's need for the block. The request is retired
    /// once the processed height reaches the height or the processed round
    /// floor covers the round.
    ///
    /// Commitment material is recomputed unless another subscriber supplies
    /// certification evidence.
    Untrusted {
        height: Height,
        round: Option<Round>,
    },
    /// A block requested by commitment that this node certified, or an ancestor
    /// of one.
    ///
    /// Certification binds the block and its ancestors to their commitments,
    /// so deliveries reuse commitment material. It also checks their heights,
    /// so the request needs no round. Height bounds match
    /// [`Untrusted`](Annotation::Untrusted).
    Certified { height: Height },
    /// A block requested by commitment for the finalized chain.
    ///
    /// For [`Key::Block`], reuse commitment material authenticated by a verified
    /// finalization or an archived finalized block's parent link.
    Finalized(Finalized),
}

/// Metadata for a finalized block requested by commitment.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Finalized {
    /// The finalized height is known before the request.
    ByHeight { height: Height },
    /// Only the finalization round is known before the request.
    ///
    /// This happens when a finalization names the block commitment but not the
    /// block height.
    ByRound { round: Round },
}

/// A raw resolver key for backfilling data.
#[derive(Clone, Copy)]
pub enum Key<D: Digest> {
    /// Fetch a block by consensus commitment.
    Block(D),
    Finalized {
        height: Height,
    },
    Notarized {
        round: Round,
    },
}

impl<D: Digest> Key<D> {
    /// The subject of the request.
    const fn subject(&self) -> u8 {
        match self {
            Self::Block(_) => BLOCK_REQUEST,
            Self::Finalized { .. } => FINALIZED_REQUEST,
            Self::Notarized { .. } => NOTARIZED_REQUEST,
        }
    }
}

/// A valid marshal backfill fetch request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestKind<D: Digest> {
    /// Fetch a notarized proposal for a round.
    Notarized { round: Round },
    /// Fetch a round-bound block by commitment without requesting a peer certificate.
    NotarizedBlock { commitment: D, round: Round },
    /// Fetch a finalization for a height.
    Finalized { height: Height },
    /// Fetch a block by commitment without certification evidence.
    Untrusted {
        commitment: D,
        height: Height,
        round: Option<Round>,
    },
    /// Fetch a block this node certified, or an ancestor of one, by commitment.
    Certified { commitment: D, height: Height },
    /// Fetch a finalized-chain block by commitment when its height is known.
    FinalizedByHeight { commitment: D, height: Height },
    /// Fetch a finalized-chain block by commitment when only its finalization round is known.
    FinalizedByRound { commitment: D, round: Round },
}

/// A marshal backfill fetch with a request and local processing annotation that match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<D: Digest> {
    kind: RequestKind<D>,
}

impl<D: Digest> Request<D> {
    /// Fetch a notarized proposal for `round`.
    pub const fn notarized(round: Round) -> Self {
        Self {
            kind: RequestKind::Notarized { round },
        }
    }

    /// Fetch a round-bound block by `commitment` without requesting a peer certificate.
    ///
    /// Used with a non-transferable scheme, because peers' notarizations do not verify.
    /// The request is pruned by the processed round floor once `round` is covered.
    pub(crate) const fn notarized_block(commitment: D, round: Round) -> Self {
        Self {
            kind: RequestKind::NotarizedBlock { commitment, round },
        }
    }

    /// Fetch a finalization for `height`.
    pub const fn finalized(height: Height) -> Self {
        Self {
            kind: RequestKind::Finalized { height },
        }
    }

    /// Fetch a block by commitment without certification evidence.
    ///
    /// `round`, when the requester knows one, is a consensus round that ends
    /// the requester's need for the block. The request is retired once the
    /// processed height reaches `height` or the processed round floor covers
    /// `round`.
    ///
    /// Commitment material is recomputed unless another subscriber supplies
    /// certification evidence.
    pub const fn untrusted(commitment: D, height: Height, round: Option<Round>) -> Self {
        Self {
            kind: RequestKind::Untrusted {
                commitment,
                height,
                round,
            },
        }
    }

    /// Fetch a block this node certified, or an ancestor of one, by commitment.
    ///
    /// Deliveries take variant-specific commitment material from `commitment`
    /// instead of recomputing it from the block bytes.
    pub const fn certified(commitment: D, height: Height) -> Self {
        Self {
            kind: RequestKind::Certified { commitment, height },
        }
    }

    /// Fetch a finalized-chain block by commitment when its height is known.
    ///
    /// `commitment` must be the payload of a verified finalization, the parent
    /// commitment of an archived finalized block, or the commitment at that height in a
    /// decided counted page. Deliveries take variant-specific commitment material from it
    /// instead of recomputing it from the block bytes.
    pub const fn finalized_by_height(commitment: D, height: Height) -> Self {
        Self {
            kind: RequestKind::FinalizedByHeight { commitment, height },
        }
    }

    /// Fetch a finalized-chain block by commitment when only its finalization round is known.
    ///
    /// `commitment` must be the payload of a verified finalization. Deliveries take
    /// variant-specific commitment material from it instead of recomputing it from the
    /// block bytes.
    pub const fn finalized_by_round(commitment: D, round: Round) -> Self {
        Self {
            kind: RequestKind::FinalizedByRound { commitment, round },
        }
    }

    pub(crate) fn above_height_floor(&self, floor: Height) -> bool {
        match self.kind {
            RequestKind::Untrusted { height, .. }
            | RequestKind::Certified { height, .. }
            | RequestKind::Finalized { height }
            | RequestKind::FinalizedByHeight { height, .. } => height > floor,
            RequestKind::Notarized { .. }
            | RequestKind::NotarizedBlock { .. }
            | RequestKind::FinalizedByRound { .. } => true,
        }
    }

    pub(crate) const fn above_round_floor(&self, cutoff: Cutoff) -> bool {
        match self.kind {
            RequestKind::Notarized { round }
            | RequestKind::NotarizedBlock { round, .. }
            | RequestKind::FinalizedByRound { round, .. }
            | RequestKind::Untrusted {
                round: Some(round), ..
            } => !cutoff.covers(round),
            RequestKind::Untrusted { round: None, .. }
            | RequestKind::Certified { .. }
            | RequestKind::Finalized { .. }
            | RequestKind::FinalizedByHeight { .. } => true,
        }
    }

    pub(crate) fn into_inner(self) -> ResolverFetch<Key<D>, Annotation> {
        let (key, subscriber) = match self.kind {
            RequestKind::Notarized { round } => {
                (Key::Notarized { round }, Annotation::Notarization { round })
            }
            RequestKind::NotarizedBlock { commitment, round } => {
                (Key::Block(commitment), Annotation::Notarization { round })
            }
            RequestKind::Finalized { height } => (
                Key::Finalized { height },
                Annotation::Finalized(Finalized::ByHeight { height }),
            ),
            RequestKind::Untrusted {
                commitment,
                height,
                round,
            } => (
                Key::Block(commitment),
                Annotation::Untrusted { height, round },
            ),
            RequestKind::Certified { commitment, height } => {
                (Key::Block(commitment), Annotation::Certified { height })
            }
            RequestKind::FinalizedByHeight { commitment, height } => (
                Key::Block(commitment),
                Annotation::Finalized(Finalized::ByHeight { height }),
            ),
            RequestKind::FinalizedByRound { commitment, round } => (
                Key::Block(commitment),
                Annotation::Finalized(Finalized::ByRound { round }),
            ),
        };
        let span = info_span!("marshal.resolver.fetch", key = %key);
        ResolverFetch {
            key,
            subscriber,
            span,
        }
    }
}

impl<D: Digest> From<Request<D>> for ResolverFetch<Key<D>, Annotation> {
    fn from(fetch: Request<D>) -> Self {
        fetch.into_inner()
    }
}

/// Returns a predicate that keeps resolver requests above the processed height floor.
///
/// Unrelated requests are retained. Height-bound requests are pruned once the
/// processed height reaches them.
pub(crate) fn above_height_floor<D: Digest>(
    height: Height,
) -> impl Fn(&Key<D>, &Annotation) -> bool + Send + 'static {
    move |request, annotation| match (request, annotation) {
        (Key::Finalized { height: requested }, _) => *requested > height,
        (
            Key::Block(_),
            Annotation::Untrusted {
                height: requested, ..
            }
            | Annotation::Certified { height: requested }
            | Annotation::Finalized(Finalized::ByHeight { height: requested }),
        ) => *requested > height,
        _ => true,
    }
}

/// Returns a predicate that keeps resolver requests above the processed round floor.
///
/// Unrelated requests are retained. Round-bound requests are pruned once the
/// processed round floor covers them.
pub(crate) fn above_round_floor<D: Digest>(
    cutoff: Cutoff,
) -> impl Fn(&Key<D>, &Annotation) -> bool + Send + 'static {
    move |request, annotation| match (request, annotation) {
        (Key::Notarized { round: requested }, _) => !cutoff.covers(*requested),
        (
            Key::Block(_),
            Annotation::Notarization { round: requested }
            | Annotation::Finalized(Finalized::ByRound { round: requested })
            | Annotation::Untrusted {
                round: Some(requested),
                ..
            },
        ) => !cutoff.covers(*requested),
        _ => true,
    }
}

impl<D: Digest> Write for Key<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.subject().write(buf);
        match self {
            Self::Block(commitment) => commitment.write(buf),
            Self::Finalized { height } => height.write(buf),
            Self::Notarized { round } => round.write(buf),
        }
    }
}

impl<D: Digest> Read for Key<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let request = match u8::read(buf)? {
            BLOCK_REQUEST => Self::Block(D::read(buf)?),
            FINALIZED_REQUEST => Self::Finalized {
                height: Height::read(buf)?,
            },
            NOTARIZED_REQUEST => Self::Notarized {
                round: Round::read(buf)?,
            },
            i => return Err(CodecError::InvalidEnum(i)),
        };
        Ok(request)
    }
}

impl<D: Digest> EncodeSize for Key<D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Block(commitment) => commitment.encode_size(),
            Self::Finalized { height } => height.encode_size(),
            Self::Notarized { round } => round.encode_size(),
        }
    }
}

impl<D: Digest> MaxEncodeSize for Key<D> {
    // A subject and the widest of a commitment, a height, and a round.
    const MAX_ENCODE_SIZE: usize = u8::SIZE
        + max(
            max(D::SIZE, Height::MAX_ENCODE_SIZE),
            Round::MAX_ENCODE_SIZE,
        );
}

impl<D: Digest> Span for Key<D> {}

impl<D: Digest> PartialEq for Key<D> {
    fn eq(&self, other: &Self) -> bool {
        match (&self, &other) {
            (Self::Block(a), Self::Block(b)) => a == b,
            (Self::Finalized { height: a }, Self::Finalized { height: b }) => a == b,
            (Self::Notarized { round: a }, Self::Notarized { round: b }) => a == b,
            _ => false,
        }
    }
}

impl<D: Digest> Eq for Key<D> {}

impl<D: Digest> Ord for Key<D> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (&self, &other) {
            (Self::Block(a), Self::Block(b)) => a.cmp(b),
            (Self::Finalized { height: a }, Self::Finalized { height: b }) => a.cmp(b),
            (Self::Notarized { round: a }, Self::Notarized { round: b }) => a.cmp(b),
            (a, b) => a.subject().cmp(&b.subject()),
        }
    }
}

impl<D: Digest> PartialOrd for Key<D> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<D: Digest> Hash for Key<D> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.subject().hash(state);
        match self {
            Self::Block(commitment) => commitment.hash(state),
            Self::Finalized { height } => height.hash(state),
            Self::Notarized { round } => round.hash(state),
        }
    }
}

impl<D: Digest> Display for Key<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block(commitment) => write!(f, "Block({commitment:?})"),
            Self::Finalized { height } => write!(f, "Finalized({height:?})"),
            Self::Notarized { round } => write!(f, "Notarized({round:?})"),
        }
    }
}

impl<D: Digest> Debug for Key<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block(commitment) => write!(f, "Block({commitment:?})"),
            Self::Finalized { height } => write!(f, "Finalized({height:?})"),
            Self::Notarized { round } => write!(f, "Notarized({round:?})"),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest> arbitrary::Arbitrary<'_> for Key<D>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let choice = u.int_in_range(0..=2)?;
        match choice {
            0 => Ok(Self::Block(u.arbitrary()?)),
            1 => Ok(Self::Finalized {
                height: u.arbitrary()?,
            }),
            2 => Ok(Self::Notarized {
                round: u.arbitrary()?,
            }),
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Epoch, View};
    use commonware_codec::{Encode, ReadExt};
    use commonware_cryptography::{
        Hasher as _,
        sha256::{Digest as Sha256Digest, Sha256},
    };
    use commonware_utils::vec::NonEmptyVec;
    use std::collections::BTreeSet;

    type D = Sha256Digest;

    #[test]
    fn handle_retains_open_deliveries_only() {
        let mut overflow = Pending::<D>::default();
        let deliver = |height: u64, response| Message::Deliver {
            delivery: Delivery {
                key: Key::Finalized {
                    height: Height::new(height),
                },
                subscribers: NonEmptyVec::new((
                    Annotation::Finalized(Finalized::ByHeight {
                        height: Height::new(height),
                    }),
                    tracing::Span::none(),
                )),
            },
            value: Bytes::new(),
            response,
        };

        // An overflowed produce request is dropped and its requester sees the
        // closed response.
        let (response, mut produce) = oneshot::channel();
        Message::handle(
            &mut overflow,
            Message::Produce {
                key: Key::Finalized {
                    height: Height::new(1),
                },
                response,
            },
        );
        assert!(matches!(
            produce.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));

        // Deliveries are retained, and drain skips one whose requester left.
        let (response, closed) = oneshot::channel();
        Message::handle(&mut overflow, deliver(2, response));
        let (response, _open) = oneshot::channel();
        Message::handle(&mut overflow, deliver(3, response));
        drop(closed);

        let mut messages = Vec::new();
        Overflow::drain(&mut overflow, |message| {
            messages.push(message);
            None
        });
        assert_eq!(messages.len(), 1);
        assert!(matches!(
            messages.pop(),
            Some(Message::Deliver {
                delivery: Delivery {
                    key: Key::Finalized { height },
                    ..
                },
                ..
            }) if height == Height::new(3)
        ));
    }

    #[test]
    fn test_cross_variant_hash_differs() {
        use std::{
            collections::hash_map::DefaultHasher,
            hash::{Hash, Hasher},
        };

        fn hash_of<T: Hash>(t: &T) -> u64 {
            let mut h = DefaultHasher::new();
            t.hash(&mut h);
            h.finish()
        }

        let finalized = Key::<D>::Finalized {
            height: Height::new(1),
        };
        let notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(0), View::new(1)),
        };
        assert_ne!(hash_of(&finalized), hash_of(&notarized));
    }

    #[test]
    fn test_subject_block_encoding() {
        let commitment = Sha256::hash(&[b"test"]);
        let request = Key::<D>::Block(commitment);

        // Test encoding
        let encoded = request.encode();
        assert_eq!(encoded.len(), 33); // 1 byte for enum variant + 32 bytes for commitment
        assert_eq!(encoded[0], 0); // Block variant

        // Test decoding
        let mut buf = encoded;
        let decoded = Key::<D>::read(&mut buf).unwrap();
        assert_eq!(request, decoded);
        assert_eq!(decoded, Key::Block(commitment));
    }

    #[test]
    fn test_subject_finalized_encoding() {
        let height = Height::new(12345u64);
        let request = Key::<D>::Finalized { height };

        // Test encoding
        let encoded = request.encode();
        assert_eq!(encoded[0], 1); // Finalized variant

        // Test decoding
        let mut buf = encoded;
        let decoded = Key::<D>::read(&mut buf).unwrap();
        assert_eq!(request, decoded);
        assert_eq!(decoded, Key::Finalized { height });
    }

    #[test]
    fn test_subject_notarized_encoding() {
        let round = Round::new(Epoch::new(67890), View::new(12345));
        let request = Key::<D>::Notarized { round };

        // Test encoding
        let encoded = request.encode();
        assert_eq!(encoded[0], 2); // Notarized variant

        // Test decoding
        let mut buf = encoded;
        let decoded = Key::<D>::read(&mut buf).unwrap();
        assert_eq!(request, decoded);
        assert_eq!(decoded, Key::Notarized { round });
    }

    #[test]
    fn test_key_max_encode_size() {
        // The limit is the widest encoding of any variant at its widest value.
        let widest = [
            Key::<D>::Block(Sha256::hash(&[b"test"])),
            Key::<D>::Finalized {
                height: Height::new(u64::MAX),
            },
            Key::<D>::Notarized {
                round: Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)),
            },
        ]
        .iter()
        .map(|key| key.encode().len())
        .max()
        .unwrap();
        assert_eq!(Key::<D>::MAX_ENCODE_SIZE, widest);
    }

    #[test]
    fn test_subject_decode_rejects_invalid_enum_tag() {
        let bad = [3u8];
        let mut buf = commonware_codec::Copying(&bad);
        assert!(matches!(
            Key::<D>::read(&mut buf),
            Err(CodecError::InvalidEnum(3))
        ));
    }

    #[test]
    fn test_subject_hash() {
        use std::collections::HashSet;

        let r1 = Key::<D>::Finalized {
            height: Height::new(100),
        };
        let r2 = Key::<D>::Finalized {
            height: Height::new(100),
        };
        let r3 = Key::<D>::Finalized {
            height: Height::new(200),
        };

        let mut set = HashSet::new();
        set.insert(r1);
        assert!(!set.insert(r2)); // Should not insert duplicate
        assert!(set.insert(r3)); // Should insert different value
    }

    #[test]
    fn test_height_floor_predicate() {
        let floor = Height::new(100);
        let higher_finalized = Key::<D>::Finalized {
            height: Height::new(200),
        };
        let notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(150)),
        };
        let block = Key::<D>::Block(Sha256::hash(&[b"block"]));
        let stale_finalized = Annotation::Finalized(Finalized::ByHeight {
            height: Height::new(100),
        });
        let fresh_certified = Annotation::Certified {
            height: Height::new(101),
        };
        let stale_certified = Annotation::Certified {
            height: Height::new(100),
        };
        let fresh_untrusted = Annotation::Untrusted {
            height: Height::new(101),
            round: None,
        };
        let stale_untrusted = Annotation::Untrusted {
            height: Height::new(100),
            round: None,
        };
        let stale_untrusted_at_later_round = Annotation::Untrusted {
            height: Height::new(100),
            round: Some(Round::new(Epoch::new(333), View::new(150))),
        };

        let predicate = above_height_floor(floor);
        assert!(predicate(
            &higher_finalized,
            &Annotation::Finalized(Finalized::ByHeight {
                height: Height::new(200),
            })
        ));
        assert!(predicate(
            &notarized,
            &Annotation::Notarization {
                round: Round::new(Epoch::new(333), View::new(150)),
            }
        ));
        assert!(predicate(&block, &fresh_certified));
        assert!(predicate(&block, &fresh_untrusted));

        let same_height = Key::<D>::Finalized {
            height: Height::new(100),
        };
        assert!(!predicate(
            &same_height,
            &Annotation::Finalized(Finalized::ByHeight {
                height: Height::new(100),
            })
        ));
        assert!(!predicate(&block, &stale_finalized));
        assert!(!predicate(&block, &stale_certified));
        assert!(!predicate(&block, &stale_untrusted));
        assert!(!predicate(&block, &stale_untrusted_at_later_round));
    }

    #[test]
    fn test_round_floor_predicate() {
        let cutoff = Cutoff::Round(Round::new(Epoch::new(1), View::new(10)));
        let block = Key::<D>::Block(Sha256::hash(&[b"block"]));
        let higher_notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(1), View::new(11)),
        };
        let same_notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(1), View::new(10)),
        };
        let finalized = Key::<D>::Finalized {
            height: Height::new(100),
        };
        let untrusted = |round| Annotation::Untrusted {
            height: Height::new(100),
            round,
        };

        let predicate = above_round_floor(cutoff);
        assert!(predicate(
            &higher_notarized,
            &Annotation::Notarization {
                round: Round::new(Epoch::new(1), View::new(11)),
            }
        ));
        assert!(predicate(
            &finalized,
            &Annotation::Finalized(Finalized::ByHeight {
                height: Height::new(100),
            })
        ));
        assert!(predicate(
            &block,
            &Annotation::Finalized(Finalized::ByRound {
                round: Round::new(Epoch::new(1), View::new(11)),
            })
        ));
        assert!(predicate(
            &block,
            &untrusted(Some(Round::new(Epoch::new(1), View::new(11))))
        ));
        assert!(predicate(&block, &untrusted(None)));
        assert!(!predicate(
            &same_notarized,
            &Annotation::Notarization {
                round: Round::new(Epoch::new(1), View::new(10)),
            }
        ));
        assert!(!predicate(
            &block,
            &Annotation::Finalized(Finalized::ByRound {
                round: Round::new(Epoch::new(1), View::new(10)),
            })
        ));
        assert!(!predicate(
            &block,
            &untrusted(Some(Round::new(Epoch::new(1), View::new(10))))
        ));
    }

    #[test]
    fn test_epoch_round_floor_predicate() {
        let predicate = above_round_floor::<D>(Cutoff::Epoch(Epoch::new(1)));
        let block = Key::<D>::Block(Sha256::hash(&[b"block"]));
        let notarized = |round| {
            (
                Key::<D>::Notarized { round },
                Annotation::Notarization { round },
            )
        };
        let by_round = |round| Annotation::Finalized(Finalized::ByRound { round });
        let untrusted = |round| Annotation::Untrusted {
            height: Height::new(100),
            round: Some(round),
        };

        // Every round of the covered epoch is pruned, through its last view.
        for round in [
            Round::new(Epoch::new(1), View::zero()),
            Round::new(Epoch::new(1), View::new(u64::MAX)),
        ] {
            let (key, annotation) = notarized(round);
            assert!(!predicate(&key, &annotation));
            assert!(!predicate(&block, &by_round(round)));
            assert!(!predicate(&block, &untrusted(round)));
        }

        // The next epoch's first round and height-bound requests are retained.
        let next = Round::new(Epoch::new(2), View::zero());
        let (key, annotation) = notarized(next);
        assert!(predicate(&key, &annotation));
        assert!(predicate(&block, &by_round(next)));
        assert!(predicate(&block, &untrusted(next)));
        assert!(predicate(
            &Key::<D>::Finalized {
                height: Height::new(100),
            },
            &Annotation::Finalized(Finalized::ByHeight {
                height: Height::new(100),
            })
        ));
    }

    #[test]
    fn test_encode_size() {
        let commitment = Sha256::hash(&[&[0u8; 32]]);
        let r1 = Key::<D>::Block(commitment);
        let r2 = Key::<D>::Finalized {
            height: Height::new(u64::MAX),
        };
        let r3 = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(0)),
        };

        // Verify encode_size matches actual encoded length
        assert_eq!(r1.encode_size(), r1.encode().len());
        assert_eq!(r2.encode_size(), r2.encode().len());
        assert_eq!(r3.encode_size(), r3.encode().len());
    }

    #[test]
    fn test_request_ord_same_variant() {
        // Test ordering within the same variant
        let commitment1 = Sha256::hash(&[b"test1"]);
        let commitment2 = Sha256::hash(&[b"test2"]);
        let block1 = Key::<D>::Block(commitment1);
        let block2 = Key::<D>::Block(commitment2);

        // Block ordering depends on commitment ordering
        if commitment1 < commitment2 {
            assert!(block1 < block2);
            assert!(block2 > block1);
        } else {
            assert!(block1 > block2);
            assert!(block2 < block1);
        }

        // Finalized ordering by height
        let fin1 = Key::<D>::Finalized {
            height: Height::new(100),
        };
        let fin2 = Key::<D>::Finalized {
            height: Height::new(200),
        };
        let fin3 = Key::<D>::Finalized {
            height: Height::new(200),
        };

        assert!(fin1 < fin2);
        assert!(fin2 > fin1);
        assert_eq!(fin2.cmp(&fin3), std::cmp::Ordering::Equal);

        // Notarized ordering by view
        let not1 = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(50)),
        };
        let not2 = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(150)),
        };
        let not3 = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(150)),
        };

        assert!(not1 < not2);
        assert!(not2 > not1);
        assert_eq!(not2.cmp(&not3), std::cmp::Ordering::Equal);
    }

    #[test]
    fn test_request_ord_cross_variant() {
        let commitment = Sha256::hash(&[b"test"]);
        let block = Key::<D>::Block(commitment);
        let finalized = Key::<D>::Finalized {
            height: Height::new(100),
        };
        let notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(200)),
        };

        // Block < Finalized < Notarized
        assert!(block < finalized);
        assert!(block < notarized);
        assert!(finalized < notarized);

        assert!(finalized > block);
        assert!(notarized > block);
        assert!(notarized > finalized);

        // Test all combinations
        assert_eq!(block.cmp(&finalized), std::cmp::Ordering::Less);
        assert_eq!(block.cmp(&notarized), std::cmp::Ordering::Less);
        assert_eq!(finalized.cmp(&notarized), std::cmp::Ordering::Less);
        assert_eq!(finalized.cmp(&block), std::cmp::Ordering::Greater);
        assert_eq!(notarized.cmp(&block), std::cmp::Ordering::Greater);
        assert_eq!(notarized.cmp(&finalized), std::cmp::Ordering::Greater);
    }

    #[test]
    fn test_request_partial_ord() {
        let commitment1 = Sha256::hash(&[b"test1"]);
        let commitment2 = Sha256::hash(&[b"test2"]);
        let block1 = Key::<D>::Block(commitment1);
        let block2 = Key::<D>::Block(commitment2);
        let finalized = Key::<D>::Finalized {
            height: Height::new(100),
        };
        let notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(200)),
        };

        // PartialOrd should always return Some
        assert!(block1.partial_cmp(&block2).is_some());
        assert!(block1.partial_cmp(&finalized).is_some());
        assert!(finalized.partial_cmp(&notarized).is_some());

        // Verify consistency with Ord
        assert_eq!(
            block1.partial_cmp(&finalized),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            finalized.partial_cmp(&notarized),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            notarized.partial_cmp(&block1),
            Some(std::cmp::Ordering::Greater)
        );
    }

    #[test]
    fn test_request_ord_sorting() {
        let commitment1 = Sha256::hash(&[b"a"]);
        let commitment2 = Sha256::hash(&[b"b"]);
        let commitment3 = Sha256::hash(&[b"c"]);

        let requests = vec![
            Key::<D>::Notarized {
                round: Round::new(Epoch::new(333), View::new(300)),
            },
            Key::<D>::Block(commitment2),
            Key::<D>::Finalized {
                height: Height::new(200),
            },
            Key::<D>::Block(commitment1),
            Key::<D>::Notarized {
                round: Round::new(Epoch::new(333), View::new(250)),
            },
            Key::<D>::Finalized {
                height: Height::new(100),
            },
            Key::<D>::Block(commitment3),
        ];

        // Sort using BTreeSet (uses Ord)
        let sorted: Vec<_> = requests
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        // Verify order: all Blocks first (sorted by commitment), then Finalized (by height), then Notarized (by view)
        assert_eq!(sorted.len(), 7);

        // Check that all blocks come first
        assert!(matches!(sorted[0], Key::<D>::Block(_)));
        assert!(matches!(sorted[1], Key::<D>::Block(_)));
        assert!(matches!(sorted[2], Key::<D>::Block(_)));

        // Check that finalized come next
        assert_eq!(
            sorted[3],
            Key::<D>::Finalized {
                height: Height::new(100)
            }
        );
        assert_eq!(
            sorted[4],
            Key::<D>::Finalized {
                height: Height::new(200)
            }
        );

        // Check that notarized come last
        assert_eq!(
            sorted[5],
            Key::<D>::Notarized {
                round: Round::new(Epoch::new(333), View::new(250))
            }
        );
        assert_eq!(
            sorted[6],
            Key::<D>::Notarized {
                round: Round::new(Epoch::new(333), View::new(300))
            }
        );
    }

    #[test]
    fn test_request_ord_edge_cases() {
        // Test with extreme values
        let min_finalized = Key::<D>::Finalized {
            height: Height::new(0),
        };
        let max_finalized = Key::<D>::Finalized {
            height: Height::new(u64::MAX),
        };
        let min_notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(0)),
        };
        let max_notarized = Key::<D>::Notarized {
            round: Round::new(Epoch::new(333), View::new(u64::MAX)),
        };

        assert!(min_finalized < max_finalized);
        assert!(min_notarized < max_notarized);
        assert!(max_finalized < min_notarized);

        // Test self-comparison
        let commitment = Sha256::hash(&[b"self"]);
        let block = Key::<D>::Block(commitment);
        assert_eq!(block.cmp(&block), std::cmp::Ordering::Equal);
        assert_eq!(min_finalized.cmp(&min_finalized), std::cmp::Ordering::Equal);
        assert_eq!(max_notarized.cmp(&max_notarized), std::cmp::Ordering::Equal);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Key<D>>
        }
    }
}
