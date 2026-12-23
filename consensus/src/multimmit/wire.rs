//! Versioned wire envelope and per-plane message unions for one Multimmit epoch.
//!
//! Every network plane carries [`Envelope`]-framed canonical payloads. The envelope binds the wire
//! version and epoch before any payload bytes are decoded, so traffic for another epoch is rejected
//! without allocating payload state. Payload unions reuse the canonical protocol codecs from
//! [`crate::multimmit::types`]. Decoding rejects trailing bytes, non-canonical values, and any
//! count or byte bound above the epoch codec profile.

use crate::{
    multimmit::{
        scheme::Scheme,
        types::{
            Artifact, ChainId, CodecConfig, DaCertificate, DaVote, Lqc, NoVote, Nullification,
            Nullify, SignedLeaderBlock, SignedTransactionBlock, Vote, Vqc,
        },
    },
    types::Epoch,
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Decode as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt, Write,
};
use commonware_cryptography::{Digest, Hasher};
use commonware_runtime::telemetry::metrics::EncodeLabelValue;
#[cfg(any(test, feature = "mocks"))]
use std::iter::once;

/// The Multimmit wire-format version.
pub const WIRE_VERSION: u8 = 0;

// Data-plane message tags.
const DATA_BLOCK: u8 = 0;
const DATA_DA_VOTE: u8 = 1;
const DATA_DA_CERTIFICATE: u8 = 2;

// Consensus-plane message tags.
const CONSENSUS_PROPOSAL: u8 = 0;
const CONSENSUS_VOTE: u8 = 1;
const CONSENSUS_NOVOTE: u8 = 2;
const CONSENSUS_NULLIFY: u8 = 3;

// Tags for whether a proposal attaches its parent V-QC.
const PARENT_OMITTED: u8 = 0;
const PARENT_ATTACHED: u8 = 1;

// Certificate-plane message tags.
const CERTIFICATE_NULLIFICATION: u8 = 0;
const CERTIFICATE_VQC: u8 = 1;
const CERTIFICATE_LQC: u8 = 2;

/// A network plane: one registered channel with its own message union and frame bound.
///
/// Separate planes keep bulk data from delaying the messages a round waits on.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, EncodeLabelValue)]
pub enum Plane {
    /// Transaction-block headers, DA shares, and DA certificates.
    Data = 0,
    /// Leader proposals, votes, novotes, and nullify shares.
    Consensus = 1,
    /// Recovered nullifications, V-QCs, and L-QCs.
    Certificate = 2,
}

impl Plane {
    /// Every plane, in discriminant order.
    pub const ALL: [Self; 3] = [Self::Data, Self::Consensus, Self::Certificate];

    /// Returns the plane served after this one in fair rotation.
    pub const fn next(self) -> Self {
        match self {
            Self::Consensus => Self::Certificate,
            Self::Certificate => Self::Data,
            Self::Data => Self::Consensus,
        }
    }

    /// Returns every plane once in rotation order, starting with this one.
    pub const fn rotation(self) -> [Self; 3] {
        [self, self.next(), self.next().next()]
    }

    /// Returns the plane's lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Consensus => "consensus",
            Self::Certificate => "certificate",
        }
    }

    /// Returns whether the plane carries artifacts the round waits on.
    ///
    /// Every consensus and certificate plane artifact is [view-critical](Artifact::view_critical),
    /// and no data plane artifact is.
    pub const fn view_critical(self) -> bool {
        !matches!(self, Self::Data)
    }
}

/// Decode configuration: frame size cap, expected epoch, and payload bounds.
#[derive(Clone, Debug)]
pub struct EnvelopeConfig<C> {
    /// Maximum encoded bytes accepted for the complete envelope.
    pub max_frame_bytes: usize,
    /// The engine's immutable epoch.
    pub epoch: Epoch,
    /// Bounded payload decode configuration.
    pub payload: C,
}

/// A wire frame bound to the wire version and one epoch.
///
/// Decoding fails before payload bytes are touched unless the frame names the exact expected
/// epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Envelope<M> {
    epoch: Epoch,
    payload: M,
}

impl<M> Envelope<M> {
    /// Frames `payload` for one epoch.
    pub const fn new(epoch: Epoch, payload: M) -> Self {
        Self { epoch, payload }
    }

    /// Returns the framed payload.
    pub fn into_payload(self) -> M {
        self.payload
    }
}

impl<M: Write> Write for Envelope<M> {
    fn write(&self, buf: &mut impl BufMut) {
        WIRE_VERSION.write(buf);
        self.epoch.write(buf);
        self.payload.write(buf);
    }
}

impl<M: EncodeSize> EncodeSize for Envelope<M> {
    fn encode_size(&self) -> usize {
        WIRE_VERSION.encode_size() + self.epoch.encode_size() + self.payload.encode_size()
    }
}

impl<M: Read> Read for Envelope<M> {
    type Cfg = EnvelopeConfig<M::Cfg>;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        if buf.remaining() > cfg.max_frame_bytes {
            return Err(CodecError::InvalidLength(buf.remaining()));
        }
        if u8::read(buf)? != WIRE_VERSION {
            return Err(CodecError::Invalid(
                "consensus::multimmit::wire::Envelope",
                "unsupported wire version",
            ));
        }
        let epoch = Epoch::read(buf)?;
        if epoch != cfg.epoch {
            return Err(CodecError::Invalid(
                "consensus::multimmit::wire::Envelope",
                "wrong epoch",
            ));
        }
        Ok(Self {
            epoch,
            payload: M::read_cfg(buf, &cfg.payload)?,
        })
    }
}

/// The encoding shared by owned messages and the artifacts held by the voter.
/// Borrowing the fields lets egress frame a proposal without cloning either proof.
enum MessageRef<'a, S: Scheme, D: Digest> {
    Proposal {
        parent: Option<&'a Vqc<S, D>>,
        block: &'a SignedLeaderBlock<S, D>,
    },
    Block(&'a SignedTransactionBlock<S, D>),
    DaVote(&'a DaVote<S, D>),
    DaCertificate(&'a DaCertificate<S, D>),
    Vote(&'a Vote<S, D>),
    NoVote(&'a NoVote<S>),
    Nullify(&'a Nullify<S>),
    Nullification(&'a Nullification<S>),
    Vqc(&'a Vqc<S, D>),
    Lqc(&'a Lqc<S, D>),
}

impl<S: Scheme, D: Digest> Write for MessageRef<'_, S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Proposal { parent, block } => {
                CONSENSUS_PROPOSAL.write(buf);
                match parent {
                    None => PARENT_OMITTED.write(buf),
                    Some(parent) => {
                        PARENT_ATTACHED.write(buf);
                        parent.write(buf);
                    }
                }
                block.write(buf);
            }
            Self::Block(value) => {
                DATA_BLOCK.write(buf);
                value.write(buf);
            }
            Self::DaVote(value) => {
                DATA_DA_VOTE.write(buf);
                value.write(buf);
            }
            Self::DaCertificate(value) => {
                DATA_DA_CERTIFICATE.write(buf);
                value.write(buf);
            }
            Self::Vote(value) => {
                CONSENSUS_VOTE.write(buf);
                value.write(buf);
            }
            Self::NoVote(value) => {
                CONSENSUS_NOVOTE.write(buf);
                value.write(buf);
            }
            Self::Nullify(value) => {
                CONSENSUS_NULLIFY.write(buf);
                value.write(buf);
            }
            Self::Nullification(value) => {
                CERTIFICATE_NULLIFICATION.write(buf);
                value.write(buf);
            }
            Self::Vqc(value) => {
                CERTIFICATE_VQC.write(buf);
                value.write(buf);
            }
            Self::Lqc(value) => {
                CERTIFICATE_LQC.write(buf);
                value.write(buf);
            }
        }
    }
}

impl<S: Scheme, D: Digest> EncodeSize for MessageRef<'_, S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Proposal { parent, block } => {
                1 + parent.map_or(0, EncodeSize::encode_size) + block.encode_size()
            }
            Self::Block(value) => value.encode_size(),
            Self::DaVote(value) => value.encode_size(),
            Self::DaCertificate(value) => value.encode_size(),
            Self::Vote(value) => value.encode_size(),
            Self::NoVote(value) => value.encode_size(),
            Self::Nullify(value) => value.encode_size(),
            Self::Nullification(value) => value.encode_size(),
            Self::Vqc(value) => value.encode_size(),
            Self::Lqc(value) => value.encode_size(),
        }
    }
}

/// A message together with the exact bytes consumed by its artifact readers.
/// Positions count back from the end of the frame, independent of its prefix.
pub(crate) struct Decoded<M> {
    message: M,
    parent_start: usize,
    start: usize,
    end: usize,
}

impl<M> Decoded<M> {
    const fn single(message: M, start: usize, end: usize) -> Self {
        Self {
            message,
            parent_start: start,
            start,
            end,
        }
    }

    /// Decode the whole frame before exposing the bytes covered by each ID.
    /// The parent slice is empty unless this is a proposal with an attached V-QC.
    pub(crate) fn decode_frame<'a>(
        frame: &'a (impl Buf + Clone + AsRef<[u8]>),
        config: &EnvelopeConfig<CodecConfig>,
    ) -> Result<(M, &'a [u8], &'a [u8]), CodecError>
    where
        Self: Read<Cfg = CodecConfig>,
    {
        let decoded = Envelope::<Self>::decode_cfg(frame.clone(), config)?.into_payload();
        let bytes = frame.as_ref();
        let start = bytes.len() - decoded.start;
        let parent = &bytes[bytes.len() - decoded.parent_start..start];
        let artifact = &bytes[start..bytes.len() - decoded.end];
        Ok((decoded.message, artifact, parent))
    }
}

/// A data-plane message: producer chains and data availability.
///
/// Decoding rejects a message addressed to a producer chain outside the epoch codec profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataMessage<S: Scheme, D: Digest> {
    /// See [`Artifact::TransactionBlock`].
    Block(SignedTransactionBlock<S, D>),
    /// See [`Artifact::DaVote`].
    DaVote(DaVote<S, D>),
    /// See [`Artifact::DaCertificate`].
    DaCertificate(DaCertificate<S, D>),
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Scheme, D: Digest> arbitrary::Arbitrary<'a> for DataMessage<S, D>
where
    SignedTransactionBlock<S, D>: arbitrary::Arbitrary<'a>,
    DaVote<S, D>: arbitrary::Arbitrary<'a>,
    DaCertificate<S, D>: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=2)? {
            0 => Ok(Self::Block(u.arbitrary()?)),
            1 => Ok(Self::DaVote(u.arbitrary()?)),
            2 => Ok(Self::DaCertificate(u.arbitrary()?)),
            _ => unreachable!("generated data-message tag must be at most 2"),
        }
    }
}

impl<S: Scheme, D: Digest> DataMessage<S, D> {
    const fn borrowed(&self) -> MessageRef<'_, S, D> {
        match self {
            Self::Block(value) => MessageRef::Block(value),
            Self::DaVote(value) => MessageRef::DaVote(value),
            Self::DaCertificate(value) => MessageRef::DaCertificate(value),
        }
    }

    /// Returns the producer chain addressed by this message.
    pub const fn chain(&self) -> ChainId {
        match self {
            Self::Block(block) => block.header().chain(),
            Self::DaVote(vote) => vote.header().chain(),
            Self::DaCertificate(certificate) => certificate.header().chain(),
        }
    }

    /// Returns this message's untrusted artifact.
    pub fn into_artifact(self) -> Artifact<S, D> {
        match self {
            Self::Block(block) => Artifact::TransactionBlock(block),
            Self::DaVote(vote) => Artifact::DaVote(vote),
            Self::DaCertificate(certificate) => Artifact::DaCertificate(certificate),
        }
    }
}

impl<S: Scheme, D: Digest> Write for DataMessage<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.borrowed().write(buf);
    }
}

impl<S: Scheme, D: Digest> EncodeSize for DataMessage<S, D> {
    fn encode_size(&self) -> usize {
        self.borrowed().encode_size()
    }
}

impl<S: Scheme, D: Digest> Read for DataMessage<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Decoded::<Self>::read_cfg(buf, codec)?.message)
    }
}

impl<S: Scheme, D: Digest> Read for Decoded<DataMessage<S, D>> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &Self::Cfg) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        let start = buf.remaining();
        let message = match tag {
            DATA_BLOCK => DataMessage::Block(SignedTransactionBlock::read(buf)?),
            DATA_DA_VOTE => DataMessage::DaVote(DaVote::read(buf)?),
            DATA_DA_CERTIFICATE => DataMessage::DaCertificate(DaCertificate::read_cfg(buf, codec)?),
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        if message.chain().get() as usize >= codec.chains() {
            return Err(CodecError::Invalid(
                "consensus::multimmit::wire::DataMessage",
                "chain outside the epoch",
            ));
        }
        Ok(Self::single(message, start, buf.remaining()))
    }
}

/// A consensus-plane message: proposals, votes, abstentions, and nullify shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusMessage<S: Scheme, D: Digest> {
    /// A signed leader proposal, optionally carrying the parent V-QC it references.
    Proposal {
        /// The parent certificate, omitted for genesis or when the exact broadcast is still live.
        parent: Option<Box<Vqc<S, D>>>,
        /// See [`Artifact::LeaderBlock`].
        block: Box<SignedLeaderBlock<S, D>>,
    },
    /// See [`Artifact::Vote`].
    Vote(Vote<S, D>),
    /// See [`Artifact::NoVote`].
    NoVote(NoVote<S>),
    /// See [`Artifact::Nullify`].
    Nullify(Nullify<S>),
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Scheme, D: Digest> arbitrary::Arbitrary<'a> for ConsensusMessage<S, D>
where
    Vqc<S, D>: arbitrary::Arbitrary<'a>,
    SignedLeaderBlock<S, D>: arbitrary::Arbitrary<'a>,
    Vote<S, D>: arbitrary::Arbitrary<'a>,
    NoVote<S>: arbitrary::Arbitrary<'a>,
    Nullify<S>: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=4)? {
            0 => Ok(Self::Proposal {
                parent: None,
                block: Box::new(u.arbitrary()?),
            }),
            1 => Ok(Self::Proposal {
                parent: Some(Box::new(u.arbitrary()?)),
                block: Box::new(u.arbitrary()?),
            }),
            2 => Ok(Self::Vote(u.arbitrary()?)),
            3 => Ok(Self::NoVote(u.arbitrary()?)),
            4 => Ok(Self::Nullify(u.arbitrary()?)),
            _ => unreachable!("generated consensus-message tag must be at most 4"),
        }
    }
}

impl<S: Scheme, D: Digest> ConsensusMessage<S, D> {
    fn borrowed(&self) -> MessageRef<'_, S, D> {
        match self {
            Self::Proposal { parent, block } => MessageRef::Proposal {
                parent: parent.as_deref(),
                block,
            },
            Self::Vote(value) => MessageRef::Vote(value),
            Self::NoVote(value) => MessageRef::NoVote(value),
            Self::Nullify(value) => MessageRef::Nullify(value),
        }
    }

    /// Returns this message's untrusted artifacts in observation order.
    ///
    /// An attached proposal parent precedes its leader block so the dependency is observed first.
    #[cfg(any(test, feature = "mocks"))]
    pub fn into_artifacts(self) -> impl Iterator<Item = Artifact<S, D>> {
        let (parent, artifact) = match self {
            Self::Proposal { parent, block } => {
                let parent = parent.map(|parent| Artifact::Vqc(*parent));
                (parent, Artifact::LeaderBlock(*block))
            }
            Self::Vote(vote) => (None, Artifact::Vote(vote)),
            Self::NoVote(vote) => (None, Artifact::NoVote(vote)),
            Self::Nullify(nullify) => (None, Artifact::Nullify(nullify)),
        };
        parent.into_iter().chain(once(artifact))
    }
}

impl<S: Scheme, D: Digest> Write for ConsensusMessage<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.borrowed().write(buf);
    }
}

impl<S: Scheme, D: Digest> EncodeSize for ConsensusMessage<S, D> {
    fn encode_size(&self) -> usize {
        self.borrowed().encode_size()
    }
}

impl<S: Scheme, D: Digest> Read for ConsensusMessage<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Decoded::<Self>::read_cfg(buf, codec)?.message)
    }
}

impl<S: Scheme, D: Digest> Read for Decoded<ConsensusMessage<S, D>> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &Self::Cfg) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        if tag == CONSENSUS_PROPOSAL {
            let parent_tag = u8::read(buf)?;
            let parent_start = buf.remaining();
            let parent = match parent_tag {
                PARENT_OMITTED => None,
                PARENT_ATTACHED => Some(Box::new(Vqc::read_cfg(buf, codec)?)),
                tag => return Err(CodecError::InvalidEnum(tag)),
            };
            let start = buf.remaining();
            let block = Box::new(SignedLeaderBlock::read_cfg(buf, codec)?);
            return Ok(Self {
                message: ConsensusMessage::Proposal { parent, block },
                parent_start,
                start,
                end: buf.remaining(),
            });
        }
        let start = buf.remaining();
        let message = match tag {
            CONSENSUS_VOTE => ConsensusMessage::Vote(Vote::read_cfg(buf, codec)?),
            CONSENSUS_NOVOTE => ConsensusMessage::NoVote(NoVote::read(buf)?),
            CONSENSUS_NULLIFY => ConsensusMessage::Nullify(Nullify::read(buf)?),
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        Ok(Self::single(message, start, buf.remaining()))
    }
}

/// A certificate-plane message carrying an exit or finality proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateMessage<S: Scheme, D: Digest> {
    /// See [`Artifact::Nullification`].
    Nullification(Nullification<S>),
    /// See [`Artifact::Vqc`].
    Vqc(Vqc<S, D>),
    /// See [`Artifact::Lqc`].
    Lqc(Lqc<S, D>),
}

#[cfg(feature = "arbitrary")]
impl<'a, S: Scheme, D: Digest> arbitrary::Arbitrary<'a> for CertificateMessage<S, D>
where
    Nullification<S>: arbitrary::Arbitrary<'a>,
    Vqc<S, D>: arbitrary::Arbitrary<'a>,
    Lqc<S, D>: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=2)? {
            0 => Ok(Self::Nullification(u.arbitrary()?)),
            1 => Ok(Self::Vqc(u.arbitrary()?)),
            2 => Ok(Self::Lqc(u.arbitrary()?)),
            _ => unreachable!("generated certificate-message tag must be at most 2"),
        }
    }
}

impl<S: Scheme, D: Digest> CertificateMessage<S, D> {
    const fn borrowed(&self) -> MessageRef<'_, S, D> {
        match self {
            Self::Nullification(value) => MessageRef::Nullification(value),
            Self::Vqc(value) => MessageRef::Vqc(value),
            Self::Lqc(value) => MessageRef::Lqc(value),
        }
    }

    /// Returns this message's untrusted artifact.
    pub fn into_artifact(self) -> Artifact<S, D> {
        match self {
            Self::Nullification(nullification) => Artifact::Nullification(nullification),
            Self::Vqc(certificate) => Artifact::Vqc(certificate),
            Self::Lqc(certificate) => Artifact::Lqc(certificate),
        }
    }
}

impl<S: Scheme, D: Digest> Write for CertificateMessage<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.borrowed().write(buf);
    }
}

impl<S: Scheme, D: Digest> EncodeSize for CertificateMessage<S, D> {
    fn encode_size(&self) -> usize {
        self.borrowed().encode_size()
    }
}

impl<S: Scheme, D: Digest> Read for CertificateMessage<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Decoded::<Self>::read_cfg(buf, codec)?.message)
    }
}

impl<S: Scheme, D: Digest> Read for Decoded<CertificateMessage<S, D>> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &Self::Cfg) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        let start = buf.remaining();
        let message = match tag {
            CERTIFICATE_NULLIFICATION => {
                CertificateMessage::Nullification(Nullification::read_cfg(buf, codec)?)
            }
            CERTIFICATE_VQC => CertificateMessage::Vqc(Vqc::read_cfg(buf, codec)?),
            CERTIFICATE_LQC => CertificateMessage::Lqc(Lqc::read_cfg(buf, codec)?),
            tag => return Err(CodecError::InvalidEnum(tag)),
        };
        Ok(Self::single(message, start, buf.remaining()))
    }
}

/// One artifact encoded in its epoch envelope, with the plane that carries it.
pub(crate) struct Frame<D: Digest> {
    /// The plane that carries the message.
    pub(crate) plane: Plane,
    /// The encoded envelope.
    pub(crate) bytes: Bytes,
    /// The transaction-block header digest to relay before publishing the block.
    pub(crate) relay: Option<D>,
}

impl<D: Digest> Frame<D> {
    /// Frames one non-proposal artifact for its ordinary plane.
    ///
    /// Leader blocks travel only as a proposal with their optional parent.
    pub(crate) fn artifact<H: Hasher<Digest = D>, S: Scheme>(
        epoch: Epoch,
        artifact: &Artifact<S, D>,
    ) -> Option<Self> {
        let (plane, message, relay) = match artifact {
            Artifact::LeaderBlock(_) => return None,
            Artifact::TransactionBlock(value) => (
                Plane::Data,
                MessageRef::Block(value),
                Some(value.header().digest::<H>()),
            ),
            Artifact::DaVote(value) => (Plane::Data, MessageRef::DaVote(value), None),
            Artifact::DaCertificate(value) => (Plane::Data, MessageRef::DaCertificate(value), None),
            Artifact::Vote(value) => (Plane::Consensus, MessageRef::Vote(value), None),
            Artifact::NoVote(value) => (Plane::Consensus, MessageRef::NoVote(value), None),
            Artifact::Nullify(value) => (Plane::Consensus, MessageRef::Nullify(value), None),
            Artifact::Nullification(value) => {
                (Plane::Certificate, MessageRef::Nullification(value), None)
            }
            Artifact::Vqc(value) => (Plane::Certificate, MessageRef::Vqc(value), None),
            Artifact::Lqc(value) => (Plane::Certificate, MessageRef::Lqc(value), None),
        };
        Some(Self {
            plane,
            bytes: Envelope::new(epoch, message).encode(),
            relay,
        })
    }

    /// Frames one leader proposal, carrying `parent` ahead of the block when present.
    pub(crate) fn proposal<S: Scheme>(
        epoch: Epoch,
        block: &SignedLeaderBlock<S, D>,
        parent: Option<&Vqc<S, D>>,
    ) -> Self {
        Self {
            plane: Plane::Consensus,
            bytes: Envelope::new(epoch, MessageRef::Proposal { parent, block }).encode(),
            relay: None,
        }
    }
}

/// Frame decoding and size checks for the three ingress channels.
#[cfg(any(test, feature = "mocks"))]
pub(crate) mod fuzz {
    use super::{CertificateMessage, ConsensusMessage, DataMessage, Envelope, EnvelopeConfig};
    use crate::{
        multimmit::{
            fuzz::ByteSchedule,
            mocks::{Committee, Fixture, FnDsa, MlDsa},
            scheme::Scheme,
            types::{ChainId, CodecConfig, PathLimits},
        },
        types::{Epoch, Participant, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Codec, Copying, Decode as _, Encode as _};
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
    use core::fmt::Debug;

    /// Frame bound for fuzzed envelopes, large enough for every template frame.
    const MAX_FRAME_BYTES: usize = 1024 * 1024;

    // Random bytes rarely form a valid epoch, nested counts, and signatures, so each case also
    // mutates a valid frame of one message family.
    thread_local! {
        static FN_DSA: Vec<Bytes> = signed_frames::<FnDsa>();
        static ML_DSA: Vec<Bytes> = signed_frames::<MlDsa>();
    }

    fn signed_frames<S: Fixture>() -> Vec<Bytes> {
        let committee = Committee::<S>::builder(7, 6)
            .producers(vec![Participant::new(0), Participant::new(1)])
            .limits(PathLimits::new(2, 1))
            .build();
        let epoch = Epoch::new(7);
        let view = View::new(1);
        let signer = Participant::new(2);
        let block = committee.signed_block(ChainId::new(0), Sha256::hash(&[b"body"]));
        let header = block.header().clone();
        let leader = committee.leader_block(view);
        let mut frames = Vec::new();
        for data in [
            DataMessage::Block(block),
            DataMessage::DaVote(committee.da_vote(signer, header.clone())),
            DataMessage::DaCertificate(committee.da_certificate(header)),
        ] {
            frames.push(Envelope::new(epoch, data).encode());
        }
        for consensus in [
            ConsensusMessage::Vote(committee.vote(signer, &leader)),
            ConsensusMessage::Proposal {
                block: Box::new(leader),
                parent: None,
            },
            ConsensusMessage::NoVote(committee.novote(signer, view)),
            ConsensusMessage::Nullify(committee.nullify(signer, view)),
        ] {
            frames.push(Envelope::new(epoch, consensus).encode());
        }
        for proof in [
            CertificateMessage::Nullification(committee.nullification(view)),
            CertificateMessage::Vqc(committee.vqc(view)),
            CertificateMessage::Lqc(committee.lqc(view)),
        ] {
            frames.push(Envelope::new(epoch, proof).encode());
        }
        frames
    }

    /// Decodes `input` as each plane's envelope and checks that accepted frames re-encode
    /// canonically.
    pub(crate) fn exercise(input: &[u8]) {
        let config = EnvelopeConfig {
            max_frame_bytes: MAX_FRAME_BYTES,
            epoch: Epoch::new(7),
            payload: CodecConfig::new(6, 2, PathLimits::new(2, 1)).unwrap(),
        };
        FN_DSA.with(|frames| exercise_suite::<FnDsa>(input, frames, &config));
        ML_DSA.with(|frames| exercise_suite::<MlDsa>(input, frames, &config));
    }

    /// Decodes `input` and a mutation of one of the valid `frames` under `S`.
    fn exercise_suite<S: Scheme>(
        input: &[u8],
        frames: &[Bytes],
        config: &EnvelopeConfig<CodecConfig>,
    ) {
        decode::<S>(input, config);

        // Flip a bit in, truncate, or extend a valid frame. An unmodified frame must decode.
        let mut schedule = ByteSchedule::cycling(input);
        let template = &frames[schedule.index() % frames.len()];
        let mut bytes = template.to_vec();
        let operation = schedule.byte() % 4;
        let at = usize::from(schedule.word()) % bytes.len();
        match operation {
            0 => bytes[at] ^= 1 << (schedule.byte() % 8),
            1 => bytes.truncate(at),
            2 => bytes.extend_from_slice(&schedule.take::<4>()),
            _ => {}
        }
        let accepted = decode::<S>(&bytes, config);
        if operation == 3 {
            assert!(accepted);
        }

        // A bound one byte below the frame rejects it.
        let tight = EnvelopeConfig {
            max_frame_bytes: bytes.len().saturating_sub(1),
            ..config.clone()
        };
        assert!(!decode::<S>(&bytes, &tight));
    }

    /// Returns whether any plane accepts `input`.
    fn decode<S: Scheme>(input: &[u8], config: &EnvelopeConfig<CodecConfig>) -> bool {
        roundtrip::<DataMessage<S, Sha256Digest>>(input, config)
            | roundtrip::<ConsensusMessage<S, Sha256Digest>>(input, config)
            | roundtrip::<CertificateMessage<S, Sha256Digest>>(input, config)
    }

    /// Returns whether `input` decodes as an `M` envelope. An accepted envelope must re-encode to
    /// `input`.
    fn roundtrip<M>(input: &[u8], config: &EnvelopeConfig<CodecConfig>) -> bool
    where
        M: Codec<Cfg = CodecConfig> + PartialEq + Debug,
    {
        if let Ok(envelope) = Envelope::<M>::decode_cfg(Copying(input), config) {
            assert_eq!(envelope.encode().as_ref(), input);
            return true;
        }
        false
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{
            multimmit::{
                epoch::fixtures::{leader_for, quorum_for, vote_body_for},
                types::DigestedLeader,
            },
            types::Round,
            wots_c::tests::cold,
        };
        use commonware_invariants::minifuzz;
        use commonware_parallel::Sequential;
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

        #[test]
        fn accepted_frames_reencode_canonically() {
            minifuzz::Builder::default()
                .with_search_limit(64)
                .test(|u| {
                    let len = u.int_in_range(0usize..=1023)?;
                    exercise(u.bytes(len)?);
                    Ok(())
                });
        }

        #[test]
        fn accepted_refreshable_frames_reencode_canonically() {
            // Artifact IDs hash the received bytes, so no other encoding may decode.
            let (frames, config) = deterministic::Runner::default().start(|mut ctx| async move {
                let cold::Payment {
                    protocol,
                    signer,
                    certificate,
                    ..
                } = cold::payment(ctx.child("forests")).await;
                let codec = protocol.codec_config();
                let round = Round::new(cold::EPOCH, View::new(1));
                let reserved = cold::Multimmit::reserve(&signer, 8, true)
                    .unwrap()
                    .await
                    .unwrap();
                let header = certificate.header().clone();
                let leader = leader_for(&protocol, 1);
                let body = vote_body_for(codec, DigestedLeader::new::<Sha256>(&leader), None);
                let nullify = reserved.sign_nullify(round).unwrap();
                let nullification = signer
                    .assemble_nullification(&mut ctx, std::slice::from_ref(&nullify), &Sequential)
                    .unwrap();
                let lqc = quorum_for(
                    std::slice::from_ref(&reserved),
                    &signer,
                    leader.clone(),
                    &[],
                );
                let vqc = lqc.derive_vqc(codec).unwrap();
                let data = [
                    DataMessage::Block(reserved.sign_transaction_block(header.clone()).unwrap()),
                    DataMessage::DaVote(reserved.sign_da_vote(header).unwrap()),
                    DataMessage::DaCertificate(certificate),
                ];
                let consensus = [
                    ConsensusMessage::Proposal {
                        parent: Some(Box::new(vqc.clone())),
                        block: Box::new(reserved.sign_leader_block(leader).unwrap()),
                    },
                    ConsensusMessage::Vote(reserved.sign_vote(body).unwrap()),
                    ConsensusMessage::NoVote(reserved.sign_novote(round).unwrap()),
                    ConsensusMessage::Nullify(nullify),
                ];
                let certificates = [
                    CertificateMessage::Nullification(nullification),
                    CertificateMessage::Vqc(vqc),
                    CertificateMessage::Lqc(lqc),
                ];
                let frames: Vec<_> = data
                    .map(|m| Envelope::new(cold::EPOCH, m).encode())
                    .into_iter()
                    .chain(consensus.map(|m| Envelope::new(cold::EPOCH, m).encode()))
                    .chain(certificates.map(|m| Envelope::new(cold::EPOCH, m).encode()))
                    .collect();
                let config = EnvelopeConfig {
                    max_frame_bytes: MAX_FRAME_BYTES,
                    epoch: cold::EPOCH,
                    payload: codec,
                };
                (frames, config)
            });
            minifuzz::Builder::default()
                .with_search_limit(256)
                .test(|u| {
                    let len = u.int_in_range(0usize..=1023)?;
                    exercise_suite::<cold::Multimmit>(u.bytes(len)?, &frames, &config);
                    Ok(())
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Epochable as _,
        multimmit::{
            mocks::{Committee, Fixture, FnDsa, MlDsa},
            types::{
                Anchor, CertificateId, ChainId, ChainProposal, Error, LeaderBlock, PathLimits,
                TransactionBlockHeader, ViewMessage,
            },
        },
        types::{Height, Participant, Round, View},
    };
    use bytes::{BufMut, BytesMut};
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
    use commonware_cryptography_fn_dsa::FnDsa1024;
    use commonware_cryptography_ml_dsa::MlDsa87;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use core::fmt::Debug;

    fn committee() -> Committee<FnDsa> {
        Committee::builder(11, 6).build()
    }

    fn maximal_committee<S: Fixture>() -> Committee<S> {
        Committee::builder(u64::MAX, 1)
            .limits(PathLimits::new(1, 0))
            .build()
    }

    fn transaction_header<S: Fixture>(
        committee: &Committee<S>,
        height: u64,
    ) -> TransactionBlockHeader<Sha256Digest> {
        TransactionBlockHeader::new(
            committee.config.epoch(),
            ChainId::new(0),
            Height::new(height),
            Sha256::hash(&[b"parent"]),
            Sha256::hash(&[b"commitment"]),
        )
        .unwrap()
    }

    fn da_certificate<S: Fixture>(
        committee: &Committee<S>,
        header: TransactionBlockHeader<Sha256Digest>,
    ) -> DaCertificate<S, Sha256Digest> {
        let votes = (0..committee.codec().da_quorum())
            .map(|signer| committee.da_vote(Participant::from_usize(signer), header.clone()))
            .collect::<Vec<_>>();
        committee
            .verifier
            .assemble_da_certificate(&mut test_rng(), &votes, &Sequential)
            .unwrap()
    }

    fn maximal_leader_block<S: Fixture>(
        committee: &Committee<S>,
    ) -> SignedLeaderBlock<S, Sha256Digest> {
        maximal_leader_block_with_history(committee, Sha256::hash(&[b"history"]))
    }

    fn maximal_leader_block_with_history<S: Fixture>(
        committee: &Committee<S>,
        history: Sha256Digest,
    ) -> SignedLeaderBlock<S, Sha256Digest> {
        let anchor = Anchor::Certificate(da_certificate(
            committee,
            transaction_header(committee, u64::MAX - 1),
        ));
        let proposal = ChainProposal::new(
            ChainId::new(0),
            anchor,
            vec![Sha256::hash(&[b"payload"])],
            committee.codec().pipeline_depth(),
        )
        .unwrap();
        let block = LeaderBlock::new(
            Round::new(committee.config.epoch(), View::new(u64::MAX)),
            CertificateId::new(Sha256::hash(&[b"parent vqc"])),
            history,
            vec![proposal],
            committee.codec(),
        )
        .unwrap();
        committee.signers[0].sign_leader_block(block).unwrap()
    }

    fn maximal_vqc<S: Fixture>(committee: &Committee<S>) -> Vqc<S, Sha256Digest> {
        let leader = maximal_leader_block(committee);
        let vote = committee.vote(Participant::new(0), &leader);
        committee
            .verifier
            .assemble_vqc::<_, Sha256, _>(
                &mut test_rng(),
                leader.block().clone(),
                &[ViewMessage::Vote(vote)],
                &Sequential,
            )
            .unwrap()
    }

    fn config<S: Fixture, C>(committee: &Committee<S>, payload: C) -> EnvelopeConfig<C> {
        EnvelopeConfig {
            max_frame_bytes: usize::MAX,
            epoch: committee.config.epoch(),
            payload,
        }
    }

    fn envelope<S: Fixture, M>(committee: &Committee<S>, payload: M) -> Envelope<M> {
        Envelope::new(committee.config.epoch(), payload)
    }

    fn envelope_prefix<S: Fixture>(committee: &Committee<S>) -> BytesMut {
        let mut encoded = BytesMut::new();
        WIRE_VERSION.write(&mut encoded);
        committee.config.epoch().write(&mut encoded);
        encoded
    }

    #[test]
    fn round_trips_every_plane_message() {
        let committee = committee();
        let commitment = Sha256::hash(&[b"transaction commitment"]);
        let block = committee.signed_block(ChainId::new(0), commitment);
        let header = block.header().clone();

        let data = [
            DataMessage::Block(block),
            DataMessage::DaVote(committee.da_vote(Participant::new(1), header)),
        ];
        for message in data {
            let encoded = envelope(&committee, message.clone()).encode();
            let decoded = Envelope::<DataMessage<FnDsa, Sha256Digest>>::decode_cfg(
                encoded,
                &config(&committee, committee.codec()),
            )
            .unwrap();
            assert_eq!(decoded.into_payload(), message);
        }

        let consensus = [
            ConsensusMessage::NoVote(committee.novote(Participant::new(2), View::new(1))),
            ConsensusMessage::Nullify(committee.nullify(Participant::new(3), View::new(1))),
        ];
        for message in consensus {
            let encoded = envelope(&committee, message.clone()).encode();
            let decoded = Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
                encoded,
                &config(&committee, committee.codec()),
            )
            .unwrap();
            assert_eq!(decoded.into_payload(), message);
        }

        let message = CertificateMessage::Nullification(committee.nullification(View::new(1)));
        let encoded = envelope(&committee, message.clone()).encode();
        let decoded = Envelope::<CertificateMessage<FnDsa, Sha256Digest>>::decode_cfg(
            encoded,
            &config(&committee, committee.codec()),
        )
        .unwrap();
        assert_eq!(decoded.into_payload(), message);
    }

    fn assert_accepted_under_bound<S: Fixture, M>(
        committee: &Committee<S>,
        message: M,
        payload: M::Cfg,
        max_frame_bytes: usize,
    ) where
        M: Clone + Debug + PartialEq + EncodeSize + Read + Write,
    {
        let encoded = envelope(committee, message.clone()).encode();
        assert!(
            encoded.len() <= max_frame_bytes,
            "{}-byte frame must fit the derived {max_frame_bytes}-byte bound",
            encoded.len(),
        );
        let config = EnvelopeConfig {
            max_frame_bytes,
            epoch: committee.config.epoch(),
            payload,
        };
        let decoded = Envelope::<M>::decode_cfg(encoded, &config).unwrap();
        assert_eq!(decoded.into_payload(), message);
    }

    /// Checks that every message variant decodes under its plane's derived frame bound.
    fn assert_derived_plane_bounds_accept_every_message_variant<S: Fixture>() {
        let committee = Committee::<S>::builder(11, 6)
            .namespace(b"_COMMONWARE_CONSENSUS_MULTIMMIT_WIRE_BOUNDS_TEST")
            .producers(vec![Participant::new(4), Participant::new(1)])
            .build();
        let codec = committee.codec();
        let bounds = codec.encoded_bounds::<S, Sha256Digest>().unwrap();

        let block =
            committee.signed_block(ChainId::new(0), Sha256::hash(&[b"transaction commitment"]));
        let header = block.header().clone();
        let data = [
            DataMessage::Block(block),
            DataMessage::DaVote(committee.da_vote(Participant::new(1), header.clone())),
            DataMessage::DaCertificate(da_certificate(&committee, header)),
        ];
        for message in data {
            assert_accepted_under_bound(&committee, message, codec, bounds.max_data_frame_bytes());
        }

        let genesis_block = committee.leader_block(View::new(1));
        let parent = committee.vqc(View::new(2));
        let exact_block = committee.leader_block_with_parent(View::new(3), &parent);
        let consensus = [
            ConsensusMessage::Proposal {
                parent: None,
                block: Box::new(genesis_block.clone()),
            },
            ConsensusMessage::Proposal {
                parent: Some(Box::new(parent.clone())),
                block: Box::new(exact_block),
            },
            ConsensusMessage::Vote(committee.vote(Participant::new(0), &genesis_block)),
            ConsensusMessage::NoVote(committee.novote(Participant::new(1), View::new(1))),
            ConsensusMessage::Nullify(committee.nullify(Participant::new(2), View::new(1))),
        ];
        for message in consensus {
            assert_accepted_under_bound(
                &committee,
                message,
                codec,
                bounds.max_consensus_frame_bytes(),
            );
        }

        let certificates = [
            CertificateMessage::Nullification(committee.nullification(View::new(1))),
            CertificateMessage::Vqc(parent),
            CertificateMessage::Lqc(committee.lqc(View::new(1))),
        ];
        for message in certificates {
            assert_accepted_under_bound(
                &committee,
                message,
                codec,
                bounds.max_certificate_frame_bytes(),
            );
        }
    }

    #[test]
    fn derived_plane_bounds_accept_every_message_variant() {
        assert_derived_plane_bounds_accept_every_message_variant::<FnDsa>();
        assert_derived_plane_bounds_accept_every_message_variant::<FnDsa<FnDsa1024>>();
        assert_derived_plane_bounds_accept_every_message_variant::<MlDsa<MlDsa87>>();
    }

    #[test]
    fn wire_version_is_zero_and_rejects_one() {
        let committee = committee();
        let message = ConsensusMessage::<FnDsa, Sha256Digest>::NoVote(
            committee.novote(Participant::new(1), View::new(1)),
        );
        let mut v1 = BytesMut::from(envelope(&committee, message).encode().as_ref());
        v1[0] = 1;

        assert_eq!(WIRE_VERSION, 0);
        assert!(
            Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
                v1.freeze(),
                &config(&committee, committee.codec()),
            )
            .is_err(),
            "wire version zero must reject a version one envelope",
        );
    }

    #[test]
    fn round_trips_genesis_proposal() {
        let committee = committee();
        let block = committee.leader_block(View::new(1));
        let message = ConsensusMessage::Proposal {
            parent: None,
            block: Box::new(block.clone()),
        };

        // The frame holds the proposal tag, the omitted-parent tag, and the block.
        let encoded = envelope(&committee, message.clone()).encode();
        let mut expected = envelope_prefix(&committee);
        0u8.write(&mut expected);
        0u8.write(&mut expected);
        block.write(&mut expected);
        assert_eq!(encoded, expected.freeze());

        // It decodes back and yields only the leader block.
        let decoded = Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
            encoded,
            &config(&committee, committee.codec()),
        )
        .unwrap();
        assert_eq!(decoded.clone().into_payload(), message);

        let artifacts: Vec<_> = decoded.into_payload().into_artifacts().collect();
        assert_eq!(artifacts.len(), 1);
        assert!(matches!(&artifacts[0], Artifact::LeaderBlock(decoded) if decoded == &block));
    }

    #[test]
    fn round_trips_exact_proposal_with_its_parent_first() {
        let committee = committee();
        let block = committee.leader_block(View::new(2));
        let parent = committee.vqc(View::new(1));
        let message = ConsensusMessage::Proposal {
            parent: Some(Box::new(parent.clone())),
            block: Box::new(block.clone()),
        };

        // The frame holds the proposal tag, the attached-parent tag, the parent, and the block.
        let encoded = envelope(&committee, message.clone()).encode();
        let mut expected = envelope_prefix(&committee);
        0u8.write(&mut expected);
        1u8.write(&mut expected);
        parent.write(&mut expected);
        block.write(&mut expected);
        assert_eq!(encoded, expected.freeze());

        // It decodes back and yields the parent before the block.
        let decoded = Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
            encoded,
            &config(&committee, committee.codec()),
        )
        .unwrap();
        assert_eq!(decoded.clone().into_payload(), message);

        let artifacts: Vec<_> = decoded.into_payload().into_artifacts().collect();
        assert_eq!(artifacts.len(), 2);
        assert!(matches!(&artifacts[0], Artifact::Vqc(vqc) if vqc == &parent));
        assert!(matches!(&artifacts[1], Artifact::LeaderBlock(b) if b == &block));

        // The same V-QC also round-trips on the certificate plane.
        let certificate = CertificateMessage::Vqc(parent);
        let encoded = envelope(&committee, certificate.clone()).encode();
        let decoded = Envelope::<CertificateMessage<FnDsa, Sha256Digest>>::decode_cfg(
            encoded,
            &config(&committee, committee.codec()),
        )
        .unwrap();
        assert_eq!(decoded.into_payload(), certificate);
    }

    /// Checks that `message` decodes under `max_frame_bytes`, and that a frame one byte longer
    /// fails on its length before the version is read.
    fn assert_frame_limit_before_parsing<S: Fixture, M>(
        committee: &Committee<S>,
        message: M,
        payload: M::Cfg,
        max_frame_bytes: usize,
    ) where
        M: Debug + EncodeSize + Read + Write,
    {
        let encoded = envelope(committee, message).encode();
        assert!(encoded.len() <= max_frame_bytes);
        let config = EnvelopeConfig {
            max_frame_bytes,
            epoch: committee.config.epoch(),
            payload,
        };

        Envelope::<M>::decode_cfg(encoded.clone(), &config).unwrap();

        // Corrupt the version and pad the frame to the limit, since a short list prefix can leave
        // room below its maximum encoded width. At the limit the version check runs, and one extra
        // byte fails before it.
        let mut oversized = BytesMut::from(encoded.as_ref());
        oversized[0] ^= 1;
        oversized.resize(max_frame_bytes, 0);
        assert!(matches!(
            Envelope::<M>::decode_cfg(oversized.clone().freeze(), &config),
            Err(CodecError::Invalid(_, "unsupported wire version"))
        ));
        oversized.put_u8(0);
        let oversized_len = oversized.len();
        let error = Envelope::<M>::decode_cfg(oversized.freeze(), &config).unwrap_err();
        assert!(matches!(error, CodecError::InvalidLength(len) if len == oversized_len));
    }

    fn assert_exact_derived_frame_caps_reject_before_parsing<S: Fixture>() {
        let committee = maximal_committee::<S>();
        let codec = committee.codec();
        let bounds = codec.encoded_bounds::<S, Sha256Digest>().unwrap();

        let header = transaction_header(&committee, u64::MAX);
        let certificate = da_certificate(&committee, header);
        assert_frame_limit_before_parsing(
            &committee,
            DataMessage::DaCertificate(certificate),
            codec,
            bounds.max_data_frame_bytes(),
        );

        let parent = maximal_vqc(&committee);
        let leader = maximal_leader_block(&committee);
        let proposal = ConsensusMessage::Proposal {
            parent: Some(Box::new(parent)),
            block: Box::new(leader),
        };
        assert_frame_limit_before_parsing(
            &committee,
            proposal,
            codec,
            bounds.max_consensus_frame_bytes(),
        );

        assert_frame_limit_before_parsing(
            &committee,
            CertificateMessage::Vqc(maximal_vqc(&committee)),
            codec,
            bounds.max_certificate_frame_bytes(),
        );
    }

    #[test]
    fn exact_derived_frame_caps_reject_before_parsing() {
        assert_exact_derived_frame_caps_reject_before_parsing::<FnDsa>();
        assert_exact_derived_frame_caps_reject_before_parsing::<FnDsa<FnDsa1024>>();
        assert_exact_derived_frame_caps_reject_before_parsing::<MlDsa<MlDsa87>>();
    }

    #[test]
    fn rejects_unknown_proposal_parent_tags() {
        let committee = committee();
        let mut encoded = envelope_prefix(&committee);
        0u8.write(&mut encoded);
        9u8.write(&mut encoded);
        committee.leader_block(View::new(1)).write(&mut encoded);

        let error = Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
            encoded.freeze(),
            &config(&committee, committee.codec()),
        )
        .unwrap_err();
        assert!(matches!(error, CodecError::InvalidEnum(9)));
    }

    #[test]
    fn rejects_wrong_version_epoch_and_trailing_bytes() {
        let committee = committee();
        let message = ConsensusMessage::<FnDsa, Sha256Digest>::NoVote(
            committee.novote(Participant::new(1), View::new(1)),
        );
        let cfg = config(&committee, committee.codec());

        let valid = envelope(&committee, message).encode();
        assert!(
            Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(valid.clone(), &cfg,)
                .is_ok()
        );

        let mut wrong_version = BytesMut::from(valid.as_ref());
        wrong_version[0] ^= 1;
        assert!(
            Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
                wrong_version.freeze(),
                &cfg,
            )
            .is_err()
        );

        let other = Committee::<FnDsa>::builder(12, 6).build();
        assert!(
            Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
                valid.clone(),
                &config(&other, other.codec()),
            )
            .is_err()
        );

        let mut trailing = BytesMut::from(valid.as_ref());
        trailing.put_u8(0);
        assert!(
            Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(trailing.freeze(), &cfg,)
                .is_err()
        );
    }

    #[test]
    fn rejects_data_messages_for_chains_outside_the_epoch() {
        let committee = committee();
        let codec = committee.codec();
        let header = TransactionBlockHeader::new(
            committee.config.epoch(),
            ChainId::new(codec.chains() as u32),
            Height::new(1),
            Sha256::hash(&[b"parent"]),
            Sha256::hash(&[b"commitment"]),
        )
        .unwrap();

        // Decoding never checks the share, so a valid share over another header suffices.
        let share = committee
            .da_vote(
                Participant::new(1),
                committee.transaction_header(ChainId::new(0), Sha256::hash(&[b"commitment"])),
            )
            .attestation()
            .clone();
        let message = DataMessage::DaVote(DaVote::<FnDsa, _>::new(header, share));
        let encoded = envelope(&committee, message).encode();
        let error = Envelope::<DataMessage<FnDsa, Sha256Digest>>::decode_cfg(
            encoded,
            &config(&committee, codec),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CodecError::Invalid("consensus::multimmit::wire::DataMessage", _)
        ));
    }

    #[test]
    fn planes_rotate_through_every_plane() {
        for plane in Plane::ALL {
            let rotation = plane.rotation();
            assert_eq!(rotation[0], plane);
            let mut sorted = rotation;
            sorted.sort();
            assert_eq!(sorted, Plane::ALL, "a rotation must visit every plane once");
        }
        assert_eq!(Plane::Consensus.next(), Plane::Certificate);
        assert_eq!(Plane::Certificate.next(), Plane::Data);
        assert_eq!(Plane::Data.next(), Plane::Consensus);
        assert_eq!(
            Plane::ALL.map(Plane::as_str),
            ["data", "consensus", "certificate"]
        );
    }

    #[test]
    fn plane_criticality_matches_every_carried_artifact() {
        let committee = committee();
        let epoch = committee.config.epoch();
        let block =
            committee.signed_block(ChainId::new(0), Sha256::hash(&[b"transaction commitment"]));
        let header = block.header().clone();
        let leader = committee.leader_block(View::new(1));
        let artifacts = [
            Artifact::TransactionBlock(block),
            Artifact::DaVote(committee.da_vote(Participant::new(1), header.clone())),
            Artifact::DaCertificate(da_certificate(&committee, header)),
            Artifact::Vote(committee.vote(Participant::new(0), &leader)),
            Artifact::NoVote(committee.novote(Participant::new(1), View::new(1))),
            Artifact::Nullify(committee.nullify(Participant::new(2), View::new(1))),
            Artifact::Nullification(committee.nullification(View::new(1))),
            Artifact::Vqc(committee.vqc(View::new(1))),
            Artifact::Lqc(committee.lqc(View::new(1))),
        ];
        for artifact in artifacts {
            let frame = Frame::artifact::<Sha256, _>(epoch, &artifact)
                .expect("non-proposal artifact must have an ordinary frame");
            assert_eq!(
                frame.plane.view_critical(),
                artifact.view_critical(),
                "{:?} must match the criticality of the {} plane",
                artifact.kind(),
                frame.plane.as_str(),
            );
        }
        let proposal = Frame::proposal(epoch, &leader, None);
        assert!(proposal.plane.view_critical());
        assert!(Artifact::LeaderBlock(leader).view_critical());
    }

    #[test]
    fn rejects_unknown_message_kinds_and_the_genesis_view() {
        fn decode<M: Read<Cfg = CodecConfig> + Debug>(payload: &[u8]) -> CodecError {
            let committee = committee();
            let mut encoded = envelope_prefix(&committee);
            encoded.put_slice(payload);
            Envelope::<M>::decode_cfg(encoded.freeze(), &config(&committee, committee.codec()))
                .unwrap_err()
        }

        /// Decodes a message of view 1, moved to view 0. Its tag and one-byte epoch come first.
        fn genesis<M: Read<Cfg = CodecConfig> + Write + EncodeSize + Debug>(
            message: M,
        ) -> CodecError {
            let mut payload = message.encode().to_vec();
            assert_eq!(payload[1..3], [11, 1]);
            payload[2] = 0;
            decode::<M>(&payload)
        }

        type Consensus = ConsensusMessage<FnDsa, Sha256Digest>;
        type Certificates = CertificateMessage<FnDsa, Sha256Digest>;
        for error in [
            decode::<DataMessage<FnDsa, Sha256Digest>>(&[9]),
            decode::<Consensus>(&[9]),
            decode::<Certificates>(&[9]),
        ] {
            assert!(matches!(error, CodecError::InvalidEnum(9)));
        }

        let c = committee();
        let (view, signer) = (View::new(1), Participant::new(2));
        let vote = c.vote(signer, &c.leader_block(view));
        for error in [
            genesis(Consensus::Vote(vote)),
            genesis(Consensus::NoVote(c.novote(signer, view))),
            genesis(Consensus::Nullify(c.nullify(signer, view))),
            genesis(Certificates::Nullification(c.nullification(view))),
        ] {
            let CodecError::Wrapped(_, source) = error else {
                panic!("unexpected decode error {error:?}");
            };
            assert_eq!(source.downcast_ref::<Error>(), Some(&Error::GenesisView));
        }
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::{CodecConformance, generate_value};

        #[test]
        fn generated_envelopes_cover_every_wire_arm() {
            let mut data = 0u8;
            let mut consensus = 0u8;
            let mut certificates = 0u8;
            for seed in 0..128 {
                match generate_value::<Envelope<DataMessage<FnDsa, Sha256Digest>>>(seed)
                    .into_payload()
                {
                    DataMessage::Block(_) => data |= 1 << 0,
                    DataMessage::DaVote(_) => data |= 1 << 1,
                    DataMessage::DaCertificate(_) => data |= 1 << 2,
                }
                match generate_value::<Envelope<ConsensusMessage<FnDsa, Sha256Digest>>>(seed)
                    .into_payload()
                {
                    ConsensusMessage::Proposal { parent: None, .. } => consensus |= 1 << 0,
                    ConsensusMessage::Proposal {
                        parent: Some(_), ..
                    } => consensus |= 1 << 1,
                    ConsensusMessage::Vote(_) => consensus |= 1 << 2,
                    ConsensusMessage::NoVote(_) => consensus |= 1 << 3,
                    ConsensusMessage::Nullify(_) => consensus |= 1 << 4,
                }
                match generate_value::<Envelope<CertificateMessage<FnDsa, Sha256Digest>>>(seed)
                    .into_payload()
                {
                    CertificateMessage::Nullification(_) => certificates |= 1 << 0,
                    CertificateMessage::Vqc(_) => certificates |= 1 << 1,
                    CertificateMessage::Lqc(_) => certificates |= 1 << 2,
                }
            }
            assert_eq!(data, 0b111);
            assert_eq!(consensus, 0b1_1111);
            assert_eq!(certificates, 0b111);
        }

        commonware_conformance::conformance_tests! {
            CodecConformance<Envelope<DataMessage<MlDsa, Sha256Digest>>> => 128,
            CodecConformance<Envelope<DataMessage<FnDsa, Sha256Digest>>> => 128,
            CodecConformance<Envelope<DataMessage<FnDsa<FnDsa1024>, Sha256Digest>>> => 128,
            CodecConformance<Envelope<ConsensusMessage<MlDsa, Sha256Digest>>> => 128,
            CodecConformance<Envelope<ConsensusMessage<FnDsa, Sha256Digest>>> => 128,
            CodecConformance<Envelope<ConsensusMessage<FnDsa<FnDsa1024>, Sha256Digest>>> => 128,
            CodecConformance<Envelope<CertificateMessage<MlDsa, Sha256Digest>>> => 128,
            CodecConformance<Envelope<CertificateMessage<FnDsa, Sha256Digest>>> => 128,
            CodecConformance<Envelope<CertificateMessage<FnDsa<FnDsa1024>, Sha256Digest>>> => 128,
        }
    }
}
