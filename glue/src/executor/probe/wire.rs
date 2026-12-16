//! Messages exchanged over the probe's channel.

use super::Checkpoint;
pub(super) use crate::stateful::probe::Tag;
use bytes::BufMut;
use commonware_codec::{Buf, Codec, EncodeSize, Error, FixedSize, Read, ReadExt as _, Write};
use commonware_consensus::{
    Block,
    aggregation::{scheme::Scheme, types::Certificate},
    types::OutputIndex,
};
use std::sync::Arc;

/// Executor probes extend the shared request and response tags with a bounded floor request.
const REQUEST_AT: u8 = 2;
/// An ordinary cached reply must not consume a pending floor request.
pub(super) const RESPONSE_AT: u8 = 3;
const REQUEST_FLOOR: u8 = 4;
pub(super) const FLOOR: u8 = 5;

/// A checkpoint as it travels between peers. Its block is unbound until the receiver computes
/// the block's digest and checks it against the certificate.
pub(super) struct Response<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    pub(super) certificate: Certificate<S, B::Digest>,
    pub(super) block: Arc<B>,
    pub(super) floor: Option<F>,
}

impl<S, B, F> Response<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    /// Returns the response that serves `checkpoint`.
    pub(super) fn new(checkpoint: Checkpoint<S, B, F>) -> Self {
        Self {
            certificate: checkpoint.certificate,
            block: checkpoint.block.inner_shared(),
            floor: checkpoint.floor,
        }
    }
}

/// A message exchanged with peers over the probe's channel.
pub(super) enum Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
{
    /// Asks for the receiver's newest checkpoint.
    Request,
    /// Asks for the newest checkpoint with a floor at or below this input index.
    RequestAt(OutputIndex),
    /// Asks for a floor without a checkpoint.
    RequestFloor(OutputIndex),
    /// A floor for marshal to authenticate.
    Floor(F),
    /// The sender's newest checkpoint.
    Response(Response<S, B, F>),
    /// A checkpoint with the result of a bounded floor lookup.
    ResponseAt(Response<S, B, F>),
}

impl<S, B, F> Write for Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
    F: Codec,
{
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Request => Tag::Request.write(writer),
            Self::RequestAt(index) => {
                REQUEST_AT.write(writer);
                index.write(writer);
            }
            Self::RequestFloor(index) => {
                REQUEST_FLOOR.write(writer);
                index.write(writer);
            }
            Self::Floor(floor) => {
                FLOOR.write(writer);
                floor.write(writer);
            }
            Self::Response(checkpoint) | Self::ResponseAt(checkpoint) => {
                if matches!(self, Self::ResponseAt(_)) {
                    RESPONSE_AT.write(writer);
                } else {
                    Tag::Response.write(writer);
                }
                checkpoint.certificate.write(writer);
                checkpoint.block.write(writer);
                checkpoint.floor.write(writer);
            }
        }
    }
}

impl<S, B, F> EncodeSize for Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block,
    F: Codec,
{
    fn encode_size(&self) -> usize {
        Tag::SIZE
            + match self {
                Self::Request => 0,
                Self::RequestAt(_) | Self::RequestFloor(_) => OutputIndex::SIZE,
                Self::Floor(floor) => floor.encode_size(),
                Self::Response(checkpoint) | Self::ResponseAt(checkpoint) => {
                    checkpoint.certificate.encode_size()
                        + checkpoint.block.encode_size()
                        + checkpoint.floor.encode_size()
                }
            }
    }
}

impl<S, B, F> Read for Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block + Codec,
    F: Codec,
{
    /// The codec configurations of the certificate, the block, and the floor.
    type Cfg = (<S::Certificate as Read>::Cfg, B::Cfg, F::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (certificate, block, floor): &Self::Cfg,
    ) -> Result<Self, Error> {
        let bounded = match reader.chunk().first() {
            Some(&REQUEST_AT) => {
                u8::read(reader)?;
                return Ok(Self::RequestAt(OutputIndex::read(reader)?));
            }
            Some(&REQUEST_FLOOR) => {
                u8::read(reader)?;
                return Ok(Self::RequestFloor(OutputIndex::read(reader)?));
            }
            Some(&FLOOR) => {
                u8::read(reader)?;
                return Ok(Self::Floor(F::read_cfg(reader, floor)?));
            }
            Some(&RESPONSE_AT) => {
                u8::read(reader)?;
                true
            }
            _ => match Tag::read(reader)? {
                Tag::Request => return Ok(Self::Request),
                Tag::Response => false,
            },
        };
        let response = Response {
            certificate: Certificate::read_cfg(reader, certificate)?,
            block: Arc::new(B::read_cfg(reader, block)?),
            floor: Option::<F>::read_cfg(reader, floor)?,
        };
        Ok(if bounded {
            Self::ResponseAt(response)
        } else {
            Self::Response(response)
        })
    }
}

impl<S, B, F> Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block + Codec,
    F: Codec,
{
    /// Returns the codec configuration of a message whose certificates `scheme` verifies.
    pub(super) fn codec(scheme: &S, block: B::Cfg, floor: F::Cfg) -> <Self as Read>::Cfg {
        (scheme.certificate_codec_config(), block, floor)
    }
}

#[cfg(feature = "arbitrary")]
impl<S, B, F> arbitrary::Arbitrary<'_> for Message<S, B, F>
where
    S: Scheme<B::Digest>,
    B: Block + for<'a> arbitrary::Arbitrary<'a>,
    F: for<'a> arbitrary::Arbitrary<'a>,
    Certificate<S, B::Digest>: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let variant = u.int_in_range(0..=5u8)?;
        match variant {
            0 => return Ok(Self::Request),
            1 => return Ok(Self::RequestAt(u.arbitrary()?)),
            4 => return Ok(Self::RequestFloor(u.arbitrary()?)),
            5 => return Ok(Self::Floor(u.arbitrary()?)),
            _ => {}
        }
        let response = Response {
            certificate: u.arbitrary()?,
            block: Arc::new(u.arbitrary()?),
            floor: u.arbitrary()?,
        };
        Ok(if variant == 2 {
            Self::Response(response)
        } else {
            Self::ResponseAt(response)
        })
    }
}
