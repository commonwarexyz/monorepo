//! Peer-visible resolver keys and the responses that answer them.
//!
//! A key names only the object requested. The requester authenticates every response against its
//! key before storing anything:
//!
//! - [`Key::Blocks`]: complete blocks, newest first, starting at the exact head and following
//!   parent links. Each decoded block's body matches its header, and each header's digest is the
//!   reference that names it.
//! - [`Key::Records`]: tip-history records, newest first, starting at the record whose commitment
//!   is `before` and following parent links, or [`Records::Pruned`] when the server has pruned
//!   that part of the history.
//! - [`Key::Proofs`]: an L-QC with the history record its leader commits to. The requester
//!   verifies the certificate before using it. A server whose target shares the key's history and
//!   proves no more than the key's output index answers with an empty value instead; a same-history
//!   server with a stronger L-QC (or without a scored target yet) answers with the proof. A key
//!   that names no history asks for an L-QC that closes the epoch, which may prove nothing else
//!   that is new.
//! - [`Key::Lqc`]: the L-QC with exactly that identifier.

use super::store::blocks::Block;
use crate::{
    multimmit::types::{
        ArtifactKind, BlockRef, Body, CertificateId, CodecConfig, Lqc, TipRecord, TransactionBlock,
        artifact_digest,
    },
    types::{Epoch, View},
};
use bytes::{BufMut, Bytes};
use commonware_codec::{Buf, EncodeSize, Error, RangeCfg, Read, ReadExt as _, Write};
use commonware_cryptography::{Digest, Hasher};
use commonware_utils::Span;
use core::{fmt, num::NonZeroU16};
use std::sync::Arc;

// Wire tags of the [`Key`] variants.
const BLOCKS: u8 = 0;
const RECORDS: u8 = 1;
const PROOFS: u8 = 2;
const LQC: u8 = 3;

/// Most blocks one request names.
pub(crate) const MAX_BLOCKS: u16 = 1024;

/// Most records one request names.
pub(crate) const MAX_RECORDS: u16 = 4096;

/// Returns the most items of at most `item` bytes, up to `max`, that fit `limit` bytes behind
/// their count and `framing` further bytes.
///
/// A server does not know the requester's limit, so a request asks for no more than this.
pub(crate) fn fitting(limit: usize, framing: usize, item: usize, max: u16) -> Option<NonZeroU16> {
    let room = limit.checked_sub(framing)?;
    let mut count = (room / item).min(usize::from(max));
    while count.encode_size() + count * item > room {
        count = count.checked_sub(1)?;
    }
    NonZeroU16::new(count as u16)
}

/// A peer-visible request for marshal data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Key<D: Digest> {
    /// Complete blocks: `head` and up to `len - 1` of its ancestors, newest first.
    Blocks {
        /// The newest block requested.
        head: BlockRef<D>,
        /// Most blocks requested.
        len: NonZeroU16,
    },
    /// Tip-history records: the record whose commitment is `before` and up to `len - 1` of its
    /// ancestors, newest first.
    Records {
        /// Commitment of the newest record requested.
        before: D,
        /// Most records requested.
        len: NonZeroU16,
    },
    /// A durable L-QC and its leader's history record: the one that proves the most of the server's
    /// order, or an empty value when the server proves no more than `after`.
    Proofs {
        /// The last history and output index known to the requester, or `None` when it wants an
        /// L-QC that closes the epoch.
        after: Option<(D, u64)>,
    },
    /// The L-QC with exactly this identifier.
    Lqc {
        /// The certificate's identifier.
        id: CertificateId<D>,
    },
}

impl<D: Digest> Key<D> {
    /// Returns whether an L-QC of `view` can answer this key. A request for proofs that names no
    /// history wants an L-QC that closes the epoch.
    pub(super) fn admits(&self, view: View, codec: CodecConfig) -> bool {
        !matches!(self, Self::Proofs { after: None }) || codec.closing(view)
    }
}

impl<D: Digest> Write for Key<D> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Blocks { head, len } => {
                BLOCKS.write(buf);
                head.write(buf);
                len.write(buf);
            }
            Self::Records { before, len } => {
                RECORDS.write(buf);
                before.write(buf);
                len.write(buf);
            }
            Self::Proofs { after } => {
                PROOFS.write(buf);
                after.write(buf);
            }
            Self::Lqc { id } => {
                LQC.write(buf);
                id.write(buf);
            }
        }
    }
}

impl<D: Digest> EncodeSize for Key<D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Blocks { head, len } => head.encode_size() + len.encode_size(),
            Self::Records { before, len } => before.encode_size() + len.encode_size(),
            Self::Proofs { after } => after.encode_size(),
            Self::Lqc { id } => id.encode_size(),
        }
    }
}

impl<D: Digest> Read for Key<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        match u8::read(buf)? {
            BLOCKS => Ok(Self::Blocks {
                head: BlockRef::read(buf)?,
                len: read_len(buf, MAX_BLOCKS)?,
            }),
            RECORDS => Ok(Self::Records {
                before: D::read(buf)?,
                len: read_len(buf, MAX_RECORDS)?,
            }),
            PROOFS => Ok(Self::Proofs {
                after: Option::<(D, u64)>::read_cfg(buf, &((), ()))?,
            }),
            LQC => Ok(Self::Lqc {
                id: CertificateId::read(buf)?,
            }),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

/// Reads how many items a request names, at most `max`.
fn read_len(buf: &mut impl Buf, max: u16) -> Result<NonZeroU16, Error> {
    let len = NonZeroU16::read(buf)?;
    if len.get() > max {
        return Err(Error::InvalidLength(usize::from(len.get())));
    }
    Ok(len)
}

impl<D: Digest> Span for Key<D> {}

impl<D: Digest> fmt::Display for Key<D> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocks { head, len } => write!(formatter, "Blocks({head:?}, {len})"),
            Self::Records { before, len } => write!(formatter, "Records({before:?}, {len})"),
            Self::Proofs { after } => write!(formatter, "Proofs({after:?})"),
            Self::Lqc { id } => write!(formatter, "Lqc({id:?})"),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, D> arbitrary::Arbitrary<'a> for Key<D>
where
    D: Digest + arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=3u8)? {
            BLOCKS => Self::Blocks {
                head: u.arbitrary()?,
                len: NonZeroU16::new(u.int_in_range(1..=MAX_BLOCKS)?)
                    .expect("block count must be nonzero"),
            },
            RECORDS => Self::Records {
                before: u.arbitrary()?,
                len: NonZeroU16::new(u.int_in_range(1..=MAX_RECORDS)?)
                    .expect("record count must be nonzero"),
            },
            PROOFS => Self::Proofs {
                after: u.arbitrary()?,
            },
            _ => Self::Lqc {
                id: CertificateId::new(u.arbitrary()?),
            },
        })
    }
}

/// A history record with its commitment.
pub(crate) type Committed<D> = (D, Arc<TipRecord<D>>);

/// Encodes blocks answering a [`Key::Blocks`] request.
#[cfg(any(test, feature = "mocks", feature = "fuzz"))]
pub(crate) fn encode_blocks<H: Hasher, B: Body<H>>(blocks: &[Block<H, B>]) -> Bytes {
    let mut buf = Vec::with_capacity(
        blocks.len().encode_size()
            + blocks
                .iter()
                .map(|block| block.encode_size())
                .sum::<usize>(),
    );
    blocks.len().write(&mut buf);
    for block in blocks {
        block.write(&mut buf);
    }
    buf.into()
}

/// Decodes and authenticates blocks answering a request for `len` blocks from `head`.
///
/// Returns the blocks newest first, as `epoch` names them: a non-empty, parent-linked prefix
/// ending at `head`.
pub(crate) fn decode_blocks<H: Hasher, B: Body<H>>(
    mut bytes: Bytes,
    epoch: Epoch,
    head: BlockRef<H::Digest>,
    len: NonZeroU16,
    codec: &B::Cfg,
) -> Option<Vec<Block<H, B>>> {
    let count = usize::read_cfg(&mut bytes, &RangeCfg::from(1..=usize::from(len.get()))).ok()?;
    let mut blocks: Vec<Block<H, B>> = Vec::with_capacity(count);
    let mut expected = head;
    for _ in 0..count {
        let block = Arc::new(TransactionBlock::<H, B>::read_cfg(&mut bytes, codec).ok()?);
        let block = block.labelled(epoch, expected)?;
        expected = block.header().parent_ref();
        blocks.push(block);
    }
    bytes.is_empty().then_some(blocks)
}

/// A response to a [`Key::Records`] request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Records<D: Digest> {
    /// Records newest first.
    Records(Vec<Arc<TipRecord<D>>>),
    /// The server has pruned the requested part of the history.
    Pruned,
}

impl<D: Digest> Records<D> {
    /// Writes what precedes `count` records, so a server can encode each one as it reads it.
    pub(crate) fn write_prefix(count: usize, buf: &mut impl BufMut) {
        0u8.write(buf);
        count.write(buf);
    }
}

impl<D: Digest> Write for Records<D> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Records(records) => {
                Self::write_prefix(records.len(), buf);
                for record in records {
                    record.write(buf);
                }
            }
            Self::Pruned => 1u8.write(buf),
        }
    }
}

impl<D: Digest> EncodeSize for Records<D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Records(records) => {
                records.len().encode_size()
                    + records
                        .iter()
                        .map(|record| record.encode_size())
                        .sum::<usize>()
            }
            Self::Pruned => 0,
        }
    }
}

impl<D: Digest> Read for Records<D> {
    /// The most records requested, and the bounds of each.
    type Cfg = (NonZeroU16, CodecConfig);

    fn read_cfg(buf: &mut impl Buf, (len, config): &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => {
                let count = usize::read_cfg(buf, &RangeCfg::from(1..=usize::from(len.get())))?;
                let records = (0..count)
                    .map(|_| TipRecord::read_cfg(buf, config).map(Arc::new))
                    .collect::<Result<_, _>>()?;
                Ok(Self::Records(records))
            }
            1 => Ok(Self::Pruned),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

/// Authenticates records answering a [`Key::Records`] request for `before`.
///
/// Returns the records newest first with their commitments: the first is `before`, and each
/// next one is the parent of the one before it.
pub(crate) fn authenticate_records<H: Hasher>(
    records: Vec<Arc<TipRecord<H::Digest>>>,
    before: H::Digest,
) -> Option<Vec<Committed<H::Digest>>> {
    let mut expected = before;
    let mut authenticated = Vec::with_capacity(records.len());
    for record in records {
        let commitment = record.commitment::<H>();
        if commitment != expected {
            return None;
        }
        expected = record.parent();
        authenticated.push((commitment, record));
    }
    Some(authenticated)
}

/// An L-QC and the history record its leader commits to, answering a [`Key::Proofs`] request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proof<S: crate::multimmit::scheme::Scheme, D: Digest> {
    pub(crate) lqc: Arc<Lqc<S, D>>,
    pub(crate) record: Arc<TipRecord<D>>,
}

/// Identify the canonical L-QC bytes before resolving any external evidence.
pub(super) fn lqc_id<H: Hasher>(value: &[u8]) -> CertificateId<H::Digest> {
    CertificateId::new(artifact_digest::<H>(ArtifactKind::Lqc, value))
}

impl<S: crate::multimmit::scheme::Scheme, D: Digest> Proof<S, D> {
    pub(super) fn matches_history<H: Hasher<Digest = D>>(&self) -> bool {
        self.record.commitment::<H>() == self.lqc.leader().history()
    }
}

impl<S: crate::multimmit::scheme::Scheme, D: Digest> Write for Proof<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.lqc.write(buf);
        self.record.write(buf);
    }
}

impl<S: crate::multimmit::scheme::Scheme, D: Digest> EncodeSize for Proof<S, D> {
    fn encode_size(&self) -> usize {
        self.lqc.encode_size() + self.record.encode_size()
    }
}

impl<S: crate::multimmit::scheme::Scheme, D: Digest> Read for Proof<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, config: &CodecConfig) -> Result<Self, Error> {
        Ok(Self {
            lqc: Arc::new(Lqc::read_cfg(buf, config)?),
            record: Arc::new(TipRecord::read_cfg(buf, config)?),
        })
    }
}

/// Encodes a value for the wire.
pub(crate) fn encode(value: &impl commonware_codec::Encode) -> Bytes {
    value.encode()
}

/// Decodes arbitrary bytes as every marshal request and response. This is the body of the
/// `fuzz_marshal_wire` target.
#[cfg(any(test, feature = "mocks"))]
pub(crate) mod fuzz {
    use super::{
        Key, MAX_BLOCKS, MAX_RECORDS, Proof, Records, authenticate_records, decode_blocks,
        encode_blocks,
    };
    use crate::{
        Epochable as _,
        multimmit::{
            fuzz::ByteSchedule,
            mocks::FnDsa,
            types::{
                BlockRef, ChainId, CodecConfig, PathLimits, TipRecord, TransactionBlock,
                TransactionBlockHeader,
            },
        },
        types::{Epoch, Height},
    };
    use bytes::{BufMut, Bytes};
    use commonware_codec::{
        Buf, Codec, Copying, Decode as _, EncodeSize, Error, RangeCfg, Read, Write,
    };
    use commonware_cryptography::{Digestible, Hasher as _, Sha256, sha256::Digest as D};
    use core::{fmt::Debug, num::NonZeroU16};
    use std::sync::Arc;

    /// Epoch of the reader and of every linked block.
    const EPOCH: Epoch = Epoch::new(7);

    /// A small opaque body.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Body(Vec<u8>);

    impl Write for Body {
        fn write(&self, buf: &mut impl BufMut) {
            self.0.write(buf);
        }
    }

    impl EncodeSize for Body {
        fn encode_size(&self) -> usize {
            self.0.encode_size()
        }
    }

    impl Read for Body {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
            Vec::<u8>::read_cfg(buf, &(RangeCfg::from(..=64), ())).map(Self)
        }
    }

    impl Digestible for Body {
        type Digest = D;

        fn digest(&self) -> D {
            Sha256::hash(&[&self.0])
        }
    }

    /// Decodes `input` as every request and response a peer may send, checking that accepted
    /// values re-encode canonically and that authenticated responses keep their linkage.
    pub(crate) fn exercise(input: &[u8]) {
        let config = CodecConfig::new(6, 2, PathLimits::new(2, 1)).unwrap();
        roundtrip::<Key<D>>(input, &());
        let records = (NonZeroU16::new(MAX_RECORDS).unwrap(), config);
        roundtrip::<Records<D>>(input, &records);
        roundtrip::<Proof<FnDsa, D>>(input, &config);
        if let Ok(Records::Records(records)) = Records::<D>::decode_cfg(Copying(input), &records) {
            // A walk asks for the newest record's commitment. Records that do not chain from it
            // are rejected, and accepted ones keep their linkage.
            let before = records[0].commitment::<Sha256>();
            if let Some(authenticated) = authenticate_records::<Sha256>(records, before) {
                for pair in authenticated.windows(2) {
                    assert_eq!(pair[0].1.parent(), pair[1].0);
                }
            }
        }
        blocks(input);
        linked_ranges(input, &config);
    }

    /// Builds a linked range of blocks and records, then checks that substituting one entry
    /// fails authentication. The trusted head stays fixed across the substitution, since
    /// re-deriving it from the response would accept a different, internally consistent fork.
    fn linked_ranges(input: &[u8], config: &CodecConfig) {
        let mut schedule = ByteSchedule::cycling(input);
        let count = 2 + schedule.index() % 6;
        let mut parent = Sha256::hash(&[b"genesis"]);
        let mut history = parent;
        let mut blocks = Vec::with_capacity(count);
        let mut records = Vec::with_capacity(count);
        for i in 1..=count {
            let body = Body(schedule.take::<8>().to_vec());
            let height = Height::new(i as u64);
            let header =
                TransactionBlockHeader::new(EPOCH, ChainId::new(0), height, parent, body.digest())
                    .unwrap();
            let block = Arc::new(TransactionBlock::<Sha256, Body>::new(header, body).unwrap());
            let tips = vec![
                block.reference(),
                BlockRef::new(ChainId::new(1), height, history),
            ];
            let record = Arc::new(TipRecord::at_tips(history, tips).unwrap());
            history = record.commitment::<Sha256>();
            parent = block.reference().digest();
            blocks.push(block);
            records.push(record);
        }
        blocks.reverse();
        records.reverse();
        let head = blocks[0].reference();
        let len = NonZeroU16::new(count as u16).unwrap();
        let prefix = 1 + schedule.index() % count;
        let bytes = encode_blocks(&blocks[..prefix]);
        assert_eq!(
            decode_blocks::<Sha256, Body>(bytes, EPOCH, head, len, &()).unwrap(),
            blocks[..prefix]
        );
        let valid = authenticate_records::<Sha256>(records[..prefix].to_vec(), history).unwrap();
        assert_eq!(valid.len(), prefix);
        let index = schedule.index() % count;
        let other = (index + 1 + schedule.index() % (count - 1)) % count;
        blocks[index] = blocks[other].clone();
        records[index] = records[other].clone();
        assert!(
            decode_blocks::<Sha256, Body>(encode_blocks(&blocks), EPOCH, head, len, &()).is_none()
        );
        let wire = super::encode(&Records::Records(records));
        let Records::Records(decoded) = Records::<D>::decode_cfg(wire, &(len, *config)).unwrap()
        else {
            unreachable!()
        };
        assert!(authenticate_records::<Sha256>(decoded, history).is_none());
    }

    /// Decodes `input` as a block response for the head its first block names.
    fn blocks(input: &[u8]) {
        let mut peek = Bytes::copy_from_slice(input);
        let Ok(count) = usize::read_cfg(&mut peek, &RangeCfg::from(1..=usize::from(MAX_BLOCKS)))
        else {
            return;
        };
        let Ok(first) = TransactionBlock::<Sha256, Body>::read_cfg(&mut peek, &()) else {
            return;
        };
        let (epoch, head) = (first.header().epoch(), first.reference());
        let lens = [count, usize::from(MAX_BLOCKS)];
        for len in lens {
            let len = NonZeroU16::new(len as u16)
                .expect("lengths must be positive and at most MAX_BLOCKS");
            let decode = |bytes| decode_blocks::<Sha256, Body>(bytes, epoch, head, len, &());
            let Some(blocks) = decode(Bytes::copy_from_slice(input)) else {
                continue;
            };
            assert!(!blocks.is_empty() && blocks.len() <= usize::from(len.get()));
            assert_eq!(blocks[0].reference(), head);
            for pair in blocks.windows(2) {
                assert_eq!(pair[0].header().parent_ref(), pair[1].reference());
            }

            // Whatever labels the input carried, the blocks bear the reader's and stay the same
            // when served again.
            assert!(blocks.iter().all(|block| block.header().epoch() == epoch));
            assert_eq!(decode(encode_blocks(&blocks)).unwrap(), blocks);
        }
    }

    fn roundtrip<M>(input: &[u8], config: &M::Cfg)
    where
        M: Codec + PartialEq + Debug,
    {
        if let Ok(value) = M::decode_cfg(Copying(input), config) {
            assert_eq!(commonware_codec::Encode::encode(&value).as_ref(), input);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{CodecConfig, D, PathLimits, Records, exercise};
        use crate::{
            multimmit::types::{BlockRef, ChainId, TipRecord},
            types::Height,
        };
        use commonware_codec::{Decode as _, Encode as _};
        use commonware_cryptography::{Hasher as _, Sha256};
        use commonware_invariants::minifuzz;
        use core::num::NonZeroU16;
        use std::sync::Arc;

        #[test]
        fn records_that_do_not_chain_are_rejected() {
            let record = |seed: u8| {
                let tips = (0..2u32)
                    .map(|chain| {
                        BlockRef::<D>::new(
                            ChainId::new(chain),
                            Height::new(1),
                            Sha256::hash(&[&[seed], &chain.to_be_bytes()]),
                        )
                    })
                    .collect();
                Arc::new(TipRecord::at_tips(Sha256::hash(&[&[seed]]), tips).unwrap())
            };

            // Both records decode, but the second is not the first's parent.
            let input = Records::Records(vec![record(1), record(2)]).encode();
            let config = CodecConfig::new(6, 2, PathLimits::new(2, 1)).unwrap();
            let config = (NonZeroU16::new(2).unwrap(), config);
            assert!(Records::<D>::decode_cfg(input.clone(), &config).is_ok());
            exercise(&input);
        }

        #[test]
        fn accepted_responses_reencode_and_keep_their_linkage() {
            minifuzz::Builder::default()
                .with_search_limit(256)
                .test(|u| {
                    let len = u.int_in_range(0usize..=2047)?;
                    exercise(u.bytes(len)?);
                    Ok(())
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            testing::TestBody,
            types::{ChainId, PathLimits, TransactionBlockHeader},
        },
        types::{Epoch, Height},
    };
    use commonware_codec::{Decode as _, DecodeExt as _, Encode as _};
    use commonware_cryptography::{Digestible as _, Sha256, sha256::Digest as D};

    const EPOCH: Epoch = Epoch::new(1);

    fn chain(len: u64) -> Vec<Block<Sha256, TestBody>> {
        let mut parent = Sha256::hash(&[b"genesis"]);
        (1..=len)
            .map(|height| {
                let body = TestBody::new(Sha256::hash(&[b"app"]), Height::new(height), 0);
                let header = TransactionBlockHeader::new(
                    EPOCH,
                    ChainId::new(2),
                    Height::new(height),
                    parent,
                    body.digest(),
                )
                .unwrap();
                let block = Arc::new(TransactionBlock::new(header, body).unwrap());
                parent = block.reference().digest();
                block
            })
            .collect()
    }

    #[test]
    fn keys_round_trip_and_bound_their_lengths() {
        let head = BlockRef::new(ChainId::new(1), Height::new(9), Sha256::hash(&[b"head"]));
        let keys = [
            Key::Blocks {
                head,
                len: NonZeroU16::new(MAX_BLOCKS).unwrap(),
            },
            Key::Records {
                before: Sha256::hash(&[b"before"]),
                len: NonZeroU16::new(MAX_RECORDS).unwrap(),
            },
            Key::Proofs { after: None },
            Key::Proofs {
                after: Some((Sha256::hash(&[b"after"]), 7)),
            },
            Key::Lqc {
                id: CertificateId::new(Sha256::hash(&[b"lqc"])),
            },
        ];
        for key in keys {
            let encoded = key.encode();
            assert_eq!(encoded.len(), key.encode_size());
            assert_eq!(Key::<D>::decode(encoded).unwrap(), key);
        }
        let mut blocks = Vec::new();
        BLOCKS.write(&mut blocks);
        head.write(&mut blocks);
        (MAX_BLOCKS + 1).write(&mut blocks);
        let mut records = Vec::new();
        RECORDS.write(&mut records);
        head.digest().write(&mut records);
        (MAX_RECORDS + 1).write(&mut records);
        for invalid in [blocks, records, vec![9]] {
            assert!(Key::<D>::decode(Bytes::from(invalid)).is_err());
        }
    }

    #[test]
    fn a_request_leaves_room_for_the_count_of_a_full_reply() {
        // The count takes a second byte from 128 items on.
        for (limit, count) in [
            (127 * 76, Some(126)),
            (127 * 76 + 1, Some(127)),
            (128 * 76 + 1, Some(127)),
            (128 * 76 + 2, Some(128)),
            (76 + 1, Some(1)),
            (76, None),
        ] {
            let count = count.and_then(NonZeroU16::new);
            assert_eq!(fitting(limit, 0, 76, MAX_BLOCKS), count, "{limit}");
            assert_eq!(fitting(limit + 1, 1, 76, MAX_BLOCKS), count, "{limit}");
        }
        assert_eq!(fitting(1 << 20, 0, 76, 5), NonZeroU16::new(5));
        assert_eq!(fitting(0, 1, 76, 5), None);
    }

    #[test]
    fn blocks_authenticate_against_the_head() {
        let blocks = chain(4);
        let newest_first = blocks.iter().rev().cloned().collect::<Vec<_>>();
        let head = newest_first[0].reference();
        let decode = |bytes, epoch, head, len| {
            let len = NonZeroU16::new(len).unwrap();
            decode_blocks::<Sha256, TestBody>(bytes, epoch, head, len, &())
        };
        let encoded = encode_blocks(&newest_first);
        assert_eq!(
            decode(encoded.clone(), EPOCH, head, 4),
            Some(newest_first.clone())
        );

        // A prefix is accepted, but more blocks than requested are not.
        let prefix = encode_blocks(&newest_first[..2]);
        assert_eq!(decode(prefix, EPOCH, head, 4).map(|b| b.len()), Some(2));
        assert!(decode(encoded.clone(), EPOCH, head, 3).is_none());

        // A reader takes the same blocks under its own label, whichever one the server sent. No
        // earlier epoch has them.
        let slot = ChainId::new(0);
        let relabel = |blocks: &[Block<Sha256, TestBody>], epoch, chain| {
            blocks
                .iter()
                .map(|block| {
                    let header = block.header().carry(epoch, chain).unwrap();
                    Arc::new(TransactionBlock::new(header, block.body().clone()).unwrap())
                })
                .collect::<Vec<_>>()
        };
        let carried = relabel(&newest_first, EPOCH.next(), slot);
        let elsewhere = relabel(&newest_first, Epoch::new(9), ChainId::new(5));
        for sent in [&newest_first, &carried, &elsewhere] {
            let sent = encode_blocks(sent);
            assert_eq!(
                decode(sent.clone(), EPOCH, head, 4),
                Some(newest_first.clone())
            );
            let head = carried[0].reference();
            assert_eq!(
                decode(sent.clone(), EPOCH.next(), head, 4),
                Some(carried.clone())
            );
            assert!(decode(sent, Epoch::zero(), head, 4).is_none());
        }

        // Another head, a gap, trailing bytes, or no blocks at all are rejected.
        assert!(decode(encoded.clone(), EPOCH, newest_first[1].reference(), 4).is_none());
        let gapped = encode_blocks(&[newest_first[0].clone(), newest_first[2].clone()]);
        assert!(decode(gapped, EPOCH, head, 4).is_none());
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(decode(trailing.into(), EPOCH, head, 4).is_none());
        assert!(decode(encode_blocks::<Sha256, TestBody>(&[]), EPOCH, head, 4).is_none());
    }

    #[test]
    fn records_authenticate_newest_first() {
        let config = CodecConfig::new(4, 1, PathLimits::new(2, 1)).unwrap();
        let mut parent = Sha256::hash(&[b"base"]);
        let mut records = Vec::new();
        for height in 1..=3u64 {
            let record = TipRecord::at_tips(
                parent,
                vec![BlockRef::new(
                    ChainId::new(0),
                    Height::new(height),
                    Sha256::hash(&[&height.to_be_bytes()]),
                )],
            )
            .unwrap();
            parent = record.commitment::<Sha256>();
            records.push(Arc::new(record));
        }
        records.reverse();
        let response = Records::Records(records.clone());
        let decode = |response: &Records<D>, len| {
            let len = NonZeroU16::new(len).unwrap();
            Records::<D>::decode_cfg(response.encode(), &(len, config))
        };
        assert_eq!(decode(&response, 3).unwrap(), response);
        assert_eq!(decode(&Records::Pruned, 1).unwrap(), Records::Pruned);

        // More records than requested are rejected.
        assert!(decode(&response, 2).is_err());
        let authenticated = authenticate_records::<Sha256>(records.clone(), parent).unwrap();
        assert_eq!(authenticated.len(), 3);
        assert_eq!(authenticated[0].0, parent);

        // Any other starting commitment, or a gap, is rejected.
        assert!(authenticate_records::<Sha256>(records.clone(), records[1].parent()).is_none());
        assert!(
            authenticate_records::<Sha256>(vec![records[0].clone(), records[2].clone()], parent)
                .is_none()
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::multimmit::{mocks::FnDsa, types::arbitrary_codec_config};
        use arbitrary::{Arbitrary, Unstructured};
        use commonware_codec::conformance::{CodecConformance, generate_value};
        use commonware_conformance::Conformance;
        use commonware_cryptography_fn_dsa::FnDsa1024;

        type TestProof = Proof<FnDsa<FnDsa1024>, D>;

        impl<'a> Arbitrary<'a> for Records<D> {
            fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
                if u.arbitrary()? {
                    return Ok(Self::Pruned);
                }
                let count = u.int_in_range(1..=4usize)?;
                let records = (0..count)
                    .map(|_| u.arbitrary().map(Arc::new))
                    .collect::<arbitrary::Result<_>>()?;
                Ok(Self::Records(records))
            }
        }

        impl<'a> Arbitrary<'a> for TestProof {
            fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
                Ok(Self {
                    lqc: Arc::new(u.arbitrary()?),
                    record: Arc::new(u.arbitrary()?),
                })
            }
        }

        struct RecordsConformance;

        impl Conformance for RecordsConformance {
            async fn commit(seed: u64) -> Vec<u8> {
                let records = generate_value::<Records<D>>(seed);
                let encoded = records.encode();
                let config = (
                    NonZeroU16::new(MAX_RECORDS).unwrap(),
                    arbitrary_codec_config(),
                );
                assert_eq!(
                    Records::decode_cfg(encoded.clone(), &config).unwrap(),
                    records
                );
                encoded.to_vec()
            }
        }

        struct ProofConformance;

        impl Conformance for ProofConformance {
            async fn commit(seed: u64) -> Vec<u8> {
                let proof = generate_value::<TestProof>(seed);
                let encoded = proof.encode();
                assert_eq!(
                    TestProof::decode_cfg(encoded.clone(), &arbitrary_codec_config()).unwrap(),
                    proof
                );
                encoded.to_vec()
            }
        }

        commonware_conformance::conformance_tests! {
            CodecConformance<Key<D>> => 128,
            RecordsConformance => 128,
            ProofConformance => 128,
        }
    }
}
