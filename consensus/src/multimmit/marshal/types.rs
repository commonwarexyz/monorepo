//! Marshal's public value types.

use super::store::Error as StorageError;
use crate::{
    Block, Epochable, Viewable,
    multimmit::{
        actors::util::Completion,
        scheme::Scheme,
        types::{BlockRef, CertificateId, CodecConfig, Lqc, TipRecord, ensure_canonical_chains},
    },
    types::{Epoch, View},
};
#[cfg(feature = "arbitrary")]
use crate::{multimmit::types::ChainId, types::Height};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::{Digest, Hasher};
use commonware_utils::acknowledgement::Exact;
use std::{error::Error as StdError, fmt, future::Future, sync::Arc};

/// Cryptographic verification for peer-resolved L-QCs and externally supplied floor anchors.
pub trait LqcVerifier<H: Hasher, S: Scheme>: Send + 'static {
    /// Verification failure returned for an invalid proof or unavailable verifier.
    type Error: StdError + Send + Sync + 'static;

    /// Authenticates one externally resolved L-QC before marshal admits it.
    fn verify(
        &mut self,
        proof: &Lqc<S, H::Digest>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Returns whether `error` only shows that this node lacks material to judge the proof.
    ///
    /// Marshal then asks for the proof again without blocking its supplier.
    fn unresolved(_error: &Self::Error) -> bool {
        false
    }
}

/// Index of a block in Marshal's finalized stream.
///
/// Every node assigns the same index to a block, whether it replays from genesis or starts
/// from a state-sync floor. Index zero is reserved for genesis. Delivery starts at one.
/// A block's height counts only the blocks on its producer chain.
///
/// Indices encode as a fixed-width big-endian `u64` so they can key fixed-size records.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct OutputIndex(u64);

impl OutputIndex {
    /// Returns index zero, the stream's genesis.
    pub const fn zero() -> Self {
        Self(0)
    }

    /// Creates a new index from a u64 value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the underlying u64 value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns true if this is index zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Returns the next index.
    ///
    /// # Panics
    ///
    /// Panics if the index is `u64::MAX`.
    pub const fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("output index must fit in u64"))
    }

    /// Returns the previous index, or `None` if this is index zero.
    pub fn previous(self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }
}

impl fmt::Display for OutputIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Write for OutputIndex {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl FixedSize for OutputIndex {
    const SIZE: usize = <u64 as FixedSize>::SIZE;
}

impl Read for OutputIndex {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self(u64::read(buf)?))
    }
}

/// One item marshal reports to the application, in stream order.
#[derive(Clone, Debug)]
pub enum Update<B: Block> {
    /// One complete block in the finalized application stream, at the next output index.
    Block {
        /// Canonical index of the block in the finalized stream.
        index: OutputIndex,
        /// Complete block, including its protocol-defined header and opaque application body.
        block: Arc<B>,
        /// Acknowledged after the application has durably applied the block.
        acknowledgement: Exact,
    },
    /// A tip-history record of the finalized leader chain closes here.
    ///
    /// Every finalized leader block commits one record, including a record that places no new
    /// block, and every node reports the same boundaries at the same places in the stream. A
    /// boundary follows the block at `through` and precedes every later block. Consecutive
    /// boundaries share `through` when a record places nothing new. Applications can use
    /// boundaries as a deterministic clock, for example to seal a batch of blocks that did not
    /// fill.
    ///
    /// The boundaries of the records a floor covers are part of the state it resumes after.
    Boundary {
        /// Index of the last block before the boundary, zero before any block.
        through: OutputIndex,
        /// Commitment of the record that closes.
        record: B::Digest,
        /// Acknowledged after the application has durably processed the boundary.
        acknowledgement: Exact,
    },
}

/// A public marshal request failed.
#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    /// The marshal service has reached its configured ingress capacity: its queue is full (for
    /// requests that do not wait for room), or staged blocks not yet appended exceed the staging
    /// budget.
    #[error("marshal service is busy")]
    Busy,
    /// The marshal service has stopped accepting work.
    #[error("marshal service is closed")]
    Closed,
    /// Marshal refused the request, leaving its state unchanged. Retrying the same request
    /// fails the same way.
    #[error("marshal rejected the request: {0}")]
    Rejected(&'static str),
    /// Marshal stopped on a failure.
    #[error("marshal failed: {0}")]
    Failed(#[from] Failure),
}

/// The failure that stopped marshal, with its typed cause as the error source.
#[derive(Clone, Debug, thiserror::Error)]
#[error(transparent)]
pub struct Failure(Arc<Cause>);

impl From<Cause> for Failure {
    fn from(cause: Cause) -> Self {
        Self(Arc::new(cause))
    }
}

/// Why marshal stopped.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Cause {
    /// A storage operation failed, and the store is not used again.
    #[error("storage failed: {0}")]
    Storage(#[from] StorageError),
    /// The application dropped an acknowledgement without acknowledging it.
    #[error("the application dropped an acknowledgement")]
    Acknowledgement,
    /// The application stopped accepting updates.
    #[error("the application stopped accepting updates")]
    Application,
    /// Authenticated proofs contradict each other: more faults than the protocol tolerates.
    #[error("authenticated proofs contradict each other: {0}")]
    Safety(&'static str),
    /// The history records waiting in the consensus feed exceeded their byte bound.
    #[error("the backlog of history records exceeded its bound")]
    Backlog,
    /// A marshal task failed.
    #[error("marshal task failed: {0}")]
    Task(commonware_runtime::Error),
}

/// Completion of one staged block's durable custody.
///
/// The block is crash-recoverable once [`Custody::wait`] succeeds. A marshal that stops first
/// resolves it to [`Error::Closed`].
pub type Custody = Completion<Error>;

/// A state-sync floor from which marshal can resume ordering.
///
/// The application snapshot must contain every block through `emitted`. Each output advances one
/// producer chain by one height, so the floor's public index is the sum of `emitted`'s heights
/// plus the earlier outputs on departed chains. Delivery resumes after the floor.
///
/// Decoding checks only the floor's shape. Marshal authenticates a floor when it is installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor<S: Scheme, D: Digest> {
    pub(super) anchor: Arc<Lqc<S, D>>,
    pub(super) history: Arc<TipRecord<D>>,
    pub(super) emitted: Vec<BlockRef<D>>,
}

impl<S: Scheme, D: Digest> Floor<S, D> {
    /// Creates a floor from an anchoring L-QC, the tip-history opening its leader committed, and
    /// the highest block of the application snapshot on every chain, in chain order.
    pub const fn new(
        anchor: Arc<Lqc<S, D>>,
        history: Arc<TipRecord<D>>,
        emitted: Vec<BlockRef<D>>,
    ) -> Self {
        Self {
            anchor,
            history,
            emitted,
        }
    }

    /// Returns the L-QC anchoring the floor.
    pub fn anchor(&self) -> &Lqc<S, D> {
        &self.anchor
    }

    /// Returns the tip-history opening committed by the anchor's leader.
    pub fn history(&self) -> &TipRecord<D> {
        &self.history
    }

    /// Returns the application snapshot frontier in chain order.
    pub fn emitted(&self) -> &[BlockRef<D>] {
        &self.emitted
    }

    /// Checks the frontier against the receiving epoch before computing its output index.
    pub(super) fn checked_index(&self, chains: usize) -> Result<u64, &'static str> {
        if self.emitted.len() != chains {
            return Err("emitted frontier has the wrong number of chains");
        }
        ensure_canonical_chains(self.emitted.iter().map(BlockRef::chain))
            .map_err(|_| "emitted frontier is not in chain order")?;
        self.emitted
            .iter()
            .try_fold(0u64, |sum, block| sum.checked_add(block.height().get()))
            .ok_or("emitted frontier overflows the output index")
    }
}

/// A floor takes the epoch its anchor's certificate signs.
impl<S: Scheme, D: Digest> Epochable for Floor<S, D> {
    fn epoch(&self) -> Epoch {
        self.anchor.epoch()
    }
}

/// A floor takes the view its anchor's certificate signs.
impl<S: Scheme, D: Digest> Viewable for Floor<S, D> {
    fn view(&self) -> View {
        self.anchor.view()
    }
}

impl<S: Scheme, D: Digest> Write for Floor<S, D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.anchor.write(writer);
        self.history.write(writer);
        self.emitted.write(writer);
    }
}

impl<S: Scheme, D: Digest> EncodeSize for Floor<S, D> {
    fn encode_size(&self) -> usize {
        self.anchor.encode_size() + self.history.encode_size() + self.emitted.encode_size()
    }
}

impl<S: Scheme, D: Digest> Read for Floor<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(reader: &mut impl Buf, config: &Self::Cfg) -> Result<Self, CodecError> {
        let anchor = Lqc::<S, D>::read_cfg(reader, config)?;
        let history = TipRecord::<D>::read_cfg(reader, config)?;
        let emitted =
            Vec::<BlockRef<D>>::read_cfg(reader, &(RangeCfg::exact(config.chains()), ()))?;
        let floor = Self::new(Arc::new(anchor), Arc::new(history), emitted);
        floor.checked_index(config.chains()).map_err(|reason| {
            CodecError::Invalid("consensus::multimmit::marshal::Floor", reason)
        })?;
        Ok(floor)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, S> arbitrary::Arbitrary<'a> for Floor<S, commonware_cryptography::sha256::Digest>
where
    S: Scheme,
    Lqc<S, commonware_cryptography::sha256::Digest>: arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let emitted = (0..crate::multimmit::types::arbitrary_codec_config().chains())
            .map(|chain| {
                // Heights stay small enough that the floor's index fits the output index.
                Ok(BlockRef::new(
                    ChainId::new(chain as u32),
                    Height::new(u64::from(u.arbitrary::<u32>()?)),
                    u.arbitrary()?,
                ))
            })
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self::new(
            Arc::new(u.arbitrary()?),
            Arc::new(u.arbitrary()?),
            emitted,
        ))
    }
}

/// Marshal's progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarshalProgress<D: Digest> {
    /// The floor marshal last installed or pruned to, if any.
    pub floor: Option<CertificateId<D>>,
    /// The highest output index durable proofs authenticate.
    pub proven: OutputIndex,
    /// The highest output index delivered to the application.
    pub delivered: OutputIndex,
    /// The highest output index durably acknowledged.
    pub acknowledged: OutputIndex,
    /// Last durably acknowledged history commitment, or `None` while the
    /// boundary after the last acknowledged block is still owed.
    pub closed_history: Option<D>,
}

#[cfg(all(test, feature = "arbitrary"))]
mod tests {
    use super::*;

    mod conformance {
        use super::*;
        use crate::multimmit::mocks::FnDsa;
        use commonware_codec::{
            Decode as _, Encode as _,
            conformance::{CodecConformance, generate_value},
        };
        use commonware_cryptography::sha256::Digest as Sha256Digest;
        use commonware_cryptography_fn_dsa::FnDsa1024;

        type TestFloor = Floor<FnDsa<FnDsa1024>, Sha256Digest>;

        #[test]
        fn floors_round_trip_and_reject_invalid_frontiers() {
            let config = crate::multimmit::types::arbitrary_codec_config();
            for seed in 0..32 {
                // A canonical floor round-trips, and a truncated encoding fails.
                let floor = generate_value::<TestFloor>(seed);
                let encoded = floor.encode();
                assert_eq!(
                    TestFloor::decode_cfg(encoded.clone(), &config).unwrap(),
                    floor
                );
                assert!(
                    TestFloor::decode_cfg(encoded.slice(..encoded.len() - 1), &config).is_err()
                );

                // A frontier out of chain order fails to decode.
                let mut emitted = floor.emitted().to_vec();
                emitted.swap(0, 1);
                let shuffled = Floor::new(
                    Arc::clone(&floor.anchor),
                    Arc::clone(&floor.history),
                    emitted,
                );
                assert!(matches!(
                    TestFloor::decode_cfg(shuffled.encode(), &config),
                    Err(CodecError::Invalid(..))
                ));

                // A frontier whose heights overflow the output index fails to decode.
                let overflowing = floor
                    .emitted()
                    .iter()
                    .map(|reference| {
                        BlockRef::new(reference.chain(), Height::new(u64::MAX), reference.digest())
                    })
                    .collect();
                let overflowing = Floor::new(
                    Arc::clone(&floor.anchor),
                    Arc::clone(&floor.history),
                    overflowing,
                );
                assert!(matches!(
                    TestFloor::decode_cfg(overflowing.encode(), &config),
                    Err(CodecError::Invalid(..))
                ));
            }
        }

        commonware_conformance::conformance_tests! {
            CodecConformance<OutputIndex> => 1024,
            CodecConformance<TestFloor> => 128,
        }
    }
}
