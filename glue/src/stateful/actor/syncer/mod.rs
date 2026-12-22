use crate::stateful::{
    Application,
    actor::BlockDigest,
    db::{Anchor, DatabaseSet},
};
use commonware_codec::{Buf, EncodeSize, Error, FixedSize, Read, ReadExt, Write};
use commonware_consensus::{
    Heightable,
    simplex::{
        marshal::{
            Identifier,
            core::{Floor, Mailbox as MarshalMailbox, Processed, Variant},
        },
        types::Finalization,
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Digest, Digested,
    certificate::{ScopeCfg, Verifier},
};
use commonware_runtime::BufMut;
use commonware_utils::Array;

mod actor;
pub(crate) use actor::{Config, Syncer};

pub(crate) mod mailbox;
pub(crate) use mailbox::{Mailbox, UpdateOutcome};

mod plan;
pub use plan::SyncPlan;

/// Durable state sync progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SyncState<S, C>
where
    S: Verifier,
    C: Digest,
{
    /// A floor is selected and state sync has not completed.
    InProgress(Finalization<S, C>),
    /// Completion is recorded at this height, and peer state sync never runs again.
    Complete(Height),
}

impl<S, C> Write for SyncState<S, C>
where
    S: Verifier,
    C: Digest,
{
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::InProgress(finalization) => {
                0u8.write(writer);
                finalization.write(writer);
            }
            Self::Complete(height) => {
                1u8.write(writer);
                height.write(writer);
            }
        }
    }
}

impl<S, C> EncodeSize for SyncState<S, C>
where
    S: Verifier,
    C: Digest,
{
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::InProgress(finalization) => finalization.encode_size(),
                Self::Complete(height) => height.encode_size(),
            }
    }
}

impl<S, C> Read for SyncState<S, C>
where
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
    C: Digest,
{
    type Cfg = <S::Certificate as Read>::Cfg;

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(reader)? {
            0 => Ok(Self::InProgress(Finalization::read_cfg(reader, cfg)?)),
            1 => Ok(Self::Complete(Height::read(reader)?)),
            n => Err(Error::InvalidEnum(n)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, S, C> arbitrary::Arbitrary<'a> for SyncState<S, C>
where
    S: Verifier,
    S::Certificate: for<'b> arbitrary::Arbitrary<'b>,
    C: Digest + for<'b> arbitrary::Arbitrary<'b>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(if u.arbitrary::<bool>()? {
            Self::InProgress(u.arbitrary()?)
        } else {
            Self::Complete(u.arbitrary()?)
        })
    }
}

/// Databases and the anchor they reflect.
pub struct Artifact<E, A>
where
    A: Application<E>,
{
    /// The owned database set produced by sync.
    pub databases: A::Databases,
    /// Anchor of the block reflected by `databases`.
    pub anchor: Anchor<BlockDigest<A, E>>,
}

/// Returns the block state sync starts from.
///
/// Start at the selected floor or at the block backing later durable progress.
/// Marshal never redelivers a processed block. If it stops before confirming
/// the anchor, return `None` so the persisted plan can resume on restart.
pub(crate) async fn resolve<S, V, N>(
    marshal: &MarshalMailbox<S, V, N>,
    floor: Floor,
    finalization: &Finalization<S, V::Commitment>,
) -> Option<Digested<V::ApplicationBlock>>
where
    S: Verifier,
    V: Variant,
    N: Array,
{
    // The startup snapshot precedes installation. Marshal can settle the selection
    // without ever obtaining its block if later evidence proves it was processed.
    let round = finalization.round();
    let floor = if floor.cutoff().covers(round) {
        floor
    } else {
        marshal
            .wait_for_floor()
            .await
            .filter(|floor| floor.cutoff().covers(round))?
    };

    // Only a matching successor can put the selection ahead of the processed
    // block. When the predecessor is absent, the successor is already the anchor.
    // The settled floor covers the selection, so a match at the next height is
    // finalized and stored.
    //
    // Ask by digest first, because a queued prune can discard a lookup by height.
    // That lookup also reads the buffer and caches, which can hold the digest
    // under another commitment. In that case ask the archive, which holds one
    // block per height. A queued prune can still end that second lookup.
    let commitment = finalization.proposal.payload;
    let selected = match floor.processed() {
        Some(Processed::Block(height)) => {
            let digest = V::commitment_to_inner(commitment);
            let mut block = marshal
                .try_get_block(Identifier::Digest(digest))
                .await
                .ok()?;
            if block
                .as_ref()
                .is_some_and(|block| V::commitment(block) != commitment)
            {
                block = marshal
                    .try_get_block(Identifier::Height(height.next()))
                    .await
                    .ok()?;
            }
            block.filter(|block| {
                block.height() == height.next() && V::commitment(block) == commitment
            })
        }
        Some(Processed::Absent(_)) | None => None,
    };

    // Confirm last. A live floor can move the anchor past the selection during
    // the lookup. A dropped reply leaves the sync plan in progress.
    //
    //   settled floor -> matching successor? -> live anchor -> later block
    let (_, anchor) = marshal.get_anchor().await?;
    let block = selected
        .filter(|block| block.height() > anchor.height())
        .unwrap_or(anchor);
    Some(V::into_shared(block))
}

/// Opens the database set at the later of the block at `completed` and the block backing marshal's
/// processed position ([`Processed::anchor`]), or at genesis when neither exists.
///
/// Returns `None` if marshal drops the block lookup. A confirmed miss is fatal.
/// A crash can leave databases ahead of the block or at different checkpoints. Each database
/// discards any suffix past its target and panics if it cannot open at that target.
pub(crate) async fn open<E, A, V, N>(
    context: E,
    marshal: &MarshalMailbox<A::Verifier, V, N>,
    db_config: <A::Databases as DatabaseSet<E>>::Config,
    completed: Option<Height>,
) -> Option<Artifact<E, A>>
where
    A: Application<E>,
    V: Variant<ApplicationBlock = A::Block>,
    N: Array,
{
    // Prefer the block backing marshal's processed position when it covers completion.
    let anchor = marshal.get_anchor().await;
    let height = completed
        .into_iter()
        .chain(anchor.as_ref().map(|(processed, _)| processed.height()))
        .max()
        .unwrap_or_else(Height::zero);
    let block = if let Some((processed, block)) = anchor
        && processed.height() == height
    {
        V::into_shared(block)
    } else {
        V::into_shared(
            marshal
                .try_get_block(Identifier::Height(height))
                .await
                .ok()?
                .expect("marshal must return completed state sync block"),
        )
    };

    // Open every database at the targets of the same block.
    let processed_targets = A::sync_targets(block.inner());
    let databases = A::Databases::init(context, db_config, Some(processed_targets)).await;
    Some(Artifact {
        databases,
        anchor: Anchor::from_block(&block),
    })
}

#[cfg(all(test, feature = "arbitrary"))]
mod tests {
    mod conformance {
        use crate::stateful::{actor::syncer::SyncState, tests::mocks::TestScheme};
        use commonware_codec::conformance::CodecConformance;
        use commonware_cryptography::sha256::Digest as Sha256Digest;

        commonware_conformance::conformance_tests! {
            CodecConformance<SyncState<TestScheme, Sha256Digest>>,
        }
    }
}
