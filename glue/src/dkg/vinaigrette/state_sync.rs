//! Durable state-sync material and epoch checkpoints for Vinaigrette restart and sync.
//!
//! Mirrors [`crate::dkg::state_sync`] without BLS-specific type parameters: stores
//! [`StateSync`] floor material and per-epoch [`Checkpoint`]s in dedicated metadata partitions
//! so marshal can prune finalized blocks freely while restarts and state-syncing nodes recover
//! every active epoch boundary cleanly.
//!
//! Callers coordinating [`super::reshare::Actor`] and [`super::orchestrator::EngineActor`]
//! should pass `plan.startup_info(genesis_info).await` as `reshare::Config::initial_info` so
//! both actors start from the same state-synced epoch. Serving persisted [`Checkpoint`]s over
//! a Vinaigrette P2P probe protocol is planned as follow-up work.

use crate::dkg::{
    network::Directory,
    vinaigrette::{
        ReshareBlock,
        types::{EpochInfo, Payload},
    },
};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, Decode as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _,
    Write,
};
use commonware_consensus::{
    Epochable as _,
    marshal::core::{Processed, Variant as MarshalVariant},
    simplex::{scheme::Scheme, types::Finalization},
    types::{Epoch, Epocher as _, FixedEpocher, Height},
};
use commonware_cryptography::{Digest, Signature, certificate::Verifier};
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::{
    fixed_bytes,
    sequence::{FixedBytes, U64, Unit},
    sync::AsyncMutex,
};
use std::{collections::BTreeMap, fmt, num::NonZeroU32, sync::Arc};

const STATE_SYNC_KEY: FixedBytes<1> = fixed_bytes!("00");
const STATE_SYNC_SUFFIX: &str = "_vinaigrette_dkg_state_sync";
const CHECKPOINT_SUFFIX: &str = "_vinaigrette_dkg_checkpoint";

/// Storage settings for a Vinaigrette state-sync recovery plan.
#[derive(Clone, Debug)]
pub struct Config<B> {
    /// Stable node-wide partition prefix.
    pub partition_prefix: String,
    /// Maximum entries accepted in each persisted participant set.
    pub max_participants: NonZeroU32,
    /// Codec configuration for the application's blocks.
    pub block_codec_config: B,
}

/// Public material needed to start Vinaigrette DKG/orchestrator actors in a state-synced epoch.
pub struct StateSync<S, D, Sig, Dir = Unit>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    /// Public information for the epoch containing the state-sync floor.
    pub info: EpochInfo<S::PublicKey, Sig, Dir>,
    /// Finalized floor selected for application state sync.
    pub floor: Finalization<S, D>,
}

impl<S, D, Sig, Dir> Clone for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn clone(&self) -> Self {
        Self {
            info: self.info.clone(),
            floor: self.floor.clone(),
        }
    }
}

impl<S, D, Sig, Dir> fmt::Debug for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StateSync")
            .field("info", &self.info)
            .field("floor", &self.floor)
            .finish()
    }
}

impl<S, D, Sig, Dir> PartialEq for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn eq(&self, other: &Self) -> bool {
        self.info == other.info && self.floor == other.floor
    }
}

impl<S, D, Sig, Dir> Eq for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
}

impl<S, D, Sig, Dir> Write for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn write(&self, writer: &mut impl BufMut) {
        self.info.write(writer);
        self.floor.write(writer);
    }
}

impl<S, D, Sig, Dir> EncodeSize for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn encode_size(&self) -> usize {
        self.info.encode_size() + self.floor.encode_size()
    }
}

impl<S, D, Sig, Dir> Read for StateSync<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    type Cfg = (NonZeroU32, <S::Certificate as Read>::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (max_participants, certificate): &Self::Cfg,
    ) -> Result<Self, CodecError> {
        Ok(Self {
            info: EpochInfo::read_cfg(reader, max_participants)?,
            floor: Finalization::read_cfg(reader, certificate)?,
        })
    }
}

type SigOf<MV> = <<MV as MarshalVariant>::ApplicationBlock as ReshareBlock>::Signature;
type DirOf<MV> = <<MV as MarshalVariant>::ApplicationBlock as ReshareBlock>::Directory;
type BlockCfg<MV> = <<MV as MarshalVariant>::ApplicationBlock as Read>::Cfg;
type Material<S, MV> = StateSync<S, <MV as MarshalVariant>::Commitment, SigOf<MV>, DirOf<MV>>;
type StoredRecord<S, MV> = Record<S, <MV as MarshalVariant>::Commitment, SigOf<MV>, DirOf<MV>>;
type InfoOf<S, MV> = EpochInfo<<S as Verifier>::PublicKey, SigOf<MV>, DirOf<MV>>;

/// Boundary block an epoch starts from, together with marshal's finalization when available.
pub struct Checkpoint<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    block: MV::StoredBlock,
    commitment: MV::Commitment,
    finalization: Option<Finalization<S, MV::Commitment>>,
}

impl<S, MV> Checkpoint<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    /// Creates a checkpoint of boundary `block` with marshal's `finalization`, if any.
    pub fn new(block: MV::Block, finalization: Option<Finalization<S, MV::Commitment>>) -> Self {
        let commitment = MV::commitment(&block);
        if let Some(proof) = &finalization {
            assert_eq!(
                proof.proposal.payload, commitment,
                "boundary block does not match its finalization"
            );
        }
        Self {
            block: block.into(),
            commitment,
            finalization,
        }
    }

    /// Returns the commitment of the boundary block.
    pub const fn commitment(&self) -> MV::Commitment {
        self.commitment
    }

    /// Returns the finalization of the boundary block, if present.
    pub const fn finalization(&self) -> Option<&Finalization<S, MV::Commitment>> {
        self.finalization.as_ref()
    }

    /// Returns the boundary block.
    pub fn block(&self) -> MV::Block {
        MV::restore(self.block.clone(), MV::commitment_to_inner(self.commitment))
    }

    /// Returns the [`EpochInfo`] carried by the boundary block.
    pub fn info(&self) -> InfoOf<S, MV> {
        let block = MV::into_shared(self.block());
        match block.inner().payload() {
            Some(Payload::EpochInfo(info)) => info,
            None => panic!("checkpoint block must carry epoch info"),
        }
    }
}

impl<S, MV> Clone for Checkpoint<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    fn clone(&self) -> Self {
        Self {
            block: self.block.clone(),
            commitment: self.commitment,
            finalization: self.finalization.clone(),
        }
    }
}

impl<S, MV> Write for Checkpoint<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    fn write(&self, writer: &mut impl BufMut) {
        self.block.write(writer);
        self.commitment.write(writer);
        self.finalization.write(writer);
    }
}

impl<S, MV> EncodeSize for Checkpoint<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    fn encode_size(&self) -> usize {
        self.block.encode_size() + self.commitment.encode_size() + self.finalization.encode_size()
    }
}

impl<S, MV> Read for Checkpoint<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    type Cfg = (BlockCfg<MV>, <S::Certificate as Read>::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (block, certificate): &Self::Cfg,
    ) -> Result<Self, CodecError> {
        Ok(Self {
            block: MV::StoredBlock::read_cfg(reader, block)?,
            commitment: MV::Commitment::read(reader)?,
            finalization: Option::<Finalization<S, MV::Commitment>>::read_cfg(reader, certificate)?,
        })
    }
}

/// Returns the epoch containing the first height after `processed`.
pub(crate) fn recovered_epoch(processed: Processed, epocher: &FixedEpocher) -> Epoch {
    epocher
        .containing(processed.height().next())
        .expect("epocher must know recovered height")
        .epoch()
}

struct Record<S, D, Sig, Dir = Unit>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    material: StateSync<S, D, Sig, Dir>,
    floor_height: Option<Height>,
}

impl<S, D, Sig, Dir> Clone for Record<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn clone(&self) -> Self {
        Self {
            material: self.material.clone(),
            floor_height: self.floor_height,
        }
    }
}

impl<S, D, Sig, Dir> Write for Record<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn write(&self, writer: &mut impl BufMut) {
        self.material.write(writer);
        self.floor_height.write(writer);
    }
}

impl<S, D, Sig, Dir> EncodeSize for Record<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    fn encode_size(&self) -> usize {
        self.material.encode_size() + self.floor_height.encode_size()
    }
}

impl<S, D, Sig, Dir> Read for Record<S, D, Sig, Dir>
where
    S: Scheme<D>,
    D: Digest,
    Sig: Signature,
    Dir: Directory<S::PublicKey>,
{
    type Cfg = (NonZeroU32, <S::Certificate as Read>::Cfg);

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            material: StateSync::read_cfg(reader, cfg)?,
            floor_height: Option::<Height>::read(reader)?,
        })
    }
}

enum MaterialState<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    Pending(Option<StoredRecord<S, MV>>),
    Resolved(Option<StoredRecord<S, MV>>),
}

impl<S, MV> MaterialState<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    const fn record(&self) -> Option<&StoredRecord<S, MV>> {
        match self {
            Self::Pending(r) | Self::Resolved(r) => r.as_ref(),
        }
    }

    const fn record_mut(&mut self) -> Option<&mut StoredRecord<S, MV>> {
        match self {
            Self::Pending(r) | Self::Resolved(r) => r.as_mut(),
        }
    }
}

struct Inner<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    state_sync_partition: String,
    checkpoint_partition: String,
    material: MaterialState<S, MV>,
    checkpoints: BTreeMap<Epoch, Checkpoint<S, MV>>,
}

/// Durable state-sync material and per-epoch boundary checkpoint plan shared by
/// Vinaigrette reshare and engine orchestrator actors.
pub struct Plan<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    inner: Option<Arc<AsyncMutex<Inner<S, MV>>>>,
}

impl<S, MV> Clone for Plan<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S, MV> Plan<S, MV>
where
    S: Scheme<MV::Commitment>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    /// Returns a disabled plan that records no state-sync material or checkpoints.
    pub const fn disabled() -> Self {
        Self { inner: None }
    }

    /// Initializes the durable plan under `config.partition_prefix`, optionally installing
    /// fresh state-sync `material`.
    pub async fn init<E: Context>(
        context: E,
        config: Config<BlockCfg<MV>>,
        material: Option<Material<S, MV>>,
    ) -> Self {
        let state_sync_partition = format!("{}{STATE_SYNC_SUFFIX}", config.partition_prefix);
        let checkpoint_partition = format!("{}{CHECKPOINT_SUFFIX}", config.partition_prefix);

        let mut ss_meta: Metadata<E, FixedBytes<1>, Vec<u8>> = Metadata::init(
            context.child("vinaigrette_state_sync_meta"),
            metadata::Config {
                partition: state_sync_partition.clone(),
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to initialize vinaigrette state-sync metadata");

        let record = if let Some(mat) = material {
            assert_eq!(
                mat.info.epoch,
                mat.floor.epoch(),
                "state-sync epoch info must match floor finalization epoch"
            );
            let rec = Record {
                material: mat,
                floor_height: None,
            };
            ss_meta.put(STATE_SYNC_KEY, rec.encode().to_vec());
            ss_meta
                .sync()
                .await
                .expect("failed to sync vinaigrette state-sync metadata");
            Some(rec)
        } else if let Some(bytes) = ss_meta.get(&STATE_SYNC_KEY) {
            let decoded = Record::decode_cfg(
                Copying(bytes.as_slice()),
                &(
                    config.max_participants,
                    S::certificate_codec_config_unbounded(),
                ),
            )
            .expect("failed to decode persisted vinaigrette state-sync record");
            Some(decoded)
        } else {
            None
        };

        let cp_meta: Metadata<E, U64, Vec<u8>> = Metadata::init(
            context.child("vinaigrette_checkpoint_meta"),
            metadata::Config {
                partition: checkpoint_partition.clone(),
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to initialize vinaigrette checkpoint metadata");

        let mut checkpoints = BTreeMap::new();
        for key in cp_meta.keys() {
            if let Some(bytes) = cp_meta.get(key) {
                let cp = Checkpoint::decode_cfg(
                    Copying(bytes.as_slice()),
                    &(
                        config.block_codec_config.clone(),
                        S::certificate_codec_config_unbounded(),
                    ),
                )
                .expect("failed to decode persisted vinaigrette checkpoint");
                checkpoints.insert(Epoch::new(key.into()), cp);
            }
        }

        Self {
            inner: Some(Arc::new(AsyncMutex::new(Inner {
                state_sync_partition,
                checkpoint_partition,
                material: MaterialState::Pending(record),
                checkpoints,
            }))),
        }
    }

    /// Returns the persisted state-sync material and optional recorded floor height.
    pub async fn state_sync(&self) -> Option<(Material<S, MV>, Option<Height>)> {
        let inner = self.inner.as_ref()?;
        let guard = inner.lock().await;
        guard
            .material
            .record()
            .map(|r| (r.material.clone(), r.floor_height))
    }

    /// Returns the state-synced [`EpochInfo`] if present and newer than `fallback`, or
    /// `fallback` otherwise. Pass this into `reshare::Config::initial_info` so
    /// [`super::reshare::Actor`] and [`super::orchestrator::EngineActor`] coordinate on the
    /// same state-synced startup epoch.
    pub async fn startup_info(&self, fallback: InfoOf<S, MV>) -> InfoOf<S, MV> {
        match self.state_sync().await {
            Some((mat, _)) if mat.info.epoch > fallback.epoch => mat.info,
            _ => fallback,
        }
    }

    /// Resolves persisted state-sync material for `recovered_epoch`.
    ///
    /// The first call latches the resolution for every clone of this plan, matching
    /// [`crate::dkg::state_sync::Plan`]. Clears and returns `None` once `recovered_epoch`
    /// has advanced past the synced epoch.
    pub async fn resolve<E: Context>(
        &self,
        context: E,
        recovered_epoch: Option<Epoch>,
    ) -> Option<Material<S, MV>> {
        let inner = self.inner.as_ref()?;
        let mut guard = inner.lock().await;
        let candidate = match &guard.material {
            MaterialState::Resolved(resolved) => {
                return resolved.as_ref().map(|r| r.material.clone());
            }
            MaterialState::Pending(candidate) => candidate.clone(),
        };
        let Some(candidate) = candidate else {
            guard.material = MaterialState::Resolved(None);
            return None;
        };
        if recovered_epoch.is_none_or(|e| e <= candidate.material.info.epoch) {
            let material = candidate.material.clone();
            guard.material = MaterialState::Resolved(Some(candidate));
            return Some(material);
        }

        let partition = guard.state_sync_partition.clone();
        let mut ss_meta: Metadata<E, FixedBytes<1>, Vec<u8>> = Metadata::init(
            context.child("vinaigrette_state_sync_meta"),
            metadata::Config {
                partition,
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to open vinaigrette state-sync metadata");
        ss_meta.remove(&STATE_SYNC_KEY);
        ss_meta
            .sync()
            .await
            .expect("failed to clear stale vinaigrette state-sync metadata");
        guard.material = MaterialState::Resolved(None);
        None
    }

    /// Records the floor block height once marshal delivers it.
    pub async fn record_floor_height<E: Context>(&self, context: E, height: Height) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        let mut guard = inner.lock().await;
        let Some(rec) = guard.material.record_mut() else {
            return;
        };
        if rec.floor_height == Some(height) {
            return;
        }
        rec.floor_height = Some(height);
        let encoded = rec.encode().to_vec();
        let partition = guard.state_sync_partition.clone();
        let mut ss_meta: Metadata<E, FixedBytes<1>, Vec<u8>> = Metadata::init(
            context.child("vinaigrette_state_sync_meta"),
            metadata::Config {
                partition,
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to open vinaigrette state-sync metadata");
        ss_meta.put(STATE_SYNC_KEY, encoded);
        ss_meta
            .sync()
            .await
            .expect("failed to sync vinaigrette floor height");
    }

    /// Deletes persisted state-sync material once the chain advances past its epoch.
    pub async fn clear_state_sync<E: Context>(&self, context: E) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        let mut guard = inner.lock().await;
        if guard.material.record().is_none() {
            return;
        }
        guard.material = MaterialState::Resolved(None);
        let partition = guard.state_sync_partition.clone();
        let mut ss_meta: Metadata<E, FixedBytes<1>, Vec<u8>> = Metadata::init(
            context.child("vinaigrette_state_sync_meta"),
            metadata::Config {
                partition,
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to open vinaigrette state-sync metadata");
        ss_meta.remove(&STATE_SYNC_KEY);
        ss_meta
            .sync()
            .await
            .expect("failed to clear vinaigrette state-sync metadata");
    }

    /// Returns the stored checkpoint for `epoch`, if any.
    pub async fn checkpoint(&self, epoch: Epoch) -> Option<Checkpoint<S, MV>> {
        let inner = self.inner.as_ref()?;
        let guard = inner.lock().await;
        guard.checkpoints.get(&epoch).cloned()
    }

    /// Persists `checkpoint` for `epoch` and prunes checkpoints strictly older than
    /// `retain_from`.
    ///
    /// Redelivery of the same boundary without a finalization preserves any previously
    /// recorded finalization for the same commitment.
    pub async fn record_checkpoint<E: Context>(
        &self,
        context: E,
        epoch: Epoch,
        mut checkpoint: Checkpoint<S, MV>,
        retain_from: Epoch,
    ) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        let mut guard = inner.lock().await;
        if checkpoint.finalization.is_none()
            && let Some(previous) = guard.checkpoints.get(&epoch)
            && previous.commitment == checkpoint.commitment
        {
            checkpoint.finalization.clone_from(&previous.finalization);
        }
        let encoded = checkpoint.encode().to_vec();
        let partition = guard.checkpoint_partition.clone();
        let mut cp_meta: Metadata<E, U64, Vec<u8>> = Metadata::init(
            context.child("vinaigrette_checkpoint_meta"),
            metadata::Config {
                partition,
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to open vinaigrette checkpoint metadata");
        cp_meta.put(U64::new(epoch.get()), encoded);
        let stale: Vec<Epoch> = guard
            .checkpoints
            .keys()
            .copied()
            .filter(|&e| e < retain_from)
            .collect();
        for old in &stale {
            cp_meta.remove(&U64::new(old.get()));
        }
        cp_meta
            .sync()
            .await
            .expect("failed to sync vinaigrette checkpoint metadata");
        for old in stale {
            guard.checkpoints.remove(&old);
        }
        guard.checkpoints.insert(epoch, checkpoint);
    }
}
