use super::{
    durability::{Interrupted, storage_error, written},
    reader::prepared,
};
use crate::{
    Heightable,
    simplex::{
        marshal::{
            core::{Buffer, Variant},
            store,
        },
        types::{Finalization, Notarization},
    },
    types::{Epoch, Height, Round, View},
};
use commonware_codec::{CodecShared, Read};
use commonware_cryptography::{
    Digestible,
    certificate::{ScopeCfg, Verifier},
};
use commonware_macros::boxed;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Storage, buffer::paged::CacheRef};
use commonware_storage::{
    archive::{self, Archive as _, Identifier, Lookup, MultiArchive as _, prunable},
    metadata::{self, Metadata},
    translator::TwoCap,
};
use rand_core::Rng;
use std::{
    cmp::max,
    collections::BTreeMap,
    future::Future,
    num::{NonZero, NonZeroUsize},
    time::Duration,
};
use tracing::{debug, info};

// The key used to store the current epoch in the metadata store.
const CACHED_EPOCHS_KEY: u8 = 0;

// Names of the archives that make up an epoch's cache.
const VERIFIED: &str = "verified";
const NOTARIZED: &str = "notarized";
const CERTIFIED: &str = "certified";
const NOTARIZATIONS: &str = "notarizations";
const FINALIZATIONS: &str = "finalizations";

/// Every archive [`Manager::init_epoch`] opens for an epoch.
pub(crate) const ARCHIVES: [&str; 5] =
    [VERIFIED, NOTARIZED, CERTIFIED, NOTARIZATIONS, FINALIZATIONS];

/// Configuration parameters for prunable archives.
pub(crate) struct Config {
    pub partition_prefix: String,
    pub prunable_items_per_section: NonZero<u64>,
    pub replay_buffer: NonZeroUsize,
    pub key_write_buffer: NonZeroUsize,
    pub value_write_buffer: NonZeroUsize,
    pub key_page_cache: CacheRef,
}

type BlockArchive<R, V> = prunable::Archive<
    TwoCap,
    R,
    <<V as Variant>::Block as Digestible>::Digest,
    <V as Variant>::StoredBlock,
>;

type NotarizedBlock<V, S> = (
    Notarization<S, <V as Variant>::Commitment>,
    <V as Variant>::Block,
);

/// Prunable archives for a single epoch.
#[allow(clippy::type_complexity)]
struct Cache<R, V, S>
where
    R: Rng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Verified blocks stored by view
    verified_blocks: BlockArchive<R, V>,
    /// Notarized blocks stored by view
    notarized_blocks: BlockArchive<R, V>,
    /// Certified blocks indexed by height and keyed by digest.
    ///
    /// Holds fetched blocks whose commitments this node certified, directly or through the parent
    /// link of a certified descendant.
    certified_blocks: BlockArchive<R, V>,
    /// Notarizations stored by view
    notarizations: prunable::Archive<
        TwoCap,
        R,
        <V::Block as Digestible>::Digest,
        Notarization<S, V::Commitment>,
    >,
    /// Finalizations stored by view
    finalizations: prunable::Archive<
        TwoCap,
        R,
        <V::Block as Digestible>::Digest,
        Finalization<S, V::Commitment>,
    >,
}

impl<R, V, S> Cache<R, V, S>
where
    R: Rng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Only a write of this commitment at this view survives every prune
    /// that retains the corresponding notarization.
    async fn has_verified(
        &self,
        view: u64,
        commitment: V::Commitment,
    ) -> Result<bool, Interrupted> {
        let digest = V::commitment_to_inner(commitment);
        let verified = &self.verified_blocks;
        if V::DIGEST_IS_COMMITMENT {
            return verified
                .has_at(view, &digest)
                .await
                .map_err(|err| storage_error("failed to check verified blocks", err));
        }

        // Before a verdict, two encodings at one view can share an inner digest.
        let found = verified
            .find_map_by_key(&digest, Some(view), |stored| {
                (V::commitment(&V::restore(stored, digest)) == commitment).then_some(())
            })
            .await
            .map_err(|err| storage_error("failed to read verified blocks", err))?;
        Ok(found.is_some())
    }

    /// Prune view-indexed archives to the given view.
    async fn prune_by_view(mut self, min_view: View) -> Result<Self, Interrupted> {
        // Each archive keeps the completion for epoch teardown.
        (
            (self.verified_blocks, _),
            (self.notarized_blocks, _),
            (self.notarizations, _),
            (self.finalizations, _),
        ) = futures::try_join!(
            self.verified_blocks.start_prune(min_view.get()),
            self.notarized_blocks.start_prune(min_view.get()),
            self.notarizations.start_prune(min_view.get()),
            self.finalizations.start_prune(min_view.get()),
        )
        .map_err(|e| storage_error("failed to prune archives", e))?;
        debug!(min_view = %min_view, "pruned archives");
        Ok(self)
    }

    /// First view of the oldest section that pruning keeps in any view-indexed archive.
    fn retained_view(&self) -> View {
        let retained = self
            .verified_blocks
            .retained_start()
            .min(self.notarized_blocks.retained_start())
            .min(self.notarizations.retained_start())
            .min(self.finalizations.retained_start());
        View::new(retained)
    }

    /// Prune height-indexed archives to the given height.
    async fn prune_by_height(mut self, min_height: Height) -> Result<Self, Interrupted> {
        self.certified_blocks = self
            .certified_blocks
            .prune(min_height.get())
            .await
            .map_err(|e| storage_error("failed to prune certified blocks", e))?;
        Ok(self)
    }

    /// Destroy this epoch only after all four view archives have finished pruning.
    async fn destroy(self) -> Result<(), Interrupted> {
        let Self {
            verified_blocks: vb,
            notarized_blocks: nb,
            certified_blocks: cb,
            notarizations: nv,
            finalizations: fv,
        } = self;

        // A failed deletion in one view archive must surface before destroying any
        // other archive in this epoch. Height pruning already waits for deletion.
        futures::try_join!(
            vb.wait_for_removals(),
            nb.wait_for_removals(),
            nv.wait_for_removals(),
            fv.wait_for_removals(),
        )
        .map_err(|e| storage_error("view sections must be removed before epoch teardown", e))?;

        // The manager raises the persisted floor only after all five destroys succeed.
        vb.destroy()
            .await
            .map_err(|e| storage_error("failed to destroy vb", e))?;
        nb.destroy()
            .await
            .map_err(|e| storage_error("failed to destroy nb", e))?;
        cb.destroy()
            .await
            .map_err(|e| storage_error("failed to destroy cb", e))?;
        nv.destroy()
            .await
            .map_err(|e| storage_error("failed to destroy nv", e))?;
        fv.destroy()
            .await
            .map_err(|e| storage_error("failed to destroy fv", e))?;
        Ok(())
    }
}

/// Manages prunable caches and their metadata.
pub(crate) struct Manager<R, V, S>
where
    R: Rng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Context
    context: R,

    /// Configuration for underlying prunable archives
    cfg: Config,

    /// Codec configuration for block type
    block_codec_config: <V::ApplicationBlock as Read>::Cfg,

    /// Codec configuration for the certificates of every epoch
    certificate_codec_config: <S::Certificate as Read>::Cfg,

    /// Metadata store for recording which epochs may have data. The value is a tuple of the floor
    /// and ceiling, the minimum and maximum epochs (inclusive) that may have data. A write keyed by
    /// a round in an epoch above the ceiling raises it without creating the epochs in between. A
    /// node whose first write lands far from genesis (a floor finalization or consensus activity at
    /// the current epoch) therefore has nothing stored for most of the range.
    metadata: Metadata<R, u8, (Epoch, Epoch)>,

    /// Where the kept view sections started when a prune last deleted one, or `None` if no prune
    /// has. The archives forget their floor on restart, so opening this epoch prunes it to this
    /// view again.
    view_floor: Option<Round>,

    /// A map from epoch to its cache
    caches: BTreeMap<Epoch, Cache<R, V, S>>,
}

impl<R, V, S> Manager<R, V, S>
where
    R: Rng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Initialize the cache manager and its metadata store.
    #[boxed]
    pub(crate) async fn init(
        context: R,
        cfg: Config,
        block_codec_config: <V::ApplicationBlock as Read>::Cfg,
        certificate_codec_config: <S::Certificate as Read>::Cfg,
    ) -> Self {
        // Initialize metadata
        let metadata = Metadata::init(
            context.child("metadata"),
            metadata::Config {
                partition: format!("{}-metadata", cfg.partition_prefix),
                codec_config: ((), ()),
            },
        )
        .await
        .expect("failed to initialize metadata");

        // We don't eagerly initialize any epoch caches here, they will be
        // initialized on demand, otherwise there could be coordination issues
        // around the verifier provider.
        Self {
            context,
            cfg,
            block_codec_config,
            certificate_codec_config,
            metadata,
            view_floor: None,
            caches: BTreeMap::new(),
        }
    }

    /// Restore the floor that [`Self::view_floor`] returned before a restart. Call this before
    /// opening any epoch.
    pub(crate) fn restore_view_floor(&mut self, floor: Option<Round>) {
        assert!(self.caches.is_empty(), "an open epoch would miss the floor");
        self.view_floor = floor;
    }

    /// The round at which the kept view sections started when a prune last deleted one.
    ///
    /// The archives enforce at least this floor, so restoring it skips no write they would have
    /// accepted. Restoring an older one only repeats old writes.
    pub(crate) const fn view_floor(&self) -> Option<Round> {
        self.view_floor
    }

    /// Load the persisted epoch caches so that lookups by digest find blocks written before the
    /// last shutdown.
    ///
    /// Opening an epoch creates its archives on disk, so this opens only the epochs in the metadata
    /// range that already have a partition.
    pub(crate) async fn load_persisted_epochs(mut self) -> Result<Self, Interrupted> {
        let (floor, ceiling) = self.get_metadata();
        for e in floor.get()..=ceiling.get() {
            let epoch = Epoch::new(e);
            if !self.caches.contains_key(&epoch) && self.epoch_persisted(epoch).await {
                self.init_epoch(epoch).await?;
            }
        }
        Ok(self)
    }

    /// Whether any partition of `epoch`'s archives exists on disk.
    ///
    /// Only a missing partition counts as absent. Any other scan result, including an empty
    /// partition or an error, counts as present so that opening the archives applies their own
    /// error handling.
    ///
    /// Every partition is checked because an interrupted destroy can leave journals without their
    /// metadata, or an empty metadata partition. Reopening such an epoch lets the next prune that
    /// raises the floor past it destroy what remains.
    async fn epoch_persisted(&self, epoch: Epoch) -> bool {
        for name in ARCHIVES {
            for partition in Self::partitions(&self.cfg, epoch, name) {
                if !matches!(
                    self.context.scan(&partition).await,
                    Err(commonware_runtime::Error::PartitionMissing(_))
                ) {
                    return true;
                }
            }
        }
        false
    }

    /// Retrieve the epoch range that may have data.
    fn get_metadata(&self) -> (Epoch, Epoch) {
        self.metadata
            .get(&CACHED_EPOCHS_KEY)
            .cloned()
            .unwrap_or((Epoch::zero(), Epoch::zero()))
    }

    /// Set the epoch range that may have data.
    async fn set_metadata(mut self, floor: Epoch, ceiling: Epoch) -> Result<Self, Interrupted> {
        self.metadata = self
            .metadata
            .put_sync(CACHED_EPOCHS_KEY, (floor, ceiling))
            .await
            .map_err(|e| storage_error("failed to write metadata", e))?;
        Ok(self)
    }

    /// Runs `op` on the cache for `epoch`, initializing the epoch if it doesn't exist and
    /// reinserting the cache `op` returns.
    ///
    /// If the epoch is less than the minimum cached epoch, then it has already been pruned,
    /// and this will return `None` without running `op`.
    ///
    /// An interrupted `op` consumes the archive it wrote to, so it ends the whole cache.
    async fn with_epoch<T, Fut>(
        mut self,
        epoch: Epoch,
        op: impl FnOnce(Cache<R, V, S>) -> Fut,
    ) -> Result<(Self, Option<T>), Interrupted>
    where
        Fut: Future<Output = Result<(Cache<R, V, S>, T), Interrupted>>,
    {
        let cache = if let Some(cache) = self.caches.remove(&epoch) {
            cache
        } else {
            // If the epoch is less than the epoch floor, then it has already been pruned
            let (floor, ceiling) = self.get_metadata();
            if epoch < floor {
                return Ok((self, None));
            }

            // Update the metadata (metadata-first is safe; init is idempotent)
            if epoch > ceiling {
                self = self.set_metadata(floor, epoch).await?;
            }

            // Initialize the epoch
            self.init_epoch(epoch).await?;
            self.caches.remove(&epoch).expect("epoch just initialized")
        };
        let (cache, out) = op(cache).await?;
        self.caches.insert(epoch, cache);
        Ok((self, Some(out)))
    }

    /// Helper to initialize the cache for a given epoch.
    #[boxed]
    async fn init_epoch(&mut self, epoch: Epoch) -> Result<(), Interrupted> {
        let context = self.context.child("cache").with_attribute("epoch", epoch);
        let (verified_blocks, notarized_blocks, certified_blocks, notarizations, finalizations) = futures::join!(
            Self::init_archive(
                &context,
                &self.cfg,
                epoch,
                VERIFIED,
                self.block_codec_config.clone()
            ),
            Self::init_archive(
                &context,
                &self.cfg,
                epoch,
                NOTARIZED,
                self.block_codec_config.clone()
            ),
            Self::init_archive(
                &context,
                &self.cfg,
                epoch,
                CERTIFIED,
                self.block_codec_config.clone()
            ),
            Self::init_archive(
                &context,
                &self.cfg,
                epoch,
                NOTARIZATIONS,
                self.certificate_codec_config.clone(),
            ),
            Self::init_archive(
                &context,
                &self.cfg,
                epoch,
                FINALIZATIONS,
                self.certificate_codec_config.clone(),
            ),
        );
        let mut cache = Cache {
            verified_blocks,
            notarized_blocks,
            certified_blocks,
            notarizations,
            finalizations,
        };

        // Skip writes to deleted sections, as before the restart, and finish deleting any that
        // remain.
        if let Some(floor) = self.view_floor
            && floor.epoch() == epoch
        {
            cache = cache.prune_by_view(floor.view()).await?;
        }
        let existing = self.caches.insert(epoch, cache);
        assert!(existing.is_none(), "cache already exists for epoch {epoch}");
        Ok(())
    }

    /// Metadata, key, and value partitions of the `name` archive for `epoch`.
    pub(crate) fn partitions(cfg: &Config, epoch: Epoch, name: &str) -> [String; 3] {
        ["metadata", "key", "value"]
            .map(|kind| format!("{}-cache-{epoch}-{name}-{kind}", cfg.partition_prefix))
    }

    /// Helper to initialize an archive.
    async fn init_archive<T: CodecShared>(
        ctx: &R,
        cfg: &Config,
        epoch: Epoch,
        name: &'static str,
        codec_config: T::Cfg,
    ) -> prunable::Archive<TwoCap, R, <V::Block as Digestible>::Digest, T> {
        let start = ctx.current();
        let [metadata_partition, key_partition, value_partition] =
            Self::partitions(cfg, epoch, name);
        let archive_cfg = prunable::Config {
            translator: TwoCap,
            metadata_partition,
            key_partition,
            key_page_cache: cfg.key_page_cache.clone(),
            value_partition,
            items_per_section: cfg.prunable_items_per_section,
            compression: None,
            codec_config,
            replay_buffer: cfg.replay_buffer,
            key_write_buffer: cfg.key_write_buffer,
            value_write_buffer: cfg.value_write_buffer,
        };
        let archive = prunable::Archive::init(ctx.child(name), archive_cfg)
            .await
            .unwrap_or_else(|_| panic!("failed to initialize {name} archive"));
        info!(elapsed = ?ctx.current().duration_since(start).unwrap_or(Duration::ZERO), "restored {name} archive");
        archive
    }

    /// Add a verify-stage candidate block to the prunable archive and start syncing it.
    ///
    /// The archive name is historical: callers may start this durability work
    /// after structural validation and before the application verdict is known.
    /// Consensus must not treat presence in this cache as application validity.
    ///
    /// No certificate pins a round to a single candidate at this stage: an
    /// equivocating leader, or a leader that restarts in its propose window,
    /// can land one block at this view while consensus later verifies a
    /// different one. Candidates are stored with multi-put semantics so a
    /// same-view collision cannot silently drop the new block while the
    /// returned handle vouches only for the old one. A repeated commitment at
    /// this view shares the existing write's durability barrier.
    pub(crate) async fn put_verified(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let view = round.view().get();
        let handle;
        (self, handle) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let exists = cache.has_verified(view, V::commitment(block)).await?;
                let handle;
                if exists {
                    (cache.verified_blocks, handle) =
                        written(cache.verified_blocks.start_sync().await, "verified")?;
                } else {
                    let stored: V::StoredBlock = block.clone().into();
                    let result = cache
                        .verified_blocks
                        .put_multi_start_sync(view, digest, &stored)
                        .await;
                    (cache.verified_blocks, handle) = written(result, "verified block")?;
                }
                Ok((cache, handle))
            })
            .await?;
        Ok((self, handle.unwrap_or_else(|| Handle::ready(Ok(())))))
    }

    /// Start a write to the height-indexed cache for a fetched block, certified or otherwise.
    /// Only a new entry needs a sync receipt.
    ///
    /// A block whose epoch lies below the epoch floor is not stored, because that epoch has been
    /// pruned. A block whose epoch lies above the epoch ceiling is not stored, because storing the
    /// block would raise the ceiling to an epoch derived from the block's own height, and that
    /// height can be an unchecked claim.
    pub(crate) async fn put_certified(
        self,
        epoch: Epoch,
        height: Height,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
    ) -> Result<(Self, Option<Handle<()>>), Interrupted> {
        // Startup checks each epoch from the floor to the ceiling for persisted archives, so an
        // epoch derived from a possibly unchecked height must not raise the ceiling.
        let (_, ceiling) = self.get_metadata();
        if epoch > ceiling {
            return Ok((self, None));
        }
        let (cache, sync) = self
            .with_epoch(epoch, |mut cache| async move {
                // A digest determines its height, so scoping the dedup to this height
                // is exact and avoids fetching values.
                let exists = cache
                    .certified_blocks
                    .has_at(height.get(), &digest)
                    .await
                    .map_err(|err| storage_error("failed to check certified block", err))?;
                if exists {
                    return Ok((cache, None));
                }

                // The actor waits for this write before processing another delivery.
                let stored: V::StoredBlock = block.clone().into();
                let result = cache
                    .certified_blocks
                    .put_multi_start_sync(height.get(), digest, &stored)
                    .await;
                let sync;
                (cache.certified_blocks, sync) = written(result, "certified block")?;
                debug!(%height, "started certified block sync");
                Ok((cache, Some(sync)))
            })
            .await?;
        Ok((cache, sync.flatten()))
    }

    /// Add a notarized block to the prunable archive and start syncing it.
    pub(crate) async fn put_notarized(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let view = round.view().get();
        let handle;
        (self, handle) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let stored: V::StoredBlock = block.clone().into();
                let result = cache
                    .notarized_blocks
                    .put_start_sync(view, digest, &stored)
                    .await;
                let handle;
                (cache.notarized_blocks, handle) = written(result, "notarized block")?;
                Ok((cache, handle))
            })
            .await?;
        Ok((self, handle.unwrap_or_else(|| Handle::ready(Ok(())))))
    }

    /// Returns a handle covering every write accepted by the round's verified-block
    /// archive before this call, including writes whose sync is still in flight.
    ///
    /// An absent epoch has nothing to observe (it never accepted a write or was
    /// pruned below the epoch floor), so its handle resolves immediately.
    pub(crate) async fn start_sync_verified(
        mut self,
        round: Round,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return Ok((self, Handle::ready(Ok(()))));
        };
        let handle;
        (cache.verified_blocks, handle) =
            written(cache.verified_blocks.start_sync().await, "verified")?;
        self.caches.insert(epoch, cache);
        Ok((self, handle))
    }

    /// Returns a handle covering every write accepted by the round's notarization
    /// archive before this call, including writes whose sync is still in flight.
    ///
    /// An absent epoch has nothing to observe (it never accepted a write or was
    /// pruned below the epoch floor), so its handle resolves immediately.
    pub(crate) async fn start_sync_notarizations(
        mut self,
        round: Round,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return Ok((self, Handle::ready(Ok(()))));
        };
        let handle;
        (cache.notarizations, handle) =
            written(cache.notarizations.start_sync().await, "notarization")?;
        self.caches.insert(epoch, cache);
        Ok((self, handle))
    }

    /// Add a notarization to the prunable archive and start syncing it.
    #[cfg(test)]
    pub(crate) async fn put_notarization(
        self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        notarization: &Notarization<S, V::Commitment>,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        self.buffer_notarization(round, digest, notarization)
            .await?
            .start_sync_notarizations(round)
            .await
    }

    /// Wait for the certificate to be durable before returning the cache.
    #[cfg(test)]
    pub(crate) async fn put_finalization(
        self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        finalization: &Finalization<S, V::Commitment>,
    ) -> Self {
        let (cache, sync) = self
            .start_finalization(round, digest, finalization)
            .await
            .expect("finalization write interrupted");
        sync.await.expect("failed to sync finalization");
        cache
    }

    /// Wait for the receipt before writing the block or reporting its tip. An application
    /// can persist that update externally and rely on Marshal to recover the certificate
    /// after a restart, even if the archive by height lost its write.
    pub(super) async fn start_finalization(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        finalization: &Finalization<S, V::Commitment>,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let view = round.view().get();
        let handle;
        (self, handle) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let result = cache
                    .finalizations
                    .put_start_sync(view, digest, finalization)
                    .await;
                let handle;
                (cache.finalizations, handle) = written(result, "finalization")?;
                Ok((cache, handle))
            })
            .await?;
        Ok((self, handle.unwrap_or_else(|| Handle::ready(Ok(())))))
    }

    /// Buffer a notarization. [Self::start_sync_notarizations] makes it durable.
    pub(super) async fn buffer_notarization(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        notarization: &Notarization<S, V::Commitment>,
    ) -> Result<Self, Interrupted> {
        (self, _) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let result = cache
                    .notarizations
                    .put(round.view().get(), digest, notarization)
                    .await;
                cache.notarizations = written(result, "notarization")?;
                Ok((cache, ()))
            })
            .await?;
        Ok(self)
    }

    /// Buffer a notarized block that the round's verified archive does not hold, in that archive
    /// if `verified`. [Self::start_sync_verified] or [Self::start_sync_notarized] makes it durable.
    pub(super) async fn buffer_notarized(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
        verified: bool,
    ) -> Result<Self, Interrupted> {
        let view = round.view().get();
        (self, _) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let stored: V::StoredBlock = block.clone().into();
                if verified {
                    let result = cache.verified_blocks.put_multi(view, digest, &stored).await;
                    cache.verified_blocks = written(result, "verified block")?;
                } else {
                    let result = cache.notarized_blocks.put(view, digest, &stored).await;
                    cache.notarized_blocks = written(result, "notarized block")?;
                }
                Ok((cache, ()))
            })
            .await?;
        Ok(self)
    }

    /// Returns a handle covering every notarized block accepted for the round's epoch.
    pub(super) async fn start_sync_notarized(
        mut self,
        round: Round,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return Ok((self, Handle::ready(Ok(()))));
        };
        let handle;
        (cache.notarized_blocks, handle) =
            written(cache.notarized_blocks.start_sync().await, "notarized")?;
        self.caches.insert(epoch, cache);
        Ok((self, handle))
    }

    /// Buffer a finalization. [Self::start_sync_finalizations] makes it durable.
    pub(super) async fn buffer_finalization(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        finalization: &Finalization<S, V::Commitment>,
    ) -> Result<Self, Interrupted> {
        (self, _) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let result = cache
                    .finalizations
                    .put(round.view().get(), digest, finalization)
                    .await;
                cache.finalizations = written(result, "finalization")?;
                Ok((cache, ()))
            })
            .await?;
        Ok(self)
    }

    /// Returns a handle covering every finalization accepted for the round's epoch before this
    /// call. A pruned epoch holds none, so its handle resolves immediately.
    pub(super) async fn start_sync_finalizations(
        mut self,
        round: Round,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return Ok((self, Handle::ready(Ok(()))));
        };
        let handle;
        (cache.finalizations, handle) =
            written(cache.finalizations.start_sync().await, "finalization")?;
        self.caches.insert(epoch, cache);
        Ok((self, handle))
    }

    /// Get a notarization from the prunable archive by round.
    pub(crate) async fn get_notarization(
        &self,
        round: Round,
    ) -> Result<Option<Notarization<S, V::Commitment>>, Interrupted> {
        let Some(cache) = self.caches.get(&round.epoch()) else {
            return Ok(None);
        };
        cache
            .notarizations
            .get(Identifier::Index(round.view().get()))
            .await
            .map_err(|err| storage_error("failed to get notarization", err))
    }

    /// Get a notarization from the prunable archive by block digest.
    pub(crate) async fn get_notarization_for(
        &self,
        digest: <V::Block as Digestible>::Digest,
    ) -> Result<Option<Notarization<S, V::Commitment>>, Interrupted> {
        for cache in self.caches.values().rev() {
            if let Some(notarization) = cache
                .notarizations
                .get(Identifier::Key(&digest))
                .await
                .map_err(|err| storage_error("failed to read cached notarization", err))?
            {
                return Ok(Some(notarization));
            }
        }
        Ok(None)
    }

    pub(super) async fn has_verified(
        &self,
        round: Round,
        commitment: V::Commitment,
    ) -> Result<bool, Interrupted> {
        let Some(cache) = self.caches.get(&round.epoch()) else {
            return Ok(false);
        };
        cache.has_verified(round.view().get(), commitment).await
    }

    /// Get the block previously persisted in the verified archive for `round`.
    ///
    /// The archive can hold multiple candidates at one view (a leader that
    /// restarts in its propose window rebuilds, and an equivocating leader
    /// proposes several), and this returns the first stored. Callers must not
    /// assume it is the most recently verified candidate: look up by digest for
    /// a particular one.
    pub(crate) async fn get_verified(
        &self,
        round: Round,
    ) -> Result<Option<V::StoredBlock>, Interrupted> {
        let Some(cache) = self.caches.get(&round.epoch()) else {
            return Ok(None);
        };
        cache
            .verified_blocks
            .get(Identifier::Index(round.view().get()))
            .await
            .map_err(|err| storage_error("failed to get verified block", err))
    }

    /// Finalized blocks with the same digest have the same commitment. Callers
    /// matching a pre-verdict candidate must compare the full commitment.
    pub(crate) async fn get_finalization_for(
        &self,
        digest: <V::Block as Digestible>::Digest,
    ) -> Result<Option<Finalization<S, V::Commitment>>, Interrupted> {
        for cache in self.caches.values().rev() {
            if let Some(finalization) = cache
                .finalizations
                .get(Identifier::Key(&digest))
                .await
                .map_err(|err| storage_error("failed to get cached finalization", err))?
            {
                return Ok(Some(finalization));
            }
        }
        Ok(None)
    }

    /// Search recent epochs first, in the same order for live and prepared reads.
    fn block_archives(&self) -> impl Iterator<Item = &BlockArchive<R, V>> {
        self.caches.values().rev().flat_map(|cache| {
            [
                &cache.verified_blocks,
                &cache.notarized_blocks,
                &cache.certified_blocks,
            ]
        })
    }

    /// Keep at most one candidate across all epochs. A translated key can match
    /// several blocks, and the same block can be stored in several caches.
    pub(super) fn prepare_block_read(
        &self,
        digest: <V::Block as Digestible>::Digest,
    ) -> Lookup<impl Future<Output = Result<Option<V::StoredBlock>, archive::Error>> + Send + 'static>
    {
        let mut candidate = Lookup::Missing;
        for archive in self.block_archives() {
            match archive.prepare_read_by_key(digest) {
                Lookup::Missing => {}
                Lookup::Read(read) if matches!(candidate, Lookup::Missing) => {
                    candidate = Lookup::Read(read)
                }
                _ => return Lookup::Fallback,
            }
        }
        candidate
    }

    /// Prepare to read a notarization and its block. A view can have competing proposals, so
    /// both index records must name the same digest before the reads can start.
    pub(super) async fn prepare_notarized_read(
        &self,
        round: Round,
        buffer: &impl Buffer<V>,
        finalized: &impl store::Blocks<Block = V::StoredBlock>,
    ) -> Option<
        impl Future<Output = Result<Option<NotarizedBlock<V, S>>, Interrupted>> + Send + 'static,
    > {
        // Select both records while the actor still owns the cache.
        let cache = self.caches.get(&round.epoch())?;
        let view = round.view().get();
        let (digest, proof) = cache.notarizations.prepare_read_by_index(view)?;
        let (key, block) = if let Some(pair) = cache.notarized_blocks.prepare_read_by_index(view) {
            pair
        } else {
            // A second record with the same digest may encode a different commitment.
            // A matching index prefix alone cannot distinguish the two.
            let pair = cache.verified_blocks.prepare_read_by_index(view)?;
            if !V::DIGEST_IS_COMMITMENT {
                let mut candidates = 0;
                for archive in self.block_archives() {
                    candidates += archive.count_key_candidates(&digest, 2 - candidates);
                    if candidates == 2 {
                        return None;
                    }
                }
            }
            pair
        };
        if digest != key {
            return None;
        }

        // Check the buffer before handing the read to the reader task.
        let buffered = buffer.find_by_digest(digest).await;
        let buffer = buffer.clone();
        let finalized = (!V::DIGEST_IS_COMMITMENT).then(|| finalized.reader());
        Some(async move {
            // On a miss the two reads can start together. A hit must match the proof.
            let (proof, block) = if let Some(hit) = buffered {
                let proof = prepared(proof.await)?;
                let block = if V::commitment(&hit) == proof.proposal.payload {
                    hit
                } else {
                    V::restore(prepared(block.await)?, digest)
                };
                (proof, block)
            } else {
                let (proof, stored) = prepared(futures::try_join!(proof, block))?;
                (proof, V::restore(stored, digest))
            };

            if proof.round() != round {
                return Ok(None);
            }
            if V::commitment(&block) == proof.proposal.payload {
                return Ok(Some((proof, block)));
            }

            // A verified encoding can share the requested digest. The digest
            // fixes the height, so the reader can check the finalized copy
            // without holding the writer or trusting the competing encoding.
            if let Some(hit) = buffer.find_by_commitment(proof.proposal.payload).await {
                return Ok(Some((proof, hit)));
            }
            if let Some(finalized) = finalized
                && let Some(stored) =
                    prepared(store::BlockReader::get(&finalized, block.height()).await)?
                && stored.digest() == digest
            {
                let alternate = V::restore(stored, digest);
                if V::commitment(&alternate) == proof.proposal.payload {
                    return Ok(Some((proof, alternate)));
                }
            }
            Ok(None)
        })
    }

    /// Checks for a cached digest without reading a body or verifying the full commitment.
    pub(crate) async fn has_block(
        &self,
        digest: <V::Block as Digestible>::Digest,
    ) -> Result<bool, Interrupted> {
        for archive in self.block_archives() {
            if archive
                .has(Identifier::Key(&digest))
                .await
                .map_err(|err| storage_error("failed to check cached block", err))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Looks for a block in the verified, notarized, or certified archives that matches `predicate`.
    ///
    /// Each candidate is restored from `digest`, the key it was stored under.
    pub(crate) async fn find_block_matching(
        &self,
        digest: <V::Block as Digestible>::Digest,
        mut predicate: impl FnMut(&V::Block) -> bool,
    ) -> Result<Option<V::Block>, Interrupted> {
        for archive in self.block_archives() {
            // A boundary block can occupy several views. An earlier encoding
            // may share its digest without matching the selected commitment.
            if let Some(block) = archive
                .find_map_by_key(&digest, None, |stored| {
                    let block = V::restore(stored, digest);
                    predicate(&block).then_some(block)
                })
                .await
                .map_err(|err| storage_error("failed to get cached block", err))?
            {
                return Ok(Some(block));
            }
        }
        Ok(None)
    }

    /// Prune the view-indexed caches below the given round.
    ///
    /// Destroy older epochs and hide earlier views in the retained epoch. A restart can
    /// expose a retained section's prefix. Once [`Self::view_floor`] is restored, deleted
    /// sections stay hidden and skip writes.
    ///
    /// ```text
    /// sections of 10 views, prune to 25
    ///
    /// section          0 .. 9    10 .. 19    20 .. 24 | 25 .. 29
    /// running          deleted   deleted     hidden   | kept
    /// after restart    deleted   deleted     kept     | kept
    ///                                        ^ view floor
    /// ```
    pub(crate) async fn prune_by_view(mut self, round: Round) -> Result<Self, Interrupted> {
        // Finish destroying older epochs before publishing the new floor.
        let new_floor = round.epoch();
        while let Some(entry) = self.caches.first_entry()
            && *entry.key() < new_floor
        {
            entry.remove().destroy().await?;
        }

        // Update metadata if necessary
        let (floor, ceiling) = self.get_metadata();
        if new_floor > floor {
            let new_ceiling = max(ceiling, new_floor);
            self = self.set_metadata(new_floor, new_ceiling).await?;
        }

        // Prune archives for the given epoch
        let min_view = round.view();
        if let Some(prunable) = self.caches.remove(&round.epoch()) {
            let prunable = prunable.prune_by_view(min_view).await?;
            let retained = prunable.retained_view();
            self.caches.insert(round.epoch(), prunable);

            // Only a prune that moves past a section deletes one. An epoch that is not open
            // enforces no floor and moves none.
            if !retained.is_zero() {
                self.view_floor = self
                    .view_floor
                    .max(Some(Round::new(round.epoch(), retained)));
            }
        }
        Ok(self)
    }

    /// Prune height-indexed certified blocks below the given height.
    pub(crate) async fn prune_by_height(mut self, height: Height) -> Result<Self, Interrupted> {
        for (epoch, cache) in std::mem::take(&mut self.caches) {
            let cache = cache.prune_by_height(height).await?;
            self.caches.insert(epoch, cache);
        }
        Ok(self)
    }
}
