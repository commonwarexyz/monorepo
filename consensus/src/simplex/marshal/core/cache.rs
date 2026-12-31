use super::durability::{Interrupted, written};
use crate::{
    simplex::{
        marshal::core::{Buffer, Variant},
        scheme::{CertificateVerifier, transfer_notarizations},
        types::{Finalization, Notarization},
    },
    types::{Epoch, Height, Round, View},
};
use commonware_codec::{CodecShared, Read};
use commonware_cryptography::{Digestible, certificate::ScopeCfg};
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

/// Every archive [`Manager::init_epoch`] can open for an epoch. It opens the notarizations archive
/// only when notarizations transfer (see [`Manager::KEEPS_NOTARIZATIONS`]).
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
    S: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Verified blocks stored by view
    verified_blocks: BlockArchive<R, V>,
    /// Notarized blocks stored by view
    notarized_blocks: BlockArchive<R, V>,
    /// Certified blocks indexed by height and keyed by digest.
    ///
    /// Also includes uncertified ancestors fetched during optimistic verification.
    certified_blocks: BlockArchive<R, V>,
    /// Notarizations stored by view, if notarizations transfer
    notarizations: Option<
        prunable::Archive<
            TwoCap,
            R,
            <V::Block as Digestible>::Digest,
            Notarization<S, V::Commitment>,
        >,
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
    S: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Prune view-indexed archives to the given view.
    async fn prune_by_view(mut self, min_view: View) -> Self {
        // Each archive keeps the completion for epoch teardown.
        (
            (self.verified_blocks, _),
            (self.notarized_blocks, _),
            self.notarizations,
            (self.finalizations, _),
        ) = futures::try_join!(
            self.verified_blocks.start_prune(min_view.get()),
            self.notarized_blocks.start_prune(min_view.get()),
            async {
                match self.notarizations {
                    Some(archive) => archive
                        .start_prune(min_view.get())
                        .await
                        .map(|(a, _)| Some(a)),
                    None => Ok(None),
                }
            },
            self.finalizations.start_prune(min_view.get()),
        )
        .unwrap_or_else(|e| panic!("failed to prune archives: {e}"));
        debug!(min_view = %min_view, "pruned archives");
        self
    }

    /// First view of the oldest section that pruning keeps in any view-indexed archive.
    fn retained_view(&self) -> View {
        let retained = self
            .verified_blocks
            .retained_start()
            .min(self.notarized_blocks.retained_start())
            .min(
                self.notarizations
                    .as_ref()
                    .map_or(u64::MAX, |archive| archive.retained_start()),
            )
            .min(self.finalizations.retained_start());
        View::new(retained)
    }

    /// Prune height-indexed archives to the given height.
    async fn prune_by_height(mut self, min_height: Height) -> Self {
        self.certified_blocks = self
            .certified_blocks
            .prune(min_height.get())
            .await
            .expect("failed to prune certified blocks");
        self
    }

    /// Destroy this epoch only after all view archives have finished pruning.
    async fn destroy(self) {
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
            async {
                if let Some(archive) = &nv {
                    archive.wait_for_removals().await?;
                }
                Ok(())
            },
            fv.wait_for_removals(),
        )
        .expect("view sections must be removed before epoch teardown");

        // The manager raises the persisted floor only after it destroys all open archives.
        vb.destroy().await.expect("failed to destroy vb");
        nb.destroy().await.expect("failed to destroy nb");
        cb.destroy().await.expect("failed to destroy cb");
        if let Some(nv) = nv {
            nv.destroy().await.expect("failed to destroy nv");
        }
        fv.destroy().await.expect("failed to destroy fv");
    }
}

/// Manages prunable caches and their metadata.
pub(crate) struct Manager<R, V, S>
where
    R: Rng + Spawner + Metrics + Clock + Storage,
    V: Variant,
    S: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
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
    S: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    /// Whether the epoch caches keep a notarizations archive, decided once from the scheme.
    ///
    /// Only a peer's request for a notarization by round reads the archive, and marshal answers
    /// that request only when notarizations transfer. Otherwise the manager opens no partition for
    /// the archive, [`Self::put_notarization`] and [`Self::start_sync_notarizations`] return a
    /// ready handle, and [`Self::get_notarization`] returns `None`.
    const KEEPS_NOTARIZATIONS: bool = transfer_notarizations::<V::Commitment, S>();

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
    pub(crate) async fn load_persisted_epochs(mut self) -> Self {
        let (floor, ceiling) = self.get_metadata();
        for e in floor.get()..=ceiling.get() {
            let epoch = Epoch::new(e);
            if !self.caches.contains_key(&epoch) && self.epoch_persisted(epoch).await {
                self.init_epoch(epoch).await;
            }
        }
        self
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
    async fn set_metadata(mut self, floor: Epoch, ceiling: Epoch) -> Self {
        self.metadata = self
            .metadata
            .put_sync(CACHED_EPOCHS_KEY, (floor, ceiling))
            .await
            .expect("failed to write metadata");
        self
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
                self = self.set_metadata(floor, epoch).await;
            }

            // Initialize the epoch
            self.init_epoch(epoch).await;
            self.caches.remove(&epoch).expect("epoch just initialized")
        };
        let (cache, out) = op(cache).await?;
        self.caches.insert(epoch, cache);
        Ok((self, Some(out)))
    }

    /// Helper to initialize the cache for a given epoch.
    #[boxed]
    async fn init_epoch(&mut self, epoch: Epoch) {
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
            async {
                if Self::KEEPS_NOTARIZATIONS {
                    Some(
                        Self::init_archive(
                            &context,
                            &self.cfg,
                            epoch,
                            NOTARIZATIONS,
                            self.certificate_codec_config.clone(),
                        )
                        .await,
                    )
                } else {
                    None
                }
            },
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
            cache = cache.prune_by_view(floor.view()).await;
        }
        let existing = self.caches.insert(epoch, cache);
        assert!(existing.is_none(), "cache already exists for epoch {epoch}");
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
    /// returned handle vouches only for the old one. A digest already stored
    /// at this view is not duplicated, and the covering handle reports the
    /// durability of its existing write.
    pub(crate) async fn put_verified(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let handle;
        (self, handle) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let handle;
                let archive = Self::buffer_once_at_view(
                    cache.verified_blocks,
                    round,
                    digest,
                    block,
                    "verified block",
                )
                .await?;
                (cache.verified_blocks, handle) =
                    written(archive.start_sync().await, "verified block")?;
                Ok((cache, handle))
            })
            .await?;
        Ok((self, handle.unwrap_or_else(|| Handle::ready(Ok(())))))
    }

    /// Start a write to the height-indexed cache for a fetched block, certified or otherwise.
    /// Returns whether the cache holds the block and a sync handle for a new write.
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
    ) -> Result<(Self, bool, Option<Handle<()>>), Interrupted> {
        // Startup checks each epoch from the floor to the ceiling for persisted archives, so an
        // epoch derived from a possibly unchecked height must not raise the ceiling.
        let (_, ceiling) = self.get_metadata();
        if epoch > ceiling {
            return Ok((self, false, None));
        }
        let (cache, sync) = self
            .with_epoch(epoch, |mut cache| async move {
                // A digest determines its height, so scoping the dedup to this height
                // is exact and avoids fetching values.
                let exists = match cache.certified_blocks.has_at(height.get(), &digest).await {
                    Ok(exists) => exists,
                    Err(e) => panic!("failed to check certified block: {e}"),
                };
                if exists {
                    // The actor waits for each certified write before processing another delivery.
                    return Ok((cache, None));
                }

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
        Ok((cache, sync.is_some(), sync.flatten()))
    }

    /// Add a notarized block to the prunable archive and start syncing it.
    ///
    /// Some consensus engines can notarize multiple candidates in one view. Entries are
    /// stored with multi-put semantics deduplicated by `(view, digest)`, so a second
    /// candidate at the same view is persisted alongside the first and a duplicate put
    /// returns the covering sync handle.
    pub(crate) async fn put_notarized(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let handle;
        (self, handle) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let handle;
                let archive = Self::buffer_once_at_view(
                    cache.notarized_blocks,
                    round,
                    digest,
                    block,
                    "notarized block",
                )
                .await?;
                (cache.notarized_blocks, handle) =
                    written(archive.start_sync().await, "notarized block")?;
                Ok((cache, handle))
            })
            .await?;
        Ok((self, handle.unwrap_or_else(|| Handle::ready(Ok(())))))
    }

    /// Store each digest once per view. A boundary re-proposal needs its own copy in the
    /// later view so pruning the earlier view cannot remove it.
    async fn buffer_once_at_view(
        archive: BlockArchive<R, V>,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        block: &V::Block,
        name: &'static str,
    ) -> Result<BlockArchive<R, V>, Interrupted> {
        let view = round.view().get();
        if written(archive.has_at(view, &digest).await, name)? {
            return Ok(archive);
        }
        let stored: V::StoredBlock = block.clone().into();
        written(archive.put_multi(view, digest, &stored).await, name)
    }

    /// Returns a handle covering every write accepted by the round's verified-block
    /// archive before this call, including writes whose sync is still in flight.
    ///
    /// An absent epoch has nothing to observe (it never accepted a write or was
    /// pruned below the epoch floor), so its handle resolves immediately.
    pub(crate) async fn start_sync_verified(mut self, round: Round) -> (Self, Handle<()>) {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return (self, Handle::ready(Ok(())));
        };
        let handle;
        (cache.verified_blocks, handle) =
            Self::handle_start_result(cache.verified_blocks.start_sync().await, round, "verified");
        self.caches.insert(epoch, cache);
        (self, handle)
    }

    /// Returns a handle covering every write accepted by the round's notarization
    /// archive before this call, including writes whose sync is still in flight.
    ///
    /// An absent epoch has nothing to observe (it never accepted a write or was
    /// pruned below the epoch floor), so its handle resolves immediately. The handle
    /// also resolves immediately when the cache has no notarizations archive (see
    /// [`Self::KEEPS_NOTARIZATIONS`]).
    pub(crate) async fn start_sync_notarizations(mut self, round: Round) -> (Self, Handle<()>) {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return (self, Handle::ready(Ok(())));
        };
        let handle = match cache.notarizations.take() {
            Some(archive) => {
                let (archive, handle) =
                    Self::handle_start_result(archive.start_sync().await, round, "notarization");
                cache.notarizations = Some(archive);
                handle
            }
            None => Handle::ready(Ok(())),
        };
        self.caches.insert(epoch, cache);
        (self, handle)
    }

    /// Add a notarization to the prunable archive and start syncing it.
    ///
    /// Without a notarizations archive (see [`Self::KEEPS_NOTARIZATIONS`]), this stores no
    /// notarization and returns a ready handle.
    pub(crate) async fn put_notarization(
        mut self,
        round: Round,
        digest: <V::Block as Digestible>::Digest,
        notarization: &Notarization<S, V::Commitment>,
    ) -> Result<(Self, Handle<()>), Interrupted> {
        let view = round.view().get();
        let handle;
        (self, handle) = self
            .with_epoch(round.epoch(), |mut cache| async move {
                let Some(archive) = cache.notarizations.take() else {
                    return Ok((cache, Handle::ready(Ok(()))));
                };
                let result = archive.put_start_sync(view, digest, notarization).await;
                let (archive, handle) = written(result, "notarization")?;
                cache.notarizations = Some(archive);
                Ok((cache, handle))
            })
            .await?;
        Ok((self, handle.unwrap_or_else(|| Handle::ready(Ok(())))))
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
                if let Some(archive) = cache.notarizations.take() {
                    let result = archive.put(round.view().get(), digest, notarization).await;
                    cache.notarizations = Some(written(result, "notarization")?);
                }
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
                if verified {
                    let stored: V::StoredBlock = block.clone().into();
                    let result = cache.verified_blocks.put_multi(view, digest, &stored).await;
                    cache.verified_blocks = written(result, "verified block")?;
                } else {
                    cache.notarized_blocks = Self::buffer_once_at_view(
                        cache.notarized_blocks,
                        round,
                        digest,
                        block,
                        "notarized block",
                    )
                    .await?;
                }
                Ok((cache, ()))
            })
            .await?;
        Ok(self)
    }

    /// Returns a handle covering every notarized block accepted for the round's epoch.
    pub(super) async fn start_sync_notarized(mut self, round: Round) -> (Self, Handle<()>) {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return (self, Handle::ready(Ok(())));
        };
        let handle;
        (cache.notarized_blocks, handle) = Self::handle_start_result(
            cache.notarized_blocks.start_sync().await,
            round,
            "notarized",
        );
        self.caches.insert(epoch, cache);
        (self, handle)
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
    pub(super) async fn start_sync_finalizations(mut self, round: Round) -> (Self, Handle<()>) {
        let epoch = round.epoch();
        let Some(mut cache) = self.caches.remove(&epoch) else {
            return (self, Handle::ready(Ok(())));
        };
        let handle;
        (cache.finalizations, handle) = Self::handle_start_result(
            cache.finalizations.start_sync().await,
            round,
            "finalization",
        );
        self.caches.insert(epoch, cache);
        (self, handle)
    }

    /// Helper to debug cache sync start results.
    fn handle_start_result<A>(
        result: Result<(A, Handle<()>), archive::Error>,
        round: Round,
        name: &str,
    ) -> (A, Handle<()>) {
        match result {
            Ok((archive, handle)) => {
                debug!(?round, name, "cache sync started");
                (archive, handle)
            }
            Err(e) => {
                panic!("failed to persist {name}: {e}");
            }
        }
    }

    /// Get a notarization from the prunable archive by round.
    ///
    /// Returns `None` without a notarizations archive (see [`Self::KEEPS_NOTARIZATIONS`]).
    pub(crate) async fn get_notarization(
        &self,
        round: Round,
    ) -> Option<Notarization<S, V::Commitment>> {
        let cache = self.caches.get(&round.epoch())?;
        cache
            .notarizations
            .as_ref()?
            .get(Identifier::Index(round.view().get()))
            .await
            .expect("failed to get notarization")
    }

    /// Returns whether the verified archive holds `digest` at `round`.
    pub(crate) async fn has_verified(
        &self,
        round: Round,
        digest: &<V::Block as Digestible>::Digest,
    ) -> bool {
        let Some(cache) = self.caches.get(&round.epoch()) else {
            return false;
        };
        cache
            .verified_blocks
            .has_at(round.view().get(), digest)
            .await
            .expect("failed to check verified blocks")
    }

    /// Get the block previously persisted in the verified archive for `round`.
    ///
    /// The archive can hold multiple candidates at one view (a leader that
    /// restarts in its propose window rebuilds, and an equivocating leader
    /// proposes several), and this returns the first stored. Callers must not
    /// assume it is the most recently verified candidate: look up by digest for
    /// a particular one.
    pub(crate) async fn get_verified(&self, round: Round) -> Option<V::StoredBlock> {
        let cache = self.caches.get(&round.epoch())?;
        cache
            .verified_blocks
            .get(Identifier::Index(round.view().get()))
            .await
            .expect("failed to get verified block")
    }

    /// Returns every block that the notarized archive holds at `round`.
    #[cfg(test)]
    pub(crate) async fn notarized_at(&self, round: Round) -> Vec<V::StoredBlock> {
        let Some(cache) = self.caches.get(&round.epoch()) else {
            return Vec::new();
        };
        cache
            .notarized_blocks
            .get_all(round.view().get())
            .await
            .expect("failed to get notarized blocks")
            .unwrap_or_default()
    }

    /// Get a finalization from the prunable archive by block digest.
    ///
    /// SAFETY: For blocks/certificates admitted by marshal verification, a block digest
    /// maps to exactly one consensus payload commitment for the active marshal
    /// [`Variant`] instance.
    pub(crate) async fn get_finalization_for(
        &self,
        digest: <V::Block as Digestible>::Digest,
    ) -> Option<Finalization<S, V::Commitment>> {
        for cache in self.caches.values().rev() {
            match cache.finalizations.get(Identifier::Key(&digest)).await {
                Ok(Some(finalization)) => return Some(finalization),
                Ok(None) => continue,
                Err(e) => panic!("failed to get cached finalization: {e}"),
            }
        }
        None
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
    ) -> Option<
        impl Future<Output = Result<Option<NotarizedBlock<V, S>>, archive::Error>> + Send + 'static,
    > {
        // Select both records while the actor still owns the cache.
        let cache = self.caches.get(&round.epoch())?;
        let view = round.view().get();
        let (digest, proof) = cache.notarizations.as_ref()?.prepare_read_by_index(view)?;
        let (key, block) = cache
            .notarized_blocks
            .prepare_read_by_index(view)
            .or_else(|| cache.verified_blocks.prepare_read_by_index(view))?;
        if digest != key {
            return None;
        }

        // Check the buffer before handing the read to the reader task.
        let buffered = buffer.find_by_digest(digest).await;
        Some(async move {
            // On a miss the two reads can start together. A hit must match the proof.
            let (proof, block) = if let Some(hit) = buffered {
                let proof = proof.await?;
                let block = if V::commitment(&hit) == proof.proposal.payload {
                    hit
                } else {
                    V::restore(block.await?, digest)
                };
                (proof, block)
            } else {
                let (proof, stored) = futures::try_join!(proof, block)?;
                (proof, V::restore(stored, digest))
            };

            // A coded commitment binds more than the digest used by the index.
            Ok(
                (proof.round() == round && V::commitment(&block) == proof.proposal.payload)
                    .then_some((proof, block)),
            )
        })
    }

    /// Looks for a block in the verified, notarized, or certified archives that matches `predicate`.
    ///
    /// Each candidate is restored from `digest`, the key it was stored under.
    pub(crate) async fn find_block_matching(
        &self,
        digest: <V::Block as Digestible>::Digest,
        mut predicate: impl FnMut(&V::Block) -> bool,
    ) -> Option<V::Block> {
        for archive in self.block_archives() {
            if let Some(block) = archive
                .get(Identifier::Key(&digest))
                .await
                .expect("failed to get cached block")
                .map(|stored| V::restore(stored, digest))
                && predicate(&block)
            {
                return Some(block);
            }
        }
        None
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
    pub(crate) async fn prune_by_view(mut self, round: Round) -> Self {
        // Finish destroying older epochs before publishing the new floor.
        let new_floor = round.epoch();
        while let Some(entry) = self.caches.first_entry()
            && *entry.key() < new_floor
        {
            entry.remove().destroy().await;
        }

        // Update metadata if necessary
        let (floor, ceiling) = self.get_metadata();
        if new_floor > floor {
            let new_ceiling = max(ceiling, new_floor);
            self = self.set_metadata(new_floor, new_ceiling).await;
        }

        // Prune archives for the given epoch
        let min_view = round.view();
        if let Some(prunable) = self.caches.remove(&round.epoch()) {
            let prunable = prunable.prune_by_view(min_view).await;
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
        self
    }

    /// Prune height-indexed certified blocks below the given height.
    pub(crate) async fn prune_by_height(mut self, height: Height) -> Self {
        for (epoch, cache) in std::mem::take(&mut self.caches) {
            let cache = cache.prune_by_height(height).await;
            self.caches.insert(epoch, cache);
        }
        self
    }
}
