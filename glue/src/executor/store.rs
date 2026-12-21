//! The executed chain's archive and its applied cursor. Until a state sync gives the chain a
//! base, the archive holds only the blocks offered as its targets.
//!
//! A storage failure is fatal: the executor stops instead of continuing with a store whose state
//! it no longer knows.

use super::Start;
use bytes::Bytes;
use commonware_codec::Codec;
use commonware_consensus::{Block, Heightable as _, types::Height};
use commonware_cryptography::{Digested, Digestible as _};
use commonware_parallel::Strategy;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{
    Context,
    archive::{Archive as _, Identifier, prunable},
    metadata::{self, Metadata},
    translator::Translator,
};
use commonware_utils::{fixed_bytes, sequence::FixedBytes};
use std::{
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
};

/// Key of the applied cursor in its metadata partition.
const APPLIED: FixedBytes<1> = fixed_bytes!("00");

/// The newest checkpoint matched to a durable block.
const MATCHED: FixedBytes<1> = fixed_bytes!("01");

/// The first block of the executed chain, either genesis or the installed sync target.
const BASE: FixedBytes<1> = fixed_bytes!("02");

/// Only sync targets carry proofs in the archive. A target and its proof must survive together.
type Archived<B> = (Arc<B>, Option<Bytes>);

/// The applied height, the installed base height, or a matched height with its certificate.
type Cursor = (Height, Option<Bytes>);

/// Storage configuration of the executed chain.
#[derive(Clone)]
pub struct StoreConfig<T: Translator, C> {
    /// Prefix of the archive and cursor partitions.
    pub partition_prefix: String,
    /// Maps block digests to the archive's key index.
    pub translator: T,
    /// Page cache of the archive's key journal.
    pub page_cache: CacheRef,
    /// Blocks per archive section, the granularity of pruning.
    pub items_per_section: NonZeroU64,
    /// Bytes buffered per archive journal before writing.
    pub write_buffer: NonZeroUsize,
    /// Bytes read at once when replaying the archive.
    pub replay_buffer: NonZeroUsize,
    /// Codec configuration of executed blocks.
    pub codec_config: C,
}

/// What an opened [`Store`] holds.
pub(super) enum Opened<B> {
    /// The newest block the consumer applied, which execution resumes from.
    Applied(B),
    /// No base yet: the chain waits for a state sync, toward the persisted target if any.
    Syncing(Option<B>),
}

/// The executed chain, keyed by height and digest, and the highest height its consumer applied.
pub(super) struct Store<E, T, B>
where
    E: Context,
    T: Translator,
    B: Block + Codec,
{
    archive: Option<prunable::Archive<T, E, B::Digest, Archived<B>>>,
    cursor: Option<Metadata<E, FixedBytes<1>, Cursor>>,
    applied: Height,
}

impl<E, T, B> Store<E, T, B>
where
    E: Context,
    T: Translator,
    B: Block + Codec,
{
    /// Opens the store. An empty chain archives `genesis` as its applied block when starting from
    /// [`Start::Genesis`], and waits for a state sync otherwise. The digests of the blocks it
    /// returns are computed on `strategy`.
    pub(super) async fn init<G>(
        context: E,
        config: StoreConfig<T, B::Cfg>,
        start: Start,
        strategy: &impl Strategy,
        genesis: impl FnOnce() -> G,
    ) -> (Self, Opened<Digested<B>>)
    where
        G: Future<Output = B>,
    {
        let prefix = config.partition_prefix;
        let archive = prunable::Archive::init(
            context.child("archive"),
            prunable::Config {
                translator: config.translator,
                metadata_partition: format!("{prefix}_executed_metadata"),
                key_partition: format!("{prefix}_executed_keys"),
                key_page_cache: config.page_cache,
                value_partition: format!("{prefix}_executed_values"),
                compression: None,
                codec_config: (config.codec_config, (..).into()),
                items_per_section: config.items_per_section,
                key_write_buffer: config.write_buffer,
                value_write_buffer: config.write_buffer,
                replay_buffer: config.replay_buffer,
            },
        )
        .await
        .expect("failed to open executed chain");
        let cursor = Metadata::<E, FixedBytes<1>, Cursor>::init(
            context.child("cursor"),
            metadata::Config {
                partition: format!("{prefix}_applied"),
                codec_config: ((), (..).into()),
            },
        )
        .await
        .expect("failed to open applied cursor");
        let applied = cursor.get(&APPLIED).map(|(height, _)| *height);
        let mut store = Self {
            archive: Some(archive),
            cursor: Some(cursor),
            applied: applied.unwrap_or_default(),
        };
        if let Some(applied) = applied {
            assert!(store.base() <= applied, "base exceeds applied height");
            let tip = store
                .get(store.applied)
                .await
                .expect("applied block is missing from the executed chain");
            return (
                store,
                Opened::Applied(Digested::compute(tip, strategy).await),
            );
        }
        // Without an applied cursor, the archive holds the genesis block a crash left before
        // recording it, or the blocks offered as sync targets, the newest of which resumes the
        // sync.
        let archived = match store.archive().last_index() {
            Some(height) => {
                let (block, proof) = store
                    .entry(Height::new(height))
                    .await
                    .expect("archived block is retained");
                let block = Digested::<B>::compute(block, strategy).await;
                if proof.is_some() {
                    return (store, Opened::Syncing(Some(block)));
                }
                Some(block)
            }
            None => None,
        };
        // A chain holding only genesis started from genesis before a crash, whatever the start now.
        let from_genesis = archived
            .as_ref()
            .map_or_else(|| start == Start::Genesis, |block| block.height().is_zero());
        match (from_genesis, archived) {
            (true, archived) => {
                let genesis = Digested::<B>::compute(genesis().await, strategy).await;
                assert!(
                    genesis.height().is_zero(),
                    "genesis block must be at height zero"
                );
                match archived {
                    None => store.put(&genesis, None).await,
                    Some(archived) => assert_eq!(
                        archived.digest(),
                        genesis.digest(),
                        "executed chain holds a block other than genesis without an applied cursor"
                    ),
                }
                store.install(Height::zero(), None).await;
                (store, Opened::Applied(genesis))
            }
            (false, target) => (store, Opened::Syncing(target)),
        }
    }

    const fn archive(&self) -> &prunable::Archive<T, E, B::Digest, Archived<B>> {
        self.archive.as_ref().expect("executed chain is open")
    }

    /// Makes every archived block durable.
    async fn sync_archive(&mut self) {
        let archive = self.archive.take().expect("executed chain is open");
        let archive = archive.sync().await.expect("failed to sync executed chain");
        self.archive = Some(archive);
    }

    /// Returns the highest height the consumer applied.
    pub(super) const fn applied(&self) -> Height {
        self.applied
    }

    /// Earlier sync targets can be adjacent to the base, so the archive alone
    /// cannot tell us where execution started.
    fn base(&self) -> Height {
        let cursor = self.cursor.as_ref().expect("applied cursor is open");
        let (height, _) = cursor
            .get(&BASE)
            .expect("applied chain is missing its base height");
        *height
    }

    /// Returns the first retained block of the executed chain.
    pub(super) fn retained_from(&self) -> Height {
        let (start, _) = self
            .archive()
            .ranges_from(self.applied.get())
            .next()
            .expect("the applied block is retained");
        assert!(start <= self.applied.get(), "the applied block is retained");
        Height::new(start).max(self.base())
    }

    /// Returns the archived block at `height`, if retained.
    pub(super) async fn get(&self, height: Height) -> Option<Arc<B>> {
        self.entry(height).await.map(|(block, _)| block)
    }

    pub(super) async fn entry(&self, height: Height) -> Option<Archived<B>> {
        self.archive()
            .get(Identifier::Index(height.get()))
            .await
            .expect("failed to read executed chain")
    }

    /// Buffers `block` at its height. A block already archived at that height is kept.
    pub(super) async fn put(&mut self, block: &Digested<B>, proof: Option<Bytes>) {
        let archive = self.archive.take().expect("executed chain is open");
        let archive = archive
            .put(
                block.height().get(),
                block.digest(),
                &(block.inner_shared(), proof),
            )
            .await
            .expect("failed to archive executed block");
        self.archive = Some(archive);
    }

    /// Makes every archived block durable, then durably records that the consumer applied
    /// through `height`.
    pub(super) async fn apply(&mut self, height: Height) {
        self.sync_archive().await;
        let cursor = self.cursor.take().expect("applied cursor is open");
        let cursor = cursor
            .put_sync(APPLIED, (height, None))
            .await
            .expect("failed to record applied height");
        self.cursor = Some(cursor);
        self.applied = height;
    }

    /// Returns the last matched block height and its proof.
    pub(super) fn matched(&self) -> Option<(Height, &Bytes)> {
        let (height, proof) = self
            .cursor
            .as_ref()
            .expect("cursor is open")
            .get(&MATCHED)?;
        Some((
            *height,
            proof.as_ref().expect("matched checkpoint has a proof"),
        ))
    }

    /// Commit the installed base and its proof in the same metadata update.
    pub(super) async fn install(&mut self, height: Height, proof: Option<Bytes>) {
        let cursor = self.cursor.as_mut().expect("applied cursor is open");
        cursor.put(BASE, (height, None));
        if let Some(proof) = proof {
            cursor.put(MATCHED, (height, Some(proof)));
        }
        self.apply(height).await;
    }

    /// Replace the proof once its block is durable.
    pub(super) async fn checkpoint(&mut self, height: Height, proof: Bytes) {
        // Applying a block already syncs the archive through its height.
        if height > self.applied {
            self.sync_archive().await;
        }
        let cursor = self.cursor.take().expect("applied cursor is open");
        self.cursor = Some(
            cursor
                .put_sync(MATCHED, (height, Some(proof)))
                .await
                .expect("failed to record checkpoint"),
        );
    }

    /// Persist a sync target and its proof as one archive entry.
    pub(super) async fn persist_target(&mut self, target: &Digested<B>, proof: Option<Bytes>) {
        self.put(target, proof).await;
        self.sync_archive().await;
    }

    /// Prunes blocks below `below`. The applied block is always retained.
    pub(super) async fn prune(&mut self, below: Height) {
        let below = below.min(self.applied);
        let archive = self.archive.take().expect("executed chain is open");
        let archive = archive
            .prune(below.get())
            .await
            .expect("failed to prune executed chain");
        self.archive = Some(archive);
    }
}
