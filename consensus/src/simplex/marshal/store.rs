//! Interfaces for stores of finalized certificates and blocks.
//!
//! The marshal actor owns both stores. [CertificateReader] and [BlockReader] serve heights while
//! the actor writes. The reader task checks both height lookups and prepared reads for
//! [interruptions](StorageError::is_closed_or_aborted).
//!
//! Here height 4 ends a section of a prunable store.
//!
//! ```text
//!  the actor calls    put(9)      start_sync()    prune(5)
//!  store get          9 hits      9 hits          4 misses
//!  reader get         9 misses    9 hits          4 misses
//! ```
//!
//! A height the reader returns after `start_sync()` may not be durable yet.

use crate::{
    Block,
    simplex::types::Finalization,
    types::{Epoch, Height},
};
use commonware_codec::{Codec, Read};
use commonware_cryptography::{
    Digest, Digestible,
    certificate::{ScopeCfg, Verifier},
};
use commonware_runtime::{Clock, Handle, Metrics, Storage};
use commonware_storage::{
    Error as StorageError,
    archive::{self, Archive, Identifier, Lookup, immutable, prunable},
    translator::Translator,
};
use std::future::Future;

/// Reads [finalizations](Finalization) by height while the [Certificates] store accepts writes.
///
/// - Reads must not wait for writes or block mutations.
/// - A hit must match the stored value. Unless pruned, a write must be visible by the time its sync
///   completes. It may become visible earlier.
/// - Reads started after [prune](Certificates::prune) returns must miss any height it removed.
/// - A read started after the store drops reports a miss or an interruption.
pub trait CertificateReader: Send + Sync {
    /// The type of [Digest] included in consensus certificates.
    type Commitment: Digest;

    /// The verifier of the certificates consensus produces.
    type Verifier: Verifier;

    /// Error returned when a read fails.
    type Error: StorageError + Send;

    /// Retrieve the [Finalization] at `height`.
    ///
    /// # Returns
    ///
    /// `Ok(Some(finalization))` if readable, `Ok(None)` on a miss, or `Err` on read failure.
    #[allow(clippy::type_complexity)]
    fn get(
        &self,
        height: Height,
    ) -> impl Future<
        Output = Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error>,
    > + Send;
}

/// Height lookups and prepared digest reads return `Ok(None)` when their view has no match.
type BlockReadResult<R> = Result<Option<<R as BlockReader>::Block>, <R as BlockReader>::Error>;

/// Reads finalized [blocks](Block) by height while the [Blocks] store accepts writes.
///
/// - Reads must not wait for writes or block mutations.
/// - A hit must match the stored value. Unless pruned, a write must be visible by the time its sync
///   completes. It may become visible earlier.
/// - Reads started after [prune](Blocks::prune) returns must miss any height it removed.
/// - A read started after the store drops reports a miss or an interruption.
pub trait BlockReader: Send + Sync {
    /// The type of [Block] that is read, as decoded from storage.
    type Block: Send;

    /// Error returned when a read fails.
    type Error: StorageError + Send;

    /// Retrieve the finalized block at `height`.
    ///
    /// # Returns
    ///
    /// `Ok(Some(block))` if readable, `Ok(None)` on a miss, or `Err` on read failure.
    fn get(&self, height: Height) -> impl Future<Output = BlockReadResult<Self>> + Send;
}

/// Durable store for [Finalizations](Finalization) keyed by height and block digest.
///
/// Mutating functions consume the store and return it only on success: an error (or a
/// dropped future) destroys the handle.
pub trait Certificates: Send + Sync + Sized + 'static {
    /// The type of [Digest] used for block digests.
    type BlockDigest: Digest;

    /// The type of [Digest] included in consensus certificates.
    type Commitment: Digest;

    /// The verifier of the certificates consensus produces.
    type Verifier: Verifier;

    /// Reads by height without waiting for writes or blocking them.
    type Reader: CertificateReader<Commitment = Self::Commitment, Verifier = Self::Verifier>;

    /// Error returned when storing, retrieving, or pruning finalizations.
    ///
    /// It reports whether it is an [interruption](StorageError::is_closed_or_aborted) or a failure.
    type Error: StorageError + Send + Sync + 'static;

    /// Returns a reusable reader. Each read observes the effects of syncs and prunes
    /// completed before it started.
    fn reader(&self) -> Self::Reader;

    /// Buffer a finalization certificate for storage, keyed by height and block digest.
    ///
    /// For durability, await [sync](Self::sync) or the handle from [start_sync](Self::start_sync).
    ///
    /// Implementations must ignore overwrites for an existing finalization at the same
    /// height or commitment.
    ///
    /// # Arguments
    ///
    /// * `height`: The application height associated with the finalization.
    /// * `digest`: The block digest associated with the finalization.
    /// * `finalization`: The finalization certificate to store.
    ///
    /// # Returns
    ///
    /// The store on success, or `Err` if the write fails.
    fn put(
        self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Flush all buffered writes to durable storage.
    ///
    /// Reports any earlier sync failure, including one from [start_sync](Self::start_sync).
    fn sync(self) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Request that all buffered writes are flushed to durable storage.
    ///
    /// The returned handle completes once every write accepted before this call is durable,
    /// including writes covered by a sync that is still in flight. Implementations without a
    /// non-blocking sync path may complete the sync before returning an already-finished handle.
    ///
    /// Report an earlier sync failure before submitting new work or through the returned [Handle].
    /// A [put](Self::put) or [prune](Self::prune) can succeed despite that failure. Stop using the
    /// store if the handle returns an error.
    fn start_sync(self) -> impl Future<Output = Result<(Self, Handle<()>), Self::Error>> + Send {
        async move {
            let store = self.sync().await?;
            Ok((store, Handle::ready(Ok(()))))
        }
    }

    /// Retrieve a [Finalization] by height or corresponding block digest.
    ///
    /// The [Identifier] is borrowed from the [archive] API and allows lookups via either the application height or
    /// its corresponding block digest.
    ///
    /// # Arguments
    ///
    /// * `id`: The finalization identifier (height or digest) to fetch.
    ///
    /// # Returns
    ///
    /// `Ok(Some(finalization))` if present, `Ok(None)` if missing, or `Err` on read failure.
    #[allow(clippy::type_complexity)]
    fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> impl Future<
        Output = Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error>,
    > + Send;

    /// Check whether a finalization is stored at `height` without fetching it.
    fn has(&self, height: Height) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    /// Prune the store to the provided minimum height (inclusive).
    ///
    /// Heights below `min` may also remain.
    ///
    /// # Arguments
    ///
    /// * `min`: The lowest height that must remain after pruning.
    ///
    /// # Returns
    ///
    /// The store when pruning is applied or unnecessary, or `Err` if pruning fails.
    fn prune(self, min: Height) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Retrieves the highest stored finalization's application height.
    ///
    /// # Returns
    /// `Some(height)` if there are any stored finalizations, or `None` if the store is empty.
    fn last_index(&self) -> Option<Height>;

    /// Retrieve an iterator over ranges that overlap or follow `from`.
    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)>;
}

/// Durable store for finalized [Blocks](Block) keyed by height and block digest.
///
/// Mutating functions consume the store and return it only on success: an error (or a
/// dropped future) destroys the handle.
pub trait Blocks: Send + Sync + Sized + 'static {
    /// The type of [Block] that is stored, as decoded from storage.
    ///
    /// Decoding only parses, so the store never computes a stored block's digest. It is keyed
    /// by the digest the caller established.
    type Block: Block + Codec;

    /// Reads by height without waiting for writes or blocking them.
    type Reader: BlockReader<Block = Self::Block>;

    /// Error returned when storing, retrieving, or pruning blocks.
    ///
    /// It reports whether it is an [interruption](StorageError::is_closed_or_aborted) or a failure.
    type Error: StorageError + Send + Sync + 'static;

    /// Returns a reusable reader. Each read observes the effects of syncs and prunes
    /// completed before it started.
    fn reader(&self) -> Self::Reader;

    /// Prepare an owned read without starting I/O. Its result must match [get](Self::get)
    /// at preparation time, even if the store is later pruned or dropped.
    /// [Lookup::Fallback] leaves the recent cache search on the actor. On a miss
    /// it can still hand off the read through [Self::prepare_read_after_cache_miss].
    fn prepare_read_by_digest(
        &self,
        _digest: <Self::Block as Digestible>::Digest,
    ) -> Lookup<impl Future<Output = BlockReadResult<Self::Reader>> + Send + 'static> {
        Lookup::Fallback::<std::future::Ready<_>>
    }

    /// Prepare a peer read after a live cache miss. The store may read its index here.
    /// The owned read must match [get](Self::get) at preparation time, even after
    /// pruning or store drop. [Lookup::Fallback] requires a live read.
    fn prepare_read_after_cache_miss(
        &self,
        digest: <Self::Block as Digestible>::Digest,
    ) -> impl Future<
        Output = Result<
            Lookup<impl Future<Output = BlockReadResult<Self::Reader>> + Send + 'static>,
            Self::Error,
        >,
    > + Send {
        std::future::ready(Ok(self.prepare_read_by_digest(digest)))
    }

    /// Buffer a finalized block for storage, keyed by height and `digest`, which must be the
    /// digest of `block`.
    ///
    /// For durability, await [sync](Self::sync) or the handle from [start_sync](Self::start_sync).
    ///
    /// Implementations must ignore overwrites for an existing block at the same
    /// height or commitment.
    fn put(
        self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Flush all buffered writes to durable storage.
    ///
    /// Reports any earlier sync failure, including one from [start_sync](Self::start_sync).
    fn sync(self) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Request that all buffered writes are flushed to durable storage.
    ///
    /// The returned handle completes once every write accepted before this call is durable,
    /// including writes covered by a sync that is still in flight. Implementations without a
    /// non-blocking sync path may complete the sync before returning an already-finished handle.
    ///
    /// Report an earlier sync failure before submitting new work or through the returned [Handle].
    /// A [put](Self::put) or [prune](Self::prune) can succeed despite that failure. Stop using the
    /// store if the handle returns an error.
    fn start_sync(self) -> impl Future<Output = Result<(Self, Handle<()>), Self::Error>> + Send {
        async move {
            let store = self.sync().await?;
            Ok((store, Handle::ready(Ok(()))))
        }
    }

    /// Retrieve a finalized block by height or block digest.
    ///
    /// The [Identifier] is borrowed from the [archive] API and allows lookups via either the block height or
    /// its block digest.
    ///
    /// # Arguments
    ///
    /// * `id`: The block identifier (height or digest) to fetch.
    ///
    /// # Returns
    ///
    /// `Ok(Some(block))` if present, `Ok(None)` if missing, or `Err` on read failure.
    fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> impl Future<Output = Result<Option<Self::Block>, Self::Error>> + Send;

    /// Prune the store to the provided minimum height (inclusive).
    ///
    /// Heights below `min` may also remain.
    ///
    /// # Arguments
    ///
    /// * `min`: The lowest height that must remain after pruning.
    ///
    /// # Returns
    ///
    /// The store when pruning is applied or unnecessary, or `Err` if pruning fails.
    fn prune(self, min: Height) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Returns up to `max` missing items starting from `start`.
    ///
    /// This method iterates through gaps between existing ranges, collecting missing indices
    /// until either `max` items are found or there are no more gaps to fill.
    ///
    /// # Arguments
    ///
    /// * `start`: The height to start searching from (inclusive).
    /// * `max`: The maximum number of missing items to return.
    ///
    /// # Returns
    ///
    /// A vector containing up to `max` missing heights from gaps between ranges.
    /// The vector may contain fewer than `max` items if there aren't enough gaps.
    /// If there are no more ranges after the current position, no items are returned.
    fn missing_items(&self, start: Height, max: usize) -> Vec<Height>;

    /// Finds the end of the range containing `value` and the start of the
    /// range succeeding `value`. This method is useful for identifying gaps around a given point.
    ///
    /// # Arguments
    ///
    /// - `value`: The height to query around.
    ///
    /// # Behavior
    ///
    /// - If `value` falls within an existing range `[r_start, r_end]`, `current_range_end` will be `Some(r_end)`.
    /// - If `value` falls in a gap between two ranges `[..., prev_end]` and `[next_start, ...]`,
    ///   `current_range_end` will be `None` and `next_range_start` will be `Some(next_start)`.
    /// - If `value` is before all ranges in the store, `current_range_end` will be `None`.
    /// - If `value` is after all ranges in the store (or within the last range), `next_range_start` will be `None`.
    /// - If the store is empty, both will be `None`.
    ///
    /// # Returns
    ///
    /// A tuple `(Option<Height>, Option<Height>)` where:
    /// - The first element (`current_range_end`) is `Some(end)` of the range that contains `value`. It's `None` if `value` is before all ranges, the store is empty, or `value` is not in any range.
    /// - The second element (`next_range_start`) is `Some(start)` of the first range that begins strictly after `value`. It's `None` if no range starts after `value` or the store is empty.
    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>);

    /// Retrieve the last (highest) index in the store.
    ///
    /// # Returns
    /// `Some(height)` if there are any stored blocks, or `None` if the store is empty.
    fn last_index(&self) -> Option<Height>;
}

impl<E, S, C> CertificateReader for immutable::Reader<E, Finalization<S, C>>
where
    E: Storage + Metrics + Clock,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
    C: Digest,
{
    type Commitment = C;
    type Verifier = S;
    type Error = archive::Error;

    async fn get(&self, height: Height) -> Result<Option<Finalization<S, C>>, Self::Error> {
        Self::get(self, height.get()).await
    }
}

impl<E, B> BlockReader for immutable::Reader<E, B>
where
    E: Storage + Metrics + Clock,
    B: Block + Codec,
{
    type Block = B;
    type Error = archive::Error;

    async fn get(&self, height: Height) -> Result<Option<B>, Self::Error> {
        Self::get(self, height.get()).await
    }
}

impl<E, K, S, C> CertificateReader for prunable::Reader<E, K, Finalization<S, C>>
where
    E: Storage + Metrics + Clock,
    K: Digest,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
    C: Digest,
{
    type Commitment = C;
    type Verifier = S;
    type Error = archive::Error;

    async fn get(&self, height: Height) -> Result<Option<Finalization<S, C>>, Self::Error> {
        Self::get(self, height.get()).await
    }
}

impl<E, B> BlockReader for prunable::Reader<E, B::Digest, B>
where
    E: Storage + Metrics + Clock,
    B: Block + Codec,
{
    type Block = B;
    type Error = archive::Error;

    async fn get(&self, height: Height) -> Result<Option<B>, Self::Error> {
        Self::get(self, height.get()).await
    }
}

impl<E, B, C, S> Certificates for immutable::Archive<E, B, Finalization<S, C>>
where
    E: Storage + Metrics + Clock,
    B: Digest,
    C: Digest,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    type BlockDigest = B;
    type Commitment = C;
    type Verifier = S;
    type Reader = immutable::Reader<E, Finalization<S, C>>;
    type Error = archive::Error;

    fn reader(&self) -> Self::Reader {
        Self::reader(self)
    }

    async fn put(
        self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<S, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        Archive::put(self, height.get(), digest, finalization).await
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Archive::sync(self).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        Archive::start_sync(self).await
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        <Self as Archive>::get(self, id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        <Self as Archive>::has(self, Identifier::Index(height.get())).await
    }

    async fn prune(self, _: Height) -> Result<Self, Self::Error> {
        // Pruning is a no-op for immutable archives.
        Ok(self)
    }

    fn last_index(&self) -> Option<Height> {
        <Self as Archive>::last_index(self).map(Height::new)
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        <Self as Archive>::ranges_from(self, from.get())
            .map(|(s, e)| (Height::new(s), Height::new(e)))
    }
}

impl<E, B> Blocks for immutable::Archive<E, B::Digest, B>
where
    E: Storage + Metrics + Clock,
    B: Block + Codec,
{
    type Block = B;
    type Reader = immutable::Reader<E, B>;
    type Error = archive::Error;

    fn reader(&self) -> Self::Reader {
        Self::reader(self)
    }

    async fn prepare_read_after_cache_miss(
        &self,
        digest: B::Digest,
    ) -> Result<
        Lookup<impl Future<Output = BlockReadResult<Self::Reader>> + Send + 'static>,
        Self::Error,
    > {
        self.prepare_read_by_key(digest).await
    }

    async fn put(self, digest: B::Digest, block: &Self::Block) -> Result<Self, Self::Error> {
        Archive::put(self, block.height().get(), digest, block).await
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Archive::sync(self).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        Archive::start_sync(self).await
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        <Self as Archive>::get(self, id).await
    }

    async fn prune(self, _: Height) -> Result<Self, Self::Error> {
        // Pruning is a no-op for immutable archives.
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        <Self as Archive>::missing_items(self, start.get(), max)
            .into_iter()
            .map(Height::new)
            .collect()
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        let (a, b) = <Self as Archive>::next_gap(self, value.get());
        (a.map(Height::new), b.map(Height::new))
    }

    fn last_index(&self) -> Option<Height> {
        <Self as Archive>::last_index(self).map(Height::new)
    }
}

impl<T, E, B, C, S> Certificates for prunable::Archive<T, E, B, Finalization<S, C>>
where
    T: Translator,
    E: Storage + Metrics + Clock,
    B: Digest,
    C: Digest,
    S: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
{
    type BlockDigest = B;
    type Commitment = C;
    type Verifier = S;
    type Reader = prunable::Reader<E, B, Finalization<S, C>>;
    type Error = archive::Error;

    fn reader(&self) -> Self::Reader {
        Self::reader(self)
    }

    async fn put(
        self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<S, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        Archive::put(self, height.get(), digest, finalization).await
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Archive::sync(self).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        Archive::start_sync(self).await
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        <Self as Archive>::get(self, id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        <Self as Archive>::has(self, Identifier::Index(height.get())).await
    }

    async fn prune(self, min: Height) -> Result<Self, Self::Error> {
        Self::prune(self, min.get()).await
    }

    fn last_index(&self) -> Option<Height> {
        <Self as Archive>::last_index(self).map(Height::new)
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        <Self as Archive>::ranges_from(self, from.get())
            .map(|(s, e)| (Height::new(s), Height::new(e)))
    }
}

impl<T, E, B> Blocks for prunable::Archive<T, E, B::Digest, B>
where
    T: Translator,
    E: Storage + Metrics + Clock,
    B: Block + Codec,
{
    type Block = B;
    type Reader = prunable::Reader<E, B::Digest, B>;
    type Error = archive::Error;

    fn reader(&self) -> Self::Reader {
        Self::reader(self)
    }

    fn prepare_read_by_digest(
        &self,
        digest: B::Digest,
    ) -> Lookup<impl Future<Output = Result<Option<B>, Self::Error>> + Send + 'static> {
        self.prepare_read_by_key(digest)
    }

    async fn put(self, digest: B::Digest, block: &Self::Block) -> Result<Self, Self::Error> {
        Archive::put(self, block.height().get(), digest, block).await
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Archive::sync(self).await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        Archive::start_sync(self).await
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        <Self as Archive>::get(self, id).await
    }

    async fn prune(self, min: Height) -> Result<Self, Self::Error> {
        Self::prune(self, min.get()).await
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        <Self as Archive>::missing_items(self, start.get(), max)
            .into_iter()
            .map(Height::new)
            .collect()
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        let (a, b) = <Self as Archive>::next_gap(self, value.get());
        (a.map(Height::new), b.map(Height::new))
    }

    fn last_index(&self) -> Option<Height> {
        <Self as Archive>::last_index(self).map(Height::new)
    }
}
