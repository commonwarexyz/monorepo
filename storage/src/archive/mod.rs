//! A write-once key-value store for ordered data.
//!
//! [Archive] is a key-value store designed for workloads where data is written only once and each
//! item is addressed by both an `index` and a `key`. Workloads with unique indices should use [Archive]
//! and workloads with overlapping indices should use [MultiArchive] (allows all items with the same index
//! to be retrieved). The same key may be stored at multiple indices in either case, and a key lookup may
//! return any of the associated values.

use commonware_codec::CodecShared;
use commonware_runtime::Handle;
use commonware_utils::Array;
use std::future::Future;
use thiserror::Error;

pub mod immutable;
pub mod prunable;

#[cfg(all(test, feature = "arbitrary"))]
mod conformance;

/// Subject of a `get` or `has` operation.
pub enum Identifier<'a, K: Array> {
    Index(u64),
    Key(&'a K),
}

/// Errors that can occur when interacting with the archive.
#[derive(Debug, Error)]
pub enum Error {
    #[error("journal error: {0}")]
    Journal(crate::journal::Error),
    #[error("ordinal error: {0}")]
    Ordinal(#[from] crate::ordinal::Error),
    #[error("metadata error: {0}")]
    Metadata(#[from] crate::metadata::Error),
    #[error("freezer error: {0}")]
    Freezer(#[from] crate::freezer::Error),
    #[error("record corrupted")]
    RecordCorrupted,
}

// Preserve the archive's error classification for journal-owned metadata operations.
impl From<crate::journal::Error> for Error {
    fn from(error: crate::journal::Error) -> Self {
        match error {
            crate::journal::Error::Metadata(error) => Self::Metadata(error),
            error => Self::Journal(error),
        }
    }
}

/// A write-once key-value store addressed by both an index and a key.
///
/// Mutating functions consume the archive and return it only on success: an error (or a
/// dropped future) destroys the handle.
pub trait Archive: Send + Sized {
    /// The type of the key.
    type Key: Array;

    /// The type of the value.
    type Value: CodecShared;

    /// Store an item in [Archive].
    ///
    /// Indices are unique: if the index already exists, put does nothing and returns. Duplicate
    /// indices can be stored via [MultiArchive::put_multi]. Keys need not be unique: the same key
    /// may be stored at multiple indices, and a subsequent [Archive::get] or [Archive::has] call
    /// with an [Identifier::Key] identifier may return any of the values associated with that key.
    fn put(
        self,
        index: u64,
        key: Self::Key,
        value: &Self::Value,
    ) -> impl Future<Output = Result<Self, Error>> + Send;

    /// Perform a [Archive::put] and [Archive::sync] in a single operation.
    fn put_sync(
        self,
        index: u64,
        key: Self::Key,
        value: &Self::Value,
    ) -> impl Future<Output = Result<Self, Error>> + Send {
        async move { self.put(index, key, value).await?.sync().await }
    }

    /// Perform a [Archive::put] and [Archive::start_sync] in a single operation.
    ///
    /// If the index already exists (making the put a no-op), the returned handle still reports
    /// the durability of all previously accepted writes, including the original write for this
    /// index if its sync is still in flight.
    fn put_start_sync(
        self,
        index: u64,
        key: Self::Key,
        value: &Self::Value,
    ) -> impl Future<Output = Result<(Self, Handle<()>), Error>> + Send {
        async move { self.put(index, key, value).await?.start_sync().await }
    }

    /// Retrieve an item from [Archive].
    ///
    /// Note that if the [Archive] is a [MultiArchive], there may be multiple values associated with the
    /// same [Identifier::Index]. If there are multiple values, the first stored will be returned. Use
    /// [MultiArchive::get_all] to retrieve all values at an index.
    fn get<'a>(
        &'a self,
        identifier: Identifier<'a, Self::Key>,
    ) -> impl Future<Output = Result<Option<Self::Value>, Error>> + Send + use<'a, Self>;

    /// Check if an item exists in [Archive].
    fn has<'a>(
        &'a self,
        identifier: Identifier<'a, Self::Key>,
    ) -> impl Future<Output = Result<bool, Error>> + Send + use<'a, Self>;

    /// Retrieve the end of the current range including `index` (inclusive) and
    /// the start of the next range after `index` (if it exists).
    ///
    /// This is useful for driving backfill operations over the archive.
    fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>);

    /// Returns up to `max` missing items starting from `start`.
    ///
    /// This method iterates through gaps between existing ranges, collecting missing indices
    /// until either `max` items are found or there are no more gaps to fill.
    fn missing_items(&self, index: u64, max: usize) -> Vec<u64>;

    /// Retrieve an iterator over all populated ranges (inclusive) within the [Archive].
    fn ranges(&self) -> impl Iterator<Item = (u64, u64)>;

    /// Retrieve an iterator over ranges that overlap or follow `from`.
    fn ranges_from(&self, from: u64) -> impl Iterator<Item = (u64, u64)>;

    /// Retrieve the first index in the [Archive].
    fn first_index(&self) -> Option<u64>;

    /// Retrieve the last index in the [Archive].
    fn last_index(&self) -> Option<u64>;

    /// Sync all pending writes.
    fn sync(self) -> impl Future<Output = Result<Self, Error>> + Send;

    /// Request that all pending writes are synced.
    ///
    /// The returned handle completes once every write accepted before this call is durable,
    /// including writes covered by a sync that is still in flight. Implementations without a
    /// non-blocking sync path may complete the sync before returning an already-finished handle.
    ///
    /// An error reported by the returned [Handle] is fatal to the archive: the caller must
    /// stop using the returned archive.
    fn start_sync(self) -> impl Future<Output = Result<(Self, Handle<()>), Error>> + Send {
        async move {
            let archive = self.sync().await?;
            Ok((archive, Handle::ready(Ok(()))))
        }
    }

    /// Remove all persistent data created by this [Archive].
    fn destroy(self) -> impl Future<Output = Result<(), Error>> + Send;
}

/// Extension of [Archive] that supports multiple items at the same index.
///
/// Unlike [Archive::put], which is a no-op when the index already exists,
/// [MultiArchive::put_multi] allows storing additional `(key, value)` pairs
/// at an existing index.
pub trait MultiArchive: Archive {
    /// Retrieve all values stored at the given index.
    ///
    /// Returns `None` if the index does not exist or has been pruned.
    fn get_all(
        &self,
        index: u64,
    ) -> impl Future<Output = Result<Option<Vec<Self::Value>>, Error>> + Send + use<'_, Self>;

    /// Check whether `key` is stored at `index`.
    ///
    /// Unlike [Archive::has] with [Identifier::Key], the check is scoped to a
    /// single index. Unlike [MultiArchive::get_all], no values are fetched.
    fn has_at<'a>(
        &'a self,
        index: u64,
        key: &'a Self::Key,
    ) -> impl Future<Output = Result<bool, Error>> + Send + use<'a, Self>;

    /// Store an item, allowing multiple items at the same index.
    ///
    /// Multiple items may share the same `index`. If the same key is stored at
    /// multiple indices, any associated value may be returned when queried with
    /// [Identifier::Key].
    fn put_multi(
        self,
        index: u64,
        key: Self::Key,
        value: &Self::Value,
    ) -> impl Future<Output = Result<Self, Error>> + Send;

    /// Perform a [MultiArchive::put_multi] and [Archive::sync] in a single operation.
    fn put_multi_sync(
        self,
        index: u64,
        key: Self::Key,
        value: &Self::Value,
    ) -> impl Future<Output = Result<Self, Error>> + Send {
        async move { self.put_multi(index, key, value).await?.sync().await }
    }

    /// Perform a [MultiArchive::put_multi] and [Archive::start_sync] in a single operation.
    fn put_multi_start_sync(
        self,
        index: u64,
        key: Self::Key,
        value: &Self::Value,
    ) -> impl Future<Output = Result<(Self, Handle<()>), Error>> + Send {
        async move { self.put_multi(index, key, value).await?.start_sync().await }
    }
}
