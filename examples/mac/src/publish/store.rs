//! Minimal store boundary for publishing and streaming executed block records.

use bytes::Bytes;
use std::future::Future;
use thiserror::Error;

/// Failure returned by a [`Store`] or [`Subscription`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum Error {
    /// Transport, RPC, server, or stream-close failure.
    #[error("store unavailable: {0}")]
    Unavailable(String),
    /// Requested starting sequence has been evicted from the store log.
    #[error("sequence evicted (oldest retained: {oldest_retained:?})")]
    Evicted {
        /// Lowest sequence number still retained in the log, if any.
        oldest_retained: Option<u64>,
    },
}

/// One log frame delivered by a [`Subscription`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Log sequence number starting at 1.
    pub sequence: u64,
    /// Whole key-value entries matching the subscription prefix.
    pub entries: Vec<(Bytes, Bytes)>,
}

/// Live or replaying stream of store batches matching a prefix.
pub trait Subscription: Send {
    /// Returns the next matching batch, or an error when the stream ends or fails.
    fn next(&mut self) -> impl Future<Output = Result<Batch, Error>> + Send;
}

/// Key-value store with an ordered batch log for executed block records.
pub trait Store: Clone + Send + Sync + 'static {
    /// Subscription handle returned by [`Store::subscribe`].
    type Subscription: Subscription;

    /// Atomically writes a non-empty list of key-value entries.
    fn put(&self, entries: Vec<(Bytes, Bytes)>) -> impl Future<Output = Result<(), Error>> + Send;

    /// Returns the greatest key and its value within `[start, end]` (both inclusive).
    fn last(
        &self,
        start: Bytes,
        end: Bytes,
    ) -> impl Future<Output = Result<Option<(Bytes, Bytes)>, Error>> + Send;

    /// Subscribes to whole keys starting with `prefix`.
    ///
    /// `None` or `Some(0)` delivers only future batches. `Some(n)` with `n >= 1` replays every
    /// retained batch with sequence `>= n` in ascending order and then continues live.
    fn subscribe(
        &self,
        prefix: Bytes,
        since: Option<u64>,
    ) -> impl Future<Output = Result<Self::Subscription, Error>> + Send;
}
