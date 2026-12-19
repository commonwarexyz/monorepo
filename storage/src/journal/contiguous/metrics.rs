//! Metrics for contiguous journals.

use crate::journal::Error;
use commonware_runtime::{
    Clock, Metrics as RuntimeMetrics,
    buffer::paged::WarmError,
    telemetry::metrics::{
        Counter, Gauge, GaugeExt as _, MetricsExt as _,
        histogram::{ScopedTimer, Timed},
    },
};
use std::sync::Arc;

/// Pages read into the page cache by a journal's prefetches.
#[derive(Clone)]
pub(super) struct PrefetchMetrics {
    pages: Counter,
}

impl PrefetchMetrics {
    fn new<E: RuntimeMetrics>(context: &E) -> Self {
        Self {
            pages: context.counter(
                "prefetched_pages",
                "Number of pages read into the page cache by completed prefetch reads, including partial failures",
            ),
        }
    }

    /// Record pages read from storage, even on failure, and return the read's error.
    pub(super) fn record(&self, result: Result<usize, WarmError>) -> Result<(), Error> {
        let (pages, result) = match result {
            Ok(pages) => (pages, Ok(())),
            Err(err) => (err.pages_read, Err(Error::Runtime(err.source))),
        };
        self.pages.inc_by(pages as u64);
        result
    }
}

/// Metrics for a contiguous journal.
///
/// Fixed and variable journals register the same set. Sub-components (the blob manager and the
/// variable journal's offsets journal) register their own metrics under child contexts.
pub(super) struct Metrics<E: Clock> {
    /// Logical end position.
    size: Gauge,
    /// Oldest readable item position.
    pruning_boundary: Gauge,
    /// Items from the retained start to the end, including pruned items in the oldest retained
    /// blob.
    retained: Gauge,
    /// Items in the blob containing the newest retained item.
    tail_items: Gauge,
    /// Single-item append calls.
    pub append_calls: Counter,
    /// Duration of single-item append calls.
    append_duration: Timed,
    /// Append-many calls.
    pub append_many_calls: Counter,
    /// Duration of append-many calls.
    append_many_duration: Timed,
    /// Pre-encoded batch append calls.
    pub append_prepared_calls: Counter,
    /// Duration of pre-encoded batch append calls.
    append_prepared_duration: Timed,
    /// Single-item read calls.
    pub read_calls: Counter,
    /// Duration of single-item read calls that miss the page cache.
    read_duration: Timed,
    /// Non-empty batch async read calls.
    pub read_many_calls: Counter,
    /// Duration of non-empty batch read calls.
    read_many_duration: Timed,
    /// Items read without async storage fallback.
    pub cache_hits: Counter,
    /// Items that fell back to a blob read in `read` and `read_many`. Declined probes
    /// (`try_read_sync` and `try_read_many_sync`) count hits only, never misses.
    pub cache_misses: Counter,
    /// Items returned by read, read_many, try_read_sync, and try_read_many_sync.
    pub items_read: Counter,
    /// Syncs begun via `start_sync`, excluding those issued by `commit` and `sync`.
    pub start_sync_calls: Counter,
    /// Durable commit calls that do not fully sync all indexes.
    pub commit_calls: Counter,
    /// Duration of commit calls that do not fully sync all indexes.
    commit_duration: Timed,
    /// Full sync calls.
    pub sync_calls: Counter,
    /// Duration of full sync calls.
    sync_duration: Timed,
    /// Prefetch reads.
    pub prefetch: PrefetchMetrics,
    /// Clock used by the duration timers.
    clock: Arc<E>,
}

impl<E: RuntimeMetrics + Clock> Metrics<E> {
    /// Register the full metric set under `context`, retaining it as the timers' clock.
    pub(super) fn new(context: E) -> Self {
        Self {
            size: context.gauge("size", "Logical end position of the journal"),
            pruning_boundary: context.gauge("pruning_boundary", "Oldest readable item position"),
            retained: context.gauge("retained", "Number of items retained in storage"),
            tail_items: context.gauge(
                "tail_items",
                "Items in the blob containing the newest retained item",
            ),
            append_calls: context.counter("append_calls", "Number of single-item append calls"),
            append_duration: Timed::register(
                &context,
                "append_duration",
                "Duration of single-item append calls",
            ),
            append_many_calls: context.counter("append_many_calls", "Number of append-many calls"),
            append_many_duration: Timed::register(
                &context,
                "append_many_duration",
                "Duration of append-many calls",
            ),
            append_prepared_calls: context.counter(
                "append_prepared_calls",
                "Number of pre-encoded batch append calls",
            ),
            append_prepared_duration: Timed::register(
                &context,
                "append_prepared_duration",
                "Duration of pre-encoded batch append calls",
            ),
            read_calls: context.counter("read_calls", "Number of single-item read calls"),
            read_duration: Timed::register(
                &context,
                "read_duration",
                "Duration of single-item read calls that miss the page cache",
            ),
            read_many_calls: context
                .counter("read_many_calls", "Number of non-empty batch read calls"),
            read_many_duration: Timed::register(
                &context,
                "read_many_duration",
                "Duration of non-empty batch read calls",
            ),
            cache_hits: context.counter("cache_hits", "Number of items served without a blob read"),
            cache_misses: context.counter("cache_misses", "Number of items requiring a blob read"),
            items_read: context.counter(
                "items_read",
                "Number of items returned by point reads, batch reads, and sync probes",
            ),
            start_sync_calls: context.counter("start_sync_calls", "Number of start_sync calls"),
            commit_calls: context.counter("commit_calls", "Number of commit calls"),
            commit_duration: Timed::register(
                &context,
                "commit_duration",
                "Duration of commit calls",
            ),
            sync_calls: context.counter("sync_calls", "Number of sync calls"),
            sync_duration: Timed::register(
                &context,
                "sync_duration",
                "Duration of full sync calls",
            ),
            prefetch: PrefetchMetrics::new(&context),
            clock: Arc::new(context),
        }
    }
}

impl<E: Clock> Metrics<E> {
    pub(super) fn append_timer(&self) -> ScopedTimer<E> {
        self.append_duration.scoped(&self.clock)
    }

    pub(super) fn append_many_timer(&self) -> ScopedTimer<E> {
        self.append_many_duration.scoped(&self.clock)
    }

    pub(super) fn append_prepared_timer(&self) -> ScopedTimer<E> {
        self.append_prepared_duration.scoped(&self.clock)
    }

    pub(super) fn read_timer(&self) -> ScopedTimer<E> {
        self.read_duration.scoped(&self.clock)
    }

    pub(super) fn read_many_timer(&self) -> ScopedTimer<E> {
        self.read_many_duration.scoped(&self.clock)
    }

    pub(super) fn commit_timer(&self) -> ScopedTimer<E> {
        self.commit_duration.scoped(&self.clock)
    }

    pub(super) fn sync_timer(&self) -> ScopedTimer<E> {
        self.sync_duration.scoped(&self.clock)
    }

    /// Update state gauges from the journal's end, pruning boundary, and retained start.
    pub(super) fn update(
        &self,
        size: u64,
        pruning_boundary: u64,
        retained_start: u64,
        items_per_blob: u64,
    ) {
        let _ = self.size.try_set(size);
        let _ = self.pruning_boundary.try_set(pruning_boundary);
        let _ = self.retained.try_set(size.saturating_sub(retained_start));
        let tail_items = if size == retained_start {
            0
        } else {
            let tail_start = ((size - 1) / items_per_blob) * items_per_blob;
            size - retained_start.max(tail_start)
        };
        let _ = self.tail_items.try_set(tail_items);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Error as RError, Runner as _, deterministic};

    /// A failed warm counts the pages it read before failing and returns its error.
    #[test]
    fn test_record_counts_pages_of_failed_warm() {
        deterministic::Runner::default().start(|context| async move {
            let metrics = PrefetchMetrics::new(&context);
            let result = metrics.record(Err(WarmError {
                pages_read: 3,
                source: RError::ReadFailed,
            }));
            assert!(matches!(result, Err(Error::Runtime(RError::ReadFailed))));
            let encoded = context.encode();
            let pages = encoded
                .lines()
                .find(|line| line.starts_with("prefetched_pages"))
                .expect("prefetched pages are registered");
            assert!(pages.ends_with(" 3"), "{pages}");
        });
    }
}
