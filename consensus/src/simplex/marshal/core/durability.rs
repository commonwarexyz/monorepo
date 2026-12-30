//! Marshal defers block delivery until both finalized stores report durability.
//!
//! Each sync covers earlier writes, even if the caller dropped their handles. A [`Handle`] observes
//! the result of work already submitted. An interrupted sync leaves delivery blocked. A storage
//! failure is fatal because consensus cannot treat lost local state as a rejection.

use crate::types::{Height, Round};
use commonware_runtime::Handle;
use commonware_storage::Error as StorageError;
use futures::{FutureExt as _, future::BoxFuture, stream::FuturesUnordered, try_join};
use std::{collections::BTreeMap, future::Future};
use tracing::{Instrument as _, debug, info_span};

/// Applies marshal's fatal policy when awaiting a durable-sync [`Handle`].
pub(crate) trait Durable {
    /// Reports durability or shutdown. A storage failure panics because consensus
    /// must never treat lost local state as a live rejection.
    fn durable(self, round: Round, name: &'static str)
    -> impl Future<Output = bool> + Send + Unpin;
}

impl Durable for Handle<()> {
    fn durable(
        self,
        round: Round,
        name: &'static str,
    ) -> impl Future<Output = bool> + Send + Unpin {
        wait(self, Some(round), name).map(|result| result.is_ok())
    }
}

/// A floor or repair can flush several rounds together. Only a sync triggered
/// by a particular round carries it in the diagnostic.
pub(super) fn wait(
    handle: Handle<()>,
    round: Option<Round>,
    name: &'static str,
) -> impl Future<Output = Result<(), Interrupted>> + Send + Unpin {
    let span = info_span!(
        "marshal.durable",
        round = round.map(tracing::field::display),
        name
    );
    handle
        .map(move |result| match result {
            Ok(()) => Ok(()),
            Err(err) if err.is_closed_or_aborted() => {
                debug!(name, "runtime shutdown before sync completed");
                Err(Interrupted)
            }
            Err(e) => round.map_or_else(
                || panic!("{name} sync must succeed: {e}"),
                |round| panic!("failed to sync {name} at {round}: {e}"),
            ),
        })
        .instrument(span)
}

/// A successful finalized sync returns the sequence it covers. Cache writes release no deliveries.
pub(super) type SyncPool = FuturesUnordered<BoxFuture<'static, Result<Option<u64>, Interrupted>>>;

/// Only interruption can stop the actor without reporting a storage failure.
pub(super) fn storage_error(operation: &str, error: impl StorageError) -> Interrupted {
    if error.is_closed_or_aborted() {
        return Interrupted;
    }
    panic!("{operation}: {error}");
}

/// Applies marshal's fatal policy to a write that is only buffered.
///
/// A write that fills the buffer waits for an earlier sync of the same file, so it can observe
/// that the sync was interrupted.
pub(super) fn written<T>(
    result: Result<T, impl StorageError>,
    name: &'static str,
) -> Result<T, Interrupted> {
    match result {
        Ok(store) => Ok(store),
        Err(err) if err.is_closed_or_aborted() => {
            debug!(name, "runtime shutdown before write completed");
            Err(Interrupted)
        }
        Err(err) => panic!("failed to write {name}: {err}"),
    }
}

/// A storage operation or application acknowledgement was interrupted.
#[derive(Debug)]
pub(crate) struct Interrupted;

/// A report is durable only once every write it covers succeeds.
pub(super) async fn observe(
    round: Option<Round>,
    (first, name): (Handle<()>, &'static str),
    second: Option<(Handle<()>, &'static str)>,
) -> Result<(), Interrupted> {
    let first = wait(first, round, name);
    let Some((second, name)) = second else {
        return first.await;
    };
    try_join!(first, wait(second, round, name))?;
    Ok(())
}

/// Defers application dispatch of finalized-archive writes until a sync
/// covering them completes.
///
/// Buffered archive writes are readable before they are durable, so every
/// write is tracked from the moment it is buffered until a sync covers it:
/// [`Self::defer`] holds a write while no started sync covers it,
/// [`Self::adopt`] moves the held writes into an in-flight batch when a
/// pooled sync starts, and [`Self::release`] (pooled) or [`Self::clear`]
/// (blocking) drops batches once they are durable. [`Self::barrier`] reports
/// the lowest tracked height, below which dispatch must stay.
#[derive(Default)]
pub(super) struct DispatchGate {
    /// Lowest deferred write no started sync covers.
    unsynced: Option<Height>,
    /// Lowest deferred write per in-flight pooled sync, keyed by start order.
    inflight: BTreeMap<u64, Height>,
    /// Sequence assigned to the next adopted batch. Monotonic across
    /// [`Self::clear`] so a stale completion can never release a batch
    /// adopted later.
    next_seq: u64,
}

impl DispatchGate {
    /// Defers dispatch at or above `height` until a sync covering this write
    /// completes.
    pub(super) fn defer(&mut self, height: Height) {
        self.unsynced = Some(self.unsynced.map_or(height, |lowest| lowest.min(height)));
    }

    /// Adopts every deferred write no sync covers into a new in-flight batch,
    /// returning the sequence its sync must [`Self::release`]. Returns `None`
    /// if every deferred write is already covered: no sync needs to start.
    pub(super) fn adopt(&mut self) -> Option<u64> {
        let lowest = self.unsynced.take()?;
        let seq = self.next_seq;
        self.next_seq += 1;
        self.inflight.insert(seq, lowest);
        Some(seq)
    }

    /// Releases every batch covered by the completed pooled sync `seq`. A
    /// sync makes durable every write accepted before it started, so all
    /// batches with an equal or lower sequence are released, regardless of
    /// the order in which pooled syncs complete.
    pub(super) fn release(&mut self, seq: u64) {
        self.inflight = self.inflight.split_off(&(seq + 1));
    }

    /// Releases everything. A blocking sync waits on (and covers) every
    /// previously accepted write, including writes adopted by in-flight
    /// pooled syncs and writes no sync has adopted yet.
    pub(super) fn clear(&mut self) {
        self.unsynced = None;
        self.inflight.clear();
    }

    /// Returns whether a deferred write still needs a sync to start.
    pub(super) const fn has_unsynced(&self) -> bool {
        self.unsynced.is_some()
    }

    /// Lowest height whose write may not be durable yet. Dispatch must not
    /// send blocks at or above it.
    pub(super) fn barrier(&self) -> Option<Height> {
        self.inflight.values().copied().chain(self.unsynced).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Error, Runner as _, deterministic};

    #[test]
    fn test_durable_resolves_true_on_success() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            assert!(Handle::ready(Ok(())).durable(Round::zero(), "test").await);
        });
    }

    #[test]
    fn test_durable_reports_shutdown_as_not_durable() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            assert!(
                !Handle::ready(Err(Error::Closed))
                    .durable(Round::zero(), "test")
                    .await
            );
            assert!(
                !Handle::ready(Err(Error::Aborted))
                    .durable(Round::zero(), "test")
                    .await
            );
        });
    }

    #[test]
    #[should_panic(expected = "failed to sync test")]
    fn test_durable_panics_on_sync_failure() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let failure = Handle::<()>::ready(Err(Error::WriteFailed));
            let _ = failure.durable(Round::zero(), "test").await;
        });
    }

    #[test]
    fn test_gate_defer_keeps_lowest_write() {
        let mut gate = DispatchGate::default();
        assert_eq!(gate.barrier(), None);
        gate.defer(Height::new(5));
        gate.defer(Height::new(3));
        gate.defer(Height::new(7));
        assert_eq!(gate.barrier(), Some(Height::new(3)));
    }

    #[test]
    fn test_gate_adopt_moves_writes_to_one_batch() {
        let mut gate = DispatchGate::default();
        assert_eq!(gate.adopt(), None);
        gate.defer(Height::new(5));
        let seq = gate.adopt().expect("deferred write must adopt");
        assert_eq!(gate.barrier(), Some(Height::new(5)));
        assert_eq!(gate.adopt(), None);
        gate.release(seq);
        assert_eq!(gate.barrier(), None);
    }

    #[test]
    fn test_gate_release_covers_earlier_batches_only() {
        let mut gate = DispatchGate::default();
        gate.defer(Height::new(5));
        let first = gate.adopt().expect("first batch");
        gate.defer(Height::new(8));
        let second = gate.adopt().expect("second batch");

        // A completed sync covers every earlier batch, so releasing the
        // second releases both, while releasing only the first must keep
        // the second's write gated.
        let mut out_of_order = DispatchGate::default();
        out_of_order.defer(Height::new(5));
        out_of_order.adopt().expect("first batch");
        out_of_order.defer(Height::new(8));
        let newest = out_of_order.adopt().expect("second batch");
        out_of_order.release(newest);
        assert_eq!(out_of_order.barrier(), None);

        gate.release(first);
        assert_eq!(gate.barrier(), Some(Height::new(8)));
        gate.release(second);
        assert_eq!(gate.barrier(), None);
    }

    #[test]
    fn test_gate_clear_is_not_release_for_later_batches() {
        let mut gate = DispatchGate::default();
        gate.defer(Height::new(5));
        let stale = gate.adopt().expect("first batch");
        gate.defer(Height::new(3));
        gate.clear();
        assert_eq!(gate.barrier(), None);

        // A batch adopted after the clear must not be released by a stale
        // completion from before it.
        gate.defer(Height::new(9));
        gate.adopt().expect("post-clear batch");
        gate.release(stale);
        assert_eq!(gate.barrier(), Some(Height::new(9)));
    }
}
