//! Marshal defers block delivery until both finalized stores report durability.
//!
//! Each sync covers earlier writes, even if the caller dropped their handles. A [`Handle`] observes
//! the result of work already submitted. An interrupted sync leaves delivery blocked. A storage
//! failure is fatal because consensus cannot treat lost local state as a rejection.
//!
//! Every other storage call follows the same rule through [`settle`].

use crate::types::{Height, Round};
use commonware_macros::select;
use commonware_runtime::{Handle, poll_once};
use commonware_storage::settle::{Shutdown, settle};
use futures::{
    FutureExt as _,
    future::{BoxFuture, join_all},
    stream::FuturesUnordered,
};
use std::{
    collections::BTreeMap,
    fmt::{self, Debug, Formatter},
    future::Future,
};
use tracing::{Instrument as _, info_span};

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
        wait(self, Some(round), name)
    }
}

/// A floor or repair can flush several rounds together. Only a sync triggered
/// by a particular round carries it in the diagnostic.
pub(super) fn wait(
    handle: Handle<()>,
    round: Option<Round>,
    name: &'static str,
) -> impl Future<Output = bool> + Send + Unpin {
    let span = info_span!(
        "marshal.durable",
        round = round.map(tracing::field::display),
        name
    );
    handle
        .map(move |result| {
            match round {
                Some(round) => settle(result, format_args!("failed to sync {name} at {round}")),
                None => settle(result, format_args!("{name} sync must succeed")),
            }
            .is_ok()
        })
        .instrument(span)
}

/// A successful finalized sync returns the sequence it covers. Cache writes release no deliveries.
pub(super) type SyncPool = FuturesUnordered<BoxFuture<'static, Result<Option<u64>, Interrupted>>>;

/// The runtime interrupted a storage call or a sync, so the actor must stop without acting on
/// it. If one worker stops, its paired write can still report a storage failure.
#[derive(Default)]
pub(super) struct Interrupted(Option<BoxFuture<'static, bool>>);

impl Interrupted {
    /// An interruption that left `sync` in flight. The sync can still report a storage failure.
    pub(super) fn paired(sync: Handle<()>, round: Option<Round>, name: &'static str) -> Self {
        Self(Some(wait(sync, round, name).boxed()))
    }
}

impl Debug for Interrupted {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Interrupted")
    }
}

impl From<Shutdown> for Interrupted {
    fn from(_: Shutdown) -> Self {
        Self::default()
    }
}

/// Check outstanding reports after the actor drops its stores.
pub(super) async fn finish_syncs(result: Result<(), Interrupted>, syncs: SyncPool) {
    // The stream can yield with ready entries still queued. Check each observer directly.
    let mut companions = Vec::new();
    for observer in syncs {
        if let Some(Err(stopped)) = poll_once(observer) {
            companions.extend(stopped.0);
        }
    }

    // After an interruption, wait for paired writes together so a slow write cannot hide
    // another pair's failure. On normal shutdown, check only ready results.
    if let Err(stopped) = result {
        companions.extend(stopped.0);
        join_all(companions).await;
    } else {
        for companion in companions {
            let _ = poll_once(companion);
        }
    }
}

/// Wait for one report or flush. Return on the first interruption so the actor can drop the
/// stores and check other reports before waiting for the rest of this pair.
pub(super) async fn observe(
    round: Option<Round>,
    (first, name): (Handle<()>, &'static str),
    second: Option<(Handle<()>, &'static str)>,
) -> Result<(), Interrupted> {
    // A pair succeeds only after both writes.
    let mut first = wait(first, round, name);
    let last = if let Some((second, other_name)) = second {
        let mut second = wait(second, round, other_name);
        let (durable, remaining) = select! {
            done = &mut first => (done, second),
            done = &mut second => (done, first),
        };
        if !durable {
            return Err(Interrupted(Some(remaining.boxed())));
        }
        remaining
    } else {
        first
    };

    // A single write or the last write of a pair settles the report.
    last.await.then_some(()).ok_or(Interrupted(None))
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

    /// Lowest height whose write may not be durable yet. Dispatch must not
    /// send blocks at or above it.
    pub(super) fn barrier(&self) -> Option<Height> {
        self.inflight.values().copied().chain(self.unsynced).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Error, Runner as _, deterministic, mocks::with_last_budget_unit};
    use futures::{TryFutureExt as _, future::try_join};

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

    /// The index can spend the last unit before the failed value write is polled.
    #[test]
    #[should_panic(expected = "failed to sync notarization")]
    fn interrupted_floor_observes_both_ready_writes() {
        with_last_budget_unit(async {
            // The archive receipt joins the index and value completions in that order.
            let index = Handle::ready(Ok(()));
            let values = Handle::<()>::ready(Err(Error::WriteFailed));
            let receipt = Handle::from_future(try_join(index, values).map_ok(drop));
            let syncs = SyncPool::new();
            syncs.push(
                observe(Some(Round::zero()), (receipt, "notarization"), None)
                    .map_ok(|()| None)
                    .boxed(),
            );

            // A floor interruption leaves this report for the actor's final check.
            finish_syncs(Err(Interrupted(None)), syncs).await;
        });
    }

    #[test]
    #[should_panic(expected = "failed to sync finalizations")]
    fn shutdown_observes_failure_paired_with_stopped_worker() {
        with_last_budget_unit(async {
            // The first receipt ends the report before it polls the second.
            let blocks = Handle::ready(Err(Error::Closed));
            let proofs = Handle::ready(Err(Error::WriteFailed));
            let syncs = SyncPool::new();
            syncs.push(
                observe(
                    Some(Round::zero()),
                    (blocks, "finalized blocks"),
                    Some((proofs, "finalizations")),
                )
                .map_ok(|()| None)
                .boxed(),
            );

            // A simultaneous runtime stop leaves both receipts in the pool.
            finish_syncs(Ok(()), syncs).await;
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
