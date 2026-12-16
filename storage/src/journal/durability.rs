//! Observe sync results and track the boundary proven durable.

use crate::SyncCompletion;
use commonware_runtime::{Error, poll_once};
use commonware_utils::futures::try_join_all;
use futures::future::{FusedFuture, try_join};

/// Require every write for success. A ready failure takes precedence over shutdown.
pub(crate) async fn join_syncs<F>(mut syncs: impl AsMut<[F]>) -> Result<(), Error>
where
    F: FusedFuture<Output = Result<(), Error>> + Unpin,
{
    // Borrow the observers so a short-circuiting join leaves the others available.
    // One section or an index/value pair needs no extra allocation.
    let syncs = syncs.as_mut();
    let result = match syncs {
        [] => return Ok(()),
        [one] => return one.await,
        [a, b] => try_join(a, b).await.map(|_| ()),
        _ => try_join_all(syncs.iter_mut()).await.map(drop),
    };

    // Shutdown may be the caller's last observation. Check each unfinished write
    // once for an already available failure without waiting for a stalled worker.
    if matches!(result, Err(Error::Closed | Error::Aborted)) {
        for sync in syncs {
            if !sync.is_terminated()
                && let Some(Err(error)) = poll_once(sync)
                && !matches!(error, Error::Closed | Error::Aborted)
            {
                return Err(error);
            }
        }
    }
    result
}

/// The boundary below which every item is known durable.
pub(crate) struct Barrier<const N: usize = 1> {
    /// The highest boundary known to be durable.
    boundary: u64,

    /// The boundary of the last flush and one receipt for each writer with work.
    pending: Option<(u64, [Option<SyncCompletion>; N])>,
}

impl<const N: usize> Barrier<N> {
    /// Create a tracker starting at `boundary`.
    pub(crate) const fn new(boundary: u64) -> Self {
        Self {
            boundary,
            pending: None,
        }
    }

    /// The highest proven boundary, observing the pending sync completion if any.
    pub(crate) fn boundary(&mut self) -> u64 {
        self.observe();
        self.boundary
    }

    /// Observe the outcome of the last started sync without blocking.
    fn observe(&mut self) {
        let Some((boundary, writes)) = &self.pending else {
            return;
        };

        // Only success retires the receipts. The owner can still need to distinguish a stopped
        // writer from a failed sibling, even after another observer has checked this proof.
        if writes
            .iter()
            .flatten()
            .all(|write| matches!(poll_once(write.clone()), Some(Ok(()))))
        {
            self.boundary = self.boundary.max(*boundary);
            self.pending = None;
        }
    }

    /// A later append needs the same writers. A repeated request can reuse their receipts.
    pub(super) fn pending_before(&mut self, boundary: u64) -> bool {
        self.observe();
        self.pending
            .as_ref()
            .is_some_and(|(end, _)| *end < boundary)
    }

    /// The individual writes still needed to prove this boundary.
    pub(super) fn writes(&self) -> impl Iterator<Item = SyncCompletion> + '_ {
        self.pending
            .iter()
            .flat_map(|(_, writes)| writes.iter().flatten().cloned())
    }

    /// Whether no receipt remains to be observed.
    ///
    /// Call [Self::boundary] first to observe a completion that already resolved.
    pub(crate) const fn settled(&self) -> bool {
        self.pending.is_none()
    }

    /// Record that everything below `boundary` was proven durable.
    pub(crate) fn mark_durable(&mut self, boundary: u64) {
        self.boundary = self.boundary.max(boundary);
        if matches!(self.pending, Some((pending, _)) if pending <= boundary) {
            self.pending = None;
        }
    }

    /// Bind a single boundary to all the writers that flushed it.
    pub(super) fn record_writes(&mut self, boundary: u64, writes: [Option<SyncCompletion>; N]) {
        self.observe();
        self.pending = Some((boundary, writes));
    }
}

impl Barrier {
    /// Preserve a completed prior proof before replacing its observer.
    pub(crate) fn record(&mut self, boundary: u64, completion: SyncCompletion) {
        self.record_writes(boundary, [Some(completion)]);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use commonware_runtime::{Handle, mocks::with_last_budget_unit};
    use futures::FutureExt as _;

    #[test]
    fn record_preserves_a_ready_proof_after_cooperative_yield() {
        // Only the first boundary is durable.
        let mut barrier = Barrier::new(0);
        barrier.record(4, Handle::ready(Ok(())).boxed().shared());

        // Spend the last permit just before replacing the proof.
        with_last_budget_unit(async {
            Handle::ready(Ok(())).await.unwrap();
            barrier.record(7, Handle::ready(Err(Error::Closed)).boxed().shared());
        });
        assert_eq!(barrier.boundary(), 4);
    }
}
