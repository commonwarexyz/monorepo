//! Observe sync results and track the boundary proven durable.

use commonware_runtime::{Error, Handle, SyncCompletion, poll_once};
use futures::FutureExt as _;
use std::{
    future::{Future, poll_fn},
    task::Poll,
};

/// Require every write for success. A ready failure takes precedence over shutdown.
pub(crate) async fn join_syncs<F>(mut syncs: impl AsMut<[F]>) -> Result<(), Error>
where
    F: Future<Output = Result<(), Error>> + Unpin,
{
    // A caller may get just one poll before shutdown. Visit each unfinished
    // write directly so a yielding writer cannot hide a later failure.
    //
    //                    done         i
    //                      |          |
    //     [ completed      | pending  | unchecked ]
    let syncs = syncs.as_mut();
    let mut done = 0;
    let result = poll_fn(|cx| {
        let start = done;
        for i in start..syncs.len() {
            if let Poll::Ready(result) = syncs[i].poll_unpin(cx) {
                syncs.swap(done, i);
                done += 1;
                result?;
            }
        }
        if done == syncs.len() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await;

    // Shutdown may be the caller's last observation. Check each unfinished write
    // once for an already available failure without waiting for a stalled worker.
    if matches!(result, Err(Error::Closed | Error::Aborted)) {
        for sync in &mut syncs[done..] {
            if let Some(Err(error)) = poll_once(sync)
                && !matches!(error, Error::Closed | Error::Aborted)
            {
                return Err(error);
            }
        }
    }
    result
}

/// Give each caller an independent view of the submitted writes.
///
/// Share individual results only. A boundary check can observe a stopped
/// writer before another writer fails.
pub(super) fn sync_handle(writes: impl Iterator<Item = SyncCompletion>) -> Handle<()> {
    Handle::from_future(join_syncs(writes.collect::<Vec<_>>()))
}

/// The boundary below which every item is known durable.
pub(crate) struct Barrier<const N: usize> {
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
            .all(|write| matches!(write.peek(), Some(Ok(()))))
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{mocks::with_last_budget_unit, reschedule};
    use commonware_utils::channel::oneshot;

    #[rstest::rstest]
    fn final_check_reaches_a_ready_failure(#[values(false, true)] parked: bool) {
        // Each successful observer yields once before reporting its result.
        let (mut senders, writes): (Vec<_>, Vec<_>) = (0..64)
            .map(|_| {
                let (tx, rx) = oneshot::channel();
                let write = Handle::from_future(async move {
                    rx.await.unwrap()?;
                    reschedule().await;
                    Ok(())
                });
                (tx, write)
            })
            .unzip();
        let mut completion = std::pin::pin!(join_syncs(writes));
        if parked {
            assert!(completion.as_mut().now_or_never().is_none());
        }

        // A caller shutting down can check the group just once.
        let failed = senders.pop().unwrap();
        for tx in senders {
            tx.send(Ok(())).unwrap();
        }
        failed.send(Err(Error::WriteFailed)).unwrap();
        assert!(matches!(
            poll_once(completion),
            Some(Err(Error::WriteFailed))
        ));
    }

    #[test]
    fn record_preserves_a_ready_proof_after_cooperative_yield() {
        // Only the first boundary is durable.
        let mut barrier = Barrier::new(0);
        barrier.record_writes(4, [Some(Handle::ready(Ok(())).share_sync())]);

        // Spend the last permit just before replacing the proof.
        with_last_budget_unit(async {
            Handle::ready(Ok(())).await.unwrap();
            barrier.record_writes(7, [Some(Handle::ready(Err(Error::Closed)).share_sync())]);
        });
        assert_eq!(barrier.boundary(), 4);
    }
}
