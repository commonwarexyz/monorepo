//! Observe sync results and track the boundary proven durable.

use crate::SyncCompletion;
use commonware_runtime::{Error, poll_once};
use commonware_utils::futures::try_join_all;
use futures::{
    FutureExt as _,
    future::{FusedFuture, try_join},
};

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
pub(crate) struct Barrier {
    /// The highest boundary known to be durable.
    boundary: u64,

    /// The boundary captured by the last sync, and its completion.
    pending: Option<(u64, SyncCompletion)>,
}

impl Barrier {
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
        let Some((boundary, completion)) = &mut self.pending else {
            return;
        };
        let Some(result) = completion.now_or_never() else {
            return;
        };
        if result.is_ok() {
            self.boundary = self.boundary.max(*boundary);
        }

        // The layer that started a failed sync owns surfacing the failure. A failed observation
        // cannot advance this proof, so retaining it here would add no information.
        self.pending = None;
    }

    /// Whether no recorded sync remains unobserved.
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

    /// Track a sync started at `boundary` without observing its completion.
    pub(crate) fn record(&mut self, boundary: u64, completion: SyncCompletion) {
        // Preserve a completed prior proof before replacing its observer.
        self.observe();
        self.pending = Some((boundary, completion));
    }
}
