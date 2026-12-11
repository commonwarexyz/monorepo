//! Completion of the deletions that prunes submit for released storage.

use super::Error;
use commonware_runtime::{Error as RError, Removal, Storage};
use tracing::warn;

/// The latest deletion submitted for storage that prunes released. Storage runs each deletion only
/// once the one submitted before it has succeeded, so the latest also covers every earlier one.
pub(crate) struct Removals {
    /// Partition named when a deletion failure surfaces.
    partition: String,

    /// Completion of the latest submitted deletion, complete before any is submitted.
    latest: Removal,
}

impl Removals {
    /// Track deletions from `partition`, none submitted yet.
    pub(crate) fn new(partition: String) -> Self {
        Self {
            partition,
            latest: Removal::ready(Ok(())),
        }
    }

    /// Submit `removals` to `storage` behind the latest deletion and record their completion, so
    /// a failure stops the deletions of every later submission. Returns the failure of an earlier
    /// deletion that already finished instead.
    pub(crate) async fn submit(
        &mut self,
        storage: &impl Storage,
        removals: Vec<(String, Vec<u8>)>,
    ) -> Result<(), Error> {
        self.check()?;
        let after = (!self.settled()).then(|| self.latest.clone());
        self.latest = storage.start_remove_many(removals, after).await;
        Ok(())
    }

    /// Record the completion of a deletion submitted elsewhere that follows the latest one.
    pub(crate) fn set(&mut self, removal: Removal) {
        self.latest = removal;
    }

    /// A [Removal] that completes once every submitted deletion has.
    pub(crate) fn completion(&self) -> Removal {
        self.latest.clone()
    }

    /// Whether every submitted deletion has completed successfully. Never waits.
    pub(crate) fn settled(&self) -> bool {
        matches!(self.latest.peek(), Some(Ok(())))
    }

    /// Return the failure of a submitted deletion that already finished, without waiting.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match self.latest.peek() {
            Some(Err(err)) => Err(self.failed(err)),
            _ => Ok(()),
        }
    }

    /// Wait for every submitted deletion, surfacing its failure.
    pub(crate) async fn wait(&self) -> Result<(), Error> {
        self.latest.clone().await.map_err(|err| self.failed(err))
    }

    /// Log a failed deletion as it surfaces, since nothing observes the batch itself.
    fn failed(&self, err: RError) -> Error {
        warn!(partition = %self.partition, %err, "removal of pruned storage failed");
        Error::Removal(err)
    }
}
