//! Park old exchanges and retire their journals.
//!
//! Drive the [Horizon] from the authenticated schedule for one namespace.
//! Once a parked task returns, reopen its journal and use [Recovery] with the
//! same node-wide [Budget] as the live exchanges. Retry holes against reachable
//! replicas. If a proof never formed, retain the original signers and inputs.
//!
//! On restart, check [Retirements::marked] before opening a journal. Without
//! a marker, reconcile both stores. With a marker, the archive is authoritative.
//! Retry [Retirements::cleanup] until it succeeds. Keep the archive immutable
//! and reachable after cleanup, including after [can_erase] permits key release.

use super::{
    budget::Budget,
    driver::{Archive, CoverageError, checked, verify_range},
    scheme::Scheme,
    types::Certificate,
};
use crate::types::{Epoch, EpochDelta, Height};
use commonware_cryptography::{Digest, sha256};
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Error as RuntimeError, utils::reschedule};
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::{channel::watch, iter::NonEmpty, sequence::U64};
use rand_core::CryptoRng;
use std::{future::Future, num::NonZeroUsize, ops::RangeInclusive};
use thiserror::Error;

/// Run the current exchange and at most the preceding `depth` epochs.
pub struct Horizon {
    current: watch::Sender<Epoch>,
    depth: EpochDelta,
}

impl Horizon {
    /// Use the latest authenticated epoch, including on restart.
    pub fn new(current: Epoch, depth: EpochDelta) -> Self {
        Self {
            current: watch::channel(current).0,
            depth,
        }
    }

    /// Move the connectivity horizon forward. Ignore delayed updates.
    pub fn advance(&self, current: Epoch) {
        self.current.send_if_modified(|old| {
            if current <= *old {
                return false;
            }
            *old = current;
            true
        });
    }

    /// Wait until the assigned epoch starts. Run one owned exchange until
    /// it finishes or ages out. Return `None` on parking. Await cancellation
    /// before reopening the journal. Recreate the history from disk even if
    /// cancellation interrupted a sync.
    pub async fn run<F: Future>(&self, epoch: Epoch, exchange: F) -> Option<F::Output> {
        let mut updates = self.current.subscribe();
        let current = *updates
            .wait_for(|now| *now >= epoch)
            .await
            .expect("horizon owns watch sender");
        if epoch < current.saturating_sub(self.depth) {
            return None;
        }
        select! {
            _ = updates.wait_for(|now| epoch < now.saturating_sub(self.depth)) => None,
            result = exchange => Some(result),
        }
    }
}

/// The one inclusive range assigned to an epoch in a signing namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// Digest of the authenticated signing namespace.
    pub namespace: sha256::Digest,
    /// Epoch from the authenticated schedule.
    pub epoch: Epoch,
    /// Every height that requires its own certificate.
    pub heights: RangeInclusive<Height>,
}

/// Historical verification and request limits for a parked exchange.
pub struct Recovery<'a, S, P> {
    /// Original namespace and committee verifier. No signing material is needed.
    pub verifier: &'a S,
    /// Strategy for certificate verification.
    pub strategy: &'a P,
    /// Maximum number of journal proofs to copy per durable write.
    pub batch_size: NonZeroUsize,
    /// Share this with every other exchange and parked recovery on the node.
    pub budget: &'a Budget,
}

/// A durable source failed or disagreed with another source.
#[derive(Debug, Error)]
pub enum RecoveryError<J, A> {
    /// A journal entry could not be read or verified.
    #[error("journal: {0}")]
    Journal(#[source] CoverageError<J>),
    /// An archive entry could not be read or verified.
    #[error("archive: {0}")]
    Archive(#[source] CoverageError<A>),
    /// The archive could not commit a batch starting at this height.
    #[error("failed to commit archive batch starting at {0}: {1}")]
    Commit(Height, #[source] A),
    /// Both stores certify different digests for one position.
    #[error("conflicting certificates at {0}")]
    Diverged(Height),
}

impl<S, P: Strategy> Recovery<'_, S, P> {
    /// Reconcile a sealed journal and archive, then fetch missing proofs from
    /// the caller's historical transport. Omit the journal when the exchange
    /// wrote directly to the archive. Route by namespace before decoding.
    /// Apply peer quotas and rotate sources across attempts. Keep a bounded
    /// inbox keyed by namespace, epoch and height so a late proof can satisfy
    /// the next attempt after the fetch future is dropped. A timeout, invalid
    /// reply or absent proof leaves a gap. Return the first gap after copying
    /// all available proofs, including suffixes. Reopen on error or interruption.
    pub async fn recover<D, J, A, F>(
        &self,
        context: &mut (impl Clock + CryptoRng),
        assignment: &Assignment,
        journal: Option<&J>,
        mut archive: A,
        mut fetch: impl FnMut(sha256::Digest, Epoch, Height) -> F + Send,
    ) -> Result<(A, Option<Height>), RecoveryError<J::Error, A::Error>>
    where
        D: Digest,
        S: Scheme<D>,
        J: Archive<S, D>,
        A: Archive<S, D>,
        F: Future<Output = Option<Certificate<S, D>>> + Send,
    {
        let Assignment {
            epoch, ref heights, ..
        } = *assignment;
        if heights.is_empty() {
            return Err(RecoveryError::Archive(CoverageError::Empty));
        }
        let journal = journal.map(Archive::reader);
        let reader = archive.reader();
        let mut lane = self.budget.lane();
        let mut missing = None;
        let mut batch = Vec::new();
        let flush = async |archive: A, batch: &mut Vec<Certificate<S, D>>| {
            let Some(first) = batch.first() else {
                return Ok(archive);
            };
            let start = first.item.height;
            archive
                .commit(std::mem::take(batch))
                .await
                .map_err(|err| RecoveryError::Commit(start, err))
        };
        for index in heights.start().get()..=heights.end().get() {
            reschedule().await;
            let height = Height::new(index);
            let local = if let Some(journal) = &journal {
                checked(
                    context,
                    journal,
                    epoch,
                    height,
                    self.verifier,
                    self.strategy,
                )
                .await
                .map_err(RecoveryError::Journal)?
            } else {
                None
            };
            if let Some(stored) = checked(
                context,
                &reader,
                epoch,
                height,
                self.verifier,
                self.strategy,
            )
            .await
            .map_err(RecoveryError::Archive)?
            {
                if local.is_some_and(|proof| proof.item.digest != stored.item.digest) {
                    return Err(RecoveryError::Diverged(height));
                }
                continue;
            }
            if let Some(proof) = local {
                batch.push(proof);
                if batch.len() < self.batch_size.get() {
                    continue;
                }
            } else {
                let timeout = self.budget.timeout;
                archive = flush(archive, &mut batch).await?;
                let permit = lane.wait(context).await;
                let reply = select! {
                    _ = context.sleep(timeout) => None,
                    reply = fetch(assignment.namespace, epoch, height) => reply,
                };
                drop(permit);
                let Some(proof) = reply.filter(|proof| {
                    proof.item.epoch == epoch
                        && proof.item.height == height
                        && proof.verify(context, self.verifier, self.strategy)
                }) else {
                    missing.get_or_insert(height);
                    continue;
                };
                batch.push(proof);
            }
            archive = flush(archive, &mut batch).await?;
        }
        archive = flush(archive, &mut batch).await?;
        Ok((archive, missing))
    }
}

/// A retirement attempt failed. Reopen the marker store before retrying.
#[derive(Debug, Error)]
pub enum RetirementError<E> {
    /// The durable application archive does not cover this assignment.
    #[error("archive: {0}")]
    Coverage(#[source] CoverageError<E>),
    /// No matching marker authorizes this operation.
    #[error("retirement marker mismatch for epoch {0}")]
    Mismatch(Epoch),
    /// The journal could not be removed.
    #[error("journal cleanup: {0}")]
    Cleanup(#[source] E),
    /// Could not persist retirement progress.
    #[error(transparent)]
    Metadata(#[from] metadata::Error),
}

// One full page fits in 4 KiB, including keys, version and checksum.
const EPOCHS_PER_PAGE: u64 = 128;
const FLOOR: U64 = U64::new(0);
type Page<E> = Metadata<E, U64, (u64, u64, bool)>;

impl Assignment {
    fn matches(&self, start: u64, end: u64) -> bool {
        !self.heights.is_empty()
            && start == self.heights.start().get()
            && end == self.heights.end().get()
    }
}

/// Durable exact markers and a discovery cursor for one immutable schedule.
pub struct Retirements<E: Context> {
    context: E,
    partition: String,
    namespace: sha256::Digest,
    floor: Metadata<E, U64, (u64, Option<u64>)>,
    page: Option<(u64, Page<E>)>,
}

impl<E: Context> Retirements<E> {
    /// Open one writer per namespace with consecutive assigned epochs.
    /// Supply the same first epoch at every restart.
    pub async fn open(
        context: E,
        partition: &str,
        namespace: sha256::Digest,
        first: Epoch,
    ) -> Result<Self, metadata::Error> {
        let partition = format!("{partition}-{namespace}");
        let mut floor = Metadata::init(
            context.child("floor"),
            metadata::Config {
                partition: format!("{partition}-floor"),
                codec_config: ((), ()),
            },
        )
        .await?;
        match floor.get(&FLOOR) {
            Some(&(start, _)) if start != first.get() => {
                return Err(metadata::Error::Corruption("different first epoch".into()));
            }
            None => {
                floor = floor
                    .put_sync(FLOOR, (first.get(), Some(first.get())))
                    .await?;
            }
            _ => {}
        }
        let mut store = Self {
            context,
            partition,
            namespace,
            floor,
            page: None,
        };
        if let Some(cursor) = store.oldest_unretired() {
            store = store.advance(cursor).await?;
        }
        Ok(store)
    }

    // A lookup must not create an empty page. A failed or cancelled open
    // drops the temporary blobs, including any copy under repair.
    async fn entry(&mut self, epoch: Epoch) -> Result<Option<(u64, u64, bool)>, metadata::Error> {
        let index = epoch.get() / EPOCHS_PER_PAGE;
        if let Some((cached, page)) = &self.page
            && *cached == index
        {
            return Ok(page.get(&U64::new(epoch.get())).copied());
        }
        let partition = format!("{}-{index}", self.partition);
        match self.context.scan(&partition).await {
            Err(RuntimeError::PartitionMissing(_)) => return Ok(None),
            Ok(names) if names.is_empty() => return Ok(None),
            Err(err) => return Err(err.into()),
            Ok(_) => {}
        }
        let page = self.open_page(partition).await?;
        let entry = page.get(&U64::new(epoch.get())).copied();
        self.page = Some((index, page));
        Ok(entry)
    }

    async fn open_page(&self, partition: String) -> Result<Page<E>, metadata::Error> {
        Metadata::init(
            self.context.child("page"),
            metadata::Config {
                partition,
                codec_config: ((), (), ()),
            },
        )
        .await
    }

    async fn record(
        mut self,
        epoch: Epoch,
        entry: (u64, u64, bool),
    ) -> Result<Self, metadata::Error> {
        let index = epoch.get() / EPOCHS_PER_PAGE;
        let page = match self.page.take() {
            Some((cached, page)) if cached == index => page,
            _ => {
                self.open_page(format!("{}-{index}", self.partition))
                    .await?
            }
        };
        let page = page.put_sync(U64::new(epoch.get()), entry).await?;
        self.page = Some((index, page));
        Ok(self)
    }

    // Checkpoint only after a whole page is complete. If a crash interrupts
    // the checkpoint, open scans the durable cleanup bits again.
    async fn advance(mut self, epoch: Epoch) -> Result<Self, metadata::Error> {
        let first = self.floor.get(&FLOOR).unwrap().0;
        let mut cursor = epoch.get();
        while matches!(self.entry(Epoch::new(cursor)).await?, Some((_, _, true))) {
            let Some(next) = cursor.checked_add(1) else {
                self.floor = self.floor.put_sync(FLOOR, (first, None)).await?;
                return Ok(self);
            };
            cursor = next;
            if cursor.is_multiple_of(EPOCHS_PER_PAGE) {
                self.floor = self.floor.put_sync(FLOOR, (first, Some(cursor))).await?;
            }
        }
        self.floor.put(FLOOR, (first, Some(cursor)));
        Ok(self)
    }

    /// First epoch whose cleanup is incomplete. Only exact markers authorize deletion.
    pub fn oldest_unretired(&self) -> Option<Epoch> {
        self.floor.get(&FLOOR).unwrap().1.map(Epoch::new)
    }

    /// Whether the exact range was durably archived, even if cleanup was interrupted.
    pub async fn marked(&mut self, assignment: &Assignment) -> Result<bool, metadata::Error> {
        if assignment.namespace != self.namespace
            || assignment.epoch.get() < self.floor.get(&FLOOR).unwrap().0
        {
            return Ok(false);
        }
        Ok(self
            .entry(assignment.epoch)
            .await?
            .is_some_and(|(start, end, _)| assignment.matches(start, end)))
    }

    /// Verify immutable archive coverage with the scheduled verifier before
    /// syncing a marker. Seal all writers and reconcile the journal first.
    pub async fn mark<S, D, A>(
        mut self,
        rng: &mut (impl CryptoRng + Send),
        assignment: &Assignment,
        archive: &A,
        verifier: &S,
        strategy: &impl Strategy,
    ) -> Result<Self, RetirementError<A::Error>>
    where
        S: Scheme<D>,
        D: Digest,
        A: Archive<S, D>,
    {
        if assignment.namespace != self.namespace
            || assignment.epoch.get() < self.floor.get(&FLOOR).unwrap().0
        {
            return Err(RetirementError::Mismatch(assignment.epoch));
        }
        if let Some((start, end, _)) = self.entry(assignment.epoch).await? {
            return if assignment.matches(start, end) {
                Ok(self)
            } else {
                Err(RetirementError::Mismatch(assignment.epoch))
            };
        }
        let heights = &assignment.heights;
        verify_range(
            rng,
            archive,
            assignment.epoch,
            heights.clone(),
            verifier,
            strategy,
        )
        .await
        .map_err(RetirementError::Coverage)?;
        Ok(self
            .record(
                assignment.epoch,
                (heights.start().get(), heights.end().get(), false),
            )
            .await?)
    }

    /// Recheck a marked archive immediately before key erasure. Use the
    /// original verifier and keep the archive immutable through erasure.
    pub async fn confirm<'a, S, D, A>(
        &mut self,
        rng: &mut (impl CryptoRng + Send),
        assignment: &'a Assignment,
        archive: &'a A,
        verifier: &S,
        strategy: &impl Strategy,
    ) -> Result<Coverage<'a>, RetirementError<A::Error>>
    where
        S: Scheme<D>,
        D: Digest,
        A: Archive<S, D>,
    {
        if !self.marked(assignment).await? {
            return Err(RetirementError::Mismatch(assignment.epoch));
        }
        verify_range(
            rng,
            archive,
            assignment.epoch,
            assignment.heights.clone(),
            verifier,
            strategy,
        )
        .await
        .map_err(RetirementError::Coverage)?;
        Ok(Coverage(assignment))
    }

    /// Remove only the marked epoch's journal. The caller must bind `remove`
    /// to this namespace and treat an already absent journal as success.
    /// A crash after deletion can repeat the call before the cursor advances.
    pub async fn cleanup<F, X>(
        mut self,
        assignment: &Assignment,
        remove: impl FnOnce(sha256::Digest, Epoch) -> F + Send,
    ) -> Result<Self, RetirementError<X>>
    where
        F: Future<Output = Result<(), X>> + Send,
    {
        if assignment.namespace != self.namespace {
            return Err(RetirementError::Mismatch(assignment.epoch));
        }
        let Some((start, end, done)) = self.entry(assignment.epoch).await? else {
            return Err(RetirementError::Mismatch(assignment.epoch));
        };
        if !assignment.matches(start, end) {
            return Err(RetirementError::Mismatch(assignment.epoch));
        }
        if done {
            return Ok(self);
        }
        remove(self.namespace, assignment.epoch)
            .await
            .map_err(RetirementError::Cleanup)?;
        self = self.record(assignment.epoch, (start, end, true)).await?;
        if self.oldest_unretired() == Some(assignment.epoch) {
            return Ok(self.advance(assignment.epoch).await?);
        }
        Ok(self)
    }
}

/// A fresh check of one immutable archive. Obtain it with [Retirements::confirm].
pub struct Coverage<'a>(&'a Assignment);

/// Match fresh checks to the complete, frozen inventory of signing ranges,
/// in schedule order. Check every dependency again after a crash. Reachability
/// is a separate requirement before disconnecting the committee.
pub fn can_erase<'a, I>(dependencies: NonEmpty<I>, checks: &[Coverage<'_>]) -> bool
where
    I: Iterator<Item = &'a Assignment>,
{
    dependencies
        .into_iter()
        .eq(checks.iter().map(|check| check.0))
}
