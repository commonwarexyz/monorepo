//! Admission and batching policy for the verifier. Jobs count against the
//! voter's bound from admission through completion, including time in a queue.
//! Small structural checks complete inline and consume no asynchronous capacity.

use super::{mailbox::Message, verify::structural_da_votes};
use crate::multimmit::{scheme::Scheme, types::Artifact};
use commonware_cryptography::Digest;
use std::{collections::VecDeque, num::NonZeroUsize};

/// Target for a coalesced batch. A single larger job travels intact.
const BATCH_ITEMS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Lane {
    Vote,
    Bulk,
}

pub(super) enum Dispatch<S: Scheme, D: Digest> {
    Inline(Message<S, D>),
    Immediate(Message<S, D>),
    Queued,
}

/// One FIFO of whole jobs. The item count controls coalescing, while the
/// number of running batches limits concurrency on the corresponding pool.
struct Queue<S: Scheme, D: Digest> {
    pending: VecDeque<Message<S, D>>,
    items: usize,
    running: usize,
}

impl<S: Scheme, D: Digest> Queue<S, D> {
    const fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            items: 0,
            running: 0,
        }
    }

    fn push(&mut self, entry: Message<S, D>) {
        self.items += entry.job.items().len();
        self.pending.push_back(entry);
    }

    /// Start immediately up to the normal concurrency limit. When the
    /// backlog reaches the threshold, allow up to twice as many batches.
    fn take(&mut self, concurrency: usize, threshold: usize) -> Option<Vec<Message<S, D>>> {
        let limit = if self.items >= threshold {
            2 * concurrency
        } else {
            concurrency
        };
        if self.running >= limit || self.pending.is_empty() {
            return None;
        }

        let mut items = 0;
        let mut batch = Vec::new();
        while let Some(next) = self.pending.front() {
            let count = next.job.items().len();
            if !batch.is_empty() && items + count > BATCH_ITEMS {
                break;
            }
            items += count;
            batch.push(self.pending.pop_front().expect("front exists"));
        }
        self.items -= items;
        self.running += 1;
        Some(batch)
    }
}

pub(super) struct Scheduler<S: Scheme, D: Digest> {
    limit: NonZeroUsize,
    active: usize,
    votes: Queue<S, D>,
    bulk: Queue<S, D>,
}

impl<S: Scheme, D: Digest> Scheduler<S, D> {
    pub(super) const fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            active: 0,
            votes: Queue::new(),
            bulk: Queue::new(),
        }
    }

    pub(super) const fn has_capacity(&self) -> bool {
        self.active < self.limit.get()
    }

    /// Proposals, certificates and mixed critical jobs bypass both queues.
    /// Only pure view messages may share a critical verification batch.
    pub(super) fn admit(&mut self, entry: Message<S, D>) -> Option<Dispatch<S, D>> {
        if !self.has_capacity() {
            return None;
        }
        // The conflict scan compares every pair of votes, so leave larger jobs to a worker.
        if entry.job.items().len() <= BATCH_ITEMS && structural_da_votes(&entry.job) {
            return Some(Dispatch::Inline(entry));
        }

        self.active += 1;
        if !entry.job.view_critical() {
            self.bulk.push(entry);
        } else if entry.job.items().iter().all(|item| {
            matches!(
                item.artifact(),
                Artifact::Vote(_) | Artifact::NoVote(_) | Artifact::Nullify(_)
            )
        }) {
            self.votes.push(entry);
        } else {
            return Some(Dispatch::Immediate(entry));
        }
        Some(Dispatch::Queued)
    }

    /// Dispatch votes before bulk traffic. Votes may start a second batch
    /// at half a batch of backlog, while bulk needs a full batch.
    pub(super) fn next_batch(&mut self) -> Option<(Lane, Vec<Message<S, D>>)> {
        if let Some(batch) = self.votes.take(1, BATCH_ITEMS / 2) {
            return Some((Lane::Vote, batch));
        }
        self.bulk
            .take(2, BATCH_ITEMS)
            .map(|batch| (Lane::Bulk, batch))
    }

    /// Release every job in a completion, but only one batch slot. Immediate
    /// jobs count against the global bound without occupying a queue slot.
    pub(super) fn complete(&mut self, lane: Option<Lane>, jobs: usize) {
        self.active -= jobs;
        match lane {
            Some(Lane::Vote) => self.votes.running -= 1,
            Some(Lane::Bulk) => self.bulk.running -= 1,
            None => debug_assert_eq!(jobs, 1),
        }
    }
}
