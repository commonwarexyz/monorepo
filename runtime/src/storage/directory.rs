//! FIFO turns for directory work on the native storage backends.

use crate::{Error, Removal};
use commonware_utils::sync::{AsyncMutex, Mutex, OwnedAsyncMutexGuard};
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Weak},
    task::{Context, Poll, Waker},
};

/// One running or waiting operation keeps its partition's queue alive.
pub(super) type Turn = OwnedAsyncMutexGuard<Queue>;

type Entries = HashMap<Arc<str>, Weak<AsyncMutex<Queue>>>;

/// Each storage instance orders submissions under one short lock. No filesystem
/// work, result delivery or waiting for a turn takes place under that lock.
#[derive(Default)]
pub(super) struct Queues(Mutex<Entries>);

pub(super) struct Queue {
    partition: Arc<str>,
    owner: Arc<Queues>,
}

impl Drop for Queue {
    fn drop(&mut self) {
        let mut entries = self.owner.0.lock();
        // An operation may already have replaced this expired entry.
        if entries
            .get(&self.partition)
            .is_some_and(|q| q.strong_count() == 0)
        {
            entries.remove(&self.partition);
        }
    }
}

impl Queues {
    fn get(self: &Arc<Self>, entries: &mut Entries, partition: &str) -> Arc<AsyncMutex<Queue>> {
        if let Some(queue) = entries.get(partition).and_then(Weak::upgrade) {
            return queue;
        }
        let partition: Arc<str> = partition.into();
        let queue = Arc::new(AsyncMutex::new(Queue {
            partition: partition.clone(),
            owner: self.clone(),
        }));
        entries.insert(partition, Arc::downgrade(&queue));
        queue
    }

    /// Reserve a place in every distinct partition before returning. Poll
    /// acquisitions together so overlapping batches agree on their order.
    ///
    /// Run an uncontended submission immediately. Otherwise the backend must
    /// schedule the returned future independently of the caller. Dropping that
    /// future at shutdown releases every place, including pending acquisitions.
    pub(super) fn submit<R>(
        self: &Arc<Self>,
        partitions: &[impl AsRef<str>],
        after: Option<Removal>,
        run: R,
    ) -> Option<impl Future<Output = ()> + Send + 'static>
    where
        R: FnOnce(Vec<Turn>, Result<(), Error>) + Send + 'static,
    {
        let mut turns = Vec::with_capacity(partitions.len());
        let mut waiting = Vec::new();
        {
            let mut entries = self.0.lock();
            let mut context = Context::from_waker(Waker::noop());
            for partition in partitions {
                let queue = self.get(&mut entries, partition.as_ref());
                // Only a contended acquisition needs a pinned future.
                if let Ok(turn) = queue.clone().try_lock_owned() {
                    turns.push(turn);
                    continue;
                }

                // Join the FIFO on this poll even when the caller has
                // exhausted its Tokio task budget.
                let mut lock = Box::pin(tokio::task::unconstrained(queue.lock_owned()));
                match lock.as_mut().poll(&mut context) {
                    Poll::Ready(turn) => turns.push(turn),
                    Poll::Pending => waiting.push(lock),
                }
            }
        }

        if waiting.is_empty() && after.is_none() {
            run(turns, Ok(()));
            return None;
        }

        Some(async move {
            for acquire in waiting {
                turns.push(acquire.await);
            }
            let result = match after {
                Some(after) => after.await,
                None => Ok(()),
            };
            run(turns, result);
        })
    }

    /// Take a turn after all submissions currently in the registry.
    pub(super) async fn drain(&self) {
        let queues: Vec<_> = self.0.lock().values().filter_map(Weak::upgrade).collect();
        for queue in queues {
            drop(queue.lock().await);
        }
    }

    #[cfg(test)]
    pub(super) fn queue(self: &Arc<Self>, partition: &str) -> Arc<AsyncMutex<Queue>> {
        self.get(&mut self.0.lock(), partition)
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_contended_turns_without_budget() {
        let queues = Arc::new(Queues::default());
        let left = queues.queue("left");
        let right = queues.queue("right");
        let first = left.lock().await;
        let second = right.lock().await;
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::consume_budget().await;
        }

        let wait = queues
            .submit(&["left", "right"], None, |_, result| result.unwrap())
            .unwrap();

        // Both positions are already reserved, even though no waiter
        // has been scheduled. Neither lock needs a budget to finish.
        drop((first, second));
        assert!(left.try_lock().is_err());
        assert!(right.try_lock().is_err());
        assert!(futures::poll!(std::pin::pin!(wait)).is_ready());
        assert!(left.try_lock().is_ok());
        assert!(right.try_lock().is_ok());
    }

    #[test]
    fn test_retired_queue_keeps_replacement_entry() {
        let queues = Arc::new(Queues::default());
        // Keep the old destructor pending while its weak reference has expired.
        let old = Arc::try_unwrap(queues.queue("partition"))
            .ok()
            .unwrap()
            .into_inner();
        let replacement = queues.queue("partition");
        drop(old);
        assert!(Arc::ptr_eq(&queues.queue("partition"), &replacement));
        drop(replacement);
        assert!(queues.is_empty());
    }
}
