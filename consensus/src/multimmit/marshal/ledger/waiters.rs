//! Bounded waiter lists for public requests that stay pending after the owner takes them.

use super::super::input::Reply;
use crate::multimmit::marshal::Error;
use std::collections::BTreeMap;

struct Pending<T> {
    reply: Reply<T>,

    /// Whether the caller asked only for a local read. Leaving retention answers it with `None`.
    local_only: bool,
}

/// Replies waiting on keys, for one class of public request.
///
/// It holds at most `limit` distinct keys and at most `limit` further replies on keys it already
/// holds. Each class has its own instance, so a stalled class cannot take another's slots.
pub(super) struct Waiters<K, T> {
    by_key: BTreeMap<K, Vec<Pending<T>>>,
    replies: usize,
    limit: usize,
}

impl<K: Copy + Ord, T> Waiters<K, T> {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            by_key: BTreeMap::new(),
            replies: 0,
            limit,
        }
    }

    pub(super) fn counts(&self) -> (usize, usize) {
        (self.by_key.len(), self.replies)
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &K> {
        self.by_key.keys()
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.by_key.contains_key(key)
    }

    pub(super) fn can_park(&mut self, key: &K) -> bool {
        if self.fits(key) {
            return true;
        }

        // Cancellation does not wake the owner. Reclaim abandoned slots before refusing.
        self.sweep();
        self.fits(key)
    }

    fn fits(&self, key: &K) -> bool {
        if self.by_key.contains_key(key) {
            self.replies - self.by_key.len() < self.limit
        } else {
            self.by_key.len() < self.limit
        }
    }

    pub(super) fn park(&mut self, key: K, reply: Reply<T>) -> bool {
        self.insert(key, reply, false)
    }

    fn insert(&mut self, key: K, reply: Reply<T>, local_only: bool) -> bool {
        if !self.can_park(&key) {
            let _ = reply.send(Err(Error::Busy));
            return false;
        }
        self.by_key
            .entry(key)
            .or_default()
            .push(Pending { reply, local_only });
        self.replies += 1;
        true
    }

    pub(super) fn remove(&mut self, key: &K) -> impl Iterator<Item = Reply<T>> + use<K, T> {
        let replies = self.by_key.remove(key).unwrap_or_default();
        self.replies -= replies.len();
        replies.into_iter().map(|pending| pending.reply)
    }

    pub(super) fn sweep(&mut self) {
        self.by_key.retain(|_, replies| {
            let before = replies.len();
            replies.retain(|pending| !pending.reply.is_closed());
            self.replies -= before - replies.len();
            !replies.is_empty()
        });
    }

    pub(super) fn prune(&mut self, admits: impl Fn(K) -> bool, reason: &'static str) {
        self.by_key.retain(|key, replies| {
            if admits(*key) {
                return true;
            }
            self.replies -= replies.len();
            for Pending { reply, .. } in replies.drain(..) {
                let _ = reply.send(Err(Error::Rejected(reason)));
            }
            false
        });
    }
}

impl<K: Copy + Ord, T> Waiters<K, Option<T>> {
    pub(super) fn lookup(&mut self, key: K, reply: Reply<Option<T>>, fetch: bool) -> bool {
        self.insert(key, reply, !fetch)
    }

    /// Answers local-only lookups of keys `retained` rejects with `None`, and keeps fetches
    /// waiting for peers. A floor can drop a key's index entry while its local read is in flight.
    pub(super) fn finish_local_misses(&mut self, retained: impl Fn(K) -> bool) {
        self.by_key.retain(|key, replies| {
            if !retained(*key) {
                for pending in replies.extract_if(.., |pending| pending.local_only) {
                    self.replies -= 1;
                    let _ = pending.reply.send(Ok(None));
                }
            }
            !replies.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::channel::oneshot;

    #[test]
    fn rebase_answers_only_local_reads_on_a_shared_key() {
        deterministic::Runner::default().start(|_| async move {
            // A local read and a fetch wait on the same key.
            let mut waiters = Waiters::<u8, Option<u8>>::new(1);
            let (get, local) = oneshot::channel();
            let (fetch, remote) = oneshot::channel();
            assert!(waiters.lookup(1, get, false));
            assert!(waiters.lookup(1, fetch, true));

            // Leaving retention answers only the local read.
            waiters.finish_local_misses(|_| false);
            assert_eq!(local.await.unwrap().unwrap(), None);
            assert_eq!(waiters.counts(), (1, 1));

            // The fetch still receives the block from peers.
            for reply in waiters.remove(&1) {
                let _ = reply.send(Ok(Some(42)));
            }
            assert_eq!(remote.await.unwrap().unwrap(), Some(42));
            assert_eq!(waiters.counts(), (0, 0));
        });
    }
}
