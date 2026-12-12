//! Bounded fan-out for public requests that outlive their mailbox slot.

use super::super::input::Reply;
use crate::multimmit::marshal::Error;
use std::collections::BTreeMap;

/// Each class has its own allowance, so a stalled lookup cannot consume a producer's slot.
/// Keep one reply per distinct target and another mailbox of duplicates across all targets.
pub(super) struct Waiters<K, T> {
    by_key: BTreeMap<K, Vec<Reply<T>>>,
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

    pub(super) fn can_park(&self, key: &K) -> bool {
        if self.by_key.contains_key(key) {
            self.replies - self.by_key.len() < self.limit
        } else {
            self.by_key.len() < self.limit
        }
    }

    pub(super) fn park(&mut self, key: K, reply: Reply<T>) -> bool {
        if !self.can_park(&key) {
            let _ = reply.send(Err(Error::Busy));
            return false;
        }
        self.by_key.entry(key).or_default().push(reply);
        self.replies += 1;
        true
    }

    pub(super) fn remove(&mut self, key: &K) -> Vec<Reply<T>> {
        let replies = self.by_key.remove(key).unwrap_or_default();
        self.replies -= replies.len();
        replies
    }

    pub(super) fn sweep(&mut self) {
        self.by_key.retain(|_, replies| {
            let before = replies.len();
            replies.retain(|reply| !reply.is_closed());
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
            for reply in replies.drain(..) {
                let _ = reply.send(Err(Error::Rejected(reason)));
            }
            false
        });
    }
}
