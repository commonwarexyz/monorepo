//! In-flight requests and their reserved bytes. Demand stays with the order, floor,
//! placement hint, or waiting caller until the next turn has credit to issue it.

use crate::multimmit::{marshal::wire::Key, types::BlockRef};
use commonware_cryptography::Digest;
use std::{
    collections::{HashMap, HashSet},
    time::SystemTime,
};

/// Every request marshal made to peers and not yet settled.
pub(super) struct Requests<D: Digest> {
    /// Requests in flight, with the bytes each reserves and when the resolver was last asked.
    inflight: HashMap<Key<D>, (u64, SystemTime)>,
    /// Bytes reserved by requests in flight.
    bytes: u64,
    /// Heads of the block requests in flight, with how many requests name each.
    heads: HashMap<BlockRef<D>, u32>,
}

impl<D: Digest> Requests<D> {
    pub(super) fn new() -> Self {
        Self {
            inflight: HashMap::new(),
            bytes: 0,
            heads: HashMap::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.inflight.len()
    }

    /// Returns whether `key` is in flight.
    pub(super) fn in_flight(&self, key: &Key<D>) -> bool {
        self.inflight.contains_key(key)
    }

    /// Returns whether a block request with `head` is in flight.
    pub(super) fn requests_head(&self, head: &BlockRef<D>) -> bool {
        self.heads.contains_key(head)
    }

    /// Returns the first request in key order for a block outside the floor boundary.
    pub(super) fn outside_boundary(&self, wanted: impl Fn(BlockRef<D>) -> bool) -> Option<Key<D>> {
        self.inflight
            .keys()
            .filter(|key| matches!(key, Key::Blocks { head, .. } if !wanted(*head)))
            .min()
            .copied()
    }

    /// All live ranges for a head just supplied by another source. The hot path where
    /// the range has already settled needs only the head lookup.
    pub(super) fn ranges(&self, block: BlockRef<D>) -> Vec<Key<D>> {
        if !self.requests_head(&block) {
            return Vec::new();
        }
        let mut keys = self
            .inflight
            .keys()
            .filter(|key| matches!(key,Key::Blocks {head,..} if *head == block))
            .copied()
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }

    #[cfg(test)]
    /// Returns whether nothing is in flight.
    pub(super) fn idle(&self) -> bool {
        self.inflight.is_empty()
    }

    /// Returns the bytes reserved by requests in flight.
    pub(super) const fn bytes(&self) -> u64 {
        self.bytes
    }

    fn name(&mut self, key: &Key<D>) {
        if let Key::Blocks { head, .. } = key {
            *self.heads.entry(*head).or_default() += 1;
        }
    }

    fn unname(&mut self, key: &Key<D>) {
        if let Key::Blocks { head, .. } = key
            && let Some(count) = self.heads.get_mut(head)
        {
            *count -= 1;
            if *count == 0 {
                self.heads.remove(head);
            }
        }
    }

    /// Records `key` as in flight, reserving `reserve` bytes, asked at `now`.
    pub(super) fn issue(&mut self, key: Key<D>, reserve: u64, now: SystemTime) {
        self.name(&key);
        self.inflight.insert(key, (reserve, now));
        self.bytes += reserve;
    }

    /// Settles `key` in flight, returning whether it was.
    pub(super) fn settle(&mut self, key: &Key<D>) -> bool {
        let Some((reserve, _)) = self.inflight.remove(key) else {
            return false;
        };
        self.bytes -= reserve;
        self.unname(key);
        true
    }

    /// Retires block requests whose heads can no longer be stored, returning the
    /// in-flight keys to cancel at the resolver.
    pub(super) fn prune_blocks(&mut self, admits: impl Fn(BlockRef<D>) -> bool) -> HashSet<Key<D>> {
        let keep = |key: &Key<D>| !matches!(key, Key::Blocks { head, .. } if !admits(*head));
        let mut canceled = HashSet::new();
        self.inflight.retain(|key, (bytes, _)| {
            if keep(key) {
                return true;
            }
            self.bytes -= *bytes;
            canceled.insert(*key);
            false
        });
        self.heads.retain(|head, _| admits(*head));
        canceled
    }

    /// Returns the requests in flight since before `before`, in key order, marking them asked at
    /// `now`.
    pub(super) fn stale(&mut self, before: SystemTime, now: SystemTime) -> Vec<Key<D>> {
        let mut stale = Vec::new();
        for (key, (_, asked)) in &mut self.inflight {
            if *asked <= before {
                *asked = now;
                stale.push(*key);
            }
        }
        // The map's order is arbitrary; the resolver sees a deterministic one.
        stale.sort_unstable();
        stale
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{multimmit::types::ChainId, types::Height};
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as D};
    use core::num::NonZeroU16;
    use std::time::Duration;

    fn blocks(head: u64, len: u16) -> Key<D> {
        Key::Blocks {
            head: BlockRef::new(
                ChainId::new(0),
                Height::new(head),
                Sha256::hash(&[&head.to_be_bytes()]),
            ),
            len: NonZeroU16::new(len).unwrap(),
        }
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn each_range_returns_its_credit_once() {
        let mut requests = Requests::new();
        let (short, long) = (blocks(9, 1), blocks(9, 4));
        let Key::Blocks { head, .. } = short else {
            unreachable!()
        };
        requests.issue(short, 10, at(0));
        requests.issue(long, 40, at(0));
        assert_eq!(requests.bytes(), 50);
        assert_eq!(requests.ranges(head), [short, long]);
        assert!(requests.requests_head(&head));

        // The head stays named until both requests naming it are gone.
        assert!(requests.settle(&short));
        assert!(!requests.settle(&short));
        assert!(requests.requests_head(&head));
        assert_eq!(requests.bytes(), 40);
        assert!(requests.settle(&long));
        assert!(!requests.requests_head(&head));
        assert!(requests.idle() && requests.bytes() == 0);
    }

    #[test]
    fn pruning_releases_the_fetch_budget_and_only_drops_excluded_heads() {
        let mut requests = Requests::new();
        let old = blocks(2, 1);
        let Key::Blocks { head, .. } = old else {
            unreachable!()
        };
        requests.issue(old, 10, at(0));
        requests.issue(blocks(3, 1), 10, at(1));
        let canceled = requests.prune_blocks(|block| block.height() >= Height::new(3));
        assert_eq!(canceled, HashSet::from([old]));
        assert!(!requests.requests_head(&head));
        assert!(!requests.settle(&old));
        assert_eq!(requests.bytes(), 10);
        assert!(requests.in_flight(&blocks(3, 1)));
    }

    #[test]
    fn stale_requests_are_reasserted_once_per_period_in_key_order() {
        let mut requests = Requests::new();
        for head in [7, 3, 5] {
            requests.issue(blocks(head, 1), 1, at(0));
        }
        requests.issue(blocks(1, 1), 1, at(8));
        assert_eq!(
            requests.stale(at(5), at(10)),
            vec![blocks(3, 1), blocks(5, 1), blocks(7, 1)]
        );
        // Re-asserted requests are fresh again.
        assert!(requests.stale(at(5), at(11)).is_empty());
        assert_eq!(requests.stale(at(10), at(20)), {
            let mut all = vec![blocks(1, 1), blocks(3, 1), blocks(5, 1), blocks(7, 1)];
            all.sort_unstable();
            all
        });
    }
}
