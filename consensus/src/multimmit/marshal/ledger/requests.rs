//! In-flight requests, who can still use each answer, and the fetch budget they reserve. Demand
//! stays with its owner until a turn has fetch budget to issue it.

use crate::multimmit::{marshal::wire::Key, types::BlockRef};
use commonware_cryptography::Digest;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    time::SystemTime,
};

/// Who can use the answer to a request, weakest claim on the fetch budget first.
///
/// Peers never answer a request for blocks they pruned, so a request may hold its budget
/// forever. A stronger owner takes that budget back, and the weaker one asks again once there is
/// room. The order is the way forward for callers and hints, and a floor install is the way out
/// for an order whose blocks are gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Owner {
    /// A placement hint, fetched ahead of its proof.
    Hint,
    /// Callers of the public mailbox.
    Caller,
    /// Proven delivery.
    Order,
    /// The floor install in progress.
    Install,
}

/// A request in flight.
struct Flight {
    /// Bytes of fetch budget it reserves.
    reserve: u64,
    owner: Owner,
    /// When the resolver was last asked.
    asked: SystemTime,
}

/// Every request marshal made to peers and not yet settled.
pub(super) struct Requests<D: Digest> {
    inflight: HashMap<Key<D>, Flight>,
    /// Bytes reserved by requests in flight.
    bytes: u64,
    /// Block requests in flight by the head they name.
    heads: HashMap<BlockRef<D>, Vec<Key<D>>>,
    /// Requests in flight by owner.
    owned: BTreeSet<(Owner, Key<D>)>,
}

impl<D: Digest> Requests<D> {
    pub(super) fn new() -> Self {
        Self {
            inflight: HashMap::new(),
            bytes: 0,
            heads: HashMap::new(),
            owned: BTreeSet::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.inflight.len()
    }

    /// Returns whether `key` is in flight.
    pub(super) fn in_flight(&self, key: &Key<D>) -> bool {
        self.inflight.contains_key(key)
    }

    /// Returns the block requests in flight with head `block`.
    pub(super) fn ranges(&self, block: BlockRef<D>) -> Vec<Key<D>> {
        self.heads.get(&block).cloned().unwrap_or_default()
    }

    /// Returns the requests `owner` holds, in key order.
    pub(super) fn owned_by(&self, owner: Owner) -> impl Iterator<Item = Key<D>> {
        self.owned
            .iter()
            .skip_while(move |(held, _)| *held < owner)
            .take_while(move |(held, _)| *held == owner)
            .map(|(_, key)| *key)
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

    /// Records `key` as in flight for `owner`, reserving `reserve` bytes, asked at `now`.
    pub(super) fn issue(&mut self, key: Key<D>, reserve: u64, owner: Owner, now: SystemTime) {
        if let Key::Blocks { head, .. } = key {
            self.heads.entry(head).or_default().push(key);
        }
        self.owned.insert((owner, key));
        self.bytes += reserve;
        let flight = Flight {
            reserve,
            owner,
            asked: now,
        };
        self.inflight.insert(key, flight);
    }

    /// Returns whether a block request with `head` is in flight, raising it to `owner` when its
    /// own claim is weaker.
    pub(super) fn claim(&mut self, head: &BlockRef<D>, owner: Owner) -> bool {
        let Some(keys) = self.heads.get(head) else {
            return false;
        };
        for key in keys {
            let flight = self
                .inflight
                .get_mut(key)
                .expect("a named request must be in flight");
            if flight.owner < owner {
                self.owned.remove(&(flight.owner, *key));
                self.owned.insert((owner, *key));
                flight.owner = owner;
            }
        }
        true
    }

    /// Returns the block requests to cancel, weakest claim first, for `owner` to gain `bytes` of
    /// budget, or `None` when requests with a weaker claim do not hold that much.
    pub(super) fn yielding(&self, owner: Owner, bytes: u64) -> Option<Vec<Key<D>>> {
        let mut keys = Vec::new();
        let mut freed = 0;
        let mut weaker = self.owned.iter().take_while(|(held, _)| *held < owner);
        while freed < bytes {
            let (_, key) = weaker.next()?;
            let reserve = self.inflight[key].reserve;
            if reserve > 0 {
                freed += reserve;
                keys.push(*key);
            }
        }
        Some(keys)
    }

    /// Settles `key` in flight, returning whether it was.
    pub(super) fn settle(&mut self, key: &Key<D>) -> bool {
        let Some(flight) = self.inflight.remove(key) else {
            return false;
        };
        self.bytes -= flight.reserve;
        self.owned.remove(&(flight.owner, *key));
        if let Key::Blocks { head, .. } = key
            && let Some(keys) = self.heads.get_mut(head)
        {
            keys.retain(|held| held != key);
            if keys.is_empty() {
                self.heads.remove(head);
            }
        }
        true
    }

    /// Retires the block requests whose heads and owners `keep` rejects, returning the keys to
    /// cancel at the resolver.
    pub(super) fn retire_blocks(
        &mut self,
        keep: impl Fn(BlockRef<D>, Owner) -> bool,
    ) -> HashSet<Key<D>> {
        let retired = self
            .owned
            .iter()
            .filter(|(owner, key)| matches!(key, Key::Blocks { head, .. } if !keep(*head, *owner)))
            .map(|(_, key)| *key)
            .collect::<HashSet<_>>();
        for key in &retired {
            self.settle(key);
        }
        retired
    }

    /// Returns the requests in flight since before `before`, in key order, marking them asked at
    /// `now`.
    pub(super) fn stale(&mut self, before: SystemTime, now: SystemTime) -> Vec<Key<D>> {
        let mut stale = Vec::new();
        for (key, flight) in &mut self.inflight {
            if flight.asked <= before {
                flight.asked = now;
                stale.push(*key);
            }
        }

        // Sort so the resolver sees a deterministic order, since the map's order is arbitrary.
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
        requests.issue(short, 10, Owner::Order, at(0));
        requests.issue(long, 40, Owner::Order, at(0));
        assert_eq!(requests.bytes(), 50);
        assert_eq!(requests.ranges(head), [short, long]);

        // The head stays named until both requests naming it are gone.
        assert!(requests.settle(&short));
        assert!(!requests.settle(&short));
        assert!(requests.claim(&head, Owner::Order));
        assert_eq!(requests.bytes(), 40);
        assert!(requests.settle(&long));
        assert!(!requests.claim(&head, Owner::Order));
        assert!(requests.idle() && requests.bytes() == 0);
    }

    #[test]
    fn pruning_releases_the_fetch_budget_and_only_drops_excluded_heads() {
        let mut requests = Requests::new();
        let old = blocks(2, 1);
        let Key::Blocks { head, .. } = old else {
            unreachable!()
        };
        requests.issue(old, 10, Owner::Order, at(0));
        requests.issue(blocks(3, 1), 10, Owner::Order, at(1));
        let canceled = requests.retire_blocks(|block, _| block.height() >= Height::new(3));
        assert_eq!(canceled, HashSet::from([old]));
        assert!(!requests.claim(&head, Owner::Order));
        assert!(!requests.settle(&old));
        assert_eq!(requests.bytes(), 10);
        assert!(requests.in_flight(&blocks(3, 1)));
    }

    #[test]
    fn budget_yields_from_the_weakest_claim_up() {
        let mut requests = Requests::new();
        let (order, caller, hint) = (blocks(1, 1), blocks(2, 1), blocks(3, 4));
        requests.issue(order, 10, Owner::Order, at(0));
        requests.issue(caller, 10, Owner::Caller, at(0));
        requests.issue(hint, 40, Owner::Hint, at(0));
        assert_eq!(requests.yielding(Owner::Order, 0), Some(vec![]));
        assert_eq!(requests.yielding(Owner::Caller, 10), Some(vec![hint]));
        assert_eq!(
            requests.yielding(Owner::Order, 41),
            Some(vec![hint, caller])
        );

        // Nothing yields to an equal claim, or when all weaker claims together hold too little.
        assert_eq!(requests.yielding(Owner::Hint, 1), None);
        assert_eq!(requests.yielding(Owner::Order, 51), None);
        assert_eq!(
            requests.yielding(Owner::Install, 60),
            Some(vec![hint, caller, order])
        );

        // A stronger owner of the same block takes the request over, and a weaker one does not.
        let Key::Blocks { head, .. } = caller else {
            unreachable!()
        };
        assert!(requests.claim(&head, Owner::Install));
        assert!(requests.claim(&head, Owner::Hint));
        assert_eq!(
            requests.owned_by(Owner::Install).collect::<Vec<_>>(),
            [caller]
        );
        assert_eq!(requests.yielding(Owner::Install, 60), None);
        assert_eq!(requests.bytes(), 60);
    }

    #[test]
    fn stale_requests_are_reasserted_once_per_period_in_key_order() {
        let mut requests = Requests::new();
        for head in [7, 3, 5] {
            requests.issue(blocks(head, 1), 1, Owner::Order, at(0));
        }
        requests.issue(blocks(1, 1), 1, Owner::Order, at(8));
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
