//! Local per-validator submission pool.
//!
//! Each validator holds only submissions sent directly to it over user sessions. Nothing is
//! gossiped or forwarded between validators. Submissions are bounded per account and globally,
//! deduplicated by transaction digest, and selected in round-robin order across accounts without
//! removing them from the pool.

use crate::types::{Account, Submission};
use ahash::RandomState;
use commonware_consensus::types::{Epoch, Height};
use commonware_cryptography::{Digestible as _, sha256::Digest as Sha256Digest};
use commonware_utils::sync::Mutex;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::BuildHasher,
    ops::RangeInclusive,
    sync::Arc,
};

/// Outcome of attempting to insert a [`Submission`] into a [`Pool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertResult {
    /// Submission was accepted into the pool.
    Inserted,
    /// A submission with the same transaction digest is already held.
    Duplicate,
    /// Per-account or global pool capacity is full. Nothing was overwritten.
    Full,
}

type AccountQueue = VecDeque<(Sha256Digest, Arc<Submission>)>;

/// Bounded, local submission pool for one validator.
#[derive(Debug)]
pub struct Pool {
    max_per_account: usize,
    max_total: usize,
    entries: HashMap<Sha256Digest, Arc<Submission>, RandomState>,
    by_account: HashMap<Account, AccountQueue, RandomState>,
    account_order: VecDeque<Account>,
    processed_height: Height,
}

impl Pool {
    /// Creates an empty pool bounded to `max_per_account` submissions per sender and `max_total`
    /// submissions overall.
    pub fn new(max_per_account: usize, max_total: usize) -> Self {
        Self {
            max_per_account,
            max_total,
            entries: HashMap::with_hasher(RandomState::new()),
            by_account: HashMap::with_hasher(RandomState::new()),
            account_order: VecDeque::new(),
            processed_height: Height::zero(),
        }
    }

    /// Inserts `submission` if its digest is not already present and both caps allow it.
    ///
    /// Never overwrites an existing entry.
    pub fn insert(&mut self, submission: Submission) -> InsertResult {
        let digest = submission.transaction.digest();
        self.insert_with_digest(digest, submission)
    }

    /// Inserts `submission` using its caller-computed transaction `digest`.
    pub(crate) fn insert_with_digest(
        &mut self,
        digest: Sha256Digest,
        submission: Submission,
    ) -> InsertResult {
        debug_assert_eq!(
            digest,
            submission.transaction.digest(),
            "caller-supplied digest must match transaction"
        );
        if self.entries.contains_key(&digest) {
            return InsertResult::Duplicate;
        }
        if self.entries.len() >= self.max_total {
            return InsertResult::Full;
        }
        let account = submission.transaction.account;
        let current_len = self.by_account.get(&account).map_or(0, VecDeque::len);
        if current_len >= self.max_per_account {
            return InsertResult::Full;
        }

        let sub = Arc::new(submission);
        self.entries.insert(digest, Arc::clone(&sub));
        let queue = self.by_account.entry(account).or_insert_with(|| {
            self.account_order.push_back(account);
            VecDeque::new()
        });
        queue.push_back((digest, sub));
        InsertResult::Inserted
    }

    /// Selects up to `max` eligible submissions in arrival order, round-robin across accounts.
    ///
    /// Only submissions whose epoch lies in `allowed_epochs` and whose digest is not in `exclude`
    /// are returned. Selection is read-only and removes nothing, so a cancelled proposal loses
    /// nothing. Accounts with no entry in `exclude` are visited before accounts that already have
    /// an in-flight entry in `exclude`, and [`Self::on_executed`] rotates served accounts that
    /// still hold queued submissions to the back of the round-robin order.
    pub fn select(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        exclude: &HashSet<Sha256Digest>,
    ) -> Vec<Submission> {
        self.select_with_digests(max, allowed_epochs, exclude)
            .into_iter()
            .map(|(_, sub)| (*sub).clone())
            .collect()
    }

    /// Like [`Self::select`], returning each submission as a shared `Arc` alongside its cached
    /// transaction digest.
    pub fn select_with_digests<S: BuildHasher>(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        exclude: &HashSet<Sha256Digest, S>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        if max == 0 || self.entries.is_empty() {
            return Vec::new();
        }

        let mut selected = Vec::with_capacity(max.min(self.entries.len()));
        let mut cursors: Vec<(&AccountQueue, usize)> = Vec::with_capacity(self.account_order.len());
        if exclude.is_empty() {
            for account in &self.account_order {
                if let Some(queue) = self.by_account.get(account) {
                    cursors.push((queue, 0));
                }
            }
        } else {
            // Visit accounts with no in-flight entries in exclude ahead of accounts that already
            // have an unprocessed proposal in exclude.
            let mut pipelined = Vec::new();
            for account in &self.account_order {
                let Some(queue) = self.by_account.get(account) else {
                    continue;
                };
                if queue.iter().any(|(d, _)| exclude.contains(d)) {
                    pipelined.push((queue, 0usize));
                } else {
                    cursors.push((queue, 0usize));
                }
            }
            cursors.extend(pipelined);
        }

        let check_exclude = !exclude.is_empty();
        loop {
            let mut progressed = false;
            for (queue, cursor) in &mut cursors {
                while *cursor < queue.len() {
                    let (digest, sub) = &queue[*cursor];
                    *cursor += 1;
                    if check_exclude && exclude.contains(digest) {
                        continue;
                    }
                    if !allowed_epochs.contains(&sub.transaction.epoch) {
                        continue;
                    }
                    selected.push((*digest, Arc::clone(sub)));
                    progressed = true;
                    break;
                }
                if selected.len() == max {
                    return selected;
                }
            }
            if !progressed {
                return selected;
            }
        }
    }

    /// Records that executed block `height` has been processed, removes `executed_digests`, and
    /// rotates every served account that still holds remaining submissions to the back of the
    /// round-robin order so refilling accounts cannot starve later arrivals.
    pub fn on_executed(
        &mut self,
        height: Height,
        executed_digests: impl IntoIterator<Item = Sha256Digest>,
    ) {
        if height > self.processed_height {
            self.processed_height = height;
        }
        let mut served_set = HashSet::with_hasher(RandomState::new());
        let mut served_order = Vec::new();
        for digest in executed_digests {
            if let Some(sub) = self.entries.remove(&digest) {
                let account = sub.transaction.account;
                if served_set.insert(account) {
                    served_order.push(account);
                }
            }
        }
        self.compact_accounts(&served_set);
        if !served_order.is_empty() {
            let still_queued: Vec<Account> = served_order
                .into_iter()
                .filter(|account| self.by_account.contains_key(account))
                .collect();
            if !still_queued.is_empty() {
                let mut rotate_set =
                    HashSet::with_capacity_and_hasher(still_queued.len(), RandomState::new());
                rotate_set.extend(still_queued.iter().copied());
                self.account_order.retain(|a| !rotate_set.contains(a));
                for account in still_queued {
                    self.account_order.push_back(account);
                }
            }
        }
    }

    /// Drops every submission whose epoch is strictly below `floor`, returning how many were
    /// removed.
    pub fn prune_below(&mut self, floor: Epoch) -> usize {
        let mut removed = 0usize;
        let mut touched_accounts = HashSet::with_hasher(RandomState::new());
        self.entries.retain(|_, sub| {
            if sub.transaction.epoch < floor {
                removed += 1;
                touched_accounts.insert(sub.transaction.account);
                false
            } else {
                true
            }
        });
        self.compact_accounts(&touched_accounts);
        removed
    }

    /// Returns the highest executed block height this pool has processed.
    pub const fn processed_height(&self) -> Height {
        self.processed_height
    }

    /// Returns the total number of submissions currently held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the pool holds no submissions.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` if the pool holds at least one submission whose epoch lies in
    /// `allowed_epochs`.
    pub fn has_any_in_epochs(&self, allowed_epochs: RangeInclusive<Epoch>) -> bool {
        self.entries
            .values()
            .any(|sub| allowed_epochs.contains(&sub.transaction.epoch))
    }

    /// Returns the number of submissions currently held for `account`.
    pub fn account_len(&self, account: &Account) -> usize {
        self.by_account.get(account).map_or(0, VecDeque::len)
    }

    /// Returns `true` if a submission with `digest` is currently held.
    pub fn contains(&self, digest: &Sha256Digest) -> bool {
        self.entries.contains_key(digest)
    }

    fn compact_accounts(&mut self, touched_accounts: &HashSet<Account, RandomState>) {
        if touched_accounts.is_empty() {
            return;
        }
        let mut emptied = false;
        for account in touched_accounts {
            if let Some(queue) = self.by_account.get_mut(account) {
                queue.retain(|(d, _)| self.entries.contains_key(d));
                if queue.is_empty() {
                    self.by_account.remove(account);
                    emptied = true;
                }
            }
        }
        if emptied {
            self.account_order
                .retain(|account| self.by_account.contains_key(account));
        }
    }
}

/// Thread-safe handle sharing one [`Pool`] between the session server and consensus application.
#[derive(Clone, Debug)]
pub struct SharedPool(Arc<Mutex<Pool>>);

impl SharedPool {
    /// Creates a shared pool with per-account and global capacity limits.
    pub fn new(max_per_account: usize, max_total: usize) -> Self {
        Self(Arc::new(Mutex::new(Pool::new(max_per_account, max_total))))
    }

    /// Inserts `submission` under the pool's caps.
    pub fn insert(&self, submission: Submission) -> InsertResult {
        self.0.lock().insert(submission)
    }

    /// Inserts `submission` with a precomputed transaction `digest` under the pool's caps.
    pub(crate) fn insert_with_digest(
        &self,
        digest: Sha256Digest,
        submission: Submission,
    ) -> InsertResult {
        self.0.lock().insert_with_digest(digest, submission)
    }

    /// Inserts a batch of `(digest, submission)` pairs under one pool lock acquisition.
    pub(crate) fn insert_batch_with_digests(
        &self,
        items: impl IntoIterator<Item = (Sha256Digest, Submission)>,
    ) -> Vec<InsertResult> {
        let mut pool = self.0.lock();
        items
            .into_iter()
            .map(|(digest, sub)| pool.insert_with_digest(digest, sub))
            .collect()
    }

    /// Selects up to `max` eligible submissions in round-robin order without removing them.
    pub fn select(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        exclude: &HashSet<Sha256Digest>,
    ) -> Vec<Submission> {
        self.0.lock().select(max, allowed_epochs, exclude)
    }

    /// Selects up to `max` eligible submissions as shared `Arc`s with cached transaction digests.
    pub fn select_with_digests<S: BuildHasher>(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        exclude: &HashSet<Sha256Digest, S>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.0
            .lock()
            .select_with_digests(max, allowed_epochs, exclude)
    }

    /// Records executed `height` and removes `executed_digests`.
    pub fn on_executed(
        &self,
        height: Height,
        executed_digests: impl IntoIterator<Item = Sha256Digest>,
    ) {
        self.0.lock().on_executed(height, executed_digests);
    }

    /// Drops submissions below `floor`.
    pub fn prune_below(&self, floor: Epoch) -> usize {
        self.0.lock().prune_below(floor)
    }

    /// Returns the highest executed block height recorded.
    pub fn processed_height(&self) -> Height {
        self.0.lock().processed_height()
    }

    /// Returns the total number of submissions held.
    pub fn len(&self) -> usize {
        self.0.lock().len()
    }

    /// Returns `true` if the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }

    /// Returns `true` if the pool holds at least one submission in `allowed_epochs`.
    pub fn has_any_in_epochs(&self, allowed_epochs: RangeInclusive<Epoch>) -> bool {
        self.0.lock().has_any_in_epochs(allowed_epochs)
    }

    /// Returns the number of submissions held for `account`.
    pub fn account_len(&self, account: &Account) -> usize {
        self.0.lock().account_len(account)
    }

    /// Returns `true` if `digest` is currently held.
    pub fn contains(&self, digest: &Sha256Digest) -> bool {
        self.0.lock().contains(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tag::{Tag, Tags},
        types::Transaction,
    };

    fn make_sub(account_byte: u8, epoch: u64, nonce: u64) -> Submission {
        let mut tags = Tags::new(16);
        for _ in 0..6 {
            tags.push(&Tag::zero());
        }
        Submission {
            transaction: Transaction {
                account: Account::from_bytes([account_byte; 32]),
                epoch: Epoch::new(epoch),
                nonce,
                to: Account::from_bytes([99u8; 32]),
                amount: 10,
            },
            tags,
        }
    }

    #[test]
    fn caps_refuse_without_overwriting_and_deduplicate() {
        let mut pool = Pool::new(2, 3);
        let a1 = make_sub(1, 0, 0);
        let a2 = make_sub(1, 0, 1);
        let a3 = make_sub(1, 0, 2);
        let b1 = make_sub(2, 0, 0);
        let c1 = make_sub(3, 0, 0);

        assert_eq!(pool.insert(a1.clone()), InsertResult::Inserted);
        assert_eq!(pool.insert(a1.clone()), InsertResult::Duplicate);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.account_len(&a1.transaction.account), 1);

        assert_eq!(pool.insert(a2.clone()), InsertResult::Inserted);
        assert_eq!(pool.insert(a3.clone()), InsertResult::Full);
        assert!(pool.contains(&a1.transaction.digest()));
        assert!(pool.contains(&a2.transaction.digest()));
        assert!(!pool.contains(&a3.transaction.digest()));

        assert_eq!(pool.insert(b1.clone()), InsertResult::Inserted);
        assert_eq!(pool.len(), 3);
        assert_eq!(pool.insert(c1.clone()), InsertResult::Full);
        assert!(!pool.contains(&c1.transaction.digest()));
        assert!(pool.contains(&b1.transaction.digest()));
        assert_eq!(pool.insert(b1), InsertResult::Duplicate);
    }

    #[test]
    fn round_robin_selection_respects_exclusions_epochs_and_removes_nothing() {
        let mut pool = Pool::new(4, 16);
        let a0 = make_sub(1, 2, 0);
        let a1 = make_sub(1, 2, 1);
        let a2 = make_sub(1, 2, 2);
        let b0 = make_sub(2, 1, 0);
        let b1 = make_sub(2, 2, 1);
        let c0 = make_sub(3, 4, 0);

        for s in [&a0, &a1, &a2, &b0, &b1, &c0] {
            assert_eq!(pool.insert(s.clone()), InsertResult::Inserted);
        }

        let empty = HashSet::new();
        let picked = pool.select(4, Epoch::new(1)..=Epoch::new(2), &empty);
        assert_eq!(picked, vec![a0.clone(), b0.clone(), a1.clone(), b1.clone()]);
        assert_eq!(pool.len(), 6);
        assert_eq!(
            pool.select(4, Epoch::new(1)..=Epoch::new(2), &empty),
            picked
        );

        let mut exclude = HashSet::new();
        exclude.insert(a0.transaction.digest());
        exclude.insert(b0.transaction.digest());
        let picked2 = pool.select(4, Epoch::new(1)..=Epoch::new(2), &exclude);
        assert_eq!(picked2, vec![a1, b1, a2]);
        assert_eq!(pool.len(), 6);
    }

    #[test]
    fn execution_removal_processed_height_and_epoch_expiry() {
        let pool = SharedPool::new(4, 16);
        let old = make_sub(1, 0, 0);
        let keep = make_sub(1, 2, 1);
        let own = make_sub(2, 2, 0);
        assert_eq!(pool.insert(old.clone()), InsertResult::Inserted);
        assert_eq!(pool.insert(keep.clone()), InsertResult::Inserted);
        assert_eq!(pool.insert(own.clone()), InsertResult::Inserted);
        assert_eq!(pool.processed_height(), Height::zero());

        pool.on_executed(Height::new(5), [own.transaction.digest()]);
        assert_eq!(pool.processed_height(), Height::new(5));
        assert!(!pool.contains(&own.transaction.digest()));
        assert_eq!(pool.account_len(&own.transaction.account), 0);
        pool.on_executed(Height::new(3), []);
        assert_eq!(pool.processed_height(), Height::new(5));

        assert_eq!(pool.prune_below(Epoch::new(2)), 1);
        assert!(!pool.contains(&old.transaction.digest()));
        assert!(pool.contains(&keep.transaction.digest()));
        assert_eq!(pool.len(), 1);

        // Re-inserting an account after compact_accounts places it at the back of round-robin order.
        let own2 = make_sub(2, 2, 1);
        assert_eq!(pool.insert(own2.clone()), InsertResult::Inserted);
        let picked = pool.select(2, Epoch::new(2)..=Epoch::new(2), &HashSet::new());
        assert_eq!(picked, vec![keep, own2]);
    }

    #[test]
    fn refilling_accounts_cannot_starve_later_arrivals_across_calls() {
        // 5 accounts with max_per_account = 2 and block size max = 2: every account must be
        // selected within ceil(5 / 2) = 3 blocks even while served accounts refill immediately.
        let mut pool = Pool::new(2, 32);
        let mut next_nonce = [0u64; 5];
        for acct in 0..5u8 {
            for _ in 0..2 {
                let s = make_sub(acct + 1, 0, next_nonce[acct as usize]);
                next_nonce[acct as usize] += 1;
                assert_eq!(pool.insert(s), InsertResult::Inserted);
            }
        }

        // Across in-flight exclude calls (before execution), waiting accounts precede pipelined ones.
        let mut exclude = HashSet::new();
        let mut seen_inflight = HashSet::new();
        for _ in 0..3 {
            let batch = pool.select(2, Epoch::zero()..=Epoch::zero(), &exclude);
            assert_eq!(batch.len(), 2);
            for sub in batch {
                seen_inflight.insert(sub.transaction.account);
                exclude.insert(sub.transaction.digest());
            }
        }
        assert_eq!(seen_inflight.len(), 5);

        // Repeated select without execution returns identical results (cancelled propose loses nothing).
        let empty = HashSet::new();
        let first = pool.select(2, Epoch::zero()..=Epoch::zero(), &empty);
        assert_eq!(pool.select(2, Epoch::zero()..=Epoch::zero(), &empty), first);

        // Across executed blocks with immediate refilling, every account is served within 3 blocks.
        let mut seen_executed = HashSet::new();
        for h in 1..=3u64 {
            let batch = pool.select(2, Epoch::zero()..=Epoch::zero(), &empty);
            assert_eq!(batch.len(), 2);
            let digests: Vec<_> = batch.iter().map(|s| s.transaction.digest()).collect();
            let accts: Vec<_> = batch.iter().map(|s| s.transaction.account).collect();
            for a in &accts {
                seen_executed.insert(*a);
            }
            pool.on_executed(Height::new(h), digests);
            for a in accts {
                let idx = (a.as_ref()[0] - 1) as usize;
                let refill = make_sub(a.as_ref()[0], 0, next_nonce[idx]);
                next_nonce[idx] += 1;
                assert_eq!(pool.insert(refill), InsertResult::Inserted);
            }
        }
        assert_eq!(seen_executed.len(), 5);
    }
}
