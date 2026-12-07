//! Local per-validator submission pool.
//!
//! Each validator holds only submissions sent directly to it over user sessions. Nothing is
//! gossiped or forwarded between validators. Submissions are bounded per account and globally,
//! deduplicated by transaction digest, and selected in round-robin order across accounts without
//! removing them from the pool.
//!
//! # Admission invariant
//!
//! Every submission inserted by the session server has already passed this validator's own MAC
//! tag check at admission. Speculative prefix preparation in [`crate::application::Application`]
//! relies on this invariant so the leader's own tag check passes unless a key epoch rolled or a
//! prior rejection was recorded.
//!
//! # Locking
//!
//! [`SharedPool`] protects [`Pool`] with a read-write lock. Read-only queries, top-up candidate
//! scans, and the parallel digest lookups inside [`SharedPool::select_excluding_with_strategy`]
//! hold only the shared read lock. The exclusive write lock is never held during parallel work.
//! Inserts record a monotonic `insert_seq` without moving existing entries and never invalidate
//! an optimistic probe: the stamped scan skips entries newer than the probed `insert_epoch` and
//! only removals that compact or free slots force a retry. The longest exclusive hold is
//! generation stamping plus the sequential round-robin scan, bounded by
//! `O(|hits| + |accounts| + scanned entries)` on the optimistic path and
//! `O(|excluded| + |accounts| + scanned entries)` on the sequential fallback after repeated
//! concurrent removals.

use crate::types::{Account, Submission};
use ahash::RandomState;
use commonware_consensus::types::{Epoch, Height};
use commonware_cryptography::{Digestible as _, sha256::Digest as Sha256Digest};
use commonware_parallel::Strategy;
use commonware_utils::sync::RwLock;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ops::RangeInclusive,
    sync::Arc,
};

/// Sentinel index for intrusive doubly-linked list ends.
const NONE: u32 = u32::MAX;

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

/// Sentinel packed location returned when a digest is absent from the pool.
const NO_LOC: u64 = u64::MAX;

/// Compact per-entry metadata scanned during selection without touching submission payloads.
#[derive(Clone, Copy, Debug)]
struct EntryMeta {
    epoch: Epoch,
    insert_seq: u64,
    excluded_gen: u32,
    live: bool,
}

#[derive(Clone, Debug)]
struct AccountNode {
    account: Account,
    base_seq: u32,
    head: usize,
    len: usize,
    meta: Vec<EntryMeta>,
    data: Vec<Option<(Sha256Digest, Arc<Submission>)>>,
    prev: u32,
    next: u32,
    excluded_gen: u32,
    served_gen: u64,
}

/// Bounded, local submission pool for one validator.
///
/// Accounts live in an intrusive doubly-linked slab for O(1) rotation, and each account stores
/// its entries in contiguous `meta` and `data` vectors indexed by wrapping sequence number so
/// execution removal runs in amortized O(removals) and selection scans compact metadata
/// sequentially without hash probes in the round-robin loop.
#[derive(Debug)]
pub struct Pool {
    max_per_account: usize,
    max_total: usize,
    by_digest: HashMap<Sha256Digest, (u32, u32), RandomState>,
    by_account: HashMap<Account, u32, RandomState>,
    accounts: Vec<Option<AccountNode>>,
    free_accounts: Vec<u32>,
    order_head: u32,
    order_tail: u32,
    exclude_gen: u32,
    served_gen: u64,
    removal_epoch: u64,
    insert_epoch: u64,
    insert_log: VecDeque<(u64, Sha256Digest)>,
    processed_height: Height,
    pruned_floor: Epoch,
}

/// Snapshot returned by [`SharedPool::select_excluding_snapshot`].
pub(crate) struct PoolSelection {
    pub(crate) submissions: Vec<(Sha256Digest, Arc<Submission>)>,
    pub(crate) acct_slots: Vec<u32>,
    pub(crate) max_acct_slot: usize,
    pub(crate) removal_epoch: u64,
    pub(crate) insert_epoch: u64,
}

impl Pool {
    /// Creates an empty pool bounded to `max_per_account` submissions per sender and `max_total`
    /// submissions overall.
    pub fn new(max_per_account: usize, max_total: usize) -> Self {
        Self {
            max_per_account,
            max_total,
            by_digest: HashMap::with_hasher(RandomState::new()),
            by_account: HashMap::with_hasher(RandomState::new()),
            accounts: Vec::new(),
            free_accounts: Vec::new(),
            order_head: NONE,
            order_tail: NONE,
            exclude_gen: 0,
            served_gen: 0,
            removal_epoch: 0,
            insert_epoch: 0,
            insert_log: VecDeque::new(),
            processed_height: Height::zero(),
            pruned_floor: Epoch::zero(),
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
        if self.by_digest.contains_key(&digest) {
            return InsertResult::Duplicate;
        }
        if self.by_digest.len() >= self.max_total {
            return InsertResult::Full;
        }
        let account = submission.transaction.account;
        let existing_acct = self.by_account.get(&account).copied();
        let current_len = existing_acct.map_or(0, |slot| {
            self.accounts[slot as usize]
                .as_ref()
                .expect("live account slot")
                .len
        });
        if current_len >= self.max_per_account {
            return InsertResult::Full;
        }

        let acct_slot = existing_acct.unwrap_or_else(|| self.alloc_account(account));
        let epoch = submission.transaction.epoch;
        if epoch < self.pruned_floor {
            self.pruned_floor = epoch;
        }
        let sub = Arc::new(submission);

        self.insert_epoch += 1;
        let insert_seq = self.insert_epoch;
        let seq = {
            let acct = self.accounts[acct_slot as usize]
                .as_mut()
                .expect("live account slot");
            let idx = u32::try_from(acct.meta.len()).expect("account queue fits u32");
            let seq = acct.base_seq.wrapping_add(idx);
            acct.meta.push(EntryMeta {
                epoch,
                insert_seq,
                excluded_gen: 0,
                live: true,
            });
            acct.data.push(Some((digest, sub)));
            acct.len += 1;
            seq
        };
        self.by_digest.insert(digest, (acct_slot, seq));
        self.insert_log.push_back((insert_seq, digest));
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
        if max == 0 || self.by_digest.is_empty() {
            return Vec::new();
        }

        let check_exclude = !exclude.is_empty();
        let mut cursors: Vec<(u32, usize)> = Vec::with_capacity(self.by_account.len());
        if !check_exclude {
            let mut acct_slot = self.order_head;
            while acct_slot != NONE {
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                cursors.push((acct_slot, acct.head));
                acct_slot = acct.next;
            }
        } else {
            let mut pipelined = Vec::new();
            let mut acct_slot = self.order_head;
            while acct_slot != NONE {
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let has_excl = acct.data[acct.head..].iter().any(|slot| {
                    slot.as_ref()
                        .is_some_and(|(digest, _)| exclude.contains(digest))
                });
                if has_excl {
                    pipelined.push((acct_slot, acct.head));
                } else {
                    cursors.push((acct_slot, acct.head));
                }
                acct_slot = acct.next;
            }
            cursors.extend(pipelined);
        }

        let mut selected = Vec::with_capacity(max.min(self.by_digest.len()));
        while !cursors.is_empty() {
            let mut write_idx = 0usize;
            for read_idx in 0..cursors.len() {
                let (acct_slot, mut idx) = cursors[read_idx];
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let len = acct.meta.len();
                let mut picked = false;
                while idx < len {
                    let meta = acct.meta[idx];
                    let cur = idx;
                    idx += 1;
                    if !meta.live || !allowed_epochs.contains(&meta.epoch) {
                        continue;
                    }
                    let (digest, sub) = acct.data[cur].as_ref().expect("live entry data");
                    if check_exclude && exclude.contains(digest) {
                        continue;
                    }
                    selected.push((**sub).clone());
                    picked = true;
                    break;
                }
                if selected.len() == max {
                    return selected;
                }
                if picked && idx < len {
                    cursors[write_idx] = (acct_slot, idx);
                    write_idx += 1;
                }
            }
            cursors.truncate(write_idx);
        }
        selected
    }

    /// Selects up to `max` eligible submissions excluding `excluded_digests`, stamping matched
    /// entries in-place by generation so the round-robin pass performs no hash probes.
    ///
    /// Produces the exact same submissions in the exact same order as [`Self::select`] with a
    /// `HashSet` containing `excluded_digests`.
    pub fn select_excluding(
        &mut self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: impl IntoIterator<Item = Sha256Digest>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        if max == 0 || self.by_digest.is_empty() {
            return Vec::new();
        }

        let stamp = self.next_exclude_gen();
        let mut any_excluded = false;
        for digest in excluded_digests {
            if let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) {
                let acct = self.accounts[acct_slot as usize]
                    .as_mut()
                    .expect("live account slot");
                let idx = seq.wrapping_sub(acct.base_seq) as usize;
                acct.meta[idx].excluded_gen = stamp;
                acct.excluded_gen = stamp;
                any_excluded = true;
            }
        }
        self.select_stamped_with_slots(max, allowed_epochs, stamp, any_excluded, None)
            .0
    }

    fn select_excluding_with_slots(
        &mut self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: impl IntoIterator<Item = Sha256Digest>,
    ) -> (Vec<(Sha256Digest, Arc<Submission>)>, Vec<u32>) {
        if max == 0 || self.by_digest.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let stamp = self.next_exclude_gen();
        let mut any_excluded = false;
        for digest in excluded_digests {
            if let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) {
                let acct = self.accounts[acct_slot as usize]
                    .as_mut()
                    .expect("live account slot");
                let idx = seq.wrapping_sub(acct.base_seq) as usize;
                acct.meta[idx].excluded_gen = stamp;
                acct.excluded_gen = stamp;
                any_excluded = true;
            }
        }
        self.select_stamped_with_slots(max, allowed_epochs, stamp, any_excluded, None)
    }

    /// Probes `by_digest` in parallel for every digest in `excluded_digests`, returning packed
    /// `(account_slot, seq)` locations.
    fn probe_excluded(
        &self,
        excluded_digests: &[Sha256Digest],
        strategy: &impl Strategy,
    ) -> Vec<u64> {
        let by_digest = &self.by_digest;
        strategy.map_collect_vec(excluded_digests, |digest| {
            by_digest
                .get(digest)
                .map_or(NO_LOC, |&(acct, seq)| ((acct as u64) << 32) | (seq as u64))
        })
    }

    /// Probes `by_digest` in parallel across multiple disjoint exclusion slices without
    /// concatenating them into a single buffer.
    fn probe_excluded_slices(
        &self,
        excluded_slices: &[&[Sha256Digest]],
        strategy: &impl Strategy,
    ) -> Vec<Vec<u64>> {
        excluded_slices
            .iter()
            .filter(|slice| !slice.is_empty())
            .map(|slice| self.probe_excluded(slice, strategy))
            .collect()
    }

    /// Applies pre-probed exclusion locations and runs the sequential round-robin scan,
    /// skipping entries inserted after `max_insert_seq` when provided.
    fn stamp_and_select_slices_with_slots(
        &mut self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        hit_slices: &[Vec<u64>],
        max_insert_seq: Option<u64>,
    ) -> (Vec<(Sha256Digest, Arc<Submission>)>, Vec<u32>) {
        let stamp = self.next_exclude_gen();
        let mut any_excluded = false;
        for hits in hit_slices {
            for &loc in hits {
                if loc == NO_LOC {
                    continue;
                }
                let acct_slot = (loc >> 32) as u32;
                let seq = loc as u32;
                let acct = self.accounts[acct_slot as usize]
                    .as_mut()
                    .expect("live account slot");
                let idx = seq.wrapping_sub(acct.base_seq) as usize;
                acct.meta[idx].excluded_gen = stamp;
                acct.excluded_gen = stamp;
                any_excluded = true;
            }
        }
        self.select_stamped_with_slots(max, allowed_epochs, stamp, any_excluded, max_insert_seq)
    }

    fn stamp_and_select_with_slots(
        &mut self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        hits: &[u64],
        max_insert_seq: Option<u64>,
    ) -> (Vec<(Sha256Digest, Arc<Submission>)>, Vec<u32>) {
        let stamp = self.next_exclude_gen();
        let mut any_excluded = false;
        for &loc in hits {
            if loc == NO_LOC {
                continue;
            }
            let acct_slot = (loc >> 32) as u32;
            let seq = loc as u32;
            let acct = self.accounts[acct_slot as usize]
                .as_mut()
                .expect("live account slot");
            let idx = seq.wrapping_sub(acct.base_seq) as usize;
            acct.meta[idx].excluded_gen = stamp;
            acct.excluded_gen = stamp;
            any_excluded = true;
        }
        self.select_stamped_with_slots(max, allowed_epochs, stamp, any_excluded, max_insert_seq)
    }

    #[cfg(test)]
    fn stamp_and_select(
        &mut self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        hits: &[u64],
        max_insert_seq: Option<u64>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.stamp_and_select_with_slots(max, allowed_epochs, hits, max_insert_seq)
            .0
    }

    /// Like [`Self::select_excluding`], probing the digest index in parallel with `strategy`
    /// before scanning account queues without hash probes.
    pub fn select_excluding_with_strategy(
        &mut self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: &[Sha256Digest],
        strategy: &impl Strategy,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        if max == 0 || self.by_digest.is_empty() {
            return Vec::new();
        }
        if excluded_digests.is_empty() {
            return self
                .select_stamped_with_slots(max, allowed_epochs, 0, false, None)
                .0;
        }
        let hits = self.probe_excluded(excluded_digests, strategy);
        self.stamp_and_select_with_slots(max, allowed_epochs, &hits, None)
            .0
    }

    fn select_stamped_with_slots(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        stamp: u32,
        any_excluded: bool,
        max_insert_seq: Option<u64>,
    ) -> (Vec<(Sha256Digest, Arc<Submission>)>, Vec<u32>) {
        if max == 0 || self.by_digest.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let mut cursors: Vec<(u32, usize)> = Vec::with_capacity(self.by_account.len());
        if !any_excluded {
            let mut acct_slot = self.order_head;
            while acct_slot != NONE {
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                if !max_insert_seq.is_some_and(|cap| acct.meta[acct.head].insert_seq > cap) {
                    cursors.push((acct_slot, acct.head));
                }
                acct_slot = acct.next;
            }
        } else {
            let mut pipelined = Vec::new();
            let mut acct_slot = self.order_head;
            while acct_slot != NONE {
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                if !max_insert_seq.is_some_and(|cap| acct.meta[acct.head].insert_seq > cap) {
                    if acct.excluded_gen == stamp {
                        pipelined.push((acct_slot, acct.head));
                    } else {
                        cursors.push((acct_slot, acct.head));
                    }
                }
                acct_slot = acct.next;
            }
            cursors.extend(pipelined);
        }

        let cap = max.min(self.by_digest.len());
        let mut selected = Vec::with_capacity(cap);
        let mut acct_slots = Vec::with_capacity(cap);
        while !cursors.is_empty() {
            let mut write_idx = 0usize;
            for read_idx in 0..cursors.len() {
                let (acct_slot, mut idx) = cursors[read_idx];
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let meta = &acct.meta;
                let len = meta.len();
                let mut picked = false;
                while idx < len {
                    let m = meta[idx];
                    if max_insert_seq.is_some_and(|cap| m.insert_seq > cap) {
                        // Per-account entries are strictly ordered by insert_seq.
                        idx = len;
                        break;
                    }
                    let cur = idx;
                    idx += 1;
                    if !m.live || (any_excluded && m.excluded_gen == stamp) {
                        continue;
                    }
                    if !allowed_epochs.contains(&m.epoch) {
                        continue;
                    }
                    let (digest, sub) = acct.data[cur].as_ref().expect("live entry data");
                    selected.push((*digest, Arc::clone(sub)));
                    acct_slots.push(acct_slot);
                    picked = true;
                    break;
                }
                if selected.len() == max {
                    return (selected, acct_slots);
                }
                if picked && idx < len {
                    cursors[write_idx] = (acct_slot, idx);
                    write_idx += 1;
                }
            }
            cursors.truncate(write_idx);
        }
        (selected, acct_slots)
    }

    /// Collects the deduplicated digests of live top-up candidates in `allowed_epochs` from
    /// entries inserted strictly after `since_insert_epoch` plus direct lookups of
    /// `released_digests`.
    pub(crate) fn collect_topup_candidate_digests(
        &self,
        allowed_epochs: RangeInclusive<Epoch>,
        since_insert_epoch: u64,
        released_digests: &[Sha256Digest],
    ) -> HashSet<Sha256Digest, RandomState> {
        if self.by_digest.is_empty() {
            return HashSet::with_hasher(RandomState::new());
        }
        let (front, back) = self.insert_log.as_slices();
        let start = if front
            .last()
            .is_some_and(|&(seq, _)| seq <= since_insert_epoch)
        {
            front.len() + back.partition_point(|&(seq, _)| seq <= since_insert_epoch)
        } else {
            front.partition_point(|&(seq, _)| seq <= since_insert_epoch)
        };
        let new_count = self.insert_log.len() - start;
        if new_count == 0 && released_digests.is_empty() {
            return HashSet::with_hasher(RandomState::new());
        }
        let mut out = HashSet::with_capacity_and_hasher(
            new_count.saturating_add(released_digests.len()),
            RandomState::new(),
        );
        for &digest in released_digests {
            let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) else {
                continue;
            };
            let acct = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let idx = seq.wrapping_sub(acct.base_seq) as usize;
            let meta = acct.meta[idx];
            if meta.live
                && meta.insert_seq <= since_insert_epoch
                && allowed_epochs.contains(&meta.epoch)
            {
                out.insert(digest);
            }
        }
        for &(log_seq, digest) in self.insert_log.range(start..) {
            let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) else {
                continue;
            };
            let acct = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let idx = seq.wrapping_sub(acct.base_seq) as usize;
            let meta = acct.meta[idx];
            if meta.live && meta.insert_seq == log_seq && allowed_epochs.contains(&meta.epoch) {
                out.insert(digest);
            }
        }
        out
    }

    /// Selects up to `max` top-up candidates from entries inserted strictly after
    /// `since_insert_epoch` plus direct lookups of `released_digests`, excluding any digest
    /// rejected by `is_excluded`.
    ///
    /// Runs in `O(log |pool| + |new inserts| + |released_digests|)` under a read lock without
    /// scanning unrelated accounts or stamping generations.
    pub(crate) fn select_topup(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        since_insert_epoch: u64,
        released_digests: &[Sha256Digest],
        is_excluded: impl Fn(&Sha256Digest) -> bool,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        if max == 0 || self.by_digest.is_empty() {
            return Vec::new();
        }
        let (front, back) = self.insert_log.as_slices();
        let start = if front
            .last()
            .is_some_and(|&(seq, _)| seq <= since_insert_epoch)
        {
            front.len() + back.partition_point(|&(seq, _)| seq <= since_insert_epoch)
        } else {
            front.partition_point(|&(seq, _)| seq <= since_insert_epoch)
        };
        let new_count = self.insert_log.len() - start;
        if new_count == 0 && released_digests.is_empty() {
            return Vec::new();
        }

        // Group candidate locations by account so round-robin across accounts and per-account
        // arrival order hold without cloning Arcs for unselected entries.
        let est = new_count.saturating_add(released_digests.len());
        let mut by_acct: HashMap<u32, usize, RandomState> =
            HashMap::with_capacity_and_hasher(est.min(self.by_account.len()), RandomState::new());
        let mut buckets: Vec<Vec<(u64, u32, usize)>> = Vec::new();

        // Direct lookup for R-rejected parent transfers from <= since_insert_epoch.
        // Entries with insert_seq > since_insert_epoch are covered by the insert_log scan.
        if !released_digests.is_empty() {
            let mut seen_released: HashSet<Sha256Digest, RandomState> =
                HashSet::with_capacity_and_hasher(released_digests.len(), RandomState::new());
            for &digest in released_digests {
                if !seen_released.insert(digest) || is_excluded(&digest) {
                    continue;
                }
                let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) else {
                    continue;
                };
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let idx = seq.wrapping_sub(acct.base_seq) as usize;
                let meta = acct.meta[idx];
                if !meta.live
                    || meta.insert_seq > since_insert_epoch
                    || !allowed_epochs.contains(&meta.epoch)
                {
                    continue;
                }
                let bucket_idx = match by_acct.entry(acct_slot) {
                    std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        let i = buckets.len();
                        buckets.push(Vec::new());
                        e.insert(i);
                        i
                    }
                };
                buckets[bucket_idx].push((meta.insert_seq, acct_slot, idx));
            }
            for bucket in &mut buckets {
                if bucket.len() > 1 {
                    bucket.sort_unstable_by_key(|(insert_seq, _, _)| *insert_seq);
                }
            }
        }

        // Scan only entries inserted strictly after since_insert_epoch.
        for &(log_seq, digest) in self.insert_log.range(start..) {
            let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) else {
                continue;
            };
            let acct = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let idx = seq.wrapping_sub(acct.base_seq) as usize;
            let meta = acct.meta[idx];
            if !meta.live
                || meta.insert_seq != log_seq
                || !allowed_epochs.contains(&meta.epoch)
                || is_excluded(&digest)
            {
                continue;
            }
            let bucket_idx = match by_acct.entry(acct_slot) {
                std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let i = buckets.len();
                    buckets.push(Vec::new());
                    e.insert(i);
                    i
                }
            };
            buckets[bucket_idx].push((log_seq, acct_slot, idx));
        }

        if buckets.is_empty() {
            return Vec::new();
        }

        let mut cursors: Vec<(usize, usize)> = (0..buckets.len()).map(|i| (i, 0)).collect();
        let mut selected = Vec::with_capacity(max.min(est));
        while !cursors.is_empty() {
            let mut write_idx = 0usize;
            for read_idx in 0..cursors.len() {
                let (bucket_idx, pos) = cursors[read_idx];
                let (_, acct_slot, idx) = buckets[bucket_idx][pos];
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let (digest, sub) = acct.data[idx].as_ref().expect("live entry data");
                selected.push((*digest, Arc::clone(sub)));
                if selected.len() == max {
                    return selected;
                }
                if pos + 1 < buckets[bucket_idx].len() {
                    cursors[write_idx] = (bucket_idx, pos + 1);
                    write_idx += 1;
                }
            }
            cursors.truncate(write_idx);
        }
        selected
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
        let stamp = self.next_served_gen();
        let mut served_accounts: Vec<u32> = Vec::new();
        let mut removed_any = false;
        for digest in executed_digests {
            let Some((acct_slot, seq)) = self.by_digest.remove(&digest) else {
                continue;
            };
            removed_any = true;
            let acct = self.accounts[acct_slot as usize]
                .as_mut()
                .expect("live account slot");
            let idx = seq.wrapping_sub(acct.base_seq) as usize;
            acct.meta[idx].live = false;
            acct.data[idx] = None;
            acct.len -= 1;
            if acct.served_gen != stamp {
                acct.served_gen = stamp;
                served_accounts.push(acct_slot);
            }
        }
        for acct_slot in served_accounts {
            let remaining = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot")
                .len;
            if remaining == 0 {
                self.remove_empty_account(acct_slot);
            } else {
                self.advance_head_and_compact(acct_slot);
                self.unlink_account(acct_slot);
                self.push_account_tail(acct_slot);
            }
        }
        if removed_any {
            self.removal_epoch += 1;
            self.compact_insert_log();
        }
    }

    /// Drops every submission whose epoch is strictly below `floor`, returning how many were
    /// removed.
    ///
    /// Skips the pool scan when `floor <= self.pruned_floor` because no live entry holds an
    /// epoch below `self.pruned_floor`.
    pub fn prune_below(&mut self, floor: Epoch) -> usize {
        if floor <= self.pruned_floor {
            return 0;
        }
        let mut removed = 0usize;
        let mut acct_slot = self.order_head;
        while acct_slot != NONE {
            let (next_acct, remaining, touched) = {
                let acct = self.accounts[acct_slot as usize]
                    .as_mut()
                    .expect("live account slot");
                let mut acct_removed = 0usize;
                for idx in acct.head..acct.meta.len() {
                    if acct.meta[idx].live && acct.meta[idx].epoch < floor {
                        acct.meta[idx].live = false;
                        if let Some((digest, _)) = acct.data[idx].take() {
                            self.by_digest.remove(&digest);
                        }
                        acct.len -= 1;
                        acct_removed += 1;
                    }
                }
                removed += acct_removed;
                (acct.next, acct.len, acct_removed > 0)
            };
            if remaining == 0 {
                self.remove_empty_account(acct_slot);
            } else if touched {
                self.advance_head_and_compact(acct_slot);
            }
            acct_slot = next_acct;
        }
        self.pruned_floor = floor;
        if removed > 0 {
            self.removal_epoch += 1;
            self.compact_insert_log();
        }
        removed
    }

    fn is_log_entry_live(&self, log_seq: u64, digest: &Sha256Digest) -> bool {
        let Some(&(acct_slot, seq)) = self.by_digest.get(digest) else {
            return false;
        };
        let acct = self.accounts[acct_slot as usize]
            .as_ref()
            .expect("live account slot");
        let idx = seq.wrapping_sub(acct.base_seq) as usize;
        acct.meta[idx].live && acct.meta[idx].insert_seq == log_seq
    }

    fn compact_insert_log(&mut self) {
        while let Some(&(log_seq, digest)) = self.insert_log.front() {
            if self.is_log_entry_live(log_seq, &digest) {
                break;
            }
            self.insert_log.pop_front();
        }
        if self.insert_log.len() > self.by_digest.len().saturating_mul(2).saturating_add(64) {
            let by_digest = &self.by_digest;
            let accounts = &self.accounts;
            self.insert_log.retain(|&(log_seq, digest)| {
                let Some(&(acct_slot, seq)) = by_digest.get(&digest) else {
                    return false;
                };
                let acct = accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let idx = seq.wrapping_sub(acct.base_seq) as usize;
                acct.meta[idx].live && acct.meta[idx].insert_seq == log_seq
            });
        }
    }

    /// Returns the highest executed block height this pool has processed.
    pub const fn processed_height(&self) -> Height {
        self.processed_height
    }

    /// Returns the monotonic counter incremented whenever an entry is removed by execution or
    /// epoch pruning.
    pub(crate) const fn removal_epoch(&self) -> u64 {
        self.removal_epoch
    }

    /// Returns the monotonic counter incremented whenever a new submission is inserted.
    pub(crate) const fn insert_epoch(&self) -> u64 {
        self.insert_epoch
    }

    /// Returns the total number of submissions currently held.
    pub fn len(&self) -> usize {
        self.by_digest.len()
    }

    /// Returns `true` if the pool holds no submissions.
    pub fn is_empty(&self) -> bool {
        self.by_digest.is_empty()
    }

    /// Returns `true` if the pool holds at least one submission whose epoch lies in
    /// `allowed_epochs`.
    pub fn has_any_in_epochs(&self, allowed_epochs: RangeInclusive<Epoch>) -> bool {
        self.by_digest.values().any(|&(acct_slot, seq)| {
            let acct = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let idx = seq.wrapping_sub(acct.base_seq) as usize;
            allowed_epochs.contains(&acct.meta[idx].epoch)
        })
    }

    /// Returns the number of submissions currently held for `account`.
    pub fn account_len(&self, account: &Account) -> usize {
        self.by_account.get(account).map_or(0, |&slot| {
            self.accounts[slot as usize]
                .as_ref()
                .expect("live account slot")
                .len
        })
    }

    /// Returns `true` if a submission with `digest` is currently held.
    pub fn contains(&self, digest: &Sha256Digest) -> bool {
        self.by_digest.contains_key(digest)
    }

    fn alloc_account(&mut self, account: Account) -> u32 {
        let slot = if let Some(slot) = self.free_accounts.pop() {
            slot
        } else {
            let slot = u32::try_from(self.accounts.len()).expect("pool accounts fit u32");
            assert!(slot != NONE, "pool account slab exhausted");
            self.accounts.push(None);
            slot
        };
        self.accounts[slot as usize] = Some(AccountNode {
            account,
            base_seq: 0,
            head: 0,
            len: 0,
            meta: Vec::new(),
            data: Vec::new(),
            prev: NONE,
            next: NONE,
            excluded_gen: 0,
            served_gen: 0,
        });
        self.push_account_tail(slot);
        self.by_account.insert(account, slot);
        slot
    }

    fn advance_head_and_compact(&mut self, acct_slot: u32) {
        let needs_interior_compact = {
            let acct = self.accounts[acct_slot as usize]
                .as_mut()
                .expect("live account slot");
            while acct.head < acct.meta.len() && !acct.meta[acct.head].live {
                acct.head += 1;
            }
            let active_span = acct.meta.len() - acct.head;
            if active_span > acct.len.saturating_mul(2).saturating_add(16) {
                true
            } else {
                if acct.head >= 32 && acct.head.saturating_mul(2) >= acct.meta.len() {
                    acct.meta.drain(..acct.head);
                    acct.data.drain(..acct.head);
                    acct.base_seq = acct.base_seq.wrapping_add(acct.head as u32);
                    acct.head = 0;
                }
                false
            }
        };
        if needs_interior_compact {
            self.compact_account_interior(acct_slot);
        }
    }

    fn compact_account_interior(&mut self, acct_slot: u32) {
        let acct = self.accounts[acct_slot as usize]
            .as_mut()
            .expect("live account slot");
        let old_head = acct.head;
        let old_meta = std::mem::take(&mut acct.meta);
        let old_data = std::mem::take(&mut acct.data);
        let mut new_meta = Vec::with_capacity(acct.len);
        let mut new_data = Vec::with_capacity(acct.len);
        for (m, d) in old_meta
            .into_iter()
            .skip(old_head)
            .zip(old_data.into_iter().skip(old_head))
        {
            if m.live {
                let seq = u32::try_from(new_meta.len()).expect("account queue fits u32");
                let (digest, _) = d.as_ref().expect("live entry data");
                self.by_digest.insert(*digest, (acct_slot, seq));
                new_meta.push(m);
                new_data.push(d);
            }
        }
        acct.meta = new_meta;
        acct.data = new_data;
        acct.head = 0;
        acct.base_seq = 0;
    }

    fn unlink_account(&mut self, acct_slot: u32) {
        let (prev, next) = {
            let acct = self.accounts[acct_slot as usize]
                .as_mut()
                .expect("live account slot");
            let prev = acct.prev;
            let next = acct.next;
            acct.prev = NONE;
            acct.next = NONE;
            (prev, next)
        };
        if prev != NONE {
            self.accounts[prev as usize]
                .as_mut()
                .expect("live prev account")
                .next = next;
        } else {
            self.order_head = next;
        }
        if next != NONE {
            self.accounts[next as usize]
                .as_mut()
                .expect("live next account")
                .prev = prev;
        } else {
            self.order_tail = prev;
        }
    }

    fn push_account_tail(&mut self, acct_slot: u32) {
        let old_tail = self.order_tail;
        if old_tail != NONE {
            self.accounts[old_tail as usize]
                .as_mut()
                .expect("live tail account")
                .next = acct_slot;
        } else {
            self.order_head = acct_slot;
        }
        let acct = self.accounts[acct_slot as usize]
            .as_mut()
            .expect("live account slot");
        acct.prev = old_tail;
        acct.next = NONE;
        self.order_tail = acct_slot;
    }

    fn remove_empty_account(&mut self, acct_slot: u32) {
        self.unlink_account(acct_slot);
        let acct = self.accounts[acct_slot as usize]
            .take()
            .expect("live account slot");
        self.by_account.remove(&acct.account);
        self.free_accounts.push(acct_slot);
    }

    fn next_exclude_gen(&mut self) -> u32 {
        if self.exclude_gen == u32::MAX {
            for acct in self.accounts.iter_mut().flatten() {
                for m in &mut acct.meta {
                    m.excluded_gen = 0;
                }
                acct.excluded_gen = 0;
            }
            self.exclude_gen = 1;
        } else {
            self.exclude_gen += 1;
        }
        self.exclude_gen
    }

    fn next_served_gen(&mut self) -> u64 {
        if self.served_gen == u64::MAX {
            for acct in self.accounts.iter_mut().flatten() {
                acct.served_gen = 0;
            }
            self.served_gen = 1;
        } else {
            self.served_gen += 1;
        }
        self.served_gen
    }
}

/// Thread-safe handle sharing one [`Pool`] between the session server and consensus application.
#[derive(Clone, Debug)]
pub struct SharedPool(Arc<RwLock<Pool>>);

impl SharedPool {
    /// Creates a shared pool with per-account and global capacity limits.
    pub fn new(max_per_account: usize, max_total: usize) -> Self {
        Self(Arc::new(RwLock::new(Pool::new(max_per_account, max_total))))
    }

    /// Inserts `submission` under the pool's caps.
    pub fn insert(&self, submission: Submission) -> InsertResult {
        self.0.write().insert(submission)
    }

    /// Inserts `submission` with a precomputed transaction `digest` under the pool's caps.
    pub(crate) fn insert_with_digest(
        &self,
        digest: Sha256Digest,
        submission: Submission,
    ) -> InsertResult {
        self.0.write().insert_with_digest(digest, submission)
    }

    /// Inserts a batch of `(digest, submission)` pairs under one pool lock acquisition.
    pub(crate) fn insert_batch_with_digests(
        &self,
        items: impl IntoIterator<Item = (Sha256Digest, Submission)>,
    ) -> Vec<InsertResult> {
        let mut pool = self.0.write();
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
        self.0.read().select(max, allowed_epochs, exclude)
    }

    /// Selects up to `max` eligible submissions excluding `excluded_digests` without building
    /// an external hash set.
    pub fn select_excluding(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: impl IntoIterator<Item = Sha256Digest>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.0
            .write()
            .select_excluding(max, allowed_epochs, excluded_digests)
    }

    /// Selects up to `max` eligible submissions excluding `excluded_digests`, running parallel
    /// digest probes under a shared read lock and holding the exclusive write lock only for
    /// generation stamping and the sequential round-robin scan.
    pub fn select_excluding_with_strategy(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: &[Sha256Digest],
        strategy: &impl Strategy,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.select_excluding_snapshot(max, allowed_epochs, excluded_digests, strategy)
            .submissions
    }

    /// Like [`Self::select_excluding_with_strategy`], also returning the pool's `removal_epoch`
    /// and `insert_epoch` captured atomically with the selection.
    pub(crate) fn select_excluding_snapshot(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: &[Sha256Digest],
        strategy: &impl Strategy,
    ) -> PoolSelection {
        self.select_excluding_slices_snapshot(max, allowed_epochs, &[excluded_digests], strategy)
    }

    /// Like [`Self::select_excluding_snapshot`], probing multiple exclusion slices directly
    /// without concatenating them into an intermediate vector.
    pub(crate) fn select_excluding_slices_snapshot(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_slices: &[&[Sha256Digest]],
        strategy: &impl Strategy,
    ) -> PoolSelection {
        if max == 0 {
            let pool = self.0.read();
            return PoolSelection {
                submissions: Vec::new(),
                acct_slots: Vec::new(),
                max_acct_slot: 0,
                removal_epoch: pool.removal_epoch(),
                insert_epoch: pool.insert_epoch(),
            };
        }
        let any_excluded_input = excluded_slices.iter().any(|s| !s.is_empty());
        if !any_excluded_input {
            let pool = self.0.read();
            let (submissions, acct_slots) = if pool.by_digest.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                pool.select_stamped_with_slots(max, allowed_epochs, 0, false, None)
            };
            return PoolSelection {
                submissions,
                acct_slots,
                max_acct_slot: pool.accounts.len(),
                removal_epoch: pool.removal_epoch(),
                insert_epoch: pool.insert_epoch(),
            };
        }

        // Probe under the shared read lock so concurrent reads proceed and no parallel work runs
        // under the exclusive write lock. Inserts append with higher insert_seq without moving
        // existing entries and are skipped during the stamped scan, so only removals that
        // compact or free slots bump removal_epoch and force a retry.
        for _ in 0..2 {
            let (removal_before, snap_insert_epoch, hit_slices) = {
                let pool = self.0.read();
                if pool.by_digest.is_empty() {
                    return PoolSelection {
                        submissions: Vec::new(),
                        acct_slots: Vec::new(),
                        max_acct_slot: 0,
                        removal_epoch: pool.removal_epoch(),
                        insert_epoch: pool.insert_epoch(),
                    };
                }
                (
                    pool.removal_epoch,
                    pool.insert_epoch,
                    pool.probe_excluded_slices(excluded_slices, strategy),
                )
            };
            let mut pool = self.0.write();
            if pool.removal_epoch == removal_before {
                let (submissions, acct_slots) = pool.stamp_and_select_slices_with_slots(
                    max,
                    allowed_epochs,
                    &hit_slices,
                    Some(snap_insert_epoch),
                );
                return PoolSelection {
                    submissions,
                    acct_slots,
                    max_acct_slot: pool.accounts.len(),
                    removal_epoch: pool.removal_epoch(),
                    insert_epoch: snap_insert_epoch,
                };
            }
        }

        let mut pool = self.0.write();
        let (submissions, acct_slots) = pool.select_excluding_with_slots(
            max,
            allowed_epochs,
            excluded_slices.iter().flat_map(|s| s.iter().copied()),
        );
        PoolSelection {
            submissions,
            acct_slots,
            max_acct_slot: pool.accounts.len(),
            removal_epoch: pool.removal_epoch(),
            insert_epoch: pool.insert_epoch(),
        }
    }

    /// Collects live top-up candidate digests under the shared read lock.
    pub(crate) fn collect_topup_candidate_digests(
        &self,
        allowed_epochs: RangeInclusive<Epoch>,
        since_insert_epoch: u64,
        released_digests: &[Sha256Digest],
    ) -> HashSet<Sha256Digest, RandomState> {
        self.0.read().collect_topup_candidate_digests(
            allowed_epochs,
            since_insert_epoch,
            released_digests,
        )
    }

    /// Selects up to `max` top-up candidates under the shared read lock from entries inserted
    /// after `since_insert_epoch` plus direct lookups of `released_digests`.
    pub(crate) fn select_topup(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        since_insert_epoch: u64,
        released_digests: &[Sha256Digest],
        is_excluded: impl Fn(&Sha256Digest) -> bool,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.0.read().select_topup(
            max,
            allowed_epochs,
            since_insert_epoch,
            released_digests,
            is_excluded,
        )
    }

    /// Records executed `height` and removes `executed_digests`.
    pub fn on_executed(
        &self,
        height: Height,
        executed_digests: impl IntoIterator<Item = Sha256Digest>,
    ) {
        self.0.write().on_executed(height, executed_digests);
    }

    /// Drops submissions below `floor`, returning immediately under a read lock when the floor
    /// has not advanced past `pruned_floor`.
    pub fn prune_below(&self, floor: Epoch) -> usize {
        if floor <= self.0.read().pruned_floor {
            return 0;
        }
        self.0.write().prune_below(floor)
    }

    /// Returns the highest executed block height recorded.
    pub fn processed_height(&self) -> Height {
        self.0.read().processed_height()
    }

    /// Returns the monotonic removal counter incremented on execution or epoch-pruning removals.
    pub(crate) fn removal_epoch(&self) -> u64 {
        self.0.read().removal_epoch()
    }

    /// Returns the monotonic insertion counter incremented on every accepted insertion.
    pub(crate) fn insert_epoch(&self) -> u64 {
        self.0.read().insert_epoch()
    }

    /// Returns the total number of submissions held.
    pub fn len(&self) -> usize {
        self.0.read().len()
    }

    /// Returns `true` if the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.0.read().is_empty()
    }

    /// Returns `true` if the pool holds at least one submission in `allowed_epochs`.
    pub fn has_any_in_epochs(&self, allowed_epochs: RangeInclusive<Epoch>) -> bool {
        self.0.read().has_any_in_epochs(allowed_epochs)
    }

    /// Returns the number of submissions held for `account`.
    pub fn account_len(&self, account: &Account) -> usize {
        self.0.read().account_len(account)
    }

    /// Returns `true` if `digest` is currently held.
    pub fn contains(&self, digest: &Sha256Digest) -> bool {
        self.0.read().contains(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tag::{Tag, Tags},
        types::Transaction,
    };
    use commonware_utils::test_rng;
    use rand::RngExt as _;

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

    /// Reference VecDeque-backed pool preserving the original selection and rotation rules as an
    /// equivalence oracle for randomized tests.
    struct ReferencePool {
        max_per_account: usize,
        max_total: usize,
        entries: HashMap<Sha256Digest, Arc<Submission>>,
        by_account: HashMap<Account, VecDeque<(Sha256Digest, Arc<Submission>)>>,
        account_order: VecDeque<Account>,
    }

    impl ReferencePool {
        fn new(max_per_account: usize, max_total: usize) -> Self {
            Self {
                max_per_account,
                max_total,
                entries: HashMap::new(),
                by_account: HashMap::new(),
                account_order: VecDeque::new(),
            }
        }

        fn insert(&mut self, submission: Submission) -> InsertResult {
            let digest = submission.transaction.digest();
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

        fn select(
            &self,
            max: usize,
            allowed_epochs: RangeInclusive<Epoch>,
            exclude: &HashSet<Sha256Digest>,
        ) -> Vec<Sha256Digest> {
            if max == 0 || self.entries.is_empty() {
                return Vec::new();
            }
            type QueueCursor<'a> = (&'a VecDeque<(Sha256Digest, Arc<Submission>)>, usize);
            let mut cursors: Vec<QueueCursor<'_>> = Vec::new();
            let mut pipelined = Vec::new();
            for account in &self.account_order {
                let Some(queue) = self.by_account.get(account) else {
                    continue;
                };
                if !exclude.is_empty() && queue.iter().any(|(d, _)| exclude.contains(d)) {
                    pipelined.push((queue, 0));
                } else {
                    cursors.push((queue, 0));
                }
            }
            cursors.extend(pipelined);

            let mut selected = Vec::new();
            loop {
                let mut progressed = false;
                for (queue, cursor) in &mut cursors {
                    while *cursor < queue.len() {
                        let (digest, sub) = &queue[*cursor];
                        *cursor += 1;
                        if !exclude.is_empty() && exclude.contains(digest) {
                            continue;
                        }
                        if !allowed_epochs.contains(&sub.transaction.epoch) {
                            continue;
                        }
                        selected.push(*digest);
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

        fn on_executed(&mut self, digests: &[Sha256Digest]) {
            let mut served_set = HashSet::new();
            let mut served_order = Vec::new();
            for &digest in digests {
                if let Some(sub) = self.entries.remove(&digest) {
                    let account = sub.transaction.account;
                    if served_set.insert(account) {
                        served_order.push(account);
                    }
                }
            }
            let mut emptied = false;
            for account in &served_set {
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
                    .retain(|a| self.by_account.contains_key(a));
            }
            let still_queued: Vec<Account> = served_order
                .into_iter()
                .filter(|a| self.by_account.contains_key(a))
                .collect();
            if !still_queued.is_empty() {
                let rotate_set: HashSet<Account> = still_queued.iter().copied().collect();
                self.account_order.retain(|a| !rotate_set.contains(a));
                for account in still_queued {
                    self.account_order.push_back(account);
                }
            }
        }

        fn prune_below(&mut self, floor: Epoch) -> usize {
            let mut removed = 0usize;
            let mut touched = HashSet::new();
            self.entries.retain(|_, sub| {
                if sub.transaction.epoch < floor {
                    removed += 1;
                    touched.insert(sub.transaction.account);
                    false
                } else {
                    true
                }
            });
            let mut emptied = false;
            for account in &touched {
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
                    .retain(|a| self.by_account.contains_key(a));
            }
            removed
        }
    }

    #[test]
    fn selection_and_mutations_match_reference_oracle_over_random_workloads() {
        let mut rng = test_rng();
        let strategy = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(commonware_utils::NZUsize!(2)),
        )
        .unwrap();
        let shared = SharedPool::new(8, 128);
        let mut pool = Pool::new(8, 128);
        let mut oracle = ReferencePool::new(8, 128);
        let mut all_digests: Vec<Sha256Digest> = Vec::new();
        let mut next_nonce = [0u64; 24];

        for step in 0..80usize {
            // Insert a batch of random submissions across 24 accounts and epochs 0..=4.
            for _ in 0..rng.random_range(1..=10) {
                let acct = rng.random_range(0..24u8);
                let epoch = rng.random_range(0..=4u64);
                let nonce = next_nonce[acct as usize];
                next_nonce[acct as usize] += 1;
                let sub = make_sub(acct + 1, epoch, nonce);
                let digest = sub.transaction.digest();
                let r1 = pool.insert(sub.clone());
                let r_shared = shared.insert(sub.clone());
                let r2 = oracle.insert(sub);
                assert_eq!(r1, r2, "insert mismatch at step {step}");
                assert_eq!(r_shared, r2, "shared insert mismatch at step {step}");
                if r1 == InsertResult::Inserted {
                    all_digests.push(digest);
                }
            }

            // Test selection under varied max values, epoch windows, and random exclusions
            // (including duplicates and digests absent from the pool).
            for _ in 0..4 {
                let max = rng.random_range(0..=40);
                let lo = rng.random_range(0..=4u64);
                let hi = rng.random_range(lo..=4u64);
                let range = Epoch::new(lo)..=Epoch::new(hi);
                let mut excl_vec: Vec<Sha256Digest> = Vec::new();
                let n_excl = rng.random_range(0..=all_digests.len().min(32));
                for _ in 0..n_excl {
                    if !all_digests.is_empty() && rng.random::<bool>() {
                        excl_vec.push(all_digests[rng.random_range(0..all_digests.len())]);
                    } else {
                        excl_vec.push(Sha256Digest::from([rng.random::<u8>(); 32]));
                    }
                }
                let excl_set: HashSet<Sha256Digest> = excl_vec.iter().copied().collect();

                let expected = oracle.select(max, range.clone(), &excl_set);
                let got_set: Vec<Sha256Digest> = pool
                    .select(max, range.clone(), &excl_set)
                    .into_iter()
                    .map(|s| s.transaction.digest())
                    .collect();
                let got_excl: Vec<Sha256Digest> = pool
                    .select_excluding(max, range.clone(), excl_vec.iter().copied())
                    .into_iter()
                    .map(|(d, _)| d)
                    .collect();
                let got_par: Vec<Sha256Digest> = pool
                    .select_excluding_with_strategy(max, range.clone(), &excl_vec, &strategy)
                    .into_iter()
                    .map(|(d, _)| d)
                    .collect();
                let got_shared: Vec<Sha256Digest> = shared
                    .select_excluding_with_strategy(max, range.clone(), &excl_vec, &strategy)
                    .into_iter()
                    .map(|(d, _)| d)
                    .collect();

                // Split excl_vec into overlapping slices (plus an empty slice) to test the
                // multi-slice selection path and verify the acct_slots <-> Account bijection.
                let mid = excl_vec.len() / 2;
                let overlap_end = (mid + 3).min(excl_vec.len());
                let slice_a = &excl_vec[..overlap_end];
                let slice_b = &excl_vec[mid..];
                let empty_slice: &[Sha256Digest] = &[];
                let snap = shared.select_excluding_slices_snapshot(
                    max,
                    range,
                    &[empty_slice, slice_a, slice_b],
                    &strategy,
                );
                assert_eq!(
                    snap.submissions.len(),
                    snap.acct_slots.len(),
                    "acct_slots length mismatch at step {step}"
                );
                let mut slot_to_acct: HashMap<u32, Account> = HashMap::new();
                let mut acct_to_slot: HashMap<Account, u32> = HashMap::new();
                for ((_, sub), &slot) in snap.submissions.iter().zip(&snap.acct_slots) {
                    assert!(
                        (slot as usize) < snap.max_acct_slot,
                        "acct_slot out of range at step {step}"
                    );
                    let acct = sub.transaction.account;
                    if let Some(&prev_acct) = slot_to_acct.get(&slot) {
                        assert_eq!(
                            prev_acct, acct,
                            "slot reused for two accounts at step {step}"
                        );
                    } else {
                        slot_to_acct.insert(slot, acct);
                    }
                    if let Some(&prev_slot) = acct_to_slot.get(&acct) {
                        assert_eq!(
                            prev_slot, slot,
                            "account mapped to two slots at step {step}"
                        );
                    } else {
                        acct_to_slot.insert(acct, slot);
                    }
                }
                let got_slices: Vec<Sha256Digest> =
                    snap.submissions.into_iter().map(|(d, _)| d).collect();
                assert_eq!(got_set, expected, "select mismatch at step {step}");
                assert_eq!(
                    got_excl, expected,
                    "select_excluding mismatch at step {step}"
                );
                assert_eq!(
                    got_par, expected,
                    "select_excluding_with_strategy mismatch at step {step}"
                );
                assert_eq!(
                    got_shared, expected,
                    "shared select_excluding_with_strategy mismatch at step {step}"
                );
                assert_eq!(
                    got_slices, expected,
                    "shared select_excluding_slices_snapshot mismatch at step {step}"
                );
            }

            // Execute a random subset of digests (with duplicates and absent digests).
            if !all_digests.is_empty() && rng.random::<bool>() {
                let k = rng.random_range(0..=all_digests.len().min(20));
                let mut exec_digests = Vec::with_capacity(k);
                for _ in 0..k {
                    if rng.random::<u8>() % 5 == 0 {
                        exec_digests.push(Sha256Digest::from([0xfe; 32]));
                    } else {
                        exec_digests.push(all_digests[rng.random_range(0..all_digests.len())]);
                    }
                }
                pool.on_executed(Height::new(step as u64 + 1), exec_digests.iter().copied());
                shared.on_executed(Height::new(step as u64 + 1), exec_digests.iter().copied());
                oracle.on_executed(&exec_digests);
                assert_eq!(pool.len(), oracle.entries.len());
                for acct in 1..=24u8 {
                    let a = Account::from_bytes([acct; 32]);
                    assert_eq!(
                        pool.account_len(&a),
                        oracle.by_account.get(&a).map_or(0, VecDeque::len)
                    );
                }
            }

            // Periodically prune old epochs.
            if step % 15 == 14 {
                let floor = Epoch::new(rng.random_range(0..=3u64));
                let oracle_removed = oracle.prune_below(floor);
                assert_eq!(pool.prune_below(floor), oracle_removed);
                assert_eq!(shared.prune_below(floor), oracle_removed);
                assert_eq!(pool.len(), oracle.entries.len());
                assert_eq!(shared.len(), oracle.entries.len());
            }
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
        assert_eq!(pool.insert_epoch(), 3);
        assert_eq!(pool.removal_epoch(), 0);
        // Duplicate insert does not bump insert_epoch.
        assert_eq!(pool.insert(old.clone()), InsertResult::Duplicate);
        assert_eq!(pool.insert_epoch(), 3);

        pool.on_executed(Height::new(5), [own.transaction.digest()]);
        assert_eq!(pool.processed_height(), Height::new(5));
        assert_eq!(pool.removal_epoch(), 1);
        assert!(!pool.contains(&own.transaction.digest()));
        assert_eq!(pool.account_len(&own.transaction.account), 0);
        // Execution removing no pooled entries leaves removal_epoch unchanged.
        pool.on_executed(Height::new(3), []);
        assert_eq!(pool.processed_height(), Height::new(5));
        assert_eq!(pool.removal_epoch(), 1);

        assert_eq!(pool.prune_below(Epoch::new(2)), 1);
        assert_eq!(pool.removal_epoch(), 2);
        assert_eq!(pool.prune_below(Epoch::new(2)), 0);
        assert_eq!(pool.removal_epoch(), 2);
        assert!(!pool.contains(&old.transaction.digest()));
        assert!(pool.contains(&keep.transaction.digest()));
        assert_eq!(pool.len(), 1);

        // Re-inserting an account after emptying places it at the back of round-robin order.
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

    #[test]
    fn optimistic_selection_under_interleaved_inserts_matches_probe_epoch_oracle() {
        let mut rng = test_rng();
        let strategy = commonware_parallel::Sequential;
        let mut pool = Pool::new(8, 256);
        let mut oracle = ReferencePool::new(8, 256);
        let mut next_nonce = [0u64; 24];
        let mut all_digests: Vec<Sha256Digest> = Vec::new();

        for step in 0..60usize {
            for _ in 0..rng.random_range(1..=8) {
                let acct = rng.random_range(0..24u8);
                let epoch = rng.random_range(0..=3u64);
                let nonce = next_nonce[acct as usize];
                next_nonce[acct as usize] += 1;
                let sub = make_sub(acct + 1, epoch, nonce);
                let digest = sub.transaction.digest();
                assert_eq!(pool.insert(sub.clone()), oracle.insert(sub));
                all_digests.push(digest);
            }

            // Build an exclusion list that also includes a digest about to be inserted
            // between the probe and the stamped scan.
            let late_acct = rng.random_range(0..24u8);
            let late_epoch = rng.random_range(0..=3u64);
            let late_nonce = next_nonce[late_acct as usize];
            next_nonce[late_acct as usize] += 1;
            let late_excluded_sub = make_sub(late_acct + 1, late_epoch, late_nonce);
            let late_excluded_digest = late_excluded_sub.transaction.digest();

            let max = rng.random_range(0..=32);
            let lo = rng.random_range(0..=3u64);
            let hi = rng.random_range(lo..=3u64);
            let range = Epoch::new(lo)..=Epoch::new(hi);
            let mut excl_vec = vec![late_excluded_digest];
            let n_excl = rng.random_range(0..=all_digests.len().min(20));
            for _ in 0..n_excl {
                if !all_digests.is_empty() && rng.random::<bool>() {
                    excl_vec.push(all_digests[rng.random_range(0..all_digests.len())]);
                } else {
                    excl_vec.push(Sha256Digest::from([rng.random::<u8>(); 32]));
                }
            }
            let excl_set: HashSet<Sha256Digest> = excl_vec.iter().copied().collect();

            // Phase 1: probe and record oracle answer at the probe epoch.
            let expected_at_probe = oracle.select(max, range.clone(), &excl_set);
            let removal_before = pool.removal_epoch();
            let snap_insert_epoch = pool.insert_epoch();
            let hits = pool.probe_excluded(&excl_vec, &strategy);

            // Interleave inserts (including the pre-excluded digest and new accounts)
            // between probe and stamped scan. Inserts must never bump removal_epoch.
            let mut post_probe_inserted: Vec<Sha256Digest> = Vec::new();
            let r_late = pool.insert(late_excluded_sub.clone());
            assert_eq!(r_late, oracle.insert(late_excluded_sub));
            if r_late == InsertResult::Inserted {
                all_digests.push(late_excluded_digest);
                post_probe_inserted.push(late_excluded_digest);
            }
            for _ in 0..rng.random_range(1..=6) {
                let acct = rng.random_range(0..24u8);
                let epoch = rng.random_range(0..=3u64);
                let nonce = next_nonce[acct as usize];
                next_nonce[acct as usize] += 1;
                let sub = make_sub(acct + 1, epoch, nonce);
                let digest = sub.transaction.digest();
                let r = pool.insert(sub.clone());
                assert_eq!(r, oracle.insert(sub));
                if r == InsertResult::Inserted {
                    all_digests.push(digest);
                    post_probe_inserted.push(digest);
                }
            }
            assert_eq!(
                pool.removal_epoch(),
                removal_before,
                "inserts must not invalidate optimistic selection at step {step}"
            );

            // Phase 2: stamped scan pinned to snap_insert_epoch must equal the probe oracle.
            let got_at_probe: Vec<Sha256Digest> = pool
                .stamp_and_select(max, range.clone(), &hits, Some(snap_insert_epoch))
                .into_iter()
                .map(|(d, _)| d)
                .collect();
            assert_eq!(
                got_at_probe, expected_at_probe,
                "interleaved-insert selection diverged from probe epoch at step {step}"
            );

            // Top-up from snap_insert_epoch plus a released digest (and a duplicate + absent
            // digest) must match the exact post-probe plus released candidate set even when
            // the prefix selection hit max.
            let mut released = vec![Sha256Digest::from([0xee; 32])];
            if !excl_vec.is_empty() {
                let rel = excl_vec[excl_vec.len() - 1];
                released.push(rel);
                released.push(rel);
            }
            let mut topup_excl = excl_set;
            for &d in &got_at_probe {
                topup_excl.insert(d);
            }
            if let Some(&rel) = released.get(1) {
                topup_excl.remove(&rel);
            }
            let oracle_eligible: HashSet<Sha256Digest> = oracle
                .select(usize::MAX, range.clone(), &topup_excl)
                .into_iter()
                .collect();
            let expected_candidates: HashSet<Sha256Digest> = post_probe_inserted
                .iter()
                .chain(released.iter())
                .copied()
                .filter(|d| oracle_eligible.contains(d))
                .collect();
            if got_at_probe.len() < max {
                assert_eq!(
                    expected_candidates, oracle_eligible,
                    "below-cap prefix must leave no older non-released candidate at step {step}"
                );
            }

            let topup_all: Vec<Sha256Digest> = pool
                .select_topup(
                    usize::MAX,
                    range.clone(),
                    snap_insert_epoch,
                    &released,
                    |d| topup_excl.contains(d),
                )
                .into_iter()
                .map(|(d, _)| d)
                .collect();
            let topup_all_set: HashSet<Sha256Digest> = topup_all.iter().copied().collect();
            assert_eq!(
                topup_all_set.len(),
                topup_all.len(),
                "unbounded select_topup must never emit duplicates at step {step}"
            );
            assert_eq!(
                topup_all_set, expected_candidates,
                "unbounded select_topup diverged from candidate oracle at step {step}"
            );

            let topup_capped: Vec<Sha256Digest> = pool
                .select_topup(max, range, snap_insert_epoch, &released, |d| {
                    topup_excl.contains(d)
                })
                .into_iter()
                .map(|(d, _)| d)
                .collect();
            let topup_capped_set: HashSet<Sha256Digest> = topup_capped.iter().copied().collect();
            assert_eq!(
                topup_capped_set.len(),
                topup_capped.len(),
                "capped select_topup must never emit duplicates at step {step}"
            );
            assert_eq!(topup_capped.len(), expected_candidates.len().min(max));
            assert!(topup_capped_set.is_subset(&expected_candidates));

            // Periodically execute entries so insert_log compaction and removal_epoch run.
            if !all_digests.is_empty() && step % 3 == 0 {
                let k = rng.random_range(1..=all_digests.len().min(12));
                let exec: Vec<Sha256Digest> = (0..k)
                    .map(|_| all_digests[rng.random_range(0..all_digests.len())])
                    .collect();
                pool.on_executed(Height::new(step as u64 + 1), exec.iter().copied());
                oracle.on_executed(&exec);
            }
        }
    }

    #[test]
    fn select_topup_across_insert_log_compaction_and_partition_boundaries() {
        let mut pool = Pool::new(256, 256);
        let range = Epoch::new(1)..=Epoch::new(2);

        // Pin insert_seq = 1 at the front of insert_log, and place released_at_boundary right
        // at insert_seq == since_insert_epoch (2).
        let pinned = make_sub(1, 1, 0);
        let pinned_d = pinned.transaction.digest();
        assert_eq!(pool.insert(pinned), InsertResult::Inserted);
        let released_at_boundary = make_sub(2, 1, 0);
        let released_d = released_at_boundary.transaction.digest();
        assert_eq!(pool.insert(released_at_boundary), InsertResult::Inserted);
        let since_insert_epoch = pool.insert_epoch();
        assert_eq!(since_insert_epoch, 2);

        // Place a non-excluded survivor right at since_insert_epoch + 1 (3).
        let first_post = make_sub(3, 1, 0);
        let first_post_d = first_post.transaction.digest();
        assert_eq!(pool.insert(first_post), InsertResult::Inserted);

        // Insert 80 removable entries (78 in epoch 1 for on_executed, 2 in epoch 0 for
        // prune_below) plus 4 survivors so removing 80 drops pool.len() to 7 and triggers
        // retain compaction (87 > 2 * 7 + 64 = 78) while insert_seq = 1 is still pinned.
        let mut exec_digests = Vec::with_capacity(78);
        for i in 0..78u64 {
            let sub = make_sub(4 + (i % 10) as u8, 1, i);
            exec_digests.push(sub.transaction.digest());
            assert_eq!(pool.insert(sub), InsertResult::Inserted);
        }
        for i in 0..2u64 {
            let sub = make_sub(20, 0, i);
            assert_eq!(pool.insert(sub), InsertResult::Inserted);
        }
        let mut survivor_digests = Vec::with_capacity(4);
        for i in 0..4u64 {
            let sub = make_sub(21 + i as u8, 1, i);
            survivor_digests.push(sub.transaction.digest());
            assert_eq!(pool.insert(sub), InsertResult::Inserted);
        }
        assert_eq!(pool.len(), 87);
        assert_eq!(pool.insert_log.len(), 87);

        // Remove 78 entries via on_executed inside the active top-up window: pinned blocks
        // pop_front and 87 > 2 * 9 + 64 = 82 triggers retain compaction down to 9 entries.
        pool.on_executed(Height::new(1), exec_digests);
        assert_eq!(pool.len(), 9);
        assert_eq!(pool.insert_log.len(), 9);

        // Prune the 2 epoch-0 entries (9 <= 2 * 7 + 64 so retain does not re-run, leaving 2
        // dead entries in insert_log that select_topup must also skip).
        assert_eq!(pool.prune_below(Epoch::new(1)), 2);
        assert_eq!(pool.len(), 7);
        assert_eq!(pool.insert_log.len(), 9);

        // Execute pinned (insert_seq = 1) so the pop_front loop runs too, leaving
        // released_at_boundary (insert_seq = 2) at the front of insert_log, then append 2
        // more entries so VecDeque wrap-around is also exercised.
        pool.on_executed(Height::new(2), [pinned_d]);
        assert_eq!(pool.len(), 6);
        assert_eq!(pool.insert_log.len(), 8);
        assert_eq!(pool.insert_log.front().copied(), Some((2, released_d)));

        let mut tail_digests = Vec::with_capacity(2);
        for i in 0..2u64 {
            let sub = make_sub(30 + i as u8, 2, i);
            tail_digests.push(sub.transaction.digest());
            assert_eq!(pool.insert(sub), InsertResult::Inserted);
        }

        // Case 1: released_at_boundary at insert_seq == since_insert_epoch is passed in
        // released_digests. Must appear once alongside first_post (since_insert_epoch + 1),
        // survivors, and tail entries.
        let got_with_released: Vec<Sha256Digest> = pool
            .select_topup(64, range.clone(), since_insert_epoch, &[released_d], |_| {
                false
            })
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        let got_with_released_set: HashSet<Sha256Digest> =
            got_with_released.iter().copied().collect();
        let mut expected_with_released: HashSet<Sha256Digest> = HashSet::new();
        expected_with_released.insert(released_d);
        expected_with_released.insert(first_post_d);
        expected_with_released.extend(survivor_digests.iter().copied());
        expected_with_released.extend(tail_digests.iter().copied());
        assert_eq!(
            got_with_released.len(),
            got_with_released_set.len(),
            "select_topup emitted a duplicate at since_insert_epoch"
        );
        assert_eq!(got_with_released_set, expected_with_released);

        // Case 2: without released_digests, released_at_boundary (insert_seq == since_insert_epoch)
        // must NOT appear while first_post (since_insert_epoch + 1) and later survivors must.
        let got_post_only: Vec<Sha256Digest> = pool
            .select_topup(64, range, since_insert_epoch, &[], |_| false)
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        let got_post_only_set: HashSet<Sha256Digest> = got_post_only.iter().copied().collect();
        let mut expected_post_only = expected_with_released;
        expected_post_only.remove(&released_d);
        assert_eq!(got_post_only.len(), got_post_only_set.len());
        assert_eq!(got_post_only_set, expected_post_only);
    }

    #[test]
    fn prune_below_skips_unchanged_floor_and_resets_on_older_insert() {
        let pool = SharedPool::new(8, 32);
        let s_e1 = make_sub(1, 1, 0);
        let s_e3 = make_sub(2, 3, 0);
        assert_eq!(pool.insert(s_e1), InsertResult::Inserted);
        assert_eq!(pool.insert(s_e3), InsertResult::Inserted);

        // Floor 0 and repeated floor 2 leave pruned_floor at 2 without extra removal_epoch bumps.
        assert_eq!(pool.prune_below(Epoch::zero()), 0);
        assert_eq!(pool.0.read().pruned_floor, Epoch::zero());
        assert_eq!(pool.prune_below(Epoch::new(2)), 1);
        assert_eq!(pool.0.read().pruned_floor, Epoch::new(2));
        let rem_epoch = pool.removal_epoch();
        assert_eq!(pool.prune_below(Epoch::new(2)), 0);
        assert_eq!(pool.prune_below(Epoch::new(1)), 0);
        assert_eq!(pool.removal_epoch(), rem_epoch);

        // Inserting an older-epoch entry lowers pruned_floor so the next prune_below(2) removes it.
        let late_e1 = make_sub(3, 1, 0);
        assert_eq!(pool.insert(late_e1), InsertResult::Inserted);
        assert_eq!(pool.0.read().pruned_floor, Epoch::new(1));
        assert_eq!(pool.prune_below(Epoch::new(2)), 1);
        assert_eq!(pool.0.read().pruned_floor, Epoch::new(2));
        assert_eq!(pool.len(), 1);
    }
}
