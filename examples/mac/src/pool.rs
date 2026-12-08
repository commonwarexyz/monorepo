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
//! [`SharedPool`] protects [`Pool`] with a read-write lock. Every query and selection method,
//! including [`SharedPool::select_excluding`], [`SharedPool::select_excluding_with_strategy`],
//! and `SharedPool::select_excluding_slices_snapshot`, holds only the shared read lock
//! throughout and mutates nothing in the pool. Only inserts, execution removals, and epoch
//! pruning take the exclusive write lock.
//!
//! ```text
//! SharedPool::select_excluding_slices_snapshot (one shared read lock, no mutation)
//!   1. FIFO account walk (serial)     -> per-account mask offsets, active_span <= 2*M + 15
//!   2. Parallel probe + atomic mask   -> by_digest lookups set per-account bitmasks
//!   3. Partition FIFO accounts        -> non-pipelined accounts first, pipelined second
//!   4. Parallel account-first scan    -> per-batch round buckets with exact max pruning
//!   5. Cutoff round + par materialize -> exact global round-robin order, Arc::clone in chunks
//! ```

use crate::types::{Account, Submission};
use ahash::RandomState;
use commonware_consensus::types::{Epoch, Height};
use commonware_cryptography::{Digestible as _, sha256::Digest as Sha256Digest};
use commonware_parallel::Strategy;
use commonware_utils::{NZUsize, sync::RwLock};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    num::NonZeroUsize,
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Sentinel index for intrusive doubly-linked list ends.
const NONE: u32 = u32::MAX;

/// Maximum number of selected entries materialized in one parallel chunk.
const MATERIALIZE_CHUNK: usize = 2048;

/// Account count threshold at or below which a scan batch stores entries in one flat vector plus
/// per-account spans instead of per-round vectors, avoiding O(depth) allocations on deep queues.
const FLAT_BATCH_ACCOUNTS: usize = 64;

/// Per-batch output of Step 4 account-major scanning.
enum BatchScan {
    /// Flat CSR storage for narrow batches (`<= FLAT_BATCH_ACCOUNTS` accounts).
    Flat {
        entries: Vec<(u32, u32)>,
        /// `(cursor, end)` slice bounds into `entries` for each non-empty account in batch order.
        acct_spans: Vec<(usize, usize)>,
        /// Kept entry count per round in this batch.
        round_lens: Vec<usize>,
    },
    /// Per-round buckets for wide batches (`> FLAT_BATCH_ACCOUNTS` accounts).
    Rounds(Vec<Vec<(u32, u32)>>),
}

impl BatchScan {
    const fn rounds_len(&self) -> usize {
        match self {
            Self::Flat { round_lens, .. } => round_lens.len(),
            Self::Rounds(rounds) => rounds.len(),
        }
    }

    fn add_round_counts(&self, counts: &mut [usize]) {
        match self {
            Self::Flat { round_lens, .. } => {
                for (r, &len) in round_lens.iter().enumerate() {
                    counts[r] += len;
                }
            }
            Self::Rounds(rounds) => {
                for (r, entries) in rounds.iter().enumerate() {
                    counts[r] += entries.len();
                }
            }
        }
    }

    /// Emits up to `limit` entries for round `r` in account order into `out`, advancing flat
    /// cursors in place. Must be called strictly in increasing round order `r = 0, 1, ...` with
    /// every earlier round emitted in full.
    fn emit_next_round(&mut self, r: usize, limit: usize, out: &mut Vec<(u32, u32)>) -> usize {
        if limit == 0 {
            return 0;
        }
        match self {
            Self::Flat {
                entries,
                acct_spans,
                ..
            } => {
                let mut emitted = 0usize;
                let mut write_idx = 0usize;
                for read_idx in 0..acct_spans.len() {
                    let (cur, end) = acct_spans[read_idx];
                    if emitted < limit {
                        out.push(entries[cur]);
                        emitted += 1;
                        if cur + 1 < end {
                            acct_spans[write_idx] = (cur + 1, end);
                            write_idx += 1;
                        }
                    } else {
                        acct_spans[write_idx] = (cur, end);
                        write_idx += 1;
                    }
                }
                acct_spans.truncate(write_idx);
                emitted
            }
            Self::Rounds(rounds) => {
                let Some(slice) = rounds.get(r) else {
                    return 0;
                };
                let take = slice.len().min(limit);
                out.extend_from_slice(&slice[..take]);
                take
            }
        }
    }
}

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

/// Compact per-entry metadata scanned during selection without touching submission payloads.
#[derive(Clone, Copy, Debug)]
struct EntryMeta {
    epoch: Epoch,
    insert_seq: u64,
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
    served_gen: u64,
}

/// Bounded, local submission pool for one validator.
///
/// Accounts live in an intrusive doubly-linked slab for O(1) rotation, and each account stores
/// its entries in contiguous `meta` and `data` vectors indexed by wrapping sequence number so
/// execution removal runs in amortized O(removals) and selection scans compact metadata
/// sequentially without mutating pool state.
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
    served_gen: u64,
    removal_epoch: u64,
    insert_epoch: u64,
    insert_log: VecDeque<(u64, Sha256Digest)>,
    processed_height: Height,
    pruned_floor: Epoch,
}

/// Snapshot returned by `SharedPool::select_excluding_slices_snapshot`.
///
/// `max_acct_slot` is `0` when `submissions` is empty (fast path on `max == 0` or an empty pool).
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

    /// Upper bound on `active_span = acct.meta.len() - acct.head` for any live account.
    ///
    /// `insert_with_digest` caps `acct.len` at `M = min(max_per_account, max_total)` without
    /// adding tombstones. Every removal (`on_executed` or `prune_below`) that leaves an account
    /// alive (`1 <= L <= M - 1`) calls `advance_head_and_compact`, which compacts whenever
    /// `active_span > 2 * L + 16`, bounding tombstones to `T <= L + 16 <= M + 15`. Subsequent
    /// inserts raise `L` to at most `M`, so `active_span <= 2 * M + 15`. Reached for `M >= 2`
    /// (for `M = 1` the reachable maximum is `1` because removing the sole entry drops the
    /// account; at fleet `M = 65` alternating one interior removal and one insert reaches
    /// `active_span = 145`, fitting in 3 `u64` words per account).
    const fn max_active_span(&self) -> usize {
        let max_live = if self.max_per_account < self.max_total {
            self.max_per_account
        } else {
            self.max_total
        };
        if max_live == 0 {
            0
        } else {
            max_live.saturating_mul(2).saturating_add(15)
        }
    }

    /// Walks live accounts in FIFO order and assigns each account a tight slice of 64-bit mask
    /// words sized to its current `active_span = acct.meta.len() - acct.head`.
    ///
    /// Every live entry satisfies `0 <= idx - acct.head < active_span <= words * 64`, so no
    /// overflow path is needed and memory stays proportional to live spans regardless of how
    /// large `max_per_account` is configured.
    fn build_fifo_mask_layout(&self) -> (Vec<(u32, u32, u32)>, Vec<u32>, usize) {
        let max_span = self.max_active_span();
        let mut fifo = Vec::with_capacity(self.by_account.len());
        let mut offsets = vec![0u32; self.accounts.len()];
        let mut total_words = 0usize;
        let mut acct_slot = self.order_head;
        while acct_slot != NONE {
            let acct = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let active_span = acct.meta.len() - acct.head;
            debug_assert!(
                active_span <= max_span,
                "account active_span exceeds 2 * max_live + 15 invariant"
            );
            let words = active_span.div_ceil(64);
            let base = u32::try_from(total_words).expect("exclusion bitmask fits u32 words");
            let word_count = u32::try_from(words).expect("account mask fits u32 words");
            offsets[acct_slot as usize] = base;
            fifo.push((acct_slot, base, word_count));
            total_words += words;
            acct_slot = acct.next;
        }
        (fifo, offsets, total_words)
    }

    /// Selects up to `max` eligible submissions excluding `excluded_digests` without mutating
    /// pool state or building an external hash set.
    ///
    /// Produces the exact same submissions in the exact same order as [`Self::select`] with a
    /// `HashSet` containing `excluded_digests`.
    pub fn select_excluding(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: impl IntoIterator<Item = Sha256Digest>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        if max == 0 || self.by_digest.is_empty() {
            return Vec::new();
        }

        let mut iter = excluded_digests.into_iter().peekable();
        if iter.peek().is_none() {
            let mut cursors: Vec<(u32, usize)> = Vec::with_capacity(self.by_account.len());
            let mut acct_slot = self.order_head;
            while acct_slot != NONE {
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                cursors.push((acct_slot, acct.head));
                acct_slot = acct.next;
            }
            return self.select_unexcluded_serial(max, allowed_epochs, cursors);
        }

        let (fifo, offsets, total_words) = self.build_fifo_mask_layout();
        let mut masks = vec![0u64; total_words];
        for digest in iter {
            if let Some(&(acct_slot, seq)) = self.by_digest.get(&digest) {
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let idx = seq.wrapping_sub(acct.base_seq) as usize;
                let rel = idx
                    .checked_sub(acct.head)
                    .expect("live entry index at or after head");
                let base = offsets[acct_slot as usize] as usize;
                masks[base + (rel >> 6)] |= 1u64 << (rel & 63);
            }
        }

        let mut cursors: Vec<(u32, usize, u32)> = Vec::with_capacity(fifo.len());
        let mut pipelined: Vec<(u32, usize, u32)> = Vec::new();
        for (acct_slot, base, words) in fifo {
            let acct = self.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let b = base as usize;
            let w = words as usize;
            if masks[b..b + w].iter().any(|&word| word != 0) {
                pipelined.push((acct_slot, acct.head, base));
            } else {
                cursors.push((acct_slot, acct.head, base));
            }
        }
        let non_pipelined_len = cursors.len();
        cursors.extend(pipelined);

        let cap = max.min(self.by_digest.len());
        let mut selected = Vec::with_capacity(cap);
        let mut active: Vec<(u32, usize, u32, bool)> = cursors
            .into_iter()
            .enumerate()
            .map(|(pos, (slot, head, base))| (slot, head, base, pos >= non_pipelined_len))
            .collect();
        while !active.is_empty() {
            let mut write_idx = 0usize;
            for read_idx in 0..active.len() {
                let (acct_slot, mut idx, base, is_pipelined) = active[read_idx];
                let acct = self.accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let head = acct.head;
                let meta = &acct.meta;
                let len = meta.len();
                let mut picked = false;
                while idx < len {
                    let m = meta[idx];
                    let cur = idx;
                    idx += 1;
                    if !m.live || !allowed_epochs.contains(&m.epoch) {
                        continue;
                    }
                    if is_pipelined {
                        let rel = cur - head;
                        if (masks[base as usize + (rel >> 6)] & (1u64 << (rel & 63))) != 0 {
                            continue;
                        }
                    }
                    let (digest, sub) = acct.data[cur].as_ref().expect("live entry data");
                    selected.push((*digest, Arc::clone(sub)));
                    picked = true;
                    break;
                }
                if selected.len() == max {
                    return selected;
                }
                if picked && idx < len {
                    active[write_idx] = (acct_slot, idx, base, is_pipelined);
                    write_idx += 1;
                }
            }
            active.truncate(write_idx);
        }
        selected
    }

    fn select_unexcluded_serial(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        mut cursors: Vec<(u32, usize)>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        let cap = max.min(self.by_digest.len());
        let mut selected = Vec::with_capacity(cap);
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
                    let cur = idx;
                    idx += 1;
                    if !m.live || !allowed_epochs.contains(&m.epoch) {
                        continue;
                    }
                    let (digest, sub) = acct.data[cur].as_ref().expect("live entry data");
                    selected.push((*digest, Arc::clone(sub)));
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

    /// Like [`Self::select_excluding`], probing exclusions, scanning account queues, and
    /// materializing selected entries in parallel with `strategy` without mutating pool state.
    pub fn select_excluding_with_strategy(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: &[Sha256Digest],
        strategy: &impl Strategy,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.select_excluding_slices_with_slots(max, allowed_epochs, &[excluded_digests], strategy)
            .0
    }

    /// Read-only parallel selection across multiple exclusion slices returning both selected
    /// submissions and their owning account slots in exact global round-robin order.
    fn select_excluding_slices_with_slots(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_slices: &[&[Sha256Digest]],
        strategy: &impl Strategy,
    ) -> (Vec<(Sha256Digest, Arc<Submission>)>, Vec<u32>) {
        if max == 0 || self.by_digest.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let accounts = &self.accounts;
        let any_excluded_input = excluded_slices.iter().any(|s| !s.is_empty());

        // Step 1-3: build FIFO account order and, when exclusions are present, mark a per-account
        // bitmask in parallel before partitioning non-pipelined accounts ahead of pipelined ones.
        let (ordered, non_pipelined_len, masks): (Vec<(u32, u32)>, usize, Vec<AtomicU64>) =
            if !any_excluded_input {
                let mut ordered = Vec::with_capacity(self.by_account.len());
                let mut acct_slot = self.order_head;
                while acct_slot != NONE {
                    let acct = accounts[acct_slot as usize]
                        .as_ref()
                        .expect("live account slot");
                    ordered.push((acct_slot, 0));
                    acct_slot = acct.next;
                }
                let len = ordered.len();
                (ordered, len, Vec::new())
            } else {
                let (fifo, offsets, total_words) = self.build_fifo_mask_layout();
                let mut masks: Vec<AtomicU64> =
                    (0..total_words).map(|_| AtomicU64::new(0)).collect();
                let by_digest = &self.by_digest;
                for &slice in excluded_slices {
                    if slice.is_empty() {
                        continue;
                    }
                    strategy.run_batches(slice.len(), NZUsize!(256), 1, |batches| {
                        batches.map_collect_vec(
                            |ranges| ranges,
                            |range| {
                                for digest in &slice[range] {
                                    if let Some(&(acct_slot, seq)) = by_digest.get(digest) {
                                        let acct = accounts[acct_slot as usize]
                                            .as_ref()
                                            .expect("live account slot");
                                        let idx = seq.wrapping_sub(acct.base_seq) as usize;
                                        let rel = idx
                                            .checked_sub(acct.head)
                                            .expect("live entry index at or after head");
                                        let base = offsets[acct_slot as usize] as usize;
                                        masks[base + (rel >> 6)]
                                            .fetch_or(1u64 << (rel & 63), Ordering::Relaxed);
                                    }
                                }
                            },
                        );
                    });
                }

                let mut ordered = Vec::with_capacity(fifo.len());
                let mut pipelined = Vec::new();
                for (acct_slot, base, words) in fifo {
                    let b = base as usize;
                    let w = words as usize;
                    let has_excl = masks[b..b + w].iter_mut().any(|word| *word.get_mut() != 0);
                    if has_excl {
                        pipelined.push((acct_slot, base));
                    } else {
                        ordered.push((acct_slot, base));
                    }
                }
                let non_pipelined_len = ordered.len();
                ordered.extend(pipelined);
                (ordered, non_pipelined_len, masks)
            };

        // Shared eligibility filter (liveness, epoch window, and exclusion bitmask) used by the
        // single-account fast path, Flat CSR batch scan, and wide Rounds batch scan.
        let is_eligible = |m: EntryMeta, idx: usize, head: usize, base: u32, is_pipelined: bool| {
            if !m.live || !allowed_epochs.contains(&m.epoch) {
                return false;
            }
            if is_pipelined {
                let rel = idx - head;
                let word = masks[base as usize + (rel >> 6)].load(Ordering::Relaxed);
                if (word & (1u64 << (rel & 63))) != 0 {
                    return false;
                }
            }
            true
        };

        // Step 4-5a: collect kept (acct_slot, idx) pairs in exact global round-robin order into
        // one flat vector so Step 5b always chunks into at most ceil(total / MATERIALIZE_CHUNK)
        // pieces regardless of pool depth.
        let chosen: Vec<(u32, u32)> = if ordered.len() == 1 {
            // Single-account fast path: no cross-account interleaving and zero per-round Vecs.
            let (acct_slot, base) = ordered[0];
            let is_pipelined = non_pipelined_len == 0;
            let acct = accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let head = acct.head;
            let mut out = Vec::with_capacity(max.min(acct.len));
            for (idx, &m) in acct.meta.iter().enumerate().skip(head) {
                if !is_eligible(m, idx, head, base, is_pipelined) {
                    continue;
                }
                out.push((acct_slot, idx as u32));
                if out.len() == max {
                    break;
                }
            }
            out
        } else {
            // Bound reported scan work by max plus expected excluded skips on visited accounts
            // so small-max calls do not share an adaptive policy bucket with full-block scans.
            let excl_len: usize = excluded_slices.iter().map(|s| s.len()).sum();
            let visited_accts = ordered.len().min(max);
            let est_excl_skipped = excl_len.saturating_mul(visited_accts) / ordered.len().max(1);
            let est_scan = self
                .by_digest
                .len()
                .min(max.saturating_add(est_excl_skipped));
            let per_acct_work = est_scan / ordered.len().max(1);
            let min_batch_accts = NonZeroUsize::new((64 / per_acct_work.max(1)).max(1))
                .expect("positive batch floor");

            let mut batch_scans: Vec<BatchScan> =
                strategy.run_batches(ordered.len(), min_batch_accts, per_acct_work, |batches| {
                    batches.map_collect_vec(
                        |ranges| ranges,
                        |range| {
                            if range.len() <= FLAT_BATCH_ACCOUNTS {
                                let mut entries: Vec<(u32, u32)> = Vec::new();
                                let mut acct_spans: Vec<(usize, usize)> =
                                    Vec::with_capacity(range.len());
                                let mut round_lens: Vec<usize> = Vec::new();
                                for pos in range {
                                    if round_lens.first().is_some_and(|&r0| r0 >= max) {
                                        break;
                                    }
                                    let (acct_slot, base) = ordered[pos];
                                    let is_pipelined = pos >= non_pipelined_len;
                                    let acct = accounts[acct_slot as usize]
                                        .as_ref()
                                        .expect("live account slot");
                                    let head = acct.head;
                                    let start = entries.len();
                                    let mut r = 0usize;
                                    let mut cum = 0usize;
                                    for (idx, &m) in acct.meta.iter().enumerate().skip(head) {
                                        if !is_eligible(m, idx, head, base, is_pipelined) {
                                            continue;
                                        }
                                        let r_len = round_lens.get(r).copied().unwrap_or(0);
                                        if cum.saturating_add(r_len) >= max {
                                            break;
                                        }
                                        if r == round_lens.len() {
                                            round_lens.push(0);
                                        }
                                        round_lens[r] += 1;
                                        entries.push((acct_slot, idx as u32));
                                        cum += r_len + 1;
                                        r += 1;
                                    }
                                    if entries.len() > start {
                                        acct_spans.push((start, entries.len()));
                                    }
                                }
                                BatchScan::Flat {
                                    entries,
                                    acct_spans,
                                    round_lens,
                                }
                            } else {
                                let mut rounds: Vec<Vec<(u32, u32)>> = Vec::new();
                                for pos in range {
                                    if rounds.first().is_some_and(|r0| r0.len() >= max) {
                                        break;
                                    }
                                    let (acct_slot, base) = ordered[pos];
                                    let is_pipelined = pos >= non_pipelined_len;
                                    let acct = accounts[acct_slot as usize]
                                        .as_ref()
                                        .expect("live account slot");
                                    let head = acct.head;
                                    let mut r = 0usize;
                                    let mut cum = 0usize;
                                    for (idx, &m) in acct.meta.iter().enumerate().skip(head) {
                                        if !is_eligible(m, idx, head, base, is_pipelined) {
                                            continue;
                                        }
                                        let r_len = rounds.get(r).map_or(0, Vec::len);
                                        if cum.saturating_add(r_len) >= max {
                                            break;
                                        }
                                        if r == rounds.len() {
                                            rounds.push(Vec::new());
                                        }
                                        rounds[r].push((acct_slot, idx as u32));
                                        cum += r_len + 1;
                                        r += 1;
                                    }
                                }
                                BatchScan::Rounds(rounds)
                            }
                        },
                    )
                });

            let max_rounds = batch_scans
                .iter()
                .map(BatchScan::rounds_len)
                .max()
                .unwrap_or(0);
            let mut round_counts = vec![0usize; max_rounds];
            for bs in &batch_scans {
                bs.add_round_counts(&mut round_counts);
            }
            let mut total = 0usize;
            let mut full_rounds = 0usize;
            let mut partial_rem = 0usize;
            for &cnt in &round_counts {
                let room = max - total;
                if cnt >= room {
                    partial_rem = room;
                    total = max;
                    break;
                }
                total += cnt;
                full_rounds += 1;
            }
            if total == 0 {
                return (Vec::new(), Vec::new());
            }

            let mut flat = Vec::with_capacity(total);
            for r in 0..full_rounds {
                for bs in &mut batch_scans {
                    bs.emit_next_round(r, usize::MAX, &mut flat);
                }
            }
            if partial_rem > 0 {
                let mut rem = partial_rem;
                for bs in &mut batch_scans {
                    if rem == 0 {
                        break;
                    }
                    rem -= bs.emit_next_round(full_rounds, rem, &mut flat);
                }
                debug_assert_eq!(rem, 0);
            }
            debug_assert_eq!(flat.len(), total);
            flat
        };

        let total = chosen.len();
        if total == 0 {
            return (Vec::new(), Vec::new());
        }

        // Step 5b: materialize chunks of at most MATERIALIZE_CHUNK entries in parallel.
        let chunks: Vec<&[(u32, u32)]> = chosen.chunks(MATERIALIZE_CHUNK).collect();
        let materialize_chunk = |chunk: &[(u32, u32)]| {
            let mut subs = Vec::with_capacity(chunk.len());
            let mut slots = Vec::with_capacity(chunk.len());
            for &(acct_slot, idx) in chunk {
                let acct = accounts[acct_slot as usize]
                    .as_ref()
                    .expect("live account slot");
                let (digest, sub) = acct.data[idx as usize].as_ref().expect("live entry data");
                subs.push((*digest, Arc::clone(sub)));
                slots.push(acct_slot);
            }
            (subs, slots)
        };
        if chunks.len() == 1 {
            return materialize_chunk(chunks[0]);
        }
        let avg_chunk = (total / chunks.len()).max(1);
        let parts = strategy
            .map_collect_vec_with_multiplier(&chunks, avg_chunk, |&chunk| materialize_chunk(chunk));
        let mut submissions = Vec::with_capacity(total);
        let mut acct_slots = Vec::with_capacity(total);
        for (subs, slots) in parts {
            submissions.extend(subs);
            acct_slots.extend(slots);
        }
        (submissions, acct_slots)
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
    /// scanning unrelated accounts.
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

    /// Selects up to `max` eligible submissions excluding `excluded_digests` under the shared
    /// read lock without mutating pool state.
    pub fn select_excluding(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: impl IntoIterator<Item = Sha256Digest>,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.0
            .read()
            .select_excluding(max, allowed_epochs, excluded_digests)
    }

    /// Selects up to `max` eligible submissions excluding `excluded_digests` under the shared
    /// read lock, using `strategy` to parallelize exclusion probes, account scans, and entry
    /// materialization.
    pub fn select_excluding_with_strategy(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_digests: &[Sha256Digest],
        strategy: &impl Strategy,
    ) -> Vec<(Sha256Digest, Arc<Submission>)> {
        self.select_excluding_slices_snapshot(max, allowed_epochs, &[excluded_digests], strategy)
            .submissions
    }

    /// Selects up to `max` eligible submissions across multiple exclusion slices under one shared
    /// read lock without mutating the pool, capturing `removal_epoch` and `insert_epoch`
    /// atomically with the selection.
    ///
    /// Returns `max_acct_slot = 0` on the empty-selection fast path (`max == 0` or empty pool).
    pub(crate) fn select_excluding_slices_snapshot(
        &self,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        excluded_slices: &[&[Sha256Digest]],
        strategy: &impl Strategy,
    ) -> PoolSelection {
        let pool = self.0.read();
        let removal_epoch = pool.removal_epoch();
        let insert_epoch = pool.insert_epoch();
        if max == 0 || pool.by_digest.is_empty() {
            return PoolSelection {
                submissions: Vec::new(),
                acct_slots: Vec::new(),
                max_acct_slot: 0,
                removal_epoch,
                insert_epoch,
            };
        }
        let (submissions, acct_slots) =
            pool.select_excluding_slices_with_slots(max, allowed_epochs, excluded_slices, strategy);
        PoolSelection {
            submissions,
            acct_slots,
            max_acct_slot: pool.accounts.len(),
            removal_epoch,
            insert_epoch,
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

    /// Serial round-robin reference using a HashSet of excluded digests, returning both
    /// selected digests and owning account slots.
    fn select_serial_reference_with_slots(
        pool: &Pool,
        max: usize,
        allowed_epochs: RangeInclusive<Epoch>,
        exclude: &HashSet<Sha256Digest>,
    ) -> (Vec<Sha256Digest>, Vec<u32>) {
        if max == 0 || pool.by_digest.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let check_exclude = !exclude.is_empty();
        let mut cursors: Vec<(u32, usize)> = Vec::with_capacity(pool.by_account.len());
        let mut pipelined = Vec::new();
        let mut acct_slot = pool.order_head;
        while acct_slot != NONE {
            let acct = pool.accounts[acct_slot as usize]
                .as_ref()
                .expect("live account slot");
            let has_excl = check_exclude
                && acct.data[acct.head..]
                    .iter()
                    .any(|slot| slot.as_ref().is_some_and(|(d, _)| exclude.contains(d)));
            if has_excl {
                pipelined.push((acct_slot, acct.head));
            } else {
                cursors.push((acct_slot, acct.head));
            }
            acct_slot = acct.next;
        }
        cursors.extend(pipelined);

        let mut digests = Vec::new();
        let mut slots = Vec::new();
        while !cursors.is_empty() {
            let mut write_idx = 0usize;
            for read_idx in 0..cursors.len() {
                let (acct_slot, mut idx) = cursors[read_idx];
                let acct = pool.accounts[acct_slot as usize]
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
                    let (digest, _) = acct.data[cur].as_ref().expect("live entry data");
                    if check_exclude && exclude.contains(digest) {
                        continue;
                    }
                    digests.push(*digest);
                    slots.push(acct_slot);
                    picked = true;
                    break;
                }
                if digests.len() == max {
                    return (digests, slots);
                }
                if picked && idx < len {
                    cursors[write_idx] = (acct_slot, idx);
                    write_idx += 1;
                }
            }
            cursors.truncate(write_idx);
        }
        (digests, slots)
    }

    fn make_sub_account(account: Account, epoch: u64, nonce: u64) -> Submission {
        let mut tags = Tags::new(16);
        for _ in 0..6 {
            tags.push(&Tag::zero());
        }
        Submission {
            transaction: Transaction {
                account,
                epoch: Epoch::new(epoch),
                nonce,
                to: Account::from_bytes([99u8; 32]),
                amount: 10,
            },
            tags,
        }
    }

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
                let (ref_digests, ref_slots) =
                    select_serial_reference_with_slots(&pool, max, range.clone(), &excl_set);
                assert_eq!(ref_digests, expected, "serial ref mismatch at step {step}");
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
                let got_seq: Vec<Sha256Digest> = pool
                    .select_excluding_with_strategy(
                        max,
                        range.clone(),
                        &excl_vec,
                        &commonware_parallel::Sequential,
                    )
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
                assert_eq!(
                    snap.acct_slots, ref_slots,
                    "acct_slots diverged from serial reference at step {step}"
                );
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
                    got_seq, expected,
                    "sequential select_excluding_with_strategy mismatch at step {step}"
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
    fn snapshot_selection_with_interleaved_inserts_removals_and_topup_matches_oracle() {
        let mut rng = test_rng();
        let strategy = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(2)),
        )
        .unwrap();
        let shared = SharedPool::new(8, 256);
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
                assert_eq!(shared.insert(sub.clone()), oracle.insert(sub));
                all_digests.push(digest);
            }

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

            // Take an atomic read-only snapshot and verify against the oracle.
            let expected_at_snap = oracle.select(max, range.clone(), &excl_set);
            let snap = shared.select_excluding_slices_snapshot(
                max,
                range.clone(),
                &[&excl_vec],
                &strategy,
            );
            let got_at_snap: Vec<Sha256Digest> =
                snap.submissions.into_iter().map(|(d, _)| d).collect();
            assert_eq!(
                got_at_snap, expected_at_snap,
                "snapshot selection diverged from oracle at step {step}"
            );

            // Insert new submissions (including the pre-excluded digest) after the snapshot.
            // Inserts must never bump removal_epoch and must be visible to select_topup.
            let mut post_snap_inserted: Vec<Sha256Digest> = Vec::new();
            let r_late = shared.insert(late_excluded_sub.clone());
            assert_eq!(r_late, oracle.insert(late_excluded_sub));
            if r_late == InsertResult::Inserted {
                all_digests.push(late_excluded_digest);
                post_snap_inserted.push(late_excluded_digest);
            }
            for _ in 0..rng.random_range(1..=6) {
                let acct = rng.random_range(0..24u8);
                let epoch = rng.random_range(0..=3u64);
                let nonce = next_nonce[acct as usize];
                next_nonce[acct as usize] += 1;
                let sub = make_sub(acct + 1, epoch, nonce);
                let digest = sub.transaction.digest();
                let r = shared.insert(sub.clone());
                assert_eq!(r, oracle.insert(sub));
                if r == InsertResult::Inserted {
                    all_digests.push(digest);
                    post_snap_inserted.push(digest);
                }
            }
            assert_eq!(
                shared.removal_epoch(),
                snap.removal_epoch,
                "inserts must not bump removal_epoch at step {step}"
            );

            // Top-up from snap.insert_epoch plus a released digest (and duplicate + absent
            // digests) must match the exact post-snapshot plus released candidate set.
            let mut released = vec![Sha256Digest::from([0xee; 32])];
            if !excl_vec.is_empty() {
                let rel = excl_vec[excl_vec.len() - 1];
                released.push(rel);
                released.push(rel);
            }
            let mut topup_excl = excl_set;
            for &d in &got_at_snap {
                topup_excl.insert(d);
            }
            if let Some(&rel) = released.get(1) {
                topup_excl.remove(&rel);
            }
            let oracle_eligible: HashSet<Sha256Digest> = oracle
                .select(usize::MAX, range.clone(), &topup_excl)
                .into_iter()
                .collect();
            let expected_candidates: HashSet<Sha256Digest> = post_snap_inserted
                .iter()
                .chain(released.iter())
                .copied()
                .filter(|d| oracle_eligible.contains(d))
                .collect();
            if got_at_snap.len() < max {
                assert_eq!(
                    expected_candidates, oracle_eligible,
                    "below-cap prefix must leave no older non-released candidate at step {step}"
                );
            }

            let topup_all: Vec<Sha256Digest> = shared
                .select_topup(
                    usize::MAX,
                    range.clone(),
                    snap.insert_epoch,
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

            let topup_capped: Vec<Sha256Digest> = shared
                .select_topup(max, range, snap.insert_epoch, &released, |d| {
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

            // Periodically execute or prune entries between selections and verify removal_epoch.
            if !all_digests.is_empty() && step % 3 == 0 {
                let k = rng.random_range(1..=all_digests.len().min(12));
                let exec: Vec<Sha256Digest> = (0..k)
                    .map(|_| all_digests[rng.random_range(0..all_digests.len())])
                    .collect();
                let before_len = shared.len();
                shared.on_executed(Height::new(step as u64 + 1), exec.iter().copied());
                oracle.on_executed(&exec);
                if shared.len() < before_len {
                    assert!(
                        shared.removal_epoch() > snap.removal_epoch,
                        "removal must advance removal_epoch at step {step}"
                    );
                }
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

    #[test]
    fn select_excluding_edge_cases_duplicates_multi_slice_and_cutoff_boundary() {
        let par = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
        )
        .unwrap();
        let seq = commonware_parallel::Sequential;
        let range = Epoch::zero()..=Epoch::zero();

        // Empty pool with empty and non-empty exclusions.
        let empty = SharedPool::new(8, 64);
        let absent = Sha256Digest::from([0xaa; 32]);
        for max in [0, 1, 10] {
            let snap =
                empty.select_excluding_slices_snapshot(max, range.clone(), &[&[absent]], &par);
            assert!(snap.submissions.is_empty());
            assert!(snap.acct_slots.is_empty());
        }

        // Populate 5 accounts with 3 entries each (15 total).
        let shared = SharedPool::new(8, 64);
        let mut oracle = ReferencePool::new(8, 64);
        let mut all = Vec::new();
        for acct in 1..=5u8 {
            for nonce in 0..3u64 {
                let sub = make_sub(acct, 0, nonce);
                all.push(sub.transaction.digest());
                assert_eq!(shared.insert(sub.clone()), InsertResult::Inserted);
                assert_eq!(oracle.insert(sub), InsertResult::Inserted);
            }
        }

        // Exclusions that hit nothing, hit everything, contain duplicates, and span two slices.
        let miss = vec![
            Sha256Digest::from([0xbb; 32]),
            Sha256Digest::from([0xcc; 32]),
        ];
        let dup_and_overlap_a = vec![all[0], all[0], all[3], all[14], absent];
        let dup_and_overlap_b = vec![all[3], all[6], all[14], all[14]];
        let cases: Vec<(&str, Vec<&[Sha256Digest]>)> = vec![
            ("empty", vec![]),
            ("miss", vec![&miss]),
            ("all", vec![&all]),
            (
                "overlap_dups",
                vec![&dup_and_overlap_a, &[], &dup_and_overlap_b],
            ),
        ];

        // Sweep max across 0, < eligible, exact round boundaries (5, 10), mid-round (7), == eligible, > eligible.
        for (name, slices) in cases {
            let excl_set: HashSet<Sha256Digest> =
                slices.iter().flat_map(|s| s.iter().copied()).collect();
            for max in [0, 1, 4, 5, 6, 7, 10, 11, 15, 20] {
                let expected = oracle.select(max, range.clone(), &excl_set);
                let (ref_d, ref_slots) = select_serial_reference_with_slots(
                    &shared.0.read(),
                    max,
                    range.clone(),
                    &excl_set,
                );
                assert_eq!(ref_d, expected);

                let snap_par =
                    shared.select_excluding_slices_snapshot(max, range.clone(), &slices, &par);
                let snap_seq =
                    shared.select_excluding_slices_snapshot(max, range.clone(), &slices, &seq);
                let got_par: Vec<_> = snap_par.submissions.iter().map(|(d, _)| *d).collect();
                let got_seq: Vec<_> = snap_seq.submissions.iter().map(|(d, _)| *d).collect();
                assert_eq!(got_par, expected, "par mismatch for case={name} max={max}");
                assert_eq!(got_seq, expected, "seq mismatch for case={name} max={max}");
                assert_eq!(
                    snap_par.acct_slots, ref_slots,
                    "par slots mismatch for case={name} max={max}"
                );
                assert_eq!(
                    snap_seq.acct_slots, ref_slots,
                    "seq slots mismatch for case={name} max={max}"
                );
            }
        }
    }

    #[test]
    fn select_excluding_handles_max_tombstone_span_and_highest_mask_bit() {
        // Fleet config M = 65: reach active_span = 2 * 65 + 15 = 145 (3 u64 words) while keeping
        // live entries at every 64-bit word boundary (rel 0, 63, 64, 127, 128, 144) and verify
        // exclusions at those exact relative offsets.
        let m = 65usize;
        let par = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
        )
        .unwrap();
        let seq = commonware_parallel::Sequential;
        let shared = SharedPool::new(m, 512);
        let mut oracle = ReferencePool::new(m, 512);
        let range = Epoch::zero()..=Epoch::zero();

        // Keep rel 0, 63, 64, 127, 128, 144 live across all 80 interior removals.
        let pinned_rels: [usize; 6] = [0, 63, 64, 127, 128, 144];
        let mut acct1_live: Vec<(usize, Sha256Digest)> = Vec::new();
        let mut next_nonce = 0u64;
        for _ in 0..m {
            let rel = next_nonce as usize;
            let sub = make_sub(1, 0, next_nonce);
            next_nonce += 1;
            acct1_live.push((rel, sub.transaction.digest()));
            assert_eq!(shared.insert(sub.clone()), InsertResult::Inserted);
            assert_eq!(oracle.insert(sub), InsertResult::Inserted);
        }
        for n in 0..2u64 {
            let sub = make_sub(2, 0, n);
            assert_eq!(shared.insert(sub.clone()), InsertResult::Inserted);
            assert_eq!(oracle.insert(sub), InsertResult::Inserted);
        }

        // Alternate removing 1 non-pinned interior entry (L = 64, active_span <= 144 so no
        // interior compaction) and inserting 1 new entry until active_span reaches 145.
        for h in 1..=80u64 {
            let pos = acct1_live
                .iter()
                .position(|(rel, _)| !pinned_rels.contains(rel))
                .expect("non-pinned interior entry exists");
            let (_, victim) = acct1_live.remove(pos);
            shared.on_executed(Height::new(h), [victim]);
            oracle.on_executed(&[victim]);

            let rel = next_nonce as usize;
            let sub = make_sub(1, 0, next_nonce);
            next_nonce += 1;
            acct1_live.push((rel, sub.transaction.digest()));
            assert_eq!(shared.insert(sub.clone()), InsertResult::Inserted);
            assert_eq!(oracle.insert(sub), InsertResult::Inserted);
        }

        let boundary_excl: Vec<Sha256Digest> = {
            let pool = shared.0.read();
            let slot = pool.by_account[&Account::from_bytes([1u8; 32])];
            let acct = pool.accounts[slot as usize].as_ref().unwrap();
            let span = acct.meta.len() - acct.head;
            assert_eq!(span, 2 * m + 15, "expected active_span = 145 at M = 65");
            assert_eq!(pool.max_active_span(), 145);
            assert_eq!(span.div_ceil(64), 3);

            // Verify each pinned offset is live at its exact runtime rel = idx - head.
            pinned_rels
                .iter()
                .map(|&target_rel| {
                    let digest = acct1_live
                        .iter()
                        .find_map(|&(r, d)| (r == target_rel).then_some(d))
                        .expect("pinned rel must be live");
                    let &(d_slot, seq_num) = pool.by_digest.get(&digest).expect("live in index");
                    assert_eq!(d_slot, slot);
                    let idx = seq_num.wrapping_sub(acct.base_seq) as usize;
                    assert_eq!(idx - acct.head, target_rel);
                    digest
                })
                .collect()
        };

        let excl_set: HashSet<Sha256Digest> = boundary_excl.iter().copied().collect();
        let expected = oracle.select(128, range.clone(), &excl_set);
        let (ref_d, ref_slots) =
            select_serial_reference_with_slots(&shared.0.read(), 128, range.clone(), &excl_set);
        assert_eq!(ref_d, expected);

        let snap_par =
            shared.select_excluding_slices_snapshot(128, range.clone(), &[&boundary_excl], &par);
        let snap_seq =
            shared.select_excluding_slices_snapshot(128, range.clone(), &[&boundary_excl], &seq);
        let got_par: Vec<_> = snap_par.submissions.iter().map(|(d, _)| *d).collect();
        let got_seq: Vec<_> = snap_seq.submissions.iter().map(|(d, _)| *d).collect();
        let got_iter: Vec<_> = shared
            .select_excluding(128, range, boundary_excl.iter().copied())
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        assert_eq!(got_par, expected);
        assert_eq!(got_seq, expected);
        assert_eq!(got_iter, expected);
        assert_eq!(snap_par.acct_slots, ref_slots);
        assert_eq!(snap_seq.acct_slots, ref_slots);
        for d in &boundary_excl {
            assert!(!got_par.contains(d));
            assert!(!got_iter.contains(d));
        }
    }

    #[test]
    fn select_excluding_single_and_multi_thread_match_across_batches_and_tombstones() {
        // 300 accounts x ~12 live entries with interior tombstones and >= 512 excluded digests
        // in slice_a so Step 2 splits across batches. Each max uses a fresh Rayon(4) strategy so
        // the adaptive policy deterministically runs Step 4 in 4 parallel Rounds batches (killing
        // batch-major merge mutants) and Step 5b in parallel chunks for max > MATERIALIZE_CHUNK.
        let seq = commonware_parallel::Sequential;
        let r1 = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(1)),
        )
        .unwrap();
        let shared = SharedPool::new(24, 8192);
        let range = Epoch::zero()..=Epoch::new(1);

        let mut slice_a = Vec::new();
        let mut slice_b = Vec::new();
        let mut tombstones = Vec::new();
        for acct_idx in 0..300u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&acct_idx.to_le_bytes());
            let account = Account::from_bytes(key);
            for nonce in 0..14u64 {
                let epoch = if nonce == 13 { 2 } else { nonce % 2 };
                let sub = make_sub_account(account, epoch, nonce);
                let d = sub.transaction.digest();
                assert_eq!(shared.insert(sub), InsertResult::Inserted);
                if acct_idx % 2 == 0 && (nonce == 2 || nonce == 5) {
                    tombstones.push(d);
                } else if nonce == 0 || (acct_idx % 2 == 1 && nonce == 1) || nonce == 3 {
                    slice_a.push(d);
                } else if acct_idx % 5 == 0 && nonce == 4 {
                    slice_b.push(d);
                }
            }
        }
        assert!(
            slice_a.len() >= 512,
            "slice_a must have >= 512 digests so Step 2 splits across batches"
        );
        shared.on_executed(Height::new(1), tombstones);

        let excl_set: HashSet<Sha256Digest> = slice_a.iter().chain(&slice_b).copied().collect();
        for max in [0, 1, 63, 64, 65, 299, 300, 301, 1000, 2048, 2049, 10_000] {
            let r4 = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
            )
            .unwrap();
            let (ref_d, ref_slots) =
                select_serial_reference_with_slots(&shared.0.read(), max, range.clone(), &excl_set);
            let s_seq = shared.select_excluding_slices_snapshot(
                max,
                range.clone(),
                &[&slice_a, &slice_b],
                &seq,
            );
            let s_r1 = shared.select_excluding_slices_snapshot(
                max,
                range.clone(),
                &[&slice_a, &slice_b],
                &r1,
            );
            let s_r4 = shared.select_excluding_slices_snapshot(
                max,
                range.clone(),
                &[&slice_a, &slice_b],
                &r4,
            );
            let d_seq: Vec<_> = s_seq.submissions.iter().map(|(d, _)| *d).collect();
            let d_r1: Vec<_> = s_r1.submissions.iter().map(|(d, _)| *d).collect();
            let d_r4: Vec<_> = s_r4.submissions.iter().map(|(d, _)| *d).collect();
            assert_eq!(d_seq, ref_d, "seq digest mismatch at max={max}");
            assert_eq!(d_r1, ref_d, "rayon(1) digest mismatch at max={max}");
            assert_eq!(d_r4, ref_d, "rayon(4) digest mismatch at max={max}");
            assert_eq!(
                s_seq.acct_slots, ref_slots,
                "seq slots mismatch at max={max}"
            );
            assert_eq!(
                s_r1.acct_slots, ref_slots,
                "rayon(1) slots mismatch at max={max}"
            );
            assert_eq!(
                s_r4.acct_slots, ref_slots,
                "rayon(4) slots mismatch at max={max}"
            );
        }

        // Wide single-round case: 2,500 eligible accounts (> MATERIALIZE_CHUNK = 2,048) with
        // max = 3,000 so round 0 alone exceeds 2,048 and Step 5b splits into 2 chunks in parallel.
        let wide = SharedPool::new(4, 8192);
        let mut wide_excl = Vec::new();
        for acct_idx in 0..2500u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&acct_idx.to_le_bytes());
            let account = Account::from_bytes(key);
            for nonce in 0..2u64 {
                let sub = make_sub_account(account, 0, nonce);
                let d = sub.transaction.digest();
                assert_eq!(wide.insert(sub), InsertResult::Inserted);
                if acct_idx < 600 && nonce == 0 {
                    wide_excl.push(d);
                }
            }
        }
        let wide_set: HashSet<Sha256Digest> = wide_excl.iter().copied().collect();
        let (wide_ref_d, wide_ref_slots) =
            select_serial_reference_with_slots(&wide.0.read(), 3000, range.clone(), &wide_set);
        assert_eq!(wide_ref_d.len(), 3000);
        let wide_r4 = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
        )
        .unwrap();
        let wide_snap = wide.select_excluding_slices_snapshot(3000, range, &[&wide_excl], &wide_r4);
        let wide_got: Vec<_> = wide_snap.submissions.iter().map(|(d, _)| *d).collect();
        assert_eq!(wide_got, wide_ref_d);
        assert_eq!(wide_snap.acct_slots, wide_ref_slots);
    }

    #[test]
    fn select_excluding_deep_single_and_few_accounts_match_reference() {
        // Legal extreme shapes: (1) a single very deep account (10,000 entries under
        // Pool::new(usize::MAX, 20_000)) and (2) 6 deep accounts (1,500 to 2,500 entries deep,
        // 12,000 total), exercising the single-account fast path, Flat CSR batch scan, Step 4
        // multi-batch splits with scaled min_batch_accts, and flat Step 5b chunking.
        let range = Epoch::zero()..=Epoch::zero();
        let seq = commonware_parallel::Sequential;

        // Case 1: single deep account with tombstones and >= 512 exclusions.
        let single = SharedPool::new(usize::MAX, 20_000);
        let mut s_excl = Vec::new();
        let mut s_tomb = Vec::new();
        let acct0 = Account::from_bytes([1u8; 32]);
        for nonce in 0..10_000u64 {
            let sub = make_sub_account(acct0, 0, nonce);
            let d = sub.transaction.digest();
            assert_eq!(single.insert(sub), InsertResult::Inserted);
            if nonce > 0 && nonce % 17 == 0 {
                s_tomb.push(d);
            } else if nonce % 13 == 0 {
                s_excl.push(d);
            }
        }
        single.on_executed(Height::new(1), s_tomb);
        assert!(s_excl.len() >= 512);
        let s_set: HashSet<Sha256Digest> = s_excl.iter().copied().collect();
        for max in [64, 2048, 2049, 5000, 10_000] {
            let r4 = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
            )
            .unwrap();
            let (ref_d, ref_slots) =
                select_serial_reference_with_slots(&single.0.read(), max, range.clone(), &s_set);
            let snap_par =
                single.select_excluding_slices_snapshot(max, range.clone(), &[&s_excl], &r4);
            let snap_seq =
                single.select_excluding_slices_snapshot(max, range.clone(), &[&s_excl], &seq);
            let got_par: Vec<_> = snap_par.submissions.iter().map(|(d, _)| *d).collect();
            let got_seq: Vec<_> = snap_seq.submissions.iter().map(|(d, _)| *d).collect();
            assert_eq!(got_par, ref_d, "single deep par mismatch at max={max}");
            assert_eq!(got_seq, ref_d, "single deep seq mismatch at max={max}");
            assert_eq!(snap_par.acct_slots, ref_slots);
            assert_eq!(snap_seq.acct_slots, ref_slots);
        }

        // Case 2: 6 deep accounts (1,500 to 2,500 entries deep, 12,000 total); Step 4 splits
        // across 4 Rayon batches for max >= 6 (at max = 1 the batch floor is 4, so Step 4 runs
        // as one batch).
        let few = SharedPool::new(usize::MAX, 20_000);
        let mut f_excl = Vec::new();
        let mut f_tomb = Vec::new();
        for acct_idx in 0..6u8 {
            let acct = Account::from_bytes([acct_idx + 10; 32]);
            let depth = 1500 + (acct_idx as u64) * 200; // asymmetric depths to test cursor retirement
            for nonce in 0..depth {
                let sub = make_sub_account(acct, 0, nonce);
                let d = sub.transaction.digest();
                assert_eq!(few.insert(sub), InsertResult::Inserted);
                if nonce > 0 && nonce % 23 == 0 {
                    f_tomb.push(d);
                } else if acct_idx % 2 == 0 && nonce % 11 == 0 {
                    f_excl.push(d);
                }
            }
        }
        few.on_executed(Height::new(1), f_tomb);
        let f_set: HashSet<Sha256Digest> = f_excl.iter().copied().collect();
        for max in [1, 6, 7, 500, 2049, 5000, 15_000] {
            let r4 = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
            )
            .unwrap();
            let (ref_d, ref_slots) =
                select_serial_reference_with_slots(&few.0.read(), max, range.clone(), &f_set);
            let snap_par =
                few.select_excluding_slices_snapshot(max, range.clone(), &[&f_excl], &r4);
            let snap_seq =
                few.select_excluding_slices_snapshot(max, range.clone(), &[&f_excl], &seq);
            let got_par: Vec<_> = snap_par.submissions.iter().map(|(d, _)| *d).collect();
            let got_seq: Vec<_> = snap_seq.submissions.iter().map(|(d, _)| *d).collect();
            assert_eq!(got_par, ref_d, "few deep par mismatch at max={max}");
            assert_eq!(got_seq, ref_d, "few deep seq mismatch at max={max}");
            assert_eq!(snap_par.acct_slots, ref_slots);
            assert_eq!(snap_seq.acct_slots, ref_slots);
        }
    }

    #[test]
    fn select_excluding_reports_work_multipliers_to_strategy() {
        use commonware_utils::sync::Mutex;

        #[derive(Clone, Debug, Default)]
        struct RecordingStrategy {
            batch_calls: Arc<Mutex<Vec<(usize, usize)>>>,
            mult_calls: Arc<Mutex<Vec<(usize, usize)>>>,
        }

        impl Strategy for RecordingStrategy {
            fn spawn<F, T>(
                &self,
                len: usize,
                f: F,
            ) -> impl core::future::Future<Output = T> + Send + 'static + use<F, T>
            where
                F: FnOnce(Self) -> T + Send + 'static,
                T: Send + 'static,
            {
                let this = self.clone();
                commonware_parallel::Sequential.spawn(len, move |_| f(this))
            }

            fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
            where
                R: Send,
                SEQ: FnOnce() -> R + Send,
                PAR: FnOnce() -> R + Send,
            {
                commonware_parallel::Sequential.run(len, serial, parallel)
            }

            fn try_run<R, E, SEQ, PAR>(
                &self,
                len: usize,
                serial: SEQ,
                parallel: PAR,
            ) -> Result<R, E>
            where
                R: Send,
                E: Send,
                SEQ: FnOnce() -> Result<R, E> + Send,
                PAR: FnOnce() -> Result<R, E> + Send,
            {
                commonware_parallel::Sequential.try_run(len, serial, parallel)
            }

            fn run_batches<R, F>(
                &self,
                len: usize,
                minimum_batch_len: core::num::NonZeroUsize,
                multiplier: usize,
                run: F,
            ) -> R
            where
                R: Send,
                F: for<'scope> FnOnce(commonware_parallel::Batches<'scope, Self>) -> R + Send,
            {
                self.batch_calls.lock().push((len, multiplier));
                match self.try_run_batches(len, minimum_batch_len, multiplier, |batches| {
                    Ok::<_, core::convert::Infallible>(run(batches))
                }) {
                    Ok(res) => res,
                    Err(e) => match e {},
                }
            }

            fn fold_init<I, INIT, T, R, ID, F, RD>(
                &self,
                iter: I,
                init: INIT,
                identity: ID,
                fold_op: F,
                reduce_op: RD,
            ) -> R
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                INIT: Fn() -> T + Send + Sync,
                T: Send,
                R: Send,
                ID: Fn() -> R + Send + Sync,
                F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
                RD: Fn(R, R) -> R + Send + Sync,
            {
                commonware_parallel::Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
            }

            fn try_fold<I, R, E, ID, F, RD>(
                &self,
                iter: I,
                identity: ID,
                fold_op: F,
                reduce_op: RD,
            ) -> Result<R, E>
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                R: Send,
                E: Send,
                ID: Fn() -> R + Send + Sync,
                F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
                RD: Fn(R, R) -> R + Send + Sync,
            {
                commonware_parallel::Sequential.try_fold(iter, identity, fold_op, reduce_op)
            }

            fn map_init_collect_vec_with_multiplier<I, INIT, T, F, R>(
                &self,
                iter: I,
                multiplier: usize,
                init: INIT,
                map_op: F,
            ) -> Vec<R>
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                INIT: Fn() -> T + Send + Sync,
                T: Send,
                F: Fn(&mut T, I::Item) -> R + Send + Sync,
                R: Send,
            {
                let items: Vec<I::Item> = iter.into_iter().collect();
                self.mult_calls.lock().push((items.len(), multiplier));
                commonware_parallel::Sequential.map_init_collect_vec(items, init, map_op)
            }

            fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
            where
                A: FnOnce() -> RA + Send,
                B: FnOnce() -> RB + Send,
                RA: Send,
                RB: Send,
            {
                commonware_parallel::Sequential.join(a, b)
            }

            fn sort_by<T, C>(&self, items: &mut [T], compare: C)
            where
                T: Send,
                C: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
            {
                commonware_parallel::Sequential.sort_by(items, compare)
            }

            fn sort_unstable_by<T, C>(&self, items: &mut [T], compare: C)
            where
                T: Send,
                C: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
            {
                commonware_parallel::Sequential.sort_unstable_by(items, compare)
            }
        }

        // 100 accounts x 30 entries = 3000 entries; selecting 2500 flattens into 2500 pairs and
        // chunks at MATERIALIZE_CHUNK = 2048 into ceil(2500 / 2048) = 2 chunks.
        let shared = SharedPool::new(40, 4096);
        let mut excl = Vec::new();
        for acct_idx in 0..100u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&acct_idx.to_le_bytes());
            let account = Account::from_bytes(key);
            for nonce in 0..30u64 {
                let sub = make_sub_account(account, 0, nonce);
                if nonce < 2 {
                    excl.push(sub.transaction.digest());
                }
                assert_eq!(shared.insert(sub), InsertResult::Inserted);
            }
        }

        let strat = RecordingStrategy::default();
        let snap = shared.select_excluding_slices_snapshot(
            2500,
            Epoch::zero()..=Epoch::zero(),
            &[&excl],
            &strat,
        );
        assert_eq!(snap.submissions.len(), 2500);

        // Step 2 reports excl.len() (200, mult=1). Step 4 bounds work by max + est_excl_skipped =
        // 2500 + 200 = 2700 -> per_acct_work = 2700 / 100 = 27.
        let batches = strat.batch_calls.lock().clone();
        assert_eq!(batches, vec![(200, 1), (100, 27)]);

        // Step 5b chunks 2500 flattened pairs into 2 chunks (2048 + 452), multiplier = 2500 / 2.
        let mults = strat.mult_calls.lock().clone();
        assert_eq!(mults, vec![(2, 1250)]);

        // A small max (64) on the same populated pool must report much smaller Step 4 work
        // (est_scan = 64 + 128 = 192 -> per_acct_work = 1 vs 27) so it cannot share a policy
        // bucket with full-block selections, and Step 5b stays on the single-chunk fast path.
        strat.batch_calls.lock().clear();
        strat.mult_calls.lock().clear();
        let small = shared.select_excluding_slices_snapshot(
            64,
            Epoch::zero()..=Epoch::zero(),
            &[&excl],
            &strat,
        );
        assert_eq!(small.submissions.len(), 64);
        assert_eq!(*strat.batch_calls.lock(), vec![(200, 1), (100, 1)]);
        assert!(strat.mult_calls.lock().is_empty());
    }

    #[test]
    fn select_excluding_rounds_word_boundary_and_mixed_flat_rounds_batches() {
        let range = Epoch::zero()..=Epoch::zero();
        let seq = commonware_parallel::Sequential;

        // Case 1: wide Rounds batches (300 accounts / 4 Rayon threads = 75 > FLAT_BATCH_ACCOUNTS)
        // where accounts span > 64 entries and exclude rel == 64 (word 1, bit 0).
        let wide = SharedPool::new(80, 30_000);
        let mut wide_excl = Vec::new();
        let mut rel64_digests = Vec::new();
        for acct_idx in 0..300u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&acct_idx.to_le_bytes());
            let account = Account::from_bytes(key);
            let depth = if acct_idx % 30 == 0 { 70u64 } else { 4u64 };
            for nonce in 0..depth {
                let sub = make_sub_account(account, 0, nonce);
                let d = sub.transaction.digest();
                assert_eq!(wide.insert(sub), InsertResult::Inserted);
                if depth == 70 && nonce == 64 {
                    wide_excl.push(d);
                    rel64_digests.push(d);
                } else if depth == 70 && nonce == 63 {
                    wide_excl.push(d);
                }
            }
        }
        {
            let pool = wide.0.read();
            for &d in &rel64_digests {
                let &(slot, seq_num) = pool.by_digest.get(&d).expect("live in index");
                let acct = pool.accounts[slot as usize].as_ref().unwrap();
                let idx = seq_num.wrapping_sub(acct.base_seq) as usize;
                assert_eq!(
                    idx - acct.head,
                    64,
                    "expected exact rel == 64 in wide batch"
                );
            }
        }
        let wide_set: HashSet<Sha256Digest> = wide_excl.iter().copied().collect();
        for max in [500, 2500] {
            let r4 = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
            )
            .unwrap();
            let (ref_d, ref_slots) =
                select_serial_reference_with_slots(&wide.0.read(), max, range.clone(), &wide_set);
            let snap_par =
                wide.select_excluding_slices_snapshot(max, range.clone(), &[&wide_excl], &r4);
            let snap_seq =
                wide.select_excluding_slices_snapshot(max, range.clone(), &[&wide_excl], &seq);
            let got_par: Vec<_> = snap_par.submissions.iter().map(|(d, _)| *d).collect();
            let got_seq: Vec<_> = snap_seq.submissions.iter().map(|(d, _)| *d).collect();
            assert_eq!(got_par, ref_d, "wide Rounds par mismatch at max={max}");
            assert_eq!(got_seq, ref_d, "wide Rounds seq mismatch at max={max}");
            assert_eq!(snap_par.acct_slots, ref_slots);
            assert_eq!(snap_seq.acct_slots, ref_slots);
            for d in &rel64_digests {
                assert!(!got_par.contains(d));
            }
        }

        // Case 2: mixed Rounds + Flat batches in one selection. 129 accounts split into 2
        // balanced batches give 65 accounts (> 64, Rounds) and 64 accounts (<= 64, Flat).
        let mixed = SharedPool::new(16, 4096);
        let mut mixed_excl = Vec::new();
        let mut mixed_tomb = Vec::new();
        for acct_idx in 0..129u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&acct_idx.to_le_bytes());
            let account = Account::from_bytes(key);
            let depth = 1 + (acct_idx % 9) as u64;
            for nonce in 0..depth {
                let sub = make_sub_account(account, 0, nonce);
                let d = sub.transaction.digest();
                assert_eq!(mixed.insert(sub), InsertResult::Inserted);
                if depth > 3 && nonce == 1 {
                    mixed_tomb.push(d);
                } else if acct_idx % 4 == 0 && nonce == 0 {
                    mixed_excl.push(d);
                }
            }
        }
        mixed.on_executed(Height::new(1), mixed_tomb);
        let mixed_set: HashSet<Sha256Digest> = mixed_excl.iter().copied().collect();
        for max in [100, 129, 200, 400, 2000] {
            let r2 = commonware_parallel::Rayon::new(
                commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(2)),
            )
            .unwrap();
            let (ref_d, ref_slots) =
                select_serial_reference_with_slots(&mixed.0.read(), max, range.clone(), &mixed_set);
            let snap_par =
                mixed.select_excluding_slices_snapshot(max, range.clone(), &[&mixed_excl], &r2);
            let snap_seq =
                mixed.select_excluding_slices_snapshot(max, range.clone(), &[&mixed_excl], &seq);
            let got_par: Vec<_> = snap_par.submissions.iter().map(|(d, _)| *d).collect();
            let got_seq: Vec<_> = snap_seq.submissions.iter().map(|(d, _)| *d).collect();
            assert_eq!(
                got_par, ref_d,
                "mixed Flat+Rounds par mismatch at max={max}"
            );
            assert_eq!(
                got_seq, ref_d,
                "mixed Flat+Rounds seq mismatch at max={max}"
            );
            assert_eq!(snap_par.acct_slots, ref_slots);
            assert_eq!(snap_seq.acct_slots, ref_slots);
        }
    }
}
