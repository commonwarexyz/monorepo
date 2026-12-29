//! Conflict-graph scheduler (Union-Find connected components + LPT bin packing) and Strict Access
//! List enforcement (charging gas and reverting on undeclared state accesses rather than dropping
//! transactions for free).

use crate::state::PreloadedDb;
use ahash::{AHashMap, AHashSet};
use alloy_primitives::{Address, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, DatabaseRef},
};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
    fmt,
};

/// State access enforcement mode for parallel lane execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccessMode {
    /// Dynamic EVM execution with proposer-built EIP-7928 Block Access Lists (default).
    #[default]
    Dynamic,
    /// Strict declared-access mode: any undeclared account or storage slot access causes the
    /// transaction to revert and pay gas (never silently dropped for free).
    Strict,
}

/// Declared state access footprint for a single transaction (used by the conflict scheduler and
/// [`StrictAccessDb`]).
#[derive(Clone, Debug, Default)]
pub struct DeclaredAccess {
    /// Transaction index within the candidate batch.
    pub tx_index: usize,
    /// Estimated gas weight for LPT bin packing.
    pub gas_weight: u64,
    /// Accounts declared or implicitly touched (sender, target, access list, AA/escrow/7702).
    pub accounts: BTreeSet<Address>,
    /// Specific `(address, slot)` pairs declared or implicitly touched.
    pub storage_slots: BTreeSet<(Address, U256)>,
}

/// A deterministic bin of transaction indices assigned to a parallel worker.
///
/// Every connected conflict component stays strictly within a single bin in ascending `tx_index`
/// order, so bins are completely disjoint and execute concurrently with zero locks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledBin {
    /// Ordered transaction indices belonging to this bin.
    pub tx_indices: Vec<usize>,
    /// Total estimated gas weight assigned to this bin.
    pub total_gas_weight: u64,
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let grand = self.parent[self.parent[x]];
            self.parent[x] = grand;
            x = grand;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] = self.rank[ra].saturating_add(1);
        }
    }
}

/// Partitions `accesses` into connected conflict components via Union-Find and packs components
/// into at most `num_bins` bins via Longest-Processing-Time-First (LPT) scheduling.
///
/// Two transactions share an edge if they touch the same account or the same `(address, slot)`.
/// Within each returned bin, transactions preserve their original ascending `tx_index` order.
pub fn schedule_conflict_groups(accesses: &[DeclaredAccess], num_bins: usize) -> Vec<ScheduledBin> {
    let n = accesses.len();
    if n == 0 {
        return Vec::new();
    }
    let bins_count = num_bins.max(1);
    let mut uf = UnionFind::new(n);

    let mut owner_by_account: AHashMap<Address, usize> = AHashMap::new();
    let mut owner_by_slot: AHashMap<(Address, U256), usize> = AHashMap::new();

    for (pos, decl) in accesses.iter().enumerate() {
        for &addr in &decl.accounts {
            if let Some(&prev) = owner_by_account.get(&addr) {
                uf.union(prev, pos);
            } else {
                owner_by_account.insert(addr, pos);
            }
        }
        for &(addr, slot) in &decl.storage_slots {
            if let Some(&prev) = owner_by_slot.get(&(addr, slot)) {
                uf.union(prev, pos);
            } else {
                owner_by_slot.insert((addr, slot), pos);
            }
        }
    }

    // Group transactions by connected-component root.
    let mut components: AHashMap<usize, (u64, Vec<usize>)> = AHashMap::new();
    for (pos, decl) in accesses.iter().enumerate() {
        let root = uf.find(pos);
        let entry = components.entry(root).or_insert_with(|| (0, Vec::new()));
        entry.0 = entry.0.saturating_add(decl.gas_weight.max(21_000));
        entry.1.push(decl.tx_index);
    }

    // Sort components deterministically by descending weight, breaking ties by lowest tx_index.
    let mut sorted_components: Vec<(u64, Vec<usize>)> = components
        .into_values()
        .map(|(w, mut idxs)| {
            idxs.sort_unstable();
            (w, idxs)
        })
        .collect();
    sorted_components.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1[0].cmp(&b.1[0])));

    // LPT bin packing using a min-heap of `(current_load, bin_id)`.
    let actual_bins = bins_count.min(sorted_components.len());
    let mut bins = vec![ScheduledBin::default(); actual_bins];
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> =
        (0..actual_bins).map(|id| Reverse((0u64, id))).collect();

    for (weight, idxs) in sorted_components {
        let Reverse((load, bin_id)) = heap.pop().expect("non-empty heap");
        let new_load = load.saturating_add(weight);
        bins[bin_id].tx_indices.extend(idxs);
        bins[bin_id].total_gas_weight = new_load;
        heap.push(Reverse((new_load, bin_id)));
    }

    for bin in &mut bins {
        bin.tx_indices.sort_unstable();
    }
    bins
}

/// Error returned by [`StrictAccessDb`] when a transaction in [`AccessMode::Strict`] accesses an
/// undeclared account or storage slot.
///
/// The execution harness translates this into a reverted transaction that still charges full
/// transaction gas (preventing free griefing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrictAccessViolation {
    /// Undeclared account read.
    UndeclaredAccount(Address),
    /// Undeclared storage slot read.
    UndeclaredStorage(Address, U256),
}

impl fmt::Display for StrictAccessViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UndeclaredAccount(a) => write!(f, "strict AL violation: undeclared account {a}"),
            Self::UndeclaredStorage(a, s) => {
                write!(f, "strict AL violation: undeclared storage ({a}, {s:#x})")
            }
        }
    }
}

impl std::error::Error for StrictAccessViolation {}

/// [`DatabaseRef`] wrapper enforcing [`AccessMode::Strict`] declared account and storage bounds.
#[derive(Clone)]
pub struct StrictAccessDb {
    inner: PreloadedDb,
    allowed_accounts: AHashSet<Address>,
    allowed_storage: AHashSet<(Address, U256)>,
}

impl StrictAccessDb {
    /// Wraps `inner`, allowing reads only to `allowed_accounts` and `allowed_storage`.
    pub fn new(
        inner: PreloadedDb,
        allowed_accounts: impl IntoIterator<Item = Address>,
        allowed_storage: impl IntoIterator<Item = (Address, U256)>,
    ) -> Self {
        Self {
            inner,
            allowed_accounts: allowed_accounts.into_iter().collect(),
            allowed_storage: allowed_storage.into_iter().collect(),
        }
    }
}

impl DatabaseRef for StrictAccessDb {
    type Error = StrictAccessViolation;

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if !self.allowed_accounts.contains(address) {
            return Err(StrictAccessViolation::UndeclaredAccount(*address));
        }
        Ok(self.inner.get_account(address).expect("infallible"))
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        Ok(self.inner.get_code_by_hash(code_hash).expect("infallible"))
    }

    fn get_storage(&self, address: &Address, index: &U256) -> Result<U256, Self::Error> {
        if !self.allowed_storage.contains(&(*address, *index)) {
            return Err(StrictAccessViolation::UndeclaredStorage(*address, *index));
        }
        Ok(self.inner.get_storage(address, index).expect("infallible"))
    }

    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        Ok(self.inner.get_block_hash(number).expect("infallible"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    #[test]
    fn union_find_lpt_groups_conflicts_and_balances_bins() {
        let a = address!("000000000000000000000000000000000000000a");
        let b = address!("000000000000000000000000000000000000000b");
        let c = address!("000000000000000000000000000000000000000c");
        let d = address!("000000000000000000000000000000000000000d");

        // tx 0 touches {a}, tx 1 touches {b}, tx 2 touches {a, c} -> {0, 2} share component;
        // tx 3 touches {d} -> independent component.
        let accesses = vec![
            DeclaredAccess {
                tx_index: 0,
                gas_weight: 100_000,
                accounts: BTreeSet::from([a]),
                storage_slots: BTreeSet::new(),
            },
            DeclaredAccess {
                tx_index: 1,
                gas_weight: 120_000,
                accounts: BTreeSet::from([b]),
                storage_slots: BTreeSet::new(),
            },
            DeclaredAccess {
                tx_index: 2,
                gas_weight: 80_000,
                accounts: BTreeSet::from([a, c]),
                storage_slots: BTreeSet::new(),
            },
            DeclaredAccess {
                tx_index: 3,
                gas_weight: 70_000,
                accounts: BTreeSet::from([d]),
                storage_slots: BTreeSet::new(),
            },
        ];

        let bins = schedule_conflict_groups(&accesses, 2);
        assert_eq!(bins.len(), 2);
        // Component {0, 2} (weight 180k) must stay together in one bin; {1} (120k) + {3} (70k) = 190k in the other.
        let has_0_and_2 = bins.iter().any(|bin| bin.tx_indices == vec![0, 2]);
        let has_1_and_3 = bins.iter().any(|bin| bin.tx_indices == vec![1, 3]);
        assert!(has_0_and_2, "conflicting txs 0 and 2 must be in same bin");
        assert!(
            has_1_and_3,
            "independent txs 1 and 3 must pack into second bin"
        );
    }
}
