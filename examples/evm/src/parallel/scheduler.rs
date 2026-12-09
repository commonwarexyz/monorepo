//! Single-pass `O(T + A)` dependency-based wave scheduler.
//!
//! Because block transactions already have a canonical sequential order
//! `0..T`, all data dependencies strictly point forward (`i < j`). That means
//! the input is **already topologically ordered**, so we never build a
//! dependency graph or run Kahn's algorithm / DFS topological sort.
//!
//! Instead, a single linear pass tracks `(last_write_wave, last_read_wave)`
//! per accessed resource in a flat hash map:
//!
//! | Hazard | Previous tx `i` | Current tx `j` | Required ordering |
//! | --- | --- | --- | --- |
//! | RAR | Read | Read | None (same wave, parallel) |
//! | RAW | Write | Read | `wave[j] >= wave[i] + 1` |
//! | WAR | Read | Write | `wave[j] >= wave[i] + 1` |
//! | WAW | Write | Write | `wave[j] >= wave[i] + 1` |
//!
//! The resulting waves are stored in a flat Compressed Sparse Row (CSR) layout
//! (`wave_offsets` + `ordered_tx_indices`) with zero per-wave heap allocations.

use crate::{
    evm::VALIDATOR_PRECOMPILE_ADDRESS,
    state::{BlockAccessPlan, SNAPSHOT_SHARDS, ShardBucketRanges, account_shard, storage_shard},
    types::{AccessMode, UnsignedTx},
};
use ahash::AHashMap;
use alloy_primitives::{Address, U256};
use commonware_parallel::Strategy;

const PARALLEL_BUCKETS: usize = SNAPSHOT_SHARDS;
const ROLE_NONE: u8 = 0;
const ROLE_EOA_SENDER: u8 = 1;
const ROLE_EOA_DEST: u8 = 2;
const ROLE_EOA_BOTH: u8 = 3;

#[derive(Clone, Copy)]
struct AccTouch {
    addr: Address,
    tx_idx: u32,
    is_write: bool,
    role: u8,
}

#[derive(Clone, Copy)]
struct StoTouch {
    key: (Address, U256),
    tx_idx: u32,
    is_write: bool,
}

struct ChunkExtract {
    acc_buckets: [Vec<AccTouch>; PARALLEL_BUCKETS],
    sto_buckets: Option<Box<[Vec<StoTouch>; PARALLEL_BUCKETS]>>,
    eoa_eligible: bool,
}

#[derive(Clone, Copy)]
struct BucketMark {
    ever_written: bool,
    last_tx_idx: u32,
    multi_tx: bool,
    write_slot: u32,
    conflict_id: u32,
}

#[derive(Clone, Copy)]
struct ConflictTouch {
    tx_idx: u32,
    local_cid: u32,
    is_write: bool,
}

struct AccBucketResult {
    writable: Vec<Address>,
    read_only: Vec<Address>,
    eoa_refs: Vec<(u32, u8, u32)>,
    local_conflicts: u32,
    conflicts: Vec<ConflictTouch>,
}

struct StoBucketResult {
    writable: Vec<(Address, U256)>,
    read_only: Vec<(Address, U256)>,
    local_conflicts: u32,
    conflicts: Vec<ConflictTouch>,
}

#[inline]
fn acc_bucket(addr: &Address) -> usize {
    account_shard(addr)
}

#[inline]
fn sto_bucket(addr: &Address, slot: &U256) -> usize {
    storage_shard(addr, slot)
}

/// Latest wave bounds (`wave_index + 1`, where `0` means untouched)
/// plus cumulative write tracking so access planning and wave scheduling fuse
/// into a single linear pass.
const UNASSIGNED_SLOT: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct AccessWatermark {
    last_write_next_wave: u32,
    last_read_next_wave: u32,
    ever_written: bool,
    write_slot: u32,
}

impl Default for AccessWatermark {
    #[inline]
    fn default() -> Self {
        Self {
            last_write_next_wave: 0,
            last_read_next_wave: 0,
            ever_written: false,
            write_slot: UNASSIGNED_SLOT,
        }
    }
}

/// Flat CSR schedule partitioning `0..T` into conflict-free parallel waves,
/// optionally accompanied by disjoint connected-component worker bins for
/// single-dispatch parallel execution of multi-wave workloads (e.g. CLOBs).
#[derive(Clone, Debug, Default, Eq)]
pub struct WaveSchedule {
    /// Prefix-sum offsets into `ordered_tx_indices`; length is `num_waves + 1`.
    wave_offsets: Vec<usize>,
    /// Transaction indices grouped contiguously by wave.
    ordered_tx_indices: Vec<usize>,
    /// Optional LPT-balanced worker bins of disjoint conflict components.
    /// Each component's tx indices appear contiguously in strictly ascending
    /// order, and no two bins share any ever-written resource.
    component_bins: Option<Vec<Vec<usize>>>,
}

impl PartialEq for WaveSchedule {
    fn eq(&self, other: &Self) -> bool {
        self.wave_offsets == other.wave_offsets
            && self.ordered_tx_indices == other.ordered_tx_indices
    }
}

impl WaveSchedule {
    /// Computes the optimal minimum-depth conflict-free wave schedule in
    /// `O(T + A)` time and `O(T + U)` space (where `T` = transactions,
    /// `A` = total access entries, `U` = unique resources).
    pub fn build<'a>(txs: &'a [(Address, &'a UnsignedTx)]) -> Self {
        Self::plan_and_schedule_inner(txs.iter().copied(), None, None, 0, 0).1
    }

    /// Fuses BlockAccessPlan construction and WaveSchedule generation
    /// into a single O(T + A) pass with compact split hash maps (20-byte
    /// account keys and lazy storage map untouched on pure EOA blocks).
    pub fn plan_and_schedule<'a>(
        txs: impl ExactSizeIterator<Item = (Address, &'a UnsignedTx)>,
        extra_writable_accounts: impl IntoIterator<Item = Address>,
        extra_writable_storage: impl IntoIterator<Item = (Address, U256)>,
        max_participants: usize,
        validator_key_words: usize,
    ) -> (BlockAccessPlan, Self) {
        Self::plan_and_schedule_inner(
            txs,
            Some(extra_writable_accounts.into_iter().collect()),
            Some(extra_writable_storage.into_iter().collect()),
            max_participants,
            validator_key_words,
        )
    }

    /// Parallel 64-bucket access planning and single-wave conflict detection
    /// with exact fallback to [`Self::plan_and_schedule`] whenever any RAW,
    /// WAR, or WAW hazard, CREATE transaction, or precompile access is seen.
    pub fn plan_and_schedule_parallel<S: Strategy>(
        strategy: &S,
        txs: &[(Address, &UnsignedTx)],
        extra_writable_accounts: Vec<Address>,
        extra_writable_storage: Vec<(Address, U256)>,
        max_participants: usize,
        validator_key_words: usize,
    ) -> (BlockAccessPlan, Self) {
        if txs.len() >= 256
            && extra_writable_accounts.is_empty()
            && extra_writable_storage.is_empty()
            && let Some(fast) = Self::try_plan_and_schedule_parallel(strategy, txs)
        {
            return fast;
        }
        Self::plan_and_schedule_inner(
            txs.iter().copied(),
            Some(extra_writable_accounts),
            Some(extra_writable_storage),
            max_participants,
            validator_key_words,
        )
    }

    fn try_plan_and_schedule_parallel<S: Strategy>(
        strategy: &S,
        txs: &[(Address, &UnsignedTx)],
    ) -> Option<(BlockAccessPlan, Self)> {
        let n = txs.len();
        let chunk_size = n.div_ceil(24).max(128);
        let ranges: Vec<std::ops::Range<usize>> = (0..n)
            .step_by(chunk_size)
            .map(|s| s..(s + chunk_size).min(n))
            .collect();

        // Step 1: Parallel chunk extraction & 16-bucket pre-allocated scatter.
        let chunks: Vec<ChunkExtract> = strategy
            .try_map_collect_vec(&ranges, |range| {
                let per_bucket_cap = (range.len() * 2)
                    .div_ceil(PARALLEL_BUCKETS)
                    .saturating_add(8);
                let mut acc_buckets: [Vec<AccTouch>; PARALLEL_BUCKETS] =
                    std::array::from_fn(|_| Vec::with_capacity(per_bucket_cap));
                let mut sto_buckets: Option<Box<[Vec<StoTouch>; PARALLEL_BUCKETS]>> = None;
                let mut eoa_eligible = true;

                for idx in range.clone() {
                    let (sender, tx) = txs[idx];
                    let tx_idx = idx as u32;
                    let Some(to_addr) = tx.to else {
                        return Err(());
                    };
                    let fast_entry = match tx.access_list.as_slice() {
                        [e0] if e0.address != VALIDATOR_PRECOMPILE_ADDRESS
                            && e0.storage_keys.len() <= 1 =>
                        {
                            Some(e0)
                        }
                        [e0, e1]
                            if e0.address == sender
                                && e0.storage_keys.is_empty()
                                && e1.address != VALIDATOR_PRECOMPILE_ADDRESS
                                && e1.storage_keys.len() <= 1 =>
                        {
                            Some(e1)
                        }
                        [e0, e1]
                            if e1.address == sender
                                && e1.storage_keys.is_empty()
                                && e0.address != VALIDATOR_PRECOMPILE_ADDRESS
                                && e0.storage_keys.len() <= 1 =>
                        {
                            Some(e0)
                        }
                        _ => None,
                    };

                    if let Some(entry) = fast_entry {
                        let target = entry.address;
                        let target_is_write = entry.account_mode.is_write();
                        if let Some(&(slot, mode)) = entry.storage_keys.first() {
                            eoa_eligible = false;
                            acc_buckets[acc_bucket(&sender)].push(AccTouch {
                                addr: sender,
                                tx_idx,
                                is_write: true,
                                role: ROLE_NONE,
                            });
                            if target != sender {
                                acc_buckets[acc_bucket(&target)].push(AccTouch {
                                    addr: target,
                                    tx_idx,
                                    is_write: target_is_write,
                                    role: ROLE_NONE,
                                });
                            }
                            let sto = sto_buckets.get_or_insert_with(|| {
                                let cap = range.len().div_ceil(PARALLEL_BUCKETS).saturating_add(8);
                                Box::new(std::array::from_fn(|_| Vec::with_capacity(cap)))
                            });
                            sto[sto_bucket(&target, &slot)].push(StoTouch {
                                key: (target, slot),
                                tx_idx,
                                is_write: mode.is_write(),
                            });
                        } else if eoa_eligible
                            && tx.data.is_empty()
                            && to_addr == target
                            && target.as_slice()[..18] != [0u8; 18]
                            && target_is_write
                        {
                            if sender == target {
                                acc_buckets[acc_bucket(&sender)].push(AccTouch {
                                    addr: sender,
                                    tx_idx,
                                    is_write: true,
                                    role: ROLE_EOA_BOTH,
                                });
                            } else {
                                acc_buckets[acc_bucket(&sender)].push(AccTouch {
                                    addr: sender,
                                    tx_idx,
                                    is_write: true,
                                    role: ROLE_EOA_SENDER,
                                });
                                acc_buckets[acc_bucket(&target)].push(AccTouch {
                                    addr: target,
                                    tx_idx,
                                    is_write: true,
                                    role: ROLE_EOA_DEST,
                                });
                            }
                        } else {
                            eoa_eligible = false;
                            acc_buckets[acc_bucket(&sender)].push(AccTouch {
                                addr: sender,
                                tx_idx,
                                is_write: true,
                                role: ROLE_NONE,
                            });
                            if target != sender {
                                acc_buckets[acc_bucket(&target)].push(AccTouch {
                                    addr: target,
                                    tx_idx,
                                    is_write: target_is_write,
                                    role: ROLE_NONE,
                                });
                            }
                        }
                    } else {
                        eoa_eligible = false;
                        acc_buckets[acc_bucket(&sender)].push(AccTouch {
                            addr: sender,
                            tx_idx,
                            is_write: true,
                            role: ROLE_NONE,
                        });
                        for entry in &tx.access_list {
                            if entry.address == VALIDATOR_PRECOMPILE_ADDRESS {
                                return Err(());
                            }
                            acc_buckets[acc_bucket(&entry.address)].push(AccTouch {
                                addr: entry.address,
                                tx_idx,
                                is_write: entry.account_mode.is_write(),
                                role: ROLE_NONE,
                            });
                            if !entry.storage_keys.is_empty() {
                                let sto = sto_buckets.get_or_insert_with(|| {
                                    let cap =
                                        range.len().div_ceil(PARALLEL_BUCKETS).saturating_add(8);
                                    Box::new(std::array::from_fn(|_| Vec::with_capacity(cap)))
                                });
                                for &(slot, mode) in &entry.storage_keys {
                                    sto[sto_bucket(&entry.address, &slot)].push(StoTouch {
                                        key: (entry.address, slot),
                                        tx_idx,
                                        is_write: mode.is_write(),
                                    });
                                }
                            }
                        }
                    }
                }

                Ok::<_, ()>(ChunkExtract {
                    acc_buckets,
                    sto_buckets,
                    eoa_eligible,
                })
            })
            .ok()?;

        let all_eoa_eligible = chunks.iter().all(|c| c.eoa_eligible);
        let has_any_storage = chunks.iter().any(|c| c.sto_buckets.is_some());
        let bucket_ids: [usize; PARALLEL_BUCKETS] = std::array::from_fn(|b| b);

        // Step 2a: Parallel L1-resident account deduplication and conflict extraction.
        let acc_results: Vec<AccBucketResult> = strategy.map_collect_vec(&bucket_ids, |&b| {
            let est: usize = chunks.iter().map(|c| c.acc_buckets[b].len()).sum();
            if est == 0 {
                return AccBucketResult {
                    writable: Vec::new(),
                    read_only: Vec::new(),
                    eoa_refs: Vec::new(),
                    local_conflicts: 0,
                    conflicts: Vec::new(),
                };
            }
            let mut map: AHashMap<Address, BucketMark> = AHashMap::with_capacity(est);
            let mut writable = Vec::with_capacity(est);
            let mut eoa_refs = if all_eoa_eligible {
                Vec::with_capacity(est)
            } else {
                Vec::new()
            };
            let mut has_conflict = false;

            for chunk in &chunks {
                for touch in &chunk.acc_buckets[b] {
                    let mark = map.entry(touch.addr).or_insert(BucketMark {
                        ever_written: touch.is_write,
                        last_tx_idx: touch.tx_idx,
                        multi_tx: false,
                        write_slot: UNASSIGNED_SLOT,
                        conflict_id: UNASSIGNED_SLOT,
                    });
                    if mark.last_tx_idx != touch.tx_idx {
                        mark.multi_tx = true;
                        mark.last_tx_idx = touch.tx_idx;
                    }
                    mark.ever_written |= touch.is_write;
                    if mark.ever_written && mark.multi_tx {
                        has_conflict = true;
                    }
                    if touch.is_write && mark.write_slot == UNASSIGNED_SLOT {
                        let slot = writable.len() as u32;
                        writable.push(touch.addr);
                        mark.write_slot = slot;
                    }
                    if all_eoa_eligible && !has_conflict && touch.role != ROLE_NONE {
                        eoa_refs.push((touch.tx_idx, touch.role, mark.write_slot));
                    }
                }
            }

            let mut local_conflicts = 0u32;
            let mut conflicts = Vec::new();
            if has_conflict {
                eoa_refs.clear();
                for mark in map.values_mut() {
                    if mark.ever_written && mark.multi_tx {
                        mark.conflict_id = local_conflicts;
                        local_conflicts += 1;
                    }
                }
                conflicts.reserve(est);
                for chunk in &chunks {
                    for touch in &chunk.acc_buckets[b] {
                        let cid = map[&touch.addr].conflict_id;
                        if cid != UNASSIGNED_SLOT {
                            conflicts.push(ConflictTouch {
                                tx_idx: touch.tx_idx,
                                local_cid: cid,
                                is_write: touch.is_write,
                            });
                        }
                    }
                }
            }

            let mut read_only = Vec::new();
            if writable.len() < map.len() {
                read_only.reserve(map.len() - writable.len());
                for (addr, mark) in map {
                    if !mark.ever_written {
                        read_only.push(addr);
                    }
                }
            }
            AccBucketResult {
                writable,
                read_only,
                eoa_refs,
                local_conflicts,
                conflicts,
            }
        });

        // Step 2b: Parallel L1-resident storage deduplication and conflict extraction.
        let sto_results: Vec<StoBucketResult> = if has_any_storage {
            strategy.map_collect_vec(&bucket_ids, |&b| {
                let est: usize = chunks
                    .iter()
                    .filter_map(|c| c.sto_buckets.as_ref().map(|s| s[b].len()))
                    .sum();
                if est == 0 {
                    return StoBucketResult {
                        writable: Vec::new(),
                        read_only: Vec::new(),
                        local_conflicts: 0,
                        conflicts: Vec::new(),
                    };
                }
                let mut map: AHashMap<(Address, U256), BucketMark> = AHashMap::with_capacity(est);
                let mut has_conflict = false;
                for chunk in &chunks {
                    let Some(sto) = &chunk.sto_buckets else {
                        continue;
                    };
                    for touch in &sto[b] {
                        let mark = map.entry(touch.key).or_insert(BucketMark {
                            ever_written: touch.is_write,
                            last_tx_idx: touch.tx_idx,
                            multi_tx: false,
                            write_slot: UNASSIGNED_SLOT,
                            conflict_id: UNASSIGNED_SLOT,
                        });
                        if mark.last_tx_idx != touch.tx_idx {
                            mark.multi_tx = true;
                            mark.last_tx_idx = touch.tx_idx;
                        }
                        mark.ever_written |= touch.is_write;
                        if mark.ever_written && mark.multi_tx {
                            has_conflict = true;
                        }
                    }
                }

                let mut local_conflicts = 0u32;
                let mut conflicts = Vec::new();
                if has_conflict {
                    for mark in map.values_mut() {
                        if mark.ever_written && mark.multi_tx {
                            mark.conflict_id = local_conflicts;
                            local_conflicts += 1;
                        }
                    }
                    conflicts.reserve(est);
                    for chunk in &chunks {
                        let Some(sto) = &chunk.sto_buckets else {
                            continue;
                        };
                        for touch in &sto[b] {
                            let cid = map[&touch.key].conflict_id;
                            if cid != UNASSIGNED_SLOT {
                                conflicts.push(ConflictTouch {
                                    tx_idx: touch.tx_idx,
                                    local_cid: cid,
                                    is_write: touch.is_write,
                                });
                            }
                        }
                    }
                }

                let mut writable = Vec::with_capacity(map.len());
                let mut read_only = Vec::new();
                for (key, mark) in map {
                    if mark.ever_written {
                        writable.push(key);
                    } else {
                        read_only.push(key);
                    }
                }
                StoBucketResult {
                    writable,
                    read_only,
                    local_conflicts,
                    conflicts,
                }
            })
        } else {
            Vec::new()
        };

        // Step 3: Stitch bucket plans and compute either 1-wave fast path or
        // flat-array O(T + E_conflict) multi-wave schedule (zero HashMap probes).
        let mut acc_offsets = [0u32; PARALLEL_BUCKETS];
        let mut total_w = 0usize;
        let mut total_r = 0usize;
        let mut total_conflicts = 0u32;
        let mut total_conflict_edges = 0usize;
        let mut acc_cid_offsets = [0u32; PARALLEL_BUCKETS];
        for (b, res) in acc_results.iter().enumerate() {
            acc_offsets[b] = total_w as u32;
            total_w += res.writable.len();
            total_r += res.read_only.len();
            acc_cid_offsets[b] = total_conflicts;
            total_conflicts += res.local_conflicts;
            total_conflict_edges += res.conflicts.len();
        }
        let mut sto_cid_offsets = [0u32; PARALLEL_BUCKETS];
        let mut sto_w_tot = 0usize;
        let mut sto_r_tot = 0usize;
        for (b, res) in sto_results.iter().enumerate() {
            sto_w_tot += res.writable.len();
            sto_r_tot += res.read_only.len();
            sto_cid_offsets[b] = total_conflicts;
            total_conflicts += res.local_conflicts;
            total_conflict_edges += res.conflicts.len();
        }

        let build_fast_slots = total_conflicts == 0
            && all_eoa_eligible
            && total_r == 0
            && sto_w_tot == 0
            && sto_r_tot == 0;
        let mut writable_accounts = Vec::with_capacity(total_w);
        let mut read_only_accounts = Vec::with_capacity(total_r);
        let mut eoa_fast_slots = if build_fast_slots {
            vec![(UNASSIGNED_SLOT, UNASSIGNED_SLOT); n]
        } else {
            Vec::new()
        };

        let mut tx_edge_counts = if total_conflicts > 0 {
            vec![0u32; n + 1]
        } else {
            Vec::new()
        };
        let mut acc_conflict_vecs: Vec<(u32, Vec<ConflictTouch>)> = if total_conflicts > 0 {
            Vec::with_capacity(PARALLEL_BUCKETS)
        } else {
            Vec::new()
        };

        let mut acc_rw_ranges: [std::ops::Range<usize>; PARALLEL_BUCKETS] =
            std::array::from_fn(|_| 0..0);
        let mut acc_ro_ranges: [std::ops::Range<usize>; PARALLEL_BUCKETS] =
            std::array::from_fn(|_| 0..0);
        for (b, res) in acc_results.into_iter().enumerate() {
            let base = acc_offsets[b];
            let w_start = writable_accounts.len();
            writable_accounts.extend(res.writable);
            acc_rw_ranges[b] = w_start..writable_accounts.len();
            let r_start = read_only_accounts.len();
            read_only_accounts.extend(res.read_only);
            acc_ro_ranges[b] = r_start..read_only_accounts.len();
            if build_fast_slots {
                for (tx_idx, role, local_slot) in res.eoa_refs {
                    let g = base + local_slot;
                    let slot_pair = &mut eoa_fast_slots[tx_idx as usize];
                    match role {
                        ROLE_EOA_SENDER => slot_pair.0 = g,
                        ROLE_EOA_DEST => slot_pair.1 = g,
                        ROLE_EOA_BOTH => {
                            slot_pair.0 = g;
                            slot_pair.1 = g;
                        }
                        _ => {}
                    }
                }
            } else if !res.conflicts.is_empty() {
                for c in &res.conflicts {
                    tx_edge_counts[c.tx_idx as usize] += 1;
                }
                acc_conflict_vecs.push((acc_cid_offsets[b], res.conflicts));
            }
        }

        let mut writable_storage = Vec::with_capacity(sto_w_tot);
        let mut read_only_storage = Vec::with_capacity(sto_r_tot);
        let mut sto_rw_ranges: [std::ops::Range<usize>; PARALLEL_BUCKETS] =
            std::array::from_fn(|_| 0..0);
        let mut sto_ro_ranges: [std::ops::Range<usize>; PARALLEL_BUCKETS] =
            std::array::from_fn(|_| 0..0);
        let mut sto_conflict_vecs: Vec<(u32, Vec<ConflictTouch>)> = if total_conflicts > 0 {
            Vec::with_capacity(PARALLEL_BUCKETS)
        } else {
            Vec::new()
        };
        for (b, res) in sto_results.into_iter().enumerate() {
            let w_start = writable_storage.len();
            writable_storage.extend(res.writable);
            sto_rw_ranges[b] = w_start..writable_storage.len();
            let r_start = read_only_storage.len();
            read_only_storage.extend(res.read_only);
            sto_ro_ranges[b] = r_start..read_only_storage.len();
            if !res.conflicts.is_empty() {
                for c in &res.conflicts {
                    tx_edge_counts[c.tx_idx as usize] += 1;
                }
                sto_conflict_vecs.push((sto_cid_offsets[b], res.conflicts));
            }
        }

        let plan = BlockAccessPlan {
            read_only_accounts,
            writable_accounts,
            read_only_storage,
            writable_storage,
            eoa_fast_slots: build_fast_slots.then_some(eoa_fast_slots),
            shard_buckets: Some(Box::new(ShardBucketRanges {
                acc_ro: acc_ro_ranges,
                acc_rw: acc_rw_ranges,
                sto_ro: sto_ro_ranges,
                sto_rw: sto_rw_ranges,
            })),
        };

        if total_conflicts == 0 {
            let schedule = Self {
                wave_offsets: vec![0, n],
                ordered_tx_indices: (0..n).collect(),
                component_bins: None,
            };
            return Some((plan, schedule));
        }

        // Counting-sort conflict touches into CSR by tx_idx, then assign exact
        // waves with a flat L1-resident watermark array (zero HashMap probes).
        let mut tx_edge_offsets = vec![0usize; n + 1];
        let mut acc_off = 0usize;
        for i in 0..n {
            tx_edge_offsets[i] = acc_off;
            acc_off += tx_edge_counts[i] as usize;
        }
        tx_edge_offsets[n] = acc_off;
        let mut cursor = tx_edge_offsets[..n].to_vec();
        let mut edges = vec![0u32; total_conflict_edges];
        for (cid_base, list) in acc_conflict_vecs.into_iter().chain(sto_conflict_vecs) {
            for c in list {
                let pos = cursor[c.tx_idx as usize];
                cursor[c.tx_idx as usize] = pos + 1;
                edges[pos] = ((cid_base + c.local_cid) << 1) | u32::from(c.is_write);
            }
        }

        let mut watermarks = vec![(0u32, 0u32); total_conflicts as usize];
        let mut tx_waves = vec![0u32; n];
        let mut max_wave = 0u32;
        for tx_idx in 0..n {
            let start = tx_edge_offsets[tx_idx];
            let end = tx_edge_offsets[tx_idx + 1];
            if start == end {
                continue;
            }
            let slice = &edges[start..end];
            let mut wave = 0u32;
            for &packed in slice {
                let cid = (packed >> 1) as usize;
                let is_write = (packed & 1) != 0;
                let (lw, lr) = watermarks[cid];
                wave = if is_write {
                    wave.max(lw).max(lr)
                } else {
                    wave.max(lw)
                };
            }
            let next_wave = wave + 1;
            for &packed in slice {
                let cid = (packed >> 1) as usize;
                let is_write = (packed & 1) != 0;
                let wm = &mut watermarks[cid];
                if is_write {
                    wm.0 = wm.0.max(next_wave);
                } else {
                    wm.1 = wm.1.max(next_wave);
                }
            }
            tx_waves[tx_idx] = wave;
            max_wave = max_wave.max(wave);
        }

        let num_waves = (max_wave as usize) + 1;
        let mut counts = vec![0usize; num_waves];
        for &w in &tx_waves {
            counts[w as usize] += 1;
        }
        let mut wave_offsets = Vec::with_capacity(num_waves + 1);
        let mut offset = 0usize;
        wave_offsets.push(0);
        for c in &counts {
            offset += *c;
            wave_offsets.push(offset);
        }
        let mut wave_cursor = wave_offsets[..num_waves].to_vec();
        let mut ordered_tx_indices = vec![0usize; n];
        for (tx_idx, &w) in tx_waves.iter().enumerate() {
            let slot = wave_cursor[w as usize];
            ordered_tx_indices[slot] = tx_idx;
            wave_cursor[w as usize] = slot + 1;
        }

        // Connected-component decomposition via O(T + E_conflict) Union-Find.
        // Because `edges` contains every resource that is both ever-written and
        // touched by >= 2 txs (excluding shared read-only contract accounts),
        // distinct connected components share zero RAW/WAR/WAW hazards and can
        // execute concurrently in a single Rayon dispatch without wave barriers.
        let component_bins = Self::build_component_bins(
            n,
            total_conflicts as usize,
            &tx_edge_offsets,
            &edges,
            &counts,
        );

        Some((
            plan,
            Self {
                wave_offsets,
                ordered_tx_indices,
                component_bins,
            },
        ))
    }

    fn build_component_bins(
        n: usize,
        total_conflicts: usize,
        tx_edge_offsets: &[usize],
        edges: &[u32],
        wave_counts: &[usize],
    ) -> Option<Vec<Vec<usize>>> {
        const MAX_BINS: usize = 24;
        const SEQ_WAVE_THRESHOLD: usize = 24;

        #[inline]
        const fn uf_find(parent: &mut [u32], mut x: u32) -> u32 {
            while parent[x as usize] != x {
                let gp = parent[parent[x as usize] as usize];
                parent[x as usize] = gp;
                x = gp;
            }
            x
        }

        let mut parent: Vec<u32> = (0..n as u32).collect();
        let mut cid_owner = vec![UNASSIGNED_SLOT; total_conflicts];
        for tx_idx in 0..n {
            let start = tx_edge_offsets[tx_idx];
            let end = tx_edge_offsets[tx_idx + 1];
            if start == end {
                continue;
            }
            let mut root_tx = uf_find(&mut parent, tx_idx as u32);
            for &packed in &edges[start..end] {
                let cid = (packed >> 1) as usize;
                let owner = cid_owner[cid];
                if owner == UNASSIGNED_SLOT {
                    cid_owner[cid] = root_tx;
                } else {
                    let root_owner = uf_find(&mut parent, owner);
                    if root_owner != root_tx {
                        let (lo, hi) = if root_owner < root_tx {
                            (root_owner, root_tx)
                        } else {
                            (root_tx, root_owner)
                        };
                        parent[hi as usize] = lo;
                        root_tx = lo;
                    }
                    cid_owner[cid] = root_tx;
                }
            }
        }

        let mut root_to_comp = vec![UNASSIGNED_SLOT; n];
        let mut comp_sizes: Vec<u32> = Vec::new();
        for tx_idx in 0..n {
            let root = uf_find(&mut parent, tx_idx as u32) as usize;
            let cid = root_to_comp[root];
            if cid == UNASSIGNED_SLOT {
                let next = comp_sizes.len() as u32;
                root_to_comp[root] = next;
                comp_sizes.push(1);
            } else {
                comp_sizes[cid as usize] += 1;
            }
        }

        let num_comps = comp_sizes.len();
        if num_comps < 2 {
            return None;
        }

        // Compare single-dispatch component critical path against wave-by-wave.
        let num_bins = num_comps.min(MAX_BINS);
        let mut comp_order: Vec<usize> = (0..num_comps).collect();
        comp_order.sort_unstable_by(|&a, &b| comp_sizes[b].cmp(&comp_sizes[a]));
        let mut bin_loads = [0usize; MAX_BINS];
        let mut comp_to_bin = vec![0u8; num_comps];
        for &comp_id in &comp_order {
            let mut best = 0usize;
            let mut best_load = bin_loads[0];
            for (b, &load) in bin_loads.iter().enumerate().take(num_bins).skip(1) {
                if load < best_load {
                    best = b;
                    best_load = load;
                }
            }
            comp_to_bin[comp_id] = best as u8;
            bin_loads[best] += comp_sizes[comp_id] as usize;
        }
        let max_bin_len = bin_loads[..num_bins].iter().copied().max().unwrap_or(n);

        let mut wave_crit_path = 0usize;
        let mut par_waves = 0usize;
        for &wc in wave_counts {
            if wc <= SEQ_WAVE_THRESHOLD {
                wave_crit_path += wc;
            } else {
                wave_crit_path += wc.div_ceil(MAX_BINS);
                par_waves += 1;
            }
        }
        // Each extra parallel wave incurs a Rayon barrier, FlatDiff merge, and
        // worker EVM re-instantiation (~8 txs equivalent on critical path).
        if max_bin_len > wave_crit_path.saturating_add(par_waves.saturating_mul(8)) {
            return None;
        }

        // Populate each bin in strictly ascending tx_idx order (which guarantees
        // every component's transactions execute in exact canonical order).
        let mut bins: Vec<Vec<usize>> = (0..num_bins)
            .map(|b| Vec::with_capacity(bin_loads[b]))
            .collect();
        for tx_idx in 0..n {
            let root = uf_find(&mut parent, tx_idx as u32) as usize;
            let comp_id = root_to_comp[root] as usize;
            let bin_id = comp_to_bin[comp_id] as usize;
            bins[bin_id].push(tx_idx);
        }
        Some(bins)
    }

    fn plan_and_schedule_inner<'a>(
        txs: impl ExactSizeIterator<Item = (Address, &'a UnsignedTx)>,
        extra_writable_accounts: Option<Vec<Address>>,
        extra_writable_storage: Option<Vec<(Address, U256)>>,
        max_participants: usize,
        validator_key_words: usize,
    ) -> (BlockAccessPlan, Self) {
        let build_plan = extra_writable_accounts.is_some();
        let n = txs.len();

        let mut acc_tracker: AHashMap<Address, AccessWatermark> =
            AHashMap::with_capacity(n.saturating_mul(2).max(16));
        let mut sto_tracker: AHashMap<(Address, U256), AccessWatermark> = AHashMap::new();
        let mut precompile_mark = AccessWatermark::default();
        let mut precompile_mode: Option<AccessMode> = None;

        let mut writable_accounts: Vec<Address> = if build_plan {
            Vec::with_capacity(n.saturating_mul(2).max(16))
        } else {
            Vec::new()
        };
        let mut has_extra_seeds = false;

        #[inline]
        fn mark_written(
            mark: &mut AccessWatermark,
            addr: Address,
            build_plan: bool,
            writable_accounts: &mut Vec<Address>,
        ) -> u32 {
            if !mark.ever_written {
                mark.ever_written = true;
                if build_plan {
                    let slot = writable_accounts.len() as u32;
                    writable_accounts.push(addr);
                    mark.write_slot = slot;
                }
            }
            mark.write_slot
        }

        if let Some(extras) = extra_writable_accounts {
            if !extras.is_empty() {
                has_extra_seeds = true;
            }
            for addr in extras {
                let mark = acc_tracker.entry(addr).or_default();
                mark_written(mark, addr, build_plan, &mut writable_accounts);
            }
        }
        if let Some(extras) = extra_writable_storage
            && !extras.is_empty()
        {
            has_extra_seeds = true;
            sto_tracker.reserve(extras.len());
            for key in extras {
                sto_tracker.entry(key).or_default().ever_written = true;
            }
        }

        let mut tx_waves = Vec::with_capacity(n);
        let mut max_wave: u32 = 0;
        let mut all_eoa_fast_eligible = build_plan && !has_extra_seeds && n > 0;
        let mut eoa_fast_slots: Vec<(u32, u32)> = if all_eoa_fast_eligible {
            Vec::with_capacity(n)
        } else {
            Vec::new()
        };

        let mut acc_reads: Vec<Address> = Vec::with_capacity(8);
        let mut acc_writes: Vec<Address> = Vec::with_capacity(8);
        let mut sto_reads: Vec<(Address, U256)> = Vec::with_capacity(8);
        let mut sto_writes: Vec<(Address, U256)> = Vec::with_capacity(8);

        for (sender, tx) in txs {
            // Fast path: non-CREATE tx with 1 or 2 access-list entries where any
            // second entry is the implicit sender (with no storage keys) and the
            // target entry is non-precompile with <= 1 storage slot. Covers 99.9%
            // of EOA transfers ([sender, to] or [to]) and single-slot contract calls.
            let fast_entry = if tx.to.is_some() {
                match tx.access_list.as_slice() {
                    [e0] if e0.address != VALIDATOR_PRECOMPILE_ADDRESS
                        && e0.storage_keys.len() <= 1 =>
                    {
                        Some(e0)
                    }
                    [e0, e1]
                        if e0.address == sender
                            && e0.storage_keys.is_empty()
                            && e1.address != VALIDATOR_PRECOMPILE_ADDRESS
                            && e1.storage_keys.len() <= 1 =>
                    {
                        Some(e1)
                    }
                    [e0, e1]
                        if e1.address == sender
                            && e1.storage_keys.is_empty()
                            && e0.address != VALIDATOR_PRECOMPILE_ADDRESS
                            && e0.storage_keys.len() <= 1 =>
                    {
                        Some(e0)
                    }
                    _ => None,
                }
            } else {
                None
            };

            if let Some(entry) = fast_entry {
                let target = entry.address;
                let target_is_write = entry.account_mode.is_write();

                // Single-probe optimistic watermark update: touches each key once in
                // the conflict-free common case, only re-probing sender/target if a
                // later resource forces a higher wave.
                let sm = acc_tracker.entry(sender).or_default();
                let mut wave = sm.last_write_next_wave.max(sm.last_read_next_wave);
                let sender_tentative = wave + 1;
                sm.last_write_next_wave = sm.last_write_next_wave.max(sender_tentative);
                let sender_slot = mark_written(sm, sender, build_plan, &mut writable_accounts);

                let mut target_tentative = 0u32;
                let dest_slot = if target != sender {
                    let tm = acc_tracker.entry(target).or_default();
                    wave = if target_is_write {
                        wave.max(tm.last_write_next_wave)
                            .max(tm.last_read_next_wave)
                    } else {
                        wave.max(tm.last_write_next_wave)
                    };
                    target_tentative = wave + 1;
                    if target_is_write {
                        tm.last_write_next_wave = tm.last_write_next_wave.max(target_tentative);
                        mark_written(tm, target, build_plan, &mut writable_accounts)
                    } else {
                        tm.last_read_next_wave = tm.last_read_next_wave.max(target_tentative);
                        UNASSIGNED_SLOT
                    }
                } else {
                    sender_slot
                };

                if let Some(&(slot, mode)) = entry.storage_keys.first() {
                    all_eoa_fast_eligible = false;
                    if sto_tracker.is_empty() {
                        sto_tracker.reserve(n);
                    }
                    let km = sto_tracker.entry((target, slot)).or_default();
                    wave = if mode.is_write() {
                        wave.max(km.last_write_next_wave)
                            .max(km.last_read_next_wave)
                    } else {
                        wave.max(km.last_write_next_wave)
                    };
                    let next_wave = wave + 1;
                    if mode.is_write() {
                        km.last_write_next_wave = km.last_write_next_wave.max(next_wave);
                        km.ever_written = true;
                    } else {
                        km.last_read_next_wave = km.last_read_next_wave.max(next_wave);
                    }
                    if next_wave > sender_tentative {
                        let sm = acc_tracker.get_mut(&sender).expect("sender inserted");
                        sm.last_write_next_wave = sm.last_write_next_wave.max(next_wave);
                    }
                    if target != sender && next_wave > target_tentative {
                        let tm = acc_tracker.get_mut(&target).expect("target inserted");
                        if target_is_write {
                            tm.last_write_next_wave = tm.last_write_next_wave.max(next_wave);
                        } else {
                            tm.last_read_next_wave = tm.last_read_next_wave.max(next_wave);
                        }
                    }
                } else {
                    let next_wave = wave + 1;
                    if next_wave > sender_tentative {
                        let sm = acc_tracker.get_mut(&sender).expect("sender inserted");
                        sm.last_write_next_wave = sm.last_write_next_wave.max(next_wave);
                    }
                    if all_eoa_fast_eligible {
                        if wave == 0
                            && tx.data.is_empty()
                            && tx.to == Some(target)
                            && target.as_slice()[..18] != [0u8; 18]
                            && dest_slot != UNASSIGNED_SLOT
                        {
                            eoa_fast_slots.push((sender_slot, dest_slot));
                        } else {
                            all_eoa_fast_eligible = false;
                        }
                    }
                }

                tx_waves.push(wave);
                max_wave = max_wave.max(wave);
                continue;
            }
            all_eoa_fast_eligible = false;

            acc_reads.clear();
            acc_writes.clear();
            sto_reads.clear();
            sto_writes.clear();
            let mut tx_precompile_read = false;
            let mut tx_precompile_write = false;

            acc_writes.push(sender);
            if tx.to.is_none() {
                acc_writes.push(sender.create(tx.nonce));
            }

            for entry in &tx.access_list {
                match entry.account_mode {
                    AccessMode::Read => acc_reads.push(entry.address),
                    AccessMode::Write => acc_writes.push(entry.address),
                }
                if entry.address == VALIDATOR_PRECOMPILE_ADDRESS {
                    match entry.account_mode {
                        AccessMode::Read => {
                            tx_precompile_read = true;
                            if precompile_mode.is_none() {
                                precompile_mode = Some(AccessMode::Read);
                            }
                        }
                        AccessMode::Write => {
                            tx_precompile_write = true;
                            precompile_mode = Some(AccessMode::Write);
                        }
                    }
                }
                for &(slot, mode) in &entry.storage_keys {
                    match mode {
                        AccessMode::Read => sto_reads.push((entry.address, slot)),
                        AccessMode::Write => sto_writes.push((entry.address, slot)),
                    }
                }
            }

            let mut wave: u32 = 0;
            for addr in &acc_reads {
                if let Some(mark) = acc_tracker.get(addr) {
                    wave = wave.max(mark.last_write_next_wave);
                }
            }
            for addr in &acc_writes {
                if let Some(mark) = acc_tracker.get(addr) {
                    wave = wave
                        .max(mark.last_write_next_wave)
                        .max(mark.last_read_next_wave);
                }
            }
            if !sto_reads.is_empty() || !sto_writes.is_empty() {
                for key in &sto_reads {
                    if let Some(mark) = sto_tracker.get(key) {
                        wave = wave.max(mark.last_write_next_wave);
                    }
                }
                for key in &sto_writes {
                    if let Some(mark) = sto_tracker.get(key) {
                        wave = wave
                            .max(mark.last_write_next_wave)
                            .max(mark.last_read_next_wave);
                    }
                }
            }
            if tx_precompile_read {
                wave = wave.max(precompile_mark.last_write_next_wave);
            }
            if tx_precompile_write {
                wave = wave
                    .max(precompile_mark.last_write_next_wave)
                    .max(precompile_mark.last_read_next_wave);
            }

            let next_wave = wave + 1;
            for &addr in &acc_reads {
                let mark = acc_tracker.entry(addr).or_default();
                mark.last_read_next_wave = mark.last_read_next_wave.max(next_wave);
            }
            for &addr in &acc_writes {
                let mark = acc_tracker.entry(addr).or_default();
                mark.last_write_next_wave = mark.last_write_next_wave.max(next_wave);
                mark_written(mark, addr, build_plan, &mut writable_accounts);
            }
            if !sto_reads.is_empty() || !sto_writes.is_empty() {
                if sto_tracker.is_empty() {
                    sto_tracker.reserve(n);
                }
                for &key in &sto_reads {
                    let mark = sto_tracker.entry(key).or_default();
                    mark.last_read_next_wave = mark.last_read_next_wave.max(next_wave);
                }
                for &key in &sto_writes {
                    let mark = sto_tracker.entry(key).or_default();
                    mark.last_write_next_wave = mark.last_write_next_wave.max(next_wave);
                    mark.ever_written = true;
                }
            }
            if tx_precompile_read {
                precompile_mark.last_read_next_wave =
                    precompile_mark.last_read_next_wave.max(next_wave);
            }
            if tx_precompile_write {
                precompile_mark.last_write_next_wave =
                    precompile_mark.last_write_next_wave.max(next_wave);
            }

            tx_waves.push(wave);
            max_wave = max_wave.max(wave);
        }

        let plan = if build_plan {
            if let Some(mode) = precompile_mode {
                let is_write = mode.is_write();
                for slot in crate::evm::all_precompile_slots_for_words(
                    max_participants,
                    validator_key_words,
                ) {
                    let entry = sto_tracker
                        .entry((VALIDATOR_PRECOMPILE_ADDRESS, slot))
                        .or_default();
                    if is_write {
                        entry.ever_written = true;
                    }
                }
            }

            let mut read_only_accounts = Vec::new();
            if writable_accounts.len() < acc_tracker.len() {
                read_only_accounts.reserve(acc_tracker.len() - writable_accounts.len());
                for (addr, mark) in acc_tracker {
                    if !mark.ever_written {
                        read_only_accounts.push(addr);
                    }
                }
            }

            let mut read_only_storage = Vec::new();
            let mut writable_storage = Vec::with_capacity(sto_tracker.len());
            for (key, mark) in sto_tracker {
                if mark.ever_written {
                    writable_storage.push(key);
                } else {
                    read_only_storage.push(key);
                }
            }

            let fast_slots = if all_eoa_fast_eligible
                && max_wave == 0
                && read_only_accounts.is_empty()
                && read_only_storage.is_empty()
                && writable_storage.is_empty()
                && precompile_mode.is_none()
                && eoa_fast_slots.len() == n
            {
                Some(eoa_fast_slots)
            } else {
                None
            };

            BlockAccessPlan {
                read_only_accounts,
                writable_accounts,
                read_only_storage,
                writable_storage,
                eoa_fast_slots: fast_slots,
                shard_buckets: None,
            }
        } else {
            BlockAccessPlan::default()
        };

        let schedule = if n == 0 {
            Self::default()
        } else if max_wave == 0 {
            Self {
                wave_offsets: vec![0, n],
                ordered_tx_indices: (0..n).collect(),
                component_bins: None,
            }
        } else {
            let num_waves = max_wave as usize + 1;
            let mut wave_counts = vec![0usize; num_waves];
            for &w in &tx_waves {
                wave_counts[w as usize] += 1;
            }

            let mut wave_offsets = Vec::with_capacity(num_waves + 1);
            let mut sum = 0usize;
            wave_offsets.push(0);
            for count in wave_counts {
                sum += count;
                wave_offsets.push(sum);
            }

            let mut write_cursors = wave_offsets[..num_waves].to_vec();
            let mut ordered_tx_indices = vec![0usize; n];
            for (tx_idx, w) in tx_waves.into_iter().enumerate() {
                let pos = write_cursors[w as usize];
                ordered_tx_indices[pos] = tx_idx;
                write_cursors[w as usize] = pos + 1;
            }

            Self {
                wave_offsets,
                ordered_tx_indices,
                component_bins: None,
            }
        };

        (plan, schedule)
    }

    /// Optional disjoint connected-component worker bins for single-dispatch
    /// parallel execution without inter-wave barriers.
    #[inline]
    pub fn component_bins(&self) -> Option<&[Vec<usize>]> {
        self.component_bins.as_deref()
    }

    /// Number of sequential waves required.
    #[inline]
    pub const fn num_waves(&self) -> usize {
        self.wave_offsets.len().saturating_sub(1)
    }

    /// Returns an iterator over contiguous wave slices of transaction indices.
    pub fn waves(&self) -> impl Iterator<Item = &[usize]> {
        (0..self.num_waves())
            .map(|w| &self.ordered_tx_indices[self.wave_offsets[w]..self.wave_offsets[w + 1]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AccessListEntry;
    use alloy_primitives::Bytes;

    fn tx_with_access(nonce: u64, access_list: Vec<AccessListEntry>) -> UnsignedTx {
        UnsignedTx {
            chain_id: 13370,
            nonce,
            gas_limit: 50_000,
            max_fee_per_gas: 1_000_000_000,
            to: Some(Address::repeat_byte(0x01)),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list,
        }
    }

    #[test]
    fn shared_contract_reads_run_in_single_wave() {
        let contract = Address::repeat_byte(0xcc);
        let txs: Vec<(Address, UnsignedTx)> = (0..10u8)
            .map(|i| {
                let sender = Address::repeat_byte(i + 1);
                let tx = tx_with_access(
                    0,
                    vec![AccessListEntry::read(
                        contract,
                        vec![(U256::from(i), AccessMode::Write)],
                    )],
                );
                (sender, tx)
            })
            .collect();
        let refs: Vec<(Address, &UnsignedTx)> = txs.iter().map(|(a, t)| (*a, t)).collect();
        let schedule = WaveSchedule::build(&refs);
        // All 10 transactions read the same contract account and write disjoint slots -> 1 wave!
        assert_eq!(schedule.num_waves(), 1);
        assert_eq!(schedule.waves().next().unwrap().len(), 10);
    }

    #[test]
    fn raw_war_waw_hazards_separate_waves() {
        let contract = Address::repeat_byte(0xcc);
        let slot = U256::from(7);
        let s1 = Address::repeat_byte(1);
        let s2 = Address::repeat_byte(2);
        let s3 = Address::repeat_byte(3);
        let s4 = Address::repeat_byte(4);

        // tx0 writes slot, tx1 reads slot (RAW -> wave 1), tx2 reads slot (RAR with tx1 -> wave 1),
        // tx3 writes slot (WAR after tx1/tx2 -> wave 2).
        let t0 = tx_with_access(
            0,
            vec![AccessListEntry::read(
                contract,
                vec![(slot, AccessMode::Write)],
            )],
        );
        let t1 = tx_with_access(
            0,
            vec![AccessListEntry::read(
                contract,
                vec![(slot, AccessMode::Read)],
            )],
        );
        let t2 = tx_with_access(
            0,
            vec![AccessListEntry::read(
                contract,
                vec![(slot, AccessMode::Read)],
            )],
        );
        let t3 = tx_with_access(
            0,
            vec![AccessListEntry::read(
                contract,
                vec![(slot, AccessMode::Write)],
            )],
        );

        let refs = vec![(s1, &t0), (s2, &t1), (s3, &t2), (s4, &t3)];
        let schedule = WaveSchedule::build(&refs);
        let waves: Vec<&[usize]> = schedule.waves().collect();
        assert_eq!(waves, vec![&[0][..], &[1, 2][..], &[3][..]]);
    }

    #[test]
    fn parallel_plan_and_schedule_matches_sequential_on_disjoint_and_contended() {
        use ahash::AHashSet;
        use commonware_parallel::Rayon;
        use commonware_utils::NZUsize;

        let rayon = Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
            NZUsize!(4),
        ))
        .expect("rayon pool");

        // 1. 512 disjoint EOA transfers (including self-transfer).
        let mut eoa_txs = Vec::with_capacity(512);
        for i in 0..512u32 {
            let mut s = [0u8; 20];
            s[0..4].copy_from_slice(&(i + 1).to_be_bytes());
            s[19] = 1;
            let mut d = [0u8; 20];
            d[0..4].copy_from_slice(&(i + 10_000).to_be_bytes());
            d[19] = 2;
            let sender = Address::from(s);
            let dest = if i == 7 { sender } else { Address::from(d) };
            let tx = UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 26_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(dest),
                value: U256::from(100u64),
                data: Bytes::new(),
                access_list: vec![AccessListEntry::write(dest, Vec::new())],
            };
            eoa_txs.push((sender, tx));
        }
        let refs: Vec<(Address, &UnsignedTx)> = eoa_txs.iter().map(|(a, t)| (*a, t)).collect();
        let (seq_plan, seq_sched) =
            WaveSchedule::plan_and_schedule(refs.iter().copied(), [], [], 64, 1);
        let (par_plan, par_sched) =
            WaveSchedule::plan_and_schedule_parallel(&rayon, &refs, Vec::new(), Vec::new(), 64, 1);
        assert_eq!(seq_sched, par_sched);
        assert_eq!(par_sched.num_waves(), 1);
        assert_eq!(
            seq_plan
                .writable_accounts
                .iter()
                .copied()
                .collect::<AHashSet<_>>(),
            par_plan
                .writable_accounts
                .iter()
                .copied()
                .collect::<AHashSet<_>>()
        );
        let par_slots = par_plan.eoa_fast_slots.as_ref().expect("eoa_fast_slots");
        assert_eq!(par_slots.len(), refs.len());
        for (i, (sender, tx)) in refs.iter().enumerate() {
            let (s_idx, d_idx) = par_slots[i];
            assert_eq!(par_plan.writable_accounts[s_idx as usize], *sender);
            assert_eq!(par_plan.writable_accounts[d_idx as usize], tx.to.unwrap());
        }

        // 2. 512 parallel JIT contract calls sharing 1 read-only contract + disjoint slots.
        let contract = Address::repeat_byte(0xcc);
        let mut jit_txs = Vec::with_capacity(512);
        for i in 0..512u32 {
            let mut s = [0u8; 20];
            s[0..4].copy_from_slice(&(i + 1).to_be_bytes());
            s[19] = 3;
            let sender = Address::from(s);
            let tx = tx_with_access(
                0,
                vec![AccessListEntry::read(
                    contract,
                    vec![(U256::from(i + 1), AccessMode::Write)],
                )],
            );
            jit_txs.push((sender, tx));
        }
        let jrefs: Vec<(Address, &UnsignedTx)> = jit_txs.iter().map(|(a, t)| (*a, t)).collect();
        let (seq_p, seq_s) = WaveSchedule::plan_and_schedule(jrefs.iter().copied(), [], [], 64, 1);
        let (par_p, par_s) =
            WaveSchedule::plan_and_schedule_parallel(&rayon, &jrefs, Vec::new(), Vec::new(), 64, 1);
        assert_eq!(seq_s, par_s);
        assert_eq!(par_s.num_waves(), 1);
        assert_eq!(par_p.read_only_accounts, vec![contract]);
        assert_eq!(
            seq_p
                .writable_storage
                .iter()
                .copied()
                .collect::<AHashSet<_>>(),
            par_p
                .writable_storage
                .iter()
                .copied()
                .collect::<AHashSet<_>>()
        );

        // 3. Same-tx read+write after earlier tx read MUST detect WAR hazard and fall back.
        let shared = Address::repeat_byte(0xdd);
        jit_txs[10]
            .1
            .access_list
            .push(AccessListEntry::read(shared, Vec::new()));
        jit_txs[20]
            .1
            .access_list
            .push(AccessListEntry::read(shared, Vec::new()));
        jit_txs[20]
            .1
            .access_list
            .push(AccessListEntry::write(shared, Vec::new()));
        let crefs: Vec<(Address, &UnsignedTx)> = jit_txs.iter().map(|(a, t)| (*a, t)).collect();
        let (_, seq_cs) = WaveSchedule::plan_and_schedule(crefs.iter().copied(), [], [], 64, 1);
        let (_, par_cs) =
            WaveSchedule::plan_and_schedule_parallel(&rayon, &crefs, Vec::new(), Vec::new(), 64, 1);
        assert_eq!(seq_cs, par_cs);
        assert_eq!(par_cs.num_waves(), 2);
    }
}
