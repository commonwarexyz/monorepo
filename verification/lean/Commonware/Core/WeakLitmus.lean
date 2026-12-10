import Commonware.Core.WeakCorpus

/-!
# Litmus tests of the weak atomic semantics

Each fact runs every interleaving of a small program over the rules of Core/Weak.lean and is
checked by the kernel (decide +kernel). Locations 0, 1, 2 are atomic and start at the value
given, created by event 0, which every task has seen. Allocations p0, p1 are plain memory
written by event 0. Each task has registers r0, r1, r2.

A comment says what C++20 (and so Rust) allows. The model forbids an outcome C++20 allows in
two places, the two assumptions of TRUST.md: load buffering (lb), and a later access of a task
that another task sees before an earlier SeqCst access of the first task takes its place in
the order S (scWeak). Everything else agrees with C++20, including what it calls undefined (a
race reaches ub).
-/

namespace Commonware.Weak.Litmus

open Commonware.Weak Instr Commonware.Weak.Ord

/-! ## The corpus of the design (weak-orderings.md section 6) -/

-- C++20 allows both reads 0 with Relaxed accesses.
theorem sb_rlx : can [0, 0] (sb rlx) [[0, 0, 0], [0, 0, 0]] = true := by decide +kernel
-- C++20 allows both reads 0 with Release stores and Acquire loads.
theorem sb_ra : can [0, 0] (sb acqRel) [[0, 0, 0], [0, 0, 0]] = true := by decide +kernel
-- C++20 forbids both reads 0 when every access is SeqCst (the single order S).
theorem sb_sc : can [0, 0] (sb sc) [[0, 0, 0], [0, 0, 0]] (sc := true) = false := by
  decide +kernel

-- C++20 allows flag 1 and stale data with Relaxed accesses.
theorem mp_rlx : can [0, 0] (mp rlx rlx) [[0, 0, 0], [1, 0, 0]] = true := by decide +kernel
-- C++20 forbids flag 1 and stale data with a Release store and an Acquire load.
theorem mp_ra : can [0, 0] (mp rel acq) [[0, 0, 0], [1, 0, 0]] = false := by decide +kernel
-- C++20 allows flag 1 and the data with a Release store and an Acquire load.
theorem mp_ra_ok : can [0, 0] (mp rel acq) [[0, 0, 0], [1, 1, 0]] = true := by decide +kernel

-- C++20 allows both reads 1. RC11 and this model forbid it: the assumption of TRUST.md.
theorem lb_forbidden : can [0, 0] lb [[1, 0, 0], [1, 0, 0]] = false := by decide +kernel

-- C++20 forbids reading the second write and then the first.
theorem corr_forbidden : can [0] corr [[0, 0, 0], [2, 1, 0]] = false := by decide +kernel

-- C++20 allows final x = 1 and y = 1: a write may be placed before an older one in mo.
theorem ww2_allowed : (outcomes (sm [0, 0]) ww2).any (·.2.1 == [1, 1]) = true := by
  decide +kernel

-- C++20 allows the readers to disagree without SeqCst.
theorem iriw_allowed : can [0, 0] iriw [[0, 0, 0], [0, 0, 0], [1, 0, 0], [1, 0, 0]] = true := by
  decide +kernel

-- C++20: RMWs read the last value in mo, so the two ids differ.
theorem ids_distinct : (outcomes (sm [0]) ids).map (·.1) =
    [[[0, 0, 0], [1, 0, 0]], [[1, 0, 0], [0, 0, 0]]] := by decide +kernel

-- C++20: without the fence the free races the other holder's read (undefined).
theorem drop2_nofence_race : racy (sm [2]) (drop2 false) 1 = true := by decide +kernel
-- C++20: with the fence the free happens after both reads.
theorem drop2_fence_ok : racy (sm [2]) (drop2 true) 1 = false := by decide +kernel

set_option maxRecDepth 100000 in
-- C++20: the protocol of owner.rs (Acquire fast path, fence before the free) is race free.
theorem ownerDrop_ok : racy (sm [2]) (ownerDrop acq true) 1 = false := by decide +kernel
-- C++20: without the fence the free races.
theorem ownerDrop_nofence_race : racy (sm [2]) (ownerDrop acq false) 1 = true := by
  decide +kernel
set_option maxRecDepth 100000 in
-- C++20: with a Relaxed fast path the free races.
theorem ownerDrop_rlx_race : racy (sm [2]) (ownerDrop rlx true) 1 = true := by decide +kernel

/-! ## The referee's corpus (fences, release sequences, WRC, coherence, races, owner.rs) -/

-- C++20 [atomics.fences] forbids reading the flag and missing the data.
theorem L1_mpFence : can [0, 0] mpFence [[0, 0, 0], [1, 0, 0]] = false := by decide +kernel
-- C++20 allows reading the flag and the data.
theorem L1_mpFence_ok : can [0, 0] mpFence [[0, 0, 0], [1, 1, 0]] = true := by decide +kernel

-- C++20 allows the flag and stale data.
theorem L2_mpFenceNoAcq : can [0, 0] mpFenceNoAcq [[0, 0, 0], [1, 0, 0]] = true := by
  decide +kernel

-- C++20 forbids reading 2 and stale data: the RMW continues the release sequence.
theorem L3_relSeqRmw : never [0, 0, 0] relSeqRmw 2 [2, 0, 0] = true := by decide +kernel
-- C++20 allows reading 2 and the data.
theorem L3_relSeqRmw_ok :
    can [0, 0, 0] relSeqRmw [[0, 0, 0], [1, 0, 0], [2, 1, 0]] = true := by decide +kernel

-- C++20 allows 2 and stale data (P0982R1 took same-task stores out of release sequences).
-- C11 and RC11 as published forbid it.
theorem L4_relSeqStore : can [0, 0, 0] relSeqStore [[0, 0, 0], [2, 0, 0]] = true := by
  decide +kernel

-- C++20 forbids 1, 1, 0: happens-before is transitive.
theorem L5_wrcRA : can [0, 0] wrcRA [[0, 0, 0], [1, 0, 0], [1, 0, 0]] = false := by
  decide +kernel

-- C++20 allows stale data: the middle task does not synchronize with the first.
theorem L6_wrcRlx : can [0, 0, 0] wrcRlx [[0, 0, 0], [1, 0, 0], [1, 0, 0]] = true := by
  decide +kernel

-- C++20 forbids it: the middle read happens before the last read (read-read coherence).
theorem L6b_wrcCoh : can [0, 0] wrcCoh [[0, 0, 0], [1, 0, 0], [1, 0, 0]] = false := by
  decide +kernel

-- C++20 forbids reading the initial value after the task's own write.
theorem L7_coWR : never [0] coWR 0 [0, 0, 0] = true := by decide +kernel
-- C++20 allows reading the other task's later write.
theorem L7_coWR_ok : can [0] coWR [[2, 0, 0], [0, 0, 0]] = true := by decide +kernel

-- C++20 forbids reading 1, then writing 2, and ending with 1.
theorem L8_coRW : canF [0] coRW [[1, 0, 0], [0, 0, 0]] [1] = false := by decide +kernel
-- C++20 allows ending with 2 after reading 1.
theorem L8_coRW_ok : canF [0] coRW [[1, 0, 0], [0, 0, 0]] [2] = true := by decide +kernel
-- C++20 allows reading 0 and ending with 1.
theorem L8_coRW_ok2 : canF [0] coRW [[0, 0, 0], [0, 0, 0]] [1] = true := by decide +kernel

-- C++20 forbids the store landing between the RMW and the value it read.
theorem L9_rmwAtom : canF [0] rmwAtom [[0, 0, 0], [0, 0, 0]] [1] = false := by decide +kernel
-- C++20 allows the store after the RMW.
theorem L9_rmwAtom_ok : canF [0] rmwAtom [[0, 0, 0], [0, 0, 0]] [5] = true := by decide +kernel
-- C++20 allows the RMW after the store.
theorem L9_rmwAtom_ok2 : canF [0] rmwAtom [[5, 0, 0], [0, 0, 0]] [6] = true := by
  decide +kernel

-- C++20 allows both reads 0: only SeqCst fences forbid it.
theorem L10_sbFences : can [0, 0] sbFences [[0, 0, 0], [0, 0, 0]] = true := by decide +kernel

-- C++20 forbids reading 2 and stale data.
theorem L11_relSeqFence : never [0, 0, 0] relSeqFence 2 [2, 0, 0] = true := by decide +kernel

-- R1: plain data published by a Relaxed flag. C++20: a data race (undefined).
theorem R1_plainRlx :
    racy (sm [0]) [[write 0, store 0 1 rlx], [load 0 rlx 0, whenEq 0 1 (read 0)]] 1 = true := by
  decide +kernel
-- R2: the same with Release and Acquire. C++20: no race.
theorem R2_plainRA :
    racy (sm [0]) [[write 0, store 0 1 rel], [load 0 acq 0, whenEq 0 1 (read 0)]] 1 = false := by
  decide +kernel
-- R3: two readers, a writer synchronized with one of them. C++20: a race.
theorem R3_oneOfTwo : racy (sm [0])
    [[read 0, store 0 1 rel], [read 0], [load 0 acq 0, whenEq 0 1 (write 0)]] 1 = true := by
  decide +kernel
-- R4: two concurrent reads. C++20: no race.
theorem R4_reads : racy [] [[read 0], [read 0]] 1 = false := by decide +kernel

-- C++20: an Acquire load that finds 1 orders the other holder's read first. No race.
theorem O1_uniq_acq : racy (sm [2]) (uniq acq) 1 = false := by decide +kernel
-- C++20 allows the load to find 1.
theorem O1_uniq_acq_finds_one :
    (outcomes (sm [2]) (uniq acq) (plains := 1)).any (·.1.getD 0 [] == [1, 0, 0]) = true := by
  decide +kernel
-- C++20: with a Relaxed load the write races.
theorem O2_uniq_rlx : racy (sm [2]) (uniq rlx) 1 = true := by decide +kernel

set_option maxRecDepth 100000 in
-- O3: three holders, two drop. C++20: the Acquire load that finds 1 orders both drops.
theorem O3_uniq3 : racy (sm [3])
    [[load 0 acq 0, whenEq 0 1 (write 0)], [read 0, fsub 0 1 rel 0], [read 0, fsub 0 1 rel 0]]
    1 = false := by decide +kernel

set_option maxRecDepth 100000 in
-- O4 C++20: no race.
theorem O4_cloneDrops : racy (sm [2]) (cloneDrops true) 1 = false := by decide +kernel
set_option maxRecDepth 100000 in
-- O4 C++20: the clone never reads 0 and the count ends at 0.
theorem O4_cloneDrops_count : (outcomes (sm [2]) (cloneDrops true) (plains := 1)).all
    (fun o => (o.1.getD 0 []).getD 0 0 != 0 && o.2.1 == [0]) = true := by decide +kernel
set_option maxRecDepth 100000 in
-- O5 C++20: without the Acquire fence the free races.
theorem O5_cloneDrops_nofence : racy (sm [2]) (cloneDrops false) 1 = true := by decide +kernel

-- I1, I2 C++20 [atomics.types.operations]: the initialisation races the RMW (undefined).
theorem I2_publish_rlx : racy [none, some 0] (publish rlx rlx) = true := by decide +kernel
-- I3 C++20: with Release and Acquire publication, no race.
theorem I3_publish_ra : racy [none, some 0] (publish rel acq) = false := by decide +kernel

/-! ## Non-atomic access to an atomic, SeqCst mode, compare-exchange -/

-- A non-atomic write (get_mut) after another task's unordered atomic load. C++20: a race.
theorem N1_naWrite_after_load : racy (sm [0]) [[load 0 rlx 0], [naWrite 0 5]] = true := by
  decide +kernel
-- The same write after the load's task released and the writer acquired. C++20: no race.
theorem N2_naWrite_synced : racy (sm [0, 0])
    [[load 0 rlx 0, store 1 1 rel], [load 1 acq 0, whenEq 0 1 (naWrite 0 5)]] = false := by
  decide +kernel
-- A non-atomic read (get_mut) of a location another task stores to. C++20: a race.
theorem N3_naRead_vs_store : racy (sm [0]) [[store 0 1 rlx], [naRead 0 0]] = true := by
  decide +kernel
-- Plain data published by an SeqCst flag. C++20: SeqCst stores release and loads acquire.
theorem N4_sc_publishes : racy (sm [0])
    [[write 0, store 0 1 sc], [load 0 sc 0, whenEq 0 1 (read 0)]] 1 (sc := true) = false := by
  decide +kernel
-- A Relaxed access to a location in SeqCst mode: no rule, so ub.
theorem N5_mixed_mode : racy (sm [0]) [[load 0 rlx 0]] (sc := true) = true := by decide +kernel
-- An SeqCst fence: no rule, so ub (the extractor rejects it first).
theorem N6_sc_fence : racy (sm [0]) [[Instr.fence sc]] = true := by decide +kernel
-- Two compare-exchanges from 0 to 1. C++20: exactly one succeeds.
theorem N7_cas_one_wins :
    (outcomes (sm [0]) [[cas 0 0 1 acqRel acq 0], [cas 0 0 1 acqRel acq 0]]).map (·.1) =
      [[[0, 0, 0], [1, 0, 0]], [[1, 0, 0], [0, 0, 0]]] := by decide +kernel

/-! ## A read that synchronizes with nothing orders no race -/

-- C++20 [intro.races]: a Relaxed read synchronizes with nothing, so the store and the
-- non-atomic read after it race.
theorem naRead_after_rlx_read : racy (sm [0]) naReadRlx = true := by decide +kernel
-- The same with a non-atomic write.
theorem naWrite_after_rlx_read : racy (sm [0]) naWriteRlx = true := by decide +kernel
-- An Acquire read of a Relaxed store synchronizes with nothing either.
theorem naWrite_after_acq_read : racy (sm [0]) naWriteAcq = true := by decide +kernel
-- A Release-Acquire pair after the Relaxed read orders that read, not the first store.
theorem naWrite_after_rlx_then_ra : racy (sm [0, 0]) naTransitive = true := by decide +kernel
-- A Release fence before a Relaxed store synchronizes with the Acquire read, the store does not.
theorem naWrite_after_fenced_store : racy (sm [0]) naAfterFence = true := by decide +kernel
-- C++20: with a Release store the Acquire read orders it. No race.
theorem naWrite_after_ra : racy (sm [0]) [[store 0 1 rel], [load 0 acq 0, whenEq 0 1 (naWrite 0 2)]]
    = false := by decide +kernel

/-! ## SeqCst beside Relaxed -/

-- C++20 allows task 1 to read 1, task 2 to read 1 and then 0: S may order task 2's accesses
-- before task 0's SeqCst store, which happens before none of them. This model forbids it: it
-- runs each SeqCst access at its place in S, after what came before it in its task. The
-- assumption of TRUST.md.
theorem scWeak_forbidden : can [0, 0, 0] scWeak [[0, 0, 0], [1, 0, 0], [1, 0, 0]] = false := by
  decide +kernel
-- C++20 allows reading 1, then 1 and 1.
theorem scWeak_ok : can [0, 0, 0] scWeak [[0, 0, 0], [1, 0, 0], [1, 1, 0]] = true := by
  decide +kernel

end Commonware.Weak.Litmus
