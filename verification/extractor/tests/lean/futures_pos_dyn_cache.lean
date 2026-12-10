-- The log of Rust's run (tests/futures/src/lib.rs, stored_futures). Two waiters join the fetch
-- of key 0. The first is dropped before its first poll: its guard leaves the fetch. The second
-- takes the fetch out of the lock and runs it (100 + 1, log 1). One waiter joins the fetch of
-- key 1 and is dropped: the last waiter takes the fetch out and drops it unpolled (log 13).
-- Afterwards no fetch is in flight, no waiter is left, and key 0 holds its value.
open Commonware in
/-- The result, the log, and for each slot: no fetch, its waiters, its value. -/
def futures_cases.pos_dyn_cache.run : Option (Nat × Nat × List (Bool × Nat × Option Nat)) :=
  let slot : futures_cases.pos_dyn_cache.Slot := ⟨none, 0, none⟩
  match (do
      let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let cache ← lock_api.mutex.Mutex.new (R := parking_lot.raw_mutex.RawMutex)
        (#[slot, slot] : alloc.vec.Vec futures_cases.pos_dyn_cache.Slot alloc.alloc.Global)
      let v ← Future.await (← futures_cases.pos_dyn_cache.f cache log)
      let l ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
      let g ← lock_api.mutex.Mutex.lock cache
      let slots := g.value.toList.map fun (s : futures_cases.pos_dyn_cache.Slot) =>
        (s.fetch.isNone, s.waiters.val.toNat, s.value.map UInt64.toNat)
      pure (v.toNat, l.val.toNat, slots)).run 60 (World.init []) with
  | .ok r _ => some r
  | _ => none

example : futures_cases.pos_dyn_cache.run =
    some (101, 13, [(true, 0, some 101), (true, 0, none)]) := by rfl
