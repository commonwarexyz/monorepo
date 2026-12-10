-- The log of Rust's run (tests/futures/src/lib.rs, stored_futures). A stored future replaced
-- unpolled drops its Noisy (log 1). One taken out of the lock and awaited later runs its body
-- (20 + 2, log 12). A future made with Box::pin and an unsizing coercion is the same data: it
-- replaces the stored one, which drops unpolled (log 123), and its await gives 5 * 2 + 4 (log
-- 1234). An empty lock gives 0.
open Commonware in
/-- The logs and the results of the Rust run, in its order. -/
def futures_cases.pos_dyn_lock.run : Option (List Nat) :=
  let load (log : core.sync.atomic.Atomic Usize) : M Usize :=
    core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
  match (do
      let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let slot ← lock_api.mutex.Mutex.new (R := parking_lot.raw_mutex.RawMutex)
        (none : Option (DynFut U64))
      futures_cases.pos_dyn_lock.store slot log 1 10
      futures_cases.pos_dyn_lock.store slot log 2 20
      let l1 ← load log
      let v1 ← Future.await (← futures_cases.pos_dyn_lock.f slot)
      let l2 ← load log
      futures_cases.pos_dyn_lock.store slot log 3 1
      futures_cases.pos_dyn_lock.store_pinned slot log 4 5
      let l3 ← load log
      let v2 ← Future.await (← futures_cases.pos_dyn_lock.f slot)
      let v3 ← Future.await (← futures_cases.pos_dyn_lock.f slot)
      let l4 ← load log
      pure [l1.val.toNat, v1.toNat, l2.val.toNat, l3.val.toNat, v2.toNat, v3.toNat,
        l4.val.toNat]).run 60 (World.init []) with
  | .ok r _ => some r
  | _ => none

example : futures_cases.pos_dyn_lock.run = some [1, 22, 12, 123, 14, 0, 1234] := by rfl
