-- The log of Rust's run (tests/futures/src/lib.rs, stored_futures): of two joined awaiters,
-- the first takes the stored future out of the lock and runs it (2 * 4 + 3), the second gets
-- the stored output. The body ran once: its Noisy logged once (log 3). The lock holds Done 11.
open Commonware in
/-- The results of both awaiters, the log, and the output the lock holds afterwards. -/
def futures_cases.pos_dyn_shared.run : Option (Nat × Nat × Nat × Option Nat) :=
  match (do
      let log ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let stage ← futures_cases.pos_dyn_shared.idle log 3 4
      let m ← lock_api.mutex.Mutex.new (R := parking_lot.raw_mutex.RawMutex) stage
      let (a, b) ← Future.await (← futures_cases.pos_dyn_shared.f m)
      let l ← core.sync.atomic.Atomic_Usize.load log core.sync.atomic.Ordering.Relaxed
      let g ← lock_api.mutex.Mutex.lock m
      let done := match g.value with
        | .Done v => some v.toNat
        | _ => none
      pure (a.toNat, b.toNat, l.val.toNat, done)).run 60 (World.init []) with
  | .ok r _ => some r
  | _ => none

-- The model of join is not unfolded by rfl: the kernel checks the value.
example : futures_cases.pos_dyn_shared.run = some (11, 11, 3, some 11) := by decide +kernel
