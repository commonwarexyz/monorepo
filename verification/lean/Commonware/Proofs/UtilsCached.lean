import Commonware.Extracted.commonware_utils.Funs

/-!
# Kernel tests of the generated `Cached::take`

`commonware_utils::thread_local::Cached` (utils/src/thread_local.rs) is generated
(`Extracted/commonware_utils/Funs.lean`): `take`, `Deref`, `DerefMut`, and the destructors
of `Cached` and of `TakeCleanup`, the guard that frees the slot where `take` returns early or
unwinds. Each test runs the generated code on a fresh world, so on a fresh thread-local store,
and states the value that the same program gives in Rust on a fresh thread
(extractor/tests/droplogs/src/cached.rs, which runs the real thread_local.rs):

```text
 test  program, then the slot                                    value
 k1    take (a miss: create 3), read, drop, then                (3, 12, (false, some 12))
       take (a hit: reset sets 12), read, drop
 k2    take, then take again while the first guard is held      panic
 k3    take, write 11 through the guard, drop                   (false, some 11)
 k4    take and drop, then a take whose reset panics, caught    (false, none)
 k4b   a take whose create panics, caught                       (false, none)
 k5    take and drop, then a take whose reset writes 8 and      (false, none)
       panics, caught
 k6    take and drop, then a take whose reset writes 8 and      (Err 4, (false, some 8))
       fails with Err 4
```

The slot is the pair the key's cell holds: whether a guard holds it, and the cached value. A
reset that panics loses the cached value: `take` moved it out of `TakeCleanup`, so the unwind
drops it and the guard frees an empty slot. Only an `Err` of reset puts it back.

The closures of the tests capture nothing, so each is `Callable.plain` of its body. A closure
that takes `&mut u64` gets the drops of its caller's unwind edge as `lent` and runs them on
the value it holds where it panics, as generated code does.
-/

namespace Commonware.Proofs.UtilsCached

open Commonware

/-- `thread_local_cache!(static K: u64)` of the tests: the const form over
`RefCell::new((false, None))`. -/
def key : std.thread.«local».LocalKey (core.cell.RefCell (Bool × Option U64)) :=
  std.thread.«local».LocalKey.ofConst "droplogs::cached::K" (core.cell.RefCell.new (false, none))

/-- `slot()` of the tests, `K.with(|c| *c.borrow())`: a copy of the pair the cell holds. -/
def slot : M (Bool × Option U64) :=
  std.thread.«local».LocalKey.«with» key fun c => do
    let r ← c.borrow
    let v := r.value
    r.drop
    pure v

/-- `Cached::take(&K, create, reset)`. -/
def take {E : Type} [core.marker.Destruct E] (create : Unit → M (core.result.Result U64 E))
    (reset : U64 → List (U64 → M Unit) → M (core.result.Result Unit E × U64)) :
    M (core.result.Result (commonware_utils.thread_local.Cached U64) E) :=
  commonware_utils.thread_local.Cached.take key (Commonware.Std.Callable.plain create)
    (Commonware.Std.Callable.plain reset)

/-- `.unwrap()` of a guard. -/
def unwrap {E : Type} (r : core.result.Result (commonware_utils.thread_local.Cached U64) E) :
    M (commonware_utils.thread_local.Cached U64) :=
  match r with
  | .Ok g => pure g
  | .Err _ => M.panic

/-- `drop(g)`. -/
def release (g : commonware_utils.thread_local.Cached U64) : M Unit :=
  letI := commonware_utils.thread_local.Cached.instDestruct (T := U64)
  core.mem.drop_glue g

/-- `*g`, through `Deref`. -/
def get (g : commonware_utils.thread_local.Cached U64) : M U64 :=
  commonware_utils.thread_local.Cached.Deref.deref g

/-- `*g = x`, through `DerefMut`: the guard with `x` behind it. The old value is a `u64`,
whose drop runs no code. -/
def put (g : commonware_utils.thread_local.Cached U64) (x : U64) :
    M (commonware_utils.thread_local.Cached U64) := do
  let (_, back, _) ← commonware_utils.thread_local.Cached.DerefMut.deref_mut g
  back x

/-- `|| Ok(n)`. -/
def create {E : Type} (n : U64) : Unit → M (core.result.Result U64 E) :=
  fun _ => pure (.Ok n)

/-- `|_| Ok(())`. -/
def keep {E : Type} : U64 → List (U64 → M Unit) → M (core.result.Result Unit E × U64) :=
  fun v _ => pure (.Ok (), v)

/-- `|v| { *v = n; Ok(()) }`. -/
def resetTo (n : U64) : U64 → List (U64 → M Unit) → M (core.result.Result Unit Unit × U64) :=
  fun _ _ => pure (.Ok (), n)

/-- `|_| panic!("reset")`: the panic unwinds through the lent drops, on the value unchanged. -/
def resetPanics : U64 → List (U64 → M Unit) → M (core.result.Result Unit Unit × U64) :=
  fun v lent => M.unwinding (lent.map fun d => d v) M.panic

/-- `|v| { *v = n; panic!("reset") }`: the lent drops run on the value written. -/
def resetWritesPanics (n : U64) :
    U64 → List (U64 → M Unit) → M (core.result.Result Unit Unit × U64) :=
  fun _ lent => M.unwinding (lent.map fun d => d n) M.panic

/-- `assert!(catch_unwind(|| take(..).map(|_| ())).is_err())`: the take must panic. -/
def caught (m : M (core.result.Result (commonware_utils.thread_local.Cached U64) Unit)) :
    M Unit := do
  let r ← M.catchPanic do
    match ← m with
    | .Ok g => release g
    | .Err _ => pure ()
  match r with
  | none => pure ()
  | some _ => M.panic

/-- The slot as numbers. -/
def nums (s : Bool × Option U64) : Bool × Option Nat := (s.1, s.2.map (·.toNat))

/-- What a test returns on a fresh world, or `none` for any other outcome. -/
def value {α : Type} (m : M α) : Option α :=
  match m.run 2000 (World.init []) with
  | .ok v _ => some v
  | _ => none

/-- True when a test panics on a fresh world. -/
def panics {α : Type} (m : M α) : Bool :=
  match m.run 2000 (World.init []) with
  | .panic => true
  | _ => false

/-- k1: a miss creates, the drop puts the value back, and a hit resets it. -/
def k1 : M (Nat × Nat × (Bool × Option Nat)) := do
  let g ← unwrap (← take (create 3) (resetTo 12))
  let a ← get g
  release g
  let g ← unwrap (← take (create 7) (resetTo 12))
  let b ← get g
  release g
  pure (a.toNat, b.toNat, nums (← slot))

example : value k1 = some (3, 12, (false, some 12)) := by rfl

/-- k2: a second take while the first guard is held. -/
def k2 : M (Nat × Nat) := do
  let g ← unwrap (← take (E := Unit) (create 1) keep)
  let h ← unwrap (← take (E := Unit) (create 2) keep)
  pure ((← get g).toNat, (← get h).toNat)

example : panics k2 = true := by rfl

/-- k3: the value written through the guard is what its drop puts back. -/
def k3 : M (Bool × Option Nat) := do
  let g ← unwrap (← take (E := Unit) (create 0) keep)
  let g ← put g 11
  release g
  pure (nums (← slot))

example : value k3 = some (false, some 11) := by rfl

/-- k4: a reset that panics loses the cached value and frees the slot. -/
def k4 : M (Bool × Option Nat) := do
  release (← unwrap (← take (E := Unit) (create 1) keep))
  caught (take (create 2) resetPanics)
  pure (nums (← slot))

example : value k4 = some (false, none) := by rfl

/-- k4b: a create that panics frees the slot. -/
def k4b : M (Bool × Option Nat) := do
  caught (take (fun _ => M.panic) keep)
  pure (nums (← slot))

example : value k4b = some (false, none) := by rfl

/-- k5: a reset that writes, then panics. The written value is dropped, not put back. -/
def k5 : M (Bool × Option Nat) := do
  release (← unwrap (← take (E := Unit) (create 1) keep))
  caught (take (create 2) (resetWritesPanics 8))
  pure (nums (← slot))

example : value k5 = some (false, none) := by rfl

/-- k6: a reset that writes, then fails. take puts the written value back. -/
def k6 : M (Option Nat × (Bool × Option Nat)) := do
  release (← unwrap (← take (E := U8) (create 1) keep))
  let r ← take (E := U8) (create 2) fun _ _ => pure (.Err 4, 8)
  let e ← match r with
    | .Ok g => do release g; pure none
    | .Err e => pure (some e.toNat)
  pure (e, nums (← slot))

example : value k6 = some (some 4, (false, some 8)) := by rfl

end Commonware.Proofs.UtilsCached
