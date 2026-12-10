import Commonware.Core.Sync

/-!
# Atomics on the weak memory

In a crate extracted with the switch `memory = ["weak"]`, an atomic lives in the weak memory of
the world (Core/Weak.lean, Core/WeakWorld.lean). Its handle names a location there, and each
access is the effect `Eff.weak [] (.access a k)`: the access with its ordering, by the task that
runs it, with a choice k that the operation draws from the oracle first.

```text
 Rust                                  Lean                          orderings Rust accepts
 Atomic::new(v)                        Weak.new v                    (a creation, weak mode)
 load(o)                               Weak.load a o                 Relaxed, Acquire
 store(v, o)                           Weak.store a v o              Relaxed, Release
 swap, fetch_add, fetch_sub (v, o)     Weak.swap, fetch_add, ...     every one
 compare_exchange(c, n, s, f)          Weak.compare_exchange         f: Relaxed, Acquire
 fence(o)                              Weak.fence o                  Acquire, Release, AcqRel
 get_mut() (&mut self)                 Weak.get_mut a                (no ordering: a non-atomic
                                                                     read, written back)
```

Rust panics for a load with Release or AcqRel, a store with Acquire or AcqRel, a failure
ordering Release or AcqRel and a Relaxed fence, and so do these. A SeqCst fence is undefined
here (Core/Weak.lean). An access the semantics finds undefined (it races
with the creation of the location, or it does not fit the location's mode) is `ub`. The
extractor reads each ordering from the constant in the MIR and writes it as a `Weak.Ord`. It
refuses SeqCst, whose rule here is stricter than RC11 where SeqCst meets weaker accesses
(verification/rc11/README.md), unless targets.toml lists the function under seqcst_sites.
Such a listed access is `.sc`: undefined on a location made by `new`, which is in the
weak mode, so a proof over it fails rather than misses a behaviour.
-/

namespace Commonware.Sync.Weak

open Commonware

variable {T : Type}

/-- One weak access by the current task, with a choice drawn from the oracle. -/
def access (a : WeakAccess) : M (Option (Option Val)) := do
  let k ← M.draw
  M.lift (.op (.weak [] (.access a k)) .ret)

/-- The orderings a load and the failure of a compare-exchange accept. -/
def validLoad : Weak.Ord → Bool
  | .rel | .acqRel => false
  | _ => true

/-- The orderings a store accepts. -/
def validStore : Weak.Ord → Bool
  | .acq | .acqRel => false
  | _ => true

/-- `Atomic::new`: a new location in the weak mode, made by the current task. -/
def new [Cell T] (v : T) : M (Atomic T) := do
  match ← access (.create (Cell.enc v) false) with
  | some (some (.int i)) => pure ⟨i.toNat⟩
  | _ => M.ub

/-- `load`: the value of the message the load reads. -/
def load [Cell T] (a : Atomic T) (o : Weak.Ord) : M T := do
  massert (validLoad o)
  match ← access (.load a.id o) with
  | some (some v) => decode (some v)
  | _ => M.ub

/-- `store`: a new message. -/
def store [Cell T] (a : Atomic T) (v : T) (o : Weak.Ord) : M Unit := do
  massert (validStore o)
  match ← access (.store a.id (Cell.enc v) o) with
  | some _ => pure ()
  | none => M.ub

/-- A read-modify-write with a cell update: the value it read. A fault of the update panics,
as for a cell. -/
def rmw [Cell T] (a : Atomic T) (u : CellUpd) (o : Weak.Ord) : M T := do
  match ← access (.rmw a.id u o) with
  | some (some v) => if (u.apply v).isNone then M.panic else decode (some v)
  | _ => M.ub

/-- `swap`: store the value, return the one read. -/
def swap [Cell T] (a : Atomic T) (v : T) (o : Weak.Ord) : M T := rmw a (.put (Cell.enc v)) o

/-- `fetch_add`: add with wrap around, return the value read. -/
def fetch_add [RInt T] [Cell T] (a : Atomic T) (d : T) (o : Weak.Ord) : M T :=
  rmw a (.add (RInt.toInt d) (RInt.signed T) (RInt.bits T)) o

/-- `fetch_sub`: subtract with wrap around, return the value read. -/
def fetch_sub [RInt T] [Cell T] (a : Atomic T) (d : T) (o : Weak.Ord) : M T :=
  rmw a (.add (-RInt.toInt d) (RInt.signed T) (RInt.bits T)) o

/--
`compare_exchange`: when the message it reads holds `current`, an RMW that stores `new`
with the success ordering, `Ok` of the value. Otherwise a load with the failure ordering,
`Err` of the value.
-/
def compare_exchange [Cell T] (a : Atomic T) (current new : T) (s f : Weak.Ord) :
    M (core.result.Result T T) := do
  massert (validLoad f)
  match ← access (.cas a.id (Cell.enc current) (Cell.enc new) s f) with
  | some (some v) =>
    let old ← decode (some v)
    if v = Cell.enc current then pure (.Ok old) else pure (.Err old)
  | _ => M.ub

/-- `fence`: Rust panics for Relaxed ("there is no such thing as a relaxed fence"). Otherwise
it reads and writes no location: it acts on the view of the task. -/
def fence (o : Weak.Ord) : M Unit := do
  massert (o != .rlx)
  match ← access (.fence o) with
  | some _ => pure ()
  | none => M.ub

/--
`get_mut` (`&mut self -> &mut T`): "This is safe because the mutable reference guarantees
that no other threads are concurrently accessing the atomic data." A write-back model
(DESIGN.md 4.4): a non-atomic read of the location, and a write-back that writes the new value
non-atomically and gives back the same handle. Either access is `ub` when the task has not
seen every earlier access of the location (Core/Weak.lean, naRead and naWrite).
-/
def get_mut [Cell T] (a : Atomic T) : M (T × (T → M (Atomic T))) := do
  match ← access (.naRead a.id) with
  | some (some v) =>
    let x ← decode (some v)
    pure (x, fun x' => do
      match ← access (.naWrite a.id (Cell.enc x')) with
      | some _ => pure a
      | none => M.ub)
  | _ => M.ub

/-! The shapes the extractor writes (verification/extractor/tests, cases weak_pos_*). -/

example (a : Atomic U64) : M U64 := fetch_add a (1 : U64) Commonware.Weak.Ord.rlx
example (a : Atomic U8) : M U8 := load a Commonware.Weak.Ord.acq
example (a : Atomic U8) : M Unit := store a (1 : U8) Commonware.Weak.Ord.rel
example (a : Atomic Usize) : M Usize := swap a (2 : Usize) Commonware.Weak.Ord.acqRel
example (a : Atomic U64) : M (core.result.Result U64 U64) :=
  compare_exchange a (0 : U64) (1 : U64) Commonware.Weak.Ord.acqRel Commonware.Weak.Ord.rlx
example (a : Atomic U64) : M U64 := load a Commonware.Weak.Ord.sc
example : M Unit := fence Commonware.Weak.Ord.acq

end Commonware.Sync.Weak
