import Commonware.Core.Cells
import Commonware.Core.Monad

/-!
# Locks and atomics over cells

The typed operations of `commonware_utils::sync` and `core::sync::atomic`. A lock or an atomic
is a handle: the index of a cell. A copy of the handle names the same cell.

```text
 Rust                                    Lean (namespace Commonware.Sync)
 Mutex<T> (parking_lot)                  Mutex T          new lock try_lock into_inner get_mut
 MutexGuard<T>                           MutexGuard T     value, drop
 RwLock<T> (parking_lot)                 RwLock T         new read write try_read try_write
                                                          into_inner get_mut
 RwLockReadGuard<T>                      ReadGuard T      value, drop
 RwLockWriteGuard<T>                     WriteGuard T     value, drop, downgrade
 AsyncMutex<T>, AsyncRwLock<T> (tokio)   AsyncMutex T, AsyncRwLock T: the same handles
 AtomicU64, AtomicUsize, AtomicBool ..   Atomic T         new load store swap compare_exchange
                                                          compare_exchange_weak fetch_add fetch_sub
 Ordering                                AtomicOrdering   load_ord store_ord
                                                          compare_exchange_ord
```

A guard is the handle and the value that was read when the lock was taken. Code changes the
value of the guard like any other value. Dropping a write guard stores that value and
releases the lock. Dropping a read guard releases one shared hold and stores nothing.

A lock that is not available never returns: the schedule that runs it is not a real one
(`Core/Exec.lean`). What the Rust type system excludes is a panic here: a handle without a
cell, a guard whose lock is not held, a cell that holds a value of another type. So a theorem
that shows no panic also shows that the code never reaches such a state.

A `try` operation of a reader-writer lock or of an async lock first consumes one scheduling
draw. An answer that is not 0 makes it fail although the lock may be free. Rust allows that:
a waiting writer turns readers away, and a released async lock is handed to the oldest waiter
before that waiter runs. `Mutex.try_lock` of the blocking lock fails only when the lock is
held, and consumes no draw.

What this model assumes of the code. Each point is a case where Rust does something the
model does not, so code outside these bounds must be rejected before it reaches a proof.

- Every guard is dropped. The value of a guard is stored when the guard is dropped. Rust
  writes through the guard at once, so a guard that is leaked (`mem::forget`,
  `MutexGuard::leak`) and then read through `get_mut` or `into_inner` is not covered.
- No future is dropped while it holds a guard. Rust runs the destructor of the guard and
  releases the lock. The model drops the tree and the cell stays held.
- A panic ends the computation. Nothing runs after it, so the unlock that unwinding does is
  not observed.
- Atomics are sequentially consistent: one effect at a time. That is every execution on one
  thread, and every execution of code whose atomic accesses are all `SeqCst`. Tasks on
  several threads with a weaker ordering can show results that no interleaving has.
- Mapped guards, condition variables, `Once`, `Notify` and `Barrier` have no model here.
-/

namespace Commonware.Sync

variable {T : Type}

/--
The value that a cell operation answered, decoded. A fault and a value that is not an
encoding of `T` are panics.
-/
def decode [Cell T] : Option Val → M T
  | some v =>
    match Cell.dec v with
    | some x => pure x
    | none => M.panic
  | none => M.panic

/-- A new cell that holds `x`. Returns its handle. -/
def newCell [Cell T] (x : T) : M Nat := M.cell (.new (Cell.enc x))

/-- The value of a cell, whatever its lock state. -/
def readCell [Cell T] (id : Nat) : M T := do
  decode (← M.cell (.get id))

/-- Replace the value of a cell. Returns the old one. -/
def swapCell [Cell T] (id : Nat) (x : T) : M T := do
  decode (← M.cell (.upd id (.put (Cell.enc x))))

/-- Take the exclusive lock of a cell and read its value. -/
def lockCell [Cell T] (id : Nat) : M T := do
  decode (← M.cell (.lock id))

/-- As `lockCell` when the lock is free, `none` when it is taken. Never blocks. -/
def tryLockCell [Cell T] (id : Nat) : M (Option T) := do
  match ← M.cell (.tryLock id) with
  | none => M.panic
  | some none => pure none
  | some (some v) =>
    let x ← decode (some v)
    pure (some x)

/-- Store `x` and release the exclusive lock of a cell. -/
def unlockCell [Cell T] (id : Nat) (x : T) : M Unit := do
  massert (← M.cell (.unlock id (Cell.enc x)))

/-- Take one shared hold of a cell and read its value. -/
def rlockCell [Cell T] (id : Nat) : M T := do
  decode (← M.cell (.rlock id))

/-- As `rlockCell` when no writer holds the lock, `none` otherwise. Never blocks. -/
def tryRlockCell [Cell T] (id : Nat) : M (Option T) := do
  match ← M.cell (.tryRlock id) with
  | none => M.panic
  | some none => pure none
  | some (some v) =>
    let x ← decode (some v)
    pure (some x)

/-- Release one shared hold of a cell. -/
def runlockCell (id : Nat) : M Unit := do
  massert (← M.cell (.runlock id))

/-- Store `x` and turn the exclusive lock of a cell into one shared hold. -/
def downgradeCell [Cell T] (id : Nat) (x : T) : M Unit := do
  massert (← M.cell (.downgrade id (Cell.enc x)))

/-! ## Mutex -/

/-- `Mutex<T>`: a handle to a cell that holds a `T`. -/
structure Mutex (T : Type) where
  id : Nat
  deriving DecidableEq, Repr, Inhabited

/-- A lock inside the value of another cell is stored as its index. -/
instance : Cell (Mutex T) where
  enc m := Cell.enc m.id
  dec v := (Cell.dec v).map Mutex.mk
  dec_enc m := by simp

/-- `MutexGuard<T>`: the lock it holds and the value behind it. -/
structure MutexGuard (T : Type) where
  mutex : Mutex T
  value : T

namespace Mutex

/-- `Mutex::new`. -/
def new [Cell T] (x : T) : M (Mutex T) := do
  pure ⟨← newCell x⟩

/-- `Mutex::lock`: take the lock and read the value. Never returns while the lock is taken. -/
def lock [Cell T] (m : Mutex T) : M (MutexGuard T) := do
  let x ← lockCell m.id
  pure ⟨m, x⟩

/-- `Mutex::try_lock`: as `lock` when the lock is free, `none` when it is taken. -/
def try_lock [Cell T] (m : Mutex T) : M (Option (MutexGuard T)) := do
  let r ← tryLockCell m.id
  pure (r.map fun x => ⟨m, x⟩)

/-- Store `x` and release the lock. This is what dropping the guard does. -/
def unlock [Cell T] (m : Mutex T) (x : T) : M Unit := unlockCell m.id x

/-- `Mutex::into_inner`: the value. The caller owns the lock, so nobody holds it. -/
def into_inner [Cell T] (m : Mutex T) : M T := readCell m.id

/--
`Mutex::get_mut`: the value, and the write-back that stores the new one. The caller has
`&mut` access to the lock, so nobody holds it.
-/
def get_mut [Cell T] (m : Mutex T) : M (T × (T → M (Mutex T))) := do
  let x ← readCell (T := T) m.id
  pure (x, fun y => do
    let _ ← swapCell m.id y
    pure m)

end Mutex

/-- The destructor of a `MutexGuard`: store the value of the guard and release the lock. -/
def MutexGuard.drop [Cell T] (g : MutexGuard T) : M Unit := g.mutex.unlock g.value

/-- The guard with a new value: the write-back of `DerefMut`. -/
def MutexGuard.set (g : MutexGuard T) (x : T) : MutexGuard T := { g with value := x }

/--
A critical section: take the lock, run `body` on the value, store the value it returns,
drop the guard and return its result. This is the shape of a `lock`, code that works on the
guard, and the end of the guard's scope.
-/
def Mutex.withLock {ρ : Type} [Cell T] (m : Mutex T) (body : T → M (T × ρ)) : M ρ := do
  let g ← m.lock
  let p ← body g.value
  (g.set p.1).drop
  pure p.2

/--
A critical section that only computes: the value `x` becomes `(f x).1` and the section
returns `(f x).2`.
-/
def Mutex.update {ρ : Type} [Cell T] (m : Mutex T) (f : T → T × ρ) : M ρ :=
  m.withLock fun x => pure (f x)

/-! ## RwLock -/

/-- `RwLock<T>`: a handle to a cell that holds a `T`. -/
structure RwLock (T : Type) where
  id : Nat
  deriving DecidableEq, Repr, Inhabited

instance : Cell (RwLock T) where
  enc l := Cell.enc l.id
  dec v := (Cell.dec v).map RwLock.mk
  dec_enc l := by simp

/-- `RwLockReadGuard<T>`: one shared hold of the lock and the value that was read. -/
structure ReadGuard (T : Type) where
  lock : RwLock T
  value : T

/-- `RwLockWriteGuard<T>`: the exclusive hold of the lock and the value behind it. -/
structure WriteGuard (T : Type) where
  lock : RwLock T
  value : T

namespace RwLock

/-- `RwLock::new`. -/
def new [Cell T] (x : T) : M (RwLock T) := do
  pure ⟨← newCell x⟩

/-- `RwLock::read`: one more shared hold. Never returns while a writer holds the lock. -/
def read [Cell T] (l : RwLock T) : M (ReadGuard T) := do
  let x ← rlockCell l.id
  pure ⟨l, x⟩

/-- `RwLock::write`: the exclusive hold. Never returns while anybody holds the lock. -/
def write [Cell T] (l : RwLock T) : M (WriteGuard T) := do
  let x ← lockCell l.id
  pure ⟨l, x⟩

/--
`RwLock::try_read`. One scheduling draw: not 0 fails. After a 0 it is `read` when no writer
holds the lock, and `none` otherwise.
-/
def try_read [Cell T] (l : RwLock T) : M (Option (ReadGuard T)) := do
  if (← M.draw) = 0 then
    let r ← tryRlockCell l.id
    pure (r.map fun x => ⟨l, x⟩)
  else pure none

/--
`RwLock::try_write`. One scheduling draw: not 0 fails. After a 0 it is `write` when the lock
is free, and `none` otherwise.
-/
def try_write [Cell T] (l : RwLock T) : M (Option (WriteGuard T)) := do
  if (← M.draw) = 0 then
    let r ← tryLockCell l.id
    pure (r.map fun x => ⟨l, x⟩)
  else pure none

/-- Release one shared hold. This is what dropping a read guard does. -/
def unlock_read (l : RwLock T) : M Unit := runlockCell l.id

/-- Store `x` and release the exclusive hold. This is what dropping a write guard does. -/
def unlock_write [Cell T] (l : RwLock T) (x : T) : M Unit := unlockCell l.id x

/-- `RwLock::into_inner`: the value. The caller owns the lock, so nobody holds it. -/
def into_inner [Cell T] (l : RwLock T) : M T := readCell l.id

/-- `RwLock::get_mut`: the value, and the write-back that stores the new one. -/
def get_mut [Cell T] (l : RwLock T) : M (T × (T → M (RwLock T))) := do
  let x ← readCell (T := T) l.id
  pure (x, fun y => do
    let _ ← swapCell l.id y
    pure l)

end RwLock

/-- The destructor of a read guard: release one shared hold. The value is not stored. -/
def ReadGuard.drop (g : ReadGuard T) : M Unit := g.lock.unlock_read

/-- The destructor of a write guard: store the value of the guard and release the lock. -/
def WriteGuard.drop [Cell T] (g : WriteGuard T) : M Unit := g.lock.unlock_write g.value

/-- The guard with a new value: the write-back of `DerefMut`. -/
def WriteGuard.set (g : WriteGuard T) (x : T) : WriteGuard T := { g with value := x }

/--
`RwLockWriteGuard::downgrade`: store the value and turn the exclusive hold into a shared one
in one step, so no writer gets in between.
-/
def WriteGuard.downgrade [Cell T] (g : WriteGuard T) : M (ReadGuard T) := do
  downgradeCell g.lock.id g.value
  pure ⟨g.lock, g.value⟩

/-! ## Async locks

`tokio::sync::Mutex` and `RwLock` are the same cells. An awaited `lock` is the effect of the
blocking one: under a join or select it is taken when the lock is available. A polled one can
be pending (`Prog.pollGo`). Only the `try` operations differ: they can fail on a free lock.
-/

/-- `AsyncMutex<T>` (`tokio::sync::Mutex`). -/
abbrev AsyncMutex (T : Type) := Mutex T

/-- `AsyncMutexGuard<T>` and `OwnedAsyncMutexGuard<T>`. -/
abbrev AsyncMutexGuard (T : Type) := MutexGuard T

/-- `AsyncRwLock<T>` (`tokio::sync::RwLock`). -/
abbrev AsyncRwLock (T : Type) := RwLock T

/-- `AsyncRwLockReadGuard<T>`. -/
abbrev AsyncReadGuard (T : Type) := ReadGuard T

/-- `AsyncRwLockWriteGuard<T>`. -/
abbrev AsyncWriteGuard (T : Type) := WriteGuard T

/-- `tokio::sync::Mutex::new`. -/
abbrev AsyncMutex.new [Cell T] (x : T) : M (AsyncMutex T) := Mutex.new x

/-- `tokio::sync::Mutex::lock`, as the future that `.await` runs. -/
abbrev AsyncMutex.lock [Cell T] (m : AsyncMutex T) : Future (AsyncMutexGuard T) := Mutex.lock m

/--
`tokio::sync::Mutex::try_lock`. One scheduling draw: not 0 fails. After a 0 it is `lock`
when the lock is free, and `none` otherwise. `none` stands for `Err(TryLockError)`.
-/
def AsyncMutex.try_lock [Cell T] (m : AsyncMutex T) : M (Option (AsyncMutexGuard T)) := do
  if (← M.draw) = 0 then Mutex.try_lock m else pure none

/-- `tokio::sync::RwLock::new`. -/
abbrev AsyncRwLock.new [Cell T] (x : T) : M (AsyncRwLock T) := RwLock.new x

/-- `tokio::sync::RwLock::read`, as the future that `.await` runs. -/
abbrev AsyncRwLock.read [Cell T] (l : AsyncRwLock T) : Future (AsyncReadGuard T) := RwLock.read l

/-- `tokio::sync::RwLock::write`, as the future that `.await` runs. -/
abbrev AsyncRwLock.write [Cell T] (l : AsyncRwLock T) : Future (AsyncWriteGuard T) :=
  RwLock.write l

/-- `tokio::sync::RwLock::try_read`. `none` stands for `Err(TryLockError)`. -/
abbrev AsyncRwLock.try_read [Cell T] (l : AsyncRwLock T) : M (Option (AsyncReadGuard T)) :=
  RwLock.try_read l

/-- `tokio::sync::RwLock::try_write`. `none` stands for `Err(TryLockError)`. -/
abbrev AsyncRwLock.try_write [Cell T] (l : AsyncRwLock T) : M (Option (AsyncWriteGuard T)) :=
  RwLock.try_write l

/-! ## Atomics

Every operation is one effect, so no other task runs inside it. The memory ordering argument
of the Rust operations has no counterpart: the interleaving of whole effects is sequentially
consistent, which every ordering allows.
-/

/-- `Atomic<T>`: a handle to a cell that holds a `T`. -/
structure Atomic (T : Type) where
  id : Nat
  deriving DecidableEq, Repr, Inhabited

/-- `core::sync::atomic::Ordering`. -/
inductive AtomicOrdering where
  | Relaxed
  | Release
  | Acquire
  | AcqRel
  | SeqCst
  deriving DecidableEq, Repr, Inhabited

/-- The orderings that a `load` and the failure of a `compare_exchange` accept. -/
def AtomicOrdering.validLoad : AtomicOrdering → Bool
  | .Release | .AcqRel => false
  | _ => true

/-- The orderings that a `store` accepts. -/
def AtomicOrdering.validStore : AtomicOrdering → Bool
  | .Acquire | .AcqRel => false
  | _ => true

instance : Cell (Atomic T) where
  enc a := Cell.enc a.id
  dec v := (Cell.dec v).map Atomic.mk
  dec_enc a := by simp

/-- `AtomicU64`. -/
abbrev AtomicU64 := Atomic U64
/-- `AtomicUsize`. -/
abbrev AtomicUsize := Atomic Usize
/-- `AtomicBool`. -/
abbrev AtomicBool := Atomic Bool

namespace Atomic

/-- `Atomic::new`. -/
def new [Cell T] (x : T) : M (Atomic T) := do
  pure ⟨← newCell x⟩

/-- `load`: the value. -/
def load [Cell T] (a : Atomic T) : M T := readCell a.id

/-- `store`: replace the value. -/
def store [Cell T] (a : Atomic T) (x : T) : M Unit := do
  let _ ← swapCell a.id x
  pure ()

/-- `swap`: replace the value and return the old one. -/
def swap [Cell T] (a : Atomic T) (x : T) : M T := swapCell a.id x

/--
`compare_exchange`: replace `current` by `new` in one step. `Ok old` when the value was
`current`, `Err old` when it was not, and then nothing is stored.
-/
def compare_exchange [Cell T] (a : Atomic T) (current new : T) : M (core.result.Result T T) := do
  match ← M.cell (.upd a.id (.cas (Cell.enc current) (Cell.enc new))) with
  | none => M.panic
  | some v =>
    let old ← decode (some v)
    if v = Cell.enc current then pure (.Ok old) else pure (.Err old)

/--
`compare_exchange_weak`. One scheduling draw: not 0 fails with the value read, and stores
nothing. After a 0 it is `compare_exchange`.
-/
def compare_exchange_weak [Cell T] (a : Atomic T) (current new : T) :
    M (core.result.Result T T) := do
  if (← M.draw) = 0 then compare_exchange a current new
  else do
    let x ← load a
    pure (.Err x)

/-- The sum with wrap around, as Rust `wrapping_add`: what `fetch_add` stores. -/
def wrapAdd [RInt T] (x d : T) : T := RInt.ofInt (RInt.toInt x + RInt.toInt d)

/-- The difference with wrap around, as Rust `wrapping_sub`: what `fetch_sub` stores. -/
def wrapSub [RInt T] (x d : T) : T := RInt.ofInt (RInt.toInt x + -RInt.toInt d)

/-- `fetch_add`: add `d` with wrap around in one step and return the old value. -/
def fetch_add [RInt T] [Cell T] (a : Atomic T) (d : T) : M T := do
  decode (← M.cell (.upd a.id (.add (RInt.toInt d) (RInt.signed T) (RInt.bits T))))

/-- `fetch_sub`: subtract `d` with wrap around in one step and return the old value. -/
def fetch_sub [RInt T] [Cell T] (a : Atomic T) (d : T) : M T := do
  decode (← M.cell (.upd a.id (.add (-RInt.toInt d) (RInt.signed T) (RInt.bits T))))

/-- `AtomicBool::fetch_or`: one step, returns the old value. -/
def fetch_or (a : Atomic Bool) (b : Bool) : M Bool := if b then swap a true else load a

/-- `AtomicBool::fetch_and`: one step, returns the old value. -/
def fetch_and (a : Atomic Bool) (b : Bool) : M Bool := if b then load a else swap a false

/-- `into_inner`: the value. The caller owns the atomic. -/
def into_inner [Cell T] (a : Atomic T) : M T := readCell a.id

/-! ### Orderings

The memory ordering changes nothing in this model. Rust rejects some orderings at run time
with a panic, and that panic is kept: `load` with `Release` or `AcqRel`, `store` with
`Acquire` or `AcqRel`, and `compare_exchange` with a failure ordering `Release` or `AcqRel`.
Every other operation takes any ordering.
-/

/-- `load` with its ordering. -/
def load_ord [Cell T] (a : Atomic T) (order : AtomicOrdering) : M T := do
  massert order.validLoad
  a.load

/-- `store` with its ordering. -/
def store_ord [Cell T] (a : Atomic T) (x : T) (order : AtomicOrdering) : M Unit := do
  massert order.validStore
  a.store x

/-- `compare_exchange` with its orderings. Only the failure ordering can be invalid. -/
def compare_exchange_ord [Cell T] (a : Atomic T) (current new : T)
    (_success failure : AtomicOrdering) : M (core.result.Result T T) := do
  massert failure.validLoad
  a.compare_exchange current new

/-- `compare_exchange_weak` with its orderings. -/
def compare_exchange_weak_ord [Cell T] (a : Atomic T) (current new : T)
    (_success failure : AtomicOrdering) : M (core.result.Result T T) := do
  massert failure.validLoad
  a.compare_exchange_weak current new

/-- `get_mut`: the value, and the write-back that stores the new one. -/
def get_mut [Cell T] (a : Atomic T) : M (T × (T → M (Atomic T))) := do
  let x ← readCell (T := T) a.id
  pure (x, fun y => do
    let _ ← swapCell a.id y
    pure a)

end Atomic

end Commonware.Sync

namespace World

open Commonware

/-- Cell `id` holds the value `x` with lock state `l`. -/
def Holds {T : Type} [Cell T] (w : World) (id : Nat) (x : T) (l : LockState) : Prop :=
  w.cells[id]? = some ⟨Cell.enc x, l⟩

end World
