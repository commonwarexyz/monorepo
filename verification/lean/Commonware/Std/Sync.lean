import Commonware.Core.Sync
import Commonware.Std.CoreTraits
import Commonware.Std.WriteBack

/-!
# Atomics and locks of `core` and `lock_api`

The Rust names of the atomics and of the blocking locks, bound onto the typed cell
operations of `Core/Sync.lean` (DESIGN.md 6.1). A lock or an atomic is a handle: the index
of a cell in the world. `Arc<T>` is its content, so a clone of an `Arc` of a handle is a
copy of the handle and names the same cell.

```text
 Rust                                        Lean
 core::sync::atomic::Atomic<T>               Commonware.Sync.Atomic T
 core::sync::atomic::Ordering                an enum of its own, mapped by Ordering.toSync
 lock_api::Mutex<R, T>, MutexGuard           Commonware.Sync.Mutex T, MutexGuard T
 lock_api::RwLock<R, T> and its guards       Commonware.Sync.RwLock T, ReadGuard T, WriteGuard T
```

`parking_lot` and `commonware_utils::sync` name the `lock_api` types with a raw lock
`R`. The model follows parking_lot's raw locks (`parking_lot-0.13.0` raw_mutex.rs,
raw_rwlock.rs), so `R` is no parameter of an operation: the extractor refuses a `lock_api`
lock over any other raw lock, whose own `lock` and `try_lock` would run. The value under a
lock needs a `Commonware.Cell` instance. The extractor refuses a call of any method of a lock,
`Default` and `From` included, whose value has none: a type that holds a future or a
closure, or a type parameter (extractor/src/cells.rs, check_call).

Each operation has one equation lemma, named after it with the suffix `_eq`. Proofs
rewrite with the lemma and then use the laws of `Core/SyncLaws.lean`.
-/

set_option linter.unusedVariables false

open Commonware

/-! ## Atomics -/

/-- `core::sync::atomic::Atomic<T>`: a handle to a cell that holds a `T`. -/
abbrev core.sync.atomic.Atomic (T : Type) : Type := Commonware.Sync.Atomic T

/-- `core::sync::atomic::Ordering`: "Atomic memory orderings". -/
inductive core.sync.atomic.Ordering where
  | Relaxed
  | Release
  | Acquire
  | AcqRel
  | SeqCst
  deriving DecidableEq, Repr, Inhabited

/-- The ordering as the cell model names it. -/
def core.sync.atomic.Ordering.toSync : core.sync.atomic.Ordering → Commonware.Sync.AtomicOrdering
  | .Relaxed => .Relaxed
  | .Release => .Release
  | .Acquire => .Acquire
  | .AcqRel => .AcqRel
  | .SeqCst => .SeqCst

instance _root_.instDestructOrdering : core.marker.Destruct core.sync.atomic.Ordering := ⟨fun _ => pure ()⟩

namespace Commonware.Std.AtomicOps

variable {T : Type}

/-- `Atomic::new`: "Creates a new atomic integer." A new cell that holds the value. -/
def new [Cell T] (v : T) : M (core.sync.atomic.Atomic T) := Commonware.Sync.Atomic.new v

/--
`load`: "Loads a value from the atomic integer." "Panics if `order` is `Release` or
`AcqRel`."
-/
def load [Cell T] (a : core.sync.atomic.Atomic T) (order : core.sync.atomic.Ordering) : M T :=
  Commonware.Sync.Atomic.load_ord a order.toSync

/--
`store`: "Stores a value into the atomic integer." "Panics if `order` is `Acquire` or
`AcqRel`."
-/
def store [Cell T] (a : core.sync.atomic.Atomic T) (val : T) (order : core.sync.atomic.Ordering) :
    M Unit :=
  Commonware.Sync.Atomic.store_ord a val order.toSync

/-- `swap`: "Stores a value into the atomic integer, returning the previous value." -/
def swap [Cell T] (a : core.sync.atomic.Atomic T) (val : T) (_order : core.sync.atomic.Ordering) :
    M T :=
  Commonware.Sync.Atomic.swap a val

/--
`fetch_add`: "Adds to the current value, returning the previous value. This operation
wraps around on overflow." Every ordering is accepted.
-/
def fetch_add [RInt T] [Cell T] (a : core.sync.atomic.Atomic T) (val : T)
    (_order : core.sync.atomic.Ordering) : M T :=
  Commonware.Sync.Atomic.fetch_add a val

/--
`fetch_sub`: "Subtracts from the current value, returning the previous value. This
operation wraps around on overflow." Every ordering is accepted.
-/
def fetch_sub [RInt T] [Cell T] (a : core.sync.atomic.Atomic T) (val : T)
    (_order : core.sync.atomic.Ordering) : M T :=
  Commonware.Sync.Atomic.fetch_sub a val

/--
`compare_exchange`: "Stores a value into the atomic integer if the current value is the
same as the `current` value. The return value is a result indicating whether the new value
was written and containing the previous value." A failure ordering of `Release` or
`AcqRel` panics.
-/
def compare_exchange [Cell T] (a : core.sync.atomic.Atomic T) (current new : T)
    (success failure : core.sync.atomic.Ordering) : M (core.result.Result T T) :=
  Commonware.Sync.Atomic.compare_exchange_ord a current new success.toSync failure.toSync

end Commonware.Std.AtomicOps

/-- `AtomicU8::load`: "Loads a value from the atomic integer." -/
def core.sync.atomic.Atomic_U8.load (a : core.sync.atomic.Atomic U8)
    (order : core.sync.atomic.Ordering) : M U8 :=
  Commonware.Std.AtomicOps.load a order

theorem core.sync.atomic.Atomic_U8.load_eq (a : core.sync.atomic.Atomic U8)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_U8.load a order = Commonware.Sync.Atomic.load_ord a order.toSync :=
  rfl

/-- `AtomicU8::store`: "Stores a value into the atomic integer." -/
def core.sync.atomic.Atomic_U8.store (a : core.sync.atomic.Atomic U8) (val : U8)
    (order : core.sync.atomic.Ordering) : M Unit :=
  Commonware.Std.AtomicOps.store a val order

theorem core.sync.atomic.Atomic_U8.store_eq (a : core.sync.atomic.Atomic U8) (val : U8)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_U8.store a val order
      = Commonware.Sync.Atomic.store_ord a val order.toSync := rfl

/-- `AtomicU64::new`: "Creates a new atomic integer." -/
def core.sync.atomic.Atomic_U64.new (v : U64) : M (core.sync.atomic.Atomic U64) :=
  Commonware.Std.AtomicOps.new v

theorem core.sync.atomic.Atomic_U64.new_eq (v : U64) :
    core.sync.atomic.Atomic_U64.new v = Commonware.Sync.Atomic.new v := rfl

/-- `AtomicU64::load`: "Loads a value from the atomic integer." -/
def core.sync.atomic.Atomic_U64.load (a : core.sync.atomic.Atomic U64)
    (order : core.sync.atomic.Ordering) : M U64 :=
  Commonware.Std.AtomicOps.load a order

theorem core.sync.atomic.Atomic_U64.load_eq (a : core.sync.atomic.Atomic U64)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_U64.load a order = Commonware.Sync.Atomic.load_ord a order.toSync :=
  rfl

/-- `AtomicU64::store`: "Stores a value into the atomic integer." -/
def core.sync.atomic.Atomic_U64.store (a : core.sync.atomic.Atomic U64) (val : U64)
    (order : core.sync.atomic.Ordering) : M Unit :=
  Commonware.Std.AtomicOps.store a val order

theorem core.sync.atomic.Atomic_U64.store_eq (a : core.sync.atomic.Atomic U64) (val : U64)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_U64.store a val order
      = Commonware.Sync.Atomic.store_ord a val order.toSync := rfl

/--
`AtomicU64::fetch_add`: "Adds to the current value, returning the previous value. This
operation wraps around on overflow."
-/
def core.sync.atomic.Atomic_U64.fetch_add (a : core.sync.atomic.Atomic U64) (val : U64)
    (order : core.sync.atomic.Ordering) : M U64 :=
  Commonware.Std.AtomicOps.fetch_add a val order

theorem core.sync.atomic.Atomic_U64.fetch_add_eq (a : core.sync.atomic.Atomic U64) (val : U64)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_U64.fetch_add a val order = Commonware.Sync.Atomic.fetch_add a val :=
  rfl

/-- `AtomicU64::fetch_sub`: "Subtracts from the current value, returning the previous value." -/
def core.sync.atomic.Atomic_U64.fetch_sub (a : core.sync.atomic.Atomic U64) (val : U64)
    (order : core.sync.atomic.Ordering) : M U64 :=
  Commonware.Std.AtomicOps.fetch_sub a val order

theorem core.sync.atomic.Atomic_U64.fetch_sub_eq (a : core.sync.atomic.Atomic U64) (val : U64)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_U64.fetch_sub a val order = Commonware.Sync.Atomic.fetch_sub a val :=
  rfl

/-- `AtomicUsize::new`: "Creates a new atomic integer." -/
def core.sync.atomic.Atomic_Usize.new (v : Usize) : M (core.sync.atomic.Atomic Usize) :=
  Commonware.Std.AtomicOps.new v

theorem core.sync.atomic.Atomic_Usize.new_eq (v : Usize) :
    core.sync.atomic.Atomic_Usize.new v = Commonware.Sync.Atomic.new v := rfl

/-- `AtomicUsize::load`: "Loads a value from the atomic integer." -/
def core.sync.atomic.Atomic_Usize.load (a : core.sync.atomic.Atomic Usize)
    (order : core.sync.atomic.Ordering) : M Usize :=
  Commonware.Std.AtomicOps.load a order

theorem core.sync.atomic.Atomic_Usize.load_eq (a : core.sync.atomic.Atomic Usize)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_Usize.load a order = Commonware.Sync.Atomic.load_ord a order.toSync :=
  rfl

/-- `AtomicUsize::fetch_add`: "Adds to the current value, returning the previous value." -/
def core.sync.atomic.Atomic_Usize.fetch_add (a : core.sync.atomic.Atomic Usize) (val : Usize)
    (order : core.sync.atomic.Ordering) : M Usize :=
  Commonware.Std.AtomicOps.fetch_add a val order

theorem core.sync.atomic.Atomic_Usize.fetch_add_eq (a : core.sync.atomic.Atomic Usize)
    (val : Usize) (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_Usize.fetch_add a val order
      = Commonware.Sync.Atomic.fetch_add a val := rfl

/-- `AtomicUsize::fetch_sub`: "Subtracts from the current value, returning the previous value." -/
def core.sync.atomic.Atomic_Usize.fetch_sub (a : core.sync.atomic.Atomic Usize) (val : Usize)
    (order : core.sync.atomic.Ordering) : M Usize :=
  Commonware.Std.AtomicOps.fetch_sub a val order

theorem core.sync.atomic.Atomic_Usize.fetch_sub_eq (a : core.sync.atomic.Atomic Usize)
    (val : Usize) (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_Usize.fetch_sub a val order
      = Commonware.Sync.Atomic.fetch_sub a val := rfl

/-- `AtomicBool::new`: "Creates a new `AtomicBool`." -/
def core.sync.atomic.Atomic_Bool.new (v : Bool) : M (core.sync.atomic.Atomic Bool) :=
  Commonware.Std.AtomicOps.new v

theorem core.sync.atomic.Atomic_Bool.new_eq (v : Bool) :
    core.sync.atomic.Atomic_Bool.new v = Commonware.Sync.Atomic.new v := rfl

/-- `AtomicBool::load`: "Loads a value from the bool." -/
def core.sync.atomic.Atomic_Bool.load (a : core.sync.atomic.Atomic Bool)
    (order : core.sync.atomic.Ordering) : M Bool :=
  Commonware.Std.AtomicOps.load a order

theorem core.sync.atomic.Atomic_Bool.load_eq (a : core.sync.atomic.Atomic Bool)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_Bool.load a order = Commonware.Sync.Atomic.load_ord a order.toSync :=
  rfl

/-- `AtomicBool::store`: "Stores a value into the bool." -/
def core.sync.atomic.Atomic_Bool.store (a : core.sync.atomic.Atomic Bool) (val : Bool)
    (order : core.sync.atomic.Ordering) : M Unit :=
  Commonware.Std.AtomicOps.store a val order

theorem core.sync.atomic.Atomic_Bool.store_eq (a : core.sync.atomic.Atomic Bool) (val : Bool)
    (order : core.sync.atomic.Ordering) :
    core.sync.atomic.Atomic_Bool.store a val order
      = Commonware.Sync.Atomic.store_ord a val order.toSync := rfl

/-- Dropping an atomic releases memory. Its value is a `bool`, an integer or a raw pointer,
none of which has a destructor (an `AtomicPtr` does not drop what it points to). The cell
stays in the world and nobody names it. -/
instance _root_.instDestructAtomic {T : Type} : core.marker.Destruct (core.sync.atomic.Atomic T) := ⟨fun _ => pure ()⟩

instance {T : Type} : Commonware.Std.QuietDrop (core.sync.atomic.Atomic T) := ⟨fun _ => rfl⟩

/-! ## Mutex -/

/-- `lock_api::Mutex<R, T>`: a handle to a cell that holds a `T`. -/
abbrev lock_api.mutex.Mutex (R : Type) (T : Type) : Type := Commonware.Sync.Mutex T

/-- `lock_api::MutexGuard<R, T>`: the lock it holds and the value behind it. -/
abbrev lock_api.mutex.MutexGuard (R : Type) (T : Type) : Type := Commonware.Sync.MutexGuard T

/-- `Mutex::new`: "Creates a new mutex in an unlocked state ready for use." -/
def lock_api.mutex.Mutex.new {R T : Type} [Cell T] (val : T) : M (lock_api.mutex.Mutex R T) :=
  Commonware.Sync.Mutex.new val

theorem lock_api.mutex.Mutex.new_eq {R T : Type} [Cell T] (val : T) :
    lock_api.mutex.Mutex.new (R := R) val = Commonware.Sync.Mutex.new val := rfl

/--
`Mutex::lock`: "Acquires a mutex, blocking the current thread until it is able to do so."
-/
def lock_api.mutex.Mutex.lock {R T : Type} [Cell T] (m : lock_api.mutex.Mutex R T) :
    M (lock_api.mutex.MutexGuard R T) :=
  Commonware.Sync.Mutex.lock m

theorem lock_api.mutex.Mutex.lock_eq {R T : Type} [Cell T] (m : lock_api.mutex.Mutex R T) :
    lock_api.mutex.Mutex.lock m = Commonware.Sync.Mutex.lock m := rfl

/--
`Mutex::try_lock`: "Attempts to acquire this lock. If the lock could not be acquired at
this time, then `None` is returned."
-/
def lock_api.mutex.Mutex.try_lock {R T : Type} [Cell T] (m : lock_api.mutex.Mutex R T) :
    M (Option (lock_api.mutex.MutexGuard R T)) :=
  Commonware.Sync.Mutex.try_lock m

theorem lock_api.mutex.Mutex.try_lock_eq {R T : Type} [Cell T] (m : lock_api.mutex.Mutex R T) :
    lock_api.mutex.Mutex.try_lock m = Commonware.Sync.Mutex.try_lock m := rfl

/-- `Mutex::into_inner`: "Consumes this mutex, returning the underlying data." -/
def lock_api.mutex.Mutex.into_inner {R T : Type} [Cell T] (m : lock_api.mutex.Mutex R T) : M T :=
  Commonware.Sync.Mutex.into_inner m

theorem lock_api.mutex.Mutex.into_inner_eq {R T : Type} [Cell T] (m : lock_api.mutex.Mutex R T) :
    lock_api.mutex.Mutex.into_inner m = Commonware.Sync.Mutex.into_inner m := rfl

/-- The drop of a `MutexGuard`: store the value of the guard and release the lock. -/
def lock_api.mutex.MutexGuard.drop {R T : Type} [Cell T] (g : lock_api.mutex.MutexGuard R T) :
    M Unit :=
  Commonware.Sync.MutexGuard.drop g

theorem lock_api.mutex.MutexGuard.drop_eq {R T : Type} [Cell T]
    (g : lock_api.mutex.MutexGuard R T) :
    lock_api.mutex.MutexGuard.drop g = Commonware.Sync.MutexGuard.drop g := rfl

/-- `Deref for MutexGuard`: the value that was read when the lock was taken. -/
instance _root_.instDerefMutexGuard {R T : Type} : core.ops.deref.Deref (lock_api.mutex.MutexGuard R T) where
  Target := T
  deref g := pure g.value

/-- `DerefMut for MutexGuard`: the value, and the guard with a new value. -/
instance _root_.instDerefMutMutexGuard {R T : Type} : core.ops.deref.DerefMut (lock_api.mutex.MutexGuard R T) where
  deref_mut g := pure (g.value, fun v => pure (Commonware.Sync.MutexGuard.set g v))

/--
Dropping a mutex drops its value in Rust: the value its cell holds. A copy of the handle names
the same mutex, so the drop is right only where the mutex is dropped once: owned by a value, or
by an `Arc` that counts its references (Std/Arc.lean). The extractor rejects a drop through
an `Arc` that is its content. The cell stays in the world and nobody names it.
-/
instance _root_.instDestructMutex {R T : Type} [Cell T] [core.marker.Destruct T] :
    core.marker.Destruct (lock_api.mutex.Mutex R T) :=
  ⟨fun m => do core.mem.drop_glue (← Commonware.Sync.readCell (T := T) m.id)⟩

/-- `Default for Mutex`: "Creates a `Mutex<T>`, with the `Default` value for T." -/
def lock_api.mutex.Mutex.default {R T : Type} [Cell T] [core.default.Default T] :
    M (lock_api.mutex.Mutex R T) := do
  lock_api.mutex.Mutex.new (← core.default.Default.default)

theorem lock_api.mutex.Mutex.default_eq {R T : Type} [Cell T] [core.default.Default T] :
    lock_api.mutex.Mutex.default (R := R) (T := T) =
      core.default.Default.default >>= fun v => Commonware.Sync.Mutex.new v := rfl

instance _root_.instDefaultMutexOfCell {R T : Type} [Cell T] [core.default.Default T] :
    core.default.Default (lock_api.mutex.Mutex R T) := ⟨lock_api.mutex.Mutex.default⟩

/-! ## RwLock -/

/-- `lock_api::RwLock<R, T>`: a handle to a cell that holds a `T`. -/
abbrev lock_api.rwlock.RwLock (R : Type) (T : Type) : Type := Commonware.Sync.RwLock T

/-- `lock_api::RwLockReadGuard<R, T>`: one shared hold and the value that was read. -/
abbrev lock_api.rwlock.RwLockReadGuard (R : Type) (T : Type) : Type := Commonware.Sync.ReadGuard T

/-- `lock_api::RwLockWriteGuard<R, T>`: the exclusive hold and the value behind it. -/
abbrev lock_api.rwlock.RwLockWriteGuard (R : Type) (T : Type) : Type :=
  Commonware.Sync.WriteGuard T

/-- `RwLock::new`: "Creates a new instance of an `RwLock<T>` which is unlocked." -/
def lock_api.rwlock.RwLock.new {R T : Type} [Cell T] (val : T) : M (lock_api.rwlock.RwLock R T) :=
  Commonware.Sync.RwLock.new val

theorem lock_api.rwlock.RwLock.new_eq {R T : Type} [Cell T] (val : T) :
    lock_api.rwlock.RwLock.new (R := R) val = Commonware.Sync.RwLock.new val := rfl

/--
`RwLock::read`: "Locks this `RwLock` with shared read access, blocking the current thread
until it can be acquired."
-/
def lock_api.rwlock.RwLock.read {R T : Type} [Cell T] (l : lock_api.rwlock.RwLock R T) :
    M (lock_api.rwlock.RwLockReadGuard R T) :=
  Commonware.Sync.RwLock.read l

theorem lock_api.rwlock.RwLock.read_eq {R T : Type} [Cell T] (l : lock_api.rwlock.RwLock R T) :
    lock_api.rwlock.RwLock.read l = Commonware.Sync.RwLock.read l := rfl

/--
`RwLock::write`: "Locks this `RwLock` with exclusive write access, blocking the current
thread until it can be acquired."
-/
def lock_api.rwlock.RwLock.write {R T : Type} [Cell T] (l : lock_api.rwlock.RwLock R T) :
    M (lock_api.rwlock.RwLockWriteGuard R T) :=
  Commonware.Sync.RwLock.write l

theorem lock_api.rwlock.RwLock.write_eq {R T : Type} [Cell T] (l : lock_api.rwlock.RwLock R T) :
    lock_api.rwlock.RwLock.write l = Commonware.Sync.RwLock.write l := rfl

/--
`RwLock::try_read`: "Attempts to acquire this `RwLock` with shared read access. If the
access could not be granted at this time, then `None` is returned."
-/
def lock_api.rwlock.RwLock.try_read {R T : Type} [Cell T] (l : lock_api.rwlock.RwLock R T) :
    M (Option (lock_api.rwlock.RwLockReadGuard R T)) :=
  Commonware.Sync.RwLock.try_read l

theorem lock_api.rwlock.RwLock.try_read_eq {R T : Type} [Cell T]
    (l : lock_api.rwlock.RwLock R T) :
    lock_api.rwlock.RwLock.try_read l = Commonware.Sync.RwLock.try_read l := rfl

/--
`RwLock::try_write`: "Attempts to lock this `RwLock` with exclusive write access. If the
lock could not be acquired at this time, then `None` is returned."
-/
def lock_api.rwlock.RwLock.try_write {R T : Type} [Cell T] (l : lock_api.rwlock.RwLock R T) :
    M (Option (lock_api.rwlock.RwLockWriteGuard R T)) :=
  Commonware.Sync.RwLock.try_write l

theorem lock_api.rwlock.RwLock.try_write_eq {R T : Type} [Cell T]
    (l : lock_api.rwlock.RwLock R T) :
    lock_api.rwlock.RwLock.try_write l = Commonware.Sync.RwLock.try_write l := rfl

/-- The drop of a read guard: release one shared hold. The value is not stored. -/
def lock_api.rwlock.RwLockReadGuard.drop {R T : Type} (g : lock_api.rwlock.RwLockReadGuard R T) :
    M Unit :=
  Commonware.Sync.ReadGuard.drop g

theorem lock_api.rwlock.RwLockReadGuard.drop_eq {R T : Type}
    (g : lock_api.rwlock.RwLockReadGuard R T) :
    lock_api.rwlock.RwLockReadGuard.drop g = Commonware.Sync.ReadGuard.drop g := rfl

/-- The drop of a write guard: store the value of the guard and release the lock. -/
def lock_api.rwlock.RwLockWriteGuard.drop {R T : Type} [Cell T]
    (g : lock_api.rwlock.RwLockWriteGuard R T) : M Unit :=
  Commonware.Sync.WriteGuard.drop g

theorem lock_api.rwlock.RwLockWriteGuard.drop_eq {R T : Type} [Cell T]
    (g : lock_api.rwlock.RwLockWriteGuard R T) :
    lock_api.rwlock.RwLockWriteGuard.drop g = Commonware.Sync.WriteGuard.drop g := rfl

/-!
A guard that a value holds, as a field of a struct, drops through its drop model when the
value drops. Each instance is the model of the guard, so a drop through the class and a drop
at a drop site run the same steps.
-/

instance instDestructMutexGuard {T : Type} [Cell T] :
    core.marker.Destruct (Commonware.Sync.MutexGuard T) := ⟨Commonware.Sync.MutexGuard.drop⟩

instance instDestructReadGuard {T : Type} :
    core.marker.Destruct (Commonware.Sync.ReadGuard T) := ⟨Commonware.Sync.ReadGuard.drop⟩

instance instDestructWriteGuard {T : Type} [Cell T] :
    core.marker.Destruct (Commonware.Sync.WriteGuard T) := ⟨Commonware.Sync.WriteGuard.drop⟩

/-- `Deref for RwLockReadGuard`: the value that was read when the lock was taken. -/
instance _root_.instDerefRwLockReadGuard {R T : Type} : core.ops.deref.Deref (lock_api.rwlock.RwLockReadGuard R T) where
  Target := T
  deref g := pure g.value

/-- `Deref for RwLockWriteGuard`: the value behind the guard. -/
instance _root_.instDerefRwLockWriteGuard {R T : Type} : core.ops.deref.Deref (lock_api.rwlock.RwLockWriteGuard R T) where
  Target := T
  deref g := pure g.value

/-- `DerefMut for RwLockWriteGuard`: the value, and the guard with a new value. -/
instance _root_.instDerefMutRwLockWriteGuard {R T : Type} : core.ops.deref.DerefMut (lock_api.rwlock.RwLockWriteGuard R T) where
  deref_mut g := pure (g.value, fun v => pure (Commonware.Sync.WriteGuard.set g v))

/-- Dropping a lock drops its value in Rust: the value its cell holds, as for a mutex. -/
instance _root_.instDestructRwLock {R T : Type} [Cell T] [core.marker.Destruct T] :
    core.marker.Destruct (lock_api.rwlock.RwLock R T) :=
  ⟨fun l => do core.mem.drop_glue (← Commonware.Sync.readCell (T := T) l.id)⟩

/-- Declared because the drop of a lock drops its value. The extractor reads it. -/
def Commonware.Std.lockDropsValue : Unit := ()
