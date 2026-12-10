import Commonware.Core.Sync
import Commonware.Std.CoreTraits
import Commonware.Std.WriteBack
import Commonware.Std.FnState

/-!
# Thread locals and `RefCell`

`thread_local!` of std and the `RefCell` such a static usually holds, from the sources of
nightly-2026-11-12: std/src/thread/local.rs, std/src/sys/thread_local/native/mod.rs and
eager.rs, core/src/cell.rs.

```text
 Rust                                    Lean
 static K: T in thread_local!            std.thread.«local».LocalKey T: the path of K and the
   (the const form)                      computation of its initializer
 K.with(f)                               the value of K in the thread's store, at the first
                                         access the initializer's, then f on it
 RefCell<T>                              core.cell.RefCell T: a handle to a cell that holds a T
 c.borrow()                              one shared hold of the cell, or the panic
                                         "RefCell already mutably borrowed"
 c.borrow_mut()                          the exclusive hold, or the panic "RefCell already
                                         borrowed"
 Ref<T>, RefMut<T>                       the hold and the value read. The drop of a RefMut
                                         stores its value and frees the cell
```

The store of the thread is part of the trace (Core/World.lean, `World.local?`): the first
access of a key appends the event `tls` with the Rust path of its static and its value, and
`M.tls` (Core/Monad.lean) reads and writes it. Two scope assumptions (TRUST.md, Adequacy):

```text
 T1 one thread    a key holds one value for the whole run. Rust has one per thread, so this is
                  exact when every poll runs on one thread (the deterministic runtime, a
                  current-thread executor), the scope in which atomics are one step each
 T2 no exit       the thread never exits: a value is never dropped and the AccessError of a
                  key accessed during or after its destruction never happens
```

`thread_local!` has two forms. The extractor accepts the const form only (extractor/src/tls.rs):
its initializer is a constant, which Rust evaluates when it compiles the program, so at run
time it neither panics nor reaches the key. `with` then calls its callable exactly once. The
lazy form runs its initializer at the first access, where it can panic (Rust drops the callable
uncalled and runs the initializer again at the next access) or reach the key again (the outer
value replaces the inner one, which is dropped): the extractor refuses it.

A `RefCell` is a handle, as a lock of Core/Sync.lean: the lock state of its cell is the borrow
flag. A guard holds the value it read, and the drop of a `RefMut` stores the value back. Rust
writes through the guard at once, so this is exact while every guard ends in its drop: the
extractor refuses `mem::forget` of a guard and every other way to end one without its drop
(`drop_models` of targets.toml, drops.rs guards_end_in_a_drop), and every method that reads
the value past the borrow flag (`as_ptr`, `get_mut`, `try_borrow_unguarded`, `undo_leak`).
The extractor refuses every method of these types that has no model here, by name (tls.rs).
Rust panics at a shared borrow past `isize::MAX` live `Ref`s. The model has no such bound:
a program reaches it only with more live guards than its address space holds.
-/

open Commonware

/-! ## RefCell -/

/-- `core::cell::RefCell<T>`: a handle to a cell of the world that holds a `T`. The lock state
of the cell is the borrow flag: free, held by one `RefMut`, or shared by `Ref`s. -/
structure core.cell.RefCell (T : Type) where
  id : Nat
  deriving DecidableEq, Repr, Inhabited

instance {T : Type} : Cell (core.cell.RefCell T) where
  enc c := Cell.enc c.id
  dec v := (Cell.dec v).map core.cell.RefCell.mk
  dec_enc c := by simp

/-- `core::cell::Ref<'b, T>`: one shared hold of the cell and the value read when it was
taken. -/
structure core.cell.Ref (T : Type) where
  cell : core.cell.RefCell T
  value : T

/-- `core::cell::RefMut<'b, T>`: the exclusive hold of the cell and the value behind it. -/
structure core.cell.RefMut (T : Type) where
  cell : core.cell.RefCell T
  value : T

namespace core.cell

variable {T : Type}

/-- `RefCell::new` (cell.rs 976): a new cell that holds the value, not borrowed. -/
def RefCell.new [Cell T] (value : T) : M (RefCell T) := do
  pure ⟨← Sync.newCell value⟩

/-- `RefCell::borrow` (cell.rs 1126-1131): one more shared hold. While a `RefMut` holds the
cell it panics with "RefCell already mutably borrowed" (`panic_already_mutably_borrowed`,
cell.rs 929-935). -/
def RefCell.borrow [Cell T] (self : RefCell T) : M (Ref T) := do
  match ← Sync.tryRlockCell (T := T) self.id with
  | some x => pure ⟨self, x⟩
  | none => M.panic

/-- `RefCell::borrow_mut` (cell.rs 1226-1231): the exclusive hold. While any guard holds the
cell it panics with "RefCell already borrowed" (`panic_already_borrowed`, cell.rs 917-923). -/
def RefCell.borrow_mut [Cell T] (self : RefCell T) : M (RefMut T) := do
  match ← Sync.tryLockCell (T := T) self.id with
  | some x => pure ⟨self, x⟩
  | none => M.panic

/-- The drop of a `Ref` (`BorrowRef::drop`, cell.rs 1587-1593): one shared hold less. -/
def Ref.drop (g : Ref T) : M Unit := Sync.runlockCell g.cell.id

/-- The drop of a `RefMut` (`BorrowRefMut::drop`, cell.rs 2055-2061): the value of the guard
is the value of the cell, which is free again. -/
def RefMut.drop [Cell T] (g : RefMut T) : M Unit := Sync.unlockCell g.cell.id g.value

/-- The guard with a new value behind it. -/
def RefMut.set (g : RefMut T) (x : T) : RefMut T := { g with value := x }

end core.cell

instance _root_.instDestructRef {T : Type} : core.marker.Destruct (core.cell.Ref T) :=
  ⟨core.cell.Ref.drop⟩

instance _root_.instDestructRefMut {T : Type} [Cell T] :
    core.marker.Destruct (core.cell.RefMut T) :=
  ⟨core.cell.RefMut.drop⟩

/-- Dropping a `RefCell` drops its value: the value its cell holds. -/
instance _root_.instDestructRefCell {T : Type} [Cell T] [core.marker.Destruct T] :
    core.marker.Destruct (core.cell.RefCell T) :=
  ⟨fun c => do core.mem.drop_glue (← Sync.readCell (T := T) c.id)⟩

/-- `Deref for Ref` (cell.rs): the value read when the hold was taken. -/
instance _root_.instDerefRef {T : Type} : core.ops.deref.Deref (core.cell.Ref T) where
  Target := T
  deref g := pure g.value

/-- `Deref for RefMut`: the value behind the guard. -/
instance _root_.instDerefRefMut {T : Type} : core.ops.deref.Deref (core.cell.RefMut T) where
  Target := T
  deref g := pure g.value

/-- `DerefMut for RefMut`: the value, and the guard with a new value. -/
instance _root_.instDerefMutRefMut {T : Type} : core.ops.deref.DerefMut (core.cell.RefMut T) where
  deref_mut g := pure (g.value, fun v => pure (core.cell.RefMut.set g v))

/-! ## LocalKey -/

/-- `std::thread::LocalKey<T>`: the key of a static that `thread_local!` declares. `key` is the
Rust path of the static, `init` computes its initial value. -/
structure std.thread.«local».LocalKey (T : Type) where
  key : String
  init : M T

namespace std.thread.«local».LocalKey

variable {T : Type}

/-- The key of `thread_local!`'s const form: the path of the static and its constant
initializer (std/src/sys/thread_local/native/mod.rs 57-81). -/
def ofConst (key : String) (init : M T) : LocalKey T := ⟨key, init⟩

/-- The value of the key in the thread's store. The first access stores the value of the
initializer (`EagerStorage::get`, eager.rs). -/
def get [Cell T] (k : LocalKey T) : M T := do
  match ← M.tls k.key none with
  | some v => Sync.decode (some v)
  | none =>
    let x ← k.init
    let _ ← M.tls k.key (some (Cell.enc x))
    pure x

/-- `LocalKey::with` (thread/local.rs 430-438, `try_with` 465-475): `f` on the value of the
key. Its `AccessError` panic needs a thread that exits (T2), so it never happens. -/
def «with» {R : Type} [Cell T] (k : LocalKey T) (f : T → M R) : M R := do
  f (← k.get)

/-- `with` with a callable that keeps a mutable borrow: the callable comes back with the state
its call left, as `Option::map` in Std/FnState.lean. `lent` are the drops of the caller's
unwind edge, each a function of the callable. `f` is called once by value, so where it panics
its own drop runs, then those, on the callable as the call left it. -/
def «with'lend» {R S : Type} [Cell T] (k : LocalKey T)
    (f : Commonware.Std.FnSt S (S → T → M (R × S)))
    (lent : List (Commonware.Std.FnSt S (S → T → M (R × S)) → M Unit) := []) :
    M (R × Commonware.Std.FnSt S (S → T → M (R × S))) := do
  let x ← k.get
  let (r, f) ← Commonware.Std.FnSt.run f x (lent := (fun f => f.dropNow) :: lent)
  f.dropNow
  pure (r, f)

end std.thread.«local».LocalKey
