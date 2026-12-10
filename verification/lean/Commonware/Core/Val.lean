import Commonware.Core.SorryGuard
/-!
# The cell store

State that Rust keeps behind a shared reference lives in cells of the world. A cell holds a
value and a lock state. A lock or an atomic in extracted code is the index of its cell.

```text
 Val        unit | int i | pair a b          first order, so the world stays in Type
 LockState  free | held | shared n           shared n: n + 1 shared holders
 CellSlot   value : Val  +  lock : LockState one cell
 store      List CellSlot                    a handle is an index, cells are never freed

 operation       answer                 what it does
 new v           the new handle         appends a free cell that holds v
 get id          the value              reads, whatever the lock state
 upd id u        the old value          read-modify-write in one step (put, cas, casFst, add)
 lock id         the value              free -> held.              Not free: cannot run
 tryLock id      the value, or busy     as lock, never blocks
 unlock id v     true                   held -> free, the value becomes v
 rlock id        the value              free or shared: one more shared holder.  Held: cannot run
 tryRlock id     the value, or busy     as rlock, never blocks
 runlock id      true                   one shared holder less
 downgrade id v  true                   held -> one shared holder, the value becomes v
```

An operation that the Rust type system excludes answers a fault and changes nothing: any
operation on a handle without a cell, an `unlock` or `downgrade` of a cell that is not held, a
`runlock` of a cell without shared holder, an `add` on a value that is not an integer. The
fault is `none`, or `false` for the operations that answer a flag. The typed operations of
`Core/Sync.lean` turn a fault into a panic.
-/

namespace Commonware

/-- The value of a cell: a first-order tree. `Cell` instances encode typed values into it. -/
inductive Val where
  /-- The empty value: `()`, and the end of a list of fields. -/
  | unit
  /-- An integer: scalars, booleans, constructor tags, handles. -/
  | int (i : Int)
  /-- An ordered pair. -/
  | pair (a b : Val)
  deriving DecidableEq, Repr, Inhabited

/-- The lock state of a cell. -/
inductive LockState where
  /-- Nobody holds the lock. -/
  | free
  /-- One exclusive holder. -/
  | held
  /-- `more + 1` shared holders. -/
  | shared (more : Nat)
  deriving DecidableEq, Repr, Inhabited

/-- One cell: its value and its lock state. -/
structure CellSlot where
  value : Val
  lock : LockState
  deriving DecidableEq, Repr, Inhabited

/--
Reduction of an integer into the range of a Rust integer type. The same function as
`RInt.wrap`, stated here because the world is defined before the integer types.
-/
def Val.wrap (signed : Bool) (bits : Nat) (i : Int) : Int :=
  if signed then i.bmod (2 ^ bits) else i % 2 ^ bits

/-- How a read-modify-write computes the new value of a cell from the old one. -/
inductive CellUpd where
  /-- Replace the value: `store` and `swap`. -/
  | put (v : Val)
  /-- Replace `old` by `new`, keep any other value: `compare_exchange`. -/
  | cas (old new : Val)
  /--
  Replace a pair whose first component is `old` by `new`, keep any other value: the
  `compare_exchange` of a raw pointer, which compares addresses only.
  -/
  | casFst (old new : Val)
  /-- Add `d` to an integer and wrap into the type: `fetch_add` and `fetch_sub`. -/
  | add (d : Int) (signed : Bool) (bits : Nat)
  deriving DecidableEq, Repr, Inhabited

/-- The new value. `none` when the update does not apply to the old one. -/
def CellUpd.apply : CellUpd → Val → Option Val
  | .put v, _ => some v
  | .cas old new, v => some (if v = old then new else v)
  | .casFst old new, .pair a b => some (if a = old then new else .pair a b)
  | .casFst _ _, v => some v
  | .add d signed bits, .int i => some (.int (Val.wrap signed bits (i + d)))
  | .add .., _ => none

/--
`casFst old new` on a pair `pair a b` is `cas (pair old b) new`: the expected value takes its
second component from the cell. A `cas` with another second component keeps the value where
`casFst` stores `new`, so `casFst` is a primitive of its own (a pointer compare-exchange
compares addresses, not provenance).
-/
theorem CellUpd.casFst_apply_pair (old new a b : Val) :
    (CellUpd.casFst old new).apply (.pair a b) =
      (CellUpd.cas (.pair old b) new).apply (.pair a b) := by
  simp [CellUpd.apply]

/-- The operations on cells. Each one is a single effect. -/
inductive CellOp where
  | new (v : Val)
  | get (id : Nat)
  | upd (id : Nat) (u : CellUpd)
  | lock (id : Nat)
  | tryLock (id : Nat)
  | unlock (id : Nat) (v : Val)
  | rlock (id : Nat)
  | tryRlock (id : Nat)
  | runlock (id : Nat)
  | downgrade (id : Nat) (v : Val)
  deriving DecidableEq, Repr, Inhabited

/-- The answer of each operation. `none` and `false` are faults, `some none` is busy. -/
abbrev CellOp.Resp : CellOp → Type
  | .new _ => Nat
  | .get _ | .upd .. | .lock _ | .rlock _ => Option Val
  | .tryLock _ | .tryRlock _ => Option (Option Val)
  | .unlock .. | .runlock _ | .downgrade .. => Bool

/-- The exclusive lock of a slot, taken. `none` when it is not free. -/
def CellSlot.acquire (s : CellSlot) : Option CellSlot :=
  match s.lock with
  | .free => some { s with lock := .held }
  | _ => none

/-- One more shared holder of a slot. `none` when it is held exclusively. -/
def CellSlot.share (s : CellSlot) : Option CellSlot :=
  match s.lock with
  | .free => some { s with lock := .shared 0 }
  | .shared n => some { s with lock := .shared (n + 1) }
  | .held => none

/-- One shared holder less. `none` when there is none. -/
def CellSlot.unshare (s : CellSlot) : Option CellSlot :=
  match s.lock with
  | .shared 0 => some { s with lock := .free }
  | .shared (n + 1) => some { s with lock := .shared n }
  | _ => none

/--
One operation on the store: its answer and the store after it. `none` means the operation
cannot run now: a `lock` of a cell that is not free, an `rlock` of a cell that is held.
-/
def CellOp.step : (op : CellOp) → List CellSlot → Option (op.Resp × List CellSlot)
  | .new v, cs => some (cs.length, cs ++ [⟨v, .free⟩])
  | .get id, cs => some (cs[id]?.map (·.value), cs)
  | .upd id u, cs =>
    match cs[id]? with
    | none => some (none, cs)
    | some s =>
      match u.apply s.value with
      | none => some (none, cs)
      | some v => some (some s.value, cs.set id { s with value := v })
  | .lock id, cs =>
    match cs[id]? with
    | none => some (none, cs)
    | some s =>
      match s.acquire with
      | none => none
      | some s' => some (some s.value, cs.set id s')
  | .tryLock id, cs =>
    match cs[id]? with
    | none => some (none, cs)
    | some s =>
      match s.acquire with
      | none => some (some none, cs)
      | some s' => some (some (some s.value), cs.set id s')
  | .unlock id v, cs =>
    match cs[id]? with
    | some ⟨_, .held⟩ => some (true, cs.set id ⟨v, .free⟩)
    | _ => some (false, cs)
  | .rlock id, cs =>
    match cs[id]? with
    | none => some (none, cs)
    | some s =>
      match s.share with
      | none => none
      | some s' => some (some s.value, cs.set id s')
  | .tryRlock id, cs =>
    match cs[id]? with
    | none => some (none, cs)
    | some s =>
      match s.share with
      | none => some (some none, cs)
      | some s' => some (some (some s.value), cs.set id s')
  | .runlock id, cs =>
    match cs[id]? with
    | none => some (false, cs)
    | some s =>
      match s.unshare with
      | none => some (false, cs)
      | some s' => some (true, cs.set id s')
  | .downgrade id v, cs =>
    match cs[id]? with
    | some ⟨_, .held⟩ => some (true, cs.set id ⟨v, .shared 0⟩)
    | _ => some (false, cs)

/--
The operation that answers `op` inside a poll. A `lock` and an `rlock` are the points where a
polled future can be pending, so a poll asks with the operation that never blocks.
-/
def CellOp.polled : CellOp → CellOp
  | .lock id => .tryLock id
  | .rlock id => .tryRlock id
  | op => op

/-- An operation is a `lock`, an `rlock`, or one that a poll runs as it is. -/
theorem CellOp.poll_cases (c : CellOp) :
    (∃ id, c = .lock id) ∨ (∃ id, c = .rlock id) ∨
      ((∀ id, c ≠ .lock id) ∧ ∀ id, c ≠ .rlock id) := by
  cases c <;> first
    | exact .inl ⟨_, rfl⟩
    | exact .inr (.inl ⟨_, rfl⟩)
    | exact .inr (.inr ⟨fun _ h => (nomatch h), fun _ h => (nomatch h)⟩)

end Commonware
