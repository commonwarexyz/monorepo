import Commonware.Std.Count
import Commonware.Std.CoreData
import Commonware.Std.CoreTraits
import Commonware.Core.WpLoop

/-!
# An `Arc` that counts its references

`alloc::sync::Arc<T>` for a content whose drop runs code, or whose sharing the code observes.
Every other `Arc<T>` is its content (Std/Weak.lean), which `Arc.clone_erases` and
`Arc.drop_erases` justify for a content with a quiet drop. A counted `Arc` is the content and the
strong count cell, the way a `Bytes` share is (Std/BytesRaw.lean).

```text
 Rust (alloc sync.rs)        Lean                                       std
 Arc::new(x)                 new cell 1, <x, cell>                      -
 Arc::clone(&a)              Count.retain a.strong, a                   fetch_add, abort above
                                                                        isize::MAX
 drop(a)                     Count.release a.strong, then the content's fetch_sub, the 1 -> 0
                             drop when it was the last                  step drops the content
 &*a                         a.val                                      -
 Arc::downgrade(&a)          <some (a.val, a.strong)>                   weak count + 1
 Weak::upgrade(&w)           none -> none. some (x, c): std's loop on   fetch_update with
                             c: 0 -> none, above isize::MAX -> panic,   checked_increment
                             else add 1, some
 drop(w), Weak::clone        pure (), w                                 weak count - 1, + 1
 Arc::ptr_eq(&a, &b)         the two count cells are one cell           address equality
```

Every copy holds the content. Rust reaches the content only through `&T` while the count is
above 1, and every type with interior mutability is a handle to a cell in the model, so the
contents of all copies stay equal. The content's destructor runs once, at the release that takes
the count from 1 to 0, in the task that releases, before its drop returns: where Rust runs it
(`drop_slow` after the fence).

What `upgrade` answers. Rust's answer is a function of the strong count (alloc/src/rcs/arc.rs:
3435-3460), and so is the model's: std's loop on the count cell. The model's count is Rust's
wherever an upgrade runs. Core runs the drops that a stopped side owes (`Prog.cancel`,
Core/Conc.lean), so a clone held by a dropped future is released where Rust releases it. The
drops of generated code are checked against rustc's drop elaboration (extractor/src/drops2.rs),
and a model of a collection drops the values it discards where Rust does (the differential std
suite logs every clone and drop, `nw` on every oracle answer). A panic ends the run (TRUST.md,
Unwinding), so no upgrade follows a drop it skips. One drop runs earlier than in Rust: a future
with a hand-written poll drops the state it left at its `Ready` poll (Core/Conc.lean,
`Future.ofPoll`), where a holder that keeps a finished future drops it later in Rust. An upgrade
between the two sees a count below Rust's and can answer none where Rust answers some (DESIGN.md
6 states that drop).

A `Weak` has no count of its own here: it keeps neither the allocation nor its address alive.
Nothing modelled reads the weak count, so `get_mut`, `make_mut`, `as_ptr`, `into_raw` and
`from_raw` stay hard errors of the extractor.

The count cell is sequentially consistent, as every cell of Core.
-/

namespace Commonware.Std

open Commonware Commonware.Sync
open Commonware.Raw (isizeMax)

/-- A counted `Arc<T>`: the content and the strong count cell that all its clones share. -/
structure Arc (T : Type) where
  val : T
  strong : Atomic Usize

/-- A `Weak<T>` of a counted `Arc<T>`: the content and the strong count cell, or nothing for
one that `Weak::new` made. -/
structure Arc.Weak (T : Type) where
  alloc : Option (T × Atomic Usize)

namespace Arc

variable {T : Type}

/-- `Arc::new`: a new count cell that holds 1. -/
def new (x : T) : M (Arc T) := do
  let c ← Atomic.new (⟨1⟩ : Usize)
  pure ⟨x, c⟩

/-- `Arc::clone`: one more reference to the same content and cell. -/
def clone (a : Arc T) : M (Arc T) := do
  Count.retain a.strong
  pure a

/-- `Drop for Arc`: one reference less. The release that takes the count from 1 to 0 runs
the content's destructor. -/
def drop [core.marker.Destruct T] (a : Arc T) : M Unit := do
  if ← Count.release a.strong then core.mem.drop_glue a.val else pure ()

/-- `Arc::ptr_eq`: the two point to one allocation, which is one count cell. -/
def ptr_eq (a b : Arc T) : Bool := a.strong.id == b.strong.id

/-- `Arc::downgrade`: the content and the count cell. -/
def downgrade (a : Arc T) : M (Weak T) := pure ⟨some (a.val, a.strong)⟩

/-- `Weak::new`: no allocation, so every upgrade answers none. -/
def Weak.new : Weak T := ⟨none⟩

/-- One turn of std's `fetch_update` loop with `checked_increment`: a count of 0 gives none, one
above `isize::MAX` panics (the assert of `checked_increment`), else a compare-exchange to one more.
A failed compare-exchange tries again. -/
def upgradeTurn (x : T) (c : Atomic Usize) (_ : Unit) : M (Unit ⊕ Option (Arc T)) := do
  let n ← c.load
  if n.val.toNat = 0 then pure (.inr none)
  else if n.val.toNat > isizeMax then M.panic
  else match ← c.compare_exchange n (Count.up n) with
    | .Ok _ => pure (.inr (some ⟨x, c⟩))
    | .Err _ => pure (.inl ())

/--
`Weak::upgrade`. A weak pointer from `Weak::new` answers none. Otherwise std's loop, which
answers none at count 0 and adds one reference above it.
-/
def Weak.upgrade (wk : Weak T) : M (Option (Arc T)) :=
  match wk.alloc with
  | none => pure none
  | some (x, c) => rustLoop (upgradeTurn x c) ()

end Arc

instance Arc.instClone {T : Type} : core.clone.Clone (Arc T) := ⟨Arc.clone⟩

instance _root_.Commonware.Std.instDestructArc {T : Type} [core.marker.Destruct T] : core.marker.Destruct (Arc T) := ⟨Arc.drop⟩

instance _root_.Commonware.Std.instCloneWeak {T : Type} : core.clone.Clone (Arc.Weak T) := ⟨fun w => pure w⟩

/-- A weak pointer keeps no count here: its drop does nothing. -/
instance _root_.Commonware.Std.instDestructWeak {T : Type} : core.marker.Destruct (Arc.Weak T) := ⟨fun _ => pure ()⟩

instance {T : Type} : QuietDrop (Arc.Weak T) := ⟨fun _ => rfl⟩

/-- `Default for Weak<T>` (alloc/src/rcs/arc.rs 3610-3628): `Weak::new()`, "without allocating
memory", so every upgrade of it answers none. -/
instance _root_.Commonware.Std.instDefaultArcWeak {T : Type} : core.default.Default (Arc.Weak T) :=
  ⟨pure Arc.Weak.new⟩

/-- A cell holds a counted `Arc` as its content and the index of its count cell. -/
instance {T : Type} [Cell T] : Cell (Arc T) where
  enc a := Cell.enc (a.val, a.strong)
  dec v := (Cell.dec (T := T × Atomic Usize) v).map fun p => ⟨p.1, p.2⟩
  dec_enc a := by cases a; simp

/-- A cell holds a weak pointer as what it points to, if anything. -/
instance {T : Type} [Cell T] : Cell (Arc.Weak T) where
  enc w := Cell.enc w.alloc
  dec v := (Cell.dec (T := Option (T × Atomic Usize)) v).map fun p => ⟨p⟩
  dec_enc w := by cases w; simp

end Commonware.Std
