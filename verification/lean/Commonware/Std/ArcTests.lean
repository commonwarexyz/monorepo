import Commonware.Std.ArcLaws

/-!
# Tests of the counted `Arc`

The content below has a destructor with a visible effect: dropping it appends a note to the
trace. Each test runs a short program from any world and states what it leaves.

```text
 test                       program                                       result
 drop_runs_once             new, clone, drop, drop                        one drop note
 upgrade_after_last_drop    new, downgrade, drop, upgrade                 none
 upgrade_dropped_clone      new, downgrade, clone (never released),       some: the count is 1
                            drop, upgrade
 new_new_ptr_ne             new, new, ptr_eq                              false
 clone_ptr_eq               new, clone, ptr_eq                            true
```
-/

namespace Commonware.Std.ArcTests

open Commonware Commonware.Sync Commonware.Std

/-- A content whose destructor appends the note `drop [tag]` to the trace. -/
structure Noisy where
  tag : Nat

instance _root_.Commonware.Std.ArcTests.instDestructNoisy : core.marker.Destruct Noisy := ⟨fun x => M.emit (.note "drop" [x.tag])⟩

/-- The note the destructor of a value with this tag writes. -/
def dropped (tag : Nat) : Event := .note "drop" [tag]

theorem up_one : (Count.up ⟨1⟩).val.toNat = 2 := by decide
theorem down_up_one : (Count.down (Count.up ⟨1⟩)).val.toNat = 1 := by decide

/-- Two handles, both dropped: the content's destructor runs once. -/
theorem drop_runs_once (w : World) :
    wp (do
      let a ← Arc.new (⟨7⟩ : Noisy)
      let b ← a.clone
      a.drop
      b.drop) { ok := fun _ w' => w'.trace = w.trace ++ [dropped 7] } w := by
  have h0 := World.holds_addCell w (⟨1⟩ : Usize) .free
  rw [wp_bind, Arc.wp_new, Post.bind_ok, wp_bind, Arc.wp_clone_of_holds _ h0, Post.bind_ok]
  simp only [show ((⟨1⟩ : Usize)).val.toNat = 1 from rfl]
  simp only [Nat.one_ne_zero, ite_false, show ¬ (1 > Raw.isizeMax) by decide, wp_bind]
  rw [Arc.wp_drop_of_holds _ (h0.setCell _ _)]
  simp only [up_one, show (2 : Nat) ≠ 0 by decide, show (2 : Nat) ≠ 1 by decide, ite_false,
    Post.bind_ok]
  rw [Arc.wp_drop_of_holds _ ((h0.setCell _ _).setCell _ _)]
  simp only [down_up_one, Nat.one_ne_zero, ite_false, ite_true]
  simp [core.mem.drop_glue, core.marker.Destruct.drop_glue, dropped, World.emit, World.setCell,
    World.addCell]


theorem down_one : (Count.down ⟨1⟩).val.toNat = 0 := by decide

theorem holds_emit {T : Type} [Cell T] {w : World} {id : Nat} {x : T} {l : LockState} (e : Event)
    (h : w.Holds id x l) : (w.emit e).Holds id x l := h

/-- The last strong handle dropped: an upgrade answers none. -/
theorem upgrade_after_last_drop (w : World) :
    wp (do
      let a ← Arc.new (⟨7⟩ : Noisy)
      let wk ← a.downgrade
      a.drop
      wk.upgrade) { ok := fun r _ => r.isNone = true } w := by
  have h0 := World.holds_addCell w (⟨1⟩ : Usize) .free
  rw [wp_bind, Arc.wp_new, Post.bind_ok, wp_bind, Arc.wp_downgrade, Post.bind_ok, wp_bind,
    Arc.wp_drop_of_holds _ h0]
  simp only [show ((⟨1⟩ : Usize)).val.toNat = 1 from rfl, Nat.one_ne_zero, ite_false, ite_true]
  simp only [core.mem.drop_glue, core.marker.Destruct.drop_glue, wp_emit, Post.bind_ok]
  rw [Arc.wp_upgrade_of_holds _ _ (holds_emit _ (h0.setCell _ _))]
  simp [down_one]

/--
A clone discarded without its drop, then the other handle dropped: the count is 1, so the
upgrade answers some, by the count alone. Rust runs that drop and answers `None`, so a model
that discarded a clone without its drop would lack Rust's answer: none does (Std/Arc.lean).
-/
theorem upgrade_dropped_clone (w : World) :
    wp (do
      let a ← Arc.new (⟨7⟩ : Noisy)
      let wk ← a.downgrade
      let _ ← a.clone
      a.drop
      wk.upgrade) { ok := fun r _ => r.isSome = true } w := by
  have h0 := World.holds_addCell w (⟨1⟩ : Usize) .free
  rw [wp_bind, Arc.wp_new, Post.bind_ok, wp_bind, Arc.wp_downgrade, Post.bind_ok, wp_bind,
    Arc.wp_clone_of_holds _ h0, Post.bind_ok]
  simp only [show ((⟨1⟩ : Usize)).val.toNat = 1 from rfl, Nat.one_ne_zero, ite_false,
    show ¬ (1 > Raw.isizeMax) by decide, wp_bind]
  rw [Arc.wp_drop_of_holds _ (h0.setCell _ _)]
  simp only [up_one, show (2 : Nat) ≠ 0 by decide, show (2 : Nat) ≠ 1 by decide, ite_false,
    Post.bind_ok]
  rw [Arc.wp_upgrade_of_holds _ _ ((h0.setCell _ _).setCell _ _)]
  simp only [down_up_one, Nat.one_ne_zero, ite_false, show ¬ (1 > Raw.isizeMax) by decide]
  simp

/-- Two allocations are two count cells: not `ptr_eq`. -/
theorem new_new_ptr_ne (w : World) :
    wp (do
      let a ← Arc.new (⟨1⟩ : Noisy)
      let b ← Arc.new (⟨2⟩ : Noisy)
      pure (Arc.ptr_eq a b)) { ok := fun r _ => r = false } w := by
  rw [wp_bind, Arc.wp_new, Post.bind_ok, wp_bind, Arc.wp_new, Post.bind_ok, wp_pure]
  simp [Arc.ptr_eq, World.addCell]

/-- A clone is the same allocation: `ptr_eq`. -/
theorem clone_ptr_eq (w : World) :
    wp (do
      let a ← Arc.new (⟨1⟩ : Noisy)
      let b ← a.clone
      pure (Arc.ptr_eq a b)) { ok := fun r _ => r = true } w := by
  have h0 := World.holds_addCell w (⟨1⟩ : Usize) .free
  rw [wp_bind, Arc.wp_new, Post.bind_ok, wp_bind, Arc.wp_clone_of_holds _ h0]
  simp [show ¬ (1 > Raw.isizeMax) by decide, Arc.ptr_eq_self]

end Commonware.Std.ArcTests
