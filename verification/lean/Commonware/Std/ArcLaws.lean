import Commonware.Std.Arc
import Commonware.Std.CountRG

/-!
# Laws of the counted `Arc`

Each operation of Std/Arc.lean in the `wp` form, one task alone, from a known count `n`:

```text
 operation       ub        panic                  crash              ok
 new x           never     never                  never              <x, new cell>, cell holds 1
 clone a         n = 0     never                  n > isize::MAX     a, count n + 1
 drop a          n = 0     as the content's drop  as the content's   count n - 1, and at n = 1
                                                  drop               the content's drop ran
 downgrade a     never     never                  never              <some (a.val, a.strong)>
 upgrade         never     n > isize::MAX         never              n = 0: none
                                                                     else some, count n + 1
```

Divergence: none of them diverges, except through the content's drop. `rgAt_clone` and
`rgAt_drop` state clone and drop while other tasks run, under the rely of Std/Count.lean: the
other tasks keep the count at least the references this task holds.

The other sections:

```text
 Alive a w              the count cell of a holds at least 1: a drop of a is defined
 wp_drop_alive          the drop of a live Arc: from 1 the content's drop, else the count only
 within_clone, ..._drop footprints for every world: one update of the count cell, and the
 within_new             content's drop; new adds one cell
 clone_ne_pure          the laws of the content model are false for a counted Arc: a clone
 new_ne_pure            stores a count, new adds a cell
```
-/

namespace Commonware.Std.Arc

open Commonware Commonware.Sync
open Commonware.Raw (isizeMax)

variable {T : Type} {w : World} {n : Usize} {l : LockState}

/-- `Arc::new`: a new count cell at the end of the cells, holding 1. -/
theorem wp_new (x : T) (Q : Post (Arc T)) :
    wp (Arc.new x) Q w = Q.ok ⟨x, ⟨w.cells.length⟩⟩ (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) := by
  rw [Arc.new, wp_bind, Atomic.wp_new, Post.bind_ok, wp_pure]

/-- `Arc::clone` from a count `n`: ub at 0, abort above `isize::MAX`, else the same `Arc` with one
more reference. -/
theorem wp_clone_of_holds (a : Arc T) (h : w.Holds a.strong.id n l) (Q : Post (Arc T)) :
    wp a.clone Q w =
      if n.val.toNat = 0 then False
      else if n.val.toNat > isizeMax then
        Q.crash (w.setCell a.strong.id ⟨Cell.enc (Count.up n), l⟩)
      else Q.ok a (w.setCell a.strong.id ⟨Cell.enc (Count.up n), l⟩) := by
  rw [Arc.clone, wp_bind, Count.wp_retain_of_holds h]
  by_cases h0 : n.val.toNat = 0 <;> by_cases h1 : n.val.toNat > isizeMax <;> simp [h0, h1]

/-- `Drop for Arc` from a count `n`: ub at 0. From 1 the content's destructor runs after the
count went to 0. From more, only the count goes down. -/
theorem wp_drop_of_holds [core.marker.Destruct T] (a : Arc T) (h : w.Holds a.strong.id n l)
    (Q : Post Unit) :
    wp a.drop Q w =
      if n.val.toNat = 0 then False
      else if n.val.toNat = 1 then
        wp (core.mem.drop_glue a.val) Q (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩)
      else Q.ok () (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩) := by
  rw [Arc.drop, wp_bind, Count.wp_release_of_holds h]
  by_cases h0 : n.val.toNat = 0 <;> by_cases h1 : n.val.toNat = 1 <;> simp [h0, h1]

/-- `Arc::downgrade`: no step. -/
theorem wp_downgrade (a : Arc T) (Q : Post (Weak T)) :
    wp a.downgrade Q w = Q.ok ⟨some (a.val, a.strong)⟩ w := by
  simp [Arc.downgrade]

/-- `Weak::upgrade` of a weak pointer from `Weak::new`: none, no step. -/
theorem wp_upgrade_new (Q : Post (Option (Arc T))) : wp (Weak.new (T := T)).upgrade Q w = Q.ok none w := by
  simp [Weak.new, Weak.upgrade]

/--
`Weak::upgrade` from a count `n`: a count of 0 answers none, a count above `isize::MAX` panics,
and any other count gains one reference and answers the `Arc`. One task alone, so std's loop
runs one turn.
-/
theorem wp_upgrade_of_holds (x : T) (c : Atomic Usize) (h : w.Holds c.id n l)
    (Q : Post (Option (Arc T))) :
    wp (Weak.upgrade ⟨some (x, c)⟩) Q w =
      if n.val.toNat = 0 then Q.ok none w
      else if n.val.toNat > isizeMax then Q.panic
      else Q.ok (some ⟨x, c⟩) (w.setCell c.id ⟨Cell.enc (Count.up n), l⟩) := by
  simp only [Weak.upgrade]
  rw [wp_rustLoop_unfold, wp_bind, upgradeTurn, wp_bind, Atomic.wp_load,
    wp_readCell_of_holds h, Post.bind_ok]
  by_cases h0 : n.val.toNat = 0
  · simp [h0]
  · by_cases h1 : n.val.toNat > isizeMax
    · simp [h0, h1]
    · simp only [h0, h1, ite_false, wp_bind, Post.bind_ok,
        Atomic.wp_compare_exchange_of_holds h]
      simp

/-- Two `Arc`s are `ptr_eq` exactly when they share their count cell. -/
theorem ptr_eq_iff (a b : Arc T) : ptr_eq a b = true ↔ a.strong = b.strong := by
  cases a with | mk _ s => cases b with | mk _ s' => cases s; cases s'; simp [ptr_eq]

theorem ptr_eq_self (a : Arc T) : ptr_eq a a = true := (ptr_eq_iff a a).2 rfl

/-! ## Erasure: a counted `Arc` whose content drops quietly is its content -/

/-- A clone in range returns the same content and changes only the count cell. The content
model of the same clone returns the content in the same world. -/
theorem clone_erases (a : Arc T) (h : w.Holds a.strong.id n l) (h1 : 1 ≤ n.val.toNat)
    (h2 : n.val.toNat ≤ isizeMax) (Q : Post (Arc T)) :
    wp a.clone Q w = Q.ok a (w.setCell a.strong.id ⟨Cell.enc (Count.up n), l⟩) := by
  rw [wp_clone_of_holds a h]
  simp [show n.val.toNat ≠ 0 by omega, show ¬ n.val.toNat > isizeMax by omega]

/-- The drop of a counted `Arc` whose content drops quietly changes only the count cell. The
content model of the same drop does nothing. -/
theorem drop_erases [core.marker.Destruct T] [QuietDrop T] (a : Arc T)
    (h : w.Holds a.strong.id n l) (h1 : 1 ≤ n.val.toNat) (Q : Post Unit) :
    wp a.drop Q w = Q.ok () (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩) := by
  rw [wp_drop_of_holds a h]
  by_cases h0 : n.val.toNat = 1 <;> simp [h0, show n.val.toNat ≠ 0 by omega]


/-! ## While other tasks run

The rely of Std/Count.lean: the other tasks keep the count at least the number of references
this task holds (`Count.CountAtLeast`). The count invariant of Core/RawConcRep.lean gives it:
Std/ArcRG.lean states clone, drop and upgrade with that layer's rely and proves the rely there.
-/

section rg

variable {γ : Type} {R G : GRel γ}

/--
`Arc::clone` while other tasks run, by a task that holds `k >= 1` references of `a`.
Premises: the rely keeps the count at least `k` and at least `k + 1`, the guarantee contains the
step that adds one.
- ok: `a`, with the count at least `k + 1`.
- panic, divergence: never. ub: never.
- crash: the abort of a count above `isize::MAX`, not excluded here (`Count.rgAt_retain`).
-/
theorem rgAt_clone (a : Arc T) {k : Nat} (n₀ : Nat) (hk : 1 ≤ k)
    (hR : GStable R (Count.CountAtLeast a.strong k))
    (hR' : GStable R (Count.CountAtLeast a.strong (k + 1)))
    (hG : ∀ w g n l, w.Holds a.strong.id n l → k ≤ n.val.toNat →
      G (w, g) (w.setCell a.strong.id ⟨Cell.enc (Count.up n), l⟩, g))
    (Q : GPost γ (Arc T)) (hok : ∀ s, Count.CountAtLeast a.strong (k + 1) s → Q.ok a s)
    (hcrash : ∀ s, Q.crash s) :
    a.clone.RGAt n₀ R G (Count.CountAtLeast a.strong k) Q := by
  let Q1 : GPost γ Unit :=
    { ok := fun _ s => Count.CountAtLeast a.strong (k + 1) s, crash := Q.crash }
  refine M.RGAt.bind (Count.rgAt_retain n₀ hk hR hR' hG Q1 (fun _ h => h) hcrash)
    (fun _ P' hs hP' => M.rgAt_pure a hs fun s h => hok s (hP' s h))
    (fun h => h.elim) (fun _ h => h) (fun h => h.elim)

/--
`Drop for Arc` while other tasks run, by a task that holds `k >= 1` references of `a`.
Premises: the rely keeps the count at least `k` and at least `k - 1`, the guarantee contains the
step that removes one, and when `k = 1` the content's drop satisfies `Q` from any count.
- ok: with the count at least `k - 1`, or what the content's drop returns. The content's drop
  runs only on the release that took the count from 1 to 0, which needs `k = 1`.
- panic, crash, divergence: those of the content's drop. ub: never from the count.
-/
theorem rgAt_drop [core.marker.Destruct T] (a : Arc T) {k : Nat} (n₀ : Nat) (hk : 1 ≤ k)
    (hR : GStable R (Count.CountAtLeast a.strong k))
    (hR' : GStable R (Count.CountAtLeast a.strong (k - 1)))
    (hG : ∀ w g n l, w.Holds a.strong.id n l → k ≤ n.val.toNat →
      G (w, g) (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩, g))
    (Q : GPost γ Unit) (hok : ∀ s, Count.CountAtLeast a.strong (k - 1) s → Q.ok () s)
    (hlast : k = 1 → (core.mem.drop_glue a.val).RGAt n₀ R G (Count.CountAtLeast a.strong 0) Q) :
    a.drop.RGAt n₀ R G (Count.CountAtLeast a.strong k) Q := by
  let Q1 : GPost γ Bool :=
    { ok := fun b s => Count.CountAtLeast a.strong (k - 1) s ∧ (b = true → k = 1) }
  refine M.RGAt.bind (Count.rgAt_release n₀ hk hR hR' hG Q1 fun _ _ h1 h2 => ⟨h1, h2⟩)
    (fun b P' hs hP' => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  cases b
  · exact M.rgAt_pure () hs fun s h => hok s (hP' s h).1
  · by_cases hex : ∃ s, P' s
    · obtain ⟨s0, h0⟩ := hex
      have k1 : k = 1 := (hP' s0 h0).2 rfl
      subst k1
      exact fun m hm => (hlast rfl m hm).pre hs fun s h => (hP' s h).1
    · exact fun _ _ => Prog.RG.of_false (fun s h => hex ⟨s, h⟩) _

end rg

/-! ## The instances at their operations -/

/-- The drop glue of a counted `Arc` is `Drop for Arc`. -/
@[simp] theorem drop_glue_eq [core.marker.Destruct T] (a : Arc T) :
    core.mem.drop_glue a = a.drop := rfl

/-- `Clone for Arc` is `Arc::clone`. -/
@[simp] theorem clone_eq (a : Arc T) : core.clone.Clone.clone a = a.clone := rfl

/-- `Arc::clone` is the step on the count cell, then the same `Arc`. -/
theorem clone_def (a : Arc T) : a.clone = (do Count.retain a.strong; pure a) := rfl

/-! ## A live `Arc`

A handle that Rust holds keeps the count at least 1, so its drop is defined. A proof that
drops a handle states this of the count cell in the world where the drop runs. -/

/-- The count cell of `a` holds at least one reference in `w`. -/
def Alive (a : Arc T) (w : World) : Prop :=
  ∃ (n : Usize) (l : LockState), w.Holds a.strong.id n l ∧ 1 ≤ n.val.toNat

/-- `Arc::new` returns a live `Arc`. -/
theorem alive_new (x : T) (w : World) :
    Alive (⟨x, ⟨w.cells.length⟩⟩ : Arc T) (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) :=
  ⟨⟨1⟩, .free, by simp [World.Holds, World.addCell], by decide⟩

/--
`Drop for Arc` of a live `Arc`. The count goes down by one in the same cell. From 1 the
content's drop runs after it, from more nothing else happens. ub: never.
-/
theorem wp_drop_alive [core.marker.Destruct T] (a : Arc T) (h : Alive a w) (Q : Post Unit)
    (hlast : ∀ n l, w.Holds a.strong.id n l → n.val.toNat = 1 →
      wp (core.mem.drop_glue a.val) Q (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩))
    (hmore : ∀ n l, w.Holds a.strong.id n l → 1 < n.val.toNat →
      Q.ok () (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩)) :
    wp a.drop Q w := by
  obtain ⟨n, l, hh, h1⟩ := h
  rw [wp_drop_of_holds a hh]
  by_cases h0 : n.val.toNat = 1
  · simp only [show n.val.toNat ≠ 0 by omega, h0, ite_true, ite_false]
    exact hlast n l hh h0
  · simp only [show n.val.toNat ≠ 0 by omega, h0, ite_false]
    exact hmore n l hh (by omega)

/-! ## Footprints

What every unfolding of a counted `Arc` operation may do, whatever the world answers.
`clone` and `drop` each update the count cell once, and `drop` then runs the content's
drop when the release says it was the last. `new` adds one cell. A footprint that allows
these steps contains the operation, at every count, also the ones that are undefined
behaviour or abort.

```text
 operation   effects                                   needs of the footprint A
 new x       cell new                                  A (cell (new v)) for every v
 clone a     cell upd a.strong                         A (cell (upd a.strong.id u)) for every u
 drop a      cell upd a.strong, then the content's     the same, and the content's drop
             drop after the release from 1             within A
```
-/

section within

variable {A : Eff → Prop}

theorem within_decode {U : Type} [Cell U] (v : Option Val) : (decode (T := U) v).Within A := by
  unfold decode
  split
  · split
    · exact M.within_pure _
    · exact M.within_panic
  · exact M.within_panic

/-- `Count.retain`: one update of the count cell. -/
theorem within_retain (c : Atomic Usize) (hc : ∀ u, A (.cell (.upd c.id u))) :
    (Count.retain c).Within A := by
  unfold Count.retain Atomic.fetch_add
  refine M.Within.bind (M.Within.bind (M.within_cell (hc _)) fun v => within_decode v)
    fun old => ?_
  split
  · exact M.within_ub
  · split
    · exact M.within_abort
    · exact M.within_pure ()

/-- `Count.release`: one update of the count cell. -/
theorem within_release (c : Atomic Usize) (hc : ∀ u, A (.cell (.upd c.id u))) :
    (Count.release c).Within A := by
  unfold Count.release Atomic.fetch_sub
  refine M.Within.bind (M.Within.bind (M.within_cell (hc _)) fun v => within_decode v)
    fun old => ?_
  split
  · exact M.within_ub
  · exact M.within_pure _

/-- `Arc::clone`: one update of the count cell. -/
theorem within_clone (a : Arc T) (hc : ∀ u, A (.cell (.upd a.strong.id u))) :
    a.clone.Within A :=
  M.Within.bind (within_retain a.strong hc) fun _ => M.within_pure a

/-- `Drop for Arc`: one update of the count cell, then the content's drop. -/
theorem within_drop [core.marker.Destruct T] (a : Arc T)
    (hc : ∀ u, A (.cell (.upd a.strong.id u))) (hd : (core.mem.drop_glue a.val).Within A) :
    a.drop.Within A := by
  refine M.Within.bind (within_release a.strong hc) fun b => ?_
  cases b
  · exact M.within_pure ()
  · exact hd

/-- `Arc::new`: one new cell. -/
theorem within_new (x : T) (hc : ∀ v, A (.cell (.new v))) : (Arc.new x).Within A := by
  unfold Arc.new Atomic.new
  exact M.Within.bind (M.Within.bind (M.within_cell (hc _)) fun _ => M.within_pure _)
    fun _ => M.within_pure _

end within

/-! ## A clone is not a copy

The content model of an `Arc` says `clone a = pure a`. For a counted `Arc` that is false:
from a count of 1 a clone stores 2, and a pure computation leaves the world as it is. -/

/-- A world whose cells up to `c` all hold the count 1. -/
def countWorld (c : Nat) : World :=
  { World.init with cells := List.replicate (c + 1) ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ }

theorem countWorld_holds (c : Nat) : (countWorld c).Holds c (⟨1⟩ : Usize) .free := by
  show (List.replicate (c + 1) _)[c]? = _
  rw [List.getElem?_replicate]
  simp

/-- `Arc::clone` is no pure computation. -/
theorem clone_ne_pure (a : Arc T) : a.clone ≠ pure a := by
  intro h
  have hh := countWorld_holds a.strong.id
  have h1 := clone_erases a hh (by decide) (by decide)
    { ok := fun _ w' => w' = countWorld a.strong.id }
  rw [h, wp_pure] at h1
  have h2 := h1.mp rfl
  have h3 : (countWorld a.strong.id |>.setCell a.strong.id
      ⟨Cell.enc (Count.up (⟨1⟩ : Usize)), .free⟩).cells[a.strong.id]? =
      some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ := by rw [h2]; exact hh
  have hlen : a.strong.id < (countWorld a.strong.id).cells.length := by
    show a.strong.id < (List.replicate (a.strong.id + 1) _).length
    rw [List.length_replicate]; exact Nat.lt_succ_self _
  simp only [World.setCell, List.getElem?_set_self hlen, Option.some.injEq,
    CellSlot.mk.injEq, and_true] at h3
  have h4 := congrArg (fun v => (Cell.dec (T := Usize) v).map (·.val.toNat)) h3
  simp only [Cell.dec_enc, Option.map_some, Option.some.injEq] at h4
  rw [Count.up_toNat (by decide)] at h4
  exact absurd h4 (by decide)

/-- `Arc::new` is no pure computation: it adds the count cell. -/
theorem new_ne_pure (x : T) (a : Arc T) : Arc.new x ≠ pure a := by
  intro h
  have h1 := wp_new (w := World.init) x
    { ok := fun _ w' => w'.cells.length = World.init.cells.length }
  rw [h, wp_pure] at h1
  have h2 := h1.mp rfl
  simp [World.addCell] at h2

end Commonware.Std.Arc
