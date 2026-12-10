import Commonware.Std.CoreData
import Commonware.Core.DropList
import Commonware.Runtime.Visited
import Commonware.Core.Footprint

/-!
# The drop of a slice where no drop of an element panics

`Std.dropSlice` drops each element as its own stack entry (`M.dropParts`): after the drop
of one element panics, the later ones still drop. Where no drop panics, it runs as the loop
`Std.dropAll`, so a fact about the loop that excludes a panic is a fact about the slice drop.

```text
 fact about the loop dropAll l                 fact about dropSlice l
 no panic from w: it ends as ...               ... the slice drop  result_dropSlice_of_dropAll
 wp with a post whose panic is False           the same wp         wp_dropSlice_of_dropAll
 wpd with a post whose panic is False          the same wpd        wpd_dropSlice_of_dropAll
 each drop of l within A                       within A            within_dropSlice
 Always V from w, and no panic from w          Always V from w     always_dropSlice_of_dropAll
                                                                   always_dropSlice_of_noPanic
```
-/

namespace Commonware.Std

variable {T : Type} [core.marker.Destruct T]

theorem dropSlice_cons (x : T) (l : List T) :
    dropSlice (x :: l) = M.dropParts (core.mem.drop_glue x :: l.map core.mem.drop_glue) := rfl

/-- A slice whose elements drop without effect drops without effect. -/
theorem dropSlice_pure_of {l : List T} (h : ∀ x ∈ l, core.mem.drop_glue x = pure ()) :
    dropSlice l = pure () := by
  induction l with
  | nil => exact dropSlice_nil
  | cons x rest ih =>
    rw [dropSlice_cons, h x List.mem_cons_self, M.dropParts_pure_cons]
    exact ih fun y hy => h y (List.mem_cons_of_mem _ hy)

/-- A `wp` fact about the loop of drops whose post excludes a panic holds of the slice drop. -/
theorem wp_dropSlice_of_dropAll {Q : Post Unit} : ∀ {l : List T} {w : World},
    wp (dropAll l) { Q with panic := False } w → wp (dropSlice l) Q w
  | [], w, h => by
    rw [dropSlice_nil]
    simp only [dropAll, wp_pure] at h ⊢
    exact h
  | x :: l, w, h => by
    rw [dropSlice_cons]
    simp only [dropAll, wp_bind] at h
    exact M.wp_dropParts_cons (wp_mono h (fun _ _ h' => wp_dropSlice_of_dropAll h') id
      (fun _ hc => hc) id)

/-- The slice drop performs only effects of `A` when each drop of an element does. -/
theorem within_dropSlice {A : Eff → Prop} {l : List T}
    (h : ∀ x ∈ l, (core.mem.drop_glue x).Within A) : (dropSlice l).Within A :=
  M.within_dropParts fun c hc => by
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hc
    exact h x hx

/-- Every world the slice drop passes through meets `V` when every world of the loop does and
the loop does not panic from `w`. -/
theorem always_dropSlice_of_dropAll {V : World → Prop} : ∀ {l : List T} {w : World},
    (dropAll l).Always V w →
    wp (dropAll l) { ok := fun _ _ => True, crash := fun _ => True, div := True } w →
    (dropSlice l).Always V w
  | [], _, ha, _ => by
    rw [dropSlice_nil]
    exact ha
  | x :: l, w, ha, hw => by
    rw [dropSlice_cons]
    simp only [dropAll] at ha hw
    rw [M.always_bind] at ha
    rw [wp_bind] at hw
    refine M.always_dropParts_cons ha.1 (fun e => by rw [wp_def, e] at hw; exact hw)
      fun w₁ hr => ?_
    exact always_dropSlice_of_dropAll (ha.2 () w₁ hr) (wp_ok_of_result hw hr)

/-- Where the loop of drops does not panic from `w`, the slice drop ends as the loop does: no
drop of an element panics, so none runs while a panic unwinds. -/
theorem result_dropSlice_of_dropAll : ∀ {l : List T} {w : World},
    (dropAll l).result w ≠ .panic → (dropSlice l).result w = (dropAll l).result w
  | [], _, _ => by rw [dropSlice_nil]; rfl
  | x :: l, w, h => by
    have hb := M.result_bind (core.mem.drop_glue x) (fun _ => dropAll l) w
    change (dropAll (x :: l)).result w = _ at hb
    have hx : (core.mem.drop_glue x).result w ≠ .panic := fun e => h (by rw [hb, e])
    rw [dropSlice_cons, M.result_dropParts_cons _ _ w hx, M.result_bind, hb]
    cases hr : (core.mem.drop_glue x).result w with
    | ok _ w' =>
      have h' : (dropAll l).result w' ≠ .panic := by rw [hb, hr] at h; exact h
      exact result_dropSlice_of_dropAll h'
    | panic => exact absurd hr hx
    | ub => rfl
    | crash _ => rfl
    | div => rfl

/-- A `wpd` fact about the loop of drops whose post excludes a panic holds of the slice drop. -/
theorem wpd_dropSlice_of_dropAll {Q : Post Unit} {l : List T} {w : World}
    (h : wpd (dropAll l) { Q with panic := False } w) : wpd (dropSlice l) Q w := by
  have hne : (dropAll l).result w ≠ .panic := fun e => by
    have h' := h (by rw [e]; intro hc; cases hc)
    rw [e] at h'
    exact h'
  have h₂ : wpd (dropAll l) Q w := wpd_mono h (fun _ _ hq => hq) False.elim (fun _ hq => hq) id
  intro hu
  rw [result_dropSlice_of_dropAll hne] at hu ⊢
  exact h₂ hu

/-- `always_dropSlice_of_dropAll` where the loop is only known not to panic from `w`. -/
theorem always_dropSlice_of_noPanic {V : World → Prop} : ∀ {l : List T} {w : World},
    (dropAll l).Always V w → (dropAll l).result w ≠ .panic → (dropSlice l).Always V w
  | [], _, ha, _ => by
    rw [dropSlice_nil]
    exact ha
  | x :: l, w, ha, hn => by
    have hb := M.result_bind (core.mem.drop_glue x) (fun _ => dropAll l) w
    change (dropAll (x :: l)).result w = _ at hb
    rw [dropSlice_cons]
    simp only [dropAll] at ha
    rw [M.always_bind] at ha
    refine M.always_dropParts_cons ha.1 (fun e => hn (by rw [hb, e])) fun w₁ hr => ?_
    exact always_dropSlice_of_noPanic (ha.2 () w₁ hr) (by rw [hb, hr] at hn; exact hn)


/-- A drop that drops the elements of `l` first to last: the drop of its one element, the loop
of drops, or the slice drop. The drop glue of an enum whose variants hold one value, an array
of them or a deque of them is one of these (`IoBufs`, `IoBufsMut`). -/
def DropsEach (d : M Unit) (l : List T) : Prop :=
  (∃ x, l = [x] ∧ d = core.mem.drop_glue x) ∨ d = dropAll l ∨ d = dropSlice l

namespace DropsEach

variable {d : M Unit} {l : List T}

/-- A `wp` fact about the loop of drops whose post excludes a panic holds of the drop. -/
theorem wp (h : DropsEach d l) {Q : Post Unit} {w : World}
    (hw : Commonware.wp (dropAll l) { Q with panic := False } w) : Commonware.wp d Q w := by
  rcases h with ⟨x, rfl, rfl⟩ | rfl | rfl
  · simp only [dropAll, wp_bind] at hw
    exact wp_mono hw (fun _ _ h => by simpa [Post.bind, wp_pure] using h) False.elim
      (fun _ h => h) id
  · exact wp_mono hw (fun _ _ h => h) False.elim (fun _ h => h) id
  · exact wp_dropSlice_of_dropAll hw

/-- The drop performs only effects of `A` when each drop of an element does. -/
theorem within (h : DropsEach d l) {A : Eff → Prop}
    (hw : ∀ x ∈ l, (core.mem.drop_glue x).Within A) : d.Within A := by
  rcases h with ⟨x, rfl, rfl⟩ | rfl | rfl
  · exact hw x List.mem_cons_self
  · induction l with
    | nil => exact M.within_pure _
    | cons x rest ih =>
      exact (hw x List.mem_cons_self).bind fun _ => ih fun y hy => hw y (List.mem_cons_of_mem _ hy)
  · exact within_dropSlice hw

/-- Every world of the drop meets `V` when every world of the loop does and the loop does not
panic. -/
theorem always (h : DropsEach d l) {V : World → Prop} {w : World}
    (ha : (dropAll l).Always V w)
    (hw : Commonware.wp (dropAll l) { ok := fun _ _ => True, crash := fun _ => True, div := True }
      w) : d.Always V w := by
  rcases h with ⟨x, rfl, rfl⟩ | rfl | rfl
  · simp only [dropAll] at ha
    exact (M.always_bind.mp ha).1
  · exact ha
  · exact always_dropSlice_of_dropAll ha hw

end DropsEach

end Commonware.Std
