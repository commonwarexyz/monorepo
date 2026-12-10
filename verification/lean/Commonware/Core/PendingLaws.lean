import Commonware.Core.ExecLaws

/-!
# Pending requests complete when the oracle says so

```text
 pending = [p0, p1, p2]      answers at an issue or poll:   i + 1, 0, 0, 0, ...
                                                            |      |
                                 complete entry i  ---------+      +---- without failure
```

`background_can_complete`: for every world and every pending request there are oracle answers
under which the next `issue` or `poll` of any task completes exactly that request first. This
is how a request whose future was dropped lands later, and how two requests issued by joined
tasks complete in either order.
-/

namespace World

open Commonware Commonware.Runtime

theorem eligible_all (w : World) :
    w.eligible (fun _ => true) = List.range w.pending.length := by
  unfold eligible
  apply List.filter_eq_self.mpr
  intro i hi
  have hlt : i < w.pending.length := List.mem_range.mp hi
  simp [List.getElem?_eq_getElem hlt]

theorem completeAt_tape (w : World) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).tape = w.tape := by
  unfold completeAt; split <;> rfl

theorem completeAt_pos_le (w : World) (i : Nat) (fate : Option Nat) :
    w.pos ≤ (w.completeAt i fate).pos := by
  unfold completeAt
  split
  · exact Nat.le_refl _
  · exact Nat.le_add_right _ _

/-- A background pass that draws a zero, or has nothing eligible, changes only the oracle. -/
theorem background_stop (allow : Pending → Bool) (budget : Nat) (w : World)
    (h0 : w.tape w.pos = 0) :
    (w.background allow budget).disk = w.disk ∧ (w.background allow budget).pending = w.pending ∧
      (w.background allow budget).done = w.done := by
  cases budget with
  | zero => exact ⟨rfl, rfl, rfl⟩
  | succ n =>
    unfold background
    simp only
    split
    · exact ⟨rfl, rfl, rfl⟩
    · simp [draw, h0]

/--
For answers `i + 1` now and 0 afterwards, a background pass over all tickets completes the
pending request at index `i`, without failure, and nothing else.
-/
theorem background_can_complete (w : World) (i budget : Nat) (hi : i < w.pending.length)
    (h0 : w.tape w.pos = i + 1) (hrest : ∀ j, j ≠ w.pos → w.tape j = 0) :
    (w.background (fun _ => true) (budget + 1)).disk = ((w.skip 2).completeAt i none).disk ∧
      (w.background (fun _ => true) (budget + 1)).pending =
        ((w.skip 2).completeAt i none).pending ∧
      (w.background (fun _ => true) (budget + 1)).done = ((w.skip 2).completeAt i none).done := by
  have hlen : 0 < w.pending.length := Nat.lt_of_le_of_lt (Nat.zero_le _) hi
  have hidx : (List.range w.pending.length).getD (i % (List.range w.pending.length).length) 0
      = i := by
    simp [Nat.mod_eq_of_lt hi, hi]
  have hne : (List.range w.pending.length).isEmpty = false := by
    cases h : w.pending.length with
    | zero => omega
    | succ n => simp [List.range_succ]
  have hf : w.tape (w.pos + 1) = 0 := hrest _ (by omega)
  unfold background
  simp only [eligible_all, hne, draw, h0, hf, Bool.false_eq_true, ite_false, ite_true,
    Nat.add_one_ne_zero, Nat.add_sub_cancel, hidx]
  have hw : ({ ({ w with pos := w.pos + 1 } : World) with pos := w.pos + 1 + 1 } : World)
      = w.skip 2 := rfl
  rw [hw]
  apply background_stop
  rw [completeAt_tape]
  apply hrest
  have := completeAt_pos_le (w.skip 2) i none
  simp only [skip] at this ⊢
  omega

/--
A pending request can complete at the poll of any ticket: for answers `i + 1` now and 0
afterwards, `poll t` first completes the request at index `i`.
-/
theorem poll_can_complete (w : World) (i t : Nat) (hi : i < w.pending.length)
    (h0 : w.tape w.pos = i + 1) (hrest : ∀ j, j ≠ w.pos → w.tape j = 0) :
    ∃ w', w.exec (.poll t) = .next (w'.reply? t) w' ∧
      w'.disk = ((w.skip 2).completeAt i none).disk ∧
      w'.pending = ((w.skip 2).completeAt i none).pending ∧
      w'.done = ((w.skip 2).completeAt i none).done := by
  obtain ⟨n, hn⟩ : ∃ n, w.pending.length = n + 1 := ⟨w.pending.length - 1, by omega⟩
  refine ⟨w.background (fun _ => true) w.pending.length, rfl, ?_⟩
  rw [hn]
  exact background_can_complete w i n hi h0 hrest

/--
The oracle answers 0 from the current position on: no crash, no injected failure, no
reordering of pending requests, and the first option of every other choice. Liveness theorems
take this as their premise. Without a premise the oracle may fail every attempt, so nothing
returns Ok on every tape.
-/
def Quiet (w : World) : Prop := ∀ j, w.tape (w.pos + j) = 0

theorem Quiet.draw {w : World} (h : w.Quiet) : w.draw.1 = 0 ∧ w.draw.2.Quiet := by
  refine ⟨by have := h 0; simpa [World.draw] using this, fun j => ?_⟩
  have := h (1 + j)
  simpa [World.draw, Nat.add_assoc] using this

/-- A cell operation consumes no answer, so it keeps a quiet oracle quiet. -/
theorem Quiet.exec_cell {w w' : World} {c : CellOp} {r : c.Resp} (h : w.Quiet)
    (hx : w.exec (.cell c) = .next r w') : w'.Quiet := by
  obtain ⟨cs, -, rfl⟩ := exec_cell_next hx
  exact h

/-- On a quiet oracle a background pass completes nothing. -/
theorem background_quiet (allow : Pending → Bool) (budget : Nat) (w : World) (h : w.Quiet) :
    (w.background allow budget).Quiet ∧ (w.background allow budget).disk = w.disk ∧
      (w.background allow budget).pending = w.pending ∧
      (w.background allow budget).done = w.done := by
  cases budget with
  | zero => exact ⟨h, rfl, rfl, rfl⟩
  | succ n =>
    unfold background
    simp only
    split
    · exact ⟨h, rfl, rfl, rfl⟩
    · have hd := h.draw
      simp only [hd.1, ite_true]
      exact ⟨hd.2, rfl, rfl, rfl⟩

end World

namespace World

open Commonware Commonware.Runtime

/-- Completing a pending entry applies `Disk.complete` of its request and removes the entry. -/
theorem completeAt_disk (w : World) (i : Nat) (fate : Option Nat) (p : Pending)
    (hp : w.pending[i]? = some p) :
    (w.completeAt i fate).disk =
        (w.disk.complete p.req p.mark fate ((w.pending.eraseIdx i).map (·.req))
          (fun j => w.peek j)).2.1 ∧
      (w.completeAt i fate).pending = w.pending.eraseIdx i := by
  simp [completeAt, hp]

end World
