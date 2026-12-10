import Commonware.Runtime.VisitedWp

/-!
# Loops and every visited world

```text
 rustLoop body init from w:   body init --inl s1--> body s1 --inl s2--> ... --inr r--> return r
                              Inv init w            Inv s1 w1            Inv s2 w2

 always_rustLoop        each iteration keeps V in all its worlds and Inv on its back edge
 wpv_rustLoop           the same with a postcondition, the loop may run forever (Q.div owed)
 wpv_rustLoop_variant   a measure drops on every back edge, the loop exits
 wpv_rustLoop_unfold    one iteration, as an equation
```

A loop that never exits passes through the worlds of every iteration. The invariant rule
covers all of them: no `Q.div` clause can hide a world of the loop.
-/

namespace M

open Commonware

variable {S R : Type}

/--
Invariant rule for the visited worlds of a loop. Each iteration from a state and world with
`Inv` keeps `V` in all its worlds and re-establishes `Inv` when it takes the back edge.
-/
theorem always_rustLoop {body : S → M (S ⊕ R)} {V : World → Prop} (Inv : S → World → Prop)
    (hstep : ∀ s w, Inv s w →
      (body s).Always V w ∧ ∀ s' w', (body s).result w = .ok (.inl s') w' → Inv s' w')
    {init : S} {w : World} (h0 : Inv init w) : (rustLoop body init).Always V w := by
  have key : ∀ n k s w w', Inv s w → (rustLoop.go body n k s).Visits w w' → V w' := by
    intro n k
    induction k with
    | zero =>
      intro s w w' hs hv
      have hv' : (Prog.div : Prog R).Visits w w' := hv
      rw [Prog.visits_div.mp hv']
      exact (hstep s w hs).1.start
    | succ k ih =>
      intro s w w' hs hv
      rw [rustLoop.go] at hv
      rcases Prog.visits_bind.mp hv with h1 | ⟨x, w₁, hr, h2⟩
      · exact (hstep s w hs).1 w' ⟨n, h1⟩
      · have hres : (body s).result w = .ok x w₁ := by
          have hnd : (body s).run n w ≠ .div := by
            show ((body s).tree n).run w ≠ .div
            rw [hr]; exact fun h => nomatch h
          rw [M.result_eq_run (body s) w n hnd]; exact hr
        cases x with
        | inl s' => exact ih s' w₁ w' ((hstep s w hs).2 s' w₁ hres) h2
        | inr r =>
          have h2' : (Prog.ret r : Prog R).Visits w₁ w' := h2
          rw [Prog.visits_ret.mp h2']
          exact (hstep s w hs).1.result_ok hres
  rintro w' ⟨n, hv⟩
  exact key n n init w w' h0 hv

/-- `always_rustLoop` with the back edge taken from a `wp` fact about the body. -/
theorem always_rustLoop_of_wp {body : S → M (S ⊕ R)} {V : World → Prop}
    (Inv : S → World → Prop) (Q : Post R)
    (hstep : ∀ s w, Inv s w → (body s).Always V w ∧ wp (body s) (Q.loop Inv) w)
    {init : S} {w : World} (h0 : Inv init w) : (rustLoop body init).Always V w :=
  always_rustLoop Inv
    (fun s w hs => ⟨(hstep s w hs).1, fun _ _ hr => wp_ok_of_result (hstep s w hs).2 hr⟩) h0

/-- One iteration of a loop passes through the same worlds as the loop. -/
theorem visits_rustLoop_unfold (body : S → M (S ⊕ R)) (init : S) (w w' : World) :
    (rustLoop body init).Visits w w' ↔ (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R).Visits w w' := by
  apply M.visits_iff_of_le
  · intro n
    cases n with
    | zero => exact .div _
    | succ k =>
      refine Prog.bind_le (Prog.le_refl _) fun x => ?_
      cases x with
      | inl s' => exact rustLoop.go_le_count body (k + 1) k s'
      | inr r => exact Prog.le_refl _
  · intro n
    refine Prog.bind_le ((body init).mono n) fun x => ?_
    cases x with
    | inl s' => exact rustLoop.go_le_fuel body n n s'
    | inr r => exact Prog.le_refl _

end M

namespace Commonware

variable {S R : Type} {V : World → Prop}

/-- One iteration of a loop: the loop is its body followed by the rest of the loop. -/
theorem wpv_rustLoop_unfold (body : S → M (S ⊕ R)) (init : S) (Q : Post R) (w : World) :
    wpv V (rustLoop body init) Q w = wpv V (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R) Q w := by
  unfold wpv M.Always
  rw [wp_rustLoop_unfold]
  simp only [M.visits_rustLoop_unfold]
  rfl

/-- Invariant rule, partial correctness. `V` is owed in every world of every iteration. -/
theorem wpv_rustLoop {body : S → M (S ⊕ R)} {Q : Post R} (Inv : S → World → Prop)
    (hdiv : Q.div) (hstep : ∀ s w, Inv s w → wpv V (body s) (Q.loop Inv) w)
    {init : S} {w : World} (h0 : Inv init w) : wpv V (rustLoop body init) Q w :=
  ⟨wp_rustLoop Inv hdiv (fun s w hs => (hstep s w hs).1) h0,
    M.always_rustLoop_of_wp Inv Q (fun s w hs => ⟨(hstep s w hs).2, (hstep s w hs).1⟩) h0⟩

/-- Invariant rule, total correctness: `measure` drops on every back edge. -/
theorem wpv_rustLoop_variant {body : S → M (S ⊕ R)} {Q : Post R} (Inv : S → World → Prop)
    (measure : S → World → Nat)
    (hstep : ∀ s w, Inv s w →
      wpv V (body s) (Q.loop fun s' w' => Inv s' w' ∧ measure s' w' < measure s w) w)
    {init : S} {w : World} (h0 : Inv init w) : wpv V (rustLoop body init) Q w :=
  ⟨wp_rustLoop_variant Inv measure (fun s w hs => (hstep s w hs).1) h0,
    M.always_rustLoop Inv
      (fun s w hs => ⟨(hstep s w hs).2, fun _ _ hr => (wp_ok_of_result (hstep s w hs).1 hr).1⟩)
      h0⟩

end Commonware
