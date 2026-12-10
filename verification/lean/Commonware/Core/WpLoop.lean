import Commonware.Core.Wp

/-!
# Loop rules

```text
 Inv s w                         the invariant holds on entry
 body s:  .inl s'  ->  Inv s' w'      (back edge)
          .inr r   ->  Q.ok r w'      (exit)
 ---------------------------------------------------
 wp (rustLoop body s) Q w
```

- `wp_rustLoop`: partial correctness. `Q` must accept `div`. Proved by induction on the fuel.
- `wp_rustLoop_variant`: total correctness. A natural-number measure drops on every back edge.
-/

namespace Commonware

/-- The postcondition of a loop body for invariant `Inv` and loop postcondition `Q`. -/
def Post.loop {S R : Type} (Q : Post R) (Inv : S → World → Prop) : Post (S ⊕ R) where
  ok x w := match x with
    | .inl s => Inv s w
    | .inr r => Q.ok r w
  panic := Q.panic
  crash := Q.crash
  div := Q.div

@[simp, wp_simps] theorem Post.loop_ok_inl {S R : Type} (Q : Post R) (Inv : S → World → Prop)
    (s : S) (w : World) : (Q.loop Inv).ok (.inl s) w = Inv s w := rfl
@[simp, wp_simps] theorem Post.loop_ok_inr {S R : Type} (Q : Post R) (Inv : S → World → Prop)
    (r : R) (w : World) : (Q.loop Inv).ok (.inr r) w = Q.ok r w := rfl
@[simp, wp_simps] theorem Post.loop_panic {S R : Type} (Q : Post R) (Inv : S → World → Prop) :
    (Q.loop Inv).panic = Q.panic := rfl
@[simp, wp_simps] theorem Post.loop_crash {S R : Type} (Q : Post R) (Inv : S → World → Prop) :
    (Q.loop Inv).crash = Q.crash := rfl
@[simp, wp_simps] theorem Post.loop_div {S R : Type} (Q : Post R) (Inv : S → World → Prop) :
    (Q.loop Inv).div = Q.div := rfl

theorem rustLoop.go_le_fuel {S R : Type} (body : S → M (S ⊕ R)) (n k : Nat) (s : S) :
    (rustLoop.go body n k s).le (rustLoop.go body (n + 1) k s) := by
  induction k generalizing s with
  | zero => exact .div _
  | succ k ih =>
    refine Prog.bind_le ((body s).mono n) fun x => ?_
    cases x with
    | inl s' => exact ih s'
    | inr r => exact Prog.le_refl _

theorem rustLoop.go_le_count {S R : Type} (body : S → M (S ⊕ R)) (n k : Nat) (s : S) :
    (rustLoop.go body n k s).le (rustLoop.go body n (k + 1) s) := by
  induction k generalizing s with
  | zero => exact .div _
  | succ k ih =>
    refine Prog.bind_le (Prog.le_refl _) fun x => ?_
    cases x with
    | inl s' => exact ih s'
    | inr r => exact Prog.le_refl _

/-- One iteration of a loop: the loop means its body followed by the rest of the loop. -/
theorem rustLoop_unfold {S R : Type} (body : S → M (S ⊕ R)) (init : S) (w : World) :
    (rustLoop body init).result w = (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R).result w := by
  apply M.result_eq_of_le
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

/-- `wp` form of `rustLoop_unfold`. -/
theorem wp_rustLoop_unfold {S R : Type} (body : S → M (S ⊕ R)) (init : S) (Q : Post R)
    (w : World) :
    wp (rustLoop body init) Q w = wp (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R) Q w := by
  simp only [wp, rustLoop_unfold]

/--
Invariant rule, partial correctness. The loop may run forever, so `Q` must accept `div`.
-/
theorem wp_rustLoop {S R : Type} {body : S → M (S ⊕ R)} {Q : Post R}
    (Inv : S → World → Prop) (hdiv : Q.div)
    (hstep : ∀ s w, Inv s w → wp (body s) (Q.loop Inv) w)
    {init : S} {w : World} (h0 : Inv init w) : wp (rustLoop body init) Q w := by
  have key : ∀ n k s w, Inv s w → Q.holds ((rustLoop.go body n k s).run w) := by
    intro n k
    induction k with
    | zero => intro s w _; exact hdiv
    | succ k ih =>
      intro s w hs
      simp only [rustLoop.go, Prog.run_bind]
      have hb := hstep s w hs
      unfold wp at hb
      rcases M.run_eq_result_or_div (body s) w n with h | h
      · unfold M.run at h; rw [h]; exact hdiv
      · unfold M.run at h; rw [h]
        cases hr : (body s).result w with
        | ok x w' =>
          rw [hr] at hb
          cases x with
          | inl s' => exact ih s' w' hb
          | inr r => exact hb
        | panic => rw [hr] at hb; exact hb
        | ub => rw [hr] at hb; exact hb
        | crash w' => rw [hr] at hb; exact hb
        | div => exact hdiv
  unfold wp
  rcases M.run_eq_result_or_div (rustLoop body init) w 0 with _ | _
  all_goals
    by_cases hex : ∃ n, (rustLoop body init).run n w ≠ .div
    · obtain ⟨n, hn⟩ := hex
      rw [M.result_eq_run _ _ n hn]
      exact key n n init w h0
    · rw [M.result_eq_div _ _ fun n => Classical.byContradiction fun h => hex ⟨n, h⟩]
      exact hdiv

/--
Invariant rule, total correctness. `measure` drops on every back edge, so the loop exits and
`Q.div` is only owed if the body itself can diverge.
-/
theorem wp_rustLoop_variant {S R : Type} {body : S → M (S ⊕ R)} {Q : Post R}
    (Inv : S → World → Prop) (measure : S → World → Nat)
    (hstep : ∀ s w, Inv s w →
      wp (body s) (Q.loop fun s' w' => Inv s' w' ∧ measure s' w' < measure s w) w)
    {init : S} {w : World} (h0 : Inv init w) : wp (rustLoop body init) Q w := by
  have key : ∀ n s w, measure s w = n → Inv s w → wp (rustLoop body s) Q w := by
    intro n
    induction n using Nat.strongRecOn with
    | _ n ih =>
      intro s w hn hs
      rw [wp_rustLoop_unfold, wp_bind]
      refine wp_mono (hstep s w hs) ?_ id (fun _ => id) id
      intro x w' hx
      cases x with
      | inl s' => exact ih (measure s' w') (hn ▸ hx.2) s' w' rfl hx.1
      | inr r =>
        show wp (pure r) Q w'
        rw [wp_pure]; exact hx
  exact key _ init w rfl h0

end Commonware
