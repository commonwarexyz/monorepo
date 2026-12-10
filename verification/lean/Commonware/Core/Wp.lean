import Commonware.Core.Attr
import Commonware.Core.Loop
import Commonware.Core.Run

/-!
# Weakest preconditions for `M`

A postcondition has one component per outcome. `wp m Q w` holds when the meaning of `m` on
`w`, `M.result m w`, is an outcome that `Q` accepts.

```text
 result = ok a w'    wp m Q w = Q.ok a w'
 result = panic      wp m Q w = Q.panic       default False: the code must not panic
 result = ub         wp m Q w = False         always: the code must not reach UB
 result = crash w'   wp m Q w = Q.crash w'    default False: the code must not crash
 result = div        wp m Q w = Q.div         default False: total correctness
```

The world holds the oracle, so a statement for every world covers every schedule, failure and
crash point of the model: a wait, a yield, an abort. Where a death at any other point leaves
the disk is `Runtime/DeathPoints.lean`. A run with fuel that does not run out shows the result (`wp_of_run`).

Set `div := True` for partial correctness. Set `crash` to a recovery obligation to state a
crash-consistency theorem. A process abort is a crash at the world where it happens.

A post has no component for undefined behaviour, so no post accepts it: a `wp` fact always
shows that the computation does not reach UB, whatever it says about panics.
-/

namespace Commonware

/-- A postcondition: one predicate per outcome of a computation. -/
structure Post (α : Type) where
  ok : α → World → Prop
  panic : Prop := False
  crash : World → Prop := fun _ => False
  div : Prop := False

/-- Whether the outcome `o` is accepted by `Q`. -/
def Post.holds (Q : Post α) : Outcome α → Prop
  | .ok a w => Q.ok a w
  | .panic => Q.panic
  | .ub => False
  | .crash w => Q.crash w
  | .div => Q.div

/-- The meaning of `m` on `w` is an outcome accepted by `Q`. -/
def wp (m : M α) (Q : Post α) (w : World) : Prop := Q.holds (m.result w)

/-- The postcondition of `m` when `f` runs after it and must establish `Q`. -/
def Post.bind (Q : Post β) (f : α → M β) : Post α where
  ok a w := wp (f a) Q w
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/-- `Q` with a different predicate for normal returns. -/
def Post.withOk (Q : Post β) (ok : α → World → Prop) : Post α where
  ok := ok
  panic := Q.panic
  crash := Q.crash
  div := Q.div

section rules

variable {α β : Type} {Q : Post α} {w : World}

@[simp, wp_simps] theorem Post.bind_ok (Q : Post β) (f : α → M β) (a : α) (w : World) :
    (Q.bind f).ok a w = wp (f a) Q w := rfl
@[simp, wp_simps] theorem Post.bind_panic (Q : Post β) (f : α → M β) :
    (Q.bind f).panic = Q.panic := rfl
@[simp, wp_simps] theorem Post.bind_crash (Q : Post β) (f : α → M β) :
    (Q.bind f).crash = Q.crash := rfl
@[simp, wp_simps] theorem Post.bind_div (Q : Post β) (f : α → M β) :
    (Q.bind f).div = Q.div := rfl
@[simp, wp_simps] theorem Post.withOk_ok (Q : Post β) (ok : α → World → Prop) :
    (Q.withOk ok).ok = ok := rfl
@[simp, wp_simps] theorem Post.withOk_panic (Q : Post β) (ok : α → World → Prop) :
    (Q.withOk ok).panic = Q.panic := rfl
@[simp, wp_simps] theorem Post.withOk_crash (Q : Post β) (ok : α → World → Prop) :
    (Q.withOk ok).crash = Q.crash := rfl
@[simp, wp_simps] theorem Post.withOk_div (Q : Post β) (ok : α → World → Prop) :
    (Q.withOk ok).div = Q.div := rfl

/-- `wp` in terms of the outcome. Use it to connect `wp` with a concrete run. -/
theorem wp_def (m : M α) : wp m Q w = Q.holds (m.result w) := rfl

@[simp, wp_simps] theorem wp_pure (a : α) : wp (pure a) Q w = Q.ok a w := by
  simp [wp, Post.holds]

@[simp, wp_simps] theorem wp_bind (m : M α) (f : α → M β) (Q : Post β) :
    wp (m >>= f) Q w = wp m (Q.bind f) w := by
  simp only [wp, M.result_bind]
  cases m.result w <;> rfl

@[simp, wp_simps] theorem wp_map (g : α → β) (m : M α) (Q : Post β) :
    wp (g <$> m) Q w = wp m (Q.withOk fun a w' => Q.ok (g a) w') w := by
  rw [← bind_pure_comp, wp_bind]
  congr 1
  simp only [Post.bind, Post.withOk, wp_pure]

@[simp, wp_simps] theorem wp_panic : wp (M.panic : M α) Q w = Q.panic := by
  simp [wp, Post.holds]
@[simp, wp_simps] theorem wp_unreachable : wp (M.unreachable : M α) Q w = Q.panic := by
  simp [wp, Post.holds]
@[simp, wp_simps] theorem wp_ub : wp (M.ub : M α) Q w = False := by
  simp [wp, Post.holds]
@[simp, wp_simps] theorem wp_abort : wp (M.abort : M α) Q w = Q.crash w := by
  simp [wp, Post.holds]
@[simp, wp_simps] theorem wp_div : wp (M.div : M α) Q w = Q.div := by
  simp [wp, Post.holds]
@[simp, wp_simps] theorem wp_await (f : Future α) : wp (Future.await f) Q w = wp f Q w := rfl

/-- One effect: the postcondition of what `World.exec` returns. -/
theorem wp_op (e : Eff) (Q : Post e.Resp) :
    wp (M.lift (.op e .ret)) Q w = match w.exec e with
      | .next r w' => Q.ok r w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  simp only [wp, M.result_lift, Prog.run_op]
  cases w.exec e <;> rfl

@[simp, wp_simps] theorem wp_draw (Q : Post Nat) :
    wp M.draw Q w = Q.ok w.draw.1 w.draw.2 := wp_op .draw Q
@[simp, wp_simps] theorem wp_emit (Q : Post Unit) (e : Event) :
    wp (M.emit e) Q w = Q.ok () (w.emit e) := wp_op (.emit e) Q
/-- A yield: the process may die there, at the world after its oracle answer. -/
@[simp, wp_simps] theorem wp_yield (Q : Post Unit) :
    wp M.yield Q w = if w.draw.1 = 1 then Q.crash w.draw.2 else Q.ok () w.draw.2 := by
  show wp (M.lift (.op .yield .ret)) Q w = _
  rw [wp_op]
  by_cases hd : w.draw.1 = 1 <;> simp [World.exec, hd]

/-- A sleep: the process may die there, nothing may ever wake the task (divergence), or it is
polled again, each at the world after its oracle answer. -/
@[simp, wp_simps] theorem wp_sleep (Q : Post Unit) :
    wp M.sleep Q w =
      if w.draw.1 = 1 then Q.crash w.draw.2
      else if w.draw.1 = 2 then Q.div
      else Q.ok () w.draw.2 := by
  show wp (M.lift (.op (.task .sleep) .ret)) Q w = _
  rw [wp_op]
  by_cases hd : w.draw.1 = 1
  · simp [World.exec, hd]
  · by_cases hd2 : w.draw.1 = 2 <;> simp [World.exec, hd, hd2]

/-- `std::thread::panicking()` outside a cleanup: false. -/
@[simp, wp_simps] theorem wp_panicking (Q : Post Bool) : wp M.panicking Q w = Q.ok false w :=
  wp_op (.task .panicking) Q

@[wp_simps] theorem wp_massert (b : Bool) (Q : Post Unit) :
    wp (massert b) Q w = ((b = true → Q.ok () w) ∧ (b = false → Q.panic)) := by
  cases b <;> simp [massert, wp, Post.holds]

@[wp_simps] theorem wp_ite (c : Prop) [Decidable c] (t e : M α) :
    wp (if c then t else e) Q w = ((c → wp t Q w) ∧ (¬c → wp e Q w)) := by
  by_cases h : c <;> simp [h]

@[wp_simps] theorem wp_dite (c : Prop) [Decidable c] (t : c → M α) (e : ¬c → M α) :
    wp (dite c t e) Q w = ((∀ h : c, wp (t h) Q w) ∧ (∀ h : ¬c, wp (e h) Q w)) := by
  by_cases h : c <;> simp [h]

/-- Consequence: weaken every component of the postcondition. -/
theorem wp_mono {m : M α} {Q Q' : Post α} (h : wp m Q w)
    (hok : ∀ a w', Q.ok a w' → Q'.ok a w') (hpanic : Q.panic → Q'.panic)
    (hcrash : ∀ w', Q.crash w' → Q'.crash w') (hdiv : Q.div → Q'.div) : wp m Q' w := by
  unfold wp at h ⊢
  cases hm : m.result w <;> rw [hm] at h <;> simp only [Post.holds] at h ⊢
  · exact hok _ _ h
  · exact hpanic h
  · exact hcrash _ h
  · exact hdiv h

/-- Consequence for the normal return only. -/
theorem wp_mono_ok {m : M α} {ok : α → World → Prop} (h : wp m (Q.withOk ok) w)
    (hok : ∀ a w', ok a w' → Q.ok a w') : wp m Q w :=
  wp_mono h hok id (fun _ => id) id

/-- A result that returns normally satisfies the postcondition of every `wp` fact. -/
theorem wp_ok_of_result {m : M α} {a : α} {w' : World} (h : wp m Q w)
    (hres : m.result w = .ok a w') : Q.ok a w' := by
  unfold wp at h; rw [hres] at h; exact h

/-- A result that crashes satisfies the crash postcondition of every `wp` fact. -/
theorem wp_crash_of_result {m : M α} {w' : World} (h : wp m Q w)
    (hres : m.result w = .crash w') : Q.crash w' := by
  unfold wp at h; rw [hres] at h; exact h

/--
A `wp` fact with the result of the run pinned on normal return. The outcome of `m` on `w` is
the function `M.result` of `w`, so a statement can name the value and the world this run
returns, not any that meet a property.
-/
theorem wp_result {m : M α} (h : wp m Q w) :
    wp m (Q.withOk fun a v => Q.ok a v ∧ m.result w = .ok a v) w := by
  unfold wp at *
  cases hr : m.result w <;> simp_all [Post.holds]

/-- An executed run that did not run out of fuel satisfies every `wp` fact. -/
theorem wp_of_run {m : M α} {n : Nat} (h : wp m Q w) (hnd : m.run n w ≠ .div) :
    Q.holds (m.run n w) := by
  unfold wp at h; rwa [M.result_eq_run m w n hnd] at h

end rules

end Commonware
