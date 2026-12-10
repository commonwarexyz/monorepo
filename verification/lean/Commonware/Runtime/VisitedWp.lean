import Commonware.Runtime.Visited

/-!
# `wpv`: a postcondition and a fact about every visited world

```text
 wpv V m Q w   =   wp m Q w            the outcome of m on w is accepted by Q
               and m.Always V w        V holds in every world the run passes through

 rule                    reads like the wp rule of the same name
 wpv_pure                Q.ok a w and V w
 wpv_bind                wpv V m (Q.bindV V f) w                      (an equation)
 wpv_op                  one effect: V before, V and Q after
 wpv_mono                weaken Q and V
 wpv_rustLoop            loop invariant, the loop may run forever
 wpv_rustLoop_variant    loop invariant with a measure, the loop exits
 wpv_of_wp               an existing wp fact plus m.Always V w
```

`Q.div` may be `True` and `V` is still owed for every prefix of a run that never returns.
That is what a crash invariant needs: `Runtime/CrashRun.lean` instantiates `V`.
-/

namespace Commonware

variable {α β : Type}

/-- The outcome of `m` on `w` is accepted by `Q` and `V` holds in every world of the run. -/
def wpv (V : World → Prop) (m : M α) (Q : Post α) (w : World) : Prop :=
  wp m Q w ∧ m.Always V w

/-- The postcondition of `m` when `f` runs after it and must establish `Q` and keep `V`. -/
def Post.bindV (Q : Post β) (V : World → Prop) (f : α → M β) : Post α where
  ok a w := wpv V (f a) Q w
  panic := Q.panic
  crash := Q.crash
  div := Q.div

section rules

variable {V : World → Prop} {Q : Post α} {w : World}

@[simp] theorem Post.bindV_ok (Q : Post β) (V : World → Prop) (f : α → M β) (a : α) (w : World) :
    (Q.bindV V f).ok a w = wpv V (f a) Q w := rfl
@[simp] theorem Post.bindV_panic (Q : Post β) (V : World → Prop) (f : α → M β) :
    (Q.bindV V f).panic = Q.panic := rfl
@[simp] theorem Post.bindV_crash (Q : Post β) (V : World → Prop) (f : α → M β) :
    (Q.bindV V f).crash = Q.crash := rfl
@[simp] theorem Post.bindV_div (Q : Post β) (V : World → Prop) (f : α → M β) :
    (Q.bindV V f).div = Q.div := rfl

/-- Transfer: an existing `wp` fact and the fact about the visited worlds. -/
theorem wpv_of_wp {m : M α} (hw : wp m Q w) (ha : m.Always V w) : wpv V m Q w := ⟨hw, ha⟩

theorem wpv.wp {m : M α} (h : wpv V m Q w) : wp m Q w := h.1
theorem wpv.always {m : M α} (h : wpv V m Q w) : m.Always V w := h.2
theorem wpv.start {m : M α} (h : wpv V m Q w) : V w := h.2.start

theorem wpv_pure (a : α) : wpv V (pure a) Q w = (Q.ok a w ∧ V w) := by
  simp only [wpv, wp_pure, M.always_pure]

theorem wpv_panic : wpv V (M.panic : M α) Q w = (Q.panic ∧ V w) := by
  simp only [wpv, wp_panic, M.always_panic]

theorem wpv_unreachable : wpv V (M.unreachable : M α) Q w = (Q.panic ∧ V w) := by
  simp only [wpv, wp_unreachable, M.always_unreachable]

theorem wpv_div : wpv V (M.div : M α) Q w = (Q.div ∧ V w) := by
  simp only [wpv, wp_div, M.always_div]

/-- Sequence: `m` with the postcondition "then `f` establishes `Q` and keeps `V`". -/
theorem wpv_bind (m : M α) (f : α → M β) (Q : Post β) :
    wpv V (m >>= f) Q w = wpv V m (Q.bindV V f) w := by
  apply propext
  unfold wpv
  rw [wp_bind, M.always_bind]
  constructor
  · rintro ⟨hw, hm, hf⟩
    refine ⟨?_, hm⟩
    unfold Commonware.wp at hw ⊢
    cases hr : m.result w with
    | ok a w₁ => rw [hr] at hw; exact ⟨hw, hf a w₁ hr⟩
    | panic => rw [hr] at hw; exact hw
    | ub => rw [hr] at hw; exact hw
    | crash w₁ => rw [hr] at hw; exact hw
    | div => rw [hr] at hw; exact hw
  · rintro ⟨hw, hm⟩
    exact ⟨wp_mono hw (fun _ _ h => h.1) id (fun _ => id) id, hm,
      fun a w₁ hr => (wp_ok_of_result hw hr).2⟩

/-- Sequence, as a rule: a fact about `m`, then `f` from every world `m` may return in. -/
theorem wpv_bind_of {m : M α} {f : α → M β} {Q' : Post α} {Q : Post β} (hm : wpv V m Q' w)
    (hok : ∀ a w', Q'.ok a w' → wpv V (f a) Q w') (hpanic : Q'.panic → Q.panic)
    (hcrash : ∀ w', Q'.crash w' → Q.crash w') (hdiv : Q'.div → Q.div) :
    wpv V (m >>= f) Q w := by
  rw [wpv_bind]
  exact ⟨wp_mono hm.1 hok hpanic hcrash hdiv, hm.2⟩

/-- Consequence: weaken every component of the postcondition and the visited-world fact. -/
theorem wpv_mono {m : M α} {V' : World → Prop} {Q Q' : Post α} (h : wpv V m Q w)
    (hok : ∀ a w', Q.ok a w' → Q'.ok a w') (hpanic : Q.panic → Q'.panic)
    (hcrash : ∀ w', Q.crash w' → Q'.crash w') (hdiv : Q.div → Q'.div)
    (hV : ∀ w', V w' → V' w') : wpv V' m Q' w :=
  ⟨wp_mono h.1 hok hpanic hcrash hdiv, h.2.mono hV⟩

/-- One effect: `V` before it, and `V` with the postcondition in the world it leaves. -/
theorem wpv_op (e : Eff) (Q : Post e.Resp) :
    wpv V (M.lift (.op e .ret)) Q w = (V w ∧ match w.exec e with
      | .next r w' => Q.ok r w' ∧ V w'
      | .crash w' => Q.crash w' ∧ V w'
      | .hang => Q.div) := by
  apply propext
  unfold wpv
  rw [wp_op, M.always_op]
  cases w.exec e with
  | next r w' => exact ⟨fun h => ⟨h.2.1, h.1, h.2.2⟩, fun h => ⟨h.2.1, h.1, h.2.2⟩⟩
  | crash w' => exact ⟨fun h => ⟨h.2.1, h.1, h.2.2⟩, fun h => ⟨h.2.1, h.1, h.2.2⟩⟩
  | hang => exact ⟨fun h => ⟨h.2.1, h.1⟩, fun h => ⟨h.2, h.1, trivial⟩⟩

theorem wpv_ite (c : Prop) [Decidable c] (t e : M α) :
    wpv V (if c then t else e) Q w = ((c → wpv V t Q w) ∧ (¬c → wpv V e Q w)) := by
  by_cases h : c <;> simp [h]

theorem wpv_dite (c : Prop) [Decidable c] (t : c → M α) (e : ¬c → M α) :
    wpv V (dite c t e) Q w = ((∀ h : c, wpv V (t h) Q w) ∧ (∀ h : ¬c, wpv V (e h) Q w)) := by
  by_cases h : c <;> simp [h]

end rules

end Commonware
