import Commonware.Runtime.VisitedLoop

/-!
# Rules for `wpv` used by the walks of the generated store

`wpv V m Q w` (Runtime/VisitedWp.lean) is `wp m Q w` together with `V` in every world
the run of `m` passes through. The walks of the generated `Metadata` code prove both at once.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware

/-- Consequence for `wpv`: the world each Ok outcome returns in also satisfies `V`. -/
theorem wpv_mono_v {α : Type} {V : World → Prop} {m : M α} {Q Q' : Post α} {w : World}
    (h : wpv V m Q w) (hok : ∀ a w', Q.ok a w' → V w' → Q'.ok a w')
    (hpanic : Q.panic → Q'.panic) (hcrash : ∀ w', Q.crash w' → Q'.crash w')
    (hdiv : Q.div → Q'.div) : wpv V m Q' w := by
  refine ⟨?_, h.2⟩
  have hw := h.1
  unfold Commonware.wp at hw ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at hw; exact hok a w' hw (h.2.result_ok hr)
  | panic => rw [hr] at hw; exact hpanic hw
  | ub => rw [hr] at hw; exact hw
  | crash w' => rw [hr] at hw; exact hcrash w' hw
  | div => rw [hr] at hw; exact hdiv hw

/-- A `wp` fact whose Ok clause may use `V` in the world it returns in, and `V` in every
visited world. -/
theorem wpv_of_wp_v {α : Type} {V : World → Prop} {m : M α} {Q : Post α} {w : World}
    (ha : m.Always V w)
    (hw : wp m { ok := fun a w' => (V w' → Q.ok a w')
                 panic := Q.panic
                 crash := Q.crash
                 div := Q.div } w) : wpv V m Q w :=
  wpv_mono_v ⟨hw, ha⟩ (fun _ _ h hv => h hv) id (fun _ h => h) id

/-- A `wpv` fact as a `wp` fact: `V` holds in the world of an Ok return and of a crash. -/
theorem wpv.wp_v {α : Type} {V : World → Prop} {m : M α} {Q : Post α} {w : World}
    (h : wpv V m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ V w'
           panic := Q.panic
           crash := fun w' => Q.crash w' ∧ V w'
           div := Q.div } w := by
  have hw := h.1
  unfold Commonware.wp at hw ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at hw; exact ⟨hw, h.2.result_ok hr⟩
  | panic => rw [hr] at hw; exact hw
  | ub => rw [hr] at hw; exact hw
  | crash w' => rw [hr] at hw; exact ⟨hw, h.2.result_crash hr⟩
  | div => rw [hr] at hw; exact hw

/-- A loop exit that runs `m` and returns its result. -/
theorem wpv_exit {S R : Type} {V : World → Prop} {m : M R} {Q : Post R}
    (Inv : S → World → Prop) {w : World} (h : wpv V m Q w) :
    wpv V (do let r ← m; pure (Sum.inr r : S ⊕ R)) (Q.loop Inv) w := by
  rw [wpv_bind]
  refine wpv_mono_v h ?_ id (fun _ => id) id
  intro r w' hr hv
  rw [Post.bindV_ok, wpv_pure]
  exact ⟨hr, hv⟩

/-- Every computation keeps the trivial predicate. -/
theorem wpv_true {α : Type} {m : M α} {Q : Post α} {w : World} (h : wp m Q w) :
    wpv (fun _ => True) m Q w :=
  ⟨h, fun _ _ => trivial⟩

end Commonware.Proofs.Metadata.Real
