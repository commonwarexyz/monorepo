import Commonware.Core.Fix
import Commonware.Core.Run
import Commonware.Core.Wp

/-!
# Laws of recursive functions

`M.fix F hF` (`Core/Fix.lean`) means its body with itself in place of its nested calls, on every
world (`fix_unfold`, `wp_fix`). It is unfolded no further, at every fuel, than any function
that its body does not unfold further (`fix_least`). A recursion that never returns has the
outcome `div` (`fix_div_of_approx`).
-/

namespace Commonware

namespace M

variable {A B : Type}

/-- One level of the recursion: the function means its body with the function in place of its
nested calls, on every world. -/
theorem fix_unfold (F : (A → M B) → A → M B) (hF : FMono F) (a : A) (w : World) :
    (fix F hF a).result w = (F (fix F hF) a).result w := by
  apply M.result_eq_of_le
  · intro n
    cases n with
    | zero => exact .div _
    | succ k =>
      show LeAt (k + 1) (F (approx F k) a) (F (fix F hF) a)
      exact hF (k + 1) (approx F k) (fix F hF) (fun a' => approx_le hF k a' (k + 1)) a
  · intro n
    show ((F (fix F hF) a).tree n).le ((F (approx F n) a).tree (n + 1))
    exact Prog.le_trans (hF n (fix F hF) (approx F n) (fun a' => Prog.le_refl _) a)
      ((F (approx F n) a).mono n)

/-- The `wp` of the function is the `wp` of its body over the function. -/
theorem wp_fix (F : (A → M B) → A → M B) (hF : FMono F) (a : A) (Q : Post B) (w : World) :
    wp (fix F hF a) Q w ↔ wp (F (fix F hF) a) Q w := by
  simp only [wp_def, fix_unfold F hF a w]

/-- The fixed point is unfolded no further, at every fuel, than any function that the body does
not unfold further: the least such function. -/
theorem fix_least (F : (A → M B) → A → M B) (hF : FMono F) (g : A → M B)
    (hg : ∀ n a, LeAt n (F g a) (g a)) (n : Nat) (a : A) : LeAt n (fix F hF a) (g a) := by
  have h : ∀ k a, LeAt n (approx F k a) (g a) := by
    intro k
    induction k with
    | zero => intro a; exact .div _
    | succ k ih => intro a; exact LeAt.trans (hF n _ _ ih a) (hg n a)
  exact h n a

/-- A recursion whose unfoldings are all `div` on a world has the outcome `div` there. -/
theorem fix_div_of_approx (F : (A → M B) → A → M B) (hF : FMono F) (a : A) (w : World)
    (h : ∀ n, ((approx F n a).tree n).run w = .div) : (fix F hF a).result w = .div :=
  M.result_eq_div _ w h

end M

end Commonware
