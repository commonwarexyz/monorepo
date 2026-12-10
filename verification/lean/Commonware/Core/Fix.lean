import Commonware.Core.Loop
import Commonware.Core.Unwind
import Commonware.Core.Drops

/-!
# Recursive functions

A Rust function that reaches itself, directly or through the instance of its own impl that a
callee takes, is the least fixed point of its body `F`. The body takes the function as an
argument. Unfolded with fuel `n`, the fixed point runs the body with the function cut off
after `n` levels of nested calls:

```text
 approx F 0       = fun _ => div         no call unfolded
 approx F (k + 1) = F (approx F k)       one more level of nested calls
 (fix F a).tree n = (approx F n a).tree n
```

A call nested deeper than the fuel is `div`, so a recursion that never returns has the
outcome `div`, as a loop that never exits. In Rust it overflows the stack and the process
aborts. Neither returns a value, so a proof that rules out `div` rules out both. The stack
is not modelled: a deep recursion that returns here may overflow the stack in Rust, as an
allocation that the model grants may fail there.

The body must be monotone at each fuel (`FMono`): arguments unfolded further at fuel `n`
give a result unfolded further at fuel `n`. The tactic `fmono_step` proves it for a body
built of bind, branches, matches, loops, unwind frames and calls of its argument, also when the
argument reaches a hand model through an instance: it unfolds the model. `Core/FixLaws.lean` has
the unfolding laws.
-/

namespace Commonware

namespace M

variable {A B C : Type}

/-- `m` is unfolded no further than `m'` at fuel `n`. -/
def LeAt (n : Nat) (m m' : M B) : Prop := (m.tree n).le (m'.tree n)

namespace LeAt

theorem refl (n : Nat) (m : M B) : LeAt n m m := Prog.le_refl _

theorem trans {n : Nat} {a b c : M B} (h₁ : LeAt n a b) (h₂ : LeAt n b c) : LeAt n a c :=
  Prog.le_trans h₁ h₂

theorem bind {n : Nat} {m m' : M B} {f f' : B → M C} (hm : LeAt n m m')
    (hf : ∀ b, LeAt n (f b) (f' b)) : LeAt n (m >>= f) (m' >>= f') :=
  Prog.bind_le hm hf

theorem map {n : Nat} {m m' : M B} (g : B → C) (hm : LeAt n m m') :
    LeAt n (g <$> m) (g <$> m') := by
  show LeAt n (m >>= fun b => pure (g b)) (m' >>= fun b => pure (g b))
  exact bind hm fun _ => refl n _

theorem ite {n : Nat} {c : Prop} [i : Decidable c] {t t' e e' : M B} (ht : c → LeAt n t t')
    (he : ¬c → LeAt n e e') : LeAt n (if c then t else e) (if c then t' else e') := by
  cases i with
  | isTrue h => exact ht h
  | isFalse h => exact he h

theorem dite {n : Nat} {c : Prop} [i : Decidable c] {t t' : c → M B} {e e' : ¬c → M B}
    (ht : ∀ h, LeAt n (t h) (t' h)) (he : ∀ h, LeAt n (e h) (e' h)) :
    LeAt n (if h : c then t h else e h) (if h : c then t' h else e' h) := by
  cases i with
  | isTrue h => exact ht h
  | isFalse h => exact he h

theorem loop {n : Nat} {S R : Type} {body body' : S → M (S ⊕ R)}
    (h : ∀ s, LeAt n (body s) (body' s)) (s : S) :
    LeAt n (rustLoop body s) (rustLoop body' s) := by
  have go : ∀ k s, (rustLoop.go body n k s).le (rustLoop.go body' n k s) := by
    intro k
    induction k with
    | zero => intro _; exact Prog.le_refl _
    | succ k ih =>
      intro s
      refine Prog.bind_le (h s) fun x => ?_
      cases x with
      | inl s' => exact ih s'
      | inr r => exact Prog.le_refl _
  exact go n s

theorem unwinding {n : Nat} (cs : List (M Unit)) {m m' : M B} (h : LeAt n m m') :
    LeAt n (M.unwinding cs m) (M.unwinding cs m') :=
  Prog.onPanic_le (Prog.le_refl _) h

theorem withDrop {n : Nat} (c : M Unit) {m m' : M B} (h : LeAt n m m') :
    LeAt n (M.withDrop c m) (M.withDrop c m') :=
  .mark _ _ (Mark.le_refl _) (Prog.bind_le h fun _ => Prog.le_refl _)

theorem withDrops {n : Nat} (cs : List (M Unit)) {m m' : M B} (h : LeAt n m m') :
    LeAt n (M.withDrops cs m) (M.withDrops cs m') := by
  induction cs generalizing m m' with
  | nil => exact h
  | cons c cs ih => exact ih (withDrop c h)

theorem onDrops {n : Nat} (cs : List (M Unit)) {m m' : M B} (h : LeAt n m m') :
    LeAt n (M.onDrops cs m) (M.onDrops cs m') :=
  bind (refl n _) fun _ => h

end LeAt

/-- The body `F` is monotone at each fuel: arguments unfolded further at fuel `n` give a
result unfolded further at fuel `n`. -/
def FMono (F : (A → M B) → A → M B) : Prop :=
  ∀ n (g g' : A → M B), (∀ a, LeAt n (g a) (g' a)) → ∀ a, LeAt n (F g a) (F g' a)

/-- The body applied `k` times to the function that never returns. -/
def approx (F : (A → M B) → A → M B) : Nat → A → M B
  | 0 => fun _ => M.div
  | k + 1 => F (approx F k)

theorem approx_le {F : (A → M B) → A → M B} (hF : FMono F) (k : Nat) (a : A) (n : Nat) :
    LeAt n (approx F k a) (approx F (k + 1) a) := by
  induction k generalizing a with
  | zero => exact .div _
  | succ k ih => exact hF n _ _ (fun a' => ih a') a

/-- The least fixed point of the body: at fuel `n`, `n` levels of nested calls. -/
def fix (F : (A → M B) → A → M B) (hF : FMono F) (a : A) : M B :=
  ⟨fun n => (approx F n a).tree n, fun n =>
    Prog.le_trans ((approx F n a).mono n) (approx_le hF n a (n + 1))⟩

theorem fix_tree (F : (A → M B) → A → M B) (hF : FMono F) (a : A) (n : Nat) :
    (fix F hF a).tree n = (approx F n a).tree n := rfl

end M

end Commonware

/-- A step of `fmono_step` at a call that the body's argument reaches through a hand model
whose definition the step cannot unfold. A file that states such a model's monotonicity adds a
rule. -/
syntax "fmono_leaf" : tactic

macro_rules | `(tactic| fmono_leaf) => `(tactic| fail "fmono: no rule for this call")

/-- One step of the proof of `FMono` on a goal `LeAt n x x'`, where `x'` is `x` with the
body's argument `g` replaced by `g'`, and `hg : ∀ a, LeAt n (g a) (g' a)`. The cheap steps come
first: a unification of `g` with a term that is no call of it, or a refl at default
transparency, can unfold without bound and exceed the recursion depth, which no `first` catches. -/
syntax "fmono_step" : tactic

macro_rules
  | `(tactic| fmono_step) => `(tactic| first
    | with_reducible_and_instances exact Commonware.M.LeAt.refl _ _
    | (split <;> fmono_step)
    | (dsimp only; fmono_step)
    | (refine Commonware.M.LeAt.bind ?_ (fun _ => ?_) <;> fmono_step)
    | (apply Commonware.M.LeAt.map; fmono_step)
    | (apply Commonware.M.LeAt.unwinding; fmono_step)
    | (apply Commonware.M.LeAt.withDrops; fmono_step)
    | (apply Commonware.M.LeAt.withDrop; fmono_step)
    | (apply Commonware.M.LeAt.onDrops; fmono_step)
    | (apply Commonware.M.LeAt.loop; intro; fmono_step)
    | with_reducible_and_instances exact $(Lean.mkIdent `hg) _
    | exact Commonware.M.LeAt.refl _ _
    | fmono_leaf)
