import Commonware.Core.Monad
import Commonware.Core.Exec

/-!
# Running a computation

```text
 Prog.run p w        interpret the tree: one World.exec per effect      executable
 M.run m n w         Prog.run (m.tree n) w                              executable, fuel n
 M.result m w        the outcome for all large enough fuel              the meaning of m on w
```

`M.result m w` is `div` exactly when `M.run m n w` is `div` for every fuel: the computation
loops forever or an effect never returns. Otherwise every fuel that does not run out gives the
same outcome, and `M.result` is that outcome.
-/

/-- The result of running a computation on a world. -/
inductive Outcome (α : Type) where
  /-- Returned normally with value `a` in world `w`. -/
  | ok (a : α) (w : World)
  /-- Rust panic, or a path the translation claims is unreachable. -/
  | panic
  /-- Undefined behaviour. No postcondition accepts it (`Post.holds`). -/
  | ub
  /--
  The process died: at a storage step, or by `std::process::abort`. `w` is the world at that
  cut.
  -/
  | crash (w : World)
  /-- Bottom. The computation never returns, or the fuel ran out. -/
  | div
  deriving Inhabited

namespace Commonware

namespace Prog

variable {α β : Type}

/-- Interpret a program on a world. -/
def run : Prog α → World → Outcome α
  | .ret a, w => .ok a w
  | .panic, _ => .panic
  | .ub, _ => .ub
  | .abort, w => .crash w
  | .div, _ => .div
  | .op e k, w =>
    match w.exec e with
    | .next r w' => (k r).run w'
    | .crash w' => .crash w'
    | .hang => .div
  | .mark _ p, w => p.run w

@[simp] theorem run_ret (a : α) (w : World) : (Prog.ret a).run w = .ok a w := rfl
@[simp] theorem run_panic (w : World) : (Prog.panic : Prog α).run w = .panic := rfl
@[simp] theorem run_ub (w : World) : (Prog.ub : Prog α).run w = .ub := rfl
@[simp] theorem run_abort (w : World) : (Prog.abort : Prog α).run w = .crash w := rfl
@[simp] theorem run_div (w : World) : (Prog.div : Prog α).run w = .div := rfl
@[simp] theorem run_mark (m : Mark) (p : Prog α) (w : World) : (Prog.mark m p).run w = p.run w :=
  rfl

theorem run_op (e : Eff) (k : e.Resp → Prog α) (w : World) :
    (Prog.op e k).run w = match w.exec e with
      | .next r w' => (k r).run w'
      | .crash w' => .crash w'
      | .hang => .div := by
  rw [run]

/-- A tree that never returns has no run that returns. -/
theorem NoRet.run_ne_ok {p : Prog α} (h : p.NoRet) (w : World) (a : α) (w' : World) :
    p.run w ≠ .ok a w' := by
  induction h generalizing w with
  | op e k _ ih =>
    rw [run_op]
    cases w.exec e with
    | next r w₁ => exact ih r w₁
    | crash w₁ => exact fun h => by cases h
    | hang => exact fun h => by cases h
  | mark m p _ ih => exact ih w
  | _ => exact fun h => by cases h

/-- Running a sequence runs the first part, then the second on what it left. -/
theorem run_bind (p : Prog α) (f : α → Prog β) (w : World) :
    (p.bind f).run w = match p.run w with
      | .ok a w' => (f a).run w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  induction p generalizing w with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    simp only [bind_op, run_op]
    cases w.exec e with
    | next r w' => exact ih r w'
    | crash w' => rfl
    | hang => rfl
  | mark m p ih => exact ih w

/-- A less unfolded program runs out of fuel or has the same outcome. -/
theorem run_le {p p' : Prog α} (h : le p p') (w : World) :
    p.run w = .div ∨ p.run w = p'.run w := by
  induction h generalizing w with
  | div q => exact Or.inl rfl
  | ret a => exact Or.inr rfl
  | panic => exact Or.inr rfl
  | ub => exact Or.inr rfl
  | abort => exact Or.inr rfl
  | op e k k' _ ih =>
    simp only [run_op]
    cases w.exec e with
    | next r w' => exact ih r w'
    | crash w' => exact Or.inr rfl
    | hang => exact Or.inl rfl
  | mark p p' _ _ ih => exact ih w

/-- Marks have no effect: a tree without them runs the same. -/
theorem run_erase (p : Prog α) (w : World) : p.erase.run w = p.run w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [erase, run_op]
    cases w.exec e with
    | next r w' => exact ih r w'
    | _ => rfl
  | mark m p ih => exact ih w
  | _ => rfl

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type}

/-- Run a computation with the given fuel. `div` means the fuel ran out or an effect hung. -/
def run (m : M α) (fuel : Nat) (w : World) : Outcome α := (m.tree fuel).run w

/-- An outcome reached with some fuel is reached with every larger fuel. -/
theorem run_stable (m : M α) (w : World) {n n' : Nat} (h : n ≤ n')
    (hnd : m.run n w ≠ .div) : m.run n' w = m.run n w := by
  rcases Prog.run_le (m.mono_le h) w with h' | h'
  · exact absurd h' hnd
  · exact h'.symm

open Classical in
/-- The meaning of a computation on a world: its outcome for all large enough fuel. -/
noncomputable def result (m : M α) (w : World) : Outcome α :=
  if h : ∃ n, m.run n w ≠ .div then m.run (Classical.choose h) w else .div

/-- Any run that does not run out of fuel shows the result. -/
theorem result_eq_run (m : M α) (w : World) (n : Nat) (hnd : m.run n w ≠ .div) :
    m.result w = m.run n w := by
  have hex : ∃ n, m.run n w ≠ .div := ⟨n, hnd⟩
  simp only [result, hex, dite_true]
  have hc := Classical.choose_spec hex
  rcases Nat.le_total (Classical.choose hex) n with h | h
  · exact (run_stable m w h hc).symm
  · exact run_stable m w h hnd

theorem result_eq_div (m : M α) (w : World) (h : ∀ n, m.run n w = .div) :
    m.result w = .div := by
  have : ¬∃ n, m.run n w ≠ .div := fun ⟨n, hn⟩ => hn (h n)
  simp only [result, this, dite_false]

/-- A run shows the result or runs out of fuel. -/
theorem run_eq_result_or_div (m : M α) (w : World) (n : Nat) :
    m.run n w = .div ∨ m.run n w = m.result w := by
  by_cases h : m.run n w = .div
  · exact Or.inl h
  · exact Or.inr (result_eq_run m w n h).symm

theorem run_bind (m : M α) (f : α → M β) (n : Nat) (w : World) :
    (m >>= f).run n w = match m.run n w with
      | .ok a w' => (f a).run n w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := Prog.run_bind _ _ w

/-- A program without loops means what it does when run. -/
@[simp] theorem result_lift (p : Prog α) (w : World) : (lift p).result w = p.run w := by
  by_cases h : p.run w = .div
  · rw [h]; exact result_eq_div _ _ fun _ => h
  · exact result_eq_run (lift p) w 0 h

@[simp] theorem result_pure (a : α) (w : World) : (pure a : M α).result w = .ok a w :=
  result_lift (.ret a) w

@[simp] theorem result_panic (w : World) : (M.panic : M α).result w = .panic :=
  result_lift .panic w

@[simp] theorem result_unreachable (w : World) : (M.unreachable : M α).result w = .panic :=
  result_lift .panic w

@[simp] theorem result_ub (w : World) : (M.ub : M α).result w = .ub := result_lift .ub w

@[simp] theorem result_abort (w : World) : (M.abort : M α).result w = .crash w :=
  result_lift .abort w

@[simp] theorem result_div (w : World) : (M.div : M α).result w = .div := result_lift .div w

/-- The meaning of a sequence: the first part, then the second on the world it left. -/
theorem result_bind (m : M α) (f : α → M β) (w : World) :
    (m >>= f).result w = match m.result w with
      | .ok a w' => (f a).result w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  by_cases hm : ∃ n, m.run n w ≠ .div
  · obtain ⟨n₀, hn₀⟩ := hm
    have hres := result_eq_run m w n₀ hn₀
    rw [hres]
    cases hrun : m.run n₀ w with
    | ok a w' =>
      simp only
      by_cases hf : ∃ n, (f a).run n w' ≠ .div
      · obtain ⟨n₁, hn₁⟩ := hf
        rw [result_eq_run (f a) w' n₁ hn₁]
        have h1 : m.run (max n₀ n₁) w = .ok a w' := by
          rw [run_stable m w (Nat.le_max_left ..) hn₀, hrun]
        have h2 : (f a).run (max n₀ n₁) w' = (f a).run n₁ w' :=
          run_stable _ _ (Nat.le_max_right ..) hn₁
        have h3 : (m >>= f).run (max n₀ n₁) w = (f a).run n₁ w' := by
          rw [run_bind, h1]; exact h2
        rw [result_eq_run (m >>= f) w (max n₀ n₁) (by rw [h3]; exact hn₁), h3]
      · have hdiv : ∀ n, (f a).run n w' = .div := fun n =>
          Classical.byContradiction fun h => hf ⟨n, h⟩
        rw [result_eq_div (f a) w' hdiv]
        apply result_eq_div
        intro n
        rw [run_bind]
        rcases run_eq_result_or_div m w n with h | h
        · rw [h]
        · rw [h, hres, hrun]; exact hdiv n
    | panic =>
      have h3 : (m >>= f).run n₀ w = .panic := by rw [run_bind, hrun]
      rw [result_eq_run (m >>= f) w n₀ (by rw [h3]; exact fun h => nomatch h), h3]
    | ub =>
      have h3 : (m >>= f).run n₀ w = .ub := by rw [run_bind, hrun]
      rw [result_eq_run (m >>= f) w n₀ (by rw [h3]; exact fun h => nomatch h), h3]
    | crash w' =>
      have h3 : (m >>= f).run n₀ w = .crash w' := by rw [run_bind, hrun]
      rw [result_eq_run (m >>= f) w n₀ (by rw [h3]; exact fun h => nomatch h), h3]
    | div => exact absurd hrun hn₀
  · have hdiv : ∀ n, m.run n w = .div := fun n =>
      Classical.byContradiction fun h => hm ⟨n, h⟩
    rw [result_eq_div m w hdiv]
    apply result_eq_div
    intro n
    rw [run_bind, hdiv n]

/-- Two computations whose unfoldings alternate in the order mean the same. -/
theorem result_eq_of_le (a b : M α) (h₁ : ∀ n, (a.tree n).le (b.tree n))
    (h₂ : ∀ n, (b.tree n).le (a.tree (n + 1))) (w : World) : a.result w = b.result w := by
  by_cases ha : ∃ n, a.run n w ≠ .div
  · obtain ⟨n, hn⟩ := ha
    have hab : a.run n w = b.run n w := by
      rcases Prog.run_le (h₁ n) w with h | h
      · exact absurd h hn
      · exact h
    rw [result_eq_run a w n hn, result_eq_run b w n (hab ▸ hn), hab]
  · have hdiv : ∀ n, a.run n w = .div := fun n =>
      Classical.byContradiction fun h => ha ⟨n, h⟩
    rw [result_eq_div a w hdiv]
    symm
    apply result_eq_div
    intro n
    rcases Prog.run_le (h₂ n) w with h | h
    · exact h
    · exact h.trans (hdiv (n + 1))

end M
