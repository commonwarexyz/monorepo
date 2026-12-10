import Commonware.Core.Monad

/-!
# Loops

```text
 rustLoop body init, unfolded with fuel n:

   body init, body s1, ..., body s(n-1), div        at most n iterations, then div
```

A loop that exits within the fuel never reaches the `div`. A loop that never exits is `div`
for every fuel, which is the outcome `div` of its limit.
-/

open Commonware

/-- A loop cut off after `k` iterations. The body runs with fuel `fuel`. -/
def rustLoop.go {S R : Type} (body : S → M (S ⊕ R)) (fuel : Nat) : Nat → S → Prog R
  | 0, _ => .div
  | k + 1, s => ((body s).tree fuel).bind fun
    | .inl s' => rustLoop.go body fuel k s'
    | .inr r => .ret r

theorem rustLoop.go_le {S R : Type} (body : S → M (S ⊕ R)) (n k : Nat) (s : S) :
    (rustLoop.go body n k s).le (rustLoop.go body (n + 1) (k + 1) s) := by
  induction k generalizing s with
  | zero => exact .div _
  | succ k ih =>
    show (((body s).tree n).bind _).le (((body s).tree (n + 1)).bind _)
    refine Prog.bind_le ((body s).mono n) fun x => ?_
    cases x with
    | inl s' => exact ih s'
    | inr r => exact Prog.le_refl _

/--
A Rust loop. `body` maps the loop state to `.inl` of the next state (a back edge) or `.inr`
of the result (an exit). A loop that never exits has outcome `div`.
-/
def rustLoop {S R : Type} (body : S → M (S ⊕ R)) (init : S) : M R :=
  ⟨fun n => rustLoop.go body n n init, fun n => rustLoop.go_le body n n init⟩

theorem rustLoop_tree {S R : Type} (body : S → M (S ⊕ R)) (init : S) (n : Nat) :
    (rustLoop body init).tree n = rustLoop.go body n n init := rfl
